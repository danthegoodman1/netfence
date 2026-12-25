package daemon

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// decisionModel is an independent account of what an attachment may reuse and
// which addresses its answers keep open. It knows the documented contract and
// nothing about how the daemon stores decisions.
type decisionModel struct {
	*proxyAttachment
	grants map[string]*modelGrant // by name and query type
	change int                    // policy changes and new streams so far
	mode   apiv1.DnsMode
	open   map[string]time.Time // address -> latest moment an answer allows
}

type modelGrant struct {
	decision DnsProxyDecision
	asked    time.Time
	change   int
}

func (m *decisionModel) mayReuse(key string, now time.Time) bool {
	grant := m.grants[key]
	if grant == nil || grant.change != m.change {
		return false
	}
	ends := grant.asked.Add(min(time.Duration(grant.decision.LifetimeSeconds)*time.Second, 5*time.Minute))
	if !now.Before(ends) {
		return false
	}
	return !grant.decision.Allow || len(grant.decision.IPs) == 0 || modelRemainingTTL(grant, now) > 0
}

func modelTTL(decision DnsProxyDecision) time.Duration {
	if decision.TTLSeconds == 0 {
		return 5 * time.Minute
	}
	return time.Duration(decision.TTLSeconds) * time.Second
}

// modelRemainingTTL is the whole seconds left of the answer's own TTL.
func modelRemainingTTL(grant *modelGrant, now time.Time) int64 {
	return int64(grant.asked.Add(modelTTL(grant.decision)).Sub(now) / time.Second)
}

func (m *decisionModel) keepOpen(ip string, until time.Time) {
	if m.open[ip].Before(until) {
		m.open[ip] = until
	}
}

func TestDNSDecisionReuseMatchesModel(t *testing.T) {
	seeds := 40
	if testing.Short() {
		seeds = 5
	}
	var reuses, asks, overtaken, readmitted, forwarded int
	for seed := range seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			w := newDecisionWorld(t, uint64(seed))
			for range 1500 {
				w.step()
			}
			reuses, asks = reuses+w.reuses, asks+w.asks
			overtaken, readmitted = overtaken+w.overtaken, readmitted+w.readmitted
			forwarded += w.forwarded
		})
	}
	t.Logf("%d reuses, %d questions, %d answers overtaken by a change, %d evicted addresses admitted again, %d lookups resolved upstream", reuses, asks, overtaken, readmitted, forwarded)
	require.Greater(t, reuses, 100*seeds)
	require.Greater(t, overtaken, 10*seeds)
	require.Greater(t, readmitted, seeds)
	require.Greater(t, forwarded, seeds)
}

type decisionWorld struct {
	t        *testing.T
	r        *rand.Rand
	server   *Server
	clock    *fakeClock
	upstream string
	models   []*decisionModel

	mu       sync.Mutex // guards the fields below against the upstream's goroutine
	serial   int        // makes every address unique, so an answer names its origin
	resolved []string

	reuses, asks, overtaken, readmitted, forwarded int

	dropped int // queries in a row that the host lost on the way upstream
}

const modelUpstreamTTL = 45

func newDecisionWorld(t *testing.T, seed uint64) *decisionWorld {
	server, clock, first := newProxyFixture(t)
	w := &decisionWorld{t: t, r: rand.New(rand.NewPCG(seed, 1)), server: server, clock: clock}
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	upstream := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, req *dns.Msg) {
		ip := w.address()
		w.mu.Lock()
		w.resolved = append(w.resolved, ip)
		w.mu.Unlock()
		resp := new(dns.Msg).SetReply(req)
		resp.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: modelUpstreamTTL}, A: net.ParseIP(ip)}}
		_ = writer.WriteMsg(resp)
	})}
	go func() { _ = upstream.ActivateAndServe() }()
	t.Cleanup(func() { _ = upstream.Shutdown() })
	w.upstream = conn.LocalAddr().String()
	for _, attachment := range []*proxyAttachment{first, addProxyAttachment(t, server, "proxy-2")} {
		w.models = append(w.models, w.model(attachment))
	}
	return w
}

func (w *decisionWorld) model(a *proxyAttachment) *decisionModel {
	m := &decisionModel{proxyAttachment: a, grants: map[string]*modelGrant{}, open: map[string]time.Time{}, mode: apiv1.DnsMode_DNS_MODE_PROXY}
	a.decide = func(domain, queryType string) (DnsProxyDecision, error) {
		grant := &modelGrant{asked: w.clock.Now(), change: m.change, decision: w.decision()}
		if w.r.IntN(6) == 0 {
			w.disturb(m) // the world moves while the answer is on its way
			if m.change != grant.change {
				w.overtaken++
			}
		}
		if w.r.IntN(12) == 0 {
			return grant.decision, errors.New("control plane unavailable")
		}
		m.grants[domain+queryType] = grant
		return grant.decision, nil
	}
	w.bulk(m)
	return m
}

func (w *decisionWorld) address() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.serial++
	return fmt.Sprintf("10.%d.%d.%d", w.serial>>16&255, w.serial>>8&255, w.serial&255)
}

func pick[T any](r *rand.Rand, values ...T) T { return values[r.IntN(len(values))] }

func (w *decisionWorld) decision() DnsProxyDecision {
	decision := DnsProxyDecision{
		Allow:           w.r.IntN(4) != 0,
		AddToFilter:     w.r.IntN(8) != 0,
		TTLSeconds:      pick[uint32](w.r, 0, 1, 2, 30, 90, 600),
		LifetimeSeconds: pick[uint32](w.r, 0, 1, 10, 60, 299, 300, 301, 100_000),
	}
	// Each lookup without override addresses opens a socket and leaves a flow in
	// the host's connection table, which other processes share.
	if w.r.IntN(60) != 0 {
		for range 1 + w.r.IntN(3) {
			decision.IPs = append(decision.IPs, w.address())
		}
	}
	return decision
}

func (w *decisionWorld) step() {
	i := w.r.IntN(len(w.models))
	m := w.models[i]
	switch w.r.IntN(50) {
	case 0: // the target returns under the same attachment ID
		_, err := w.server.Detach(context.Background(), &apiv1.DetachRequest{Id: m.id})
		require.NoError(w.t, err)
		w.models[i] = w.model(addProxyAttachment(w.t, w.server, m.id))
	case 1, 2, 3, 4, 5, 6, 7, 8, 9, 10:
		w.disturb(m)
	default:
		w.lookup(m, pick(w.r, "a.example.", "b.example.", "c.b.example."), pick(w.r, dns.TypeA, dns.TypeTXT))
	}
	w.server.sweepExpiredTTLs(w.clock.Now())
	for _, m := range w.models {
		var want []string
		for ip, until := range m.open {
			if until.After(w.clock.Now()) {
				want = append(want, ip)
			} else {
				delete(m.open, ip)
			}
		}
		got, _ := m.filter.dnsSnapshot()
		slices.Sort(got)
		slices.Sort(want)
		require.Equal(w.t, want, got, "addresses open on %s", m.id)
	}
}

func (w *decisionWorld) lookup(m *decisionModel, name string, qtype uint16) {
	key := name + dns.TypeToString[qtype]
	started, change, before := w.clock.Now(), m.change, m.asked.Load()
	mayReuse := m.mode == apiv1.DnsMode_DNS_MODE_PROXY && m.mayReuse(key, started)
	previous := m.grants[key]
	inProxy := m.mode == apiv1.DnsMode_DNS_MODE_PROXY
	w.mu.Lock()
	w.resolved = nil
	w.mu.Unlock()
	resp := m.query(name, qtype)
	w.mu.Lock()
	resolved := w.resolved
	w.mu.Unlock()
	asked := m.asked.Load() != before
	if !inProxy {
		require.False(w.t, asked)
		return
	}
	require.Equal(w.t, mayReuse, !asked, "%s %s: grant %+v, change %d, now %s", m.id, key, previous, m.change, started)

	grant := m.grants[key]
	if asked {
		w.asks++
		if grant == previous { // the control plane failed
			require.Equal(w.t, dns.RcodeServerFailure, resp.Rcode)
			return
		}
		if resp.Rcode == dns.RcodeServerFailure && m.change != change {
			return // a DNS policy change rejects answers in flight
		}
	} else {
		w.reuses++
	}
	now, decision := w.clock.Now(), grant.decision
	if !decision.Allow {
		require.Equal(w.t, dns.RcodeRefused, resp.Rcode)
		return
	}
	if len(decision.IPs) == 0 {
		// Without override addresses, reuse still resolves upstream every time.
		if len(resolved) == 0 && w.dropped < 200 {
			// A host whose connection table is full drops the query. The daemon
			// must refuse this lookup and resolve a later one.
			require.Equal(w.t, dns.RcodeServerFailure, resp.Rcode)
			w.dropped++
			time.Sleep(10 * time.Millisecond)
			w.lookup(m, name, qtype)
			return
		}
		require.Len(w.t, resolved, 1)
		w.dropped = 0
		w.forwarded++
		if !decision.AddToFilter {
			require.Equal(w.t, dns.RcodeServerFailure, resp.Rcode)
			return
		}
		require.Equal(w.t, resolved, answerAddresses(resp))
		require.EqualValues(w.t, modelUpstreamTTL, resp.Answer[0].Header().Ttl)
		m.keepOpen(resolved[0], now.Add(time.Minute)) // the TTL floor
		return
	}
	require.Empty(w.t, resolved)
	if qtype != dns.TypeA {
		require.Equal(w.t, dns.RcodeSuccess, resp.Rcode)
		require.Empty(w.t, resp.Answer)
		return
	}
	if !decision.AddToFilter {
		require.Equal(w.t, dns.RcodeServerFailure, resp.Rcode)
		return
	}
	require.Equal(w.t, decision.IPs, answerAddresses(resp))
	granted, ttl := grant.asked, modelRemainingTTL(grant, now)
	if asked {
		granted, ttl = now, int64(modelTTL(decision)/time.Second)
	}
	for i, ip := range decision.IPs {
		require.EqualValues(w.t, ttl, resp.Answer[i].Header().Ttl)
		if _, open := m.open[ip]; !asked && !open {
			w.readmitted++
		}
		m.keepOpen(ip, granted.Add(max(modelTTL(decision), time.Minute)))
	}
}

func answerAddresses(resp *dns.Msg) []string {
	var ips []string
	for _, rr := range resp.Answer {
		ips = append(ips, rr.(*dns.A).A.String())
	}
	return ips
}

// disturb changes the world around m in one random way.
func (w *decisionWorld) disturb(m *decisionModel) {
	command := func(cmd *apiv1.ControlCommand) {
		var err error
		if w.r.IntN(2) == 0 {
			err = w.server.ApplyPolicyCommand(cmd)
		} else {
			_, err = w.server.ApplyCommand(context.Background(), cmd)
		}
		if w.server.getAttachmentState(m.id).info.PolicyDegradedReason == "" {
			require.NoError(w.t, err)
		}
		m.change++
	}
	setDNSMode := func(mode apiv1.DnsMode) {
		if w.r.IntN(2) == 0 {
			require.NoError(w.t, w.server.SetDnsMode(m.id, mode))
			m.change++
		} else {
			command(&apiv1.ControlCommand{Id: m.id, Command: &apiv1.ControlCommand_SetDnsMode{SetDnsMode: &apiv1.SetDnsMode{Mode: mode}}})
		}
		m.mode = mode
		clear(m.open)
	}
	switch w.r.IntN(16) {
	case 0, 1, 2, 3, 4:
		w.clock.Advance(pick(w.r, 300*time.Millisecond, time.Second, 9*time.Second, 59*time.Second, 61*time.Second, 200*time.Second))
	case 5:
		command(setModeCmd(m.id, pick(w.r, apiv1.PolicyMode_POLICY_MODE_DISABLED, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL)))
	case 6:
		command(pick(w.r, allowCidrCmd, denyCidrCmd)(m.id, "192.0.2.0/24", 0))
	case 7:
		command(removeCidrCmd(m.id, "192.0.2.0/24"))
	case 8: // a change that fails halfway and leaves the attachment degraded
		m.filter.setDenyErr(errors.New("injected"))
		command(denyCidrCmd(m.id, "203.0.113.0/24", 0))
		m.filter.setDenyErr(nil)
	case 9:
		w.bulk(m)
	case 10:
		if m.mode == apiv1.DnsMode_DNS_MODE_PROXY && w.r.IntN(2) == 0 {
			setDNSMode(pick(w.r, apiv1.DnsMode_DNS_MODE_ALLOWLIST, apiv1.DnsMode_DNS_MODE_PROXY))
		} else {
			setDNSMode(apiv1.DnsMode_DNS_MODE_PROXY)
		}
	case 11:
		if w.r.IntN(2) == 0 {
			require.NoError(w.t, w.server.DenyDomain(m.id, "unrelated.example", false))
			m.change++
		} else {
			command(&apiv1.ControlCommand{Id: m.id, Command: &apiv1.ControlCommand_RemoveDomain{RemoveDomain: "unrelated.example"}})
		}
		clear(m.open)
	case 12:
		w.server.revokeAllDNSDecisions()
		for _, other := range w.models {
			other.change++
		}
	default:
		if open := slices.Sorted(maps.Keys(m.open)); len(open) != 0 {
			ip := pick(w.r, open...)
			evictDNSAddress(w.t, m.proxyAttachment, ip)
			delete(m.open, ip)
		}
	}
}

func (w *decisionWorld) bulk(m *decisionModel) {
	require.NoError(w.t, w.server.ApplyRules(m.id, &apiv1.BulkUpdate{
		Mode: apiv1.PolicyMode_POLICY_MODE_ALLOWLIST,
		Dns: &apiv1.DnsConfig{
			Mode:              apiv1.DnsMode_DNS_MODE_PROXY,
			UpstreamServers:   []string{w.upstream},
			MaxIpsPerResponse: pick[uint32](w.r, 0, 3, 8),
		},
	}))
	m.change++
	m.mode = apiv1.DnsMode_DNS_MODE_PROXY
	clear(m.open)
}
