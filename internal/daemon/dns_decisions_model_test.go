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
	edits  int                    // changes to the DNS policy so far
	mode   apiv1.DnsMode
	open   map[string]time.Duration // address -> latest moment an answer allows
}

type modelGrant struct {
	decision DnsProxyDecision
	asked    modelInstant
	change   int
	paused   bool // whether a lookup found it out of touch
}

// modelInstant reads both of the host's clocks. Time that either clock counts
// ends a lifetime.
type modelInstant struct{ mono, wall time.Duration }

func (now modelInstant) since(past modelInstant) time.Duration {
	return max(now.mono-past.mono, now.wall-past.wall)
}

// live reports whether a grant's own terms still allow reuse.
func (m *decisionModel) live(grant *modelGrant, now modelInstant) bool {
	if grant == nil || grant.change != m.change {
		return false
	}
	if now.since(grant.asked) >= min(time.Duration(grant.decision.LifetimeSeconds)*time.Second, 5*time.Minute) {
		return false
	}
	return !grant.decision.Allow || len(grant.decision.IPs) == 0 || modelRemainingTTL(grant, now) > 0
}

// outage is how long reuse may continue without contact.
func (grant *modelGrant) outage() time.Duration {
	if grant.decision.OutageSeconds == 0 {
		return 10 * time.Second
	}
	return min(time.Duration(grant.decision.OutageSeconds)*time.Second, 2*time.Minute)
}

// modelLink is the daemon's connection to its control plane. The control plane
// answers questions and probes after a round trip, which loss and pauses stretch.
type modelLink struct {
	state     modelLinkState
	rtt       time.Duration
	loss      float64
	paused    time.Duration // the control plane does nothing before this moment
	lost      modelInstant  // when the stream last carried a command
	answers   []modelAnswer // probe answers on their way, in stream order
	asking    *modelAnswer  // the newest probe, until its answer arrives
	confirmed *modelInstant // when the newest answered probe was sent
}

type modelLinkState int

const (
	linkWorks  modelLinkState = iota
	linkSilent                // the network holds back both directions
	linkHung                  // the control plane answers questions and ignores the stream
	linkClosed
	linkOpened // a redial opened a stream, and the control plane has yet to speak on it
)

type modelAnswer struct {
	id      uint64
	sent    modelInstant
	arrives time.Duration
}

func modelTTL(decision DnsProxyDecision) time.Duration {
	if decision.TTLSeconds == 0 {
		return 5 * time.Minute
	}
	return time.Duration(decision.TTLSeconds) * time.Second
}

// modelRemainingTTL is the whole seconds left of the answer's own TTL.
func modelRemainingTTL(grant *modelGrant, now modelInstant) int64 {
	return int64((modelTTL(grant.decision) - now.since(grant.asked)) / time.Second)
}

// editDNS records a change to the DNS policy, which drops every address.
func (m *decisionModel) editDNS() {
	m.edits++
	clear(m.open)
}

func (m *decisionModel) keepOpen(ip string, until time.Duration) {
	m.open[ip] = max(m.open[ip], until)
}

func TestDNSDecisionReuseMatchesModel(t *testing.T) {
	seeds := 40
	if testing.Short() {
		seeds = 5
	}
	var reuses, asks, overtaken, readmitted, forwarded, paused, resumed, outlasted int
	for seed := range seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			w := newDecisionWorld(t, uint64(seed))
			for range 1500 {
				w.step()
			}
			reuses, asks = reuses+w.reuses, asks+w.asks
			overtaken, readmitted = overtaken+w.overtaken, readmitted+w.readmitted
			forwarded += w.forwarded
			paused, resumed, outlasted = paused+w.paused, resumed+w.resumed, outlasted+w.outlasted
		})
	}
	t.Logf("%d reuses, %d questions, %d answers overtaken by a change, %d evicted addresses admitted again, %d lookups resolved upstream", reuses, asks, overtaken, readmitted, forwarded)
	require.Greater(t, reuses, 100*seeds)
	require.Greater(t, overtaken, 10*seeds)
	require.Greater(t, readmitted, seeds)
	require.Greater(t, forwarded, seeds)
	t.Logf("%d lookups found the control plane out of touch, %d resumed reuse after a late answer, %d reused a decision during an outage", paused, resumed, outlasted)
	require.Greater(t, paused, 10*seeds)
	require.Greater(t, resumed, seeds)
	require.Greater(t, outlasted, 10*seeds)
}

type decisionWorld struct {
	t        *testing.T
	r        *rand.Rand
	server   *Server
	base     time.Time // the clocks started here
	now      modelInstant
	link     modelLink
	upstream string
	models   []*decisionModel

	mu       sync.Mutex // guards the fields below against the upstream's goroutine
	serial   int        // makes every address unique, so an answer names its origin
	resolved []string

	reuses, asks, overtaken, readmitted, forwarded int
	paused, resumed, outlasted                     int

	dropped int // queries in a row that the host lost on the way upstream
}

const modelUpstreamTTL = 45

func newDecisionWorld(t *testing.T, seed uint64) *decisionWorld {
	server, _, first := newProxyFixture(t)
	w := &decisionWorld{t: t, r: rand.New(rand.NewPCG(seed, 1)), server: server, base: time.Now()}
	server.now = func() time.Time { return addToWallClock(w.base.Add(w.now.mono), w.now.wall-w.now.mono) }
	w.link.rtt = pick(w.r, time.Millisecond, 30*time.Millisecond, 300*time.Millisecond)
	w.link.loss = pick(w.r, 0, 0.05)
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
	m := &decisionModel{proxyAttachment: a, grants: map[string]*modelGrant{}, open: map[string]time.Duration{}, mode: apiv1.DnsMode_DNS_MODE_PROXY}
	a.silent = true // the link answers probes
	a.decide = func(domain, queryType string) (DnsProxyDecision, error) {
		grant := &modelGrant{asked: w.now, change: m.change, decision: w.decision()}
		if w.link.state == linkSilent || w.link.state == linkClosed {
			return grant.decision, errors.New("control plane unreachable")
		}
		if w.link.state == linkOpened {
			grant.decision.LifetimeSeconds = 0 // there is no SyncAck yet
		}
		w.advance(w.roundTrip())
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
		OutageSeconds:   pick[uint32](w.r, 0, 0, 0, 3, 40, 120, 100_000),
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

// roundTrip is how long the control plane takes to answer a message sent now.
func (w *decisionWorld) roundTrip() time.Duration {
	delay := max(0, w.link.paused-w.now.mono) + w.link.rtt
	for resend := time.Second; w.r.Float64() < 2*w.link.loss; resend *= 2 {
		delay += resend
	}
	return delay
}

// advance runs the daemon's probe ticks and delivers the answers in between.
func (w *decisionWorld) advance(d time.Duration) {
	for end := w.now.mono + d; ; {
		next := min(end, w.now.mono.Truncate(time.Second)+time.Second)
		arrives := len(w.link.answers) != 0 && w.link.state != linkSilent && w.link.answers[0].arrives <= next
		if arrives {
			next = max(w.now.mono, w.link.answers[0].arrives)
		}
		w.now.wall += next - w.now.mono
		w.now.mono = next
		if arrives {
			answer := w.link.answers[0]
			w.link.answers = w.link.answers[1:]
			w.server.dnsDecisions.confirm(answer.id)
			if w.link.asking != nil && w.link.asking.id == answer.id {
				w.link.confirmed, w.link.asking = &answer.sent, nil
			}
		} else if next%time.Second == 0 && w.link.state != linkClosed {
			w.probe()
		}
		if !arrives && next == end {
			return
		}
	}
}

func (w *decisionWorld) probe() {
	reusable := slices.ContainsFunc(w.models, func(m *decisionModel) bool {
		return slices.ContainsFunc(slices.Collect(maps.Values(m.grants)), func(grant *modelGrant) bool { return m.live(grant, w.now) })
	})
	waiting := w.link.asking != nil && w.now.since(w.link.asking.sent) < 10*time.Second
	id, due := w.server.dnsDecisions.nextProbe(w.server.now())
	if waiting {
		require.False(w.t, due, "one probe at a time")
	} else if reusable {
		require.True(w.t, due, "a reusable decision needs a probe")
	}
	if !due {
		return
	}
	answer := modelAnswer{id: id, sent: w.now, arrives: w.now.mono + w.roundTrip()}
	w.link.asking = &answer
	if w.link.state == linkHung || w.link.state == linkOpened {
		return
	}
	if last := len(w.link.answers) - 1; last >= 0 {
		answer.arrives = max(answer.arrives, w.link.answers[last].arrives)
	}
	w.link.answers = append(w.link.answers, answer)
}

// changeLink breaks a working link, and repairs or replaces a broken one.
func (w *decisionWorld) changeLink() {
	switch state := w.link.state; {
	case state == linkWorks:
		w.link.state = pick(w.r, linkSilent, linkHung, linkClosed)
		w.link.lost = w.now
		if w.link.state == linkClosed {
			w.link.answers = nil
		}
	case state == linkSilent && w.r.IntN(3) != 0:
		w.endSilence()
	case state == linkClosed && w.r.IntN(2) == 0:
		w.link.state = linkOpened
	case state != linkClosed && w.r.IntN(2) == 0:
		w.link.state, w.link.answers = linkClosed, nil
	default:
		w.newStream()
	}
}

// silence looks one name up before, during and after a stretch without contact.
func (w *decisionWorld) silence(m *decisionModel) {
	if w.link.state != linkWorks {
		w.changeLink()
		return
	}
	name := pick(w.r, "a.example.", "b.example.", "c.b.example.")
	w.lookup(m, name, dns.TypeA)
	w.link.state, w.link.lost = linkSilent, w.now
	for range 1 + w.r.IntN(4) {
		w.advance(pick(w.r, 2*time.Second, 5*time.Second, 9*time.Second, 35*time.Second))
		w.lookup(m, name, dns.TypeA)
	}
	if w.r.IntN(4) == 0 {
		return
	}
	w.endSilence()
	w.advance(pick(w.r, w.link.rtt, 5*time.Second))
	w.lookup(m, name, dns.TypeA)
}

// readmit evicts every address late in a decision's life and looks its name up
// again. An address that reuse admits anew must still close on time.
func (w *decisionWorld) readmit(m *decisionModel) {
	name := pick(w.r, "a.example.", "b.example.", "c.b.example.")
	w.lookup(m, name, dns.TypeA)
	w.advance(pick(w.r, 9*time.Second, 35*time.Second, 50*time.Second))
	w.sweep()
	for ip := range m.open {
		evictDNSAddress(w.t, m.proxyAttachment, ip)
		delete(m.open, ip)
	}
	w.lookup(m, name, dns.TypeA)
	for range 5 {
		w.sweep()
		w.advance(pick(w.r, time.Second, 5*time.Second, 9*time.Second))
	}
}

// endSilence delivers what the network held back.
func (w *decisionWorld) endSilence() {
	w.link.state = linkWorks
	for i := range w.link.answers {
		w.link.answers[i].arrives = max(w.link.answers[i].arrives, w.now.mono+w.link.rtt)
	}
}

func (w *decisionWorld) newStream() {
	w.server.revokeAllDNSDecisions()
	for _, m := range w.models {
		m.change++
	}
	w.link.state, w.link.answers, w.link.asking, w.link.confirmed = linkWorks, nil, nil, nil
}

// inTouch reports whether the control plane stood by grant recently enough.
func (w *decisionWorld) inTouch(grant *modelGrant) bool {
	return w.now.since(grant.asked) < grant.outage() ||
		w.link.confirmed != nil && w.now.since(*w.link.confirmed) < grant.outage()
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
	case 11:
		w.silence(m)
	case 12:
		w.readmit(m)
	default:
		w.lookup(m, pick(w.r, "a.example.", "b.example.", "c.b.example."), pick(w.r, dns.TypeA, dns.TypeTXT))
	}
	w.sweep()
}

// sweep runs the janitor and compares the open addresses with the model's.
func (w *decisionWorld) sweep() {
	w.server.sweepExpiredTTLs(w.server.now())
	for _, m := range w.models {
		var want []string
		for ip, until := range m.open {
			if until > w.now.mono {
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
	started, edits, before := w.now, m.edits, m.asked.Load()
	previous := m.grants[key]
	inProxy := m.mode == apiv1.DnsMode_DNS_MODE_PROXY
	if inProxy && !m.live(previous, w.now) {
		// Once a lookup finds a lifetime over, a clock that steps back cannot
		// revive it.
		delete(m.grants, key)
		previous = nil
	}
	mayReuse := inProxy && m.live(previous, w.now) && w.inTouch(previous)
	if inProxy && m.live(previous, w.now) {
		previous.paused = previous.paused || !mayReuse
		switch {
		case !mayReuse:
			w.paused++
		case previous.paused:
			w.resumed++
		case w.link.state != linkWorks:
			w.outlasted++
		}
		if mayReuse && w.link.state != linkWorks && previous.asked.mono <= w.link.lost.mono {
			// Whatever the probes did, the loss of the stream bounds reuse. The
			// wall clock may have stepped since, so measure without it.
			require.Less(w.t, w.now.mono-w.link.lost.mono, previous.outage())
		}
	}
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
	require.Equal(w.t, mayReuse, !asked, "%s %s: grant %+v, change %d, now %+v, link %+v", m.id, key, previous, m.change, started, w.link)

	grant := m.grants[key]
	if asked {
		w.asks++
		if grant == previous { // the control plane failed
			require.Equal(w.t, dns.RcodeServerFailure, resp.Rcode)
			return
		}
		if m.edits != edits { // a DNS policy change rejects answers in flight
			require.Equal(w.t, dns.RcodeServerFailure, resp.Rcode)
			return
		}
	} else {
		w.reuses++
	}
	now, decision := w.now, grant.decision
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
		m.keepOpen(resolved[0], now.mono+time.Minute) // the TTL floor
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
	spent, ttl := now.since(grant.asked), modelRemainingTTL(grant, now)
	if asked {
		spent, ttl = 0, int64(modelTTL(decision)/time.Second)
	}
	for i, ip := range decision.IPs {
		require.EqualValues(w.t, ttl, resp.Answer[i].Header().Ttl)
		if _, open := m.open[ip]; !asked && !open {
			w.readmitted++
		}
		// A reused answer's TTL counts down in whole seconds.
		if left := max(time.Duration(ttl)*time.Second, time.Minute-spent); left > 0 {
			m.keepOpen(ip, now.mono+left)
		}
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
		m.editDNS()
	}
	switch w.r.IntN(22) {
	case 0, 1, 2, 3, 4:
		w.advance(pick(w.r, 300*time.Millisecond, time.Second, 9*time.Second, 59*time.Second, 61*time.Second, 200*time.Second))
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
		m.editDNS()
	case 12:
		w.newStream()
	case 13: // the wall clock is set, or the host was suspended
		w.now.wall += pick(w.r, -8*time.Hour, -5*time.Second, 5*time.Second, 40*time.Second, 8*time.Hour)
	case 14, 15, 16:
		w.changeLink()
	case 17:
		w.link.paused = w.now.mono + 3*time.Second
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
	m.editDNS()
}
