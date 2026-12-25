package daemon

import (
	"context"
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// startHashedUpstream answers every name with two addresses that depend only on
// the question. Names share addresses.
func startHashedUpstream(t testing.TB) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		question := req.Question[0]
		hash := fnv.New32a()
		_, _ = hash.Write([]byte(question.Name))
		for i := range uint32(2) {
			host := byte(1 + (hash.Sum32()>>8+i*3)%6)
			header := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: 60 + 60*i}
			switch question.Qtype {
			case dns.TypeA:
				resp.Answer = append(resp.Answer, &dns.A{Hdr: header, A: net.IPv4(192, 0, 2, host)})
			case dns.TypeAAAA:
				resp.Answer = append(resp.Answer, &dns.AAAA{Hdr: header, AAAA: net.IP{0x20, 1, 0xd, 0xb8, 15: host}})
			}
		}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}

type dnsHistory struct {
	trace                               []string
	allowed, blocked, failed, evictions uint64
	outdated                            int // late answers whose address had left the filter
}

// runDNSHistory runs one random history of queries, rule changes, and TTL
// sweeps, and records what the filter, the clients, and the counters saw. With
// stall set, some clients take their answers only after later operations.
func runDNSHistory(t *testing.T, seed uint64, upstream string, limit time.Duration, stall bool) dnsHistory {
	t.Helper()
	daemon, _, id, ff, s := newTestServerWithAttachment(t)
	clock := newFakeClock()
	daemon.now = clock.Now
	s.leaseWriteLimit = limit
	s.limitCeilings = dnsAdmissionLimits{3, 3, 3, 32, 64}
	s.limits = s.limitCeilings
	s.proxyFunc = func(_ context.Context, domain, _ string) (DnsProxyDecision, error) {
		return DnsProxyDecision{Allow: domain != "d3.example.", AddToFilter: domain != "d4.example."}, nil
	}

	rng := rand.New(rand.NewPCG(seed, 0))
	var history dnsHistory
	type client struct {
		writer     *blockingDNSWriter
		take, done chan struct{}
	}
	var clients, waiting []client
	deliver := func(i int) {
		c := waiting[i]
		exact, _ := ff.dnsSnapshot()
		for _, record := range c.writer.msg.Answer {
			if a, ok := record.(*dns.A); ok && s.mode != apiv1.DnsMode_DNS_MODE_DISABLED && !slices.Contains(exact, a.A.String()) {
				history.outdated++
				break
			}
		}
		close(c.take)
		<-c.done
		waiting = slices.Delete(waiting, i, i+1)
	}
	domain := func() string { return fmt.Sprintf("d%d.example", rng.IntN(6)) }
	entries := func() (list []*apiv1.DomainEntry, names []string) {
		for _, i := range rng.Perm(6)[:rng.IntN(4)] {
			names = append(names, fmt.Sprintf("d%d.example", i))
			list = append(list, &apiv1.DomainEntry{Domain: names[len(names)-1]})
		}
		return list, names
	}
	cidr := func() *net.IPNet {
		return &net.IPNet{IP: net.IPv4(192, 0, 2, byte(1+rng.IntN(6))).To4(), Mask: net.CIDRMask(32, 32)}
	}
	modes := []apiv1.DnsMode{apiv1.DnsMode_DNS_MODE_ALLOWLIST, apiv1.DnsMode_DNS_MODE_ALLOWLIST,
		apiv1.DnsMode_DNS_MODE_DENYLIST, apiv1.DnsMode_DNS_MODE_PROXY, apiv1.DnsMode_DNS_MODE_DISABLED}

	for step := range 80 {
		var op string
		var err error
		switch kind := rng.IntN(20); {
		case step == 0 || kind == 0:
			mode := modes[rng.IntN(len(modes))]
			allow, allowNames := entries()
			deny, denyNames := entries()
			op = fmt.Sprint("replace ", mode, allowNames, denyNames)
			err = daemon.ReplaceDNSRules(id, mode, allow, deny, []string{upstream})
		case kind < 9:
			name, qtype, late := domain(), []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeTXT}[rng.IntN(3)], rng.IntN(2) == 0
			op = fmt.Sprint("query ", name, dns.TypeToString[qtype])
			c := client{take: make(chan struct{}), done: make(chan struct{})}
			c.writer = &blockingDNSWriter{entered: make(chan struct{}), release: c.take}
			clients, waiting = append(clients, c), append(waiting, c)
			req := dnsQuery(name, qtype)
			req.Id = uint16(step)
			go func() {
				defer close(c.done)
				s.handleDNS(c.writer, req)
			}()
			<-c.writer.entered
			if !stall || !late {
				deliver(len(waiting) - 1)
			}
		case kind < 12:
			op = "deliver"
			if pick := rng.IntN(1 << 16); len(waiting) != 0 {
				deliver(pick % len(waiting))
			}
		case kind == 12:
			name := domain()
			op, err = "allow "+name, daemon.AllowDomain(id, name, false)
		case kind == 13:
			name := domain()
			op, err = "deny "+name, daemon.DenyDomain(id, name, false)
		case kind == 14:
			name := domain()
			op, err = "remove "+name, daemon.RemoveDomain(id, name)
		case kind == 15:
			prefix, ttl := cidr(), time.Duration(rng.IntN(3))*time.Minute
			op, err = fmt.Sprint("allow ", prefix, ttl), daemon.AllowCIDR(id, prefix, ttl)
		case kind == 16:
			prefix := cidr()
			op, err = fmt.Sprint("remove ", prefix), daemon.RemoveCIDRRule(id, prefix, apiv1.RuleList_RULE_LIST_UNSPECIFIED)
		case kind == 17:
			mode := modes[rng.IntN(len(modes))]
			op, err = fmt.Sprint("mode ", mode), daemon.SetDnsMode(id, mode)
		default:
			op = "sweep"
			clock.Advance(time.Duration(rng.IntN(90)) * time.Second)
			daemon.sweepExpiredTTLs(clock.Now())
		}
		require.NoError(t, err, op)
		history.evictions = daemon.GetAttachmentStats()[0].DnsLruEvictions
		ff.mu.Lock()
		// One sweep or replacement removes several entries in map order.
		exact, rules := slices.Sorted(slices.Values(ff.dnsAllowed)), slices.Sorted(slices.Values(ff.events))
		history.trace = append(history.trace, fmt.Sprintf("%d %s: exact %v adds %d removes %d replaces %d; rules %v; evictions %d",
			step, op, exact, ff.dnsAddCalls, ff.dnsRemoveCalls, ff.dnsReplaceCalls, rules, history.evictions))
		ff.mu.Unlock()
	}
	for len(waiting) != 0 {
		deliver(0)
	}
	for _, c := range clients {
		history.trace = append(history.trace, c.writer.msg.String())
	}
	history.allowed, history.blocked, history.failed = s.Stats()
	history.trace = append(history.trace, fmt.Sprint(len(clients), history.allowed, history.blocked, history.failed))
	return history
}

// A client that takes its answer late must leave every rule change, eviction,
// and sweep with the result it has when the client takes the answer at once.
// The late answer itself changes nothing in the filter, so an address removed in
// the meantime stays removed.
func TestDNSLateAnswersMatchPromptAnswers(t *testing.T) {
	upstream := startHashedUpstream(t)
	var allowed, blocked, failed, evictions uint64
	var outdated int
	for seed := range uint64(25) {
		// An hour's limit keeps the lease through every write.
		prompt := runDNSHistory(t, seed, upstream, time.Hour, false)
		allowed, blocked, failed = allowed+prompt.allowed, blocked+prompt.blocked, failed+prompt.failed
		evictions += prompt.evictions
		for _, limit := range []time.Duration{0, dnsLeaseWriteLimit} {
			for _, stall := range []bool{false, true} {
				late := runDNSHistory(t, seed, upstream, limit, stall)
				for i := range prompt.trace {
					require.Equal(t, prompt.trace[i], late.trace[i], "seed %d, limit %s, stalled clients %t", seed, limit, stall)
				}
				outdated += late.outdated
			}
		}
	}
	require.NotContains(t, []uint64{allowed, blocked, failed, evictions, uint64(outdated)}, uint64(0), "the histories must cover every case")
	t.Logf("allowed %d, blocked %d, failed %d, evictions %d, late answers with a removed address %d", allowed, blocked, failed, evictions, outdated)
}

// A policy change must turn away an answer that is still in flight, also while
// another answer is late. The refusal must not hold the policy lease either.
func TestDNSInFlightAnswerRevalidatesWhileAnotherIsLate(t *testing.T) {
	for _, allowed := range []bool{true, false} {
		t.Run(fmt.Sprintf("allow_%t", allowed), func(t *testing.T) {
			asked, decide := make(chan struct{}), make(chan struct{})
			sink := &recordingSink{}
			s := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), sink,
				func(context.Context, string, string) (DnsProxyDecision, error) {
					close(asked)
					<-decide
					return DnsProxyDecision{Allow: allowed, AddToFilter: allowed, IPs: []string{"192.0.2.44"}}, nil
				})
			require.NoError(t, s.SetMode(apiv1.DnsMode_DNS_MODE_PROXY))
			s.lateWrites.Store(1)
			take, done := make(chan struct{}), make(chan struct{})
			writer := &blockingDNSWriter{entered: make(chan struct{}), release: take}
			go func() {
				defer close(done)
				s.handleDNS(writer, dnsQuery("race.example", dns.TypeA))
			}()
			<-asked
			require.NoError(t, s.ReplaceRules(apiv1.DnsMode_DNS_MODE_DISABLED, nil, nil))
			close(decide)
			<-writer.entered
			require.True(t, s.mu.TryLock(), "a refusal must not hold the policy lease while another answer is late")
			s.mu.Unlock()
			close(take)
			<-done
			require.Equal(t, dns.RcodeServerFailure, writer.msg.Rcode)
			require.Zero(t, sink.calls())
		})
	}
}

// Admissions run one at a time. Many stalled answers must not each hold a
// waiting rule change up for the full lease write limit.
func TestDNSStalledAnswersShareOneLeaseWriteLimit(t *testing.T) {
	daemon, _, id, _, s := newTestServerWithAttachment(t)
	require.NoError(t, daemon.ReplaceDNSRules(id, apiv1.DnsMode_DNS_MODE_ALLOWLIST,
		[]*apiv1.DomainEntry{{Domain: "example.com"}}, nil, []string{startTestUpstream(t)}))
	require.Equal(t, time.Millisecond, s.leaseWriteLimit, "the README states this limit")
	s.leaseWriteLimit = 100 * time.Millisecond

	release := make(chan struct{})
	writers := make([]*blockingDNSWriter, 60)
	var handlers sync.WaitGroup
	start := time.Now()
	for i := range writers {
		writers[i] = &blockingDNSWriter{entered: make(chan struct{}), release: release}
		handlers.Go(func() { s.handleDNS(writers[i], dnsQuery("example.com", dns.TypeA)) })
	}
	for _, writer := range writers {
		<-writer.entered
	}
	require.NoError(t, daemon.DenyDomain(id, "other.example", false))
	require.Less(t, time.Since(start), time.Duration(len(writers))*s.leaseWriteLimit/2)
	close(release)
	handlers.Wait()
	require.Zero(t, s.lateWrites.Load())
}

type countingCloseConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *countingCloseConn) Close() error {
	c.closes.Add(1)
	return nil
}

type singleConnListener struct {
	net.Listener
	conn net.Conn
}

func (l singleConnListener) Accept() (net.Conn, error) { return l.conn, nil }

func TestDNSStopClosesOnlyOpenConnections(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	open, closed := &countingCloseConn{}, &countingCloseConn{}
	for _, conn := range []*countingCloseConn{open, closed} {
		listener := &dnsWriteDeadlineListener{Listener: singleConnListener{conn: conn}, stopping: ctx, timeout: time.Second}
		accepted, err := listener.Accept()
		require.NoError(t, err)
		if conn == closed {
			require.NoError(t, accepted.Close())
		}
	}
	stop()
	require.Eventually(t, func() bool { return open.closes.Load() == 1 }, 5*time.Second, time.Millisecond)
	time.Sleep(dnsStopGrace / 5)
	require.Equal(t, int32(1), closed.closes.Load(), "a closed connection must not stay registered until Stop")
}
