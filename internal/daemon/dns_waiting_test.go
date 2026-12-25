package daemon

import (
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/danthegoodman1/netfence/internal/config"
	apiv1 "github.com/danthegoodman1/netfence/v1"
	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// slotServer drives handleDNS without sockets, in virtual time. Each query holds
// its slot until the test finishes it, and then gets REFUSED.
type slotServer struct {
	*DNSServer
	mu        sync.Mutex
	started   []string // query names in the order they took a slot
	deadlines []time.Time
	finish    map[string]chan struct{}
}

type slotQuery struct {
	captureDNSWriter
	closed atomic.Bool
}

func (q *slotQuery) Close() error { q.closed.Store(true); return nil }

func newSlotServer(t *testing.T, active, waiting int, global dnsResources) *slotServer {
	s := &slotServer{finish: map[string]chan struct{}{}}
	s.DNSServer = NewDNSServer("slots", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), nil,
		func(ctx context.Context, name, _ string) (DnsProxyDecision, error) {
			name = strings.TrimSuffix(name, ".")
			deadline, _ := ctx.Deadline()
			s.mu.Lock()
			s.started, s.deadlines = append(s.started, name), append(s.deadlines, deadline)
			finish := make(chan struct{})
			s.finish[name] = finish
			s.mu.Unlock()
			select {
			case <-finish:
				return DnsProxyDecision{Allow: false}, nil
			case <-ctx.Done():
				return DnsProxyDecision{}, ctx.Err()
			}
		})
	if global.turnQueue != nil {
		s.globalResources = global
	}
	s.resources.queries = make(chan struct{}, active)
	s.resources.waiting = make(chan struct{}, waiting)
	s.mode = apiv1.DnsMode_DNS_MODE_PROXY
	s.queryCtx, s.cancelQueries = context.WithCancel(context.Background())
	t.Cleanup(s.cancelQueries)
	return s
}

func (s *slotServer) query(name string) *slotQuery {
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(name), dns.TypeA)
	return s.send(req)
}

func (s *slotServer) send(req *dns.Msg) *slotQuery {
	q := &slotQuery{}
	go s.handleDNS(q, req)
	synctest.Wait()
	return q
}

func (s *slotServer) complete(name string) {
	close(s.finish[name])
	synctest.Wait()
}

func requireRefused(t *testing.T, queries ...*slotQuery) {
	t.Helper()
	for _, q := range queries {
		require.NotNil(t, q.msg)
		require.Equal(t, dns.RcodeRefused, q.msg.Rcode)
	}
}

func TestDNSBurstWaitsForActiveSlotsWithinBounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSlotServer(t, 2, 4, dnsResources{})
		arrived := time.Now()
		var queries []*slotQuery
		for i := range 6 {
			queries = append(queries, s.query(fmt.Sprint("q", i)))
		}
		require.Len(t, s.started, 2)
		require.Len(t, s.resources.waiting, 4)
		require.Zero(t, s.queriesErrors.Load())

		rejected := s.query("excess")
		require.True(t, rejected.closed.Load())
		require.Nil(t, rejected.msg)
		require.Equal(t, uint64(1), s.queriesErrors.Load())

		for len(s.finish) != 0 {
			time.Sleep(20 * time.Millisecond)
			batch := slices.Collect(maps.Values(s.finish))
			clear(s.finish)
			for _, finish := range batch {
				close(finish)
			}
			synctest.Wait()
			require.LessOrEqual(t, len(s.resources.queries), 2)
		}
		requireRefused(t, queries...)
		require.Len(t, s.started, 6)
		for _, deadline := range s.deadlines {
			require.Equal(t, arrived.Add(s.queryTimeout), deadline, "the query deadline includes the wait")
		}
		require.Empty(t, s.resources.queries)
		require.Empty(t, s.resources.waiting)
	})
}

func TestDNSFreedSlotGoesToNewestWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSlotServer(t, 1, 8, dnsResources{})
		for _, name := range []string{"active", "first", "second", "third"} {
			s.query(name)
			time.Sleep(time.Millisecond)
		}
		for _, name := range []string{"active", "third", "second", "first"} {
			s.complete(name)
		}
		require.Equal(t, []string{"active", "third", "second", "first"}, s.started)
	})
}

func TestDNSWaitExpiresWithoutResponse(t *testing.T) {
	for queryTimeout, wait := range map[time.Duration]time.Duration{
		5 * time.Second:        dnsMaxQueryWait,
		200 * time.Millisecond: 100 * time.Millisecond,
	} {
		synctest.Test(t, func(t *testing.T) {
			s := newSlotServer(t, 1, 1, dnsResources{})
			s.queryTimeout = time.Hour
			s.query("active")
			s.queryTimeout = queryTimeout
			waiter := s.query("waiter")
			time.Sleep(wait - time.Millisecond)
			synctest.Wait()
			require.False(t, waiter.closed.Load())
			time.Sleep(time.Millisecond)
			synctest.Wait()
			require.True(t, waiter.closed.Load())
			require.Nil(t, waiter.msg)
			require.Equal(t, uint64(1), s.queriesErrors.Load())
			require.Empty(t, s.resources.waiting)
			s.complete("active")
			require.Equal(t, []string{"active"}, s.started)
		})
	}
}

func TestDNSExpiredWaitClosesRoomUntilOverloadEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSlotServer(t, 1, 8, dnsResources{})
		s.queryTimeout = time.Hour
		s.query("active")
		s.query("expires")
		time.Sleep(dnsMaxQueryWait)
		synctest.Wait()
		for range 10 {
			require.True(t, s.query("overload").closed.Load())
			time.Sleep(dnsMaxQueryWait - time.Millisecond)
		}
		require.Empty(t, s.resources.waiting)
		time.Sleep(time.Millisecond)
		require.False(t, s.query("burst").closed.Load(), "the room reopens once it has turned nobody away for a while")
	})
}

func TestDNSSlowQueryClosesRoomWhileSlotsAreTaken(t *testing.T) {
	const slow = dnsMaxQueryWait + 100*time.Millisecond
	synctest.Test(t, func(t *testing.T) {
		s := newSlotServer(t, 2, 8, dnsResources{})
		s.queryTimeout = time.Hour
		s.query("lone-slow")
		time.Sleep(slow)
		s.complete("lone-slow")
		s.query("a")
		s.query("b")
		require.False(t, s.query("burst").closed.Load(), "a slow query with a free slot beside it leaves the room open")
		s.complete("a")

		time.Sleep(slow)
		s.query("late")
		s.complete("b")
		require.NotContains(t, s.started, "late", "the slot of a slow query goes to the next arrival")
		s.query("next")
		require.Contains(t, s.started, "next")
		require.True(t, s.query("closed").closed.Load())
		s.complete("next")
		require.Contains(t, s.started, "late", "earlier waiters keep their place")
		time.Sleep(dnsMaxQueryWait)
		require.False(t, s.query("reopened").closed.Load())
	})
}

func TestDNSPastSlowQueriesLeaveRoomOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSlotServer(t, 1, 8, dnsResources{})
		for i := range 20 {
			s.query(fmt.Sprint("slow", i))
			time.Sleep(3 * time.Second)
			s.complete(fmt.Sprint("slow", i))
		}
		time.Sleep(dnsMaxQueryWait)
		s.query("active")
		waiter := s.query("waiter")
		s.complete("active")
		s.complete("waiter")
		requireRefused(t, waiter)
	})
}

func TestDNSWaitingRoomIsolatesAttachments(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		global := newGlobalDNSResources(config.DNSConfig{MaxGlobalQueries: 4, MaxGlobalWaitingQueries: 4})
		busy, calm := newSlotServer(t, 1, 2, *global), newSlotServer(t, 1, 2, *global)
		for i := range 10 {
			busy.query(fmt.Sprint("busy", i))
		}
		require.Len(t, busy.resources.waiting, 2)
		require.Equal(t, uint64(7), busy.queriesErrors.Load())

		calm.query("active")
		waiter := calm.query("waiter")
		calm.complete("active")
		calm.complete("waiter")
		requireRefused(t, waiter)
		require.Zero(t, calm.queriesErrors.Load())
	})
}

func TestDNSWaitersLeaveExhaustedDaemonSlotsToOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		global := newGlobalDNSResources(config.DNSConfig{MaxGlobalQueries: 2})
		busy, other, late := newSlotServer(t, 1, 4, *global), newSlotServer(t, 1, 4, *global), newSlotServer(t, 1, 4, *global)
		busy.query("active")
		busy.query("waiter")
		other.query("active")
		require.True(t, late.query("before").closed.Load(), "an exhausted daemon limit rejects at once")

		busy.complete("active")
		require.Equal(t, []string{"active"}, busy.started, "the waiter leaves the shared slot free")
		require.False(t, late.query("after").closed.Load())
		require.Equal(t, []string{"after"}, late.started)
	})
}

// A waiter that left its slot to other attachments gets one when any attachment's
// query frees enough of the daemon-wide limit.
func TestDNSWaiterResumesWhenHeadroomReturns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		global := newGlobalDNSResources(config.DNSConfig{MaxGlobalQueries: 8})
		busy, crowd := newSlotServer(t, 2, 4, *global), newSlotServer(t, 6, 4, *global)
		for _, name := range []string{"slow", "x", "y"} {
			crowd.query(name)
		}
		time.Sleep(dnsMaxQueryWait + time.Millisecond)
		var waiters []*slotQuery
		for _, name := range []string{"a", "b", "c", "d", "e"} {
			waiters = append(waiters, busy.query(name))
		}
		for _, name := range []string{"1", "2", "3"} {
			crowd.query(name)
		}
		busy.complete("a")
		busy.complete("b")
		require.Len(t, busy.started, 2)
		crowd.complete("slow")
		require.Equal(t, []string{"a", "b", "e"}, busy.started, "a waiter leaves two of eight slots free")
		crowd.complete("1")
		require.Equal(t, []string{"a", "b", "e", "d"}, busy.started)
		crowd.complete("2")
		require.Len(t, busy.started, 4, "both slots are taken")
		busy.complete("e")
		busy.complete("d")
		busy.complete("c")
		requireRefused(t, waiters...)
		for _, name := range []string{"3", "x", "y"} {
			crowd.complete(name)
		}
		require.Empty(t, global.queries)
		require.Empty(t, global.waiting)
		require.Zero(t, global.turnQueue.attachments.Len())
	})
}

func TestDNSAttachmentsTakeTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		global := newGlobalDNSResources(config.DNSConfig{MaxGlobalQueries: 16})
		a, b, crowd := newSlotServer(t, 2, 4, *global), newSlotServer(t, 2, 4, *global), newSlotServer(t, 12, 4, *global)
		for _, s := range []*slotServer{a, b} {
			for i := range 4 {
				s.query(fmt.Sprint(i))
			}
		}
		for i := range 12 {
			crowd.query(fmt.Sprint(i))
		}
		for _, s := range []*slotServer{a, b} {
			s.complete("0")
			s.complete("1")
		}
		var turns [][2]int
		for i := range 4 {
			crowd.complete(fmt.Sprint(i))
			turns = append(turns, [2]int{len(a.started) - 2, len(b.started) - 2})
		}
		require.Equal(t, [][2]int{{1, 0}, {1, 1}, {2, 1}, {2, 2}}, turns)
	})
}

// A waiter that gets its turn while its attachment stops passes the slot on.
func TestDNSStoppingWaiterPassesTurnOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		global := newGlobalDNSResources(config.DNSConfig{MaxGlobalQueries: 4})
		stopping, other := newSlotServer(t, 1, 1, *global), newSlotServer(t, 1, 1, *global)
		stopping.query("active")
		stopping.query("waiter")
		require.True(t, acquireDNSSlots(other.resources.queries, global.queries))
		other.query("waiter")
		global.queries <- struct{}{}
		global.queries <- struct{}{}
		stopping.complete("active")

		global.turnQueue.mu.Lock()
		stopping.cancelQueries()
		other.freeSlotLocked()
		require.Empty(t, stopping.resources.waiting, "the stopping waiter has the turn")
		global.turnQueue.mu.Unlock()
		synctest.Wait()
		require.Equal(t, []string{"active"}, stopping.started)
		require.Equal(t, []string{"waiter"}, other.started)
	})
}

func TestDNSWaitingQueryUsesPolicyAtAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSlotServer(t, 1, 1, dnsResources{})
		s.query("active")
		waiter := s.query("waiter")
		require.NoError(t, s.SetMode(apiv1.DnsMode_DNS_MODE_ALLOWLIST))
		s.complete("active")
		requireRefused(t, waiter)
		require.Equal(t, []string{"active"}, s.started, "the waiter follows the allowlist installed while it waited")
	})
}

func TestDNSOnlyPlainQueriesWait(t *testing.T) {
	record := &dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(192, 0, 2, 1)}
	for name, tc := range map[string]struct {
		change func(*dns.Msg)
		waits  bool
	}{
		"question":            {func(*dns.Msg) {}, true},
		"EDNS":                {func(m *dns.Msg) { m.SetEdns0(1232, true) }, true},
		"no question":         {func(m *dns.Msg) { m.Question = nil }, false},
		"two questions":       {func(m *dns.Msg) { m.Question = append(m.Question, m.Question[0]) }, false},
		"answer":              {func(m *dns.Msg) { m.Answer = []dns.RR{record} }, false},
		"authority":           {func(m *dns.Msg) { m.Ns = []dns.RR{record} }, false},
		"additional":          {func(m *dns.Msg) { m.Extra = []dns.RR{record} }, false},
		"EDNS and additional": {func(m *dns.Msg) { m.SetEdns0(1232, true); m.Extra = append(m.Extra, record) }, false},
		"many EDNS options": {func(m *dns.Msg) {
			m.SetEdns0(1232, true)
			m.IsEdns0().Option = make([]dns.EDNS0, dnsMaxWaitingOptions+1)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newSlotServer(t, 1, 1, dnsResources{})
				s.query("active")
				req := new(dns.Msg)
				req.SetQuestion("example.com.", dns.TypeA)
				tc.change(req)
				require.Equal(t, tc.waits, !s.send(req).closed.Load())
				s.complete("active")
			})
		})
	}
}

// The largest query that may wait has a 255-byte name of escaped bytes and a
// full set of EDNS options.
func TestDNSFullWaitingRoomMemory(t *testing.T) {
	const maxBytesPerWaiter = 12 << 10
	m := new(dns.Msg)
	m.SetQuestion(strings.Repeat(strings.Repeat("\\001", 61)+".", 4), dns.TypeA)
	m.SetEdns0(1232, false)
	for range dnsMaxWaitingOptions {
		m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: dns.EDNS0LOCALSTART, Data: make([]byte, 20)})
	}
	wire, err := m.Pack()
	require.NoError(t, err)
	require.LessOrEqual(t, len(wire), dns.MinMsgSize)

	synctest.Test(t, func(t *testing.T) {
		s := newSlotServer(t, 1, defaultMaxWaitingQueries, dnsResources{})
		s.query("active")
		used := func() uint64 {
			runtime.GC()
			var stats runtime.MemStats
			runtime.ReadMemStats(&stats)
			return stats.HeapAlloc + stats.StackInuse
		}
		before := used()
		for i := range defaultMaxWaitingQueries {
			req := new(dns.Msg)
			binary.BigEndian.PutUint16(wire, uint16(i))
			require.NoError(t, req.Unpack(wire))
			go s.handleDNS(&slotQuery{}, req)
		}
		synctest.Wait()
		require.Len(t, s.resources.waiting, defaultMaxWaitingQueries)
		perWaiter := int64(used()-before) / defaultMaxWaitingQueries
		t.Logf("a waiting query holds %d bytes", perWaiter)
		require.Less(t, perWaiter, int64(maxBytesPerWaiter))
		time.Sleep(dnsMaxQueryWait)
		synctest.Wait()
		require.Empty(t, s.resources.waiting)
		s.complete("active")
	})
}

// Waiting prolongs a burst, yet neighbours whose queries arrive in the meantime
// must find active slots, as they do without waiting.
func TestDNSWaitingLeavesSlotsForNeighbours(t *testing.T) {
	const rtt, neighbourQueries = 20 * time.Millisecond, 128
	for name, tc := range map[string]struct {
		holding, bursting, burst, neighbours int
	}{
		"30 attachments hold every slot and one bursts": {holding: 30, bursting: 1, burst: 512, neighbours: 2},
		"31 attachments burst":                          {bursting: 31, burst: 256, neighbours: 3},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				global := newGlobalDNSResources(config.DNSConfig{})
				var answered atomic.Int64
				start := func(attachments, queries int, hold time.Duration, answered *atomic.Int64) {
					for range attachments {
						s := NewDNSServer("load", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), nil,
							func(context.Context, string, string) (DnsProxyDecision, error) {
								time.Sleep(hold)
								return DnsProxyDecision{Allow: false}, nil
							})
						s.mode = apiv1.DnsMode_DNS_MODE_PROXY
						s.globalResources = *global
						for range queries {
							go func() {
								req := new(dns.Msg)
								req.SetQuestion("example.com.", dns.TypeA)
								w := &dnsLoadWriter{answered: make(chan struct{})}
								s.handleDNS(w, req)
								select {
								case <-w.answered:
									answered.Add(1)
								default:
								}
							}()
						}
					}
					synctest.Wait()
				}
				start(tc.holding, 128, time.Second, new(atomic.Int64))
				start(tc.bursting, tc.burst, rtt, new(atomic.Int64))
				time.Sleep(rtt * 3 / 2)
				start(tc.neighbours, neighbourQueries, rtt, &answered)
				time.Sleep(2 * time.Second)
				if got, want := int(answered.Load()), tc.neighbours*neighbourQueries; got != want {
					t.Errorf("%d of %d neighbours' queries answered", got, want)
				}
			})
		})
	}
}

func TestDNSDisabledWaitingRejectsAtOnce(t *testing.T) {
	server, _, _, _, original := newTestServerWithAttachment(t)
	server.cfg.DNS.DisableQueryWaiting = true
	s := NewDNSServer("disabled", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), original.sink, nil)
	require.Zero(t, cap(s.resources.waiting))
	for range cap(s.resources.queries) {
		s.resources.queries <- struct{}{}
	}
	q := &slotQuery{}
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	s.handleDNS(q, req)
	require.True(t, q.closed.Load())
	require.Nil(t, q.msg)
	require.Equal(t, uint64(1), s.queriesErrors.Load())
}

// startWaitingServer starts real listeners around one active slot that a UDP
// query holds until ctx ends.
func startWaitingServer(t *testing.T, waiting int) (s *DNSServer, finish func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s = NewDNSServer("sockets", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), nil,
		func(queryCtx context.Context, _, _ string) (DnsProxyDecision, error) {
			select {
			case <-ctx.Done():
				return DnsProxyDecision{Allow: false}, nil
			case <-queryCtx.Done():
				return DnsProxyDecision{}, queryCtx.Err()
			}
		})
	s.queryTimeout = time.Hour
	s.resources.queries = make(chan struct{}, 1)
	s.resources.waiting = make(chan struct{}, waiting)
	require.NoError(t, s.SetMode(apiv1.DnsMode_DNS_MODE_PROXY))
	// The kernel picks the UDP port, which another process may hold for TCP.
	require.Eventually(t, func() bool { return s.Start() == nil }, 5*time.Second, time.Millisecond)
	t.Cleanup(func() { s.Stop() })
	dialAndQuery(t, s, "udp")
	require.Eventually(t, func() bool { return len(s.resources.queries) == 1 }, 5*time.Second, time.Millisecond)
	return s, cancel
}

func dialAndQuery(t *testing.T, s *DNSServer, network string) *dns.Conn {
	t.Helper()
	conn, err := dns.DialTimeout(network, s.udpConn.LocalAddr().String(), time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	require.NoError(t, conn.WriteMsg(req))
	return conn
}

func TestDNSTCPQueryWaitsForActiveSlot(t *testing.T) {
	s, finish := startWaitingServer(t, 1)
	waiter := dialAndQuery(t, s, "tcp")
	require.Eventually(t, func() bool { return len(s.resources.waiting) == 1 }, 5*time.Second, 50*time.Microsecond)
	_, err := dialAndQuery(t, s, "tcp").ReadMsg()
	require.Error(t, err)
	if e, ok := err.(net.Error); ok {
		require.False(t, e.Timeout(), "a full waiting room closes the TCP connection")
	}
	finish()
	resp, err := waiter.ReadMsg()
	require.NoError(t, err)
	require.Equal(t, dns.RcodeRefused, resp.Rcode)
}

func TestDNSStopReleasesWaitingQueries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSlotServer(t, 1, 8, dnsResources{})
		s.query("active")
		for i := range 8 {
			s.query(fmt.Sprint("waiter", i))
		}
		stopped := time.Now()
		s.cancelQueries()
		synctest.Wait()
		require.Equal(t, stopped, time.Now())
		require.Empty(t, s.resources.queries)
		require.Empty(t, s.resources.waiting)
		require.Equal(t, []string{"active"}, s.started, "queries released by Stop do no work")
	})
}
