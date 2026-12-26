package daemon

import (
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// pausableNetwork forwards TCP connections. While its lock is held, bytes wait in
// both directions and neither end sees an error, as when a network path goes
// silent.
type pausableNetwork struct{ sync.RWMutex }

func (n *pausableNetwork) listen(t testing.TB, target string) string {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	forward := func(to, from net.Conn) {
		defer to.Close()
		buffer := make([]byte, 32<<10)
		for {
			read, err := from.Read(buffer)
			if err != nil {
				return
			}
			n.RLock()
			_, err = to.Write(buffer[:read])
			n.RUnlock()
			if err != nil {
				return
			}
		}
	}
	go func() {
		for {
			client, err := lis.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				_ = client.Close()
				continue
			}
			go forward(server, client)
			go forward(client, server)
		}
	}()
	return lis.Addr().String()
}

// The daemon has asked at 0 s and stays silent from then on.
func TestDNSDecisionOutageLimit(t *testing.T) {
	const name = "api.example.com"
	for _, tt := range []struct {
		title            string
		lifetime, outage uint32
		reusable         time.Duration
	}{
		{"unset", 300, 0, 10 * time.Second},
		{"shorter than the default", 300, 3, 3 * time.Second},
		{"longer than the default", 300, 40, 40 * time.Second},
		{"at the cap", 300, 120, 120 * time.Second},
		{"over the cap", 300, 121, 120 * time.Second},
		{"largest", 300, math.MaxUint32, 120 * time.Second},
		{"lifetime ends first", 30, 120, 30 * time.Second},
		{"no lifetime", 0, 120, 0},
	} {
		t.Run(tt.title, func(t *testing.T) {
			_, clock, a := newProxyFixture(t)
			a.silent = true
			a.decide = func(string, string) (DnsProxyDecision, error) {
				decision := overrideDecision(tt.lifetime, 600, "198.51.100.1")
				decision.OutageSeconds = tt.outage
				return decision, nil
			}
			a.query(name, dns.TypeA)
			if tt.reusable != 0 {
				clock.Advance(tt.reusable - time.Millisecond)
				a.query(name, dns.TypeA)
				require.EqualValues(t, 1, a.asked.Load())
				clock.Advance(time.Millisecond)
			}
			a.query(name, dns.TypeA)
			assert.EqualValues(t, 2, a.asked.Load())
		})
	}
}

// Reuse ends on time however the daemon loses the control plane. The probe and
// its answer pass through a real stream, and only the clock is simulated.
func TestDNSDecisionReuseEndsAfterControlPlaneLoss(t *testing.T) {
	const name = "api.example.com"
	for _, loss := range []string{"stream closes", "network falls silent", "stream hangs"} {
		for _, tt := range []struct {
			title  string
			outage uint32
			limit  time.Duration
		}{
			{"default", 0, 10 * time.Second},
			{"long outage", 40, 40 * time.Second},
		} {
			t.Run(loss+"/"+tt.title, func(t *testing.T) {
				server, clock, a := newProxyFixture(t)
				a.dns.queryTimeout = 500 * time.Millisecond
				cp := &decidingControlPlane{network: new(pausableNetwork), response: &apiv1.DnsQueryResponse{
					Allow: true, AddToFilter: true, Ips: []string{"198.51.100.1"}, TtlSeconds: 600,
					DecisionTtlSeconds: 300, OutageTtlSeconds: tt.outage,
				}}
				client, connect := connectDecidingControlPlane(t, server, a, cp)
				done := connect()
				reused := func() bool {
					asked := cp.asked.Load()
					client.mu.RLock()
					connected := client.client != nil
					client.mu.RUnlock()
					_, _, held := a.dns.decisions.find(dnsDecisionKey{name: name, qtype: dns.TypeA}, a.dns.policyGeneration())
					if held || !connected {
						rcode := a.query(name, dns.TypeA).Rcode
						require.Equal(t, held, rcode == dns.RcodeSuccess)
						require.Equal(t, asked, cp.asked.Load())
					}
					return held
				}

				require.Equal(t, dns.RcodeSuccess, a.query(name, dns.TypeA).Rcode)
				for range 60 {
					clock.Advance(time.Second)
					waitConfirmed(t, server)
					require.True(t, reused())
				}
				switch loss {
				case "stream closes":
					cp.conn(0).killConn()
					waitDone(t, done, "the stream did not end")
				case "network falls silent":
					cp.network.Lock()
					defer cp.network.Unlock()
				case "stream hangs":
					cp.ignoreProbes.Store(true)
				}
				for range tt.limit/time.Second - 1 {
					clock.Advance(time.Second)
					require.True(t, reused())
				}
				clock.Advance(time.Second - time.Millisecond)
				require.True(t, reused())
				clock.Advance(time.Millisecond)
				require.False(t, reused())
				for range 60 {
					clock.Advance(time.Second)
					require.False(t, reused())
				}
				if loss == "stream hangs" { // the control plane still answers questions
					require.Equal(t, dns.RcodeSuccess, a.query(name, dns.TypeA).Rcode)
					require.EqualValues(t, 2, cp.asked.Load())
				} else {
					require.Equal(t, dns.RcodeServerFailure, a.query(name, dns.TypeA).Rcode)
				}
			})
		}
	}
}

// While the control plane is down, a proxy or a dying node may still accept
// streams. Each decision lasts to its limit until a stream delivers a message.
func TestDNSDecisionSurvivesFailedRedials(t *testing.T) {
	const name = "api.example.com"
	type stream = grpc.BidiStreamingServer[apiv1.DaemonEvent, apiv1.ControlCommand]
	for title, front := range map[string]func(stream) error{
		"proxy without upstream": func(stream) error { return status.Error(codes.Unavailable, "no healthy upstream") },
		"node that dies after the sync": func(s stream) error {
			_, err := s.Recv()
			return errors.Join(err, status.Error(codes.Unavailable, "shutting down"))
		},
	} {
		for outage, limit := range map[uint32]int{0: 10, 40: 40} {
			t.Run(fmt.Sprintf("%s/%d s", title, limit), func(t *testing.T) {
				server, clock, a := newProxyFixture(t)
				cp := &decidingControlPlane{response: &apiv1.DnsQueryResponse{
					Allow: true, AddToFilter: true, Ips: []string{"198.51.100.1"}, TtlSeconds: 600,
					DecisionTtlSeconds: 300, OutageTtlSeconds: outage,
				}}
				client, connect := connectDecidingControlPlane(t, server, a, cp)
				lose := func(stream int, done chan struct{}) {
					cp.front.Store(&front)
					cp.conn(stream).killConn()
					waitDone(t, done, "the stream did not end")
				}
				redial := func() {
					clock.Advance(time.Second)
					waitDone(t, startConnect(client, t.Context()), "the redial did not fail")
				}
				done := connect()
				require.Equal(t, dns.RcodeSuccess, a.query(name, dns.TypeA).Rcode)
				lose(0, done)
				for range limit - 1 {
					redial()
					require.Equal(t, dns.RcodeSuccess, a.query(name, dns.TypeA).Rcode)
				}
				redial()
				require.Equal(t, dns.RcodeServerFailure, a.query(name, dns.TypeA).Rcode)
				require.EqualValues(t, 1, cp.asked.Load())

				cp.front.Store(nil)
				done = connect()
				require.Equal(t, dns.RcodeSuccess, a.query(name, dns.TypeA).Rcode)
				lose(1, done)
				redial()
				require.Equal(t, dns.RcodeSuccess, a.query(name, dns.TypeA).Rcode)
				require.EqualValues(t, 2, cp.asked.Load())
				cp.front.Store(nil)
				connect()
				require.Zero(t, server.heldDNSDecisionBytes(), "the control plane is back")
			})
		}
	}
}

// The first message on a new stream ends every lifetime before the daemon acts
// on it, whichever message it is.
func TestDNSDecisionEndsBeforeFirstMessage(t *testing.T) {
	const name = "api.example.com"
	server, _, a := newProxyFixture(t)
	other := addProxyAttachment(t, server, "proxy-2")
	other.decide = func(string, string) (DnsProxyDecision, error) { return DnsProxyDecision{LifetimeSeconds: 300}, nil }
	cp := &decidingControlPlane{register: make(chan struct{})}
	_, connect := connectDecidingControlPlane(t, server, a, cp)
	t.Cleanup(func() { close(cp.register) })
	other.query(name, dns.TypeA)
	other.query(name, dns.TypeA)
	require.EqualValues(t, 1, other.asked.Load())

	applying, finish := make(chan struct{}), make(chan struct{})
	a.filter.blockSetMode(applying, finish)
	front := func(stream grpc.BidiStreamingServer[apiv1.DaemonEvent, apiv1.ControlCommand]) error {
		if err := stream.Send(setModeCmd(a.id, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)); err != nil {
			return err
		}
		<-stream.Context().Done()
		return nil
	}
	cp.front.Store(&front)
	connect()
	<-applying // the daemon is still working on the first message
	defer close(finish)
	other.query(name, dns.TypeA)
	require.EqualValues(t, 2, other.asked.Load())
}

// waitConfirmed waits until the control plane has answered a probe that the
// daemon sent at the current time.
func waitConfirmed(t *testing.T, server *Server) {
	t.Helper()
	require.Eventually(t, func() bool {
		server.dnsDecisions.mu.Lock()
		defer server.dnsDecisions.mu.Unlock()
		return server.dnsDecisions.confirmed.Equal(server.now())
	}, 5*time.Second, 100*time.Microsecond)
}

// A path that recovers on the same stream delivers what it held back in order.
// Reuse resumes only if no revocation was among it.
func TestDNSDecisionAfterSilence(t *testing.T) {
	const name = "api.example.com"
	for _, revoked := range []bool{false, true} {
		t.Run(map[bool]string{false: "unchanged", true: "revoked"}[revoked], func(t *testing.T) {
			server, clock, a := newProxyFixture(t)
			cp := &decidingControlPlane{network: new(pausableNetwork), response: &apiv1.DnsQueryResponse{
				Allow: true, AddToFilter: true, Ips: []string{"198.51.100.1"}, TtlSeconds: 600, DecisionTtlSeconds: 300,
			}}
			_, connect := connectDecidingControlPlane(t, server, a, cp)
			connect()
			a.query(name, dns.TypeA)
			waitConfirmed(t, server)

			cp.network.Lock()
			if revoked {
				cp.conn(0).send(setModeCmd(a.id, apiv1.PolicyMode_POLICY_MODE_DISABLED))
			}
			clock.Advance(25 * time.Second)
			_, _, reused := a.dns.decisions.find(dnsDecisionKey{name: name, qtype: dns.TypeA}, a.dns.policyGeneration())
			require.False(t, reused)
			cp.network.Unlock()
			if revoked {
				require.Eventually(t, func() bool { return server.heldDNSDecisionBytes() == 0 }, 5*time.Second, time.Millisecond)
			} else {
				waitConfirmed(t, server)
			}
			require.Equal(t, dns.RcodeSuccess, a.query(name, dns.TypeA).Rcode)
			require.EqualValues(t, map[bool]int64{false: 1, true: 2}[revoked], cp.asked.Load())
		})
	}
}

// A client that stalls on a reused answer holds up neither a revocation nor the
// probe answers behind it.
func TestDNSDecisionStalledClient(t *testing.T) {
	const name = "api.example.com"
	server, clock, a := newProxyFixture(t)
	cp := &decidingControlPlane{response: &apiv1.DnsQueryResponse{
		Allow: true, AddToFilter: true, Ips: []string{"198.51.100.1"}, TtlSeconds: 600, DecisionTtlSeconds: 300,
	}}
	_, connect := connectDecidingControlPlane(t, server, a, cp)
	connect()
	a.query(name, dns.TypeA)
	take, answered := make(chan struct{}), make(chan struct{})
	stalled := &blockingDNSWriter{entered: make(chan struct{}), release: take}
	go func() {
		defer close(answered)
		a.dns.handleDNS(stalled, dnsQuery(name, dns.TypeA))
	}()
	<-stalled.entered
	require.EqualValues(t, 1, cp.asked.Load())

	cp.conn(0).send(&apiv1.ControlCommand{Id: a.id, CommandId: "revoke", Command: &apiv1.ControlCommand_SetDnsMode{
		SetDnsMode: &apiv1.SetDnsMode{Mode: apiv1.DnsMode_DNS_MODE_PROXY},
	}})
	require.Eventually(t, func() bool {
		return slices.ContainsFunc(cp.conn(0).snapshot(), func(event *apiv1.DaemonEvent) bool {
			return event.GetCommandResult().GetSuccess()
		})
	}, 5*time.Second, time.Millisecond)
	a.query(name, dns.TypeA)
	require.EqualValues(t, 2, cp.asked.Load())
	clock.Advance(time.Second)
	waitConfirmed(t, server)

	close(take)
	<-answered
	require.Equal(t, dns.RcodeSuccess, stalled.msg.Rcode)
	a.query(name, dns.TypeA)
	require.EqualValues(t, 2, cp.asked.Load())
}

// One probe at a time is in flight, and an answer proves contact only from when
// its probe was sent.
func TestDNSProbes(t *testing.T) {
	server, clock, a := newProxyFixture(t)
	pool, now := &server.dnsDecisions, clock.Now()
	next := func() uint64 {
		id, _ := pool.nextProbe(clock.Now())
		return id
	}
	a.silent = true
	lifetime := uint32(0)
	a.decide = func(string, string) (DnsProxyDecision, error) {
		return DnsProxyDecision{LifetimeSeconds: lifetime}, nil
	}
	a.query("once.example", dns.TypeA)
	require.Zero(t, next(), "no decision is reusable")

	lifetime = 60
	a.query("held.example", dns.TypeA)
	require.EqualValues(t, 1, next())
	clock.Advance(9 * time.Second)
	require.Zero(t, next(), "probe 1 awaits its answer")
	pool.confirm(7)
	require.Zero(t, pool.confirmed)
	pool.confirm(1)
	require.Equal(t, now, pool.confirmed)
	pool.confirm(1)
	require.Equal(t, now, pool.confirmed)

	sent := clock.Now()
	require.EqualValues(t, 2, next())
	clock.Advance(10 * time.Second)
	require.EqualValues(t, 3, next(), "probe 2 is overdue")
	pool.confirm(2)
	require.Equal(t, now, pool.confirmed, "a late answer to a replaced probe")
	pool.confirm(3)
	require.Equal(t, sent.Add(10*time.Second), pool.confirmed)

	require.EqualValues(t, 4, next())
	server.revokeAllDNSDecisions()
	require.Zero(t, next(), "the control plane spoke on a new stream")
	pool.confirm(4)
	require.Zero(t, pool.confirmed, "an answer from the old stream")
	a.query("held.example", dns.TypeA)
	require.EqualValues(t, 5, next(), "the old probe does not hold back the new stream")
	pool.confirm(5)
	clock.Advance(60 * time.Second)
	require.Zero(t, next(), "the last lifetime has ended")
}

// The probe exists only for control planes that grant lifetimes.
func TestDNSProbesNeedLifetimes(t *testing.T) {
	server, _, a := newProxyFixture(t)
	cp := &decidingControlPlane{response: &apiv1.DnsQueryResponse{Allow: true, AddToFilter: true, Ips: []string{"198.51.100.1"}, OutageTtlSeconds: 120}}
	client, connect := connectDecidingControlPlane(t, server, a, cp)
	connect()
	for range 50 {
		require.Equal(t, dns.RcodeSuccess, a.query("api.example.com", dns.TypeA).Rcode)
		time.Sleep(client.probeInterval)
	}
	require.EqualValues(t, 50, cp.asked.Load())
	for _, event := range cp.conn(0).snapshot() {
		require.Equal(t, "sync", eventKind(event))
	}
}

// A control plane that is slow but alive keeps its lifetimes in use. In six
// simulated hours, each of these asks early at most once an hour.
func TestDNSDecisionSurvivesSlowControlPlane(t *testing.T) {
	const lifetime = 300 * time.Second
	for _, tt := range []struct {
		title string
		loss  float64
		pause time.Duration // how often the control plane stops for 3 seconds
	}{
		{"300 ms away", 0, 0},
		{"300 ms away, 5% loss", 0.05, 0},
		{"300 ms away, 5% loss, pauses", 0.05, 30 * time.Second},
	} {
		t.Run(tt.title, func(t *testing.T) {
			w := newDecisionWorld(t, 1)
			w.link.rtt, w.link.loss = 300*time.Millisecond, tt.loss
			m := w.models[0]
			lookups, lapses, asked := 0, 0, -lifetime
			m.decide = func(string, string) (DnsProxyDecision, error) {
				if w.now.mono-asked < lifetime {
					lapses++
				}
				asked = w.now.mono
				w.advance(w.roundTrip())
				return overrideDecision(300, 600, "198.51.100.1"), nil
			}
			for next := tt.pause; w.now.mono < 6*time.Hour; lookups++ {
				if tt.pause != 0 && w.now.mono >= next {
					w.link.paused, next = w.now.mono+3*time.Second, next+tt.pause
				}
				require.Equal(t, dns.RcodeSuccess, m.query("api.example.com", dns.TypeA).Rcode)
				w.advance(500 * time.Millisecond)
			}
			t.Logf("%d lookups, %d questions, %d of them before the lifetime ended", lookups, m.asked.Load(), lapses)
			require.LessOrEqual(t, lapses, 6)
		})
	}
}
