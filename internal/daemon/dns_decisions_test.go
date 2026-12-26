package daemon

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/danthegoodman1/netfence/internal/store"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// proxyAttachment is a live PROXY-mode attachment whose control plane is a
// function, with a count of the questions asked. It answers a probe before each
// lookup unless silent is set.
type proxyAttachment struct {
	server *Server
	silent bool
	id     string
	dns    *DNSServer
	filter *fakeFilter
	asked  atomic.Int64
	decide func(domain, queryType string) (DnsProxyDecision, error)
}

func (a *proxyAttachment) query(name string, qtype uint16) *dns.Msg {
	if !a.silent {
		if id, due := a.server.dnsDecisions.nextProbe(a.server.now()); due {
			a.server.dnsDecisions.confirm(id)
		}
	}
	return queryServer(a.dns, name, qtype)
}

// addProxyAttachment registers another attachment on server, bound to a free port.
func addProxyAttachment(t testing.TB, server *Server, id string) *proxyAttachment {
	t.Helper()
	a := &proxyAttachment{server: server, id: id, filter: &fakeFilter{}}
	sink, err := server.newDNSFilterSink(id, a.filter)
	require.NoError(t, err)
	a.dns = NewDNSServer(id, "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), sink, func(_ context.Context, domain, queryType string) (DnsProxyDecision, error) {
		a.asked.Add(1)
		return a.decide(domain, queryType)
	}, sink.LimitCeilings())
	require.Eventually(t, func() bool { return a.dns.Bind() == nil }, 5*time.Second, time.Microsecond,
		"no port is free for both UDP and TCP")
	t.Cleanup(func() { _ = a.dns.Stop() })
	info := &store.Attachment{
		ID: id, Target: "target-" + id, Type: apiv1.AttachmentType_ATTACHMENT_TYPE_TC.String(),
		Mode: apiv1.PolicyMode_POLICY_MODE_DISABLED.String(), DnsMode: apiv1.DnsMode_DNS_MODE_DISABLED.String(),
		DnsAddress: "127.0.0.1:0", AttachedAt: time.Now().UTC(),
	}
	require.NoError(t, server.store.SaveAttachment(info))
	server.mu.Lock()
	server.attachments[id] = &attachmentState{info: info, dns: a.dns, dnsSink: sink, filter: a.filter, ttls: newTTLRegistry()}
	server.targetIndex[info.Target] = id
	server.mu.Unlock()
	require.NoError(t, server.SetDnsMode(id, apiv1.DnsMode_DNS_MODE_PROXY))
	return a
}

func newProxyFixture(t testing.TB) (*Server, *fakeClock, *proxyAttachment) {
	t.Helper()
	server, _, _, _, _ := newTestServerWithAttachment(t)
	clock := newFakeClock()
	server.now = clock.Now
	return server, clock, addProxyAttachment(t, server, "proxy-1")
}

func overrideDecision(lifetime, ttl uint32, ips ...string) DnsProxyDecision {
	return DnsProxyDecision{Allow: true, AddToFilter: true, IPs: ips, TTLSeconds: ttl, LifetimeSeconds: lifetime}
}

func setModeCmd(id string, mode apiv1.PolicyMode) *apiv1.ControlCommand {
	return &apiv1.ControlCommand{Id: id, Command: &apiv1.ControlCommand_SetMode{SetMode: &apiv1.SetMode{Mode: mode}}}
}

func TestDNSDecisionLifetime(t *testing.T) {
	const name = "api.example.com"
	allow := overrideDecision(0, 600, "198.51.100.1")
	deny := DnsProxyDecision{}
	for _, tt := range []struct {
		title    string
		decision DnsProxyDecision
		lifetime uint32
		reusable time.Duration // zero: asked every time
	}{
		{"unset", allow, 0, 0},
		{"allow", allow, 30, 30 * time.Second},
		{"deny", deny, 30, 30 * time.Second},
		{"capped", allow, 301, 300 * time.Second},
		{"largest", deny, math.MaxUint32, 300 * time.Second},
		{"override TTL runs out first", overrideDecision(0, 20, "198.51.100.1"), 30, 20 * time.Second},
		{"override TTL defaults to 300 seconds", overrideDecision(0, 0, "198.51.100.1"), 300, 300 * time.Second},
	} {
		t.Run(tt.title, func(t *testing.T) {
			_, clock, a := newProxyFixture(t)
			a.decide = func(string, string) (DnsProxyDecision, error) {
				decision := tt.decision
				decision.LifetimeSeconds = tt.lifetime
				return decision, nil
			}
			first := a.query(name, dns.TypeA)
			if tt.reusable == 0 {
				assert.Equal(t, first.Rcode, a.query(name, dns.TypeA).Rcode)
				assert.EqualValues(t, 2, a.asked.Load())
				return
			}
			clock.Advance(tt.reusable - time.Second - time.Millisecond)
			again := a.query(strings.ToUpper(name), dns.TypeA)
			assert.Equal(t, first.Rcode, again.Rcode)
			assert.EqualValues(t, 1, a.asked.Load(), "the decision is reusable until its lifetime ends")
			clock.Advance(time.Second + time.Millisecond)
			a.query(name, dns.TypeA)
			assert.EqualValues(t, 2, a.asked.Load(), "the lifetime has ended")
		})
	}
}

func TestDNSDecisionAnswersOnlyItsOwnQuestion(t *testing.T) {
	server, _, a := newProxyFixture(t)
	b := addProxyAttachment(t, server, "proxy-2")
	for _, attachment := range []*proxyAttachment{a, b} {
		attachment.decide = func(string, string) (DnsProxyDecision, error) {
			return overrideDecision(60, 60, "198.51.100.1", "2001:db8::1"), nil
		}
	}
	a.query("a.example", dns.TypeA)
	a.query("a.example", dns.TypeAAAA)
	a.query("b.example", dns.TypeA)
	a.query("a.example", 65280) // unnamed types reach the control plane as ""
	a.query("a.example", 65281)
	assert.EqualValues(t, 5, a.asked.Load())
	b.query("a.example", dns.TypeA)
	assert.EqualValues(t, 1, b.asked.Load())
}

func TestDNSDecisionKeepsOnlyUsableAnswers(t *testing.T) {
	_, _, a := newProxyFixture(t)
	large := make([]string, maxDNSDecisionSize/dnsDecisionAddressBytes)
	for i := range large {
		large[i] = fmt.Sprintf("198.18.%d.%d", i/256, i%256)
	}
	for name, decide := range map[string]func() (DnsProxyDecision, error){
		"error":   func() (DnsProxyDecision, error) { return DnsProxyDecision{LifetimeSeconds: 60}, errors.New("down") },
		"invalid": func() (DnsProxyDecision, error) { return overrideDecision(60, 60, "198.51.100.1", "nonsense"), nil },
		"large":   func() (DnsProxyDecision, error) { return overrideDecision(60, 60, large...), nil },
	} {
		a.decide = func(string, string) (DnsProxyDecision, error) { return decide() }
		before := a.asked.Load()
		a.query(name+".example", dns.TypeA)
		a.query(name+".example", dns.TypeA)
		assert.EqualValues(t, 2, a.asked.Load()-before, name)
	}
}

// Reuse counts the reply's TTL down and leaves the first filter deadline in
// place, even after the address was evicted and is admitted again.
func TestDNSDecisionReuseKeepsFilterDeadline(t *testing.T) {
	server, clock, a := newProxyFixture(t)
	a.decide = func(string, string) (DnsProxyDecision, error) { return overrideDecision(300, 100, "198.51.100.1"), nil }
	a.query("api.example.com", dns.TypeA)
	for _, evict := range []bool{false, true} {
		clock.Advance(49500 * time.Millisecond)
		if evict {
			evictDNSAddress(t, a, "198.51.100.1")
		}
		resp := a.query("api.example.com", dns.TypeA)
		require.Len(t, resp.Answer, 1)
		open, _ := a.filter.dnsSnapshot()
		assert.Equal(t, []string{"198.51.100.1"}, open)
	}
	// 99 seconds have passed: the last reply carried a one-second TTL, and the
	// 60-second floor counts from the control plane's answer.
	assert.EqualValues(t, 1, a.query("api.example.com", dns.TypeA).Answer[0].Header().Ttl)
	clock.Advance(time.Second)
	server.sweepExpiredTTLs(clock.Now())
	open, _ := a.filter.dnsSnapshot()
	assert.Empty(t, open)
	assert.EqualValues(t, 1, a.asked.Load())
}

// Reuse can admit an evicted address again for less than the TTL floor. The
// address still closes on the janitor's first tick at its deadline.
func TestDNSDecisionReadmittedAddressClosesOnTime(t *testing.T) {
	server, clock, a := newProxyFixture(t)
	sweep := func(seconds int) {
		for range seconds {
			clock.Advance(time.Second)
			server.sweepExpiredTTLs(clock.Now())
		}
	}
	a.decide = func(string, string) (DnsProxyDecision, error) { return overrideDecision(300, 100, "198.51.100.1"), nil }
	for i := range 30 {
		name := fmt.Sprintf("%d.example.com", i)
		a.query(name, dns.TypeA)
		sweep(90)
		evictDNSAddress(t, a, "198.51.100.1")
		sweep(3)
		a.query(name, dns.TypeA)
		sweep(6)
		open, _ := a.filter.dnsSnapshot()
		require.Equal(t, []string{"198.51.100.1"}, open)
		sweep(1)
		open, _ = a.filter.dnsSnapshot()
		require.Empty(t, open, "the address outlived its deadline")
		require.EqualValues(t, i+1, a.asked.Load())
	}
}

// evictDNSAddress removes one admitted address the way LRU pressure does.
func evictDNSAddress(t testing.TB, a *proxyAttachment, ip string) {
	t.Helper()
	manager := a.dns.sink.(*dnsFilterSink).manager
	addr, err := canonicalDNSAddr(normalizeIP(net.ParseIP(ip)))
	require.NoError(t, err)
	require.Contains(t, manager.entries, addr)
	require.NoError(t, a.filter.RemoveDNSAllowedIPs([]net.IP{net.ParseIP(ip)}))
	delete(manager.entries, addr)
	manager.rebuildOwnershipIndexes()
}

func TestDNSDecisionEndsWithPolicyChange(t *testing.T) {
	bulk := func(dnsConfig *apiv1.DnsConfig) func(*testing.T, *Server, *proxyAttachment) {
		return func(t *testing.T, server *Server, a *proxyAttachment) {
			dnsConfig.Mode = apiv1.DnsMode_DNS_MODE_PROXY
			require.NoError(t, server.ApplyRules(a.id, &apiv1.BulkUpdate{Mode: apiv1.PolicyMode_POLICY_MODE_DISABLED, Dns: dnsConfig}))
		}
	}
	command := func(build func(id string) *apiv1.ControlCommand) func(*testing.T, *Server, *proxyAttachment) {
		return func(t *testing.T, server *Server, a *proxyAttachment) {
			require.NoError(t, server.ApplyPolicyCommand(build(a.id)))
		}
	}
	for title, change := range map[string]func(*testing.T, *Server, *proxyAttachment){
		"same packet mode": command(func(id string) *apiv1.ControlCommand {
			return setModeCmd(id, apiv1.PolicyMode_POLICY_MODE_DISABLED)
		}),
		"packet mode": command(func(id string) *apiv1.ControlCommand {
			return setModeCmd(id, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
		}),
		"allow CIDR":  command(func(id string) *apiv1.ControlCommand { return allowCidrCmd(id, "192.0.2.0/24", 0) }),
		"deny CIDR":   command(func(id string) *apiv1.ControlCommand { return denyCidrCmd(id, "192.0.2.0/24", 0) }),
		"remove CIDR": command(func(id string) *apiv1.ControlCommand { return removeCidrCmd(id, "192.0.2.0/24") }),
		"local command": func(t *testing.T, server *Server, a *proxyAttachment) {
			_, err := server.ApplyCommand(context.Background(), allowCidrCmd(a.id, "192.0.2.0/24", 0))
			require.NoError(t, err)
		},
		"DNS mode and back": func(t *testing.T, server *Server, a *proxyAttachment) {
			require.NoError(t, server.SetDnsMode(a.id, apiv1.DnsMode_DNS_MODE_ALLOWLIST))
			require.NoError(t, server.SetDnsMode(a.id, apiv1.DnsMode_DNS_MODE_PROXY))
		},
		"domain rule": func(t *testing.T, server *Server, a *proxyAttachment) {
			require.NoError(t, server.DenyDomain(a.id, "unrelated.example", false))
		},
		"upstreams":   bulk(&apiv1.DnsConfig{UpstreamServers: []string{"127.0.0.1:2"}}),
		"limits":      bulk(&apiv1.DnsConfig{MaxIpsPerResponse: 3}),
		"churn limit": bulk(&apiv1.DnsConfig{MaxChurnUnits: 3}),
		"same rules":  bulk(&apiv1.DnsConfig{}),
		"new stream":  func(_ *testing.T, server *Server, _ *proxyAttachment) { server.revokeAllDNSDecisions() },
		"restore hold": func(_ *testing.T, _ *Server, a *proxyAttachment) {
			a.dns.setModeForRestore(apiv1.DnsMode_DNS_MODE_PROXY)
		},
		"failed DNS half of an update": func(t *testing.T, server *Server, a *proxyAttachment) {
			require.NoError(t, a.dns.addIPToFilter("owned.example", net.ParseIP("198.51.100.9"), 32, 300))
			a.filter.dnsRemoveErr = errors.New("injected")
			require.Error(t, server.ApplyRules(a.id, &apiv1.BulkUpdate{Mode: apiv1.PolicyMode_POLICY_MODE_DISABLED}))
		},
		"failed CIDR expiry": func(t *testing.T, server *Server, a *proxyAttachment) {
			state := server.getAttachmentState(a.id)
			_, cidr, err := net.ParseCIDR("192.0.2.0/24")
			require.NoError(t, err)
			require.NoError(t, state.ttls.addCP(a.filter, cidr, listAllow, time.Second, server.now().Add(-time.Minute)))
			a.filter.setRemoveAllowedErr(errors.New("injected"))
			server.sweepExpiredTTLs(server.now())
			require.Equal(t, policyDegradedAllowRemove, state.info.PolicyDegradedReason)
		},
		"quarantine": func(t *testing.T, server *Server, a *proxyAttachment) {
			require.NoError(t, server.quarantineAttachment(a.id, server.getAttachmentState(a.id)))
		},
	} {
		for _, reply := range []string{"held", "overtaken"} {
			t.Run(title+"/"+reply, func(t *testing.T) {
				server, _, a := newProxyFixture(t)
				a.decide = func(string, string) (DnsProxyDecision, error) {
					if reply == "overtaken" && a.asked.Load() == 1 {
						change(t, server, a) // lands while the control plane's answer is on its way
					}
					return DnsProxyDecision{Allow: a.asked.Load() == 1, LifetimeSeconds: 300}, nil
				}
				a.query("api.example.com", dns.TypeTXT)
				if reply == "held" {
					a.query("api.example.com", dns.TypeTXT)
					require.EqualValues(t, 1, a.asked.Load())
					change(t, server, a)
				}
				assert.Equal(t, dns.RcodeRefused, a.query("api.example.com", dns.TypeTXT).Rcode)
				assert.EqualValues(t, 2, a.asked.Load())
			})
		}
	}
}

// No decision spans a policy command: one made before the command is not reused
// while it applies, and one made while it applies is not reused afterwards.
func TestDNSDecisionDoesNotSpanACommand(t *testing.T) {
	server, _, a := newProxyFixture(t)
	a.decide = func(string, string) (DnsProxyDecision, error) { return DnsProxyDecision{LifetimeSeconds: 300}, nil }
	a.query("api.example.com", dns.TypeA)

	applying, finish, done := make(chan struct{}), make(chan struct{}), make(chan error)
	a.filter.blockSetMode(applying, finish)
	go func() {
		done <- server.ApplyPolicyCommand(setModeCmd(a.id, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST))
	}()
	<-applying
	a.query("api.example.com", dns.TypeA)
	assert.EqualValues(t, 2, a.asked.Load())
	close(finish)
	require.NoError(t, <-done)
	a.query("api.example.com", dns.TypeA)
	assert.EqualValues(t, 3, a.asked.Load())
}

// A bulk update follows the same rule while it replaces the DNS policy and the
// mode, in either order.
func TestDNSDecisionDoesNotSpanABulkUpdate(t *testing.T) {
	// ALLOWLIST replaces the DNS policy before the mode, BLOCK_ALL after it.
	for _, mode := range []apiv1.PolicyMode{apiv1.PolicyMode_POLICY_MODE_ALLOWLIST, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL} {
		t.Run(mode.String(), func(t *testing.T) {
			server, _, a := newProxyFixture(t)
			a.decide = func(string, string) (DnsProxyDecision, error) { return DnsProxyDecision{LifetimeSeconds: 300}, nil }
			a.query("api.example.com", dns.TypeA)

			applying, finish, done := make(chan struct{}), make(chan struct{}), make(chan error)
			a.filter.blockSetMode(applying, finish)
			go func() {
				done <- server.ApplyRules(a.id, &apiv1.BulkUpdate{Mode: mode, Dns: &apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_PROXY}})
			}()
			<-applying
			a.query("api.example.com", dns.TypeA)
			assert.EqualValues(t, 2, a.asked.Load())
			close(finish)
			require.NoError(t, <-done)
			a.query("api.example.com", dns.TypeA)
			assert.EqualValues(t, 3, a.asked.Load())
		})
	}
}

// A lookup that starts after a policy command returns must not see a decision
// made before the command, whatever runs at the same time.
func TestDNSDecisionRevocationIsLinearizable(t *testing.T) {
	server, _, a := newProxyFixture(t)
	server.now = time.Now
	var version atomic.Int64
	a.decide = func(string, string) (DnsProxyDecision, error) {
		v := version.Load()
		runtime.Gosched()
		return overrideDecision(300, 300, fmt.Sprintf("10.%d.%d.%d", v>>16&255, v>>8&255, v&255)), nil
	}
	var committed atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var reused atomic.Int64
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				floor, asked := committed.Load(), a.asked.Load()
				resp := a.query("api.example.com", dns.TypeA)
				if a.asked.Load() == asked {
					reused.Add(1)
				}
				if resp.Rcode != dns.RcodeSuccess {
					t.Errorf("rcode %s", dns.RcodeToString[resp.Rcode])
					return
				}
				ip := resp.Answer[0].(*dns.A).A.To4()
				if got := int64(ip[1])<<16 | int64(ip[2])<<8 | int64(ip[3]); got < floor {
					t.Errorf("answer from version %d after version %d took effect", got, floor)
					return
				}
			}
		})
	}
	for range 2000 {
		v := version.Add(1)
		if v%7 == 0 {
			server.revokeAllDNSDecisions()
		} else {
			require.NoError(t, server.ApplyPolicyCommand(setModeCmd(a.id, apiv1.PolicyMode_POLICY_MODE_DISABLED)))
		}
		committed.Store(v)
		if v%16 == 0 {
			time.Sleep(50 * time.Microsecond)
		}
	}
	close(stop)
	wg.Wait()
	assert.Positive(t, reused.Load())
}

func (s *Server) heldDNSDecisionBytes() int {
	s.dnsDecisions.mu.Lock()
	defer s.dnsDecisions.mu.Unlock()
	return s.dnsDecisions.bytes
}

func TestDNSDecisionMemoryIsBounded(t *testing.T) {
	server, _, a := newProxyFixture(t)
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return int64(stats.HeapAlloc)
	}
	before := heap()
	checkAttachment := func() {
		used, counted := heap()-before, server.heldDNSDecisionBytes()
		assert.LessOrEqual(t, counted, maxDNSDecisionBytes)
		assert.Greater(t, counted, maxDNSDecisionBytes*9/10)
		assert.LessOrEqual(t, used, int64(maxDNSDecisionBytes), "heap after steady churn")
	}

	// Short denied names hold the most decisions per byte.
	for i := range 100_000 {
		_, question, _ := a.dns.decisions.find(dnsDecisionKey{name: strconv.Itoa(i), qtype: dns.TypeA}, 1)
		a.dns.decisions.keep(question, DnsProxyDecision{LifetimeSeconds: 300})
	}
	checkAttachment()

	// These names and addresses fill the size classes that the charge assumes.
	flood := func(d *dnsDecisions, attachment, from, to int) {
		for i := from; i < to; i++ {
			_, question, reused := d.find(dnsDecisionKey{name: strings.Repeat("x", 49) + fmt.Sprintf("%07d%07d", attachment, i), qtype: dns.TypeA}, 1)
			require.False(t, reused)
			d.keep(question, overrideDecision(300, 300, "2001:0db8:0000:0000:0000:0000:0000:0001"))
		}
	}
	flood(a.dns.decisions, 0, 0, 10_000)
	checkAttachment()

	many := make([]*dnsDecisions, 2*maxGlobalDNSDecisionBytes/maxDNSDecisionBytes)
	for i := range many {
		many[i] = newDNSDecisions(a.dns.sink)
		flood(many[i], i+1, 0, 700)
	}
	used := heap() - before
	assert.LessOrEqual(t, server.heldDNSDecisionBytes(), maxGlobalDNSDecisionBytes)
	assert.LessOrEqual(t, used, int64(maxGlobalDNSDecisionBytes), "heap with every attachment full")
	t.Logf("daemon holds %d bytes by its own count, %d on the heap", server.heldDNSDecisionBytes(), used)

	// An attachment at its own limit displaces its own decisions.
	_, _, reused := many[len(many)-2].find(dnsDecisionKey{name: strings.Repeat("x", 49) + fmt.Sprintf("%07d%07d", len(many)-1, 699), qtype: dns.TypeA}, 1)
	require.True(t, reused)
	held := many[len(many)-2].bytes
	flood(many[len(many)-1], len(many), 700, 50_000)
	assert.Equal(t, held, many[len(many)-2].bytes)

	for _, d := range append(many, a.dns.decisions) {
		d.revoke()
		assert.Zero(t, d.bytes)
	}
	assert.Zero(t, server.heldDNSDecisionBytes())
	assert.Zero(t, server.dnsDecisions.recent.Len())
}

func TestDNSDecisionEvictsLeastRecentlyUsed(t *testing.T) {
	_, _, a := newProxyFixture(t)
	asked := make(map[string]int)
	a.decide = func(domain, _ string) (DnsProxyDecision, error) {
		asked[domain]++
		return DnsProxyDecision{LifetimeSeconds: 300}, nil
	}
	a.query("hot.example", dns.TypeA)
	a.query("cold.example", dns.TypeA)
	for i := range 2 * maxDNSDecisionBytes / dnsDecisionOverhead {
		a.query(fmt.Sprintf("n%d.example", i), dns.TypeA)
		a.query("hot.example", dns.TypeA)
	}
	a.query("cold.example", dns.TypeA)
	assert.Equal(t, 1, asked["hot.example."])
	assert.Equal(t, 2, asked["cold.example."])
}

func TestDNSDecisionsAreReleasedOnDetach(t *testing.T) {
	server, _, a := newProxyFixture(t)
	a.decide = func(string, string) (DnsProxyDecision, error) { return DnsProxyDecision{LifetimeSeconds: 300}, nil }
	a.query("api.example.com", dns.TypeA)
	require.Positive(t, server.heldDNSDecisionBytes())
	_, err := server.Detach(context.Background(), &apiv1.DetachRequest{Id: a.id})
	require.NoError(t, err)
	assert.Zero(t, server.heldDNSDecisionBytes())
}

// The newest question decides, whichever answer arrives last, and the byte
// budget counts one decision.
func TestDNSDecisionKeepsNewestAnswer(t *testing.T) {
	for _, tt := range []struct {
		title      string
		apart      time.Duration // between the two questions
		newerFirst bool          // whether the newer question is answered first
		lifetime   uint32        // granted by the older answer
	}{
		{"in order", time.Second, false, 300},
		{"older answer last", time.Second, true, 300},
		{"older answer last, without a lifetime", time.Second, true, 0},
		{"asked at once", 0, false, 300},
	} {
		t.Run(tt.title, func(t *testing.T) {
			server, clock, a := newProxyFixture(t)
			d, key := a.dns.decisions, dnsDecisionKey{name: "api.example.com", qtype: dns.TypeA}
			_, older, _ := d.find(key, 1)
			clock.Advance(tt.apart)
			_, newer, _ := d.find(key, 1)
			if tt.newerFirst {
				d.keep(newer, DnsProxyDecision{LifetimeSeconds: 300})
			}
			d.keep(older, overrideDecision(tt.lifetime, 300, "198.51.100.1"))
			if !tt.newerFirst {
				d.keep(newer, DnsProxyDecision{LifetimeSeconds: 300})
			}

			decision, _, reused := d.find(key, 1)
			require.True(t, reused)
			assert.False(t, decision.Allow)
			assert.Equal(t, 1, d.recent.Len())
			assert.Equal(t, 1, server.dnsDecisions.recent.Len())
			assert.Equal(t, d.held[key].size, d.bytes)
			assert.Equal(t, d.bytes, server.heldDNSDecisionBytes())
		})
	}
}

// An answer the daemon may use only once still ends an older answer's lifetime.
func TestDNSDecisionEndsWithNewerAnswer(t *testing.T) {
	for title, answer := range map[string]DnsProxyDecision{
		"no lifetime": {},
		"invalid":     overrideDecision(300, 300, "nonsense"),
		"large":       overrideDecision(300, 300, slices.Repeat([]string{"198.51.100.1"}, maxDNSDecisionSize/dnsDecisionAddressBytes)...),
	} {
		t.Run(title, func(t *testing.T) {
			server, _, a := newProxyFixture(t)
			d, key := a.dns.decisions, dnsDecisionKey{name: "api.example.com", qtype: dns.TypeA}
			_, older, _ := d.find(key, 1)
			_, newer, _ := d.find(key, 1)
			d.keep(older, overrideDecision(300, 300, "198.51.100.1"))
			d.keep(newer, answer)
			_, _, reused := d.find(key, 1)
			assert.False(t, reused)
			assert.Zero(t, d.recent.Len())
			assert.Zero(t, server.heldDNSDecisionBytes())
		})
	}
}

// Two lookups overlap. The control plane allows the older one for 300 seconds and
// denies the newer one without a lifetime.
func TestDNSDecisionOverlappingAllowAndDeny(t *testing.T) {
	for _, tt := range []struct {
		title      string
		allowFirst bool // whether the allow arrives first
	}{
		{"allow arrives first", true},
		{"deny arrives first", false},
	} {
		t.Run(tt.title, func(t *testing.T) {
			server, clock, a := newProxyFixture(t)
			started, release, older := make(chan struct{}), make(chan struct{}), make(chan int, 1)
			allow := func() {
				close(release)
				require.Equal(t, dns.RcodeSuccess, <-older)
			}
			a.decide = func(string, string) (DnsProxyDecision, error) {
				switch a.asked.Load() {
				case 1:
					close(started)
					<-release
					return overrideDecision(300, 300, "198.51.100.1"), nil
				case 2:
					if tt.allowFirst {
						allow()
					}
				}
				return DnsProxyDecision{}, nil
			}
			lookup := func() int { return a.query("api.example.com", dns.TypeA).Rcode }
			go func() { older <- lookup() }()
			<-started
			clock.Advance(time.Second)
			require.Equal(t, dns.RcodeRefused, lookup())
			if !tt.allowFirst {
				// The daemon keeps no record of an answer without a lifetime, so
				// the late allow starts its own. A revocation ends it.
				allow()
				require.Equal(t, dns.RcodeSuccess, lookup())
				require.NoError(t, server.ApplyPolicyCommand(setModeCmd(a.id, apiv1.PolicyMode_POLICY_MODE_DISABLED)))
			}
			require.Equal(t, dns.RcodeRefused, lookup())
			require.EqualValues(t, 3, a.asked.Load())
			require.Zero(t, server.heldDNSDecisionBytes())
		})
	}
}

// skewWallClock returns now as a host reads it when its wall clock has moved by
// skew more than its monotonic clock, as after a suspension. The time package
// has no way to build one, so this adds whole seconds to the wall field of
// time.Time and checks the outcome.
func skewWallClock(t *testing.T, now time.Time, skew time.Duration) time.Time {
	t.Helper()
	skewed := addToWallClock(now, skew)
	require.Zero(t, skewed.Sub(now))
	require.Equal(t, skew, skewed.Round(0).Sub(now.Round(0)))
	return skewed
}

func addToWallClock(now time.Time, skew time.Duration) time.Time {
	*(*uint64)(unsafe.Pointer(&now)) += uint64(int64(skew/time.Second)) << 30
	return now
}

// A lifetime ends when either clock says so.
func TestDNSDecisionLifetimeUsesBothClocks(t *testing.T) {
	for _, tt := range []struct {
		title         string
		elapsed, skew time.Duration
		ttl           uint32 // left in a reused reply; zero: asked again
	}{
		{"suspended past the lifetime", time.Second, 8 * time.Hour, 0},
		{"suspended within the lifetime", time.Second, time.Minute, 239},
		{"wall clock set back", time.Second, -8 * time.Hour, 299},
		{"wall clock set back, lifetime over", 300 * time.Second, -8 * time.Hour, 0},
	} {
		t.Run(tt.title, func(t *testing.T) {
			server, _, a := newProxyFixture(t)
			now := time.Now()
			server.now = func() time.Time { return now }
			a.decide = func(string, string) (DnsProxyDecision, error) { return overrideDecision(300, 300, "198.51.100.1"), nil }
			a.query("api.example.com", dns.TypeA)
			now = skewWallClock(t, now.Add(tt.elapsed), tt.skew)
			resp := a.query("api.example.com", dns.TypeA)
			require.Len(t, resp.Answer, 1)
			if tt.ttl == 0 {
				assert.EqualValues(t, 2, a.asked.Load())
				return
			}
			assert.EqualValues(t, 1, a.asked.Load())
			assert.Equal(t, tt.ttl, resp.Answer[0].Header().Ttl)
		})
	}
}

// decidingControlPlane is a real gRPC control plane that also answers QueryDns.
type decidingControlPlane struct {
	testControlPlane
	asked    atomic.Int64
	delay    time.Duration
	response *apiv1.DnsQueryResponse
	register chan struct{}       // when set, each stream waits here before it starts
	network  *pausableNetwork    // when set, connections pass through it
	deciding func(domain string) // when set, runs while the daemon waits for an answer

	// While set, the control plane is down and this serves each stream in its place.
	front atomic.Pointer[func(grpc.BidiStreamingServer[apiv1.DaemonEvent, apiv1.ControlCommand]) error]
}

func (cp *decidingControlPlane) Connect(stream grpc.BidiStreamingServer[apiv1.DaemonEvent, apiv1.ControlCommand]) error {
	if front := cp.front.Load(); front != nil {
		return (*front)(stream)
	}
	if cp.register != nil {
		<-cp.register
	}
	return cp.testControlPlane.Connect(stream)
}

func (cp *decidingControlPlane) QueryDns(_ context.Context, req *apiv1.DnsQueryRequest) (*apiv1.DnsQueryResponse, error) {
	if cp.front.Load() != nil {
		return nil, status.Error(codes.Unavailable, "no healthy upstream")
	}
	cp.asked.Add(1)
	time.Sleep(cp.delay)
	if cp.deciding != nil {
		cp.deciding(req.Domain)
	}
	return cp.response, nil
}

func (c *ControlPlaneClient) isSynced() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.synced
}

// connectDecidingControlPlane gives a's resolver a live client of cp. The
// returned function runs one connection and reports when it ends. It returns
// once the daemon has the control plane's SyncAck, or is waiting for one that
// cp.register holds back.
func connectDecidingControlPlane(t testing.TB, server *Server, a *proxyAttachment, cp *decidingControlPlane) (*ControlPlaneClient, func() chan struct{}) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	apiv1.RegisterControlPlaneServer(srv, cp)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	addr := lis.Addr().String()
	if cp.network != nil {
		addr = cp.network.listen(t, addr)
	}
	client := NewControlPlaneClient(addr, server, zerolog.Nop(), nil, time.Second, &ControlPlaneCreds{Transport: insecure.NewCredentials()})
	client.probeInterval = time.Millisecond
	a.dns.proxyFunc, a.silent = client.MakeProxyFunc(a.id), true
	ctx, cancel := context.WithCancel(context.Background())
	return client, func() chan struct{} {
		done := startConnect(client, ctx)
		t.Cleanup(func() { cancel(); <-done })
		require.Eventually(t, func() bool {
			// The last stream's SyncAck counts until the new stream connects.
			return client.State() == apiv1.ConnectionState_CONNECTION_STATE_CONNECTED && (cp.register != nil || client.isSynced())
		}, 5*time.Second, time.Millisecond)
		return done
	}
}

// Before the control plane has registered a stream it cannot revoke, so a
// decision it makes in that window is used once, even if it arrives later.
func TestDNSDecisionNeedsAcknowledgedStream(t *testing.T) {
	server, _, a := newProxyFixture(t)
	asked, answer := make(chan struct{}), make(chan struct{})
	var hold atomic.Bool
	cp := &decidingControlPlane{
		response: &apiv1.DnsQueryResponse{Allow: true, AddToFilter: true, Ips: []string{"198.51.100.1"}, TtlSeconds: 300, DecisionTtlSeconds: 300},
		register: make(chan struct{}),
		deciding: func(domain string) {
			if strings.HasPrefix(domain, "slow") && hold.CompareAndSwap(true, false) {
				asked <- struct{}{}
				<-answer
			}
		},
	}
	client, connect := connectDecidingControlPlane(t, server, a, cp)
	t.Cleanup(func() { close(cp.register) })
	questions := func(name string) int64 {
		before := cp.asked.Load()
		require.Equal(t, dns.RcodeSuccess, a.query(name, dns.TypeA).Rcode)
		return cp.asked.Load() - before
	}
	for stream := range 2 {
		done := connect()
		slow, early := fmt.Sprintf("slow-%d.example", stream), fmt.Sprintf("early-%d.example", stream)
		if stream != 0 {
			require.Zero(t, questions("early-0.example"), "the new stream is still silent")
		}
		require.EqualValues(t, 1, questions(slow), "stream %d", stream)
		require.EqualValues(t, 1, questions(early))
		require.EqualValues(t, 1, questions(early))

		hold.Store(true)
		answered := make(chan int, 1)
		go func() { answered <- a.query(slow, dns.TypeA).Rcode }()
		<-asked
		cp.register <- struct{}{}
		require.Eventually(t, client.isSynced, 5*time.Second, time.Millisecond)
		answer <- struct{}{}
		require.Equal(t, dns.RcodeSuccess, <-answered)
		require.EqualValues(t, 1, questions("early-0.example"), "the new stream's first message ends earlier lifetimes")
		require.EqualValues(t, stream, questions(early))
		require.Zero(t, questions(early))
		require.EqualValues(t, 1, questions(slow))
		require.Zero(t, questions(slow))

		cp.conn(stream).killConn()
		waitDone(t, done, "the stream did not end")
	}
}

// A lifetime outlives the stream that carried it, ends on schedule while the
// control plane is away, and ends at once when the control plane is back.
func TestDNSDecisionsAcrossControlPlaneOutage(t *testing.T) {
	server, clock, a := newProxyFixture(t)
	cp := &decidingControlPlane{response: &apiv1.DnsQueryResponse{
		Allow: true, AddToFilter: true, Ips: []string{"198.51.100.1"}, TtlSeconds: 300, DecisionTtlSeconds: 60, OutageTtlSeconds: 120,
	}}
	client, connect := connectDecidingControlPlane(t, server, a, cp)
	outage := func(stream int) (reconnect func()) {
		done := connect()
		require.Eventually(t, func() bool { return cp.connCount() == stream }, 5*time.Second, time.Millisecond)
		return func() {
			cp.conn(stream - 1).killConn()
			waitDone(t, done, "the stream did not end")
		}
	}
	lookup := func(name string) int { return a.query(name, dns.TypeA).Rcode }

	drop := outage(1)
	assert.Equal(t, dns.RcodeSuccess, lookup("known.example"))
	clock.Advance(20 * time.Second)
	assert.Equal(t, dns.RcodeSuccess, lookup("later.example"))
	drop()
	require.NotEqual(t, apiv1.ConnectionState_CONNECTION_STATE_CONNECTED, client.State())
	assert.Equal(t, dns.RcodeSuccess, lookup("known.example"))
	assert.Equal(t, dns.RcodeServerFailure, lookup("unknown.example"))
	clock.Advance(40 * time.Second)
	assert.Equal(t, dns.RcodeServerFailure, lookup("known.example"), "the lifetime ends during the outage")
	assert.Equal(t, dns.RcodeSuccess, lookup("later.example"))
	assert.EqualValues(t, 2, cp.asked.Load())

	drop = outage(2)
	assert.Equal(t, dns.RcodeSuccess, lookup("later.example"))
	assert.EqualValues(t, 3, cp.asked.Load(), "the control plane is back")

	// The documented revocation: resend the current mode and wait for its result.
	assert.Equal(t, dns.RcodeSuccess, lookup("later.example"))
	assert.EqualValues(t, 3, cp.asked.Load())
	revoke := setModeCmd(a.id, apiv1.PolicyMode_POLICY_MODE_DISABLED)
	revoke.CommandId = "revoke"
	client.handleCommand(revoke)
	assert.Equal(t, dns.RcodeSuccess, lookup("later.example"))
	assert.EqualValues(t, 4, cp.asked.Load())
	drop()
}
