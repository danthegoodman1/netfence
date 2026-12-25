package daemon

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/danthegoodman1/netfence/pkg/filter"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

const inFlightAnswer = "192.0.2.46"

// inFlightFixture holds one attachment whose upstream answers wait for release.
type inFlightFixture struct {
	server   *Server
	id       string
	filter   *fakeFilter
	resolver *DNSServer
	config   *apiv1.DnsConfig
	entered  chan struct{}
	release  chan struct{}
}

func newInFlightFixture(t *testing.T, mode apiv1.DnsMode) *inFlightFixture {
	t.Helper()
	f := &inFlightFixture{entered: make(chan struct{}, 1), release: make(chan struct{})}
	f.server, _, f.id, f.filter, f.resolver = newTestServerWithAttachment(t)
	upstream := startUDPUpstream(t, func(w dns.ResponseWriter, req *dns.Msg) {
		f.entered <- struct{}{}
		<-f.release
		_ = w.WriteMsg(addressResponse(req, inFlightAnswer))
	})
	f.config = &apiv1.DnsConfig{
		Mode: mode,
		AllowDomains: []*apiv1.DomainEntry{
			{Domain: "example.com", IncludeSubdomains: true}, {Domain: "other.example"},
		},
		DenyDomains:     []*apiv1.DomainEntry{{Domain: "blocked.example"}},
		UpstreamServers: []string{upstream},
	}
	f.replay(t, nil)
	return f
}

func startUDPUpstream(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: conn, Handler: handler}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}

func addressResponse(req *dns.Msg, address string) *dns.Msg {
	resp := new(dns.Msg).SetReply(req)
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP(address).To4(),
	})
	return resp
}

// replay applies the fixture's full desired state after an optional change.
func (f *inFlightFixture) replay(t *testing.T, change func(*apiv1.DnsConfig)) {
	t.Helper()
	config := proto.Clone(f.config).(*apiv1.DnsConfig)
	if change != nil {
		change(config)
	}
	require.NoError(t, f.server.ApplyRules(f.id, &apiv1.BulkUpdate{
		Mode: apiv1.PolicyMode_POLICY_MODE_ALLOWLIST, Dns: config,
	}))
}

// lookup runs edit while the upstream holds the answer for domain, then
// releases the answer and returns what the workload received.
func (f *inFlightFixture) lookup(t *testing.T, domain string, edit func()) *dns.Msg {
	t.Helper()
	response := make(chan *dns.Msg, 1)
	go func() { response <- queryServer(f.resolver, domain, dns.TypeA) }()
	select {
	case <-f.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("query never reached the upstream")
	}
	edit()
	close(f.release)
	resp := <-response
	require.NotNil(t, resp)
	assert.Empty(t, f.resolver.inFlight, "a finished query must leave the in-flight set")
	return resp
}

func (f *inFlightFixture) allow(t *testing.T, domain string, includeSubdomains bool) {
	t.Helper()
	require.NoError(t, f.server.AllowDomain(f.id, domain, includeSubdomains))
}

func (f *inFlightFixture) deny(t *testing.T, domain string) {
	t.Helper()
	require.NoError(t, f.server.DenyDomain(f.id, domain, false))
}

func (f *inFlightFixture) remove(t *testing.T, domain string) {
	t.Helper()
	require.NoError(t, f.server.RemoveDomain(f.id, domain))
}

const (
	allowlist = apiv1.DnsMode_DNS_MODE_ALLOWLIST
	denylist  = apiv1.DnsMode_DNS_MODE_DENYLIST
	passAll   = apiv1.DnsMode_DNS_MODE_DISABLED
)

func TestDNSInFlightAnswerSurvivesEditsThatKeepItsDecision(t *testing.T) {
	for _, tt := range []struct {
		name string
		mode apiv1.DnsMode
		edit func(*testing.T, *inFlightFixture)
	}{
		{"allow another domain", allowlist, func(t *testing.T, f *inFlightFixture) { f.allow(t, "new.example", true) }},
		{"deny another domain", allowlist, func(t *testing.T, f *inFlightFixture) { f.deny(t, "new.example") }},
		{"deny a sibling under the same owner", allowlist, func(t *testing.T, f *inFlightFixture) { f.deny(t, "mail.example.com") }},
		{"remove another domain", allowlist, func(t *testing.T, f *inFlightFixture) { f.remove(t, "other.example") }},
		{"edit and revert another domain", allowlist, func(t *testing.T, f *inFlightFixture) {
			f.deny(t, "other.example")
			f.remove(t, "other.example")
			f.allow(t, "other.example", false)
		}},
		{"replay the same policy", allowlist, func(t *testing.T, f *inFlightFixture) { f.replay(t, nil) }},
		{"replay with other rules changed", allowlist, func(t *testing.T, f *inFlightFixture) {
			f.replay(t, func(c *apiv1.DnsConfig) { c.AllowDomains, c.DenyDomains = c.AllowDomains[:1], nil })
		}},
		{"set the same mode", allowlist, func(t *testing.T, f *inFlightFixture) {
			require.NoError(t, f.server.SetDnsMode(f.id, allowlist))
		}},
		{"deny another domain in denylist mode", denylist, func(t *testing.T, f *inFlightFixture) { f.deny(t, "new.example") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newInFlightFixture(t, tt.mode)
			resp := f.lookup(t, "www.example.com", func() { tt.edit(t, f) })
			assert.Equal(t, dns.RcodeSuccess, resp.Rcode,
				"an edit of other domain rules must call renewInFlightLocked after it advances the generation")
			require.Len(t, resp.Answer, 1)
			admitted, _ := f.filter.dnsSnapshot()
			assert.Equal(t, []string{inFlightAnswer}, admitted)
		})
	}
}

func TestDNSInFlightAnswerRejectedWhenItsPolicyChanges(t *testing.T) {
	replayed := func(change func(*apiv1.DnsConfig)) func(*testing.T, *inFlightFixture) {
		return func(t *testing.T, f *inFlightFixture) { f.replay(t, change) }
	}
	replayedAndReverted := func(change func(*apiv1.DnsConfig)) func(*testing.T, *inFlightFixture) {
		return func(t *testing.T, f *inFlightFixture) {
			f.replay(t, change)
			f.replay(t, nil)
		}
	}
	setMode := func(modes ...apiv1.DnsMode) func(*testing.T, *inFlightFixture) {
		return func(t *testing.T, f *inFlightFixture) {
			for _, mode := range modes {
				require.NoError(t, f.server.SetDnsMode(f.id, mode))
			}
		}
	}
	for _, tt := range []struct {
		name string
		mode apiv1.DnsMode
		edit func(*testing.T, *inFlightFixture)
	}{
		{"remove the owning rule", allowlist, func(t *testing.T, f *inFlightFixture) { f.remove(t, "example.com") }},
		{"remove then restore the owning rule", allowlist, func(t *testing.T, f *inFlightFixture) {
			f.remove(t, "example.com")
			f.allow(t, "example.com", true)
		}},
		{"deny the name", allowlist, func(t *testing.T, f *inFlightFixture) { f.deny(t, "www.example.com") }},
		{"deny then allow the name", allowlist, func(t *testing.T, f *inFlightFixture) {
			f.deny(t, "www.example.com")
			f.remove(t, "www.example.com")
		}},
		{"deny then allow the name in full replays", allowlist, replayedAndReverted(func(c *apiv1.DnsConfig) {
			c.DenyDomains = append(c.DenyDomains, &apiv1.DomainEntry{Domain: "www.example.com"})
		})},
		{"narrow the owning rule", allowlist, func(t *testing.T, f *inFlightFixture) { f.allow(t, "example.com", false) }},
		{"narrow then widen the owning rule", allowlist, func(t *testing.T, f *inFlightFixture) {
			f.allow(t, "example.com", false)
			f.allow(t, "example.com", true)
		}},
		{"move ownership to a closer rule", allowlist, func(t *testing.T, f *inFlightFixture) { f.allow(t, "www.example.com", false) }},
		{"move ownership and back", allowlist, func(t *testing.T, f *inFlightFixture) {
			f.allow(t, "www.example.com", false)
			f.remove(t, "www.example.com")
		}},
		{"deny the name in denylist mode", denylist, func(t *testing.T, f *inFlightFixture) { f.deny(t, "www.example.com") }},
		{"drop to the denylist default owner", denylist, func(t *testing.T, f *inFlightFixture) { f.remove(t, "example.com") }},
		{"change mode", allowlist, setMode(denylist)},
		{"disable filtering", allowlist, setMode(passAll)},
		{"enable filtering", passAll, setMode(allowlist)},
		{"edit unused rules in disabled mode", passAll, func(t *testing.T, f *inFlightFixture) { f.deny(t, "other.example") }},
		{"change mode and back", allowlist, setMode(denylist, allowlist)},
		{"change to proxy mode and back", allowlist, setMode(apiv1.DnsMode_DNS_MODE_PROXY, allowlist)},
		{"distrust the upstream", allowlist, replayed(func(c *apiv1.DnsConfig) { c.UpstreamServers = []string{"192.0.2.53:53"} })},
		{"distrust the upstream in disabled mode", passAll, replayed(func(c *apiv1.DnsConfig) { c.UpstreamServers = []string{"192.0.2.53:53"} })},
		{"distrust then trust the upstream", allowlist, replayedAndReverted(func(c *apiv1.DnsConfig) { c.UpstreamServers = []string{"192.0.2.53:53"} })},
		{"fall back to the daemon upstream", allowlist, replayed(func(c *apiv1.DnsConfig) { c.UpstreamServers = nil })},
		{"prefer a new upstream", allowlist, replayed(func(c *apiv1.DnsConfig) {
			c.UpstreamServers = append([]string{"192.0.2.53:53"}, c.UpstreamServers...)
		})},
		{"add a fallback upstream", allowlist, replayed(func(c *apiv1.DnsConfig) { c.UpstreamServers = append(c.UpstreamServers, "192.0.2.53:53") })},
		{"lower max_ips_per_family", allowlist, replayed(func(c *apiv1.DnsConfig) { c.MaxIpsPerFamily = 2048 })},
		{"lower max_ips_per_response", allowlist, replayed(func(c *apiv1.DnsConfig) { c.MaxIpsPerResponse = 32 })},
		{"lower max_ips_per_policy_domain", allowlist, replayed(func(c *apiv1.DnsConfig) { c.MaxIpsPerPolicyDomain = 512 })},
		{"lower max_tracked_domains", allowlist, replayed(func(c *apiv1.DnsConfig) { c.MaxTrackedDomains = 512 })},
		{"lower max_ownership_edges", allowlist, replayed(func(c *apiv1.DnsConfig) { c.MaxOwnershipEdges = 4096 })},
		{"lower max_churn_units", allowlist, replayed(func(c *apiv1.DnsConfig) { c.MaxChurnUnits = 4096 })},
		{"lower then restore a limit", allowlist, replayedAndReverted(func(c *apiv1.DnsConfig) { c.MaxIpsPerResponse = 32 })},
		{"hold for restore", allowlist, func(t *testing.T, f *inFlightFixture) { f.resolver.setModeForRestore(allowlist) }},
		{"hold for restore then replay", allowlist, func(t *testing.T, f *inFlightFixture) {
			f.resolver.setModeForRestore(allowlist)
			f.replay(t, nil)
		}},
		{"quarantine", allowlist, func(t *testing.T, f *inFlightFixture) {
			require.NoError(t, f.server.quarantineAttachment(f.id, f.server.getAttachmentState(f.id)))
		}},
		{"quarantine by an ambiguous edit of another domain", allowlist, func(t *testing.T, f *inFlightFixture) {
			done, err := f.resolver.sink.BeginAdmission()
			require.NoError(t, err)
			require.NoError(t, f.resolver.sink.AdmitCanonicalResponse(dnsCanonicalAdmissionRequest{
				queryDomain: "other.example",
				owner:       dnsCanonicalPolicyOwner{kind: dnsOwnerRule, domain: "other.example"},
				records:     []dnsAdmissionRecord{{ip: net.ParseIP("192.0.2.47"), ttl: time.Minute}},
			}))
			done()
			f.filter.mu.Lock()
			f.filter.dnsRemoveErr = errors.Join(errors.New("remove failed"), filter.ErrDNSAllowRollback)
			f.filter.mu.Unlock()
			require.ErrorIs(t, f.server.RemoveDomain(f.id, "other.example"), filter.ErrDNSAllowRollback)
		}},
		{"detach", allowlist, func(t *testing.T, f *inFlightFixture) {
			_, err := f.server.Detach(context.Background(), &apiv1.DetachRequest{Id: f.id})
			require.NoError(t, err)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newInFlightFixture(t, tt.mode)
			resp := f.lookup(t, "www.example.com", func() { tt.edit(t, f) })
			assert.Equal(t, dns.RcodeServerFailure, resp.Rcode)
			assert.Empty(t, resp.Answer)
			admitted, _ := f.filter.dnsSnapshot()
			assert.NotContains(t, admitted, inFlightAnswer)
		})
	}
}

func TestDNSInFlightDenylistDefaultAnswerRejectedAfterARuleOwnedTheName(t *testing.T) {
	f := newInFlightFixture(t, denylist)
	resp := f.lookup(t, "plain.example", func() {
		// The default and the rule both own the name as plain.example, so only
		// the owner's kind tells them apart.
		f.allow(t, "plain.example", false)
		f.remove(t, "plain.example")
	})
	assert.Equal(t, dns.RcodeServerFailure, resp.Rcode)
	assert.Empty(t, resp.Answer)
	admitted, _ := f.filter.dnsSnapshot()
	assert.Empty(t, admitted)
}

func TestDNSInFlightProxyDecisionRejectedByAnyEdit(t *testing.T) {
	proxyMode := apiv1.DnsMode_DNS_MODE_PROXY
	for name, edit := range map[string]func(*DNSServer) error{
		"allow another domain": func(s *DNSServer) error { return s.AllowDomain("new.example", false) },
		"replay":               func(s *DNSServer) error { return s.ReplaceRules(proxyMode, nil, nil) },
		"set the same mode":    func(s *DNSServer) error { return s.SetMode(proxyMode) },
		"leave and re-enter": func(s *DNSServer) error {
			return errors.Join(s.SetMode(allowlist), s.AllowDomain("race.example", false), s.SetMode(proxyMode))
		},
	} {
		for _, allow := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/allow_%t", name, allow), func(t *testing.T) {
				sink := &recordingSink{}
				var server *DNSServer
				server = NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), sink,
					func(context.Context, string, string) (DnsProxyDecision, error) {
						// The edit lands after the control plane decides and before
						// the resolver acts on the decision.
						return DnsProxyDecision{Allow: allow, AddToFilter: allow, IPs: []string{inFlightAnswer}}, edit(server)
					})
				require.NoError(t, server.SetMode(proxyMode))
				resp := queryServer(server, "race.example", dns.TypeA)
				require.NotNil(t, resp)
				assert.Equal(t, dns.RcodeServerFailure, resp.Rcode)
				assert.Zero(t, sink.calls())
				assert.Empty(t, server.inFlight)
			})
		}
	}
}

func TestDNSInFlightQueryTrackedAfterAnEditStaysRejected(t *testing.T) {
	server := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), &recordingSink{}, nil)
	require.NoError(t, server.ReplaceRules(allowlist, []*apiv1.DomainEntry{{Domain: "race.example"}}, nil))
	snapshot, _, err := server.snapshotQuery("race.example")
	require.NoError(t, err)
	// These edits land before the query is tracked, so nothing checked them.
	require.NoError(t, server.DenyDomain("race.example", false))
	require.NoError(t, server.ReplaceRules(allowlist, []*apiv1.DomainEntry{{Domain: "race.example"}}, nil))
	server.trackInFlight(snapshot.inFlight)
	defer server.finishInFlight(snapshot.inFlight)
	require.NoError(t, server.AllowDomain("new.example", false))
	server.mu.RLock()
	defer server.mu.RUnlock()
	assert.False(t, server.queryStillCurrentLocked(snapshot))
}

// Holding inFlightMu stops an edit at its renewal. No reader may see the new
// generation until the renewal is done, so the edit must hold mu throughout.
func TestDNSInFlightRenewalHoldsThePolicyLock(t *testing.T) {
	for name, edit := range map[string]func(*DNSServer) error{
		"edit one domain": func(s *DNSServer) error { return s.AllowDomain("new.example", false) },
		"replay":          func(s *DNSServer) error { return s.ReplaceRules(allowlist, nil, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			server := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), &recordingSink{}, nil)
			require.NoError(t, server.SetMode(allowlist))
			before := server.generation
			server.inFlightMu.Lock()
			done := make(chan error, 1)
			go func() { done <- edit(server) }()
			// The edit has reached its renewal once mu stays locked.
			for locked := 0; locked < 100; time.Sleep(100 * time.Microsecond) {
				locked++
				if server.mu.TryRLock() {
					locked = 0
					generation := server.generation
					server.mu.RUnlock()
					if !assert.Equal(t, before, generation, "a reader ran between the edit and its renewal") {
						break
					}
				}
			}
			server.inFlightMu.Unlock()
			require.NoError(t, <-done)
			assert.Equal(t, before+1, server.generation)
		})
	}
}

// epochSink fails the test when an answer fetched in one allow epoch is
// admitted in another. The admission holds the policy read lease, so the epoch
// is stable for the duration of the check.
type epochSink struct {
	recordingSink
	t     *testing.T
	epoch *atomic.Uint32
}

func (s *epochSink) AdmitCanonicalResponse(req dnsCanonicalAdmissionRequest) error {
	for _, record := range req.records {
		assert.Equal(s.t, byte(s.epoch.Load()), record.ip.To4()[3],
			"an answer fetched before a denial was admitted after the domain was allowed again")
	}
	return s.recordingSink.AdmitCanonicalResponse(req)
}

func TestDNSInFlightAnswersNeverOutliveADenial(t *testing.T) {
	var epoch atomic.Uint32
	upstream := startUDPUpstream(t, func(w dns.ResponseWriter, req *dns.Msg) {
		fetched := fmt.Sprintf("192.0.2.%d", byte(epoch.Load()))
		time.Sleep(time.Duration(rand.Intn(2000)) * time.Microsecond)
		_ = w.WriteMsg(addressResponse(req, fetched))
	})
	sink := &epochSink{t: t, epoch: &epoch}
	server := NewDNSServer("att-1", "127.0.0.1:0", upstream, zerolog.Nop(), sink, nil)
	require.NoError(t, server.ReplaceRules(allowlist, []*apiv1.DomainEntry{{Domain: "race.example"}}, nil))

	stop := make(chan struct{})
	var workers sync.WaitGroup
	for range 16 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				select {
				case <-stop:
					return
				default:
					queryServer(server, "race.example", dns.TypeA)
				}
			}
		}()
	}
	for i := range 200 {
		require.NoError(t, server.AllowDomain("unrelated.example", i%2 == 0))
		time.Sleep(time.Millisecond)
		require.NoError(t, server.DenyDomain("race.example", false))
		// Admission of race.example is impossible while it is denied, so the
		// epoch changes with no admission in progress.
		epoch.Add(1)
		require.NoError(t, server.ReplaceRules(allowlist, []*apiv1.DomainEntry{{Domain: "race.example"}}, nil))
		time.Sleep(time.Millisecond)
	}
	close(stop)
	workers.Wait()
	assert.NotZero(t, sink.calls(), "some answers must survive between denials")
	assert.Empty(t, server.inFlight)
}
