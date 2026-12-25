package daemon

import (
	"errors"
	"fmt"
	"math"
	"math/rand"
	"net"
	"net/netip"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/danthegoodman1/netfence/pkg/filter"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// reconcileCountingSink counts the full ownership reconciliations behind
// domain edits.
type reconcileCountingSink struct {
	*dnsFilterSink
	reconciles int
}

func (s *reconcileCountingSink) ReconcilePolicy(limits dnsAdmissionLimits, churn dnsChurnLimits, domains map[string]struct{}, resolve dnsOwnershipResolver, authoritative bool) error {
	s.reconciles++
	return s.dnsFilterSink.ReconcilePolicy(limits, churn, domains, resolve, authoritative)
}

type domainEditFixture struct {
	server *Server
	id     string
	filter *fakeFilter
	dns    *DNSServer
	sink   *reconcileCountingSink
}

func newDomainEditFixture(t testing.TB, clock *fakeClock) *domainEditFixture {
	t.Helper()
	server, _, id, ff, dnsServer := newTestServerWithAttachment(t)
	server.now = clock.Now
	f := &domainEditFixture{server: server, id: id, filter: ff, dns: dnsServer,
		sink: &reconcileCountingSink{dnsFilterSink: dnsServer.sink.(*dnsFilterSink)}}
	dnsServer.sink = f.sink
	// Budgets are covered elsewhere. Lift them so only policy decides here.
	churn := dnsChurnLimits{maxUnits: math.MaxUint32, window: time.Minute}
	manager := f.sink.manager
	manager.churnLimits, manager.churnBudget, manager.workBudget = churn, newDNSChurnBudget(churn), newDNSChurnBudget(churn)
	dnsServer.churnCeiling, dnsServer.churnLimits = churn, churn
	return f
}

// admit follows the production snapshot and canonical admission handoff.
func (f *domainEditFixture) admit(query string, ttl time.Duration, ips ...string) error {
	snapshot, shouldResolve, err := f.dns.snapshotQuery(query)
	if err != nil || !shouldResolve || snapshot.mode == apiv1.DnsMode_DNS_MODE_DISABLED {
		return err
	}
	var records []dnsAdmissionRecord
	for _, ip := range ips {
		records = append(records, dnsAdmissionRecord{ip: net.ParseIP(ip), ttl: ttl})
	}
	return f.sink.AdmitCanonicalResponse(snapshot.canonicalAdmission(records))
}

func (f *domainEditFixture) configure(cfg *apiv1.DnsConfig) error {
	prepared, err := f.dns.prepareConfig(cfg)
	if err != nil {
		return err
	}
	return f.dns.applyPreparedRules(prepared)
}

func (e domainEdit) String() string {
	return fmt.Sprintf("%s(%q, %t)", [...]string{"remove", "allow", "deny"}[e.rule], e.domain, e.includeSubdomains)
}

func (e domainEdit) apply(s *DNSServer) error {
	switch e.rule {
	case domainDecisionAllow:
		return s.AllowDomain(e.domain, e.includeSubdomains)
	case domainDecisionDeny:
		return s.DenyDomain(e.domain, e.includeSubdomains)
	default:
		return s.RemoveDomain(e.domain)
	}
}

// reconcile applies the edit as a full config rewrite and reconciliation.
func (e domainEdit) reconcile(s *DNSServer) error {
	domain, err := validateAndNormalizeDomain(e.domain)
	if err != nil {
		return err
	}
	return s.mutateConfig(func(cfg *apiv1.DnsConfig) error {
		switch e.rule {
		case domainDecisionAllow:
			cfg.AllowDomains = upsertDomainEntry(cfg.AllowDomains, domain, e.includeSubdomains)
		case domainDecisionDeny:
			cfg.DenyDomains = upsertDomainEntry(cfg.DenyDomains, domain, e.includeSubdomains)
		default:
			cfg.AllowDomains = removeDomainEntry(cfg.AllowDomains, domain)
			cfg.DenyDomains = removeDomainEntry(cfg.DenyDomains, domain)
		}
		return nil
	})
}

func TestDomainEditReconcilesOnlyAffectedOwnership(t *testing.T) {
	const allow, deny, remove = domainDecisionAllow, domainDecisionDeny, domainDecisionNone
	allowlist, denylist, proxy := apiv1.DnsMode_DNS_MODE_ALLOWLIST, apiv1.DnsMode_DNS_MODE_DENYLIST, apiv1.DnsMode_DNS_MODE_PROXY
	apiRule := dnsPolicyOwner{kind: dnsOwnerRule, domain: "a.example"}
	// Every case owns an address for api.a.example, which a.example allows with
	// its subdomains. A zero owner means the edit releases that address.
	for _, tt := range []struct {
		name       string
		mode       apiv1.DnsMode
		edit       domainEdit
		reconciles int
		owner      dnsPolicyOwner
	}{
		{"unrelated allow", allowlist, domainEdit{allow, "b.example", true}, 0, apiRule},
		{"unrelated deny", denylist, domainEdit{deny, "b.example", true}, 0, apiRule},
		{"label suffix is not a parent", allowlist, domainEdit{deny, "example.a.example", true}, 0, apiRule},
		{"shared string suffix is not a parent", allowlist, domainEdit{deny, "i.a.example", true}, 0, apiRule},
		{"missing rule removal", allowlist, domainEdit{remove, "b.example", false}, 0, apiRule},
		{"identical allow", allowlist, domainEdit{allow, "A.example.", true}, 1, apiRule},
		{"parent without subdomains", allowlist, domainEdit{deny, "example", false}, 1, apiRule},
		{"parent with subdomains", allowlist, domainEdit{deny, "example", true}, 1, apiRule},
		{"root with subdomains", allowlist, domainEdit{deny, ".", true}, 1, apiRule},
		{"exact allow takes ownership", allowlist, domainEdit{allow, "api.a.example", false}, 1, dnsPolicyOwner{kind: dnsOwnerRule, domain: "api.a.example"}},
		{"exact deny", allowlist, domainEdit{deny, "api.a.example", false}, 1, dnsPolicyOwner{}},
		{"deny wins the tie", allowlist, domainEdit{deny, "a.example", true}, 1, dnsPolicyOwner{}},
		{"subdomain flag cleared", allowlist, domainEdit{allow, "a.example", false}, 1, dnsPolicyOwner{}},
		{"owner removed", allowlist, domainEdit{remove, "a.example", false}, 1, dnsPolicyOwner{}},
		{"owner removed from denylist", denylist, domainEdit{remove, "a.example", false}, 1, dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: "api.a.example"}},
		{"proxy releases every answer", proxy, domainEdit{allow, "b.example", false}, 1, dnsPolicyOwner{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newDomainEditFixture(t, newFakeClock())
			require.NoError(t, f.configure(&apiv1.DnsConfig{Mode: tt.mode,
				AllowDomains: []*apiv1.DomainEntry{{Domain: "a.example", IncludeSubdomains: true}}}))
			require.NoError(t, f.admit("api.a.example", time.Minute, "192.0.2.1"))
			f.sink.reconciles = 0

			require.NoError(t, tt.edit.apply(f.dns))

			require.Equal(t, tt.reconciles, f.sink.reconciles)
			assertDNSOwnershipIndexes(t, f.sink.manager)
			exact, _ := f.filter.dnsSnapshot()
			if tt.owner == (dnsPolicyOwner{}) {
				require.Empty(t, exact)
				return
			}
			require.Equal(t, []string{"192.0.2.1"}, exact)
			_, owned := f.sink.manager.entries[netip.MustParseAddr("192.0.2.1")].owners.get(dnsOwnershipKey{query: "api.a.example", owner: tt.owner})
			require.True(t, owned)
		})
	}
}

// A bulk load of single edits must never reconcile, whatever its size.
func TestDomainEditsLoadPolicyWithoutReconciling(t *testing.T) {
	f := newDomainEditFixture(t, newFakeClock())
	require.NoError(t, f.configure(&apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST, MaxTrackedDomains: 100}))
	f.sink.reconciles = 0
	for i := 0; i < 100; i++ {
		require.NoError(t, f.server.AllowDomain(f.id, fmt.Sprintf("d%d.example", i), i%2 == 0))
	}
	require.Zero(t, f.sink.reconciles)

	err := f.server.AllowDomain(f.id, "over.example", false)
	require.EqualError(t, err, "DNS policy contains 101 unique domains, total tracked-domain limit is 100")
	require.NotContains(t, f.dns.allowedDomains, "over.example")
	require.NotContains(t, f.sink.manager.policyDomains, "over.example")

	f.sink.reconciles = 0
	require.NoError(t, f.server.DenyDomain(f.id, "d0.example", false), "a configured domain uses no new slot")
	require.NoError(t, f.server.RemoveDomain(f.id, "d0.example"))
	require.NoError(t, f.server.AllowDomain(f.id, "over.example", false))
	require.Zero(t, f.sink.reconciles)
	assertDNSOwnershipIndexes(t, f.sink.manager)
}

// The daemon can apply a burst of edits before its send loop runs once, and
// still reports every outcome. A full queue drops results; it never delays an
// edit.
func TestDomainEditBurstReportsEveryResult(t *testing.T) {
	f := newDomainEditFixture(t, newFakeClock())
	require.NoError(t, f.configure(&apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST}))
	client := NewControlPlaneClient("", f.server, zerolog.Nop(), nil, 0, nil)
	allow := func(commandID, domain string) {
		client.handleCommand(&apiv1.ControlCommand{Id: f.id, CommandId: commandID,
			Command: &apiv1.ControlCommand_AllowDomain{AllowDomain: &apiv1.DomainEntry{Domain: domain}}})
	}
	const burst = 5000
	for i := 0; i < burst; i++ {
		allow(fmt.Sprint(i), [...]string{"a.example", "bad..name"}[i%2])
	}
	client.SendUnsubscribed(&apiv1.Unsubscribed{Id: f.id})
	require.Len(t, client.sendCh, burst+1)
	for i, result := range drainCommandResults(t, client) {
		require.Equal(t, fmt.Sprint(i), result.CommandId)
		require.Equal(t, i%2 == 0, result.Success)
	}

	for client.enqueue(outboundEvent{event: &apiv1.DaemonEvent{}}) {
	}
	allow("dropped", "b.example")
	require.Contains(t, f.dns.allowedDomains, "b.example")
	require.Empty(t, drainCommandResults(t, client))
}

// Every edit closes an expired allow at once, whichever domain it names.
func TestDomainEditRemovesExpiredOwnership(t *testing.T) {
	for _, edit := range []domainEdit{
		{domainDecisionAllow, "b.example", false},
		{domainDecisionDeny, "api.a.example", false},
		{domainDecisionNone, "b.example", false},
	} {
		t.Run(edit.String(), func(t *testing.T) {
			clock := newFakeClock()
			f := newDomainEditFixture(t, clock)
			require.NoError(t, f.configure(&apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST,
				AllowDomains: []*apiv1.DomainEntry{{Domain: "a.example", IncludeSubdomains: true}}}))
			require.NoError(t, f.admit("www.a.example", 2*time.Minute, "192.0.2.1"))
			require.NoError(t, f.admit("api.a.example", time.Minute, "192.0.2.1"))
			shared := netip.MustParseAddr("192.0.2.1")
			clock.Advance(time.Minute)
			require.NoError(t, edit.apply(f.dns))
			owners := f.sink.manager.entries[shared].owners
			require.Equal(t, 1, owners.len(), "only the live query keeps the shared address")
			clock.Advance(time.Minute)
			require.NoError(t, edit.apply(f.dns))
			exact, _ := f.filter.dnsSnapshot()
			require.Empty(t, exact)
			assertDNSOwnershipIndexes(t, f.sink.manager)
		})
	}
}

// A restart leaves pinned addresses without an owner until the first
// authoritative policy, and edits reconcile until then.
func TestDomainEditReconcilesDuringRestore(t *testing.T) {
	f := newDomainEditFixture(t, newFakeClock())
	f.filter.dnsAllowed = []string{"192.0.2.1"}
	require.NoError(t, f.sink.SeedPinned())
	f.dns.setModeForRestore(apiv1.DnsMode_DNS_MODE_ALLOWLIST)
	require.NoError(t, f.dns.AllowDomain("a.example", true))
	require.NoError(t, f.admit("a.example", time.Minute, "192.0.2.1"))
	require.NoError(t, f.dns.AllowDomain("b.example", false))
	require.Equal(t, 2, f.sink.reconciles)
	exact, _ := f.filter.dnsSnapshot()
	require.Equal(t, []string{"192.0.2.1"}, exact)

	require.NoError(t, f.configure(&apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST,
		AllowDomains: []*apiv1.DomainEntry{{Domain: "a.example"}}}))
	f.sink.reconciles = 0
	require.NoError(t, f.dns.AllowDomain("b.example", false))
	require.Zero(t, f.sink.reconciles)
}

// An ambiguous exact-map write closes the attachment to every later edit,
// including one that would change the rule maps alone.
func TestDomainEditRefusedInQuarantine(t *testing.T) {
	f := newDomainEditFixture(t, newFakeClock())
	require.NoError(t, f.configure(&apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST,
		AllowDomains: []*apiv1.DomainEntry{{Domain: "a.example"}}}))
	require.NoError(t, f.server.AllowDomain(f.id, "b.example", false))
	require.NoError(t, f.admit("a.example", time.Minute, "192.0.2.1"))
	f.filter.dnsRemoveErr = errors.Join(errors.New("ambiguous exact remove"), filter.ErrDNSAllowRollback)
	require.ErrorIs(t, f.server.RemoveDomain(f.id, "a.example"), filter.ErrDNSAllowRollback)
	f.filter.dnsRemoveErr = nil
	before, _ := f.snapshot(t, nil)
	require.ErrorContains(t, f.server.RemoveDomain(f.id, "b.example"), "not accepting mutations")
	after, config := f.snapshot(t, nil)
	require.Equal(t, before, after)
	require.Len(t, config.AllowDomains, 2)
}

// Edits in PROXY and DISABLED mode always reconcile.
func TestDomainEditReconcilesOutsideRuleModes(t *testing.T) {
	for _, mode := range []apiv1.DnsMode{apiv1.DnsMode_DNS_MODE_PROXY, apiv1.DnsMode_DNS_MODE_DISABLED} {
		f := newDomainEditFixture(t, newFakeClock())
		require.NoError(t, f.configure(&apiv1.DnsConfig{Mode: mode}))
		f.sink.reconciles = 0
		require.NoError(t, f.server.AllowDomain(f.id, "a.example", false))
		require.Equal(t, 1, f.sink.reconciles, mode)
	}
}

// Readers hold only s.mu's read side while edits write the maps in place. The
// race detector checks the exclusion; the assertions check that no reader sees
// an unrelated decision move.
func TestDomainEditConcurrentReaders(t *testing.T) {
	f := newDomainEditFixture(t, newFakeClock())
	require.NoError(t, f.configure(&apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST,
		AllowDomains: []*apiv1.DomainEntry{{Domain: "a.example", IncludeSubdomains: true}}}))
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for i := 0; i < 4; i++ {
		query := fmt.Sprintf("r%d.a.example", i)
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				snapshot, resolve, err := f.dns.snapshotQuery(query)
				if err != nil || !resolve || snapshot.owner.domain != "a.example" {
					t.Errorf("unrelated edit moved %s: %+v, %t, %v", query, snapshot, resolve, err)
					return
				}
				if err := f.dns.addIPToFilter(query, net.ParseIP("192.0.2.1"), 32, 60); err != nil {
					t.Error(err)
					return
				}
				f.dns.mu.RLock()
				_ = f.dns.currentConfigLocked()
				f.dns.mu.RUnlock()
			}
		}()
	}
	for i := 0; i < 500; i++ {
		domain := fmt.Sprintf("d%d.example", i%50)
		require.NoError(t, f.server.AllowDomain(f.id, domain, i%2 == 0))
		require.NoError(t, f.server.DenyDomain(f.id, domain, i%3 == 0))
		require.NoError(t, f.server.RemoveDomain(f.id, domain))
	}
	close(stop)
	readers.Wait()
	assertDNSOwnershipIndexes(t, f.sink.manager)
}

type domainEditState struct {
	generation uint64
	decisions  map[string]dnsPolicyDecision
	owned      []string
	exact      []string
	policy     map[string]struct{}
	limits     dnsAdmissionLimits
	churn      dnsChurnLimits
	spent      [2]uint64 // churn and work units in the current window
	stats      dnsOwnershipStats
}

// snapshot captures the config and everything an edit can move: decisions,
// ownership edges, exact-map contents, limits, and counters.
func (f *domainEditFixture) snapshot(t *testing.T, queries []string) (domainEditState, *apiv1.DnsConfig) {
	t.Helper()
	f.dns.mu.RLock()
	defer f.dns.mu.RUnlock()
	state := domainEditState{generation: f.dns.generation, decisions: make(map[string]dnsPolicyDecision),
		policy: f.sink.manager.policyDomains, limits: f.sink.manager.limits, churn: f.sink.manager.churnLimits, stats: f.sink.manager.stats()}
	state.spent = [2]uint64{f.sink.manager.churnBudget.activeUnits, f.sink.manager.workBudget.activeUnits}
	state.exact, _ = f.filter.dnsSnapshot()
	sort.Strings(state.exact)
	for _, query := range queries {
		decision, err := f.dns.queryDecisionLocked(query)
		require.NoError(t, err)
		state.decisions[query] = decision
	}
	for addr, entry := range f.sink.manager.entries {
		entry.owners.eachObserved(func(edge dnsOwnershipKey, deadline, observed time.Time) {
			state.owned = append(state.owned, fmt.Sprint(addr, edge, deadline.UnixNano(), observed.UnixNano(), entry.lastObserved.UnixNano()))
		})
	}
	sort.Strings(state.owned)
	return state, f.dns.currentConfigLocked()
}

// TestDomainEditMatchesFullReconciliation replays random histories on two
// attachments. One uses the public edits; the other rewrites and reconciles
// the full config each time. After every step, the two must agree on the error,
// the config, and everything snapshot captures.
func TestDomainEditMatchesFullReconciliation(t *testing.T) {
	raw := []string{".", "com", "example.com", "a.example.com", "b.a.example.com", "c.b.a.example.com", "ample.com",
		`x\.example.com`, "test", "a.test", "b.test", "net", "z.net", "y.z.net", "a", "org"}
	queries := make([]string, len(raw))
	for i, name := range raw {
		var err error
		queries[i], err = validateAndNormalizeDomain(name)
		require.NoError(t, err)
	}
	spellings := append([]string{"Example.COM.", "a.example.com.", `\097.test`, "", "bad..name", "."}, raw...)
	modes := []apiv1.DnsMode{apiv1.DnsMode_DNS_MODE_ALLOWLIST, apiv1.DnsMode_DNS_MODE_DENYLIST,
		apiv1.DnsMode_DNS_MODE_ALLOWLIST, apiv1.DnsMode_DNS_MODE_DENYLIST, apiv1.DnsMode_DNS_MODE_PROXY, apiv1.DnsMode_DNS_MODE_DISABLED}
	upstreams := [][]string{nil, {" 192.0.2.53:053"}, {"[2001:DB8::53]:53", "192.0.2.53:53", "192.0.2.53:53"}}
	ips := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6", "2001:db8::1", "2001:db8::2", "2001:db8::3"}

	var inPlace, reconciled, rejected int
	for seed := int64(1); seed <= 12; seed++ {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			clock := newFakeClock()
			got, want := newDomainEditFixture(t, clock), newDomainEditFixture(t, clock)
			both := [2]*domainEditFixture{got, want}
			if seed%2 == 0 {
				for _, f := range both {
					f.filter.dnsAllowed = []string{"198.51.100.1", "2001:db8::1"}
					require.NoError(t, f.sink.SeedPinned())
					f.dns.setModeForRestore(apiv1.DnsMode_DNS_MODE_ALLOWLIST)
				}
			}
			domains := func() (entries []*apiv1.DomainEntry) {
				for _, i := range rng.Perm(len(raw))[:rng.Intn(4)] {
					entries = append(entries, &apiv1.DomainEntry{Domain: raw[i], IncludeSubdomains: rng.Intn(2) == 0})
				}
				return entries
			}
			for step := 0; step < 1500; step++ {
				var action string
				var errs [2]error
				switch roll := rng.Intn(100); {
				case roll < 48:
					edit := domainEdit{domainDecision(rng.Intn(3)), spellings[rng.Intn(len(spellings))], rng.Intn(2) == 0}
					action = edit.String()
					if rng.Intn(8) == 0 {
						action += " with a failing exact map"
						for _, f := range both {
							f.filter.dnsRemoveErr = errors.New("injected remove failure")
						}
					}
					before := got.sink.reconciles
					errs = [2]error{edit.apply(got.dns), edit.reconcile(want.dns)}
					got.filter.dnsRemoveErr, want.filter.dnsRemoveErr = nil, nil
					switch {
					case errs[0] != nil:
						rejected++
					case got.sink.reconciles == before:
						inPlace++
					default:
						reconciled++
					}
				case roll < 80:
					query, ttl := queries[rng.Intn(len(queries))], time.Duration(1+rng.Intn(180))*time.Second
					var answer []string
					for _, i := range rng.Perm(len(ips))[:1+rng.Intn(3)] {
						answer = append(answer, ips[i])
					}
					action = fmt.Sprintf("admit(%q, %s, %v)", query, ttl, answer)
					for i, f := range both {
						errs[i] = f.admit(query, ttl, answer...)
					}
				case roll < 94:
					clock.Advance(time.Duration(rng.Intn(27)-2) * time.Second)
					action = "advance"
					if rng.Intn(2) == 0 {
						action = "advance and expire"
						for i, f := range both {
							errs[i] = f.sink.Expire(clock.Now())
						}
					}
				case roll < 98:
					cfg := &apiv1.DnsConfig{Mode: modes[rng.Intn(len(modes))], AllowDomains: domains(), DenyDomains: domains(),
						MaxTrackedDomains: uint32(6 + rng.Intn(12)), MaxIpsPerPolicyDomain: uint32(3 + rng.Intn(8)),
						MaxChurnUnits: uint32(rng.Intn(2)) << 30, UpstreamServers: upstreams[rng.Intn(len(upstreams))]}
					action = fmt.Sprintf("configure(%v)", cfg)
					for i, f := range both {
						errs[i] = f.configure(cfg)
					}
				default:
					mode := modes[rng.Intn(len(modes))]
					action = fmt.Sprintf("mode(%s)", mode)
					for i, f := range both {
						errs[i] = f.dns.SetMode(mode)
					}
				}
				require.Equal(t, fmt.Sprint(errs[1]), fmt.Sprint(errs[0]), "step %d: %s", step, action)
				gotState, gotConfig := got.snapshot(t, queries)
				wantState, wantConfig := want.snapshot(t, queries)
				require.Equal(t, wantState, gotState, "step %d: %s", step, action)
				require.True(t, proto.Equal(wantConfig, gotConfig), "step %d: %s: config %v, want %v", step, action, gotConfig, wantConfig)
				assertDNSOwnershipIndexes(t, got.sink.manager)
			}
		})
	}
	t.Logf("edits: %d in place, %d reconciled, %d rejected", inPlace, reconciled, rejected)
	for _, covered := range []int{inPlace, reconciled, rejected} {
		require.Greater(t, covered, 1000, "the random histories must cover every outcome")
	}
}
