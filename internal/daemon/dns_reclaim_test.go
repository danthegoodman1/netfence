package daemon

import (
	"container/heap"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/danthegoodman1/netfence/pkg/filter"
)

// dnsSetFilter is an exact map which costs O(changes), logs each transaction
// and rejects one that disagrees with its membership.
type dnsSetFilter struct {
	fakeFilter
	keys       map[netip.Addr]struct{}
	occupancy  filter.DNSAllowOccupancy
	err        error
	log        []string
	disableLog bool
}

func newDNSSetFilter(capacity uint32) *dnsSetFilter {
	return &dnsSetFilter{
		keys:      make(map[netip.Addr]struct{}),
		occupancy: filter.DNSAllowOccupancy{IPv4Capacity: capacity, IPv6Capacity: capacity},
	}
}

func (f *dnsSetFilter) DNSAllowOccupancy() (filter.DNSAllowOccupancy, error) { return f.occupancy, nil }

func (f *dnsSetFilter) DNSAllowedIPs() ([]net.IP, error) {
	var ips []net.IP
	for addr := range f.keys {
		ips = append(ips, net.IP(addr.AsSlice()))
	}
	return ips, nil
}

func (f *dnsSetFilter) AddDNSAllowedIPs(ips []net.IP) error {
	return f.ReplaceDNSAllowedIPs(nil, ips)
}

func (f *dnsSetFilter) RemoveDNSAllowedIPs(ips []net.IP) error {
	return f.ReplaceDNSAllowedIPs(ips, nil)
}

func (f *dnsSetFilter) ReplaceDNSAllowedIPs(remove, add []net.IP) error {
	if !f.disableLog {
		f.log = append(f.log, fmt.Sprintf("-%v +%v err=%v", remove, add, f.err))
	}
	if f.err != nil {
		return f.err
	}
	count := func(addr netip.Addr) *uint32 {
		if addr.Is4() {
			return &f.occupancy.IPv4Entries
		}
		return &f.occupancy.IPv6Entries
	}
	for _, ip := range remove {
		addr, _ := canonicalDNSAddr(ip)
		if _, ok := f.keys[addr]; !ok {
			return fmt.Errorf("removing absent key %s", addr)
		}
		delete(f.keys, addr)
		*count(addr)--
	}
	for _, ip := range add {
		addr, _ := canonicalDNSAddr(ip)
		if _, ok := f.keys[addr]; ok {
			return fmt.Errorf("adding present key %s", addr)
		}
		f.keys[addr] = struct{}{}
		*count(addr)++
	}
	if f.occupancy.IPv4Entries > f.occupancy.IPv4Capacity || f.occupancy.IPv6Entries > f.occupancy.IPv6Capacity {
		return filter.ErrDNSAllowCapacity
	}
	return nil
}

// dnsReclaimHistory decodes a byte string into one random history of
// admissions, expiry, policy changes, clock steps and injected map failures. It
// runs the history twice: the reference takes the full plan every time, and the
// other manager plans from the index whenever it can.
type dnsReclaimHistory struct {
	data                []byte
	reference, indexed  *dnsOwnershipManager
	referenceF, indexF  *dnsSetFilter
	now                 time.Time
	limits              dnsAdmissionLimits
	restored            []net.IP
	reached             map[string]int
	sharedOwnerFraction int
}

func (h *dnsReclaimHistory) pick(n int) int {
	if len(h.data) == 0 {
		return 0
	}
	b := h.data[0]
	h.data = h.data[1:]
	return int(b) % n
}

func (h *dnsReclaimHistory) between(low, high int) uint32 { return uint32(low + h.pick(high-low+1)) }

func (h *dnsReclaimHistory) ip() net.IP {
	n := h.pick(72)
	if n%3 == 0 {
		return netip.MustParseAddr(fmt.Sprintf("2001:db8::%x", 1+n/3)).AsSlice()
	}
	return net.IPv4(192, 0, 2, byte(1+n/3)).To4()
}

// both runs one operation against each manager with the same injected error.
func (h *dnsReclaimHistory) both(injected error, run func(*dnsOwnershipManager) (dnsAdmissionOutcome, error)) (dnsAdmissionOutcome, error, error) {
	h.referenceF.err, h.indexF.err = injected, injected
	want, wantErr := run(h.reference)
	got, gotErr := run(h.indexed)
	h.referenceF.err, h.indexF.err = nil, nil
	if got != want || fmt.Sprint(gotErr) != fmt.Sprint(wantErr) {
		return want, wantErr, fmt.Errorf("got %+v, %v; want %+v, %v", got, gotErr, want, wantErr)
	}
	return want, wantErr, nil
}

func runDNSReclaimHistory(data []byte, reached map[string]int) error {
	h := &dnsReclaimHistory{data: data, reached: reached}
	h.limits = dnsAdmissionLimits{h.between(3, 14), 6, h.between(2, 12), h.between(3, 14), h.between(8, 40)}
	capacity := h.limits.maxIPsPerFamily + h.between(0, 3)
	churn := []uint32{40, 400, 1 << 20}[h.pick(3)]
	h.sharedOwnerFraction = h.pick(3)
	var restored []net.IP
	if h.pick(3) == 0 {
		for i := h.pick(int(capacity)); i > 0; i-- {
			restored = append(restored, h.ip())
		}
	}
	if err := h.start(capacity, churn, restored); err != nil {
		return err
	}
	for step := 0; len(h.data) != 0; step++ {
		operation, err := h.step()
		if err == nil {
			err = h.compare()
		}
		if err != nil {
			return fmt.Errorf("step %d, %s: %w", step, operation, err)
		}
	}
	return nil
}

// start gives both managers an exact map which already holds the restored keys.
func (h *dnsReclaimHistory) start(capacity, churn uint32, restored []net.IP) error {
	h.now = time.Date(2026, 7, 19, 0, 0, 0, 0, time.UTC)
	h.referenceF, h.indexF = newDNSSetFilter(capacity), newDNSSetFilter(capacity)
	for _, ip := range restored {
		if addr, _ := canonicalDNSAddr(ip); !containsDNSKey(h.indexF, addr) {
			_, _ = h.referenceF.AddDNSAllowedIPs([]net.IP{ip}), h.indexF.AddDNSAllowedIPs([]net.IP{ip})
			h.restored = append(h.restored, ip)
		}
	}
	for _, side := range []struct {
		manager **dnsOwnershipManager
		filter  *dnsSetFilter
	}{{&h.reference, h.referenceF}, {&h.indexed, h.indexF}} {
		manager, err := newDNSOwnershipManagerWithChurn(side.filter, h.limits, dnsChurnLimits{maxUnits: churn, window: time.Minute}, time.Second, func() time.Time { return h.now })
		if err != nil {
			return err
		}
		if err := manager.seedPinned(); err != nil {
			return err
		}
		*side.manager = manager
	}
	h.reference.reclaimOff = true
	return nil
}

func containsDNSKey(f *dnsSetFilter, addr netip.Addr) bool {
	_, ok := f.keys[addr]
	return ok || (addr.Is4() && f.occupancy.IPv4Entries == f.occupancy.IPv4Capacity) ||
		(addr.Is6() && f.occupancy.IPv6Entries == f.occupancy.IPv6Capacity)
}

func (h *dnsReclaimHistory) step() (string, error) {
	switch n := h.pick(80); {
	case n < 20:
	case n < 40:
		h.now = h.now.Add(time.Duration(n%3) * time.Millisecond)
	case n < 79:
		h.now = h.now.Add(time.Duration(n%4) * time.Second)
	default:
		h.now = h.now.Add(-time.Second)
	}
	switch operation := h.pick(40); {
	case operation == 0:
		return "reconcile", h.reconcile()
	case operation < 5:
		var injected error
		if h.pick(4) == 0 {
			injected = errors.New("injected")
		}
		before := len(h.reference.entries)
		_, _, err := h.both(injected, func(m *dnsOwnershipManager) (dnsAdmissionOutcome, error) {
			return dnsAdmissionOutcome{}, m.expire(h.now)
		})
		if len(h.reference.entries) < before {
			h.reached["expired"]++
		}
		return "expire", err
	default:
		return h.admit()
	}
}

// reconcile remaps owners, drops some queries and moves limits.
func (h *dnsReclaimHistory) reconcile() error {
	policy := map[string]struct{}{}
	for i := h.pick(3); i > 0; i-- {
		policy[fmt.Sprintf("q%d.example", h.pick(30))] = struct{}{}
	}
	limits := h.limits
	limits.maxTrackedDomains += h.between(0, 2)
	limits.maxOwnershipEdges += h.between(0, 4)
	salt, authoritative := h.pick(5), h.pick(4) == 0
	_, err, mismatch := h.both(nil, func(m *dnsOwnershipManager) (dnsAdmissionOutcome, error) {
		return dnsAdmissionOutcome{}, m.reconcile(limits, policy, func(query string) (dnsPolicyOwner, bool) {
			hash := int(query[1]) + salt
			if hash%3 == 0 {
				return dnsPolicyOwner{kind: dnsOwnerRule, domain: "example"}, hash%5 != 0
			}
			return dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: query}, hash%5 != 0
		}, authoritative)
	})
	if err == nil {
		h.reached["reconciled"]++
	}
	return mismatch
}

func (h *dnsReclaimHistory) admit() (string, error) {
	query := fmt.Sprintf("q%d.example", h.pick(30))
	owner := dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: query}
	if h.pick(3) < h.sharedOwnerFraction {
		owner = dnsPolicyOwner{kind: dnsOwnerRule, domain: fmt.Sprintf("o%d.example", h.pick(2))}
	}
	req := dnsAdmissionRequest{queryDomain: query, owner: owner}
	if h.pick(24) == 0 {
		// A host may resolve under the name of the restored edge.
		req.queryDomain = "__netfence_restored__"
		if len(h.restored) != 0 {
			req.records = []dnsAdmissionRecord{{ip: h.restored[h.pick(len(h.restored))], ttl: time.Hour}}
		}
	}
	for i := h.between(1, 5); i > 0; i-- {
		req.records = append(req.records, dnsAdmissionRecord{ip: h.ip(), ttl: time.Duration(h.between(1, 12)) * time.Second})
	}
	var injected error
	if h.pick(12) == 0 {
		injected = filter.ErrDNSAllowCapacity
	}
	// Short histories meet the index, and its audit, far more often than an
	// attachment does.
	if h.pick(4) != 0 {
		h.indexed.reclaimRest = 0
	}
	if h.pick(16) == 0 {
		h.indexed.reclaimPlans = dnsReclaimAuditPeriod - 1
	}
	return fmt.Sprintf("admit %+v", req), h.request(req, injected)
}

func (h *dnsReclaimHistory) request(req dnsAdmissionRequest, injected error) error {
	m := h.reference
	expired := len(m.entries) != 0 && !reflect.DeepEqual(m.entries, projectUnexpiredDNSOwnedEntries(m.entries, h.now))
	domains, owned, evictions := m.trackedDomains, m.ownerIPRefs[req.owner], m.lruEvictions
	plans := h.indexed.reclaimPlans
	outcome, err, mismatch := h.both(injected, func(m *dnsOwnershipManager) (dnsAdmissionOutcome, error) {
		return m.admitDetailed(req)
	})
	mark := func(name string, reached bool) {
		if reached {
			h.reached[name]++
		}
	}
	indexed := h.indexed.reclaimPlans != plans
	audited := indexed && h.indexed.reclaimPlans%dnsReclaimAuditPeriod == 0
	planned := err == nil && outcome.resolvedPressure&dnsWorkPressure != 0
	domain := domains == uint64(m.limits.maxTrackedDomains)
	owner := owned.uniqueLen() == int(m.limits.maxIPsPerPolicyDomain)
	mark("audit", audited)
	mark("index after expiry", indexed && !audited && err == nil && expired)
	mark("index at the domain limit", indexed && !audited && err == nil && domain && !owner)
	mark("index at the owner limit", indexed && !audited && err == nil && !domain && owner)
	mark("index at both limits", indexed && !audited && err == nil && domain && owner)
	mark("index evicts", indexed && !audited && m.lruEvictions != evictions)
	mark("index meets a churn error", indexed && !audited && errors.Is(err, errDNSAdmissionBudget))
	mark("index meets a map error", indexed && !audited && errors.Is(err, filter.ErrDNSAllowCapacity))
	mark("full plan", !indexed && planned)
	mark("full plan rejects", !indexed && errors.Is(err, errDNSAdmissionCapacity))
	mark("work error", errors.Is(err, errDNSAdmissionWorkBudget))
	if h.indexed.reclaimOff {
		return errors.Join(mismatch, errors.New("the audit switched the index off"))
	}
	return mismatch
}

// compare requires identical graphs, recency, aggregates, ledgers and exact-map
// transactions, and a coherent index.
func (h *dnsReclaimHistory) compare() error {
	want, got := h.reference, h.indexed
	aggregates := func(m *dnsOwnershipManager) string {
		return fmt.Sprint(m.normalIPv4, m.normalIPv6, m.physicalIPv4, m.physicalIPv6, m.edgeCount, m.trackedDomains,
			m.lruEvictions, m.highWater4, m.highWater6, m.lastClock, m.stats(), m.queryRefs,
			m.churnBudget.activeUnits, m.churnBudget.buckets[m.churnBudget.head:],
			m.workBudget.activeUnits, m.workBudget.buckets[m.workBudget.head:])
	}
	if err := compareDNSGraphs(got.entries, want.entries); err != nil {
		return err
	}
	if a, b := aggregates(got), aggregates(want); a != b {
		return fmt.Errorf("aggregates\n got %s\nwant %s", a, b)
	}
	if a, b := snapshotOwnerIPRefs(got.ownerIPRefs), snapshotOwnerIPRefs(want.ownerIPRefs); !reflect.DeepEqual(a, b) {
		return fmt.Errorf("owner references\n got %v\nwant %v", a, b)
	}
	if !reflect.DeepEqual(h.indexF.log, h.referenceF.log) {
		return fmt.Errorf("exact-map transactions\n got %v\nwant %v", h.indexF.log, h.referenceF.log)
	}
	h.indexF.log, h.referenceF.log = nil, nil
	return checkDNSReclaimIndex(got)
}

func compareDNSGraphs(got, want map[netip.Addr]dnsOwnedIP) error {
	if len(got) != len(want) {
		return fmt.Errorf("graph holds %d addresses, want %d", len(got), len(want))
	}
	for addr, wanted := range want {
		entry := got[addr]
		same := entry.addr == addr && entry.lastObserved.Equal(wanted.lastObserved) && entry.owners.len() == wanted.owners.len()
		wanted.owners.eachObserved(func(key dnsOwnershipKey, deadline, observed time.Time) {
			kept, owned := entry.owners.get(key)
			same = same && owned && kept.Equal(deadline) && entry.owners.observed(key).Equal(observed)
		})
		if !same {
			return fmt.Errorf("graph at %s: got %+v, want %+v", addr, entry, wanted)
		}
	}
	return nil
}

// checkDNSReclaimIndex compares every filled queue with one filled afresh.
func checkDNSReclaimIndex(m *dnsOwnershipManager) error {
	idx := m.reclaim
	if idx == nil {
		return nil
	}
	var errs []error
	fresh := &dnsReclaimIndex{m: m, owners: make(map[dnsPolicyOwner]*dnsReclaimQueue[netip.Addr])}
	graph := func(owner dnsPolicyOwner) *dnsReclaimPlan {
		return &dnsReclaimPlan{m: m, idx: fresh, edge: dnsOwnershipKey{owner: owner}}
	}
	for _, entry := range m.entries {
		entry.owners.each(func(key dnsOwnershipKey, deadline time.Time) {
			if deadline.Before(idx.due) || idx.due.IsZero() {
				errs = append(errs, fmt.Errorf("%+v expires at %v, before %v", key, deadline, idx.due))
			}
		})
	}
	for owner, queue := range idx.owners {
		errs = append(errs, checkDNSReclaimQueue(owner.domain, queue, fresh.ownerQueue(graph(owner))))
	}
	if idx.domains != nil {
		errs = append(errs, checkDNSReclaimQueue("domains", idx.domains, fresh.domainQueue(graph(dnsPolicyOwner{}))))
		var active map[string]time.Time
		if len(idx.aged) != 0 {
			active = latestDNSActivity(m)
		}
		for owner, queue := range idx.aged {
			var queries []string
			for query, edges := range fresh.queries {
				if dnsEdgesOf(edges, owner) {
					queries = append(queries, query)
				}
			}
			errs = append(errs, checkDNSReclaimQueue("idle "+owner.domain, queue, newDNSReclaimQueue(queries, func(query string) (dnsReclaimRank, bool) {
				return dnsReclaimRank{stamp: active[query], query: query}, true
			})))
		}
		if !reflect.DeepEqual(idx.queries, fresh.queries) {
			errs = append(errs, fmt.Errorf("query edges: got %v, want %v", idx.queries, fresh.queries))
		}
	}
	return errors.Join(errs...)
}

// checkDNSReclaimQueue requires the same keys, ranks which are lower bounds, and
// heap order.
func checkDNSReclaimQueue[K comparable](name string, kept, want *dnsReclaimQueue[K]) error {
	if len(kept.items) != len(want.items) || len(kept.byKey) != len(want.items) {
		return fmt.Errorf("%s: %d queued under %d keys, want %d", name, len(kept.items), len(kept.byKey), len(want.items))
	}
	for i, item := range kept.items {
		exact := want.byKey[item.key]
		if exact == nil || exact.rank.less(item.rank) {
			return fmt.Errorf("%s: %+v should be %+v", name, item, exact)
		}
		if item.pos != i || kept.byKey[item.key] != item || (i != 0 && kept.Less(i, (i-1)/2)) {
			return fmt.Errorf("%s: order is broken at %d: %+v", name, i, item)
		}
	}
	return nil
}

func dnsReclaimSeed(seed int64) []byte {
	data := make([]byte, 2400)
	rand.New(rand.NewSource(seed)).Read(data)
	return data
}

func TestDNSReclaimMatchesFullPlan(t *testing.T) {
	reached := map[string]int{}
	for seed := range int64(300) {
		require.NoError(t, runDNSReclaimHistory(dnsReclaimSeed(seed), reached), "seed %d", seed)
	}
	t.Logf("reached: %v", reached)
	for _, name := range []string{
		"index evicts", "index at the domain limit", "index at the owner limit", "index at both limits",
		"index after expiry", "index meets a churn error", "index meets a map error", "audit",
		"full plan", "full plan rejects", "work error", "reconciled", "expired",
	} {
		require.NotZero(t, reached[name], "no history reached %q", name)
	}
}

// TestDNSReclaimMatchesFullPlanWhenTheClockStandsStill directs an order which
// random histories seldom reach: a refresh at the instant of the newest edge
// gives a query a lower address, which moves the query earlier.
func TestDNSReclaimMatchesFullPlanWhenTheClockStandsStill(t *testing.T) {
	h := &dnsReclaimHistory{reached: map[string]int{}, limits: dnsAdmissionLimits{8, 8, 8, 2, 16}}
	require.NoError(t, h.start(8, 1<<20, nil))
	admit := func(query string, hosts ...byte) {
		t.Helper()
		req := dnsAdmissionRequest{queryDomain: query, owner: dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: query}}
		for _, host := range hosts {
			req.records = append(req.records, dnsAdmissionRecord{ip: net.IPv4(192, 0, 2, host).To4(), ttl: time.Hour})
		}
		require.NoError(t, h.request(req, nil))
		require.NoError(t, h.compare())
	}
	admit("first.example", 1)
	admit("second.example", 2)
	h.now = h.now.Add(time.Second)
	admit("wide.example", 5, 20)
	h.now = h.now.Add(time.Second)
	admit("near.example", 10, 11)
	admit("wide.example", 20)
	h.indexed.reclaim.domains.pick(1, (&dnsReclaimPlan{m: h.indexed, idx: h.indexed.reclaim}).rankQuery)
	admit("wide.example", 5)
	admit("new.example", 30)
	require.NotZero(t, h.reached["index at the domain limit"])
	require.NotContains(t, h.indexed.queryRefs, "wide.example")
}

// TestDNSReclaimKeepsTheExpiredEdgeOfItsOwnResponse resolves a host again after
// its edge expired, while the graph holds its limit of edges. The response renews
// that edge. A plan which counted it as gone would leave one edge too many.
func TestDNSReclaimKeepsTheExpiredEdgeOfItsOwnResponse(t *testing.T) {
	h := &dnsReclaimHistory{reached: map[string]int{}, limits: dnsAdmissionLimits{16, 8, 4, 16, 5}}
	require.NoError(t, h.start(16, 1<<20, nil))
	admit := func(query string, ttl time.Duration, hosts ...byte) {
		t.Helper()
		req := dnsAdmissionRequest{queryDomain: query, owner: dnsPolicyOwner{kind: dnsOwnerRule, domain: "wild.example"}}
		for _, host := range hosts {
			req.records = append(req.records, dnsAdmissionRecord{ip: net.IPv4(192, 0, 2, host).To4(), ttl: ttl})
		}
		require.NoError(t, h.request(req, nil))
		require.NoError(t, h.compare())
		h.now = h.now.Add(time.Second)
	}
	admit("a.example", time.Hour, 1)
	admit("b.example", time.Hour, 2)
	admit("c.example", time.Hour, 3)
	admit("d.example", time.Hour, 3)
	admit("again.example", 2*time.Second, 4)
	h.now = h.now.Add(2 * time.Second)
	admit("again.example", time.Hour, 4, 3, 5)
}

func FuzzDNSReclaimMatchesFullPlan(f *testing.F) {
	for seed := range int64(8) {
		f.Add(dnsReclaimSeed(1000 + seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := runDNSReclaimHistory(data, map[string]int{}); err != nil {
			t.Fatal(err)
		}
	})
}

// TestDNSReclaimIndexLifetime builds the index only under pressure, keeps it no
// larger than the graph through sustained turnover, and drops it when the policy
// changes, a large backlog expires, or the pressure ends.
func TestDNSReclaimIndexLifetime(t *testing.T) {
	shape := dnsPressureShapes()[0]
	var now time.Time
	start := func(t *testing.T) *dnsOwnershipManager {
		m := shape.filled(t, nil, &now)
		require.Nil(t, m.reclaim, "an attachment at its limits has no index yet")
		for i := range shape.fill * 3 / 2 {
			shape.admit(t, m, &now, shape.fill+i)
		}
		require.False(t, m.reclaimOff)
		require.NotNil(t, m.reclaim)
		require.NoError(t, checkDNSReclaimIndex(m))
		return m
	}
	t.Run("policy change drops it", func(t *testing.T) {
		m := start(t)
		require.NoError(t, m.reconcile(m.limits, nil, func(query string) (dnsPolicyOwner, bool) {
			return dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: query}, true
		}, true))
		require.Nil(t, m.reclaim)
	})
	for _, test := range []struct {
		name    string
		expired int
		idle    time.Duration
		kept    bool
	}{
		{"small expiry pass follows it", dnsReclaimMaxExpired, 0, true},
		{"large expiry pass drops it", dnsReclaimMaxExpired + 1, 0, false},
		{"minute without a plan keeps it", 1, dnsReclaimIdle, true},
		{"longer without a plan drops it", 1, dnsReclaimIdle + 1, false},
		{"longer without a plan or an expired edge drops it", 0, dnsReclaimIdle + 1, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := start(t)
			now = now.Add(test.idle)
			left := test.expired
			for addr, entry := range m.entries {
				if left == 0 {
					break
				}
				entry.owners.inlineDeadline = now
				m.entries[addr] = entry
				left--
			}
			require.NoError(t, m.expire(now))
			require.Len(t, m.queryRefs, shape.fill-test.expired)
			if !test.kept {
				require.Nil(t, m.reclaim)
				return
			}
			require.NotNil(t, m.reclaim)
			require.Equal(t, shape.fill-test.expired, m.reclaim.domains.Len())
		})
	}
}

// TestDNSReclaimAuditStopsAWrongIndex hides the next victim from the index. The
// audit still evicts the right host, and the full plan takes over for good.
func TestDNSReclaimAuditStopsAWrongIndex(t *testing.T) {
	shape := dnsPressureShapes()[0]
	var now time.Time
	m := shape.filled(t, nil, &now)
	shape.admit(t, m, &now, shape.fill)
	item := m.reclaim.domains.byKey[dnsPressureHost(1)]
	item.rank.stamp = now.Add(time.Hour)
	heap.Fix(m.reclaim.domains, item.pos)

	m.reclaimPlans = dnsReclaimAuditPeriod - 1
	shape.admit(t, m, &now, shape.fill+1)
	require.True(t, m.reclaimOff)
	require.NotContains(t, m.queryRefs, dnsPressureHost(1))
	plans := m.reclaimPlans
	for i := 2; i < 6; i++ {
		if i == 4 {
			m.rebuildOwnershipIndexes() // as a policy change does
		}
		shape.admit(t, m, &now, shape.fill+i)
		require.Nil(t, m.reclaim, "the index stays off")
		require.NotContains(t, m.queryRefs, dnsPressureHost(i))
	}
	require.Equal(t, plans, m.reclaimPlans)
	require.True(t, m.reclaimOff)
}

// TestDNSReclaimPlanCostIsIndependentOfGraphSize pins the cost of steady
// eviction: a plan allocates in proportion to the response and its victims,
// whatever the size of the graph.
func TestDNSReclaimPlanCostIsIndependentOfGraphSize(t *testing.T) {
	allocations := func(domains int) float64 {
		shape := dnsPressureShapes()[0]
		shape.limits.maxTrackedDomains, shape.fill = uint32(domains), domains
		var now time.Time
		m := shape.filled(t, nil, &now)
		next := shape.fill
		evict := func() {
			shape.admit(t, m, &now, next)
			next++
		}
		evict() // the first plan builds the index
		return testing.AllocsPerRun(500, evict)
	}
	small, large := allocations(64), allocations(1024)
	require.InDelta(t, small, large, 8, "allocations per eviction at 64 and 1,024 domains")
}
