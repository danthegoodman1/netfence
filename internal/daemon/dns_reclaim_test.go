package daemon

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"math/rand"
	"net"
	"net/netip"
	"reflect"
	"runtime"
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
// admissions, expiry, policy changes, clock steps and injected map failures.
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
// The reference plans without a work ledger, so it sits out a throttled
// admission, which must leave the other manager unchanged too.
func (h *dnsReclaimHistory) both(injected error, run func(*dnsOwnershipManager) (dnsAdmissionOutcome, error)) (dnsAdmissionOutcome, error, error) {
	h.referenceF.err, h.indexF.err = injected, injected
	defer func() { h.referenceF.err, h.indexF.err = nil, nil }()
	got, gotErr := run(h.indexed)
	if errors.Is(gotErr, errDNSAdmissionWorkBudget) {
		return got, gotErr, nil
	}
	want, wantErr := run(h.reference)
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
		oracleRebuildOwnershipIndexes(manager)
		*side.manager = manager
	}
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
			if m == h.reference {
				return dnsAdmissionOutcome{}, oracleExpire(m, h.now)
			}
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
		err := m.reconcile(limits, policy, func(query string) (dnsPolicyOwner, bool) {
			hash := int(query[1]) + salt
			if hash%3 == 0 {
				return dnsPolicyOwner{kind: dnsOwnerRule, domain: "example"}, hash%5 != 0
			}
			return dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: query}, hash%5 != 0
		}, authoritative)
		if m == h.reference {
			oracleRebuildOwnershipIndexes(m)
		}
		return dnsAdmissionOutcome{}, err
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
		req.queryDomain = dnsRestoredEdge.query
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
	return fmt.Sprintf("admit %+v", req), h.request(req, injected)
}

func (h *dnsReclaimHistory) request(req dnsAdmissionRequest, injected error) error {
	m := h.reference
	usage, evictions := analyzeDNSOwnedState(m.entries, m.policyDomains), m.lruEvictions
	before := m.entries // a reference plan replaces the map
	backlog := usage.edges - analyzeDNSOwnedState(projectUnexpiredDNSOwnedEntries(m.entries, h.now), nil).edges
	pins := func() (pinned, shared int) {
		for _, entry := range m.entries {
			if entryHasProvisionalOwner(entry) {
				pinned++
				if entryHasNormalOwner(entry) {
					shared++
				}
			}
		}
		return pinned, shared
	}
	pinned, restored := pins()
	index, limit := h.indexed.reclaim, m.expiryBacklogLimit()
	outcome, err, mismatch := h.both(injected, func(m *dnsOwnershipManager) (dnsAdmissionOutcome, error) {
		if m == h.reference {
			return oracleAdmitDetailed(m, req)
		}
		return m.admitDetailed(req)
	})
	left, _ := pins()
	planned := err == nil && outcome.resolvedPressure&dnsWorkPressure != 0
	if changed := changedDNSEdges(before, m.entries); mismatch == nil && planned && 2*h.indexed.planWork < changed {
		mismatch = fmt.Errorf("the plan charged %d items for %d changed edges", h.indexed.planWork, changed)
	}
	mark := func(name string, reached bool) {
		if reached {
			h.reached[name]++
		}
	}
	family := usage.normal4 == uint64(m.limits.maxIPsPerFamily) || usage.normal6 == uint64(m.limits.maxIPsPerFamily)
	mark("work error", errors.Is(err, errDNSAdmissionWorkBudget))
	mark("churn error", errors.Is(err, errDNSAdmissionBudget))
	mark("capacity error", errors.Is(err, errDNSAdmissionCapacity))
	mark("map error", errors.Is(err, filter.ErrDNSAllowCapacity))
	mark("rollback of expiry", err != nil && backlog != 0 && !errors.Is(err, errDNSAdmissionWorkBudget))
	mark("rollback of a backlog", errors.Is(err, filter.ErrDNSAllowCapacity) && backlog > limit)
	mark("expiry in place", planned && backlog != 0 && index != nil && h.indexed.reclaim == index)
	mark("expiry in a copy", planned && backlog != 0 && index != nil && h.indexed.reclaim != index)
	mark("restored name evicted", planned && left < pinned)
	mark("domain pressure", planned && uint64(len(usage.domains)) == uint64(m.limits.maxTrackedDomains))
	mark("owner pressure", planned && uint64(len(usage.ownerIPs[req.owner])) == uint64(m.limits.maxIPsPerPolicyDomain))
	mark("edge pressure", planned && usage.edges+uint64(len(req.records)) > uint64(m.limits.maxOwnershipEdges))
	mark("family pressure", planned && family)
	mark("restored pressure", planned && family && restored != 0)
	mark("eviction", m.lruEvictions != evictions)
	return mismatch
}

// changedDNSEdges counts the edges which only one of two graphs holds.
func changedDNSEdges(before, after map[netip.Addr]dnsOwnedIP) uint64 {
	missing := func(from, in map[netip.Addr]dnsOwnedIP) (n uint64) {
		for addr, entry := range from {
			entry.owners.each(func(key dnsOwnershipKey, _ time.Time) {
				if _, kept := in[addr].owners.get(key); !kept {
					n++
				}
			})
		}
		return n
	}
	return missing(before, after) + missing(after, before)
}

// compare requires identical graphs, recency, aggregates, churn ledgers and
// exact-map transactions, and a coherent index.
func (h *dnsReclaimHistory) compare() error {
	want, got := h.reference, h.indexed
	aggregates := func(m *dnsOwnershipManager) string {
		return fmt.Sprint(m.normalIPv4, m.normalIPv6, m.physicalIPv4, m.physicalIPv6, m.edgeCount, m.trackedDomains,
			m.lruEvictions, m.highWater4, m.highWater6, m.lastClock, m.stats(), m.queryRefs,
			m.churnBudget.activeUnits, m.churnBudget.buckets[m.churnBudget.head:])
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
	exact := newDNSReclaimIndex(m)
	var errs []error
	if idx.expiry != nil {
		errs = append(errs, checkDNSReclaimQueue("expiry", idx.expiry, exact.expiryQueue()))
	}
	if idx.edges != nil {
		errs = append(errs, checkDNSReclaimQueue("edges", idx.edges, exact.edgeQueue()))
	}
	for family := range idx.keys {
		if idx.keys[family] != nil {
			keys, restored := exact.addressQueues(family)
			errs = append(errs, checkDNSReclaimQueue("keys", idx.keys[family], keys),
				checkDNSReclaimQueue("restored", idx.restored[family], restored))
		}
	}
	for owner, queue := range idx.owners {
		errs = append(errs, checkDNSReclaimQueue(owner.domain, queue, exact.ownerQueue(owner)))
	}
	if idx.domains != nil {
		errs = append(errs, checkDNSReclaimQueue("domains", idx.domains, exact.domainQueue()))
		if !reflect.DeepEqual(idx.queries, exact.queries) {
			errs = append(errs, fmt.Errorf("query edges: got %v, want %v", idx.queries, exact.queries))
		}
	}
	return errors.Join(errs...)
}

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

func TestDNSReclaimMatchesOracle(t *testing.T) {
	reached := map[string]int{}
	for seed := range int64(200) {
		require.NoError(t, runDNSReclaimHistory(dnsReclaimSeed(seed), reached), "seed %d", seed)
	}
	t.Logf("reached: %v", reached)
	for _, name := range []string{
		"eviction", "domain pressure", "owner pressure", "edge pressure", "family pressure", "restored pressure",
		"capacity error", "work error", "churn error", "map error", "reconciled", "expired", "rollback of expiry",
		"rollback of a backlog", "expiry in place", "expiry in a copy", "restored name evicted",
	} {
		require.NotZero(t, reached[name], "no history reached %s", name)
	}
}

// TestDNSReclaimMatchesOracleOnRareOrders directs two orders which random
// histories seldom reach.
func TestDNSReclaimMatchesOracleOnRareOrders(t *testing.T) {
	failure := filter.ErrDNSAllowCapacity
	start := func(t *testing.T, restored ...net.IP) (admit func(query string, injected error, hosts ...byte), h *dnsReclaimHistory) {
		h = &dnsReclaimHistory{reached: map[string]int{}, limits: dnsAdmissionLimits{8, 8, 8, 2, 16}}
		require.NoError(t, h.start(8, 1<<20, restored))
		return func(query string, injected error, hosts ...byte) {
			t.Helper()
			req := dnsAdmissionRequest{queryDomain: query, owner: dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: query}}
			for _, host := range hosts {
				req.records = append(req.records, dnsAdmissionRecord{ip: net.IPv4(192, 0, 2, host).To4(), ttl: time.Hour})
			}
			require.NoError(t, h.request(req, injected))
			require.NoError(t, h.compare())
		}, h
	}

	t.Run("a live query named like the restored edge takes its pins", func(t *testing.T) {
		admit, h := start(t, net.IPv4(192, 0, 2, 1).To4(), net.IPv4(192, 0, 2, 2).To4())
		admit(dnsRestoredEdge.query, nil, 1)
		h.now = h.now.Add(time.Second)
		admit("shared.example", nil, 1, 2)
		admit(dnsRestoredEdge.query, nil, 2)
		h.now = h.now.Add(time.Second)
		admit("shared.example", nil, 1, 2, 3)
		fillDNSReclaimIndex(h.indexed)
		admit("new.example", failure, 4)
		admit("new.example", nil, 4)
		admit("next.example", failure, 5)
		admit("next.example", nil, 5)
		require.NotZero(t, h.reached["restored name evicted"])
	})
	t.Run("a refresh while the clock stands still moves a query earlier", func(t *testing.T) {
		admit, h := start(t)
		admit("wide.example", nil, 5, 20)
		h.now = h.now.Add(time.Second)
		admit("near.example", nil, 10, 11)
		admit("wide.example", nil, 20)
		admit("new.example", failure, 30)
		admit("wide.example", nil, 5)
		admit("new.example", nil, 30)
		require.NotContains(t, h.indexed.queryRefs, "wide.example")
	})
}

func FuzzDNSReclaimMatchesOracle(f *testing.F) {
	for seed := range int64(8) {
		f.Add(dnsReclaimSeed(1000 + seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := runDNSReclaimHistory(data, map[string]int{}); err != nil {
			t.Fatal(err)
		}
	})
}

// TestDNSReclaimIndexLifetime builds the index only under pressure, keeps it
// no larger than the graph through sustained turnover, and drops it with the
// policy it was built for.
func TestDNSReclaimIndexLifetime(t *testing.T) {
	for _, shape := range dnsPressureShapes() {
		t.Run(shape.name, func(t *testing.T) {
			var now time.Time
			m := shape.filled(t, nil, &now)
			if shape.pool == 0 {
				require.Nil(t, m.reclaim, "an attachment at its limits has no index yet")
			}
			for i := range 2 * shape.fill {
				shape.admit(t, m, &now, shape.fill+i)
			}
			require.NoError(t, checkDNSReclaimIndex(m))
			require.NotNil(t, m.reclaim)
			require.LessOrEqual(t, len(m.reclaim.owners), len(m.ownerIPRefs))

			require.NoError(t, m.reconcile(m.limits, nil, func(query string) (dnsPolicyOwner, bool) {
				return dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: query}, true
			}, true))
			require.Nil(t, m.reclaim, "a policy change drops the index")
		})
	}
}

// TestDNSReclaimPlanCostIsIndependentOfGraphSize pins the cost of steady eviction: a plan
// allocates in proportion to the response and its victims, whatever the size of
// the graph.
func TestDNSReclaimPlanCostIsIndependentOfGraphSize(t *testing.T) {
	allocations := func(keys int) float64 {
		shape := dnsPressureShapes()[2]
		shape.limits.maxIPsPerFamily, shape.fill = uint32(keys), keys
		var now time.Time
		m := shape.filled(t, nil, &now)
		next := shape.fill
		evict := func() {
			shape.admit(t, m, &now, next)
			next++
		}
		evict() // the first two plans fill the index
		return testing.AllocsPerRun(500, evict)
	}
	small, large := allocations(64), allocations(4096)
	require.InDelta(t, small, large, 8, "allocations per eviction at 64 and 4,096 keys")
}

// TestDNSReclaimBacklogRollback pins the cost of a failed plan which meets a
// graph full of expired edges: it leaves them in place instead of unlinking and
// restoring each one.
func TestDNSReclaimBacklogRollback(t *testing.T) {
	w := newDNSWorstPlan(t, false, 1024, dnsChurnLimits{maxUnits: math.MaxUint32, window: time.Minute})
	fillDNSReclaimIndex(w.m)
	entries, index := maps.Clone(w.m.entries), w.m.reclaim
	allocations := testing.AllocsPerRun(5, func() {
		_, err := w.m.admitCanonicalDetailed(w.request)
		require.ErrorIs(t, err, errDNSWorstPlan)
	})
	require.Less(t, allocations/float64(w.m.edgeCount), 1.5, "allocations per expired edge")
	require.NoError(t, compareDNSGraphs(w.m.entries, entries))
	require.Same(t, index, w.m.reclaim)
	require.NoError(t, checkDNSReclaimIndex(w.m))
}

// fillDNSReclaimIndex gives m an index with every queue which grows with the
// graph.
func fillDNSReclaimIndex(m *dnsOwnershipManager) {
	idx := newDNSReclaimIndex(m)
	idx.expiryQueue()
	idx.edgeQueue()
	idx.domainQueue()
	for family := range idx.keys {
		idx.addressQueues(family)
	}
	m.reclaim = idx
}

func BenchmarkDNSReclaimIndexBuild(b *testing.B) {
	heap := func() uint64 {
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc
	}
	for _, shape := range []struct{ names, addresses int }{{1024, 1}, {1024, 4}, {1024, 8}} {
		b.Run(fmt.Sprintf("keys%d", shape.names*shape.addresses), func(b *testing.B) {
			before := heap()
			var now time.Time
			w := dnsPressureShape{limits: dnsAdmissionLimits{8192, 64, 1024, 1024, 8192}, fill: shape.names, addresses: shape.addresses, owner: dnsPressureShapes()[0].owner}
			m := w.filled(b, nil, &now)
			graph := heap()
			b.ResetTimer()
			for range b.N {
				fillDNSReclaimIndex(m)
			}
			b.StopTimer()
			b.ReportMetric(float64(graph-before), "graph-bytes")
			b.ReportMetric(float64(heap()-graph), "index-bytes")
			runtime.KeepAlive(m)
		})
	}
}

// BenchmarkDNSReclaimColdAdmission admits new hosts below every limit, with and
// without an index left by earlier pressure.
func BenchmarkDNSReclaimColdAdmission(b *testing.B) {
	const batch = 1024
	for _, indexed := range []bool{false, true} {
		b.Run(fmt.Sprintf("indexed_%t", indexed), func(b *testing.B) {
			shape := dnsPressureShapes()[0]
			shape.limits = dnsAdmissionLimits{8192, 64, 1024, 8192, 8192}
			b.ReportAllocs()
			for done := 0; done < b.N; {
				b.StopTimer()
				var now time.Time
				m := shape.filled(b, nil, &now)
				if indexed {
					fillDNSReclaimIndex(m)
				}
				b.StartTimer()
				for i := 0; i < batch && done < b.N; i++ {
					shape.admit(b, m, &now, shape.fill+i)
					done++
				}
			}
		})
	}
}

// BenchmarkDNSReclaimRefresh measures the cached-name path which an index left
// by earlier pressure must not slow down.
func BenchmarkDNSReclaimRefresh(b *testing.B) {
	for _, indexed := range []bool{false, true} {
		b.Run(fmt.Sprintf("indexed_%t", indexed), func(b *testing.B) {
			shape := dnsPressureShapes()[0]
			var now time.Time
			m := shape.filled(b, nil, &now)
			if indexed {
				fillDNSReclaimIndex(m)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				shape.admit(b, m, &now, i%shape.fill)
			}
		})
	}
}

// TestDNSSustainedTurnoverStaysAdmitted resolves 20 new hosts a second for five
// minutes at the stock limits. Each eviction is cheap, so the work ledger must
// leave the physical churn ceiling as the only throttle.
func TestDNSSustainedTurnoverStaysAdmitted(t *testing.T) {
	now := time.Date(2026, 7, 19, 0, 0, 0, 0, time.UTC)
	f := newDNSSetFilter(4096)
	f.disableLog = true
	m, err := newDNSOwnershipManagerWithChurn(f, dnsAdmissionLimits{4096, 64, 1024, 1024, 8192},
		dnsChurnLimits{maxUnits: 8192, window: time.Minute}, time.Minute, func() time.Time { return now })
	require.NoError(t, err)
	shape := dnsPressureShapes()[0]
	var admitted [5]int
	for i := range 6000 {
		now = now.Add(50 * time.Millisecond)
		if _, err := m.admitCanonicalDetailed(shape.request(i)); err == nil {
			admitted[i/1200]++
		}
	}
	require.Equal(t, [5]int{1200, 1200, 1200, 1200, 1200}, admitted, "admissions in each minute")
}

// TestDNSWorkLedgerBoundsPlannerWork spends a whole window on each hostile load.
// The ledger admits its allowance plus at most the remainder of one plan. The
// reference planner counts the changed edges on its own, and even the cheapest
// plan pays for them.
func TestDNSWorkLedgerBoundsPlannerWork(t *testing.T) {
	for _, load := range dnsWindowLoads() {
		t.Run(load.name, func(t *testing.T) {
			m, next := load.start(t)
			request := next()

			reference, err := newDNSOwnershipManager(nil, m.limits, m.minTTL, m.now)
			require.NoError(t, err)
			reference.churnLimits.maxUnits = math.MaxUint32
			reference.entries, reference.policyDomains = cloneDNSOwnedEntries(m.entries), m.policyDomains
			oracleRebuildOwnershipIndexes(reference)
			_, err = oracleAdmitDetailed(reference, dnsAdmissionRequest{
				queryDomain: string(request.queryDomain),
				owner:       dnsPolicyOwner{kind: request.owner.kind, domain: string(request.owner.domain)},
				records:     request.records,
			})
			require.True(t, err == nil || load.name == "impossible", "reference plan: %v", err)
			changed := changedDNSEdges(m.entries, reference.entries)

			var spent, costliest uint64
			cheapest := uint64(math.MaxUint64)
			var elapsed time.Duration
			plans := 0
			for ; ; plans++ {
				start := time.Now()
				_, err := m.admitCanonicalDetailed(request)
				elapsed += time.Since(start)
				if errors.Is(err, errDNSAdmissionWorkBudget) || (m.lruEvictions != 0 && errors.Is(err, errDNSAdmissionBudget)) {
					break
				}
				spent += m.planWork
				cheapest, costliest = min(cheapest, m.planWork), max(costliest, m.planWork)
				request = next()
			}
			allowance := 8 * m.workMaxItems
			t.Logf("%d plans did %d of %d items in %v, %d ns each; one plan did %d to %d and changed %d edges",
				plans, spent, allowance, elapsed.Round(time.Microsecond), uint64(elapsed)/spent, cheapest, costliest, changed)
			require.LessOrEqual(t, spent, allowance+costliest)
			require.LessOrEqual(t, costliest, 2*m.workMaxItems)
			require.GreaterOrEqual(t, 2*cheapest, changed)
		})
	}
}
