package daemon

import (
	"container/heap"
	"net"
	"net/netip"
	"slices"
	"time"
)

const (
	// dnsReclaimMaxExpired is how many expired edges the index follows at once.
	// A larger backlog takes the full plan, and a larger expiry pass drops the
	// index.
	dnsReclaimMaxExpired = 256
	// dnsReclaimRestPlans is how many plans skip the index after it could not
	// finish one, so failed attempts add little to the cost of full plans.
	dnsReclaimRestPlans = 8
	// dnsReclaimAuditPeriod is how many indexed plans one audit covers.
	dnsReclaimAuditPeriod = 1024
	// dnsReclaimIdle is how long an unused index outlives its last plan.
	dnsReclaimIdle = time.Minute
)

// dnsReclaimRank orders reclamation candidates as selectDNSLRUEvictions does:
// the fewest physical keys lost, then the least recently observed, then the
// lowest address and query. The zero rank precedes every candidate.
type dnsReclaimRank struct {
	collateral int
	stamp      time.Time
	addr       netip.Addr
	query      string
}

func (a dnsReclaimRank) less(b dnsReclaimRank) bool {
	if a.collateral != b.collateral {
		return a.collateral < b.collateral
	}
	if !a.stamp.Equal(b.stamp) {
		return a.stamp.Before(b.stamp)
	}
	if a.addr != b.addr {
		return a.addr.Less(b.addr)
	}
	return a.query < b.query
}

type dnsReclaimItem[K comparable] struct {
	key  K
	rank dnsReclaimRank
	pos  int
	pick uint64 // the pick which last ranked it
}

// dnsReclaimQueue is a heap of the candidates for one limit. Ranks are lower
// bounds: a change which may move a candidate earlier calls touch, a change
// which can only move it later does nothing, and pick ranks the front again
// before it takes it. A nil queue ignores every change.
type dnsReclaimQueue[K comparable] struct {
	items []*dnsReclaimItem[K]
	byKey map[K]*dnsReclaimItem[K]
	picks uint64
}

func (q *dnsReclaimQueue[K]) Len() int           { return len(q.items) }
func (q *dnsReclaimQueue[K]) Less(i, j int) bool { return q.items[i].rank.less(q.items[j].rank) }
func (q *dnsReclaimQueue[K]) Swap(i, j int) {
	q.items[i], q.items[j] = q.items[j], q.items[i]
	q.items[i].pos, q.items[j].pos = i, j
}
func (q *dnsReclaimQueue[K]) Push(x any) {
	item := x.(*dnsReclaimItem[K])
	item.pos = len(q.items)
	q.items = append(q.items, item)
}
func (q *dnsReclaimQueue[K]) Pop() any {
	last := len(q.items) - 1
	item := q.items[last]
	q.items[last] = nil
	q.items = q.items[:last]
	return item
}

// touch moves key to the front, where the next pick ranks it.
func (q *dnsReclaimQueue[K]) touch(key K) {
	if q == nil {
		return
	}
	item := q.byKey[key]
	if item == nil {
		item = &dnsReclaimItem[K]{key: key}
		q.byKey[key] = item
		heap.Push(q, item)
		return
	}
	item.rank, item.pick = dnsReclaimRank{}, 0
	heap.Fix(q, item.pos)
}

func (q *dnsReclaimQueue[K]) remove(key K) {
	if q != nil && q.byKey[key] != nil {
		heap.Remove(q, q.byKey[key].pos)
		delete(q.byKey, key)
	}
}

// pick returns up to need candidates in rank order and leaves all of them
// queued. rank reports false for a key which the plan protects.
func (q *dnsReclaimQueue[K]) pick(need uint64, rank func(K) (dnsReclaimRank, bool)) (picked []K) {
	q.picks++
	var taken []*dnsReclaimItem[K]
	for uint64(len(picked)) < need && len(q.items) != 0 {
		front := q.items[0]
		if front.pick != q.picks {
			exact, eligible := rank(front.key)
			if eligible {
				front.rank, front.pick = exact, q.picks
				heap.Fix(q, 0)
				continue
			}
		} else {
			picked = append(picked, front.key)
		}
		taken = append(taken, heap.Pop(q).(*dnsReclaimItem[K]))
	}
	for _, item := range taken {
		item.rank, item.pick = dnsReclaimRank{}, 0
		heap.Push(q, item)
	}
	return picked
}

// dnsReclaimIndex finds the next hosts to evict without scanning the graph. It
// serves the tracked-domain and policy-owner limits. Each queue fills when a
// plan first needs it, and every edge change maintains it from then on. Ranks
// assume that the plan which made them commits, so a plan which fails drops the
// index. An attachment below its limits has none.
type dnsReclaimIndex struct {
	m    *dnsOwnershipManager
	due  time.Time // no finite deadline is earlier; zero without one
	used time.Time
	// queries holds the edges of each live query which no policy rule
	// configures. It fills with domains.
	queries map[string]map[dnsQueryEdge]struct{}
	domains *dnsReclaimQueue[string]
	owners  map[dnsPolicyOwner]*dnsReclaimQueue[netip.Addr]
	aged    dnsIdleQueues
}

func newDNSReclaimIndex(m *dnsOwnershipManager) *dnsReclaimIndex {
	return &dnsReclaimIndex{m: m, owners: make(map[dnsPolicyOwner]*dnsReclaimQueue[netip.Addr])}
}

type dnsQueryEdge struct {
	addr  netip.Addr
	owner dnsPolicyOwner
}

func newDNSReclaimQueue[K comparable](keys []K, rank func(K) (dnsReclaimRank, bool)) *dnsReclaimQueue[K] {
	q := &dnsReclaimQueue[K]{items: make([]*dnsReclaimItem[K], 0, len(keys)), byKey: make(map[K]*dnsReclaimItem[K], len(keys))}
	for _, key := range keys {
		item := &dnsReclaimItem[K]{key: key}
		if exact, eligible := rank(key); eligible {
			item.rank = exact
		}
		q.byKey[key] = item
		q.Push(item)
	}
	heap.Init(q)
	return q
}

func (idx *dnsReclaimIndex) domainQueue(p *dnsReclaimPlan) *dnsReclaimQueue[string] {
	if idx.domains == nil {
		idx.queries = make(map[string]map[dnsQueryEdge]struct{})
		for addr, entry := range idx.m.entries {
			entry.owners.each(func(key dnsOwnershipKey, _ time.Time) { idx.file(addr, key) })
		}
		queries := make([]string, 0, len(idx.queries))
		for query := range idx.queries {
			queries = append(queries, query)
		}
		idx.domains = newDNSReclaimQueue(queries, p.rankQuery)
	}
	return idx.domains
}

func (idx *dnsReclaimIndex) ownerQueue(p *dnsReclaimPlan) *dnsReclaimQueue[netip.Addr] {
	owner := p.edge.owner
	if idx.owners[owner] == nil {
		refs := idx.m.ownerIPRefs[owner]
		addrs := make([]netip.Addr, 0, refs.uniqueLen())
		if refs.firstCount != 0 {
			addrs = append(addrs, refs.firstAddr)
		}
		for addr := range refs.overflow {
			addrs = append(addrs, addr)
		}
		idx.owners[owner] = newDNSReclaimQueue(addrs, p.rankOwned)
	}
	return idx.owners[owner]
}

func (idx *dnsReclaimIndex) note(deadline time.Time) {
	if idx.due.IsZero() || deadline.Before(idx.due) {
		idx.due = deadline
	}
}

// file records one edge of a query which no policy rule configures.
func (idx *dnsReclaimIndex) file(addr netip.Addr, key dnsOwnershipKey) {
	edges := idx.queries[key.query]
	if edges == nil {
		if _, configured := idx.m.policyDomains[key.query]; configured {
			return
		}
		edges = make(map[dnsQueryEdge]struct{})
		idx.queries[key.query] = edges
	}
	edges[dnsQueryEdge{addr, key.owner}] = struct{}{}
}

// inserted follows an admitted edge. first is the inline edge of addr. If one
// query or owner held addr alone until now, first names it, and losing addr
// costs that holder one physical key fewer.
func (idx *dnsReclaimIndex) inserted(addr netip.Addr, first, key dnsOwnershipKey, deadline time.Time) {
	if idx == nil {
		return
	}
	idx.note(deadline)
	if idx.domains != nil {
		idx.file(addr, key)
		for _, query := range []string{first.query, key.query} {
			if idx.queries[query] != nil {
				idx.domains.touch(query)
			}
		}
		idx.aged.inserted(idx.queries, key)
	}
	idx.owners[first.owner].touch(addr)
	idx.owners[key.owner].touch(addr)
}

// released follows a removed edge. owned reports whether another query still
// binds addr to the same owner.
func (idx *dnsReclaimIndex) released(addr netip.Addr, key dnsOwnershipKey, owned bool) {
	if idx == nil {
		return
	}
	if edges := idx.queries[key.query]; edges != nil {
		if delete(edges, dnsQueryEdge{addr, key.owner}); len(edges) != 0 {
			idx.domains.touch(key.query)
		} else {
			delete(idx.queries, key.query)
			idx.domains.remove(key.query)
		}
		idx.aged.released(edges, key.query)
	}
	if owned {
		idx.owners[key.owner].touch(addr)
	} else if q := idx.owners[key.owner]; q != nil {
		if q.remove(addr); len(q.items) == 0 {
			delete(idx.owners, key.owner)
		}
	}
}

// refreshed follows a resolver refresh. A refresh moves a query earlier only
// while the clock stands still, when a lower address can tie its newest
// observation.
func (idx *dnsReclaimIndex) refreshed(query string, observed time.Time) {
	if idx != nil && idx.queries[query] != nil && !idx.domains.byKey[query].rank.stamp.Before(observed) {
		idx.domains.touch(query)
	}
}

func (idx *dnsReclaimIndex) idle(now time.Time) bool {
	return idx != nil && now.Sub(idx.used) > dnsReclaimIdle
}

// dnsReclaimPlan works out one admission under pressure and leaves the graph
// alone. Its counters start from the manager's and follow the response, the
// expired edges and the victims.
type dnsReclaimPlan struct {
	m        *dnsOwnershipManager
	idx      *dnsReclaimIndex
	now      time.Time
	edge     dnsOwnershipKey
	incoming map[netip.Addr]time.Time
	victims  []string // the queries which lose every edge

	keys                     [2]uint64 // per family
	edges, domains, ownerIPs uint64
	drops                    []dnsDroppedEdge
	addrLeft                 map[netip.Addr]int // edges left on each changed address
	queryLeft                map[string]uint64
	ownerLeft                map[netip.Addr]uint64 // references left from edge.owner
	added, removed           []net.IP
	evicted                  int
}

type dnsDroppedEdge struct {
	addr netip.Addr
	key  dnsOwnershipKey
}

func dnsFamily(addr netip.Addr) int {
	if addr.Is6() {
		return 1
	}
	return 0
}

func dnsDeadlineExpired(deadline, now time.Time) bool {
	return !deadline.IsZero() && !deadline.After(now)
}

// planIndexed plans an admission which exceeds the tracked-domain or the
// policy-owner limit. It returns nil whenever the full plan must decide:
// another limit binds, restored keys remain, many edges have expired, too few
// victims exist, or the index disagrees with the aggregates.
func (m *dnsOwnershipManager) planIndexed(edge dnsOwnershipKey, deadlines map[netip.Addr]time.Time, now time.Time) *dnsReclaimPlan {
	if m.reclaimOff {
		return nil
	}
	p := m.newDNSReclaimPlan(edge, deadlines, now)
	if (!p.overDomains() && !p.overOwned()) || len(deadlines) > int(m.limits.maxIPsPerPolicyDomain) {
		return nil
	}
	if m.reclaimRest != 0 {
		m.reclaimRest--
		return nil
	}
	if m.reclaim == nil {
		m.reclaim = newDNSReclaimIndex(m)
	}
	p.idx = m.reclaim
	p.idx.used = now
	// The full plan of an audit knows nothing of idle hosts.
	if !p.reclaim(m.evictIdleAfter != 0 && (m.reclaimPlans+1)%dnsReclaimAuditPeriod != 0) {
		if m.reclaim = nil; m.evictIdleAfter == 0 { // only the index can spare hosts in use
			m.reclaimRest = dnsReclaimRestPlans
		}
		return nil
	}
	m.reclaimPlans++
	return p
}

func (m *dnsOwnershipManager) newDNSReclaimPlan(edge dnsOwnershipKey, deadlines map[netip.Addr]time.Time, now time.Time) *dnsReclaimPlan {
	p := &dnsReclaimPlan{
		m: m, now: now, edge: edge,
		// The plan escapes. Copying keeps the caller's map on its stack, where a
		// refresh allocates nothing.
		incoming: make(map[netip.Addr]time.Time, len(deadlines)),
		keys:     [2]uint64{m.physicalIPv4, m.physicalIPv6},
		edges:    m.edgeCount, domains: m.trackedDomains,
	}
	p.count(deadlines)
	return p
}

func (p *dnsReclaimPlan) overDomains() bool {
	return p.domains > uint64(p.m.limits.maxTrackedDomains)
}

func (p *dnsReclaimPlan) overOwned() bool {
	return p.ownerIPs > uint64(p.m.limits.maxIPsPerPolicyDomain)
}

// fits reports whether the counters meet every limit.
func (p *dnsReclaimPlan) fits() bool {
	limits, capacity := p.m.limits, p.m.capacity
	return !p.overDomains() && !p.overOwned() && p.edges <= uint64(limits.maxOwnershipEdges) &&
		p.keys[0] <= uint64(min(limits.maxIPsPerFamily, capacity.IPv4Capacity)) &&
		p.keys[1] <= uint64(min(limits.maxIPsPerFamily, capacity.IPv6Capacity))
}

// reclaim selects the expired edges and the victims, and reports whether the
// result meets every limit. If idleFirst, hosts which have been idle for
// dnsIdleLeast make as much room as they can.
func (p *dnsReclaimPlan) reclaim(idleFirst bool) bool {
	m := p.m
	if !p.now.Before(p.idx.due) && !p.scan() {
		return false
	}
	if idleFirst {
		p.evictIdle(p.now, dnsIdleLeast)
	}
	if p.overDomains() {
		q := p.idx.domainQueue(p)
		if !p.idx.tracksDomains() {
			return false
		}
		for addr := range p.incoming {
			// Whoever holds addr alone is about to share it.
			if first := m.entries[addr].owners.inlineKey.query; p.idx.queries[first] != nil {
				q.touch(first)
			}
		}
		if victims := q.pick(1, p.rankQuery); len(victims) != 0 {
			p.evictQuery(victims[0])
		}
	}
	if p.overOwned() {
		for _, addr := range p.pickOwned() {
			p.evictOwned(addr)
		}
	}
	return p.fits()
}

// tracksDomains reports whether the index and the configured names add up to the
// tracked domains.
func (idx *dnsReclaimIndex) tracksDomains() bool {
	return uint64(len(idx.queries)+len(idx.m.policyDomains)) == idx.m.trackedDomains
}

// evictQuery drops every live edge of a query, unless a policy rule configures
// it.
func (p *dnsReclaimPlan) evictQuery(query string) {
	if _, configured := p.m.policyDomains[query]; configured {
		return
	}
	p.victims = append(p.victims, query)
	for edge := range p.idx.queries[query] {
		key := dnsOwnershipKey{query: query, owner: edge.owner}
		if deadline, _ := p.m.entries[edge.addr].owners.get(key); !dnsDeadlineExpired(deadline, p.now) {
			p.evict(edge.addr, key)
		}
	}
}

// pickOwned selects as many addresses as edge.owner holds over its limit, or
// none when the index has lost track of them.
func (p *dnsReclaimPlan) pickOwned() []netip.Addr {
	q := p.idx.ownerQueue(p)
	if refs := p.m.ownerIPRefs[p.edge.owner]; q.Len() != refs.uniqueLen() {
		return nil
	}
	return q.pick(p.ownerIPs-uint64(p.m.limits.maxIPsPerPolicyDomain), p.rankOwned)
}

func (p *dnsReclaimPlan) evictOwned(addr netip.Addr) {
	p.m.entries[addr].owners.each(func(key dnsOwnershipKey, deadline time.Time) {
		if key.owner == p.edge.owner && p.keeps(key, deadline) {
			p.evict(addr, key)
		}
	})
}

// count adds the response to the counters.
func (p *dnsReclaimPlan) count(deadlines map[netip.Addr]time.Time) {
	refs := p.m.ownerIPRefs[p.edge.owner]
	p.ownerIPs = uint64(refs.uniqueLen())
	if _, configured := p.m.policyDomains[p.edge.query]; !configured && p.m.queryRefs[p.edge.query] == 0 {
		p.domains++
	}
	for addr, deadline := range deadlines {
		p.incoming[addr] = deadline
		entry, exists := p.m.entries[addr]
		if !exists {
			p.added = append(p.added, net.IP(addr.AsSlice()))
			p.keys[dnsFamily(addr)]++
		}
		if _, owned := entry.owners.get(p.edge); !owned {
			p.edges++
			if refs.count(addr) == 0 {
				p.ownerIPs++
			}
		}
	}
}

// scan drops every expired edge and finds the earliest deadline among the
// others. It reports false on a large backlog or a restored key.
func (p *dnsReclaimPlan) scan() bool {
	expired := 0
	p.idx.due = time.Time{}
	for addr, entry := range p.m.entries {
		if entryHasProvisionalOwner(entry) {
			return false
		}
		entry.owners.each(func(key dnsOwnershipKey, deadline time.Time) {
			if deadline.IsZero() {
				return
			}
			if deadline.After(p.now) {
				p.idx.note(deadline)
				return
			}
			expired++
			if _, incoming := p.incoming[addr]; !incoming || key != p.edge {
				p.drop(addr, key)
			}
		})
		if expired > dnsReclaimMaxExpired {
			return false
		}
	}
	return true
}

// drop takes one edge from the counters and reports whether addr leaves the
// exact map.
func (p *dnsReclaimPlan) drop(addr netip.Addr, key dnsOwnershipKey) bool {
	if p.addrLeft == nil {
		p.addrLeft, p.queryLeft, p.ownerLeft = make(map[netip.Addr]int), make(map[string]uint64), make(map[netip.Addr]uint64)
	}
	if _, changed := p.addrLeft[addr]; !changed {
		p.addrLeft[addr] = p.m.entries[addr].owners.len()
	}
	if _, changed := p.queryLeft[key.query]; !changed {
		p.queryLeft[key.query] = p.m.queryRefs[key.query]
	}
	p.drops = append(p.drops, dnsDroppedEdge{addr, key})
	_, incoming := p.incoming[addr]
	p.edges--
	p.queryLeft[key.query]--
	if _, configured := p.m.policyDomains[key.query]; !configured && p.queryLeft[key.query] == 0 && key.query != p.edge.query {
		p.domains--
	}
	if key.owner == p.edge.owner && !incoming {
		if _, changed := p.ownerLeft[addr]; !changed {
			p.ownerLeft[addr] = p.m.ownerIPRefs[key.owner].count(addr)
		}
		if p.ownerLeft[addr]--; p.ownerLeft[addr] == 0 {
			p.ownerIPs--
		}
	}
	if p.idx.queries[key.query] != nil {
		p.idx.domains.touch(key.query)
	}
	p.idx.owners[key.owner].touch(addr)
	p.addrLeft[addr]--
	if incoming || p.addrLeft[addr] != 0 {
		return false
	}
	p.keys[dnsFamily(addr)]--
	p.removed = append(p.removed, net.IP(addr.AsSlice()))
	return true
}

func (p *dnsReclaimPlan) evict(addr netip.Addr, key dnsOwnershipKey) {
	if p.drop(addr, key) {
		p.evicted++
	}
}

// keeps reports whether an edge outlives the expiry and the victims so far.
func (p *dnsReclaimPlan) keeps(key dnsOwnershipKey, deadline time.Time) bool {
	return !dnsDeadlineExpired(deadline, p.now) && !slices.Contains(p.victims, key.query)
}

// rankQuery ranks a query by its newest edge. This avoids partially destroying
// a multi-address query merely because its first member is older than a
// complete, more-useful single-address query.
func (p *dnsReclaimPlan) rankQuery(query string) (rank dnsReclaimRank, eligible bool) {
	if query == p.edge.query {
		return rank, false
	}
	for edge := range p.idx.queries[query] {
		key := dnsOwnershipKey{query: query, owner: edge.owner}
		owners := p.m.entries[edge.addr].owners
		if deadline, _ := owners.get(key); !p.keeps(key, deadline) {
			continue
		}
		observed := owners.observed(key)
		if !eligible || rank.stamp.Before(observed) || (rank.stamp.Equal(observed) && edge.addr.Less(rank.addr)) {
			rank.stamp, rank.addr = observed, edge.addr
		}
		eligible = true
		if p.freedWith(edge.addr, owners, key) {
			rank.collateral++
		}
	}
	rank.query = query
	return rank, eligible
}

// freedWith reports whether addr leaves the exact map with the query of key. If
// that query holds addr through several owners, only the lowest reports true.
func (p *dnsReclaimPlan) freedWith(addr netip.Addr, owners dnsOwnerEdgeSet, key dnsOwnershipKey) bool {
	if _, incoming := p.incoming[addr]; incoming {
		return false
	}
	stays := func(other dnsOwnershipKey, deadline time.Time) bool {
		return other != key && p.keeps(other, deadline) && (other.query != key.query || lessDNSPolicyOwner(other.owner, key.owner))
	}
	if stays(owners.inlineKey, owners.inlineDeadline) {
		return false
	}
	for other, state := range owners.overflow {
		if stays(other, state.deadline) {
			return false
		}
	}
	return true
}

func lessDNSPolicyOwner(a, b dnsPolicyOwner) bool {
	return a.kind < b.kind || (a.kind == b.kind && a.domain < b.domain)
}

// rankOwned ranks an address by its newest edge from edge.owner.
func (p *dnsReclaimPlan) rankOwned(addr netip.Addr) (rank dnsReclaimRank, eligible bool) {
	if _, incoming := p.incoming[addr]; incoming {
		return rank, false
	}
	rank = dnsReclaimRank{collateral: 1, addr: addr}
	p.m.entries[addr].owners.eachObserved(func(key dnsOwnershipKey, deadline, observed time.Time) {
		if !p.keeps(key, deadline) {
			return
		}
		if key.owner != p.edge.owner {
			rank.collateral = 0
			return
		}
		eligible = true
		if rank.stamp.Before(observed) {
			rank.stamp = observed
		}
	})
	return rank, eligible
}

// matches reports whether the full plan reached the same graph.
func (p *dnsReclaimPlan) matches(projected map[netip.Addr]dnsOwnedIP) bool {
	edges := uint64(0)
	for _, entry := range projected {
		edges += uint64(entry.owners.len())
	}
	for _, drop := range p.drops {
		if _, kept := projected[drop.addr].owners.get(drop.key); kept {
			return false
		}
	}
	return edges == p.edges && uint64(len(projected)) == p.keys[0]+p.keys[1]
}

// commitIndexed applies a plan once the churn ledger and the exact map accept
// it. A rejection leaves the graph as it was.
func (m *dnsOwnershipManager) commitIndexed(p *dnsReclaimPlan, observedAt time.Time) (dnsAdmissionOutcome, error) {
	units := uint64(len(p.added) + p.evicted)
	reservation, err := m.churnBudget.reserve(observedAt, m.churnLimits.maxUnits, units)
	if err == nil && m.filter != nil {
		sortIPs(p.added)
		sortIPs(p.removed)
		switch {
		case len(p.removed) != 0:
			err = m.filter.ReplaceDNSAllowedIPs(p.removed, p.added)
		case len(p.added) != 0:
			err = m.filter.AddDNSAllowedIPs(p.added)
		}
	}
	if err != nil {
		m.reclaim = nil
		return dnsAdmissionOutcome{}, err
	}
	for _, drop := range p.drops {
		m.dropEdge(drop.addr, drop.key)
	}
	m.insertEdges(p.incoming, p.edge, observedAt)
	m.lruEvictions = saturatingAddUint64(m.lruEvictions, uint64(p.evicted))
	m.lastClock = observedAt
	m.churnBudget.commit(reservation)
	m.publishStats()
	resolved := dnsCapacityPressure | dnsWorkPressure
	if units != 0 {
		resolved |= dnsBudgetPressure
	}
	return dnsAdmissionOutcome{changed: true, committedUnits: units, resolvedPressure: resolved}, nil
}

// dropEdge removes one edge from the graph and its aggregates.
func (m *dnsOwnershipManager) dropEdge(addr netip.Addr, key dnsOwnershipKey) {
	entry := m.entries[addr]
	newest := !entry.owners.observed(key).Before(entry.lastObserved)
	entry.owners.remove(key)
	m.releaseEdge(addr, key)
	if entry.owners.occupied {
		if newest {
			entry.lastObserved = dnsEntryLastObserved(entry)
		}
		m.entries[addr] = entry
		return
	}
	delete(m.entries, addr)
	if addr.Is4() {
		m.physicalIPv4--
		m.normalIPv4--
	} else {
		m.physicalIPv6--
		m.normalIPv6--
	}
}

// remove drops one edge in place, whatever the number of edges which share the
// address.
func (owners *dnsOwnerEdgeSet) remove(key dnsOwnershipKey) {
	if owners.inlineKey != key {
		delete(owners.overflow, key)
		return
	}
	for next, state := range owners.overflow {
		owners.inlineKey, owners.inlineDeadline, owners.inlineObserved = next, state.deadline, state.observed
		delete(owners.overflow, next)
		return
	}
	*owners = dnsOwnerEdgeSet{}
}
