package daemon

import (
	"container/heap"
	"net"
	"net/netip"
	"time"
)

// dnsReclaimRank orders reclamation candidates: the fewest physical keys lost,
// then the least recently observed, then the lowest address and query.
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
	plan uint64 // the plan which last ranked it exactly
}

// dnsReclaimQueue is a heap of the candidates for one limit. A nil queue
// ignores every change, so the graph can report to queues no plan has needed.
//
// Ranks are lower bounds. A resolver refresh moves a candidate later, so it
// leaves the queue alone; a change which may move one earlier lowers its rank
// at once. A plan reranks the front before taking it.
type dnsReclaimQueue[K comparable] struct {
	idx   *dnsReclaimIndex
	items []*dnsReclaimItem[K]
	byKey map[K]*dnsReclaimItem[K]
	// exact ranks one key, or reports that it is no candidate.
	exact func(K) (dnsReclaimRank, bool)
}

// newDNSReclaimQueue files the candidates among the keys which each yields.
func newDNSReclaimQueue[K comparable](idx *dnsReclaimIndex, size int, each func(func(K)), exact func(K) (dnsReclaimRank, bool)) *dnsReclaimQueue[K] {
	q := &dnsReclaimQueue[K]{idx: idx, items: make([]*dnsReclaimItem[K], 0, size), byKey: make(map[K]*dnsReclaimItem[K], size), exact: exact}
	each(func(key K) {
		if rank, ok := exact(key); ok {
			item := &dnsReclaimItem[K]{key: key, rank: rank, pos: len(q.items), plan: idx.plan}
			q.items = append(q.items, item)
			q.byKey[key] = item
		}
	})
	heap.Init(q)
	return q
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

func (q *dnsReclaimQueue[K]) has(key K) bool { return q != nil && q.byKey[key] != nil }

// lower files key no later than rank.
func (q *dnsReclaimQueue[K]) lower(key K, rank dnsReclaimRank) {
	if q == nil {
		return
	}
	q.idx.m.planWork++
	item := q.byKey[key]
	if item == nil {
		item = &dnsReclaimItem[K]{key: key, rank: rank}
		q.byKey[key] = item
		heap.Push(q, item)
		return
	}
	item.plan = 0
	old := item.rank
	item.rank.collateral = min(old.collateral, rank.collateral)
	if rank.stamp.Before(old.stamp) {
		item.rank.stamp = rank.stamp
	}
	if rank.addr.Less(old.addr) {
		item.rank.addr = rank.addr
	}
	if item.rank.less(old) {
		heap.Fix(q, item.pos)
	}
}

func (q *dnsReclaimQueue[K]) remove(key K) {
	if q.has(key) {
		q.idx.m.planWork++
		heap.Remove(q, q.byKey[key].pos)
		delete(q.byKey, key)
	}
}

// rerank moves one item to its exact rank.
func (q *dnsReclaimQueue[K]) rerank(item *dnsReclaimItem[K]) {
	q.idx.m.planWork++
	rank, ok := q.exact(item.key)
	if !ok {
		q.remove(item.key)
		return
	}
	item.rank, item.plan = rank, q.idx.plan
	heap.Fix(q, item.pos)
}

// reclaim takes the need lowest-ranked candidates and returns how many it could
// not find. take reports false for one which the response protects.
func (q *dnsReclaimQueue[K]) reclaim(need uint64, take func(K) bool) uint64 {
	var held []dnsReclaimItem[K]
	for need != 0 && len(q.items) != 0 {
		front := q.items[0]
		if front.plan != q.idx.plan {
			q.rerank(front)
		} else if take(front.key) {
			need--
		} else {
			held = append(held, *front)
			q.remove(front.key)
		}
	}
	for _, item := range held {
		q.lower(item.key, item.rank)
	}
	return need
}

// dnsReclaimIndex keeps the ownership graph in reclamation order. Each queue
// fills when a plan first needs it, and every edge change maintains it from
// then on. An attachment below its limits has no index.
type dnsReclaimIndex struct {
	m    *dnsOwnershipManager
	plan uint64

	// keys and restored hold whole addresses by family. A provisional edge pins
	// a restored address, whose normal edges alone are reclaimable.
	keys, restored [2]*dnsReclaimQueue[netip.Addr]
	edges          *dnsReclaimQueue[netip.Addr] // addresses by oldest edge, shared ones first
	expiry         *dnsReclaimQueue[netip.Addr] // addresses by earliest deadline
	owners         map[dnsPolicyOwner]*dnsReclaimQueue[netip.Addr]
	domains        *dnsReclaimQueue[string]
	// queries holds the edges of each live domain which no policy rule
	// configures. It fills with domains.
	queries map[string]map[dnsQueryEdge]struct{}
}

type dnsQueryEdge struct {
	addr  netip.Addr
	owner dnsPolicyOwner
}

// dnsScansPerWorkItem is how many edges of one address a plan can scan in about
// the time of one queue move.
const dnsScansPerWorkItem = 16

// scanned charges the current plan for reading every edge of one address.
func (m *dnsOwnershipManager) scanned(edges int) {
	m.planWork += uint64(edges / dnsScansPerWorkItem)
}

// visited charges the current plan for looking up, copying or filing addresses,
// edges or queries, two to a work item.
func (m *dnsOwnershipManager) visited(items int) { m.planWork += uint64(items) / 2 }

func newDNSReclaimIndex(m *dnsOwnershipManager) *dnsReclaimIndex {
	return &dnsReclaimIndex{m: m, owners: make(map[dnsPolicyOwner]*dnsReclaimQueue[netip.Addr])}
}

func dnsFamily(addr netip.Addr) int {
	if addr.Is6() {
		return 1
	}
	return 0
}

func (idx *dnsReclaimIndex) eachAddress(fn func(netip.Addr)) {
	for addr := range idx.m.entries {
		fn(addr)
	}
}

func (idx *dnsReclaimIndex) expiryQueue() *dnsReclaimQueue[netip.Addr] {
	if idx.expiry == nil {
		idx.m.visited(len(idx.m.entries))
		idx.expiry = newDNSReclaimQueue(idx, len(idx.m.entries), idx.eachAddress, func(addr netip.Addr) (dnsReclaimRank, bool) {
			rank := dnsReclaimRank{addr: addr}
			owners := idx.m.entries[addr].owners
			idx.m.scanned(owners.len())
			owners.each(func(_ dnsOwnershipKey, deadline time.Time) {
				if !deadline.IsZero() && (rank.stamp.IsZero() || deadline.Before(rank.stamp)) {
					rank.stamp = deadline
				}
			})
			return rank, !rank.stamp.IsZero()
		})
	}
	return idx.expiry
}

func (idx *dnsReclaimIndex) edgeQueue() *dnsReclaimQueue[netip.Addr] {
	if idx.edges == nil {
		idx.m.visited(len(idx.m.entries))
		idx.edges = newDNSReclaimQueue(idx, len(idx.m.entries), idx.eachAddress, func(addr netip.Addr) (dnsReclaimRank, bool) {
			rank, found := dnsReclaimRank{addr: addr}, false
			owners := idx.m.entries[addr].owners
			idx.m.scanned(owners.len())
			if owners.len() == 1 {
				rank.collateral = 1
			}
			owners.eachObserved(func(key dnsOwnershipKey, _, observed time.Time) {
				if key.owner.kind != dnsOwnerProvisional && (!found || observed.Before(rank.stamp)) {
					rank.stamp, found = observed, true
				}
			})
			return rank, found
		})
	}
	return idx.edges
}

// addressQueues returns the keys and restored queues of one family.
func (idx *dnsReclaimIndex) addressQueues(family int) (keys, restored *dnsReclaimQueue[netip.Addr]) {
	if idx.keys[family] == nil {
		fill := func(pinned bool) *dnsReclaimQueue[netip.Addr] {
			idx.m.visited(len(idx.m.entries))
			return newDNSReclaimQueue(idx, 0, func(file func(netip.Addr)) {
				for addr, entry := range idx.m.entries {
					if dnsFamily(addr) == family && entryHasNormalOwner(entry) && entryHasProvisionalOwner(entry) == pinned {
						file(addr)
					}
				}
			}, func(addr netip.Addr) (dnsReclaimRank, bool) {
				return dnsReclaimRank{stamp: idx.m.entries[addr].lastObserved, addr: addr}, true
			})
		}
		idx.keys[family], idx.restored[family] = fill(false), fill(true)
	}
	return idx.keys[family], idx.restored[family]
}

// ownerQueue ranks the addresses of one policy owner by its newest edge there.
func (idx *dnsReclaimIndex) ownerQueue(owner dnsPolicyOwner) *dnsReclaimQueue[netip.Addr] {
	if idx.owners[owner] == nil {
		refs := idx.m.ownerIPRefs[owner]
		idx.m.visited(refs.uniqueLen())
		idx.owners[owner] = newDNSReclaimQueue(idx, refs.uniqueLen(), refs.each, func(addr netip.Addr) (dnsReclaimRank, bool) {
			rank := dnsReclaimRank{collateral: 1, addr: addr}
			owners := idx.m.entries[addr].owners
			idx.m.scanned(owners.len())
			owners.eachObserved(func(key dnsOwnershipKey, _, observed time.Time) {
				if key.owner != owner {
					rank.collateral = 0
				} else if rank.stamp.Before(observed) {
					rank.stamp = observed
				}
			})
			return rank, true
		})
	}
	return idx.owners[owner]
}

// domainQueue ranks each query by its newest edge. This avoids partially
// destroying a multi-address query merely because its first member is older
// than a complete, more-useful single-address query.
func (idx *dnsReclaimIndex) domainQueue() *dnsReclaimQueue[string] {
	if idx.domains == nil {
		idx.m.visited(len(idx.m.entries) + int(idx.m.edgeCount))
		idx.queries = make(map[string]map[dnsQueryEdge]struct{})
		for addr, entry := range idx.m.entries {
			entry.owners.each(func(key dnsOwnershipKey, _ time.Time) { idx.fileQueryEdge(addr, key) })
		}
		idx.domains = newDNSReclaimQueue(idx, len(idx.queries), func(file func(string)) {
			for query := range idx.queries {
				file(query)
			}
		}, func(query string) (dnsReclaimRank, bool) {
			rank := dnsReclaimRank{query: query}
			idx.m.visited(len(idx.queries[query]))
			freed := make(map[netip.Addr]struct{})
			for edge := range idx.queries[query] {
				owners := idx.m.entries[edge.addr].owners
				observed := owners.observed(dnsOwnershipKey{query: query, owner: edge.owner})
				if !rank.addr.IsValid() || rank.stamp.Before(observed) || (rank.stamp.Equal(observed) && edge.addr.Less(rank.addr)) {
					rank.stamp, rank.addr = observed, edge.addr
				}
				if owners.len() == 1 {
					rank.collateral++
				} else if _, sole := owners.soleQuery(dnsOwnershipKey{}); sole {
					freed[edge.addr] = struct{}{}
				}
			}
			rank.collateral += len(freed)
			return rank, true
		})
	}
	return idx.domains
}

// fileQueryEdge files one edge of a query which no policy rule configures.
func (idx *dnsReclaimIndex) fileQueryEdge(addr netip.Addr, key dnsOwnershipKey) {
	if _, configured := idx.m.policyDomains[key.query]; configured || key.owner.kind == dnsOwnerProvisional {
		return
	}
	edges := idx.queries[key.query]
	if edges == nil {
		edges = make(map[dnsQueryEdge]struct{})
		idx.queries[key.query] = edges
	}
	edges[dnsQueryEdge{addr, key.owner}] = struct{}{}
}

// inserted files one new edge of entry.
func (idx *dnsReclaimIndex) inserted(addr netip.Addr, entry dnsOwnedIP, key dnsOwnershipKey, deadline, observed time.Time) {
	if idx == nil {
		return
	}
	normal := key.owner.kind != dnsOwnerProvisional
	if idx.domains != nil {
		// Whoever held addr alone now shares it, so its removal frees one key fewer.
		if query, sole := entry.owners.soleQuery(key); sole && idx.queries[query] != nil {
			idx.domains.lower(query, dnsReclaimRank{query: query})
		}
		if idx.fileQueryEdge(addr, key); idx.queries[key.query] != nil {
			idx.domains.lower(key.query, dnsReclaimRank{stamp: observed, query: key.query})
		}
	}
	// If one owner held every earlier edge, the inline edge names it.
	idx.owners[entry.owners.inlineKey.owner].lower(addr, dnsReclaimRank{addr: addr})
	idx.owners[key.owner].lower(addr, dnsReclaimRank{addr: addr})

	if normal && !deadline.IsZero() {
		idx.expiry.lower(addr, dnsReclaimRank{stamp: deadline, addr: addr})
	}
	if normal || idx.edges.has(addr) {
		rank := dnsReclaimRank{stamp: observed, addr: addr}
		if entry.owners.len() == 1 {
			rank.collateral = 1
		}
		idx.edges.lower(addr, rank)
	}
	if !normal {
		idx.unfile(addr)
	}
	idx.file(addr, entry)
}

// removed unfiles one edge. owned reports whether another query still binds
// addr to the same owner.
func (idx *dnsReclaimIndex) removed(addr netip.Addr, key dnsOwnershipKey, owned bool) {
	if idx == nil {
		return
	}
	if key.owner.kind == dnsOwnerProvisional {
		idx.unfile(addr)
		return
	}
	if edges := idx.queries[key.query]; edges != nil {
		delete(edges, dnsQueryEdge{addr, key.owner})
		if len(edges) != 0 {
			idx.domains.lower(key.query, dnsReclaimRank{query: key.query})
		} else {
			idx.domains.remove(key.query)
			delete(idx.queries, key.query)
		}
	}
	if owned {
		idx.owners[key.owner].lower(addr, dnsReclaimRank{addr: addr})
	} else if owner := idx.owners[key.owner]; owner != nil {
		owner.remove(addr)
		if len(owner.items) == 0 {
			delete(idx.owners, key.owner)
		}
	}
}

// settle refiles an address which lost edges.
func (idx *dnsReclaimIndex) settle(addr netip.Addr, entry dnsOwnedIP) {
	if idx == nil {
		return
	}
	if !entryHasNormalOwner(entry) {
		idx.expiry.remove(addr)
		idx.edges.remove(addr)
		idx.unfile(addr)
		return
	}
	if idx.edges.has(addr) {
		idx.edges.byKey[addr].plan = 0
	}
	idx.file(addr, entry)
}

// file puts an address in keys, or in restored while a provisional edge pins it.
func (idx *dnsReclaimIndex) file(addr netip.Addr, entry dnsOwnedIP) {
	queue, restored := idx.keys[dnsFamily(addr)], idx.restored[dnsFamily(addr)]
	if queue == nil || !entryHasNormalOwner(entry) {
		return
	}
	if !queue.has(addr) && (restored.has(addr) || entryHasProvisionalOwner(entry)) {
		queue = restored
	}
	queue.lower(addr, dnsReclaimRank{stamp: entry.lastObserved, addr: addr})
}

func (idx *dnsReclaimIndex) unfile(addr netip.Addr) {
	idx.keys[dnsFamily(addr)].remove(addr)
	idx.restored[dnsFamily(addr)].remove(addr)
}

// refreshed follows a resolver refresh. A refresh moves a query earlier only
// while the clock stands still, when a lower address can tie its newest
// observation.
func (idx *dnsReclaimIndex) refreshed(query string, observed time.Time) {
	if idx != nil && idx.domains.has(query) && !idx.domains.byKey[query].rank.stamp.Before(observed) {
		idx.domains.lower(query, dnsReclaimRank{stamp: observed, query: query})
	}
}

// expiryBacklogLimit bounds the expired edges worth unlinking from the index one
// by one.
func (m *dnsOwnershipManager) expiryBacklogLimit() uint64 { return 8 + m.edgeCount/8 }

// expiredAddresses returns the addresses which hold an expired edge and counts
// those edges. It stops once the count exceeds limit.
func (m *dnsOwnershipManager) expiredAddresses(now time.Time, limit uint64) (addrs []netip.Addr, count uint64) {
	if m.reclaim == nil {
		m.scanned(len(m.entries) + int(m.edgeCount))
		for addr, entry := range m.entries {
			if edges := entry.owners.countExpired(now); edges != 0 {
				count += uint64(edges)
				addrs = append(addrs, addr)
				if count > limit {
					break
				}
			}
		}
		return addrs, count
	}
	q := m.reclaim.expiryQueue()
	var extended []*dnsReclaimItem[netip.Addr]
	for next := []int{0}; len(next) != 0 && count <= limit; {
		i := next[len(next)-1]
		next = next[:len(next)-1]
		if i >= len(q.items) || q.items[i].rank.stamp.After(now) {
			continue
		}
		next = append(next, 2*i+1, 2*i+2)
		owners := m.entries[q.items[i].key].owners
		m.planWork++
		m.scanned(owners.len())
		if edges := owners.countExpired(now); edges != 0 {
			count += uint64(edges)
			addrs = append(addrs, q.items[i].key)
		} else {
			extended = append(extended, q.items[i])
		}
	}
	for _, item := range extended {
		q.rerank(item)
	}
	return addrs, count
}

// dnsReclaimPlan applies one response to the graph in place. It keeps what a
// failure needs to restore the graph until the exact-map transaction commits.
type dnsReclaimPlan struct {
	m        *dnsOwnershipManager
	edge     dnsOwnershipKey
	incoming map[netip.Addr]time.Time
	undo     []dnsEdgeChange    // the inverse of every edge change
	replaced *dnsOwnershipGraph // the whole graph, if the plan edits a copy
	added    []net.IP
	gone     []net.IP // expired and evicted addresses; a copy omits the expired
	evicted  int
}

func (m *dnsOwnershipManager) newReclaimPlan(edge dnsOwnershipKey, incoming map[netip.Addr]time.Time) *dnsReclaimPlan {
	m.planWork = uint64(len(incoming))
	// The plan escapes. Copying keeps the caller's map on its stack, where a
	// refresh allocates nothing; maps.Clone would let it escape too.
	plan := &dnsReclaimPlan{m: m, edge: edge, incoming: make(map[netip.Addr]time.Time, len(incoming))}
	for addr, deadline := range incoming {
		plan.incoming[addr] = deadline
		if _, exists := m.entries[addr]; !exists {
			plan.added = append(plan.added, net.IP(addr.AsSlice()))
		}
	}
	return plan
}

// dropMatching scans the edges of addr and removes those which match.
func (p *dnsReclaimPlan) dropMatching(addr netip.Addr, match func(dnsOwnershipKey, time.Time) bool) {
	owners := p.m.entries[addr].owners
	p.m.scanned(owners.len())
	p.drop(addr, owners.keys(match)...)
}

func (p *dnsReclaimPlan) drop(addr netip.Addr, keys ...dnsOwnershipKey) {
	p.undo = p.m.dropEdges(p.undo, addr, keys)
	p.noteGone(addr)
}

func (p *dnsReclaimPlan) noteGone(addr netip.Addr) {
	_, incoming := p.incoming[addr]
	if _, alive := p.m.entries[addr]; !alive && !incoming {
		p.gone = append(p.gone, net.IP(addr.AsSlice()))
	}
}

func (p *dnsReclaimPlan) rollback() {
	if p.replaced != nil {
		p.m.dnsOwnershipGraph = *p.replaced
		return
	}
	for i := len(p.undo) - 1; i >= 0; i-- {
		change := p.undo[i]
		if _, present := p.m.entries[change.addr].owners.get(change.key); present {
			p.m.dropEdges(nil, change.addr, []dnsOwnershipKey{change.key})
		}
		if change.existed {
			p.m.putEdge(change.addr, change.key, change.before.deadline, change.before.observed)
		}
	}
}

// expire removes every expired edge. A large backlog costs less to leave behind
// in a copy than to unlink edge by edge, and a failure then restores it at once.
func (p *dnsReclaimPlan) expire(now time.Time) {
	m := p.m
	limit := m.expiryBacklogLimit()
	addrs, count := m.expiredAddresses(now, limit)
	if count > limit || m.reclaim == nil {
		m.visited(len(m.entries) + int(m.edgeCount+m.trackedDomains))
	}
	if count <= limit {
		if m.reclaim == nil {
			// Recount first, so that an aggregate which drifted high cannot evict.
			m.rebuildOwnershipIndexes()
			m.reclaim = newDNSReclaimIndex(m)
		}
		for _, addr := range addrs {
			p.drop(addr, m.entries[addr].owners.expired(now)...)
		}
		return
	}
	graph := m.dnsOwnershipGraph
	p.replaced = &graph
	m.entries = make(map[netip.Addr]dnsOwnedIP, len(graph.entries))
	for addr, entry := range graph.entries {
		var owners dnsOwnerEdgeSet
		entry.owners.eachObserved(func(key dnsOwnershipKey, deadline, observed time.Time) {
			if !dnsDeadlineExpired(deadline, now) {
				owners.putMaxObserved(key, deadline, observed)
			}
		})
		if owners.len() != 0 {
			entry.owners = owners
			entry.lastObserved = dnsEntryLastObserved(entry)
			m.entries[addr] = entry
		}
	}
	m.recountOwnership()
	m.reclaim = newDNSReclaimIndex(m)
}

// run applies expiry, then the response, then reclaims whatever exceeds each
// limit in turn. A valid graph plus one response exceeds the domain limit by at
// most one, and the address limit of no owner but the response's.
func (p *dnsReclaimPlan) run(now, observedAt time.Time) error {
	p.expire(now)
	expired := len(p.gone)
	m, idx, limits := p.m, p.m.reclaim, p.m.limits
	idx.plan++
	for addr, deadline := range p.incoming {
		change := dnsEdgeChange{addr: addr, key: p.edge}
		change.before.deadline, change.existed = m.entries[addr].owners.get(p.edge)
		change.before.observed = m.entries[addr].owners.observed(p.edge)
		p.undo = append(p.undo, change)
		m.putEdge(addr, p.edge, deadline, observedAt)
	}

	if need := excessUint64(m.trackedDomains, uint64(limits.maxTrackedDomains)); need != 0 {
		if need > 1 || idx.domainQueue().reclaim(need, p.takeQuery) != 0 {
			return m.capacityError(p.edge.owner)
		}
	}
	if need := excessUint64(uint64(m.ownerIPRefs[p.edge.owner].uniqueLen()), uint64(limits.maxIPsPerPolicyDomain)); need != 0 {
		if uint64(len(p.incoming)) > uint64(limits.maxIPsPerPolicyDomain) {
			return m.capacityError(p.edge.owner)
		}
		idx.ownerQueue(p.edge.owner).reclaim(need, p.takeOwner)
	}
	if need := excessUint64(m.edgeCount, uint64(limits.maxOwnershipEdges)); need != 0 {
		if idx.edgeQueue().reclaim(need, p.takeEdge) != 0 {
			return m.capacityError(p.edge.owner)
		}
	}
	var unmet uint64
	for family := range idx.keys {
		physical, normal, capacity := &m.physicalIPv4, &m.normalIPv4, m.capacity.IPv4Capacity
		if family == 1 {
			physical, normal, capacity = &m.physicalIPv6, &m.normalIPv6, m.capacity.IPv6Capacity
		}
		perFamily := uint64(limits.maxIPsPerFamily)
		if *normal <= perFamily && *physical <= uint64(capacity) {
			continue
		}
		// Normal ownership of a restored key counts toward the logical limit and
		// costs no physical key, so it goes first.
		keys, restored := idx.addressQueues(family)
		restored.reclaim(excessUint64(*normal, perFamily), p.takeAddress)
		unmet += keys.reclaim(max(excessUint64(*normal, perFamily), excessUint64(*physical, uint64(capacity))), p.takeAddress)
	}
	if unmet != 0 {
		return m.capacityError(p.edge.owner)
	}
	p.evicted = len(p.gone) - expired
	return nil
}

// removals lists the expired and evicted addresses.
func (p *dnsReclaimPlan) removals() []net.IP {
	if p.replaced != nil {
		p.gone = nil
		for addr := range p.replaced.entries {
			p.noteGone(addr)
		}
	}
	return p.gone
}

func (p *dnsReclaimPlan) takeQuery(query string) bool {
	if query == p.edge.query {
		return false
	}
	for edge := range p.m.reclaim.queries[query] {
		p.drop(edge.addr, dnsOwnershipKey{query: query, owner: edge.owner})
		// A live query with the name of the restored edge also takes that edge.
		if _, pinned := p.m.entries[edge.addr].owners.get(dnsRestoredEdge); pinned && query == dnsRestoredEdge.query {
			p.drop(edge.addr, dnsRestoredEdge)
		}
	}
	return true
}

func (p *dnsReclaimPlan) takeOwner(addr netip.Addr) bool {
	if _, incoming := p.incoming[addr]; incoming {
		return false
	}
	p.dropMatching(addr, func(key dnsOwnershipKey, _ time.Time) bool { return key.owner == p.edge.owner })
	return true
}

func (p *dnsReclaimPlan) takeEdge(addr netip.Addr) bool {
	_, incoming := p.incoming[addr]
	var victim dnsEdgeCandidate
	found := false
	owners := p.m.entries[addr].owners
	p.m.scanned(owners.len())
	owners.eachObserved(func(key dnsOwnershipKey, _, observed time.Time) {
		candidate := dnsEdgeCandidate{addr: addr, edge: key, observed: observed}
		if key.owner.kind == dnsOwnerProvisional || (incoming && key == p.edge) || (found && !lessDNSEdgeCandidate(candidate, victim)) {
			return
		}
		victim, found = candidate, true
	})
	if found {
		p.drop(addr, victim.edge)
	}
	return found
}

func (p *dnsReclaimPlan) takeAddress(addr netip.Addr) bool {
	if _, incoming := p.incoming[addr]; incoming {
		return false
	}
	p.dropMatching(addr, func(key dnsOwnershipKey, _ time.Time) bool { return key.owner.kind != dnsOwnerProvisional })
	return true
}

func excessUint64(value, limit uint64) uint64 {
	if value > limit {
		return value - limit
	}
	return 0
}

func (m *dnsOwnershipManager) capacityError(owner dnsPolicyOwner) error {
	limits, capacity := m.limits, m.capacity
	switch {
	case m.physicalIPv4 > uint64(capacity.IPv4Capacity) || m.physicalIPv6 > uint64(capacity.IPv6Capacity):
		return dnsCapacityError("exact maps would use IPv4=%d/%d IPv6=%d/%d and no eligible DNS key can be reclaimed", m.physicalIPv4, capacity.IPv4Capacity, m.physicalIPv6, capacity.IPv6Capacity)
	case m.normalIPv4 > uint64(limits.maxIPsPerFamily) || m.normalIPv6 > uint64(limits.maxIPsPerFamily):
		return dnsCapacityError("exact working set would use IPv4=%d IPv6=%d, per-family limit is %d, and no eligible DNS key can be reclaimed", m.normalIPv4, m.normalIPv6, limits.maxIPsPerFamily)
	case m.trackedDomains > uint64(limits.maxTrackedDomains):
		return dnsCapacityError("ownership would track %d total policy/query domains, limit is %d, and no complete query owner can be reclaimed", m.trackedDomains, limits.maxTrackedDomains)
	case m.edgeCount > uint64(limits.maxOwnershipEdges):
		return dnsCapacityError("ownership would use %d edges, limit is %d, and no eligible DNS key can be reclaimed", m.edgeCount, limits.maxOwnershipEdges)
	}
	return dnsCapacityError("policy owner %q would own %d unique addresses, limit is %d, and no eligible DNS key can be reclaimed", owner.domain, m.ownerIPRefs[owner].uniqueLen(), limits.maxIPsPerPolicyDomain)
}
