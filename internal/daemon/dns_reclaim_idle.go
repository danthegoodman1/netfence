package daemon

import (
	"container/heap"
	"net/netip"
	"time"
)

const (
	// dnsIdleFillsPerWindow is how often in one churn window idle eviction may
	// read the whole graph to fill a missing queue. The planning allowance admits
	// as many full plans at the default ceilings.
	dnsIdleFillsPerWindow = 8
	// dnsIdleRest is how long idle eviction rests after it chose hosts which did
	// not make enough room, so that refused admissions stay cheap.
	dnsIdleRest = time.Second
	// dnsIdleLeast is how long a host must have been idle to give way to an
	// admission which the planning allowance pays for.
	dnsIdleLeast = time.Second
)

// dnsUseRecorder is a filter which knows when the workload last used the
// addresses that DNS allows.
type dnsUseRecorder interface {
	RecordsDNSUse() bool
	DNSUnusedFor(netip.Addr) (time.Duration, error)
}

// dnsIdleQueues order the queries of an index by their last activity. The queue
// of the zero owner holds all of them, and the queue of any other owner holds
// those which it binds to an address. An owner without a queue is not followed.
type dnsIdleQueues map[dnsPolicyOwner]*dnsReclaimQueue[string]

// inserted follows an admitted edge. Activity only makes a rank later, so a
// queued query stays where it is.
func (queues dnsIdleQueues) inserted(queries map[string]map[dnsQueryEdge]struct{}, key dnsOwnershipKey) {
	for _, owner := range []dnsPolicyOwner{{}, key.owner} {
		if q := queues[owner]; q != nil && q.byKey[key.query] == nil && queries[key.query] != nil {
			q.touch(key.query)
		}
	}
}

// released follows a removed edge. edges holds what the query has left.
func (queues dnsIdleQueues) released(edges map[dnsQueryEdge]struct{}, query string) {
	for owner, q := range queues {
		if dnsEdgesOf(edges, owner) {
			q.touch(query)
		} else if q.remove(query); q.Len() == 0 {
			delete(queues, owner)
		}
	}
}

// dnsEdgesOf reports whether one of the edges belongs to the queue of owner.
func dnsEdgesOf(edges map[dnsQueryEdge]struct{}, owner dnsPolicyOwner) bool {
	for edge := range edges {
		if owner == (dnsPolicyOwner{}) || edge.owner == owner {
			return true
		}
	}
	return false
}

// planIdle plans an admission once the planning allowance is spent. It evicts
// only hosts which have been idle for evictIdleAfter: nobody looked them up, and
// the workload used no address which closes with them. The longest idle host goes
// first. It returns nil, and the admission fails, when too few hosts are idle,
// another limit binds, or no index is ready.
func (m *dnsOwnershipManager) planIdle(edge dnsOwnershipKey, deadlines map[netip.Addr]time.Time, observedAt time.Time) *dnsReclaimPlan {
	if m.evictIdleAfter == 0 || m.reclaimOff || observedAt.Before(m.idleRest) {
		return nil
	}
	// Without a clock the plan counts every edge as live. The expiry pass removes
	// expired ones.
	p := m.newDNSReclaimPlan(edge, deadlines, time.Time{})
	if (!p.overDomains() && !p.overOwned()) || len(deadlines) > int(m.limits.maxIPsPerPolicyDomain) {
		return nil
	}
	if p.idx = m.reclaim; p.idx == nil || p.idx.aged[p.idleOwner()] == nil {
		if observedAt.Sub(m.idleFilled) < m.churnLimits.window/dnsIdleFillsPerWindow {
			return nil
		}
		m.idleFilled = observedAt
		if p.idx == nil {
			for _, entry := range m.entries {
				if entryHasProvisionalOwner(entry) {
					return nil
				}
			}
			p.idx = newDNSReclaimIndex(m)
			p.idx.due = time.Unix(0, 0) // the next indexed plan looks for expired edges
			m.reclaim = p.idx
		}
	}
	p.idx.used = observedAt
	if p.evictIdle(observedAt, m.evictIdleAfter); !p.fits() {
		if len(p.victims) != 0 {
			m.idleRest = observedAt.Add(dnsIdleRest)
		}
		return nil
	}
	return p
}

// idleOwner returns the owner whose hosts compete for room, or the zero owner if
// all hosts do.
func (p *dnsReclaimPlan) idleOwner() dnsPolicyOwner {
	if p.overOwned() {
		return p.edge.owner
	}
	return dnsPolicyOwner{}
}

// idleQueue returns the queue of the hosts which compete for room.
func (p *dnsReclaimPlan) idleQueue() *dnsReclaimQueue[string] {
	owner := p.idleOwner()
	if p.idx.aged[owner] == nil {
		p.idx.domainQueue(p)
		var queries []string
		for query, edges := range p.idx.queries {
			if dnsEdgesOf(edges, owner) {
				queries = append(queries, query)
			}
		}
		if p.idx.aged == nil {
			p.idx.aged = make(dnsIdleQueues)
		}
		p.idx.aged[owner] = newDNSReclaimQueue(queries, func(string) (dnsReclaimRank, bool) { return dnsReclaimRank{}, false })
	}
	return p.idx.aged[owner]
}

// evictIdle evicts the longest idle hosts until the response fits or the next
// host has been active within idleFor. A rank only has to be a lower bound of the
// last activity, so a host is read again only when its rank looks idle: about
// once per idleFor if it is active.
func (p *dnsReclaimPlan) evictIdle(observedAt time.Time, idleFor time.Duration) {
	q, idleSince := p.idleQueue(), observedAt.Add(-idleFor)
	if !p.idx.tracksDomains() {
		return
	}
	var taken []*dnsReclaimItem[string]
	for (p.overDomains() || p.overOwned()) && q.Len() != 0 && !q.items[0].rank.stamp.After(idleSince) {
		host := q.items[0]
		if active := p.lastActive(host.key, observedAt, idleSince); active.After(host.rank.stamp) {
			host.rank = dnsReclaimRank{stamp: active, query: host.key}
			heap.Fix(q, 0)
			continue
		}
		taken = append(taken, heap.Pop(q).(*dnsReclaimItem[string]))
		if host.key != p.edge.query { // somebody is looking that one up
			p.evictQuery(host.key)
		}
	}
	for _, host := range taken {
		heap.Push(q, host)
	}
}

// lastActive returns when a host was last looked up or used. It stops at the
// first activity which is recent enough to keep the host.
func (p *dnsReclaimPlan) lastActive(query string, observedAt, idleSince time.Time) (active time.Time) {
	edges := p.idx.queries[query]
	for edge := range edges {
		if observed := p.m.entries[edge.addr].owners.observed(dnsOwnershipKey{query, edge.owner}); observed.After(active) {
			active = observed
		}
	}
	for edge := range edges {
		if active.After(idleSince) {
			break
		}
		if p.staysOpen(edge.addr, dnsOwnershipKey{query, edge.owner}) {
			continue
		}
		unused, err := p.m.dnsUse.DNSUnusedFor(edge.addr)
		if err != nil {
			return observedAt // it may be in use
		}
		if used := observedAt.Add(-unused); used.After(active) {
			active = used
		}
	}
	return active
}

// staysOpen reports whether another host or the response keeps addr allowed for
// at least as long as the query of key does.
func (p *dnsReclaimPlan) staysOpen(addr netip.Addr, key dnsOwnershipKey) bool {
	owners := p.m.entries[addr].owners
	deadline, _ := owners.get(key)
	if until, incoming := p.incoming[addr]; incoming && !until.Before(deadline) {
		return true
	}
	stays := func(other dnsOwnershipKey, until time.Time) bool {
		return other.query != key.query && p.keeps(other, until) && !until.Before(deadline)
	}
	if stays(owners.inlineKey, owners.inlineDeadline) {
		return true
	}
	for other, state := range owners.overflow {
		if stays(other, state.deadline) {
			return true
		}
	}
	return false
}
