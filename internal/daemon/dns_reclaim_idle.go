package daemon

import (
	"net/netip"
	"time"
)

// dnsIdleFillsPerWindow is how often in one churn window idle eviction may read
// the whole graph to fill a missing queue. The planning allowance admits as many
// full plans at the default ceilings.
const dnsIdleFillsPerWindow = 8

// planIdle plans an admission once the planning allowance is spent. It evicts
// only hosts which nobody has resolved for evictIdleAfter, the longest idle
// first, and reads them from the index. It returns nil, and the admission fails,
// when the next victim is too recent, another limit binds, or no index is ready.
func (m *dnsOwnershipManager) planIdle(edge dnsOwnershipKey, deadlines map[netip.Addr]time.Time, observedAt time.Time) *dnsReclaimPlan {
	if m.evictIdleAfter == 0 || m.reclaimOff {
		return nil
	}
	// Without a clock the plan counts every edge as live. The expiry pass removes
	// expired ones.
	p := m.newDNSReclaimPlan(edge, deadlines, time.Time{})
	if (!p.overDomains() && !p.overOwned()) || !p.fillIdleIndex(observedAt) {
		return nil
	}
	p.idx.used = observedAt
	idle := func(rank dnsReclaimRank, _ bool) bool { return observedAt.Sub(rank.stamp) >= m.evictIdleAfter }
	if p.overDomains() {
		victims := p.idx.aged.pick(1, p.rankAge)
		if len(victims) == 0 || !idle(p.rankAge(victims[0])) || !p.idx.tracksDomains() {
			return nil
		}
		p.evictQuery(victims[0])
	} else {
		victims := p.pickOwned()
		for _, addr := range victims {
			if !idle(p.rankOwned(addr)) {
				return nil
			}
		}
		for _, addr := range victims {
			p.evictOwned(addr)
		}
	}
	if !p.fits() {
		return nil
	}
	return p
}

// fillIdleIndex finds the queue which p needs, or fills it if the last fill is
// long enough ago.
func (p *dnsReclaimPlan) fillIdleIndex(observedAt time.Time) bool {
	m := p.m
	p.idx = m.reclaim
	if p.idx != nil && ((p.overDomains() && p.idx.aged != nil) || (!p.overDomains() && p.idx.owners[p.edge.owner] != nil)) {
		return true
	}
	if observedAt.Sub(m.idleFilled) < m.churnLimits.window/dnsIdleFillsPerWindow {
		return false
	}
	m.idleFilled = observedAt
	if p.idx == nil {
		for _, entry := range m.entries {
			if entryHasProvisionalOwner(entry) {
				return false
			}
		}
		p.idx = newDNSReclaimIndex(m)
		p.idx.due = time.Unix(0, 0) // the next indexed plan looks for expired edges
		m.reclaim = p.idx
	}
	if !p.overDomains() {
		p.idx.ownerQueue(p)
		return true
	}
	p.idx.domainQueue(p)
	queries := make([]string, 0, len(p.idx.queries))
	for query := range p.idx.queries {
		queries = append(queries, query)
	}
	p.idx.aged = newDNSReclaimQueue(queries, p.rankAge)
	return true
}

// rankAge ranks a query by its newest edge alone.
func (p *dnsReclaimPlan) rankAge(query string) (dnsReclaimRank, bool) {
	rank, eligible := p.rankQuery(query)
	rank.collateral = 0
	return rank, eligible
}
