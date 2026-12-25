package daemon

import (
	"net"
	"net/netip"
	"sort"
	"time"

	"github.com/danthegoodman1/netfence/pkg/filter"
)

// oracleAdmitDetailed is the reference admission: it clones the graph, sorts
// every candidate afresh and rebuilds every index. The indexed planner must
// reach the same outcome, error, exact-map transaction and graph. The oracle
// functions share only the edge-set and ledger types with the planner.
func oracleAdmitDetailed(m *dnsOwnershipManager, req dnsAdmissionRequest) (dnsAdmissionOutcome, error) {
	canonical, err := canonicalizeDNSAdmissionRequest(req)
	if err != nil {
		return dnsAdmissionOutcome{}, err
	}
	query := string(canonical.queryDomain)
	owner := dnsPolicyOwner{kind: canonical.owner.kind, domain: string(canonical.owner.domain)}

	// Canonicalize and de-duplicate the entire response before any capacity
	// decision. Duplicate records consume one response slot/edge and extend to
	// the deterministic maximum effective deadline.
	now := m.now()
	deadlines := make(map[netip.Addr]time.Time, len(req.records))
	for _, record := range req.records {
		addr, err := canonicalDNSAddr(record.ip)
		if err != nil {
			return dnsAdmissionOutcome{}, err
		}
		ttl := record.ttl
		if ttl < m.minTTL {
			ttl = m.minTTL
		}
		deadline := now.Add(ttl)
		if old, ok := deadlines[addr]; !ok || old.Before(deadline) {
			deadlines[addr] = deadline
		}
	}
	if uint64(len(deadlines)) > uint64(m.limits.maxIPsPerResponse) {
		return dnsAdmissionOutcome{}, dnsCapacityError("response has %d unique addresses, limit is %d", len(deadlines), m.limits.maxIPsPerResponse)
	}
	if len(deadlines) == 0 {
		return dnsAdmissionOutcome{}, nil
	}
	observedAt := now
	if observedAt.Before(m.lastClock) {
		observedAt = m.lastClock
	}
	edge := dnsOwnershipKey{query: query, owner: owner}
	refreshOnly := true
	for addr := range deadlines {
		entry, exists := m.entries[addr]
		if !exists {
			refreshOnly = false
			break
		}
		deadline, owned := entry.owners.get(edge)
		if !owned || (!deadline.IsZero() && !deadline.After(now)) {
			refreshOnly = false
			break
		}
	}
	if refreshOnly {
		reservation, err := m.churnBudget.reserve(observedAt, m.churnLimits.maxUnits, 0)
		if err != nil {
			return dnsAdmissionOutcome{}, err
		}
		for addr, deadline := range deadlines {
			entry := m.entries[addr]
			entry.owners.putMaxObserved(edge, deadline, observedAt)
			entry.lastObserved = observedAt
			m.entries[addr] = entry
		}
		m.lastClock = observedAt
		m.churnBudget.commit(reservation)
		return dnsAdmissionOutcome{}, nil
	}
	if handled, committedUnits, err := oracleTryAdmitWithoutPressure(m, deadlines, edge, observedAt); handled {
		if err != nil {
			return dnsAdmissionOutcome{}, err
		}
		var resolved uint32
		if committedUnits != 0 {
			resolved = dnsCapacityPressure | dnsBudgetPressure
		}
		return dnsAdmissionOutcome{changed: true, committedUnits: committedUnits, resolvedPressure: resolved}, nil
	}

	// Every incoming address absent from the current exact working set must add
	// one physical key if this response succeeds. Reject an already-exhausted
	// budget from this response-sized lower bound before cloning and analyzing
	// the entire ownership graph. Existing physical keys deliberately contribute
	// zero here: metadata-only pressure can be resolved without any churn units
	// and must still reach the planner.
	var guaranteedUnits uint64
	for addr := range deadlines {
		if _, exists := m.entries[addr]; !exists {
			guaranteedUnits++
		}
	}
	if guaranteedUnits != 0 {
		if _, err := m.churnBudget.reserve(observedAt, m.churnLimits.maxUnits, guaranteedUnits); err != nil {
			return dnsAdmissionOutcome{}, err
		}
	}

	// Slow planning clones and analyzes the bounded ownership graph. Account
	// for that work in a distinct, stable-unit ledger before projection so even
	// an impossible or filter-failed plan consumes its share of the rolling
	// attempt allowance. This never commits or prunes the physical mutation
	// ledger, whose reservation remains transactional with the exact-map write.
	workCost := m.slowPlanWorkCost(len(deadlines))
	workReservation, err := m.workBudget.reserveWork(observedAt, m.currentWorkLimit(), workCost)
	if err != nil {
		return dnsAdmissionOutcome{}, err
	}
	m.workBudget.commit(workReservation)

	// Expiry, incoming ownership, LRU reclamation, and the final exact-map
	// replacement are one projected transaction. A later capacity, budget, or
	// kernel failure therefore leaves every pre-call live and expired edge
	// exactly as it was; expiry itself costs no churn units on success.
	projected := projectUnexpiredDNSOwnedEntries(m.entries, now)
	incoming := make(map[netip.Addr]struct{}, len(deadlines))
	for addr := range deadlines {
		incoming[addr] = struct{}{}
		entry, physicalExists := projected[addr]
		if !physicalExists {
			entry = dnsOwnedIP{addr: addr}
		}
		entry.owners.putMaxObserved(edge, deadlines[addr], observedAt)
		entry.lastObserved = observedAt
		projected[addr] = entry
	}

	evicted, err := selectDNSLRUEvictions(projected, incoming, edge, m.limits, m.policyDomains, m.capacity)
	if err != nil {
		return dnsAdmissionOutcome{}, err
	}
	toRemove := dnsEntryDifference(m.entries, projected)
	toAdd := dnsEntryDifference(projected, m.entries)
	units := uint64(len(toAdd)) + uint64(len(evicted))
	reservation, err := m.churnBudget.reserve(observedAt, m.churnLimits.maxUnits, units)
	if err != nil {
		return dnsAdmissionOutcome{}, err
	}
	if m.filter != nil {
		switch {
		case len(toRemove) != 0:
			if err := m.filter.ReplaceDNSAllowedIPs(toRemove, toAdd); err != nil {
				return dnsAdmissionOutcome{}, err
			}
		case len(toAdd) != 0:
			if err := m.filter.AddDNSAllowedIPs(toAdd); err != nil {
				return dnsAdmissionOutcome{}, err
			}
		}
	}
	m.entries = projected
	m.lruEvictions = saturatingAddUint64(m.lruEvictions, uint64(len(evicted)))
	oracleRebuildOwnershipIndexes(m)
	m.lastClock = observedAt
	m.churnBudget.commit(reservation)
	resolved := dnsCapacityPressure | dnsWorkPressure
	if units != 0 {
		resolved |= dnsBudgetPressure
	}
	return dnsAdmissionOutcome{changed: true, committedUnits: units, resolvedPressure: resolved}, nil
}

func oracleTryAdmitWithoutPressure(m *dnsOwnershipManager, deadlines map[netip.Addr]time.Time, edge dnsOwnershipKey, observedAt time.Time) (bool, uint64, error) {
	projected4, projected6 := m.normalIPv4, m.normalIPv6
	physical4, physical6 := m.physicalIPv4, m.physicalIPv6
	projectedEdges := m.edgeCount
	trackedDomains := m.trackedDomains
	ownerRefs := m.ownerIPRefs[edge.owner]
	projectedOwnerIPs := uint64(ownerRefs.uniqueLen())
	newQuery := m.queryRefs[edge.query] == 0
	if newQuery {
		if _, configured := m.policyDomains[edge.query]; !configured {
			var ok bool
			trackedDomains, ok = checkedAddUint64(trackedDomains, 1)
			if !ok {
				return true, 0, dnsCapacityError("tracked-domain counter overflow")
			}
		}
	}
	toAdd := make([]net.IP, 0, len(deadlines))
	for addr := range deadlines {
		entry, physicalExists := m.entries[addr]
		if !physicalExists {
			toAdd = append(toAdd, net.IP(addr.AsSlice()))
			var ok bool
			if addr.Is4() {
				physical4, ok = checkedAddUint64(physical4, 1)
			} else {
				physical6, ok = checkedAddUint64(physical6, 1)
			}
			if !ok {
				return true, 0, dnsCapacityError("physical exact-entry counter overflow")
			}
		}
		if _, edgeExists := entry.owners.get(edge); edgeExists {
			continue
		}
		var ok bool
		projectedEdges, ok = checkedAddUint64(projectedEdges, 1)
		if !ok {
			return true, 0, dnsCapacityError("ownership edge counter overflow")
		}
		if !entryHasNormalOwner(entry) {
			if addr.Is4() {
				projected4, ok = checkedAddUint64(projected4, 1)
			} else {
				projected6, ok = checkedAddUint64(projected6, 1)
			}
			if !ok {
				return true, 0, dnsCapacityError("normal exact-entry counter overflow")
			}
		}
		if ownerRefs.count(addr) == 0 {
			projectedOwnerIPs, ok = checkedAddUint64(projectedOwnerIPs, 1)
			if !ok {
				return true, 0, dnsCapacityError("policy-owner address counter overflow")
			}
		}
	}
	if projected4 > uint64(m.limits.maxIPsPerFamily) || projected6 > uint64(m.limits.maxIPsPerFamily) ||
		physical4 > uint64(m.capacity.IPv4Capacity) || physical6 > uint64(m.capacity.IPv6Capacity) ||
		projectedEdges > uint64(m.limits.maxOwnershipEdges) || trackedDomains > uint64(m.limits.maxTrackedDomains) ||
		projectedOwnerIPs > uint64(m.limits.maxIPsPerPolicyDomain) {
		return false, 0, nil
	}
	sortIPs(toAdd)
	reservation, err := m.churnBudget.reserve(observedAt, m.churnLimits.maxUnits, uint64(len(toAdd)))
	if err != nil {
		return true, 0, err
	}
	if m.filter != nil && len(toAdd) != 0 {
		if err := m.filter.AddDNSAllowedIPs(toAdd); err != nil {
			return true, 0, err
		}
	}
	for addr, deadline := range deadlines {
		entry, physicalExists := m.entries[addr]
		if !physicalExists {
			entry = dnsOwnedIP{addr: addr}
			if addr.Is4() {
				m.physicalIPv4++
			} else {
				m.physicalIPv6++
			}
		}
		_, edgeExists := entry.owners.get(edge)
		if !edgeExists {
			if !entryHasNormalOwner(entry) {
				if addr.Is4() {
					m.normalIPv4++
				} else {
					m.normalIPv6++
				}
			}
			m.edgeCount++
			if m.queryRefs[edge.query] == 0 {
				if _, configured := m.policyDomains[edge.query]; !configured {
					m.trackedDomains++
				}
			}
			m.queryRefs[edge.query]++
			refs := m.ownerIPRefs[edge.owner]
			refs.increment(addr)
			m.ownerIPRefs[edge.owner] = refs
		}
		entry.owners.putMaxObserved(edge, deadline, observedAt)
		entry.lastObserved = observedAt
		m.entries[addr] = entry
	}
	if m.physicalIPv4 > uint64(m.highWater4) {
		m.highWater4 = saturatingDNSCount(m.physicalIPv4)
	}
	if m.physicalIPv6 > uint64(m.highWater6) {
		m.highWater6 = saturatingDNSCount(m.physicalIPv6)
	}
	m.lastClock = observedAt
	m.churnBudget.commit(reservation)
	m.publishStats()
	return true, uint64(len(toAdd)), nil
}

func oracleExpire(m *dnsOwnershipManager, now time.Time) error {
	var changed []netip.Addr
	var remove []net.IP
	for addr, entry := range m.entries {
		expired := 0
		if d := entry.owners.inlineDeadline; !d.IsZero() && !d.After(now) {
			expired++
		}
		for _, state := range entry.owners.overflow {
			if !state.deadline.IsZero() && !state.deadline.After(now) {
				expired++
			}
		}
		if expired == 0 {
			continue
		}
		changed = append(changed, addr)
		if expired == entry.owners.len() && m.filter != nil {
			remove = append(remove, net.IP(addr.AsSlice()))
		}
	}
	if len(changed) == 0 {
		return nil
	}
	if len(remove) != 0 {
		sortIPs(remove)
		if err := m.filter.RemoveDNSAllowedIPs(remove); err != nil {
			return err
		}
		if len(remove) == len(m.entries) {
			// No owners survived. Drop all reverse references at once.
			clear(m.entries)
			oracleRebuildOwnershipIndexes(m)
			return nil
		}
	}
	for _, addr := range changed {
		entry := m.entries[addr]
		var surviving dnsOwnerEdgeSet
		entry.owners.eachObserved(func(edge dnsOwnershipKey, deadline, observed time.Time) {
			if deadline.IsZero() || deadline.After(now) {
				surviving.putMaxObserved(edge, deadline, observed)
			} else if edge.owner.kind != dnsOwnerProvisional {
				oracleReleaseEdge(m, addr, edge)
			}
		})
		wasNormal := entryHasNormalOwner(entry)
		entry.owners = surviving
		if wasNormal && !entryHasNormalOwner(entry) {
			if addr.Is4() {
				m.normalIPv4--
			} else {
				m.normalIPv6--
			}
		}
		if surviving.len() == 0 {
			delete(m.entries, addr)
			if addr.Is4() {
				m.physicalIPv4--
			} else {
				m.physicalIPv6--
			}
		} else {
			entry.lastObserved = dnsEntryLastObserved(entry)
			m.entries[addr] = entry
		}
	}
	m.publishStats()
	return nil
}

func oracleReleaseEdge(m *dnsOwnershipManager, addr netip.Addr, edge dnsOwnershipKey) {
	m.edgeCount--
	m.queryRefs[edge.query]--
	if m.queryRefs[edge.query] == 0 {
		delete(m.queryRefs, edge.query)
		if _, configured := m.policyDomains[edge.query]; !configured {
			m.trackedDomains--
		}
	}
	refs := m.ownerIPRefs[edge.owner]
	refs.decrement(addr)
	if refs.uniqueLen() == 0 {
		delete(m.ownerIPRefs, edge.owner)
	} else {
		m.ownerIPRefs[edge.owner] = refs
	}
}

func oracleRebuildOwnershipIndexes(m *dnsOwnershipManager) {
	m.normalIPv4, m.normalIPv6, m.physicalIPv4, m.physicalIPv6, m.edgeCount = 0, 0, 0, 0, 0
	m.queryRefs = make(map[string]uint64)
	m.ownerIPRefs = make(map[dnsPolicyOwner]dnsOwnerIPRefSet)
	var physical4, physical6 uint64
	for addr, entry := range m.entries {
		if addr.Is4() {
			physical4++
		} else {
			physical6++
		}
		if entryHasNormalOwner(entry) {
			if addr.Is4() {
				m.normalIPv4++
			} else {
				m.normalIPv6++
			}
		}
		entry.owners.each(func(edge dnsOwnershipKey, _ time.Time) {
			if edge.owner.kind == dnsOwnerProvisional {
				return
			}
			m.edgeCount++
			m.queryRefs[edge.query]++
			ownerRefs := m.ownerIPRefs[edge.owner]
			ownerRefs.increment(addr)
			m.ownerIPRefs[edge.owner] = ownerRefs
		})
	}
	m.physicalIPv4, m.physicalIPv6 = physical4, physical6
	domains := cloneDomainSet(m.policyDomains)
	for query := range m.queryRefs {
		domains[query] = struct{}{}
	}
	m.trackedDomains = uint64(len(domains))
	if physical4 > uint64(m.highWater4) {
		m.highWater4 = saturatingDNSCount(physical4)
	}
	if physical6 > uint64(m.highWater6) {
		m.highWater6 = saturatingDNSCount(physical6)
	}
	m.publishStats()
}

type dnsOwnedUsage struct {
	normal4, normal6     uint64
	physical4, physical6 uint64
	edges                uint64
	domains              map[string]struct{}
	ownerIPs             map[dnsPolicyOwner]map[netip.Addr]struct{}
}

func analyzeDNSOwnedState(entries map[netip.Addr]dnsOwnedIP, policyDomains map[string]struct{}) dnsOwnedUsage {
	usage := dnsOwnedUsage{
		domains:  cloneDomainSet(policyDomains),
		ownerIPs: make(map[dnsPolicyOwner]map[netip.Addr]struct{}),
	}
	for addr, entry := range entries {
		if addr.Is4() {
			usage.physical4++
		} else {
			usage.physical6++
		}
		if entryHasNormalOwner(entry) {
			if addr.Is4() {
				usage.normal4++
			} else {
				usage.normal6++
			}
		}
		entry.owners.each(func(edge dnsOwnershipKey, _ time.Time) {
			if edge.owner.kind == dnsOwnerProvisional {
				return
			}
			usage.edges++
			usage.domains[edge.query] = struct{}{}
			ips := usage.ownerIPs[edge.owner]
			if ips == nil {
				ips = make(map[netip.Addr]struct{})
				usage.ownerIPs[edge.owner] = ips
			}
			ips[addr] = struct{}{}
		})
	}
	return usage
}

type dnsOwnedViolations struct {
	ipv4, ipv6, edges, domains bool
	overOwners                 map[dnsPolicyOwner]struct{}
}

func (v dnsOwnedViolations) any() bool {
	return v.ipv4 || v.ipv6 || v.edges || v.domains || len(v.overOwners) != 0
}

func dnsUsageViolations(usage dnsOwnedUsage, limits dnsAdmissionLimits, capacity filter.DNSAllowOccupancy) dnsOwnedViolations {
	v := dnsOwnedViolations{overOwners: make(map[dnsPolicyOwner]struct{})}
	v.ipv4 = usage.normal4 > uint64(limits.maxIPsPerFamily) || usage.physical4 > uint64(capacity.IPv4Capacity)
	v.ipv6 = usage.normal6 > uint64(limits.maxIPsPerFamily) || usage.physical6 > uint64(capacity.IPv6Capacity)
	v.edges = usage.edges > uint64(limits.maxOwnershipEdges)
	v.domains = uint64(len(usage.domains)) > uint64(limits.maxTrackedDomains)
	for owner, ips := range usage.ownerIPs {
		if uint64(len(ips)) > uint64(limits.maxIPsPerPolicyDomain) {
			v.overOwners[owner] = struct{}{}
		}
	}
	return v
}

func dnsEntryIsLRUEligible(addr netip.Addr, entry dnsOwnedIP, incoming map[netip.Addr]struct{}) bool {
	_, isIncoming := incoming[addr]
	return !isIncoming && entryHasNormalOwner(entry) && !entryHasProvisionalOwner(entry)
}

func dnsEdgeIsIncoming(addr netip.Addr, edge, incomingEdge dnsOwnershipKey, incoming map[netip.Addr]struct{}) bool {
	_, isIncomingIP := incoming[addr]
	return isIncomingIP && edge == incomingEdge
}

type dnsQueryEvictionGroup struct {
	query              string
	addresses          []netip.Addr
	physicalCollateral int
	rankStamp          time.Time
	rankAddr           netip.Addr
}

func buildDNSQueryEvictionGroups(projected map[netip.Addr]dnsOwnedIP, incoming map[netip.Addr]struct{}, incomingEdge dnsOwnershipKey, policyDomains map[string]struct{}) []dnsQueryEvictionGroup {
	addressSets := make(map[string]map[netip.Addr]struct{})
	blocked := make(map[string]bool)
	rankStamps := make(map[string]time.Time)
	rankAddrs := make(map[string]netip.Addr)
	for addr, entry := range projected {
		entry.owners.eachObserved(func(edge dnsOwnershipKey, _ time.Time, observed time.Time) {
			if edge.owner.kind == dnsOwnerProvisional {
				return
			}
			if _, configured := policyDomains[edge.query]; configured {
				return
			}
			if dnsEdgeIsIncoming(addr, edge, incomingEdge, incoming) {
				blocked[edge.query] = true
				return
			}
			set := addressSets[edge.query]
			if set == nil {
				set = make(map[netip.Addr]struct{})
				addressSets[edge.query] = set
			}
			set[addr] = struct{}{}
			oldStamp, oldAddr := rankStamps[edge.query], rankAddrs[edge.query]
			if !oldAddr.IsValid() || oldStamp.Before(observed) || (oldStamp.Equal(observed) && addr.Less(oldAddr)) {
				rankStamps[edge.query] = observed
				rankAddrs[edge.query] = addr
			}
		})
	}
	groups := make([]dnsQueryEvictionGroup, 0, len(addressSets))
	for query, set := range addressSets {
		if blocked[query] || len(set) == 0 {
			continue
		}
		group := dnsQueryEvictionGroup{
			query: query, addresses: make([]netip.Addr, 0, len(set)),
			rankStamp: rankStamps[query], rankAddr: rankAddrs[query],
		}
		for addr := range set {
			group.addresses = append(group.addresses, addr)
			entry := projected[addr]
			if dnsMetadataRemovalDeletesPhysical(entry, func(candidate dnsOwnershipKey) bool {
				return candidate.query == query
			}) {
				group.physicalCollateral++
			}
		}
		sort.Slice(group.addresses, func(i, j int) bool { return group.addresses[i].Less(group.addresses[j]) })
		groups = append(groups, group)
	}
	// Reclaim the query whose newest required member is oldest. This avoids
	// partially destroying a multi-address query merely because its first
	// member is older than a complete, more-useful single-address group.
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].physicalCollateral != groups[j].physicalCollateral {
			return groups[i].physicalCollateral < groups[j].physicalCollateral
		}
		if !groups[i].rankStamp.Equal(groups[j].rankStamp) {
			return groups[i].rankStamp.Before(groups[j].rankStamp)
		}
		if groups[i].rankAddr != groups[j].rankAddr {
			return groups[i].rankAddr.Less(groups[j].rankAddr)
		}
		return groups[i].query < groups[j].query
	})
	return groups
}

func removeDNSOwnershipEdges(entry dnsOwnedIP, remove func(dnsOwnershipKey) bool) (dnsOwnedIP, int) {
	var owners dnsOwnerEdgeSet
	removed := 0
	entry.owners.eachObserved(func(edge dnsOwnershipKey, deadline, observed time.Time) {
		if remove(edge) {
			removed++
			return
		}
		owners.putMaxObserved(edge, deadline, observed)
	})
	entry.owners = owners
	entry.lastObserved = dnsEntryLastObserved(entry)
	return entry, removed
}

func applyDNSMetadataReclamation(projected map[netip.Addr]dnsOwnedIP, addr netip.Addr, remove func(dnsOwnershipKey) bool, physicalEvictions map[netip.Addr]struct{}) int {
	entry, ok := projected[addr]
	if !ok {
		return 0
	}
	entry, removed := removeDNSOwnershipEdges(entry, remove)
	if removed == 0 {
		return 0
	}
	if entry.owners.len() == 0 {
		delete(projected, addr)
		physicalEvictions[addr] = struct{}{}
	} else {
		projected[addr] = entry
	}
	return removed
}

type dnsOwnerIPCandidate struct {
	addr               netip.Addr
	physicalCollateral bool
	observed           time.Time
}

func dnsOwnerCandidates(projected map[netip.Addr]dnsOwnedIP, incoming map[netip.Addr]struct{}, incomingEdge dnsOwnershipKey, owner dnsPolicyOwner) []dnsOwnerIPCandidate {
	var candidates []dnsOwnerIPCandidate
	for addr, entry := range projected {
		found := false
		protected := false
		var observed time.Time
		entry.owners.eachObserved(func(edge dnsOwnershipKey, _ time.Time, edgeObserved time.Time) {
			if edge.owner != owner {
				return
			}
			if dnsEdgeIsIncoming(addr, edge, incomingEdge, incoming) || edge.owner.kind == dnsOwnerProvisional {
				protected = true
				return
			}
			found = true
			if observed.Before(edgeObserved) {
				observed = edgeObserved
			}
		})
		if found && !protected {
			collateral := dnsMetadataRemovalDeletesPhysical(entry, func(edge dnsOwnershipKey) bool {
				return edge.owner == owner
			})
			candidates = append(candidates, dnsOwnerIPCandidate{addr: addr, physicalCollateral: collateral, observed: observed})
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].physicalCollateral != candidates[j].physicalCollateral {
			return !candidates[i].physicalCollateral
		}
		if !candidates[i].observed.Equal(candidates[j].observed) {
			return candidates[i].observed.Before(candidates[j].observed)
		}
		return candidates[i].addr.Less(candidates[j].addr)
	})
	return candidates
}

// dnsEdgeCandidates returns zero-collateral candidates separately from the
// last removable edge at each otherwise-unprotected physical key. Within one
// key the oldest k-1 edges are logical-only removals; its newest edge is the
// possible whole-key removal. Sorting both global pools once preserves
// deterministic LRU while avoiding per-edge graph rescans under pressure.
func dnsEdgeCandidates(projected map[netip.Addr]dnsOwnedIP, incoming map[netip.Addr]struct{}, incomingEdge dnsOwnershipKey) (zeroCollateral, physicalCollateral []dnsEdgeCandidate) {
	for addr, entry := range projected {
		var first dnsEdgeCandidate
		var perEntry []dnsEdgeCandidate
		eligible := 0
		entry.owners.eachObserved(func(edge dnsOwnershipKey, _ time.Time, observed time.Time) {
			if edge.owner.kind != dnsOwnerProvisional && !dnsEdgeIsIncoming(addr, edge, incomingEdge, incoming) {
				candidate := dnsEdgeCandidate{addr: addr, edge: edge, observed: observed}
				switch eligible {
				case 0:
					first = candidate
				case 1:
					perEntry = make([]dnsEdgeCandidate, 0, entry.owners.len())
					perEntry = append(perEntry, first, candidate)
				default:
					perEntry = append(perEntry, candidate)
				}
				eligible++
			}
		})
		if eligible == 0 {
			continue
		}
		if eligible == 1 {
			if entry.owners.len() == 1 {
				physicalCollateral = append(physicalCollateral, first)
			} else {
				zeroCollateral = append(zeroCollateral, first)
			}
			continue
		}
		sort.Slice(perEntry, func(i, j int) bool { return lessDNSEdgeCandidate(perEntry[i], perEntry[j]) })
		if len(perEntry) < entry.owners.len() {
			zeroCollateral = append(zeroCollateral, perEntry...)
			continue
		}
		zeroCollateral = append(zeroCollateral, perEntry[:len(perEntry)-1]...)
		physicalCollateral = append(physicalCollateral, perEntry[len(perEntry)-1])
	}
	sort.Slice(zeroCollateral, func(i, j int) bool { return lessDNSEdgeCandidate(zeroCollateral[i], zeroCollateral[j]) })
	sort.Slice(physicalCollateral, func(i, j int) bool { return lessDNSEdgeCandidate(physicalCollateral[i], physicalCollateral[j]) })
	return zeroCollateral, physicalCollateral
}

func dnsMetadataRemovalDeletesPhysical(entry dnsOwnedIP, remove func(dnsOwnershipKey) bool) bool {
	removed := false
	remaining := false
	entry.owners.each(func(edge dnsOwnershipKey, _ time.Time) {
		if remove(edge) {
			removed = true
		} else {
			remaining = true
		}
	})
	return removed && !remaining
}

func selectDNSLRUEvictions(projected map[netip.Addr]dnsOwnedIP, incoming map[netip.Addr]struct{}, incomingEdge dnsOwnershipKey, limits dnsAdmissionLimits, policyDomains map[string]struct{}, capacity filter.DNSAllowOccupancy) ([]net.IP, error) {
	usage := analyzeDNSOwnedState(projected, policyDomains)
	evictedSet := make(map[netip.Addr]struct{})

	if uint64(len(usage.domains)) > uint64(limits.maxTrackedDomains) {
		excess := uint64(len(usage.domains)) - uint64(limits.maxTrackedDomains)
		groups := buildDNSQueryEvictionGroups(projected, incoming, incomingEdge, policyDomains)
		// A valid prestate plus one response can introduce at most one query
		// domain. A larger excess indicates an inconsistent caller-owned graph;
		// reject it rather than doing response-sized repeated full scans.
		if excess != 1 || len(groups) == 0 {
			return nil, dnsUsageCapacityError(usage, limits, capacity)
		}
		group := groups[0]
		for _, addr := range group.addresses {
			applyDNSMetadataReclamation(projected, addr,
				func(edge dnsOwnershipKey) bool {
					return edge.query == group.query && !dnsEdgeIsIncoming(addr, edge, incomingEdge, incoming)
				}, evictedSet)
		}
		usage = analyzeDNSOwnedState(projected, policyDomains)
	}

	type ownerUsage struct {
		owner dnsPolicyOwner
		count int
	}
	var overOwners []ownerUsage
	for owner, ips := range usage.ownerIPs {
		if uint64(len(ips)) > uint64(limits.maxIPsPerPolicyDomain) {
			overOwners = append(overOwners, ownerUsage{owner: owner, count: len(ips)})
		}
	}
	sort.Slice(overOwners, func(i, j int) bool {
		if overOwners[i].owner.kind != overOwners[j].owner.kind {
			return overOwners[i].owner.kind < overOwners[j].owner.kind
		}
		return overOwners[i].owner.domain < overOwners[j].owner.domain
	})
	if len(overOwners) > 1 || (len(overOwners) == 1 && overOwners[0].owner != incomingEdge.owner) {
		// A cap-valid prestate can only be pushed over this limit by the one
		// incoming owner. Reject inconsistent synthetic/corrupt state without
		// multiplying a full candidate scan by attacker-controlled owner count.
		return nil, dnsUsageCapacityError(usage, limits, capacity)
	}
	if len(overOwners) != 0 {
		for _, over := range overOwners {
			excess := uint64(over.count) - uint64(limits.maxIPsPerPolicyDomain)
			candidates := dnsOwnerCandidates(projected, incoming, incomingEdge, over.owner)
			if uint64(len(candidates)) < excess {
				return nil, dnsUsageCapacityError(usage, limits, capacity)
			}
			for _, candidate := range candidates[:excess] {
				applyDNSMetadataReclamation(projected, candidate.addr,
					func(edge dnsOwnershipKey) bool {
						return edge.owner == over.owner && !dnsEdgeIsIncoming(candidate.addr, edge, incomingEdge, incoming)
					}, evictedSet)
			}
		}
		usage = analyzeDNSOwnedState(projected, policyDomains)
	}
	if usage.edges > uint64(limits.maxOwnershipEdges) {
		excess := usage.edges - uint64(limits.maxOwnershipEdges)
		zeroCollateral, physicalCollateral := dnsEdgeCandidates(projected, incoming, incomingEdge)
		if uint64(len(zeroCollateral))+uint64(len(physicalCollateral)) < excess {
			return nil, dnsUsageCapacityError(usage, limits, capacity)
		}
		selected := make(map[netip.Addr]map[dnsOwnershipKey]struct{})
		remaining := excess
		for _, pool := range [][]dnsEdgeCandidate{zeroCollateral, physicalCollateral} {
			for _, candidate := range pool {
				if remaining == 0 {
					break
				}
				remove := selected[candidate.addr]
				if remove == nil {
					remove = make(map[dnsOwnershipKey]struct{})
					selected[candidate.addr] = remove
				}
				remove[candidate.edge] = struct{}{}
				remaining--
			}
		}
		for addr, remove := range selected {
			applyDNSMetadataReclamation(projected, addr,
				func(edge dnsOwnershipKey) bool {
					_, ok := remove[edge]
					return ok
				}, evictedSet)
		}
		usage = analyzeDNSOwnedState(projected, policyDomains)
	}

	normalNeed4 := uint64(0)
	if usage.normal4 > uint64(limits.maxIPsPerFamily) {
		normalNeed4 = usage.normal4 - uint64(limits.maxIPsPerFamily)
	}
	normalNeed6 := uint64(0)
	if usage.normal6 > uint64(limits.maxIPsPerFamily) {
		normalNeed6 = usage.normal6 - uint64(limits.maxIPsPerFamily)
	}
	// A provisional edge protects its restored physical key until an
	// authoritative reconciliation, but normal resolver metadata sharing that
	// key remains reclaimable. Strip the oldest such normal ownership first to
	// satisfy the logical per-family ceiling without a syscall or churn unit.
	if normalNeed4 != 0 || normalNeed6 != 0 {
		provisionalNormal := make([]dnsOwnedIP, 0)
		for addr, entry := range projected {
			_, isIncoming := incoming[addr]
			if !isIncoming && entryHasProvisionalOwner(entry) && entryHasNormalOwner(entry) {
				provisionalNormal = append(provisionalNormal, entry)
			}
		}
		sort.Slice(provisionalNormal, func(i, j int) bool {
			if !provisionalNormal[i].lastObserved.Equal(provisionalNormal[j].lastObserved) {
				return provisionalNormal[i].lastObserved.Before(provisionalNormal[j].lastObserved)
			}
			return provisionalNormal[i].addr.Less(provisionalNormal[j].addr)
		})
		removedNormal := false
		for _, candidate := range provisionalNormal {
			if (candidate.addr.Is4() && normalNeed4 == 0) || (candidate.addr.Is6() && normalNeed6 == 0) {
				continue
			}
			entry, removed := removeDNSOwnershipEdges(projected[candidate.addr], func(edge dnsOwnershipKey) bool {
				return edge.owner.kind != dnsOwnerProvisional
			})
			if removed == 0 {
				continue
			}
			projected[candidate.addr] = entry
			removedNormal = true
			if candidate.addr.Is4() {
				normalNeed4--
			} else {
				normalNeed6--
			}
			if normalNeed4 == 0 && normalNeed6 == 0 {
				break
			}
		}
		if removedNormal {
			usage = analyzeDNSOwnedState(projected, policyDomains)
		}
	}

	need4 := maxUint64Deficit(usage.normal4, uint64(limits.maxIPsPerFamily), usage.physical4, uint64(capacity.IPv4Capacity))
	need6 := maxUint64Deficit(usage.normal6, uint64(limits.maxIPsPerFamily), usage.physical6, uint64(capacity.IPv6Capacity))
	if need4 != 0 || need6 != 0 {
		candidates := make([]dnsOwnedIP, 0, len(projected))
		for addr, entry := range projected {
			if dnsEntryIsLRUEligible(addr, entry, incoming) {
				candidates = append(candidates, entry)
			}
		}
		sort.Slice(candidates, func(i, j int) bool {
			if !candidates[i].lastObserved.Equal(candidates[j].lastObserved) {
				return candidates[i].lastObserved.Before(candidates[j].lastObserved)
			}
			return candidates[i].addr.Less(candidates[j].addr)
		})
		for _, candidate := range candidates {
			if (candidate.addr.Is4() && need4 == 0) || (candidate.addr.Is6() && need6 == 0) {
				continue
			}
			delete(projected, candidate.addr)
			evictedSet[candidate.addr] = struct{}{}
			if candidate.addr.Is4() {
				need4--
			} else {
				need6--
			}
			if need4 == 0 && need6 == 0 {
				break
			}
		}
	}
	if need4 != 0 || need6 != 0 {
		return nil, dnsUsageCapacityError(analyzeDNSOwnedState(projected, policyDomains), limits, capacity)
	}
	usage = analyzeDNSOwnedState(projected, policyDomains)
	if dnsUsageViolations(usage, limits, capacity).any() {
		return nil, dnsUsageCapacityError(usage, limits, capacity)
	}
	if err := validateDNSOwnedState(projected, limits, policyDomains, true); err != nil {
		return nil, err
	}
	evicted := make([]net.IP, 0, len(evictedSet))
	for addr := range evictedSet {
		evicted = append(evicted, net.IP(addr.AsSlice()))
	}
	sortIPs(evicted)
	return evicted, nil
}

func dnsUsageCapacityError(usage dnsOwnedUsage, limits dnsAdmissionLimits, capacity filter.DNSAllowOccupancy) error {
	if usage.physical4 > uint64(capacity.IPv4Capacity) || usage.physical6 > uint64(capacity.IPv6Capacity) {
		return dnsCapacityError("exact maps would use IPv4=%d/%d IPv6=%d/%d and no eligible DNS key can be reclaimed", usage.physical4, capacity.IPv4Capacity, usage.physical6, capacity.IPv6Capacity)
	}
	if usage.normal4 > uint64(limits.maxIPsPerFamily) || usage.normal6 > uint64(limits.maxIPsPerFamily) {
		return dnsCapacityError("exact working set would use IPv4=%d IPv6=%d, per-family limit is %d, and no eligible DNS key can be reclaimed", usage.normal4, usage.normal6, limits.maxIPsPerFamily)
	}
	if uint64(len(usage.domains)) > uint64(limits.maxTrackedDomains) {
		return dnsCapacityError("ownership would track %d total policy/query domains, limit is %d, and no complete query owner can be reclaimed", len(usage.domains), limits.maxTrackedDomains)
	}
	if usage.edges > uint64(limits.maxOwnershipEdges) {
		return dnsCapacityError("ownership would use %d edges, limit is %d, and no eligible DNS key can be reclaimed", usage.edges, limits.maxOwnershipEdges)
	}
	type ownerUsage struct {
		owner dnsPolicyOwner
		count int
	}
	var over []ownerUsage
	for owner, ips := range usage.ownerIPs {
		if uint64(len(ips)) > uint64(limits.maxIPsPerPolicyDomain) {
			over = append(over, ownerUsage{owner: owner, count: len(ips)})
		}
	}
	sort.Slice(over, func(i, j int) bool {
		if over[i].owner.kind != over[j].owner.kind {
			return over[i].owner.kind < over[j].owner.kind
		}
		return over[i].owner.domain < over[j].owner.domain
	})
	if len(over) != 0 {
		return dnsCapacityError("policy owner %q would own %d unique addresses, limit is %d, and no eligible DNS key can be reclaimed", over[0].owner.domain, over[0].count, limits.maxIPsPerPolicyDomain)
	}
	return dnsCapacityError("projected DNS state exceeds a bounded capacity and no eligible DNS key can be reclaimed")
}

func projectUnexpiredDNSOwnedEntries(entries map[netip.Addr]dnsOwnedIP, now time.Time) map[netip.Addr]dnsOwnedIP {
	projected := make(map[netip.Addr]dnsOwnedIP, len(entries))
	for addr, entry := range entries {
		var owners dnsOwnerEdgeSet
		entry.owners.eachObserved(func(edge dnsOwnershipKey, deadline, observed time.Time) {
			if deadline.IsZero() || deadline.After(now) {
				owners.putMaxObserved(edge, deadline, observed)
			}
		})
		if owners.len() != 0 {
			projectedEntry := dnsOwnedIP{addr: addr, owners: owners}
			projectedEntry.lastObserved = dnsEntryLastObserved(projectedEntry)
			projected[addr] = projectedEntry
		}
	}
	return projected
}

func maxUint64Deficit(a, aLimit, b, bLimit uint64) uint64 {
	var aDeficit, bDeficit uint64
	if a > aLimit {
		aDeficit = a - aLimit
	}
	if b > bLimit {
		bDeficit = b - bLimit
	}
	if aDeficit > bDeficit {
		return aDeficit
	}
	return bDeficit
}
