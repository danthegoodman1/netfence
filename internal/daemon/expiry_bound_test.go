package daemon

import (
	"bytes"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/danthegoodman1/netfence/pkg/filter"
)

// flakyFilter rejects writes of chosen CIDRs. Keying failures by CIDR gives two
// registries the same outcome whatever order they visit their entries in.
type flakyFilter struct {
	*fakeFilter
	reject map[string]bool
}

func (f *flakyFilter) try(cidr *net.IPNet, write func(*net.IPNet) error) error {
	if f.reject[filter.CIDRString(cidr)] {
		return syscall.EIO
	}
	return write(cidr)
}

func (f *flakyFilter) AllowIP(c *net.IPNet) error { return f.try(c, f.fakeFilter.AllowIP) }
func (f *flakyFilter) DenyIP(c *net.IPNet) error  { return f.try(c, f.fakeFilter.DenyIP) }
func (f *flakyFilter) RemoveAllowedIP(c *net.IPNet) error {
	return f.try(c, f.fakeFilter.RemoveAllowedIP)
}
func (f *flakyFilter) RemoveDeniedIP(c *net.IPNet) error {
	return f.try(c, f.fakeFilter.RemoveDeniedIP)
}

// stepClock mostly advances, and sometimes steps backwards or far ahead.
func stepClock(rng *rand.Rand, now time.Time) time.Time {
	switch rng.Intn(12) {
	case 0:
		return now.Add(-time.Duration(rng.Intn(15000)) * time.Millisecond)
	case 1:
		return now.Add(time.Minute)
	default:
		return now.Add(time.Duration(rng.Intn(1500)) * time.Millisecond)
	}
}

// Drive one registry as the janitor does and an identical one that forgets its
// bound before every tick. Both must sweep the same entries on the same tick.
func TestCIDRExpiryBoundMatchesFullScan(t *testing.T) {
	var pool []*net.IPNet
	for i := 0; i < 12; i++ {
		pool = append(pool, mustCIDR(t, fmt.Sprintf("10.0.%d.0/24", i)), mustCIDR(t, fmt.Sprintf("2001:db8:%x::/48", i)))
	}
	skipped, scanned, retried := 0, 0, 0
	for seed := int64(0); seed < 60; seed++ {
		rng := rand.New(rand.NewSource(seed))
		now := time.Unix(1700000000, 0)
		reject := make(map[string]bool)
		filters := [2]*flakyFilter{{&fakeFilter{}, reject}, {&fakeFilter{}, reject}}
		regs := [2]*ttlRegistry{newTTLRegistry(), newTTLRegistry()}
		both := func(step string, op func(*ttlRegistry, *flakyFilter) error) {
			got, want := op(regs[0], filters[0]), op(regs[1], filters[1])
			require.Equal(t, want == nil, got == nil, "seed %d %s", seed, step)
		}
		if seed%2 == 0 {
			for _, ff := range filters {
				ff.allowed = []string{pool[0].String(), pool[1].String()}
			}
			both("seed", func(r *ttlRegistry, _ *flakyFilter) error { return r.seedAdopted(pool[:2], nil) })
		}
		for step := 0; step < 400; step++ {
			name := fmt.Sprintf("step %d", step)
			cidr, list := pool[rng.Intn(len(pool))], ruleList(rng.Intn(2))
			ttl := time.Duration(rng.Intn(20000)) * time.Millisecond
			key := ttlKey{cidr: filter.CIDRString(cidr), list: list}
			switch op := rng.Intn(100); {
			case op < 30:
				both(name, func(r *ttlRegistry, f *flakyFilter) error { return r.addCP(f, cidr, list, ttl, now) })
			case op < 34:
				both(name, func(r *ttlRegistry, f *flakyFilter) error { return r.addSystem(f, cidr, list) })
			case op < 38:
				both(name, func(r *ttlRegistry, f *flakyFilter) error { return r.removeSystem(f, cidr, list) })
			case op < 42:
				both(name, func(r *ttlRegistry, f *flakyFilter) error { return r.remove(f, key) })
			case op < 44:
				both(name, func(r *ttlRegistry, f *flakyFilter) error { return r.clear(f) })
			case op < 48:
				var desired [2][]parsedCIDR
				for _, c := range pool {
					if rng.Intn(3) == 0 {
						l := rng.Intn(2)
						desired[l] = append(desired[l], parsedCIDR{cidr: c, ttl: time.Duration(rng.Intn(8)) * time.Second})
					}
				}
				both(name, func(r *ttlRegistry, f *flakyFilter) error {
					return r.reconcileAuthoritative(f, filter.ModeAllowlist, desired[listAllow], desired[listDeny], now)
				})
			case op < 49:
				both(name, func(r *ttlRegistry, f *flakyFilter) error {
					r.purge()
					f.allowed, f.denied = nil, nil
					return nil
				})
			case op < 54:
				clear(reject)
				for _, c := range pool {
					if rng.Intn(6) == 0 {
						reject[filter.CIDRString(c)] = true
					}
				}
			case op < 60:
				clear(reject)
			default:
				now = stepClock(rng, now)
				regs[1].mu.expiry = expiryBound{}
				if bound := regs[0].mu.expiry; bound.due(now) {
					scanned++
				} else {
					skipped++
				}
				require.Equal(t, regs[1].hasExpiredRemovableAllow(now), regs[0].hasExpiredRemovableAllow(now), "seed %d %s", seed, name)
				var swept [2][]string
				for i, r := range regs {
					for _, s := range r.expire(filters[i], now) {
						require.False(t, s.late, "seed %d %s: %s", seed, name, s.cidr)
						swept[i] = append(swept[i], fmt.Sprint(s.list, s.cidr, s.err))
						if s.err != nil {
							retried++
						}
					}
					slices.Sort(swept[i])
				}
				require.Equal(t, swept[1], swept[0], "seed %d %s", seed, name)
			}
			require.Equal(t, regs[1].entries, regs[0].entries, "seed %d %s", seed, name)
			_, wantAllow, wantDeny, _ := filters[1].snapshot()
			_, gotAllow, gotDeny, _ := filters[0].snapshot()
			require.ElementsMatch(t, wantAllow, gotAllow, "seed %d %s", seed, name)
			require.ElementsMatch(t, wantDeny, gotDeny, "seed %d %s", seed, name)
			if bound := regs[0].mu.expiry; !bound.next.IsZero() {
				require.LessOrEqual(t, bound.next.Sub(bound.seen), expiryRescanInterval)
				for key, entry := range regs[0].entries {
					require.True(t, entry.system || entry.policyOwned(), "seed %d %s: %v awaits a retry behind a bound", seed, name, key)
					require.False(t, entry.cp == cpFinite && entry.deadline.Before(bound.next), "seed %d %s: %v is due before the bound", seed, name, key)
				}
			}
		}
	}
	assert.NotZero(t, skipped)
	assert.NotZero(t, scanned)
	assert.NotZero(t, retried)
}

// Small limits keep admissions moving between the refresh, fast and reclaiming
// paths while policy, clock and filter failures change underneath them. Every
// deadline falls before the next rescan, so each admission must lower the bound.
func TestDNSExpiryBoundMatchesFullScan(t *testing.T) {
	type edgeState struct{ deadline, observed time.Time }
	snapshot := func(m *dnsOwnershipManager) map[netip.Addr]map[dnsOwnershipKey]edgeState {
		out := make(map[netip.Addr]map[dnsOwnershipKey]edgeState)
		for addr, entry := range m.entries {
			out[addr] = make(map[dnsOwnershipKey]edgeState)
			entry.owners.eachObserved(func(key dnsOwnershipKey, deadline, observed time.Time) {
				out[addr][key] = edgeState{deadline, observed}
			})
		}
		return out
	}
	skipped, scanned, retried, evicted := 0, 0, 0, uint64(0)
	limits := dnsAdmissionLimits{maxIPsPerFamily: 8, maxIPsPerResponse: 4, maxIPsPerPolicyDomain: 8, maxTrackedDomains: 9, maxOwnershipEdges: 24}
	for seed := int64(0); seed < 60; seed++ {
		rng := rand.New(rand.NewSource(seed))
		now := time.Unix(1700000000, 0)
		var filters [2]*fakeFilter
		var managers [2]*dnsOwnershipManager
		for i := range managers {
			filters[i] = &fakeFilter{dnsCapacity4: 8, dnsCapacity6: 8}
			if seed%2 == 0 {
				filters[i].dnsAllowed = []string{"192.0.2.1", "2001:db8::2"}
			}
			m, err := newDNSOwnershipManagerWithChurn(filters[i], limits,
				dnsChurnLimits{maxUnits: ^uint32(0), window: time.Minute}, 10*time.Second, func() time.Time { return now })
			require.NoError(t, err)
			require.NoError(t, m.seedPinned())
			managers[i] = m
		}
		both := func(step string, op func(*dnsOwnershipManager) error) error {
			got, want := op(managers[0]), op(managers[1])
			require.Equal(t, want == nil, got == nil, "seed %d %s: %v, %v", seed, step, got, want)
			return got
		}
		for step := 0; step < 400; step++ {
			name := fmt.Sprintf("step %d", step)
			switch op := rng.Intn(100); {
			case op < 45:
				req := dnsAdmissionRequest{
					queryDomain: fmt.Sprintf("q%d.example", rng.Intn(10)),
					owner:       dnsPolicyOwner{kind: dnsOwnerRule, domain: fmt.Sprintf("owner%d.example", rng.Intn(3))},
				}
				for n := 1 + rng.Intn(4); n > 0; n-- {
					ip := fmt.Sprintf([]string{"192.0.2.%d", "2001:db8::%d"}[rng.Intn(2)], 1+rng.Intn(9))
					req.records = append(req.records, dnsAdmissionRecord{ip: net.ParseIP(ip), ttl: time.Duration(rng.Intn(20000)) * time.Millisecond})
				}
				_ = both(name, func(m *dnsOwnershipManager) error { return m.admit(req) })
			case op < 50:
				remap, authoritative := rng.Intn(4), rng.Intn(2) == 0
				_ = both(name, func(m *dnsOwnershipManager) error {
					return m.reconcile(limits, map[string]struct{}{"owner0.example": {}}, func(query string) (dnsPolicyOwner, bool) {
						n := (int(query[1]-'0') + remap) % 4
						return dnsPolicyOwner{kind: dnsOwnerRule, domain: fmt.Sprintf("owner%d.example", n)}, n != 3
					}, authoritative)
				})
			case op < 60:
				var remove, change error
				if rng.Intn(2) == 0 {
					remove = syscall.EIO
				}
				if rng.Intn(4) == 0 {
					change = syscall.EIO
				}
				for _, ff := range filters {
					ff.dnsRemoveErr, ff.dnsAddErr, ff.dnsReplaceErr = remove, change, change
				}
			case op < 63:
				now = now.Add(-time.Duration(rng.Intn(15000)) * time.Millisecond)
			default:
				now = stepClock(rng, now)
				if bound := managers[0].expiry; bound.due(now) {
					scanned++
				} else {
					skipped++
				}
				managers[1].expiry = expiryBound{}
				if both(name, func(m *dnsOwnershipManager) error { return m.expire(now) }) != nil {
					retried++
				}
				require.Zero(t, managers[0].lateEdges, "seed %d %s", seed, name)
			}
			require.Equal(t, snapshot(managers[1]), snapshot(managers[0]), "seed %d %s", seed, name)
			want, _ := filters[1].dnsSnapshot()
			got, _ := filters[0].dnsSnapshot()
			require.ElementsMatch(t, want, got, "seed %d %s", seed, name)
			bound := managers[0].expiry
			for addr, entry := range managers[0].entries {
				entry.owners.each(func(_ dnsOwnershipKey, deadline time.Time) {
					require.False(t, !deadline.IsZero() && deadline.Before(bound.next), "seed %d %s: %s is due before the bound", seed, name, addr)
				})
			}
		}
		assertDNSOwnershipIndexes(t, managers[0])
		evicted += managers[0].lruEvictions
	}
	assert.NotZero(t, skipped)
	assert.NotZero(t, scanned)
	assert.NotZero(t, retried)
	assert.NotZero(t, evicted)
}

// Once a scan has set the bounds, backdate every entry without telling them.
// Any entry a tick visits is then overdue, so filter removals count visits. The
// rescan limits how long such a mistake lasts, and reports it.
func TestIdleJanitorTicksVisitNoEntriesUntilRescan(t *testing.T) {
	const n = 64
	server, _, id, ff, _ := newTestServerWithAttachment(t)
	clock := newFakeClock()
	server.now = clock.Now
	state := server.attachments[id]
	manager := state.dnsSink.manager
	var logs bytes.Buffer
	server.logger = zerolog.New(&logs).Level(zerolog.WarnLevel)
	state.dnsSink.logger = server.logger
	for i := 0; i < n; i++ {
		require.NoError(t, server.AllowCIDR(id, mustCIDR(t, fmt.Sprintf("10.0.%d.0/24", i)), time.Hour))
		require.NoError(t, server.DenyCIDR(id, mustCIDR(t, fmt.Sprintf("10.1.%d.0/24", i)), time.Hour))
		require.NoError(t, admitDNSLRUTest(t, manager, "a.example", "a.example", time.Hour, fmt.Sprintf("192.0.2.%d", i+1)))
	}
	visits := func() int {
		allowed, denied := ff.removeCalls()
		exact, _ := ff.dnsSnapshot()
		return len(allowed) + len(denied) + n - len(exact)
	}
	server.sweepExpiredTTLs(clock.Now())
	clock.Advance(expiryRescanInterval) // the first bound falls at random before this
	server.sweepExpiredTTLs(clock.Now())
	require.Zero(t, visits())

	for key, entry := range state.ttls.entries {
		if entry.cp == cpFinite {
			entry.deadline = clock.Now()
			state.ttls.entries[key] = entry
		}
	}
	for addr, entry := range manager.entries {
		entry.owners.inlineDeadline = clock.Now()
		manager.entries[addr] = entry
	}
	rescan := clock.Now().Add(expiryRescanInterval)
	for range int(expiryRescanInterval * 3 / 4 / time.Second) {
		clock.Advance(time.Second)
		server.sweepExpiredTTLs(clock.Now())
	}
	assert.Zero(t, visits(), "ticks before the bound must visit no entries")
	assert.Empty(t, logs.String())

	clock.Advance(rescan.Sub(clock.Now()))
	server.sweepExpiredTTLs(clock.Now())
	assert.Equal(t, 3*n, visits(), "the rescan must visit every entry")
	assert.Equal(t, 2*n, strings.Count(logs.String(), "CIDR outlived its TTL"))
	assert.Contains(t, logs.String(), `"edges":64,"message":"DNS allows outlived their TTL`)
}

// After a failed pass and a backward clock step, a new deadline can precede the
// last skipped tick. Closing it is on time and must raise no report.
func TestFailedScanForgetsLastTick(t *testing.T) {
	now := time.Unix(1700000000, 0)
	bound := expiryBound{next: now.Add(time.Second), seen: now}
	bound.scan(now.Add(time.Second)) // a failed pass drops this scan
	deadline := now.Add(-time.Second)
	bound.include(deadline)
	require.True(t, bound.due(now.Add(2*time.Second)))
	scan := bound.scan(now.Add(2 * time.Second))
	require.True(t, scan.expired(deadline))
	require.Zero(t, scan.late)
}

// Attachments filled together must not all rescan on the same tick. A pause of the
// daemon makes them all due at once, and later rescans must spread out again.
func TestExpiryRescansSpreadOverTicks(t *testing.T) {
	now := time.Unix(1700000000, 0)
	bounds := make([]expiryBound, 1000)
	tick := func() int {
		scans := 0
		for i := range bounds {
			if bounds[i].due(now) {
				scan := bounds[i].scan(now)
				bounds[i] = scan.bound()
				scans++
			}
		}
		now = now.Add(time.Second)
		return scans
	}
	require.Len(t, bounds, tick())
	for range 200 {
		require.Less(t, tick(), 100)
	}
	now = now.Add(expiryRescanInterval)
	require.Len(t, bounds, tick())
	for range 240 {
		tick()
	}
	for range 200 {
		require.Less(t, tick(), 200)
	}
}

func TestExpiryBoundIncludesItsDeadline(t *testing.T) {
	ff := &fakeFilter{}
	reg := newTTLRegistry()
	now := time.Unix(1700000000, 0)
	const ttl = expiryRescanInterval / 3
	require.NoError(t, reg.addCP(ff, mustCIDR(t, "10.0.0.0/8"), listAllow, ttl, now))
	require.Empty(t, reg.expire(ff, now))
	require.Empty(t, reg.expire(ff, now.Add(ttl-1)))
	require.Len(t, reg.expire(ff, now.Add(ttl)), 1)
}

// A registry mutation that takes the lock and says nothing about deadlines must
// still expire on time.
func TestRegistryLockForgetsExpiryBound(t *testing.T) {
	ff := &fakeFilter{}
	reg := newTTLRegistry()
	now := time.Unix(1700000000, 0)
	cidr := mustCIDR(t, "10.0.0.0/8")
	require.NoError(t, reg.addCP(ff, cidr, listAllow, time.Hour, now))
	require.Empty(t, reg.expire(ff, now))
	require.False(t, reg.mu.expiry.due(now))

	reg.mu.Lock()
	for key, entry := range reg.entries {
		entry.deadline = now.Add(time.Second)
		reg.entries[key] = entry
	}
	reg.mu.Unlock()
	require.Len(t, reg.expire(ff, now.Add(time.Second)), 1)
	assert.Empty(t, allowedRules(ff))
}

// A replacement graph may hold deadlines below the TTL floor.
func TestDNSGraphReplacementForgetsExpiryBound(t *testing.T) {
	now := time.Unix(1700000000, 0)
	ff := &fakeFilter{}
	m, err := newDNSOwnershipManager(ff, dnsAdmissionLimits{4096, 64, 4096, 64, 4096}, time.Minute, func() time.Time { return now })
	require.NoError(t, err)
	owner := dnsPolicyOwner{kind: dnsOwnerRule, domain: "a.example"}
	require.NoError(t, m.admit(dnsAdmissionRequest{
		queryDomain: "a.example", owner: owner,
		records: []dnsAdmissionRecord{{ip: net.ParseIP("192.0.2.1"), ttl: time.Hour}},
	}))
	require.NoError(t, m.expire(now))
	m.expiry.next = now.Add(expiryRescanInterval)

	for addr, entry := range m.entries {
		entry.owners.inlineDeadline = now.Add(time.Second)
		m.entries[addr] = entry
	}
	require.NoError(t, m.reconcile(m.limits, map[string]struct{}{"a.example": {}},
		func(string) (dnsPolicyOwner, bool) { return owner, true }, true))
	require.Len(t, m.entries, 1)

	now = now.Add(time.Second)
	require.NoError(t, m.expire(now))
	assert.Empty(t, m.entries)
	open, _ := ff.dnsSnapshot()
	assert.Empty(t, open)
}

// An admission may write a deadline that falls before the next rescan.
func TestShortDNSDeadlineClosesOnTime(t *testing.T) {
	now := time.Unix(1700000000, 0)
	ff := &fakeFilter{}
	m, err := newDNSOwnershipManager(ff, dnsAdmissionLimits{4096, 64, 4096, 64, 4096}, time.Second, func() time.Time { return now })
	require.NoError(t, err)
	admit := func(ip string, ttl time.Duration) {
		require.NoError(t, m.admit(dnsAdmissionRequest{
			queryDomain: ip, owner: dnsPolicyOwner{kind: dnsOwnerRule, domain: "example"},
			records: []dnsAdmissionRecord{{ip: net.ParseIP(ip), ttl: ttl}},
		}))
	}
	require.NoError(t, m.expire(now))
	m.expiry.next = now.Add(expiryRescanInterval)
	admit("192.0.2.1", time.Hour)
	require.Equal(t, now.Add(expiryRescanInterval), m.expiry.next)

	const ttl = expiryRescanInterval / 3
	admit("192.0.2.2", ttl)
	now = now.Add(ttl - 1)
	require.NoError(t, m.expire(now))
	require.Len(t, m.entries, 2)
	now = now.Add(1)
	require.NoError(t, m.expire(now))
	require.Len(t, m.entries, 1)
	require.Zero(t, m.lateEdges)
	open, _ := ff.dnsSnapshot()
	assert.Equal(t, []string{"192.0.2.1"}, open)
}

// Query goroutines may read the manager's clock without its mutation lane, so a
// read must leave the bound alone. The race detector covers the first half.
func TestDNSClockReadsLeaveExpiryBoundAlone(t *testing.T) {
	var clock atomic.Int64
	clock.Store(1700000000)
	m, err := newDNSOwnershipManager(&fakeFilter{}, dnsAdmissionLimits{4096, 64, 4096, 64, 4096}, time.Second,
		func() time.Time { return time.Unix(clock.Load(), 0) })
	require.NoError(t, err)

	stop, reader := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(reader)
		for {
			select {
			case <-stop:
				return
			default:
				m.now()
			}
		}
	}()
	for i := range 200 {
		require.NoError(t, m.admit(dnsAdmissionRequest{
			queryDomain: "a.example", owner: dnsPolicyOwner{kind: dnsOwnerRule, domain: "a.example"},
			records: []dnsAdmissionRecord{{ip: net.ParseIP("192.0.2.1"), ttl: time.Duration(i%60) * time.Second}},
		}))
		require.NoError(t, m.expire(time.Unix(clock.Add(1), 0)))
	}
	close(stop)
	<-reader

	bound := m.expiry
	require.False(t, bound.seen.IsZero())
	clock.Add(-10)
	m.now()
	require.Equal(t, bound, m.expiry)
}
