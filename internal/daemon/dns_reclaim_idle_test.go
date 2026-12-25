package daemon

import (
	"fmt"
	"maps"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/danthegoodman1/netfence/internal/config"
	"github.com/danthegoodman1/netfence/internal/store"
	"github.com/danthegoodman1/netfence/pkg/filter"
)

var dnsStockLimits = dnsAdmissionLimits{4096, 64, 1024, 1024, 8192}

// dnsIdleFixture resolves hosts on a stock attachment with a fake clock.
type dnsIdleFixture struct {
	m   *dnsOwnershipManager
	now time.Time
}

func newDNSIdleFixture(tb testing.TB, limits dnsAdmissionLimits, idleAfter time.Duration) *dnsIdleFixture {
	f := &dnsIdleFixture{now: time.Date(2026, 7, 19, 0, 0, 0, 0, time.UTC)}
	m, err := newDNSOwnershipManagerWithChurn(nil, limits, dnsChurnLimits{maxUnits: 8192, window: time.Minute}, time.Minute, func() time.Time { return f.now })
	require.NoError(tb, err)
	m.evictIdleAfter = idleAfter
	f.m = m
	return f
}

// resolve admits host i with its own addresses under its own name, or under one
// wildcard rule.
func (f *dnsIdleFixture) resolve(i, addresses int, wildcard bool) error {
	req := dnsAdmissionRequest{queryDomain: dnsPressureHost(i), owner: dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: dnsPressureHost(i)}}
	if wildcard {
		req.owner = dnsPolicyOwner{kind: dnsOwnerRule, domain: "crawl.example"}
	}
	for j := range addresses {
		req.records = append(req.records, dnsAdmissionRecord{ip: benchmarkOwnershipIPv4(i*4 + j + 1), ttl: time.Hour})
	}
	return f.m.admit(req)
}

func (f *dnsIdleFixture) spendAllowance(tb testing.TB) {
	tb.Helper()
	reservation, err := f.m.workBudget.reserveWork(f.now, f.m.currentWorkLimit(), uint64(f.m.currentWorkLimit()))
	require.NoError(tb, err)
	f.m.workBudget.commit(reservation)
}

// TestDNSIdleEvictionContinuesPastTheAllowance resolves 20 new hosts a second.
// Without the setting the planning allowance answers 45 of them a minute. With
// it, each host which stays idle for a minute gives way to a new one.
func TestDNSIdleEvictionContinuesPastTheAllowance(t *testing.T) {
	for _, wildcard := range []bool{false, true} {
		for idleAfter, want := range map[time.Duration]int{0: 45, time.Minute: 1024} {
			t.Run(fmt.Sprintf("wildcard_%t/idle_after_%s", wildcard, idleAfter), func(t *testing.T) {
				f := newDNSIdleFixture(t, dnsStockLimits, idleAfter)
				answered := make([]int, 4)
				for i := range 1200 * len(answered) {
					f.now = f.now.Add(50 * time.Millisecond)
					if f.resolve(i, 1, wildcard) == nil {
						answered[i/1200]++
					}
				}
				require.InDelta(t, want, answered[3], 3, "answers in minutes 1 to 4: %v", answered)
				require.False(t, f.m.reclaimOff)
				assertDNSOwnershipIndexes(t, f.m)
			})
		}
	}
}

// TestDNSIdleEvictionFollowsTheDaemonConfig sets the time in a config file and
// resolves 20 new hosts a second on an attachment of that daemon.
func TestDNSIdleEvictionFollowsTheDaemonConfig(t *testing.T) {
	for setting, want := range map[string]int{"# default": 45, "evict_idle_after: 1m": 1024} {
		t.Run(setting, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.yaml")
			require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, "data_dir: %q\nfilter:\n  bpf_pin_dir: ''\ndns:\n  listen_addr: 127.0.0.1\n  %s\n", dir, setting), 0600))
			cfg, err := config.Load(path)
			require.NoError(t, err)
			st, err := store.New(cfg.DBPath())
			require.NoError(t, err)
			defer st.Close()
			server, err := NewServer(cfg, st, zerolog.Nop(), "test")
			require.NoError(t, err)
			sink, err := server.newDNSFilterSink("att-1", &fakeFilter{})
			require.NoError(t, err)

			f := &dnsIdleFixture{m: sink.manager, now: time.Date(2026, 7, 19, 0, 0, 0, 0, time.UTC)}
			f.m.now = func() time.Time { return f.now }
			answered := make([]int, 4)
			for i := range 1200 * len(answered) {
				f.now = f.now.Add(50 * time.Millisecond)
				if f.resolve(i, 1, false) == nil {
					answered[i/1200]++
				}
			}
			require.InDelta(t, want, answered[3], 3, "answers in minutes 1 to 4: %v", answered)
		})
	}
}

// TestDNSIdleEvictionStopsAfterAFailedAudit refuses a new host although every
// other one has been idle long enough.
func TestDNSIdleEvictionStopsAfterAFailedAudit(t *testing.T) {
	limits := dnsStockLimits
	limits.maxTrackedDomains = 4
	f := newDNSIdleFixture(t, limits, time.Second)
	for i := range 4 {
		require.NoError(t, f.resolve(i, 1, false))
	}
	f.spendAllowance(t)
	f.now = f.now.Add(2 * time.Second)
	f.m.reclaimOff = true
	require.ErrorIs(t, f.resolve(4, 1, false), errDNSAdmissionWorkBudget)
	require.Nil(t, f.m.reclaim)
	f.m.reclaimOff = false
	require.NoError(t, f.resolve(4, 1, false))
}

// TestDNSIdleEvictionWaitsForAnIdleHost spends the allowance and then looks at
// one eviction at a time.
func TestDNSIdleEvictionWaitsForAnIdleHost(t *testing.T) {
	const idleAfter = 10 * time.Second
	limits := dnsStockLimits
	limits.maxTrackedDomains = 4
	f := newDNSIdleFixture(t, limits, idleAfter)
	require.NoError(t, f.resolve(0, 4, false))
	for i := 1; i < 4; i++ {
		f.now = f.now.Add(time.Second)
		require.NoError(t, f.resolve(i, 1, false))
	}
	f.spendAllowance(t)
	tracked := func() []string { return slices.Sorted(maps.Keys(f.m.queryRefs)) }
	hosts := func(indexes ...int) (names []string) {
		for _, i := range indexes {
			names = append(names, dnsPressureHost(i))
		}
		return names
	}

	f.now = f.now.Add(6 * time.Second) // host 0 has been idle for 9 seconds
	require.ErrorIs(t, f.resolve(4, 1, false), errDNSAdmissionWorkBudget)
	require.Equal(t, hosts(0, 1, 2, 3), tracked())

	f.now = f.now.Add(time.Second)
	require.NoError(t, f.resolve(4, 1, false), "host 0 has been idle for 10 seconds")
	require.Equal(t, hosts(1, 2, 3, 4), tracked(), "the longest idle host leaves, whatever its address count")

	require.NoError(t, f.resolve(1, 1, false))
	f.now = f.now.Add(2 * time.Second)
	require.NoError(t, f.resolve(5, 1, false))
	require.Equal(t, hosts(1, 3, 4, 5), tracked(), "a lookup keeps host 1")
}

// TestDNSIdleEvictionRationsFills drops the index with a policy change before
// every new host. Filling it again reads the whole graph, so that happens at most
// eight times a minute.
func TestDNSIdleEvictionRationsFills(t *testing.T) {
	limits := dnsStockLimits
	limits.maxTrackedDomains = 64
	f := newDNSIdleFixture(t, limits, time.Second)
	fills := 0
	for i := range 3 * 1200 {
		f.now = f.now.Add(50 * time.Millisecond)
		filled := f.m.idleFilled
		_ = f.resolve(i, 1, false)
		if i >= 2*1200 && f.m.idleFilled != filled {
			fills++
		}
		f.m.rebuildOwnershipIndexes()
	}
	require.NotZero(t, fills)
	require.LessOrEqual(t, fills, dnsIdleFillsPerWindow)
}

// TestDNSIdleEvictionOnRandomHistories checks every idle eviction against a scan
// of the graph: the victims come first in age order, each has been idle long
// enough, and the graph, the exact map and the index stay coherent.
func TestDNSIdleEvictionOnRandomHistories(t *testing.T) {
	const idleAfter = 4 * time.Second
	byDomain, byOwner := 0, 0
	for seed := range int64(100) {
		r := rand.New(rand.NewSource(seed))
		limits := dnsAdmissionLimits{uint32(8 + r.Intn(20)), 4, uint32(4 + r.Intn(8)), uint32(4 + r.Intn(8)), uint32(20 + r.Intn(30))}
		f := newDNSIdleFixture(t, limits, idleAfter)
		exact := newDNSSetFilter(limits.maxIPsPerFamily)
		if seed%4 == 0 {
			require.NoError(t, exact.AddDNSAllowedIPs([]net.IP{net.IPv4(192, 0, 2, 1).To4(), net.IPv4(192, 0, 2, 60).To4()}))
		}
		m, err := newDNSOwnershipManagerWithChurn(exact, limits, dnsChurnLimits{maxUnits: 400, window: time.Minute}, time.Second, func() time.Time { return f.now })
		require.NoError(t, err)
		require.NoError(t, m.seedPinned())
		m.evictIdleAfter = idleAfter
		wildcards := r.Intn(3)
		for range 400 {
			require.False(t, m.reclaimOff)
			f.now = f.now.Add(time.Duration(r.Intn(8)) * 100 * time.Millisecond)
			switch r.Intn(40) {
			case 0:
				policy := map[string]struct{}{fmt.Sprintf("q%d.example", r.Intn(30)): {}}
				_ = m.reconcile(limits, policy, func(query string) (dnsPolicyOwner, bool) {
					return dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: query}, r.Intn(4) != 0
				}, true)
				continue
			case 1, 2, 3:
				require.NoError(t, m.expire(f.now))
				continue
			}
			req := dnsAdmissionRequest{queryDomain: fmt.Sprintf("q%d.example", r.Intn(30))}
			req.owner = dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: req.queryDomain}
			if r.Intn(3) < wildcards {
				req.owner = dnsPolicyOwner{kind: dnsOwnerRule, domain: "example"}
			}
			incoming := map[netip.Addr]bool{}
			for range 1 + r.Intn(4) {
				ip := net.IPv4(192, 0, 2, byte(1+r.Intn(40))).To4()
				req.records = append(req.records, dnsAdmissionRecord{ip: ip, ttl: time.Duration(1+r.Intn(40)) * time.Second})
				incoming[netip.AddrFrom4([4]byte(ip))] = true
			}
			_, spent := m.workBudget.reserveWork(f.now, m.currentWorkLimit(), m.slowPlanWorkCost(len(incoming)))
			before, refs, domains := cloneDNSOwnedEntries(m.entries), m.queryRefs[req.queryDomain], m.trackedDomains
			if r.Intn(12) == 0 {
				exact.err = filter.ErrDNSAllowCapacity
			}
			outcome, err := m.admitDetailed(req)
			exact.err = nil
			if err != nil {
				require.NoError(t, compareDNSGraphs(m.entries, before), "seed %d", seed)
			}
			require.NoError(t, validateDNSOwnedState(m.entries, limits, m.policyDomains, true), "seed %d", seed)
			require.NoError(t, checkDNSReclaimIndex(m), "seed %d", seed)
			require.Len(t, exact.keys, len(m.entries))
			assertDNSOwnershipIndexes(t, m)
			if err != nil || spent == nil || outcome.resolvedPressure&dnsWorkPressure == 0 {
				continue
			}

			type victim struct {
				collateral int
				stamp      time.Time
				addr       netip.Addr
				name       string
			}
			candidates, dropped := map[string]victim{}, map[string]bool{}
			_, configured := m.policyDomains[req.queryDomain]
			domain := refs == 0 && !configured && domains == uint64(limits.maxTrackedDomains)
			for addr, entry := range before {
				require.False(t, entryHasProvisionalOwner(entry), "seed %d: idle eviction waits until restored keys are reconciled", seed)
				shared := 1
				entry.owners.each(func(key dnsOwnershipKey, _ time.Time) {
					if key.owner != req.owner {
						shared = 0
					}
				})
				entry.owners.eachObserved(func(key dnsOwnershipKey, _, observed time.Time) {
					name, next := key.query, victim{0, observed, addr, key.query}
					if !domain {
						name, next = addr.String(), victim{shared, observed, addr, ""}
					}
					if _, kept := m.entries[addr].owners.get(key); !kept {
						dropped[name] = true
					}
					_, protected := m.policyDomains[key.query]
					if (domain && (protected || key.query == req.queryDomain)) || (!domain && (incoming[addr] || key.owner != req.owner)) {
						return
					}
					if old, seen := candidates[name]; !seen || old.stamp.Before(observed) || (old.stamp.Equal(observed) && addr.Less(old.addr)) {
						candidates[name] = next
					}
				})
			}
			order := slices.SortedFunc(maps.Values(candidates), func(a, b victim) int {
				if a.collateral != b.collateral {
					return a.collateral - b.collateral
				}
				if !a.stamp.Equal(b.stamp) {
					return a.stamp.Compare(b.stamp)
				}
				if a.addr != b.addr {
					return a.addr.Compare(b.addr)
				}
				return strings.Compare(a.name, b.name)
			})
			require.NotEmpty(t, dropped, "seed %d", seed)
			for _, next := range order[:len(dropped)] {
				name := next.name
				if !domain {
					name = next.addr.String()
				}
				require.True(t, dropped[name], "seed %d: %v left before %+v", seed, dropped, next)
				require.GreaterOrEqual(t, f.now.Sub(next.stamp), idleAfter, "seed %d", seed)
			}
			if domain {
				byDomain++
			} else {
				byOwner++
			}
		}
	}
	require.NotZero(t, byDomain)
	require.NotZero(t, byOwner)
	t.Logf("%d evictions at the domain limit, %d at the owner limit", byDomain, byOwner)
}
