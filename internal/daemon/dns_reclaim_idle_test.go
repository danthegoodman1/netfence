package daemon

import (
	"bytes"
	"errors"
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

// dnsUseLog is a recording filter which the test tells about each use.
type dnsUseLog struct {
	dnsSetFilter
	now     *time.Time
	used    map[netip.Addr]time.Time
	reads   int
	readErr error
	off     bool // records nothing
}

func newDNSUseLog(capacity uint32, now *time.Time) *dnsUseLog {
	return &dnsUseLog{dnsSetFilter: *newDNSSetFilter(capacity), now: now, used: make(map[netip.Addr]time.Time)}
}

func (l *dnsUseLog) RecordsDNSUse() bool { return !l.off }

func (l *dnsUseLog) DNSUnusedFor(addr netip.Addr) (time.Duration, error) {
	l.reads++
	return l.now.Sub(l.used[addr]), l.readErr
}

// dnsIdleFixture resolves hosts on a stock attachment with a fake clock.
type dnsIdleFixture struct {
	m   *dnsOwnershipManager
	use *dnsUseLog
	now time.Time
}

func newDNSIdleFixture(tb testing.TB, limits dnsAdmissionLimits, idleAfter time.Duration) *dnsIdleFixture {
	f := &dnsIdleFixture{now: time.Date(2026, 7, 19, 0, 0, 0, 0, time.UTC)}
	f.use = newDNSUseLog(limits.maxIPsPerFamily, &f.now)
	f.use.disableLog = true
	m, err := newDNSOwnershipManagerWithChurn(f.use, limits, dnsChurnLimits{maxUnits: 8192, window: time.Minute}, time.Minute, func() time.Time { return f.now })
	require.NoError(tb, err)
	m.evictIdleAfter, m.dnsUse = idleAfter, f.use
	f.m = m
	return f
}

func dnsIdleAddr(host, address int) netip.Addr {
	return netip.AddrFrom4([4]byte(benchmarkOwnershipIPv4(host*4 + address + 1)))
}

// resolve admits host i with its own addresses under its own name, or under one
// wildcard rule.
func (f *dnsIdleFixture) resolve(i, addresses int, wildcard bool) error {
	var addrs []netip.Addr
	for j := range addresses {
		addrs = append(addrs, dnsIdleAddr(i, j))
	}
	return f.answer(dnsPressureHost(i), wildcard, time.Hour, addrs...)
}

func (f *dnsIdleFixture) answer(host string, wildcard bool, ttl time.Duration, addrs ...netip.Addr) error {
	req := dnsAdmissionRequest{queryDomain: host, owner: dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: host}}
	if wildcard {
		req.owner = dnsPolicyOwner{kind: dnsOwnerRule, domain: "crawl.example"}
	}
	for _, addr := range addrs {
		req.records = append(req.records, dnsAdmissionRecord{ip: addr.AsSlice(), ttl: ttl})
	}
	return f.m.admit(req)
}

// spendAllowance leaves idle eviction as the only way to make room.
func (f *dnsIdleFixture) spendAllowance(tb testing.TB) {
	tb.Helper()
	_, active := f.m.workBudget.activeAt(f.now)
	reservation, err := f.m.workBudget.reserveWork(f.now, f.m.currentWorkLimit(), uint64(f.m.currentWorkLimit())-active)
	require.NoError(tb, err)
	f.m.workBudget.commit(reservation)
}

func (f *dnsIdleFixture) tracked() []string { return slices.Sorted(maps.Keys(f.m.queryRefs)) }

func dnsPressureHosts(indexes ...int) (names []string) {
	for _, i := range indexes {
		names = append(names, dnsPressureHost(i))
	}
	return names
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
// resolves 20 new hosts a second on an attachment of that daemon. The rule stays
// off if the attachment's filter records no use.
func TestDNSIdleEvictionFollowsTheDaemonConfig(t *testing.T) {
	for _, test := range []struct {
		setting   string
		recording bool
		want      int
	}{{"# default", true, 45}, {"evict_idle_after: 1m", true, 1024}, {"evict_idle_after: 1m", false, 45}} {
		t.Run(fmt.Sprintf("%s/recording_%t", test.setting, test.recording), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.yaml")
			require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, "data_dir: %q\nfilter:\n  bpf_pin_dir: ''\ndns:\n  listen_addr: 127.0.0.1\n  %s\n", dir, test.setting), 0600))
			cfg, err := config.Load(path)
			require.NoError(t, err)
			st, err := store.New(cfg.DBPath())
			require.NoError(t, err)
			defer st.Close()
			var logged bytes.Buffer
			server, err := NewServer(cfg, st, zerolog.New(&logged), "test")
			require.NoError(t, err)
			f := &dnsIdleFixture{now: time.Date(2026, 7, 19, 0, 0, 0, 0, time.UTC)}
			attached := newDNSUseLog(4096, &f.now)
			attached.off = !test.recording
			sink, err := server.newDNSFilterSink("att-1", attached)
			require.NoError(t, err)
			require.Equal(t, !test.recording, strings.Contains(logged.String(), "dns.evict_idle_after is off for this attachment"))

			f.m = sink.manager
			f.m.now = func() time.Time { return f.now }
			answered := make([]int, 4)
			for i := range 1200 * len(answered) {
				f.now = f.now.Add(50 * time.Millisecond)
				if f.resolve(i, 1, false) == nil {
					answered[i/1200]++
				}
			}
			require.InDelta(t, test.want, answered[3], 3, "answers in minutes 1 to 4: %v", answered)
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

	f.now = f.now.Add(6 * time.Second) // host 0 has been idle for 9 seconds
	require.ErrorIs(t, f.resolve(4, 1, false), errDNSAdmissionWorkBudget)
	require.Equal(t, dnsPressureHosts(0, 1, 2, 3), f.tracked())

	f.now = f.now.Add(time.Second)
	require.NoError(t, f.resolve(4, 1, false), "host 0 has been idle for 10 seconds")
	require.Equal(t, dnsPressureHosts(1, 2, 3, 4), f.tracked(), "the longest idle host leaves, whatever its address count")

	require.NoError(t, f.resolve(1, 1, false))
	f.now = f.now.Add(3 * time.Second)
	f.use.used[dnsIdleAddr(2, 0)] = f.now.Add(-idleAfter + 1)
	require.NoError(t, f.resolve(5, 1, false))
	require.Equal(t, dnsPressureHosts(1, 2, 4, 5), f.tracked(), "a lookup keeps host 1, and traffic keeps host 2")

	f.now = f.now.Add(1)
	f.use.readErr = errors.New("map read")
	require.ErrorIs(t, f.resolve(6, 1, false), errDNSAdmissionWorkBudget, "host 2 may be in use")
	f.use.readErr = nil
	f.now = f.now.Add(idleAfter)
	require.NoError(t, f.resolve(6, 1, false))
	require.Equal(t, dnsPressureHosts(2, 4, 5, 6), f.tracked(), "the failed read counts as a use of host 2")
}

// TestDNSIdleEvictionSparesAHostWithoutTrafficYet admits a host whose answer is
// still on its way to the client, so that the workload cannot have used it. The
// lookup counts as its activity, and neither the allowance nor the rule takes it
// before hosts which have been in use for longer.
func TestDNSIdleEvictionSparesAHostWithoutTrafficYet(t *testing.T) {
	limits := dnsStockLimits
	limits.maxTrackedDomains = 4
	f := newDNSIdleFixture(t, limits, 2*time.Second)
	for i := range 3 {
		require.NoError(t, f.resolve(i, 1, false))
		f.now = f.now.Add(time.Second)
	}
	require.NoError(t, f.resolve(3, 1, false))
	f.now = f.now.Add(dnsIdleLeast - 1)
	for i := range 3 {
		f.use.used[dnsIdleAddr(i, 0)] = f.now
	}
	require.NoError(t, f.resolve(4, 1, false))
	require.Equal(t, dnsPressureHosts(1, 2, 3, 4), f.tracked(), "nobody is idle, so the allowance takes the oldest lookup")

	f.spendAllowance(t)
	f.now = f.now.Add(time.Second)
	for i := range 3 {
		f.use.used[dnsIdleAddr(i, 0)] = f.now
	}
	require.ErrorIs(t, f.resolve(5, 1, false), errDNSAdmissionWorkBudget, "host 3 was looked up 2 seconds ago, less a tick")
	f.now = f.now.Add(1)
	require.NoError(t, f.resolve(5, 1, false))
	require.Equal(t, dnsPressureHosts(1, 2, 4, 5), f.tracked())
}

// TestDNSIdleEvictionTakesWholeHosts binds the address limit of one rule. A
// host goes with all its addresses, or stays with all of them while the workload
// uses one.
func TestDNSIdleEvictionTakesWholeHosts(t *testing.T) {
	const idleAfter = 10 * time.Second
	limits := dnsStockLimits
	limits.maxIPsPerPolicyDomain = 8
	f := newDNSIdleFixture(t, limits, idleAfter)
	require.NoError(t, f.resolve(9, 1, false)) // another rule
	for i := range 4 {
		f.now = f.now.Add(time.Second)
		require.NoError(t, f.resolve(i, 2, true))
	}
	f.spendAllowance(t)
	f.now = f.now.Add(idleAfter)
	f.use.used[dnsIdleAddr(0, 1)] = f.now
	require.NoError(t, f.resolve(4, 3, true))
	require.Equal(t, dnsPressureHosts(0, 3, 4, 9), f.tracked())
	require.Len(t, f.m.entries, 2+2+3+1)

	require.ErrorIs(t, f.resolve(5, 4, true), errDNSAdmissionWorkBudget, "host 3 alone does not make enough room")
	require.ErrorIs(t, f.resolve(5, 2, true), errDNSAdmissionWorkBudget, "the rule rests")
	f.now = f.now.Add(dnsIdleRest)
	require.NoError(t, f.resolve(5, 2, true))
	require.Equal(t, dnsPressureHosts(0, 4, 5, 9), f.tracked())
}

// TestDNSIdleEvictionOfHostsWhichShareAnAddress lets the workload use one address
// of three hosts. Only the host which keeps it open longest has to stay.
func TestDNSIdleEvictionOfHostsWhichShareAnAddress(t *testing.T) {
	const idleAfter = 10 * time.Second
	shared := dnsIdleAddr(100, 0)
	for _, wildcard := range []bool{false, true} {
		limits := dnsStockLimits
		limits.maxTrackedDomains, limits.maxIPsPerPolicyDomain = 4, 4
		f := newDNSIdleFixture(t, limits, idleAfter)
		for i, ttl := range []time.Duration{2 * time.Hour, 3 * time.Hour, time.Hour} {
			require.NoError(t, f.answer(dnsPressureHost(i), wildcard, ttl, shared, dnsIdleAddr(i, 0)))
		}
		if !wildcard {
			require.NoError(t, f.resolve(3, 1, false))
		}
		closes := f.now.Add(3 * time.Hour)
		f.spendAllowance(t)
		f.now = f.now.Add(idleAfter)
		f.use.used[shared] = f.now
		for i := 4; i < 8; i++ {
			f.use.used[dnsIdleAddr(i, 0)] = f.now
			_ = f.resolve(i, 1, wildcard)
			f.now = f.now.Add(dnsIdleRest)
		}
		require.Contains(t, f.tracked(), dnsPressureHost(1))
		require.NotContains(t, f.tracked(), dnsPressureHost(0))
		require.NotContains(t, f.tracked(), dnsPressureHost(2))
		deadline, _ := dnsEntryDeadline(f.m.entries[shared])
		require.Equal(t, closes, deadline)
	}
}

// TestDNSIdleEvictionKeepsTheLastHostOfAnAddress needs the room of two hosts
// which share an address in use. The first may leave, because the second keeps the
// address open, and then the second has to stay.
func TestDNSIdleEvictionKeepsTheLastHostOfAnAddress(t *testing.T) {
	const idleAfter = 10 * time.Second
	shared := dnsIdleAddr(100, 0)
	limits := dnsStockLimits
	limits.maxIPsPerPolicyDomain = 3
	f := newDNSIdleFixture(t, limits, idleAfter)
	for i := range 2 {
		require.NoError(t, f.answer(dnsPressureHost(i), true, time.Hour, shared, dnsIdleAddr(i, 0)))
	}
	f.spendAllowance(t)
	f.now = f.now.Add(idleAfter)
	f.use.used[shared] = f.now
	require.ErrorIs(t, f.resolve(2, 2, true), errDNSAdmissionWorkBudget)
	f.now = f.now.Add(dnsIdleRest)
	require.NoError(t, f.resolve(2, 1, true))
	require.Contains(t, f.m.entries, shared)
	require.Len(t, f.tracked(), 2)
}

// TestDNSIdleEvictionOfAHostWhoseAddressTheResponseKeeps replaces a host with
// another one at the same address, which the workload uses. The response has to
// keep the address open at least as long.
func TestDNSIdleEvictionOfAHostWhoseAddressTheResponseKeeps(t *testing.T) {
	limits := dnsStockLimits
	limits.maxTrackedDomains = 1
	for ttl, replaced := range map[time.Duration]bool{59*time.Minute - 1: false, 59 * time.Minute: true} {
		f := newDNSIdleFixture(t, limits, time.Minute)
		require.NoError(t, f.resolve(0, 1, false)) // for an hour
		f.now = f.now.Add(time.Minute)
		f.spendAllowance(t)
		f.use.used[dnsIdleAddr(0, 0)] = f.now
		require.Equal(t, replaced, f.answer("next.example", false, ttl, dnsIdleAddr(0, 0)) == nil, "a TTL of %s", ttl)
	}
}

// dnsEntryDeadline returns when an address closes unless it is resolved again.
func dnsEntryDeadline(entry dnsOwnedIP) (deadline time.Time, held bool) {
	entry.owners.each(func(_ dnsOwnershipKey, until time.Time) {
		if held = true; until.After(deadline) {
			deadline = until
		}
	})
	return deadline, held
}

// TestDNSIdleEvictionSparesTraffic resolves 100 hosts once, sends to one address
// of each every ten seconds, and crawls 20 new hosts a second. The hosts stay,
// whether the allowance makes some of the room or is spent throughout.
func TestDNSIdleEvictionSparesTraffic(t *testing.T) {
	for _, test := range []struct {
		name      string
		addresses int
		wildcard  bool
		spent     bool
	}{
		{"tracked domains", 1, false, false},
		{"tracked domains, no allowance", 1, false, true},
		{"addresses of one rule", 3, true, false},
		{"addresses of one rule, no allowance", 3, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newDNSIdleFixture(t, dnsStockLimits, time.Minute)
			var connected []string
			for i := range 100 {
				require.NoError(t, f.resolve(i, test.addresses, test.wildcard))
				connected = append(connected, dnsPressureHost(i))
			}
			answered := 0
			for i := range 1200 * 5 {
				f.now = f.now.Add(50 * time.Millisecond)
				if i%200 == 0 {
					if test.spent {
						f.spendAllowance(t)
					}
					for host := range 100 {
						f.use.used[dnsIdleAddr(host, host%test.addresses)] = f.now
					}
				}
				if f.resolve(100+i, test.addresses, test.wildcard) == nil && i >= 1200*4 {
					answered++
				}
			}
			require.Subset(t, f.tracked(), connected)
			require.InDelta(t, 1024/test.addresses-100, answered, 20, "answers in the last minute")
			assertDNSOwnershipIndexes(t, f.m)
		})
	}
}

// TestDNSIdleEvictionSparesTrafficAfterABacklog lets 300 hosts expire at once,
// which takes the index away from the next plan. The plans after it still spare
// the least recently resolved host, which is in use.
func TestDNSIdleEvictionSparesTrafficAfterABacklog(t *testing.T) {
	limits := dnsStockLimits
	limits.maxTrackedDomains = 301
	f := newDNSIdleFixture(t, limits, time.Minute)
	require.NoError(t, f.resolve(0, 1, false))
	for i := range 300 {
		require.NoError(t, f.answer(dnsPressureHost(1+i), false, time.Minute, dnsIdleAddr(1+i, 0)))
	}
	f.now = f.now.Add(time.Minute)
	for i := range 300 {
		require.NoError(t, f.resolve(1000+i, 1, false))
	}
	require.Zero(t, f.m.stats().lruEvictions)
	f.now = f.now.Add(dnsIdleLeast)
	f.use.used[dnsIdleAddr(0, 0)] = f.now
	require.NoError(t, f.resolve(2000, 1, false))
	require.Contains(t, f.tracked(), dnsPressureHost(0))
	require.EqualValues(t, 1, f.m.stats().lruEvictions)
}

// TestDNSIdleEvictionLeavesBusyHostsToTheAllowance feeds one history to an
// attachment with the setting and to one without it. All hosts of the first were
// used within the last second, so both must take the same steps.
func TestDNSIdleEvictionLeavesBusyHostsToTheAllowance(t *testing.T) {
	evictions, refusals, audits := 0, 0, 0
	for seed := range int64(60) {
		r := rand.New(rand.NewSource(seed))
		limits := dnsAdmissionLimits{uint32(8 + r.Intn(20)), 4, uint32(4 + r.Intn(8)), uint32(4 + r.Intn(8)), uint32(20 + r.Intn(30))}
		f := newDNSIdleFixture(t, limits, time.Second)
		without := newDNSIdleFixture(t, limits, 0)
		plans := uint64(dnsReclaimAuditPeriod - 1 - r.Intn(8))
		for _, side := range []*dnsIdleFixture{f, without} {
			side.use.disableLog = false
			side.m.reclaimPlans = plans
		}
		for range 400 {
			f.now = f.now.Add(time.Duration(r.Intn(20)) * 100 * time.Millisecond)
			without.now = f.now
			for addr := range f.m.entries {
				if used := f.now.Add(-time.Duration(r.Intn(1000)) * time.Millisecond); used.After(f.use.used[addr]) {
					f.use.used[addr] = used
				}
			}
			if r.Intn(20) == 0 {
				require.NoError(t, f.m.expire(f.now))
				require.NoError(t, without.m.expire(f.now))
			}
			i, wildcard, ttl := r.Intn(30), r.Intn(3) == 0, time.Duration(1+r.Intn(40))*time.Second
			var addrs []netip.Addr
			for range 1 + r.Intn(4) {
				addrs = append(addrs, dnsIdleAddr(i, r.Intn(4)))
			}
			err, want := f.answer(dnsPressureHost(i), wildcard, ttl, addrs...), without.answer(dnsPressureHost(i), wildcard, ttl, addrs...)
			require.Equal(t, want, err, "seed %d", seed)
			if errors.Is(err, errDNSAdmissionWorkBudget) {
				refusals++
			}
			require.NoError(t, compareDNSGraphs(f.m.entries, without.m.entries), "seed %d", seed)
			require.False(t, f.m.reclaimOff)
			require.NoError(t, checkDNSReclaimIndex(f.m), "seed %d", seed)
		}
		require.Equal(t, without.use.log, f.use.log, "seed %d", seed)
		require.Equal(t, without.m.stats(), f.m.stats())
		if f.m.reclaimPlans >= dnsReclaimAuditPeriod {
			audits++
		}
		evictions += int(f.m.stats().lruEvictions)
	}
	t.Logf("%d evictions, %d refusals, %d audits", evictions, refusals, audits)
	for _, reached := range []int{evictions, refusals, audits} {
		require.NotZero(t, reached)
	}
}

// TestDNSIdleEvictionReadsUsesSparingly fills an attachment with hosts which the
// workload keeps in use, and asks for 20 more a second. A refusal costs a look at
// the least active host. Each host is read again only after its last known use has
// become too old.
func TestDNSIdleEvictionReadsUsesSparingly(t *testing.T) {
	f := newDNSIdleFixture(t, dnsStockLimits, time.Minute)
	for i := range 1024 {
		require.NoError(t, f.resolve(i, 1, false))
	}
	const minutes = 5
	for i := range 1200 * minutes {
		f.now = f.now.Add(50 * time.Millisecond)
		if i%20 == 0 {
			f.spendAllowance(t)
			for host := range 1024 {
				f.use.used[dnsIdleAddr(host, 0)] = f.now
			}
		}
		require.ErrorIs(t, f.resolve(1024+i, 1, false), errDNSAdmissionWorkBudget)
	}
	require.NotZero(t, f.use.reads)
	require.LessOrEqual(t, f.use.reads, 1024*minutes)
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

// latestDNSActivity maps each query to its newest lookup or use of any address
// that it holds, shared or not.
func latestDNSActivity(m *dnsOwnershipManager) map[string]time.Time {
	latest := make(map[string]time.Time)
	for addr, entry := range m.entries {
		unused, _ := m.dnsUse.DNSUnusedFor(addr)
		used := m.now().Add(-unused)
		entry.owners.eachObserved(func(key dnsOwnershipKey, _, observed time.Time) {
			for _, active := range []time.Time{observed, used} {
				if active.After(latest[key.query]) {
					latest[key.query] = active
				}
			}
		})
	}
	return latest
}

// TestDNSIdleEvictionOnRandomHistories checks every idle eviction against a scan
// of the graph. Whole hosts leave, the least active first, and nobody has looked
// them up lately. No address in use closes, now or earlier than it would have. A
// refusal means that no idle host was left. While the allowance pays, an address
// in use closes only if no idle host is left either. The graph, the exact map and
// the index stay coherent.
func TestDNSIdleEvictionOnRandomHistories(t *testing.T) {
	const idleAfter = 4 * time.Second
	reached := map[string]int{}
	for seed := range int64(100) {
		r := rand.New(rand.NewSource(seed))
		limits := dnsAdmissionLimits{uint32(8 + r.Intn(20)), 4, uint32(4 + r.Intn(8)), uint32(4 + r.Intn(8)), uint32(20 + r.Intn(30))}
		now := time.Date(2026, 7, 19, 0, 0, 0, 0, time.UTC)
		exact := newDNSUseLog(limits.maxIPsPerFamily, &now)
		if seed%4 == 0 {
			require.NoError(t, exact.AddDNSAllowedIPs([]net.IP{net.IPv4(192, 0, 2, 1).To4(), net.IPv4(192, 0, 2, 60).To4()}))
		}
		m, err := newDNSOwnershipManagerWithChurn(exact, limits, dnsChurnLimits{maxUnits: 400, window: time.Minute}, time.Second, func() time.Time { return now })
		require.NoError(t, err)
		require.NoError(t, m.seedPinned())
		m.evictIdleAfter, m.dnsUse = idleAfter, exact
		m.reclaimPlans = uint64(dnsReclaimAuditPeriod - 1 - r.Intn(3)) // reach an audit
		wildcards, traffic := r.Intn(3), r.Intn(4)
		for range 400 {
			require.False(t, m.reclaimOff)
			now = now.Add(time.Duration(r.Intn(8)) * 100 * time.Millisecond)
			for addr := range m.entries {
				if r.Intn(20) < traffic {
					exact.used[addr] = now
				}
			}
			switch r.Intn(40) {
			case 0:
				policy := map[string]struct{}{fmt.Sprintf("q%d.example", r.Intn(30)): {}}
				_ = m.reconcile(limits, policy, func(query string) (dnsPolicyOwner, bool) {
					return dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: query}, r.Intn(4) != 0
				}, true)
				continue
			case 1, 2, 3:
				require.NoError(t, m.expire(now))
				continue
			}
			req := dnsAdmissionRequest{queryDomain: fmt.Sprintf("q%d.example", r.Intn(30))}
			req.owner = dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: req.queryDomain}
			if r.Intn(3) < wildcards {
				req.owner = dnsPolicyOwner{kind: dnsOwnerRule, domain: "example"}
			}
			owned, incoming := m.ownerIPRefs[req.owner].uniqueLen(), map[netip.Addr]bool{}
			for range 1 + r.Intn(4) {
				ip := net.IPv4(192, 0, 2, byte(1+r.Intn(40))).To4()
				addr := netip.AddrFrom4([4]byte(ip))
				req.records = append(req.records, dnsAdmissionRecord{ip: ip, ttl: time.Duration(1+r.Intn(40)) * time.Second})
				if refs := m.ownerIPRefs[req.owner]; !incoming[addr] && refs.count(addr) == 0 {
					owned++
				}
				incoming[addr] = true
			}
			var full dnsPolicyOwner // whose hosts compete for room
			_, configured := m.policyDomains[req.queryDomain]
			pressed := !configured && m.queryRefs[req.queryDomain] == 0 && m.trackedDomains == uint64(limits.maxTrackedDomains)
			if owned > int(limits.maxIPsPerPolicyDomain) {
				full, pressed = req.owner, true
			}
			_, spent := m.workBudget.reserveWork(now, m.currentWorkLimit(), m.slowPlanWorkCost(len(incoming)))
			before, active, rest, plans := cloneDNSOwnedEntries(m.entries), latestDNSActivity(m), m.idleRest, m.reclaimPlans
			if r.Intn(12) == 0 {
				exact.err = filter.ErrDNSAllowCapacity
			}
			outcome, err := m.admitDetailed(req)
			failed := exact.err != nil
			exact.err = nil
			require.NoError(t, validateDNSOwnedState(m.entries, limits, m.policyDomains, true), "seed %d", seed)
			require.NoError(t, checkDNSReclaimIndex(m), "seed %d", seed)
			require.Len(t, exact.keys, len(m.entries))
			assertDNSOwnershipIndexes(t, m)
			if err != nil {
				require.NoError(t, compareDNSGraphs(m.entries, before), "seed %d", seed)
				if errors.Is(err, errDNSAdmissionWorkBudget) && !failed && pressed && !now.Before(rest) && m.idleRest.Equal(rest) && m.reclaim != nil && m.reclaim.aged[full] != nil {
					for query, edges := range m.reclaim.queries {
						if query != req.queryDomain && dnsEdgesOf(edges, full) {
							require.Less(t, now.Sub(active[query]), idleAfter, "seed %d: %s could leave", seed, query)
						}
					}
					reached["refusal"]++
				}
				continue
			}
			if plans/dnsReclaimAuditPeriod != m.reclaimPlans/dnsReclaimAuditPeriod {
				reached["audit"]++
			}
			if spent == nil && m.reclaimPlans != plans && full == (dnsPolicyOwner{}) {
				closed, idle := "", 0
				for addr, entry := range before {
					if deadline, _ := dnsEntryDeadline(entry); m.entries[addr].owners.len() == 0 && deadline.After(now) && now.Sub(exact.used[addr]) < dnsIdleLeast {
						closed = addr.String()
					}
				}
				for query := range m.queryRefs {
					if _, configured := m.policyDomains[query]; !configured && query != req.queryDomain && now.Sub(active[query]) >= dnsIdleLeast {
						idle++
					}
				}
				if closed != "" {
					require.Zero(t, idle, "seed %d: %s is in use and an idle host stays", seed, closed)
					reached["allowance, all busy"]++
				} else if idle != 0 {
					reached["allowance, some idle"]++
				}
			}
			if spent == nil || outcome.resolvedPressure&dnsWorkPressure == 0 {
				continue
			}

			victims := map[string]time.Time{}
			for addr, entry := range before {
				require.False(t, entryHasProvisionalOwner(entry), "seed %d: idle eviction waits until restored keys are reconciled", seed)
				entry.owners.eachObserved(func(key dnsOwnershipKey, _, observed time.Time) {
					if _, kept := m.entries[addr].owners.get(key); !kept && observed.After(victims[key.query]) {
						victims[key.query] = observed
					}
				})
				if deadline, _ := dnsEntryDeadline(entry); now.Sub(exact.used[addr]) < idleAfter {
					until, open := dnsEntryDeadline(m.entries[addr])
					require.True(t, open && !until.Before(deadline), "seed %d: %s is in use", seed, addr)
					reached["address in use"]++
				}
			}
			require.NotEmpty(t, victims, "seed %d", seed)
			for victim, observed := range victims {
				require.Zero(t, m.queryRefs[victim], "seed %d: %s left in part", seed, victim)
				require.NotContains(t, m.policyDomains, victim)
				require.GreaterOrEqual(t, now.Sub(observed), idleAfter, "seed %d", seed)
				for query := range m.reclaim.queries {
					if query != req.queryDomain && dnsEdgesOf(m.reclaim.queries[query], full) {
						require.False(t, active[query].Before(observed), "seed %d: %s left before %s", seed, victim, query)
					}
				}
				if now.Sub(active[victim]) < idleAfter {
					reached["shared address in use"]++
				}
			}
			reached[fmt.Sprintf("owner limit %t", full != dnsPolicyOwner{})]++
			if len(victims) > 1 {
				reached["several hosts"]++
			}
		}
	}
	t.Logf("reached: %v", reached)
	for _, name := range []string{"owner limit false", "owner limit true", "several hosts", "address in use", "shared address in use", "refusal", "allowance, all busy", "allowance, some idle", "audit"} {
		require.NotZero(t, reached[name], "no history reached %q", name)
	}
}
