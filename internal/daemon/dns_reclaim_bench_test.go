package daemon

import (
	"errors"
	"fmt"
	"math"
	"net"
	"testing"
	"time"

	"github.com/danthegoodman1/netfence/pkg/filter"
)

// dnsPressureShape is a workload which holds one stock limit at its ceiling:
// after fill, every admission of a new host must reclaim an old one.
type dnsPressureShape struct {
	name      string
	limits    dnsAdmissionLimits
	fill      int
	addresses int                      // per host
	pool      int                      // shared address pool, or zero for distinct addresses
	owner     func(int) dnsPolicyOwner // policy owner of host i
}

func dnsPressureHost(i int) string { return fmt.Sprintf("h%07d.crawl.example", i) }

func dnsPressureShapes() []dnsPressureShape {
	host := func(i int) dnsPolicyOwner {
		return dnsPolicyOwner{kind: dnsOwnerDenylistDefault, domain: dnsPressureHost(i)}
	}
	wildcard := func(int) dnsPolicyOwner { return dnsPolicyOwner{kind: dnsOwnerRule, domain: "crawl.example"} }
	stock := dnsAdmissionLimits{4096, 64, 1024, 1024, 8192}
	manyDomains := dnsAdmissionLimits{4096, 64, 1024, 8192, 8192}
	return []dnsPressureShape{
		{"domains/keys1024", stock, 1024, 1, 0, host},
		{"domains/keys4096", stock, 1024, 4, 0, host},
		{"family/keys4096", manyDomains, 4096, 1, 0, host},
		{"owner/keys1024", manyDomains, 1024, 1, 0, wildcard},
		{"edges/shared256", manyDomains, 1024, 8, 256, wildcard},
	}
}

// admit resolves host i one millisecond after the previous host.
func (shape dnsPressureShape) admit(tb testing.TB, m *dnsOwnershipManager, now *time.Time, i int) dnsAdmissionOutcome {
	tb.Helper()
	*now = now.Add(time.Millisecond)
	owner := shape.owner(i)
	req := dnsCanonicalAdmissionRequest{
		queryDomain: dnsCanonicalDomain(dnsPressureHost(i)),
		owner:       dnsCanonicalPolicyOwner{kind: owner.kind, domain: dnsCanonicalDomain(owner.domain)},
	}
	for j := range shape.addresses {
		index := i*shape.addresses + j
		if shape.pool != 0 {
			index = (i*97 + j*(1+2*(i%16))) % shape.pool
		}
		req.records = append(req.records, dnsAdmissionRecord{ip: benchmarkOwnershipIPv4(index + 1), ttl: 1000 * time.Hour})
	}
	outcome, err := m.admitCanonicalDetailed(req)
	if err != nil {
		tb.Fatalf("host %d: %v", i, err)
	}
	return outcome
}

func (shape dnsPressureShape) filled(tb testing.TB, f filter.Filter, now *time.Time) *dnsOwnershipManager {
	tb.Helper()
	*now = time.Date(2026, 7, 19, 0, 0, 0, 0, time.UTC)
	m, err := newDNSOwnershipManagerWithChurn(f, shape.limits,
		dnsChurnLimits{maxUnits: math.MaxUint32, window: time.Minute}, time.Minute, func() time.Time { return *now })
	if err != nil {
		tb.Fatal(err)
	}
	for i := range shape.fill {
		shape.admit(tb, m, now, i)
	}
	return m
}

func benchmarkDNSPressure(b *testing.B, shape dnsPressureShape, f filter.Filter) {
	var now time.Time
	m := shape.filled(b, f, &now)
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		if outcome := shape.admit(b, m, &now, shape.fill+i); outcome.resolvedPressure&dnsWorkPressure == 0 {
			b.Fatal("admission met no pressure")
		}
	}
	b.StopTimer()
	assertDNSOwnershipIndexes(b, m)
}

func BenchmarkDNSPressureAdmission(b *testing.B) {
	for _, shape := range dnsPressureShapes() {
		b.Run(shape.name, func(b *testing.B) { benchmarkDNSPressure(b, shape, nil) })
	}
}

var errDNSWorstPlan = errors.New("injected exact-map failure")

// dnsWorstPlan is the costliest admission a workload can stage at stock limits.
// 1,024 names hold 8,192 edges and every one has been refreshed since the last
// plan. The response names a new host with 64 addresses, so it crosses the
// domain, owner, edge and family limits at once, and the exact map then rejects
// it, which leaves the graph ready for the next attempt. The first expired names
// form a backlog which the plan must expire and the failure must restore.
type dnsWorstPlan struct {
	m       *dnsOwnershipManager
	now     time.Time
	expired int
	names   []dnsCanonicalAdmissionRequest
	request dnsCanonicalAdmissionRequest
}

func dnsWorstPlanRequest(name int, addresses []int) dnsCanonicalAdmissionRequest {
	// Eight wildcard rules each hold their full 1,024 addresses.
	req := dnsCanonicalAdmissionRequest{
		queryDomain: dnsCanonicalDomain(dnsPressureHost(name)),
		owner:       dnsCanonicalPolicyOwner{kind: dnsOwnerRule, domain: dnsCanonicalDomain(fmt.Sprintf("rule%d.example", name%8))},
	}
	for _, index := range addresses {
		ip := benchmarkOwnershipIPv4(index/2 + 1)
		if index%2 == 1 {
			ip = append([]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0}, ip...)
		}
		req.records = append(req.records, dnsAdmissionRecord{ip: ip, ttl: 1000 * time.Hour})
	}
	return req
}

// newDNSWorstPlan spreads the edges over 8,192 addresses, or packs them into
// eight addresses which every name shares.
func newDNSWorstPlan(tb testing.TB, shared bool, expired int, churn dnsChurnLimits) *dnsWorstPlan {
	tb.Helper()
	w := &dnsWorstPlan{expired: expired, now: time.Date(2026, 7, 19, 0, 0, 0, 0, time.UTC)}
	m, err := newDNSOwnershipManagerWithChurn(nil, dnsAdmissionLimits{4096, 64, 1024, 1024, 8192}, churn, time.Minute,
		func() time.Time { return w.now })
	if err != nil {
		tb.Fatal(err)
	}
	w.m = m
	span := func(first, n int) []int {
		indexes := make([]int, n)
		for i := range indexes {
			indexes[i] = first + i
		}
		return indexes
	}
	for name := range 1024 {
		addresses := span(name*8, 8)
		if shared {
			addresses = span(0, 8)
		}
		req := dnsWorstPlanRequest(name, addresses)
		if name < expired {
			for i := range req.records {
				req.records[i].ttl = time.Minute
			}
		}
		w.names = append(w.names, req)
	}
	w.refresh(tb)
	incoming := span(1<<16, 64)
	if shared {
		copy(incoming, span(0, 8))
	} else {
		for i := range incoming {
			incoming[i] = 1<<16 + 2*i
		}
	}
	w.request = dnsWorstPlanRequest(1<<20, incoming)
	m.filter = dnsRejectingFilter{&fakeFilter{}}
	if m.edgeCount != 8192 || m.trackedDomains != 1024 {
		tb.Fatalf("fixture holds %d edges and %d domains", m.edgeCount, m.trackedDomains)
	}
	return w
}

type dnsRejectingFilter struct{ *fakeFilter }

func (dnsRejectingFilter) AddDNSAllowedIPs([]net.IP) error          { return errDNSWorstPlan }
func (dnsRejectingFilter) ReplaceDNSAllowedIPs(_, _ []net.IP) error { return errDNSWorstPlan }

func (w *dnsWorstPlan) refresh(tb testing.TB) {
	for _, name := range w.names {
		w.now = w.now.Add(time.Microsecond)
		if err := w.m.admitCanonical(name); err != nil {
			tb.Fatal(err)
		}
	}
	w.now = w.now.Add(time.Minute)
}

// BenchmarkDNSPressureWorstPlan times only the plan. The rebuilt cases drop
// every derived index first, as a policy change does.
func BenchmarkDNSPressureWorstPlan(b *testing.B) {
	for _, shared := range []bool{false, true} {
		for _, expired := range []int{0, 128, 512, 1024} {
			for _, rebuilt := range []bool{false, true} {
				b.Run(fmt.Sprintf("shared_%t/expired%d/rebuilt_%t", shared, expired, rebuilt), func(b *testing.B) {
					w := newDNSWorstPlan(b, shared, expired, dnsChurnLimits{maxUnits: math.MaxUint32, window: time.Minute})
					var total, worst time.Duration
					for range b.N {
						w.refresh(b)
						if rebuilt {
							w.m.rebuildOwnershipIndexes()
						}
						start := time.Now()
						_, err := w.m.admitCanonicalDetailed(w.request)
						elapsed := time.Since(start)
						if !errors.Is(err, errDNSWorstPlan) {
							b.Fatalf("worst plan ended with %v", err)
						}
						total += elapsed
						worst = max(worst, elapsed)
					}
					b.ReportMetric(float64(total.Nanoseconds())/float64(b.N), "ns/op")
					b.ReportMetric(float64(worst.Nanoseconds()), "max-ns")
					assertDNSOwnershipIndexes(b, w.m)
				})
			}
		}
	}
}
