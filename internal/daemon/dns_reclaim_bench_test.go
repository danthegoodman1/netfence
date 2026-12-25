package daemon

import (
	"fmt"
	"math"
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
