package daemon

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// domainEditBenchmark configures one ALLOWLIST attachment with unrelated rules
// and owned addresses, spread over the given number of queries.
func domainEditBenchmark(b *testing.B, rules, addresses, queries int) (*Server, string) {
	b.Helper()
	server, _, id, _, dnsServer := newTestServerWithAttachment(b)
	manager := dnsServer.sink.(*dnsFilterSink).manager
	limits := dnsAdmissionLimits{8192, 64, 8192, 8192, 8192}
	dnsServer.limitCeilings, dnsServer.limits, manager.limits = limits, limits, limits
	entries := []*apiv1.DomainEntry{{Domain: "owned.example", IncludeSubdomains: true}}
	for i := 1; i < rules; i++ {
		entries = append(entries, &apiv1.DomainEntry{Domain: fmt.Sprintf("svc-%05d.region.example.com", i), IncludeSubdomains: i%2 == 0})
	}
	if err := server.ReplaceDNSRules(id, apiv1.DnsMode_DNS_MODE_ALLOWLIST, entries, nil); err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < addresses; i++ {
		addr, _ := netip.AddrFromSlice(benchmarkOwnershipIPv4(i + 1))
		edge := dnsOwnershipKey{query: fmt.Sprintf("host-%05d.owned.example", i%queries), owner: dnsPolicyOwner{kind: dnsOwnerRule, domain: "owned.example"}}
		owners := newDNSOwnerEdgeSet(edge, now.Add(24*time.Hour))
		owners.observe(edge, now)
		manager.entries[addr] = dnsOwnedIP{addr: addr, owners: owners, lastObserved: now}
	}
	manager.rebuildOwnershipIndexes()
	return server, id
}

// BenchmarkDomainEditLoad1000 loads 1,000 domains with sequential AllowDomain
// calls, as a control plane does when it sends incremental commands.
func BenchmarkDomainEditLoad1000(b *testing.B) {
	domains := make([]string, 1000)
	for i := range domains {
		domains[i] = fmt.Sprintf("svc-%05d.region.example.com", i)
	}
	server, _, id, _, _ := newTestServerWithAttachment(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		if err := server.ReplaceDNSRules(id, apiv1.DnsMode_DNS_MODE_ALLOWLIST, nil, nil); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		for j, domain := range domains {
			if err := server.AllowDomain(id, domain, j%2 == 0); err != nil {
				b.Fatal(err)
			}
		}
	}
}

// BenchmarkDomainEdit alternates one allow and one removal. "unrelated" edits
// a domain no owned query matches, with and without the subdomain scan;
// "owned" edits a domain that covers an owned query and must reconcile.
func BenchmarkDomainEdit(b *testing.B) {
	for _, size := range []struct{ rules, addresses, queries int }{
		{1, 0, 1}, {100, 0, 1}, {1000, 0, 1}, {1000, 2000, 24}, {1000, 4096, 24}, {1000, 4096, 4096},
	} {
		for _, edit := range []struct {
			name, domain string
			subdomains   bool
		}{
			{"unrelated", "churn.example.org", false},
			{"unrelated-subdomains", "churn.example.org", true},
			{"owned", "host-00000.owned.example", false},
		} {
			if edit.name == "owned" && size.addresses == 0 {
				continue
			}
			b.Run(fmt.Sprintf("%s/rules=%d/addresses=%d/queries=%d", edit.name, size.rules, size.addresses, size.queries), func(b *testing.B) {
				server, id := domainEditBenchmark(b, size.rules, size.addresses, size.queries)
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					var err error
					if i%2 == 0 {
						err = server.AllowDomain(id, edit.domain, edit.subdomains)
					} else {
						err = server.RemoveDomain(id, edit.domain)
					}
					if err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
