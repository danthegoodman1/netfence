//go:build linux

package daemon

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/danthegoodman1/netfence/internal/store"
	"github.com/danthegoodman1/netfence/pkg/filter"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// Run only in the isolated Linux bench service. The permissive loopback
// filter supplies real exact and protected maps without filtering test DNS.
func maintenanceFilter(b *testing.B) *filter.TCFilter {
	b.Helper()
	f, err := filter.NewTCFilter("lo", filter.ModeDisabled, filter.DirectionEgress, filter.DefaultCarveouts())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := f.Detach(); err != nil {
			b.Error(err)
		}
	})
	return f
}

func expiryFixture(b *testing.B, f filter.Filter, n, due int, now time.Time) (*dnsOwnershipManager, func()) {
	b.Helper()
	m := populatedDNSOwnershipManager(b, n, now)
	m.filter = f
	seed := make([]net.IP, 0, n)
	deadlines := make(map[netip.Addr]time.Time, due)
	var edge dnsOwnershipKey
	for i := 1; i <= n; i++ {
		ip := benchmarkOwnershipIPv4(i)
		seed = append(seed, ip)
		if i <= due {
			addr, _ := canonicalDNSAddr(ip)
			entry := m.entries[addr]
			edge = entry.owners.inlineKey
			entry.owners.inlineDeadline = now
			m.entries[addr] = entry
			deadlines[addr] = now
		}
	}
	if err := f.AddDNSAllowedIPs(seed); err != nil {
		b.Fatal(err)
	}
	return m, func() {
		m.expiry = expiryBound{} // these deadlines bypass the TTL schedule
		if handled, units, err := m.tryAdmitWithoutPressure(deadlines, edge, now); err != nil || !handled || units != uint64(due) {
			b.Fatalf("restoring expired keys: %d, %v", units, err)
		}
	}
}

func BenchmarkDNSExpiry(b *testing.B) {
	for _, n := range []int{64, 4096} {
		for _, due := range []int{0, 1, 64} {
			b.Run(fmt.Sprintf("n%d/due%d", n, due), func(b *testing.B) {
				f := maintenanceFilter(b)
				now := time.Now()
				m, restore := expiryFixture(b, f, n, due, now)
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := m.expire(now); err != nil {
						b.Fatal(err)
					}
					if due != 0 {
						b.StopTimer()
						if len(m.entries) != n-due {
							b.Fatalf("after expiry: %d keys", len(m.entries))
						}
						restore()
						b.StartTimer()
					}
				}
				b.StopTimer()
				occ, err := f.DNSAllowOccupancy()
				if err != nil || int(occ.IPv4Entries) != n {
					b.Fatal(occ, err)
				}
			})
		}
	}
}

// All eight attachments have a key due at the same instant. Time to the
// end of the serial sweep includes the last attachment's removal and
// excludes both the janitor's timer interval and fixture restoration.
func BenchmarkDNSExpirySweep(b *testing.B) {
	now := time.Now()
	s := &Server{attachments: make(map[string]*attachmentState)}
	var resets []func()
	for i := 0; i < 8; i++ {
		id := fmt.Sprint(i)
		target, f := benchmarkCgroupFilter(b)
		m, restore := expiryFixture(b, f, 4096, 1, now)
		s.attachments[id] = &attachmentState{
			info:   &store.Attachment{ID: id, Target: target},
			filter: f, ttls: newTTLRegistry(),
			dnsSink: &dnsFilterSink{server: s, id: id, filter: f, manager: m},
		}
		resets = append(resets, restore)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.sweepExpiredTTLs(now)
		b.StopTimer()
		for _, restore := range resets {
			restore()
		}
		b.StartTimer()
	}
}

type pollingFilter struct {
	filter.Filter
	entered chan struct{}
}

func (f pollingFilter) GetStats() (filter.Stats, error) {
	f.entered <- struct{}{}
	return f.Filter.GetStats()
}

// BenchmarkMaintenanceOverlap measures conditional latency for an operation
// starting while maintenance holds the same attachment. This is a contention
// fixture, not the frequency of overlaps in a 30-second heartbeat interval.
func BenchmarkMaintenanceOverlap(b *testing.B) {
	for _, load := range []string{"idle", "heartbeat", "expiry"} {
		for _, op := range []string{"query", "mode"} {
			b.Run(load+"/"+op, func(b *testing.B) {
				f := maintenanceFilter(b)
				resolver, _, _ := benchmarkRegistrySink(b)
				sink := resolver.sink.(*dnsFilterSink)
				s, id := sink.server, sink.id
				now := s.now()
				entered := make(chan struct{})
				wrapped := pollingFilter{Filter: f, entered: entered}
				sink.filter, s.attachments[id].filter = wrapped, wrapped
				resolver.limits = dnsAdmissionLimits{4096, 64, 4096, 64, 4096}
				resolver.limitCeilings = resolver.limits
				sink.manager.limits = resolver.limits
				if err := resolver.ReplaceRules(apiv1.DnsMode_DNS_MODE_ALLOWLIST, []*apiv1.DomainEntry{{Domain: "example.com"}, {Domain: "large.example"}}, nil, []string{startTestUpstream(b)}); err != nil {
					b.Fatal(err)
				}
				m, restore := expiryFixture(b, wrapped, 4095, 1, now)
				sink.manager = m
				startBenchmarkDNSServer(b, resolver)
				client := &dns.Client{Timeout: 2 * time.Second}
				req := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
				query := func() {
					resp, _, err := client.Exchange(req, resolver.listenAddr)
					if err != nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 {
						b.Fatalf("query: %v, %v", err, resp)
					}
				}
				query()
				fillProtectedMaps(b, f)
				work := make(chan struct{})
				finished := make(chan error, 1)
				stopped := make(chan struct{})
				go func() {
					defer close(stopped)
					for range work {
						var err error
						if load == "heartbeat" {
							stats := s.GetAttachmentStats()
							if len(stats) != 1 || stats[0].ProtectedAllowIpv4Entries != 4096 {
								err = fmt.Errorf("unexpected heartbeat: %+v", stats)
							}
						} else {
							var done func()
							done, err = sink.BeginAdmission()
							entered <- struct{}{}
							if err == nil {
								err = m.expire(now)
								done()
							}
						}
						finished <- err
					}
				}()
				defer func() { close(work); <-stopped }()
				samples := make([]int64, 0, 65536)
				stride := max(1, (b.N+cap(samples)-1)/cap(samples))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if load != "idle" {
						work <- struct{}{}
						<-entered
					}
					start := time.Now()
					if op == "query" {
						query()
					} else if err := s.SetFilterMode(id, apiv1.PolicyMode_POLICY_MODE_DISABLED); err != nil {
						b.Fatal(err)
					}
					if i%stride == 0 {
						samples = append(samples, time.Since(start).Nanoseconds())
					}
					if load != "idle" {
						if err := <-finished; err != nil {
							b.Fatal(err)
						}
					}
					if load == "expiry" {
						done, err := sink.BeginAdmission()
						if err != nil {
							b.Fatal(err)
						}
						restore()
						done()
					}
				}
				b.StopTimer()
				slices.Sort(samples)
				for _, p := range []int{50, 95, 99} {
					b.ReportMetric(float64(samples[(len(samples)-1)*p/100]), fmt.Sprintf("p%d-ns/%s", p, op))
				}
			})
		}
	}
}
