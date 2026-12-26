//go:build linux

package daemon

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/danthegoodman1/netfence/pkg/filter"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// startDNSHostUpstream answers every host name with the addresses which
// dnsPressureShape gives that host.
func startDNSHostUpstream(tb testing.TB, addresses int) string {
	tb.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		name, host := req.Question[0].Name, 0
		_, _ = fmt.Sscanf(name, "h%d.", &host)
		for j := range addresses {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   benchmarkOwnershipIPv4(host*addresses + j + 1),
			})
		}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	tb.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}

// dnsSilentWorkload reads the recorded uses of a filter which has no workload.
type dnsSilentWorkload struct{ dnsUseRecorder }

func (w dnsSilentWorkload) DNSUnusedFor(addr netip.Addr) (time.Duration, error) {
	_, err := w.dnsUseRecorder.DNSUnusedFor(addr)
	return time.Hour, err
}

// newDNSHostResolver serves an attachment at the stock ownership limits from
// real BPF exact maps. resolve asks for host i over UDP, step after the previous
// question, and times the answer. Hosts give way after idleAfter if that is set.
func newDNSHostResolver(tb testing.TB, addresses int, step time.Duration, churn dnsChurnLimits, idleAfter time.Duration) (m *dnsOwnershipManager, resolve func(i int) (rcode int, elapsed time.Duration)) {
	tb.Helper()
	daemonServer, _, id, _, dnsServer := newTestServerWithAttachment(tb)
	clock := newFakeClock()
	daemonServer.now = clock.Now
	f, err := filter.NewTCFilterWithOptions("lo", filter.ModeDisabled, filter.DirectionEgress, filter.DefaultCarveouts(), filter.Options{RecordDNSUse: idleAfter != 0})
	if err != nil {
		tb.Skipf("loading TC BPF objects: %v", err)
	}
	tb.Cleanup(func() { f.Detach() })
	m, err = newDNSOwnershipManagerWithChurn(f, dnsAdmissionLimits{4096, 64, 1024, 1024, 8192}, churn, time.Minute, clock.Now)
	if err != nil {
		tb.Fatal(err)
	}
	m.evictIdleAfter, m.dnsUse = idleAfter, dnsSilentWorkload{f}
	sink := dnsServer.sink.(*dnsFilterSink)
	sink.filter, sink.manager = f, m
	daemonServer.attachments[id].filter = f
	dnsServer.limits, dnsServer.limitCeilings = m.limits, m.limits
	dnsServer.churnLimits, dnsServer.churnCeiling = churn, churn
	dnsServer.listenAddr = freeDNSListenAddress(tb)
	if err := dnsServer.ReplaceRules(apiv1.DnsMode_DNS_MODE_DENYLIST, nil, nil, []string{startDNSHostUpstream(tb, addresses)}); err != nil {
		tb.Fatal(err)
	}
	startBenchmarkDNSServer(tb, dnsServer)
	client := &dns.Client{Timeout: 5 * time.Second}
	return m, func(i int) (int, time.Duration) {
		clock.Advance(step)
		req := new(dns.Msg)
		req.SetQuestion(dnsPressureHost(i)+".", dns.TypeA)
		start := time.Now()
		resp, _, err := client.Exchange(req, dnsServer.listenAddr)
		elapsed := time.Since(start)
		if err != nil {
			tb.Fatalf("host %d: %v", i, err)
		}
		return resp.Rcode, elapsed
	}
}

// BenchmarkDNSKernelQueryEvicting resolves a never-seen host per operation while
// the attachment tracks 1,024 domains, so every answer evicts the oldest host.
// An unlimited churn ceiling keeps both rolling ledgers out of the measurement.
func BenchmarkDNSKernelQueryEvicting(b *testing.B) {
	for _, addresses := range []int{1, 4} {
		b.Run(fmt.Sprintf("keys%d", 1024*addresses), func(b *testing.B) {
			m, resolve := newDNSHostResolver(b, addresses, time.Millisecond, dnsChurnLimits{maxUnits: math.MaxUint32, window: time.Minute}, 0)
			for host := range 1024 {
				resolve(host)
			}
			samples := make([]time.Duration, b.N)
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				_, samples[i] = resolve(1024 + i)
			}
			b.StopTimer()
			if evicted := m.stats().lruEvictions; evicted != uint64(b.N*addresses) {
				b.Fatalf("%d evictions after %d hosts", evicted, b.N)
			}
			slices.Sort(samples)
			for _, p := range []int{50, 99} {
				b.ReportMetric(float64(samples[(len(samples)-1)*p/100]), fmt.Sprintf("p%d-ns/query", p))
			}
		})
	}
}

// TestDNSResolverEvictsIdleHosts resolves 20 new hosts a second over UDP, with
// two addresses each, and counts the answers of the third minute.
func TestDNSResolverEvictsIdleHosts(t *testing.T) {
	for idleAfter, want := range map[time.Duration]int{0: 27, time.Minute: 1024} {
		t.Run(idleAfter.String(), func(t *testing.T) {
			_, resolve := newDNSHostResolver(t, 2, 50*time.Millisecond, dnsChurnLimits{maxUnits: 8192, window: time.Minute}, idleAfter)
			answered := 0
			for host := range 3 * 1200 {
				if rcode, _ := resolve(host); host >= 2*1200 && rcode == dns.RcodeSuccess {
					answered++
				}
			}
			if answered < want-3 || answered > want+3 {
				t.Fatalf("answered %d new hosts in the third minute, want %d", answered, want)
			}
		})
	}
}
