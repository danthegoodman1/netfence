package daemon

import (
	"fmt"
	"math/rand"
	"net"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// BenchmarkDNSUpstreamLoss offers 400 queries in one second to a resolver whose
// only upstream loses a share of the datagrams sent to it. Compare ok-% and the
// latency percentiles; ns/op mostly measures the offered load.
func BenchmarkDNSUpstreamLoss(b *testing.B) {
	for _, percent := range []int{0, 1, 5, 20} {
		b.Run(fmt.Sprintf("loss=%d%%", percent), func(b *testing.B) {
			random := rand.New(rand.NewSource(1))
			upstream, received := startDatagramUpstream(b, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
				if random.Intn(100) >= percent {
					sendDatagram(b, conn, from, addressReply(query, "192.0.2.1"))
				}
			})
			benchmarkDNSOfferedLoad(b, []string{upstream}, 400, 0)
			b.ReportMetric(float64(received.Load())/float64(b.N*400), "datagrams/query")
		})
	}
}

// BenchmarkDNSSilentFirstUpstream offers 100 queries in one second to a resolver
// whose first upstream never answers and whose second always does.
func BenchmarkDNSSilentFirstUpstream(b *testing.B) {
	for _, failoverAfter := range []time.Duration{0, time.Second} {
		b.Run(fmt.Sprintf("failover_after=%s", failoverAfter), func(b *testing.B) {
			first, _ := startDatagramUpstream(b, func(net.PacketConn, net.Addr, *dns.Msg, uint64) {})
			second, _ := startDatagramUpstream(b, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
				sendDatagram(b, conn, from, addressReply(query, "192.0.2.2"))
			})
			benchmarkDNSOfferedLoad(b, []string{first, second}, 100, failoverAfter)
		})
	}
}

func benchmarkDNSOfferedLoad(b *testing.B, upstreams []string, queriesPerSecond int, failoverAfter time.Duration) {
	listen := freeDNSListenAddress(b)
	server := NewDNSServer("bench", listen, upstreams[0], zerolog.Nop(), &recordingSink{}, nil)
	server.failoverAfter = failoverAfter
	if err := server.ReplaceRules(apiv1.DnsMode_DNS_MODE_ALLOWLIST,
		[]*apiv1.DomainEntry{{Domain: "example.com", IncludeSubdomains: true}}, nil, upstreams); err != nil {
		b.Fatal(err)
	}
	if err := server.Start(); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = server.Stop() })

	var mu sync.Mutex
	var latencies []time.Duration
	answered := 0
	for b.Loop() {
		var wg sync.WaitGroup
		started := time.Now()
		for i := range queriesPerSecond {
			time.Sleep(time.Until(started.Add(time.Duration(i) * time.Second / time.Duration(queriesPerSecond))))
			wg.Go(func() {
				// Stub resolvers commonly give up after five seconds.
				client := &dns.Client{Timeout: 5 * time.Second}
				sent := time.Now()
				resp, _, err := client.Exchange(dnsQuery("bench.example.com", dns.TypeA), listen)
				latency := time.Since(sent)
				mu.Lock()
				defer mu.Unlock()
				latencies = append(latencies, latency)
				if err == nil && resp.Rcode == dns.RcodeSuccess && len(resp.Answer) == 1 {
					answered++
				}
			})
		}
		wg.Wait()
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	percentile := func(p int) float64 {
		return float64(latencies[(len(latencies)-1)*p/100].Microseconds()) / 1000
	}
	b.ReportMetric(100*float64(answered)/float64(len(latencies)), "ok-%")
	b.ReportMetric(percentile(50), "p50-ms")
	b.ReportMetric(percentile(99), "p99-ms")
}
