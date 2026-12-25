package daemon

import (
	"fmt"
	"testing"
	"time"

	"github.com/miekg/dns"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// BenchmarkDNSProxyDecision measures one PROXY lookup over the real resolver
// socket and a real gRPC control plane on loopback that takes the named round
// trip to answer. "ask" grants no lifetime, so every lookup waits for it.
// "reuse" grants one. "unique" grants one to names that never repeat.
func BenchmarkDNSProxyDecision(b *testing.B) {
	for _, rtt := range []time.Duration{0, time.Millisecond, 30 * time.Millisecond, 100 * time.Millisecond} {
		for _, kind := range []string{"ask", "reuse", "unique"} {
			b.Run(fmt.Sprintf("rtt=%s/%s", rtt, kind), func(b *testing.B) {
				server, _, a := newProxyFixture(b)
				server.now = time.Now
				cp := &decidingControlPlane{delay: rtt, response: &apiv1.DnsQueryResponse{
					Allow: true, AddToFilter: true, Ips: []string{"198.51.100.1"}, TtlSeconds: 300,
				}}
				if kind != "ask" {
					cp.response.DecisionTtlSeconds = 300
				}
				client, connect := connectDecidingControlPlane(b, server, a, cp)
				client.probeInterval = dnsProbeInterval
				connect()
				if err := a.dns.Serve(); err != nil {
					b.Fatal(err)
				}
				resolver := &dns.Client{Timeout: 5 * time.Second}
				addr := a.dns.udpConn.LocalAddr().String()
				lookup := func(name string) {
					resp, _, err := resolver.Exchange(new(dns.Msg).SetQuestion(name, dns.TypeA), addr)
					if err != nil || resp.Rcode != dns.RcodeSuccess {
						b.Fatalf("lookup: %v %v", resp, err)
					}
				}
				lookup("api.example.com.")
				asked := cp.asked.Load()
				b.ReportAllocs()
				for i := 0; b.Loop(); i++ {
					name := "api.example.com."
					if kind == "unique" {
						name = fmt.Sprintf("n%d.example.com.", i%1000)
						if i%1000 == 0 {
							a.dns.decisions.revoke()
						}
					}
					lookup(name)
				}
				b.ReportMetric(float64(cp.asked.Load()-asked)/float64(b.N), "asked/op")
			})
		}
	}
}
