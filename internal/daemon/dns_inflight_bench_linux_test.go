//go:build linux

package daemon

import (
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// BenchmarkDNSLookupsDuringPolicyEdits measures what a workload sees while the
// control plane edits its policy. Sixteen clients resolve allowed names through
// a delayed upstream. Each lookup copies the default glibc and Go stub resolver
// with one nameserver: two attempts, retrying at once after SERVFAIL.
//
// allow_domain and replay edits leave every queried name's decision alone.
// upstream edits switch between two trusted servers, so the resolver rejects
// each answer that crosses one. Run only in the isolated Linux bench service.
func BenchmarkDNSLookupsDuringPolicyEdits(b *testing.B) {
	const id, clients, stubAttempts = "att-1", 16, 2
	for _, rtt := range []time.Duration{30 * time.Millisecond, 100 * time.Millisecond} {
		for _, edits := range []struct {
			kind      string
			perSecond int
		}{{"none", 0}, {"allow_domain", 1}, {"allow_domain", 10}, {"allow_domain", 50}, {"replay", 10}, {"upstream", 10}} {
			b.Run(fmt.Sprintf("rtt_%s/%s_%d", rtt, edits.kind, edits.perSecond), func(b *testing.B) {
				resolver, _, _ := benchmarkRegistrySink(b)
				sink := resolver.sink.(*dnsFilterSink)
				server, f := sink.server, maintenanceFilter(b)
				sink.filter, sink.manager.filter = f, f
				server.attachments[id].filter = f

				delayed := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
					time.Sleep(rtt)
					resp := new(dns.Msg).SetReply(req)
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.IPv4(203, 0, 113, 10).To4(),
					})
					_ = w.WriteMsg(resp)
				})
				first, _, _ := startDualProtocolUpstream(b, delayed)
				second, _, _ := startDualProtocolUpstream(b, delayed)
				allow := []*apiv1.DomainEntry{{Domain: "region.example.com", IncludeSubdomains: true}}
				for i := 0; i < 100; i++ {
					allow = append(allow, &apiv1.DomainEntry{Domain: fmt.Sprintf("svc-%03d.example.net", i)})
				}
				policy := func(upstream string) *apiv1.ControlCommand {
					return &apiv1.ControlCommand{Id: id, Command: &apiv1.ControlCommand_BulkUpdate{BulkUpdate: &apiv1.BulkUpdate{
						Mode: apiv1.PolicyMode_POLICY_MODE_DISABLED,
						Dns: &apiv1.DnsConfig{
							Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST, AllowDomains: allow, UpstreamServers: []string{upstream},
						},
					}}}
				}
				if err := server.ApplyPolicyCommand(policy(first)); err != nil {
					b.Fatal(err)
				}
				edit := func(i int) *apiv1.ControlCommand {
					switch edits.kind {
					case "allow_domain":
						return &apiv1.ControlCommand{Id: id, Command: &apiv1.ControlCommand_AllowDomain{
							AllowDomain: &apiv1.DomainEntry{Domain: "unrelated.example.org", IncludeSubdomains: i%2 == 0},
						}}
					case "upstream":
						return policy([]string{second, first}[i%2])
					default:
						return policy(first)
					}
				}
				startBenchmarkDNSServer(b, resolver)

				stop, editorDone := make(chan struct{}), make(chan struct{})
				go func() {
					defer close(editorDone)
					if edits.perSecond == 0 {
						return
					}
					tick := time.NewTicker(time.Second / time.Duration(edits.perSecond))
					defer tick.Stop()
					for i := 0; ; i++ {
						select {
						case <-stop:
							return
						case <-tick.C:
							if err := server.ApplyPolicyCommand(edit(i)); err != nil {
								b.Error(err)
							}
						}
					}
				}()

				var next, queries, servfails, failed atomic.Int64
				latencies := make([]time.Duration, b.N)
				var workers sync.WaitGroup
				b.ResetTimer()
				for worker := 0; worker < clients; worker++ {
					workers.Add(1)
					go func() {
						defer workers.Done()
						// Spread the clients across one round trip so edits meet
						// queries at every stage of their flight.
						time.Sleep(rtt * time.Duration(worker) / clients)
						client := &dns.Client{Timeout: 5 * time.Second}
						req := dnsQuery(fmt.Sprintf("host-%d.region.example.com", worker), dns.TypeA)
						for {
							i := next.Add(1) - 1
							if i >= int64(b.N) {
								return
							}
							start, resolved := time.Now(), false
							for attempt := 0; attempt < stubAttempts && !resolved; attempt++ {
								queries.Add(1)
								resp, _, err := client.Exchange(req, resolver.listenAddr)
								resolved = err == nil && resp.Rcode == dns.RcodeSuccess && len(resp.Answer) == 1
								if err == nil && resp.Rcode == dns.RcodeServerFailure {
									servfails.Add(1)
								}
							}
							latencies[i] = time.Since(start)
							if !resolved {
								failed.Add(1)
							}
						}
					}()
				}
				workers.Wait()
				b.StopTimer()
				close(stop)
				<-editorDone

				slices.Sort(latencies)
				b.ReportMetric(100*float64(servfails.Load())/float64(queries.Load()), "servfail-%/query")
				b.ReportMetric(100*float64(failed.Load())/float64(b.N), "failed-%/lookup")
				for _, p := range []int{50, 99} {
					b.ReportMetric(float64(latencies[(b.N-1)*p/100].Microseconds())/1000, fmt.Sprintf("p%d-ms/lookup", p))
				}
			})
		}
	}
}
