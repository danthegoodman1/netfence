//go:build linux

package daemon

import (
	"context"
	"fmt"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/danthegoodman1/netfence/internal/config"
	"github.com/danthegoodman1/netfence/internal/store"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

type stallFixture struct {
	daemon   *Server
	commands *ControlPlaneClient
	upstream string
}

func newStallFixture(b *testing.B) *stallFixture {
	b.Helper()
	if os.Geteuid() != 0 {
		b.Skip("benchmark requires root")
	}
	st, err := store.New(":memory:")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = st.Close() })
	daemon, err := NewServer(&config.Config{DNS: config.DNSConfig{
		ListenAddr: "127.0.0.1", PortMin: 23000, PortMax: 23200, Upstream: "127.0.0.1:1",
	}}, st, zerolog.Nop(), "bench")
	if err != nil {
		b.Fatal(err)
	}
	if err := daemon.Start(); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(daemon.Stop)
	commands := NewControlPlaneClient("", daemon, zerolog.Nop(), nil, 0, nil)
	go func() {
		for range commands.sendCh {
		}
	}()
	return &stallFixture{daemon: daemon, commands: commands, upstream: largeAnswerUpstream(b)}
}

func (f *stallFixture) attach(b *testing.B) (string, *DNSServer) {
	b.Helper()
	cgroupPath, err := os.MkdirTemp("/sys/fs/cgroup", "netfence-dns-stall-bench-")
	if err != nil {
		b.Skipf("creating benchmark cgroup: %v", err)
	}
	b.Cleanup(func() { _ = os.Remove(cgroupPath) })
	resp, err := f.daemon.Attach(context.Background(), &apiv1.AttachRequest{Target: &apiv1.AttachRequest_CgroupPath{CgroupPath: cgroupPath}})
	if err != nil {
		b.Fatal(err)
	}
	if err := f.daemon.ReplaceDNSRules(resp.Id, apiv1.DnsMode_DNS_MODE_ALLOWLIST,
		[]*apiv1.DomainEntry{{Domain: "large.example"}}, nil, []string{f.upstream}); err != nil {
		b.Fatal(err)
	}
	return resp.Id, f.daemon.getAttachmentState(resp.Id).dns
}

// freezeClients keeps count TCP clients connected that pipeline large answers
// and never read. A client reconnects after the resolver drops it.
func freezeClients(b *testing.B, s *DNSServer, count int) (stop func()) {
	b.Helper()
	done := make(chan struct{})
	queries := pipelinedQueries(b, "large.example", 1, 127)
	var wg sync.WaitGroup
	for range count {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				client, err := dialSlowDNSClient(s.listenAddr)
				if err != nil {
					return // the attachment is gone
				}
				_, err = client.Write(queries)
				for err == nil {
					select {
					case <-done:
						_ = client.Close()
						return
					case <-time.After(20 * time.Millisecond):
						_, err = client.Write([]byte{0})
					}
				}
				_ = client.Close()
			}
		}()
	}
	for len(s.resources.queries) < count {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	return func() { close(done); wg.Wait() }
}

// BenchmarkDNSFrozenClient measures daemon work while TCP clients of one
// attachment have stopped reading. Run it with a small fixed -benchtime.
func BenchmarkDNSFrozenClient(b *testing.B) {
	for _, frozen := range []int{0, 1, 32} {
		for _, op := range []string{"query-same", "command-same", "command-other", "list", "heartbeat", "ttl-sweep", "detach"} {
			b.Run(fmt.Sprintf("frozen_%d/%s", frozen, op), func(b *testing.B) {
				f := newStallFixture(b)
				id, resolver := f.attach(b)
				otherID, _ := f.attach(b)
				if op != "detach" {
					defer freezeClients(b, resolver, frozen)()
				}
				allow := func(id string, i int) {
					f.commands.handleCommand(&apiv1.ControlCommand{Id: id, Command: &apiv1.ControlCommand_AllowCidr{
						AllowCidr: &apiv1.CIDREntry{Cidr: fmt.Sprintf("203.0.113.%d/32", i%250+1)}}})
				}
				samples := make([]time.Duration, 0, b.N)
				b.ResetTimer()
				for i := range b.N {
					b.StopTimer()
					var release func()
					if op == "detach" && i > 0 {
						id, resolver = f.attach(b)
					}
					if op == "detach" {
						release = freezeClients(b, resolver, frozen)
					}
					time.Sleep(10 * time.Millisecond)
					b.StartTimer()
					start := time.Now()
					switch op {
					case "query-same":
						client := &dns.Client{Timeout: time.Minute}
						resp, _, err := client.Exchange(dnsQuery("large.example", dns.TypeTXT), resolver.listenAddr)
						if err != nil || !resp.Truncated {
							b.Fatalf("query: %v, %v", err, resp)
						}
					case "command-same":
						allow(id, i)
					case "command-other":
						// One stream carries every tenant's commands in order.
						allow(id, i)
						allow(otherID, i)
					case "list":
						if _, err := f.daemon.List(context.Background(), &apiv1.ListRequest{PageSize: 100}); err != nil {
							b.Fatal(err)
						}
					case "heartbeat":
						if len(f.daemon.GetAttachmentStats()) != 2 {
							b.Fatal("missing attachment stats")
						}
					case "ttl-sweep":
						f.daemon.sweepExpiredTTLs(time.Now())
					case "detach":
						if _, err := f.daemon.Detach(context.Background(), &apiv1.DetachRequest{Id: id}); err != nil {
							b.Fatal(err)
						}
					}
					samples = append(samples, time.Since(start))
					b.StopTimer()
					if release != nil {
						release()
					}
					b.StartTimer()
				}
				b.StopTimer()
				slices.Sort(samples)
				b.ReportMetric(float64(samples[(len(samples)-1)/2].Microseconds())/1e3, "p50-ms")
				b.ReportMetric(float64(samples[len(samples)-1].Microseconds())/1e3, "max-ms")
			})
		}
	}
}

// BenchmarkDNSTCPAnswer measures clients that read every answer promptly.
func BenchmarkDNSTCPAnswer(b *testing.B) {
	for _, domain := range []string{"example.com", "large.example"} {
		b.Run(domain, func(b *testing.B) {
			f := newStallFixture(b)
			id, resolver := f.attach(b)
			upstream := f.upstream
			if domain == "example.com" {
				upstream = startTestUpstream(b)
			}
			if err := f.daemon.ReplaceDNSRules(id, apiv1.DnsMode_DNS_MODE_ALLOWLIST,
				[]*apiv1.DomainEntry{{Domain: domain}}, nil, []string{upstream}); err != nil {
				b.Fatal(err)
			}
			raw, err := net.Dial("tcp", resolver.listenAddr)
			if err != nil {
				b.Fatal(err)
			}
			conn := &dns.Conn{Conn: raw}
			defer func() { _ = conn.Close() }()
			req := dnsQuery(domain, dns.TypeA)
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				// The resolver closes a connection after 128 queries.
				if i%100 == 99 {
					_ = conn.Close()
					if raw, err = net.Dial("tcp", resolver.listenAddr); err != nil {
						b.Fatal(err)
					}
					conn = &dns.Conn{Conn: raw}
				}
				if err := conn.WriteMsg(req); err != nil {
					b.Fatal(err)
				}
				resp, err := conn.ReadMsg()
				if err != nil || resp.Rcode != dns.RcodeSuccess {
					b.Fatalf("query: %v, %v", err, resp)
				}
			}
		})
	}
}
