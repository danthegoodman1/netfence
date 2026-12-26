package daemon

import (
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/danthegoodman1/netfence/internal/config"
	"github.com/miekg/dns"
	"github.com/rs/zerolog"
)

// BenchmarkDNSLookupBurst measures simultaneous getaddrinfo-style lookups
// against one attachment and a 20 ms upstream. Each client sends A and AAAA on
// one socket and, like glibc, waits five seconds and tries twice. ns/op is the
// time until the last lookup of the burst ends.
func BenchmarkDNSLookupBurst(b *testing.B) {
	upstream := startDelayedTestUpstream(b, 20*time.Millisecond)
	for _, lookups := range []int{64, 65, 100, 200, 224, 256, 400} {
		b.Run(fmt.Sprintf("lookups_%d", lookups), func(b *testing.B) {
			server := NewDNSServer("burst", "127.0.0.1:0", upstream, zerolog.Nop(), nil, nil)
			startBenchmarkDNSServer(b, server)
			conns := make([]net.Conn, lookups)
			for i := range conns {
				conn, err := net.Dial("udp", server.udpConn.LocalAddr().String())
				if err != nil {
					b.Fatal(err)
				}
				defer conn.Close()
				conns[i] = conn
			}
			var latencies []time.Duration
			failed := 0
			b.ResetTimer()
			for i := range b.N {
				results := make([]time.Duration, lookups)
				answered := make([]bool, lookups)
				start := make(chan struct{})
				var wg sync.WaitGroup
				for c, conn := range conns {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						began := time.Now()
						answered[c] = burstLookup(conn, uint16(i*4))
						results[c] = time.Since(began)
					}()
				}
				close(start)
				wg.Wait()
				latencies = append(latencies, results...)
				for _, ok := range answered {
					if !ok {
						failed++
					}
				}
			}
			b.StopTimer()
			slices.Sort(latencies)
			for _, p := range []int{50, 99} {
				b.ReportMetric(float64(latencies[(len(latencies)-1)*p/100].Microseconds())/1000, fmt.Sprintf("p%d-ms/lookup", p))
			}
			b.ReportMetric(100*float64(failed)/float64(len(latencies)), "failed-%")
		})
	}
}

// BenchmarkDNSLookupBurstAcrossAttachments starts 200 lookups in each attachment
// of one daemon at the same moment. Each attachment has its own upstream, so only
// Netfence can drop a query. A lookup that needs its second try has waited five
// seconds.
func BenchmarkDNSLookupBurstAcrossAttachments(b *testing.B) {
	const lookups = 200
	for _, attachments := range []int{8, 10, 16} {
		b.Run(fmt.Sprintf("attachments_%d", attachments), func(b *testing.B) {
			global := newGlobalDNSResources(config.DNSConfig{})
			var conns []net.Conn
			for i := range attachments {
				upstream := startDelayedTestUpstream(b, 20*time.Millisecond)
				server := NewDNSServer(fmt.Sprint("burst", i), "127.0.0.1:0", upstream, zerolog.Nop(), nil, nil)
				server.globalResources = *global
				startBenchmarkDNSServer(b, server)
				for range lookups {
					conn, err := net.Dial("udp", server.udpConn.LocalAddr().String())
					if err != nil {
						b.Fatal(err)
					}
					defer conn.Close()
					conns = append(conns, conn)
				}
			}
			var firstTry atomic.Int64
			b.ResetTimer()
			for i := range b.N {
				start := make(chan struct{})
				var wg sync.WaitGroup
				for _, conn := range conns {
					wg.Go(func() {
						<-start
						began := time.Now()
						if burstLookup(conn, uint16(i*4)) && time.Since(began) < 5*time.Second {
							firstTry.Add(1)
						}
					})
				}
				close(start)
				wg.Wait()
			}
			b.ReportMetric(100*float64(firstTry.Load())/float64(b.N*len(conns)), "first-try-%")
		})
	}
}

// burstLookup reports whether both the A and AAAA queries got an answer.
func burstLookup(conn net.Conn, id uint16) bool {
	buf := make([]byte, dns.MinMsgSize)
	for attempt := range uint16(2) {
		first := id + 2*attempt
		for k, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			req := new(dns.Msg)
			req.SetQuestion("example.com.", qtype)
			req.Id = first + uint16(k)
			wire, err := req.Pack()
			if err != nil {
				return false
			}
			if _, err := conn.Write(wire); err != nil {
				return false
			}
		}
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return false
		}
		var got [2]bool
		for !got[0] || !got[1] {
			n, err := conn.Read(buf)
			if err != nil {
				break
			}
			resp := new(dns.Msg)
			if resp.Unpack(buf[:n]) == nil && resp.Rcode == dns.RcodeSuccess && resp.Id-first < 2 {
				got[resp.Id-first] = true
			}
		}
		if got[0] && got[1] {
			return true
		}
	}
	return false
}

func startDelayedTestUpstream(b *testing.B, delay time.Duration) string {
	b.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		if req.Question[0].Qtype == dns.TypeA {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(203, 0, 113, 10),
			})
		}
		time.Sleep(delay)
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	b.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}
