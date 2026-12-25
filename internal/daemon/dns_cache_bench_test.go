package daemon

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// BenchmarkDNSRepeatedLookups times real UDP lookups through an allowlist
// attachment whose upstream answers after a fixed delay. "repeat" asks one name,
// "pair" asks its A and AAAA records at once, and "cold" asks only names whose
// 1s answer has expired.
func BenchmarkDNSRepeatedLookups(b *testing.B) {
	for _, delay := range []time.Duration{0, 10 * time.Millisecond} {
		b.Run(fmt.Sprintf("upstream_%s", delay), func(b *testing.B) {
			b.Run("repeat", func(b *testing.B) {
				f := newLookupBenchmark(b, delay)
				f.serial(b, func(int) error { return f.lookup("www.example.com.", dns.TypeA) })
			})
			b.Run("pair", func(b *testing.B) {
				f := newLookupBenchmark(b, delay)
				f.serial(b, func(int) error {
					other := make(chan error, 1)
					go func() { other <- f.lookup("www.example.com.", dns.TypeAAAA) }()
					return errors.Join(f.lookup("www.example.com.", dns.TypeA), <-other)
				})
			})
			b.Run("cold", func(b *testing.B) {
				f := newLookupBenchmark(b, delay)
				names := make([]string, 500)
				for i := range names {
					names[i] = fmt.Sprintf("host%d.example.com.", i)
				}
				f.serial(b, func(i int) error {
					if i%len(names) == 0 {
						f.clock.Add(int64(time.Second))
					}
					return f.lookup(names[i%len(names)], dns.TypeA)
				})
			})
		})
	}
}

// startLookupUpstream serves handler and counts the queries it receives.
func startLookupUpstream(t testing.TB, handler dns.HandlerFunc) (string, *atomic.Uint64) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var queries atomic.Uint64
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		queries.Add(1)
		handler(w, req)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String(), &queries
}

type lookupBenchmark struct {
	// A socket per lookup would fill the host's connection-tracking table, so
	// each query type keeps one.
	conns   map[uint16]*dns.Conn
	queries *atomic.Uint64
	clock   atomic.Int64
}

func newLookupBenchmark(b *testing.B, delay time.Duration) *lookupBenchmark {
	f := &lookupBenchmark{conns: make(map[uint16]*dns.Conn)}
	f.clock.Store(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	upstream, queries := startLookupUpstream(b, func(w dns.ResponseWriter, req *dns.Msg) {
		time.Sleep(delay)
		q := req.Question[0]
		header := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 1}
		resp := new(dns.Msg)
		resp.SetReply(req)
		if q.Qtype == dns.TypeAAAA {
			resp.Answer = []dns.RR{&dns.AAAA{Hdr: header, AAAA: net.ParseIP("2001:db8::10")}}
		} else {
			resp.Answer = []dns.RR{&dns.A{Hdr: header, A: net.IPv4(203, 0, 113, 10).To4()}}
		}
		_ = w.WriteMsg(resp)
	})
	f.queries = queries
	server, _, _ := benchmarkRegistrySink(b)
	server.sink.(*dnsFilterSink).server.now = func() time.Time { return time.Unix(0, f.clock.Load()) }
	if err := server.ReplaceRules(apiv1.DnsMode_DNS_MODE_ALLOWLIST,
		[]*apiv1.DomainEntry{{Domain: "example.com", IncludeSubdomains: true}}, nil, []string{upstream}); err != nil {
		b.Fatal(err)
	}
	for {
		// The listen address is free for UDP; the server needs it for TCP too.
		listener, err := net.Listen("tcp", server.listenAddr)
		if err == nil {
			_ = listener.Close()
			break
		}
		server.listenAddr = freeDNSListenAddress(b)
	}
	startBenchmarkDNSServer(b, server)
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		conn, err := dns.Dial("udp", server.listenAddr)
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _ = conn.Close() })
		f.conns[qtype] = conn
	}
	return f
}

func (f *lookupBenchmark) lookup(name string, qtype uint16) error {
	request := new(dns.Msg)
	request.SetQuestion(name, qtype)
	resp, _, err := (&dns.Client{Timeout: 5 * time.Second}).ExchangeWithConn(request, f.conns[qtype])
	if err == nil && len(resp.Answer) != 1 {
		err = fmt.Errorf("%s returned %s with %d answers", name, dns.RcodeToString[resp.Rcode], len(resp.Answer))
	}
	return err
}

func (f *lookupBenchmark) serial(b *testing.B, op func(i int) error) {
	if err := op(0); err != nil {
		b.Fatal(err)
	}
	f.queries.Store(0)
	samples := make([]time.Duration, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		start := time.Now()
		if err := op(i + 1); err != nil {
			b.Fatal(err)
		}
		samples[i] = time.Since(start)
	}
	b.StopTimer()
	slices.Sort(samples)
	b.ReportMetric(float64(samples[len(samples)/2].Nanoseconds()), "p50-ns")
	b.ReportMetric(float64(samples[(len(samples)-1)*99/100].Nanoseconds()), "p99-ns")
	b.ReportMetric(float64(f.queries.Load())/float64(b.N), "upstream-queries/op")
}
