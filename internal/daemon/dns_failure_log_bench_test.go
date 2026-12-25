package daemon

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

func failingProxy(context.Context, string, string) (DnsProxyDecision, error) {
	return DnsProxyDecision{}, errors.New("control plane down")
}

func startRcodeUpstream(t testing.TB, rcode int) string {
	addr, _, _ := startDualProtocolUpstream(t, dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(req, rcode))
	}))
	return addr
}

type countingWriter struct{ bytes atomic.Int64 }

func (w *countingWriter) Write(p []byte) (int, error) {
	w.bytes.Add(int64(len(p)))
	return len(p), nil
}

// BenchmarkDNSFailureLog sends failing queries back to back and reports the
// log volume one attachment causes.
func BenchmarkDNSFailureLog(b *testing.B) {
	for _, bm := range []struct {
		name     string
		mode     apiv1.DnsMode
		upstream string
	}{
		{"refused", apiv1.DnsMode_DNS_MODE_DISABLED, "127.0.0.1:1"},
		{"servfail", apiv1.DnsMode_DNS_MODE_DISABLED, startRcodeUpstream(b, dns.RcodeServerFailure)},
		{"proxy_down", apiv1.DnsMode_DNS_MODE_PROXY, "127.0.0.1:1"},
	} {
		b.Run(bm.name, func(b *testing.B) {
			var logs countingWriter
			server := NewDNSServer("bench", "127.0.0.1:0", bm.upstream, zerolog.New(&logs).Level(zerolog.InfoLevel), nil, failingProxy)
			if err := server.SetMode(bm.mode); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if resp := queryServer(server, "example.com", dns.TypeA); resp.Rcode != dns.RcodeServerFailure {
					b.Fatalf("rcode = %s", dns.RcodeToString[resp.Rcode])
				}
			}
			b.ReportMetric(float64(logs.bytes.Load())/float64(b.N), "log-B/query")
			b.ReportMetric(float64(logs.bytes.Load())/b.Elapsed().Seconds(), "log-B/s")
		})
	}
}
