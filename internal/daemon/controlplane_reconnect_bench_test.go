package daemon

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// reconnectBenchDaemons is how many streams age together. One aging period
// covers this many benchmark iterations.
const reconnectBenchDaemons = 20

// proxyControlPlane answers every proxied DNS query.
type proxyControlPlane struct{ *testControlPlane }

func (proxyControlPlane) QueryDns(context.Context, *apiv1.DnsQueryRequest) (*apiv1.DnsQueryResponse, error) {
	return &apiv1.DnsQueryResponse{Allow: true, Ips: []string{"192.0.2.77"}, TtlSeconds: 60}, nil
}

type reconnectBenchDaemon struct {
	cp     *testControlPlane
	client *ControlPlaneClient
	dns    *DNSServer
}

func startReconnectBenchDaemon(b *testing.B, configure func(*ControlPlaneClient)) reconnectBenchDaemon {
	b.Helper()
	cp := &testControlPlane{}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	srv := grpc.NewServer()
	apiv1.RegisterControlPlaneServer(srv, proxyControlPlane{cp})
	go func() { _ = srv.Serve(lis) }()
	b.Cleanup(srv.Stop)

	const id = "att-000000"
	server := newBenchmarkServer(b, 1)
	client := NewControlPlaneClient(lis.Addr().String(), server, zerolog.Nop(), nil, 0,
		&ControlPlaneCreds{Transport: insecure.NewCredentials()})
	configure(client)
	resolver := server.attachments[id].dns
	resolver.proxyFunc = client.MakeProxyFunc(id)
	if err := server.SetDnsMode(id, apiv1.DnsMode_DNS_MODE_PROXY); err != nil {
		b.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		client.Run(ctx)
	}()
	b.Cleanup(func() {
		cancel()
		<-done
	})
	return reconnectBenchDaemon{cp: cp, client: client, dns: resolver}
}

// BenchmarkControlPlaneReconnect measures how long a daemon stays
// disconnected after the control plane closes a healthy stream, and how many
// PROXY-mode DNS queries fail meanwhile at 100 queries/s. Streams age past
// cpConnectionHealthyAge with the timer stopped, so each mode takes about half
// a minute at -benchtime=20x plus the measured outages.
func BenchmarkControlPlaneReconnect(b *testing.B) {
	b.Run("backoff", func(b *testing.B) { benchmarkControlPlaneReconnect(b, func(*ControlPlaneClient) {}) })
	b.Run("early", func(b *testing.B) { benchmarkControlPlaneReconnect(b, (*ControlPlaneClient).EnableEarlyReconnect) })
}

func benchmarkControlPlaneReconnect(b *testing.B, configure func(*ControlPlaneClient)) {
	daemons := make([]reconnectBenchDaemon, reconnectBenchDaemons)
	for i := range daemons {
		daemons[i] = startReconnectBenchDaemon(b, configure)
	}

	var outages []time.Duration
	failed := 0
	for b.Loop() {
		i := len(outages) % len(daemons)
		if i == 0 {
			b.StopTimer()
			time.Sleep(cpConnectionHealthyAge + time.Second)
			b.StartTimer()
		}
		d := daemons[i]
		streams := d.cp.connCount()
		if streams == 0 {
			b.Fatal("daemon never connected")
		}
		queries := time.NewTicker(10 * time.Millisecond)
		start := time.Now()
		d.cp.conn(streams - 1).killConn()
		for d.cp.connCount() == streams || d.client.State() != apiv1.ConnectionState_CONNECTION_STATE_CONNECTED {
			select {
			case <-queries.C:
				if queryServer(d.dns, "api.example.com", dns.TypeA).Rcode != dns.RcodeSuccess {
					failed++
				}
			default:
				time.Sleep(100 * time.Microsecond)
			}
		}
		outages = append(outages, time.Since(start))
		queries.Stop()
	}

	slices.Sort(outages)
	b.ReportMetric(float64(outages[len(outages)/2])/float64(time.Millisecond), "ms/outage-p50")
	b.ReportMetric(float64(outages[len(outages)-1])/float64(time.Millisecond), "ms/outage-max")
	b.ReportMetric(float64(failed)/float64(len(outages)), "failed-queries/op")
}
