//go:build linux

package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/danthegoodman1/netfence/internal/config"
	"github.com/danthegoodman1/netfence/internal/store"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// restoreAckScenario scripts how ackPlane treats one daemon generation.
type restoreAckScenario struct {
	name   string
	stall  time.Duration // silence before the first answer
	drop   bool          // close the stalled stream instead of answering
	perAck time.Duration // serial work for each answer
}

// ackPlane answers declarations one at a time, in arrival order.
type ackPlane struct {
	apiv1.UnimplementedControlPlaneServer
	scenario atomic.Pointer[restoreAckScenario]
	stalled  atomic.Bool
	declared atomic.Int64
}

func (cp *ackPlane) Connect(stream grpc.BidiStreamingServer[apiv1.DaemonEvent, apiv1.ControlCommand]) error {
	sc := cp.scenario.Load()
	for {
		event, err := stream.Recv()
		if err != nil {
			return err
		}
		sub := event.GetSubscribed()
		if sub == nil {
			continue
		}
		cp.declared.Add(1)
		if sc.stall > 0 && cp.stalled.CompareAndSwap(false, true) {
			time.Sleep(sc.stall)
			if sc.drop {
				return errors.New("stream dropped")
			}
		}
		time.Sleep(sc.perAck)
		if err := stream.Send(&apiv1.ControlCommand{
			Id: sub.Id,
			Command: &apiv1.ControlCommand_SubscribedAck{SubscribedAck: &apiv1.SubscribedAck{
				Mode: apiv1.PolicyMode_POLICY_MODE_ALLOWLIST,
				Dns:  &apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST, AllowDomains: []*apiv1.DomainEntry{{Domain: "example.com"}}},
			}},
		}); err != nil {
			return err
		}
	}
}

// restoreAckFleet attaches n cgroups and returns a function that starts a new
// daemon generation over their pinned state.
func restoreAckFleet(b *testing.B, cp *ackPlane, n int) func() (server *Server, stop func()) {
	b.Helper()
	if os.Geteuid() != 0 {
		b.Skip("benchmark requires root")
	}
	root, err := os.MkdirTemp("/sys/fs/cgroup", "netfence-b-lateack-")
	if err != nil {
		b.Skipf("creating benchmark cgroup: %v", err)
	}
	targets := make([]string, n)
	for i := range targets {
		targets[i] = filepath.Join(root, fmt.Sprint(i))
	}
	b.Cleanup(func() {
		for _, dir := range append(targets, root) {
			if err := os.Remove(dir); err != nil && !os.IsNotExist(err) {
				b.Error(err)
			}
		}
	})
	pins := filepath.Join("/sys/fs/bpf", filepath.Base(root))
	b.Cleanup(func() { _ = os.RemoveAll(pins) })

	// A separate loopback address lets netem target control-plane traffic alone.
	listener, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		b.Fatal(err)
	}
	grpcServer := grpc.NewServer()
	apiv1.RegisterControlPlaneServer(grpcServer, cp)
	go func() { _ = grpcServer.Serve(listener) }()
	b.Cleanup(grpcServer.Stop)

	data := b.TempDir()
	cfg := &config.Config{
		DataDir: data,
		DNS:     config.DNSConfig{ListenAddr: "127.0.0.1", PortMin: 11000, PortMax: 11000 + n - 1, Upstream: startTestUpstream(b)},
		Filter:  config.FilterConfig{BPFPinDir: pins, MaxRuleEntries: 256, MaxDNSRuleEntries: 256},
	}
	start := func() (*Server, func()) {
		st, err := store.New(filepath.Join(data, "netfence.db"))
		if err != nil {
			b.Fatal(err)
		}
		server, err := NewServer(cfg, st, zerolog.Nop(), "bench")
		if err != nil {
			b.Fatal(err)
		}
		client := NewControlPlaneClient(listener.Addr().String(), server, zerolog.Nop(), nil, 5*time.Second,
			&ControlPlaneCreds{Transport: insecure.NewCredentials()})
		server.SetControlPlaneClient(client)
		if err := server.Start(); err != nil {
			b.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); client.Run(ctx) }()
		return server, func() {
			cancel()
			<-done
			server.Stop()
			_ = st.Close()
		}
	}

	cp.scenario.Store(&restoreAckScenario{})
	server, stop := start()
	defer stop()
	for _, target := range targets {
		if err := os.Mkdir(target, 0o755); err != nil {
			b.Fatal(err)
		}
		if _, err := server.Attach(context.Background(), &apiv1.AttachRequest{Target: &apiv1.AttachRequest_CgroupPath{CgroupPath: target}}); err != nil {
			b.Fatal(err)
		}
	}
	return start
}

// BenchmarkRestoreAcks restarts a daemon and polls every restored resolver
// until it answers. It reports resolvers that still refuse 10 seconds after the
// control plane sent its last ack, the median and last recovery times, and the
// declarations sent per attachment. Run it with -benchtime=1x.
func BenchmarkRestoreAcks(b *testing.B) {
	for _, n := range []int{1, 50, 100, 400} {
		b.Run(fmt.Sprintf("n%d", n), func(b *testing.B) {
			cp := &ackPlane{}
			start := restoreAckFleet(b, cp, n)
			for _, sc := range []restoreAckScenario{
				{name: "healthy"},
				{name: "stall_6s", stall: 6 * time.Second},
				{name: "serial_200ms", perAck: 200 * time.Millisecond},
				{name: "drop_after_5500ms", stall: 5500 * time.Millisecond, drop: true},
			} {
				b.Run(sc.name, func(b *testing.B) {
					var recovered []time.Duration
					refusing, declared := 0, int64(0)
					for i := 0; i < b.N; i++ {
						cp.scenario.Store(&sc)
						cp.stalled.Store(false)
						cp.declared.Store(0)
						server, stop := start()
						waiting := make(map[string]struct{}, n)
						for _, attachment := range server.attachments {
							waiting[attachment.info.DnsAddress] = struct{}{}
						}
						client := &dns.Client{Timeout: time.Second}
						request := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
						begin := time.Now()
						limit := sc.stall + time.Duration(n)*sc.perAck + 10*time.Second
						for len(waiting) > 0 && time.Since(begin) < limit {
							for addr := range waiting {
								if resp, _, err := client.Exchange(request, addr); err == nil && len(resp.Answer) > 0 {
									recovered = append(recovered, time.Since(begin))
									delete(waiting, addr)
								}
							}
							time.Sleep(10 * time.Millisecond)
						}
						refusing += len(waiting)
						declared += cp.declared.Load()
						stop()
					}
					b.ReportMetric(0, "ns/op")
					b.ReportMetric(float64(refusing)/float64(b.N), "still-refusing")
					b.ReportMetric(float64(declared)/float64(b.N*n), "declarations/attachment")
					if len(recovered) > 0 {
						slices.Sort(recovered)
						b.ReportMetric(recovered[len(recovered)/2].Seconds(), "p50-s")
						b.ReportMetric(recovered[len(recovered)-1].Seconds(), "last-s")
					}
				})
			}
		})
	}
}
