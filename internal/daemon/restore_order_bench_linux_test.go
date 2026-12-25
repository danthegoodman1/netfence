//go:build linux

package daemon

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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

// orderPlane is a control plane that answers each declaration after rtt, or one
// at a time after perAck. It records when each answer left.
type orderPlane struct {
	apiv1.UnimplementedControlPlaneServer
	rtt, perAck time.Duration

	mu    sync.Mutex
	acked map[string]time.Time
}

func (cp *orderPlane) reset(rtt, perAck time.Duration) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.rtt, cp.perAck, cp.acked = rtt, perAck, make(map[string]time.Time)
}

func (cp *orderPlane) Connect(stream grpc.BidiStreamingServer[apiv1.DaemonEvent, apiv1.ControlCommand]) error {
	answer := func(id string) {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		cp.acked[id] = time.Now()
		_ = stream.Send(&apiv1.ControlCommand{Id: id, Command: &apiv1.ControlCommand_SubscribedAck{SubscribedAck: &apiv1.SubscribedAck{
			Mode:       apiv1.PolicyMode_POLICY_MODE_ALLOWLIST,
			AllowCidrs: []*apiv1.CIDREntry{{Cidr: "10.0.0.0/8"}, {Cidr: "192.0.2.0/24"}},
			Dns:        &apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST, AllowDomains: []*apiv1.DomainEntry{{Domain: "example.com"}}},
		}}})
	}
	for {
		event, err := stream.Recv()
		if err != nil {
			return err
		}
		sub := event.GetSubscribed()
		if sub == nil {
			continue
		}
		if cp.perAck > 0 {
			time.Sleep(cp.perAck)
			answer(sub.Id)
		} else {
			time.AfterFunc(cp.rtt, func() { answer(sub.Id) })
		}
	}
}

// restoreOrderFleet attaches n targets and returns a function that opens a new
// daemon generation over their pinned state.
func restoreOrderFleet(b *testing.B, kind, controlPlane string, n int) func() (*Server, *ControlPlaneClient, func()) {
	b.Helper()
	if os.Geteuid() != 0 {
		b.Skip("benchmark requires root")
	}
	root, err := os.MkdirTemp("/sys/fs/cgroup", "netfence-b-restorder-")
	if err != nil {
		b.Skipf("creating benchmark cgroup: %v", err)
	}
	b.Cleanup(func() { _ = os.Remove(root) })
	pins := filepath.Join("/sys/fs/bpf", filepath.Base(root))
	b.Cleanup(func() { _ = os.RemoveAll(pins) })
	requests := make([]*apiv1.AttachRequest, n)
	var links strings.Builder
	for i := range requests {
		if kind == "tc" {
			name := fmt.Sprintf("nfro%d", i)
			fmt.Fprintf(&links, "link add %s group 4242 type dummy\n", name)
			requests[i] = &apiv1.AttachRequest{Target: &apiv1.AttachRequest_InterfaceName{InterfaceName: name}, TcDirection: apiv1.TcDirection_TC_DIRECTION_INGRESS}
			continue
		}
		dir := filepath.Join(root, fmt.Sprint(i))
		if err := os.Mkdir(dir, 0o755); err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _ = os.Remove(dir) })
		requests[i] = &apiv1.AttachRequest{Target: &apiv1.AttachRequest_CgroupPath{CgroupPath: dir}}
	}
	ipBatch := func(script string) ([]byte, error) {
		cmd := exec.Command("ip", "-batch", "-")
		cmd.Stdin = strings.NewReader(script)
		return cmd.CombinedOutput()
	}
	if kind == "tc" {
		b.Cleanup(func() { _, _ = ipBatch("link del group 4242\n") })
		if out, err := ipBatch(links.String()); err != nil {
			b.Skipf("creating dummy links: %v: %s", err, out)
		}
	}

	data := b.TempDir()
	cfg := &config.Config{
		DataDir: data,
		DNS:     config.DNSConfig{ListenAddr: "127.0.0.1", PortMin: 11000, PortMax: 11000 + n - 1, Upstream: startTestUpstream(b)},
		Filter:  config.FilterConfig{BPFPinDir: pins, MaxRuleEntries: 256, MaxDNSRuleEntries: 256},
	}
	open := func() (*Server, *ControlPlaneClient, func()) {
		st, err := store.New(filepath.Join(data, "netfence.db"))
		if err != nil {
			b.Fatal(err)
		}
		s, err := NewServer(cfg, st, zerolog.Nop(), "bench")
		if err != nil {
			b.Fatal(err)
		}
		c := NewControlPlaneClient(controlPlane, s, zerolog.Nop(), nil, 30*time.Second, &ControlPlaneCreds{Transport: insecure.NewCredentials()})
		return s, c, func() { s.Stop(); _ = st.Close() }
	}
	s, _, stop := open()
	defer stop()
	if err := s.Start(); err != nil {
		b.Fatal(err)
	}
	var workers sync.WaitGroup
	next := make(chan *apiv1.AttachRequest)
	for range 4 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for req := range next {
				resp, err := s.Attach(context.Background(), req)
				if err == nil {
					err = s.ApplyRules(resp.Id, &apiv1.BulkUpdate{Mode: apiv1.PolicyMode_POLICY_MODE_ALLOWLIST, Dns: &apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST}})
				}
				if err != nil {
					b.Error(err)
				}
			}
		}()
	}
	for _, req := range requests {
		next <- req
	}
	close(next)
	workers.Wait()
	if b.Failed() {
		b.FailNow()
	}
	return open
}

// BenchmarkRestoreWaitingDNS restarts a daemon while waiting workloads retry a
// DNS lookup, 4,000 lookups per second in total. Times count from the start of
// the new daemon: a waiting workload's first DNS answer, a quiet attachment's
// policy, and the last policy of all. Run it with -benchtime=1x.
func BenchmarkRestoreWaitingDNS(b *testing.B) {
	cp := &orderPlane{}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	grpcServer := grpc.NewServer()
	apiv1.RegisterControlPlaneServer(grpcServer, cp)
	go func() { _ = grpcServer.Serve(listener) }()
	b.Cleanup(grpcServer.Stop)

	for _, fleet := range []struct {
		kind string
		n    int
	}{{"cgroup", 100}, {"cgroup", 1000}, {"tc", 100}} {
		n := fleet.n
		b.Run(fmt.Sprintf("%s/n%d", fleet.kind, n), func(b *testing.B) {
			open := restoreOrderFleet(b, fleet.kind, listener.Addr().String(), n)
			for _, sc := range []struct {
				name        string
				rtt, perAck time.Duration
				waiting     int
			}{
				{"serial_20ms/waiting_20", 0, 20 * time.Millisecond, 20},
				{"serial_20ms/waiting_30pct", 0, 20 * time.Millisecond, n * 3 / 10},
				{"serial_20ms/waiting_90pct", 0, 20 * time.Millisecond, n * 9 / 10},
				{"rtt_50ms/waiting_20", 50 * time.Millisecond, 0, 20},
				{"rtt_50ms/waiting_30pct", 50 * time.Millisecond, 0, n * 3 / 10},
				{"rtt_50ms/waiting_90pct", 50 * time.Millisecond, 0, n * 9 / 10},
				{"rtt_50ms/waiting_0", 50 * time.Millisecond, 0, 0},
			} {
				b.Run(sc.name, func(b *testing.B) {
					var waiting, quiet, last []time.Duration
					for range b.N {
						cp.reset(sc.rtt, sc.perAck)
						w, q, l := restartUnderQueries(b, open, cp, n, sc.waiting)
						waiting, quiet, last = append(waiting, w...), append(quiet, q...), append(last, l)
					}
					b.ReportMetric(0, "ns/op")
					report := func(name string, times []time.Duration) {
						if len(times) > 0 {
							slices.Sort(times)
							b.ReportMetric(times[len(times)/2].Seconds(), name+"-p50-s")
							b.ReportMetric(times[len(times)-1].Seconds(), name+"-last-s")
						}
					}
					report("waiting", waiting)
					report("quiet", quiet)
					b.ReportMetric(slices.Max(last).Seconds(), "all-s")
				})
			}
		})
	}
}

func restartUnderQueries(b *testing.B, open func() (*Server, *ControlPlaneClient, func()), cp *orderPlane, n, waiting int) (answered, quiet []time.Duration, last time.Duration) {
	b.Helper()
	begin := time.Now()
	s, c, stop := open()
	defer stop()
	ids := make([]string, 0, n)
	for id := range s.attachments {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	isWaiting := make(map[string]bool, waiting)
	answered = make([]time.Duration, waiting)
	// Keep the total query load the same for any number of workloads.
	retry := time.Duration(waiting) * 250 * time.Microsecond
	var workloads sync.WaitGroup
	var giveUp atomic.Bool
	for i := range waiting {
		id := ids[i*n/waiting]
		isWaiting[id] = true
		addr := s.attachments[id].info.DnsAddress
		workloads.Add(1)
		go func() {
			defer workloads.Done()
			client := &dns.Client{Timeout: 300 * time.Millisecond}
			for !giveUp.Load() {
				resp, _, err := client.Exchange(new(dns.Msg).SetQuestion("example.com.", dns.TypeA), addr)
				if err == nil && len(resp.Answer) > 0 {
					answered[i] = time.Since(begin)
					return
				}
				time.Sleep(retry)
			}
		}()
	}
	s.SetControlPlaneClient(c)
	if err := s.Start(); err != nil {
		b.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); c.Run(ctx) }()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(3 * time.Minute); len(s.restoreCandidates()) > 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			giveUp.Store(true)
			b.Fatalf("%d attachments never converged", len(s.restoreCandidates()))
		}
	}
	workloads.Wait()
	cp.mu.Lock()
	defer cp.mu.Unlock()
	for id, at := range cp.acked {
		last = max(last, at.Sub(begin))
		if !isWaiting[id] {
			quiet = append(quiet, at.Sub(begin))
		}
	}
	return answered, quiet, last
}
