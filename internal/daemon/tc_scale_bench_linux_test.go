//go:build linux

package daemon

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/vishvananda/netlink"

	"github.com/danthegoodman1/netfence/internal/config"
	"github.com/danthegoodman1/netfence/internal/store"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// tcFleet is a daemon data directory and pin root with veth pairs to attach.
// Both ends stay in this namespace, so the host has two links per target.
type tcFleet struct {
	cfg     *config.Config
	targets []string
}

func newTCFleet(b *testing.B, targets int) *tcFleet {
	b.Helper()
	if os.Geteuid() != 0 {
		b.Skip("benchmark requires root")
	}
	tag := rand.Text()[:6]
	fleet := &tcFleet{cfg: &config.Config{
		DataDir: b.TempDir(),
		DNS:     config.DNSConfig{ListenAddr: "127.0.0.1", PortMin: 21000, PortMax: 21000 + targets, Upstream: startTestUpstream(b)},
		Filter:  config.FilterConfig{BPFPinDir: "/sys/fs/bpf/netfence-bench-" + tag},
	}}
	for i := range targets {
		link := &netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: fmt.Sprintf("nf%s%04d", tag, i)},
			PeerName:  fmt.Sprintf("np%s%04d", tag, i),
		}
		if err := netlink.LinkAdd(link); err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() {
			if err := netlink.LinkDel(link); err != nil {
				b.Error(err)
			}
		})
		fleet.targets = append(fleet.targets, link.Name)
	}
	b.Cleanup(func() {
		if err := os.RemoveAll(fleet.cfg.Filter.BPFPinDir); err != nil {
			b.Error(err)
		}
	})
	return fleet
}

func (f *tcFleet) open(b *testing.B) (server *Server, stop func()) {
	b.Helper()
	st, err := store.New(filepath.Join(f.cfg.DataDir, "netfence.db"))
	if err != nil {
		b.Fatal(err)
	}
	server, err = NewServer(f.cfg, st, zerolog.Nop(), "bench")
	if err != nil {
		b.Fatal(err)
	}
	return server, func() {
		server.Stop()
		if err := st.Close(); err != nil {
			b.Error(err)
		}
	}
}

func attachTC(b *testing.B, s *Server, target string) (id string) {
	b.Helper()
	resp, err := s.Attach(context.Background(), &apiv1.AttachRequest{
		Target:      &apiv1.AttachRequest_InterfaceName{InterfaceName: target},
		TcDirection: apiv1.TcDirection_TC_DIRECTION_INGRESS,
	})
	if err != nil {
		b.Error(err)
		return ""
	}
	return resp.Id
}

func detachTC(b *testing.B, s *Server, id string) {
	b.Helper()
	if _, err := s.Detach(context.Background(), &apiv1.DetachRequest{Id: id}); err != nil {
		b.Error(err)
	}
}

// BenchmarkRestoreTC times Server.Start while it adopts pinned attachments.
func BenchmarkRestoreTC(b *testing.B) {
	for _, n := range []int{1, 2, 100, 400} {
		b.Run(fmt.Sprintf("attachments%d", n), func(b *testing.B) {
			fleet := newTCFleet(b, n)
			s, stop := fleet.open(b)
			if err := s.Start(); err != nil {
				b.Fatal(err)
			}
			for _, target := range fleet.targets {
				attachTC(b, s, target)
			}
			stop()
			for b.Loop() {
				b.StopTimer()
				s, stop := fleet.open(b)
				b.StartTimer()
				if err := s.Start(); err != nil {
					b.Fatal(err)
				}
				b.StopTimer()
				if len(s.attachments) != n {
					b.Fatalf("restored %d of %d attachments", len(s.attachments), n)
				}
				stop()
				b.StartTimer()
			}
		})
	}
}

// BenchmarkAttachTC times one attachment on a quiet host.
func BenchmarkAttachTC(b *testing.B) {
	for _, pairs := range []int{1, 400} {
		b.Run(fmt.Sprintf("links%d", 2*pairs), func(b *testing.B) {
			fleet := newTCFleet(b, pairs)
			s, stop := fleet.open(b)
			defer stop()
			if err := s.Start(); err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				id := attachTC(b, s, fleet.targets[pairs-1])
				b.StopTimer()
				detachTC(b, s, id)
				b.StartTimer()
			}
		})
	}
}

// BenchmarkDNSDuringTCBurst probes one allowlisted attachment's resolver at 200
// queries per second while 32 other interfaces attach and detach together. One
// iteration is one burst. The probe is open loop: a stalled query does not
// delay the next one.
func BenchmarkDNSDuringTCBurst(b *testing.B) {
	const existing, burst = 100, 32
	fleet := newTCFleet(b, existing+burst)
	s, stop := fleet.open(b)
	defer stop()
	if err := s.Start(); err != nil {
		b.Fatal(err)
	}
	var probed string
	for _, target := range fleet.targets[burst:] {
		probed = attachTC(b, s, target)
	}
	if err := s.ReplaceDNSRules(probed, apiv1.DnsMode_DNS_MODE_ALLOWLIST, []*apiv1.DomainEntry{{Domain: "example.com"}}, nil, []string{fleet.cfg.DNS.Upstream}); err != nil {
		b.Fatal(err)
	}
	if err := s.SetFilterMode(probed, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST); err != nil {
		b.Fatal(err)
	}
	resolver := s.attachments[probed].info.DnsAddress

	var (
		mu        sync.Mutex
		latencies []time.Duration
		queries   sync.WaitGroup
	)
	query := func() {
		start := time.Now()
		resp, _, err := (&dns.Client{Timeout: 10 * time.Second}).Exchange(new(dns.Msg).SetQuestion("example.com.", dns.TypeA), resolver)
		elapsed := time.Since(start)
		if err != nil || len(resp.Answer) == 0 {
			b.Errorf("query during burst: %v, %v", resp, err)
		}
		mu.Lock()
		defer mu.Unlock()
		latencies = append(latencies, elapsed)
	}
	done := make(chan struct{})
	queries.Go(func() {
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				queries.Go(query)
			}
		}
	})
	for b.Loop() {
		ids := make([]string, burst)
		var wg sync.WaitGroup
		for i := range ids {
			wg.Go(func() { ids[i] = attachTC(b, s, fleet.targets[i]) })
		}
		wg.Wait()
		for _, id := range ids {
			wg.Go(func() { detachTC(b, s, id) })
		}
		wg.Wait()
	}
	close(done)
	queries.Wait()
	slices.Sort(latencies)
	for name, q := range map[string]int{"dns-p50-ms": 50, "dns-p99-ms": 99} {
		b.ReportMetric(float64(latencies[(len(latencies)-1)*q/100].Microseconds())/1000, name)
	}
}
