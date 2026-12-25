//go:build linux

package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/danthegoodman1/netfence/internal/config"
	"github.com/danthegoodman1/netfence/internal/store"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// BenchmarkStartAdoptsPinnedRules times Start over pinned cgroup attachments.
// full_maps holds 4,094 CIDRs in each of an attachment's four protected maps.
func BenchmarkStartAdoptsPinnedRules(b *testing.B) {
	if os.Geteuid() != 0 {
		b.Skip("benchmark requires root")
	}
	for _, tc := range []struct {
		name        string
		attachments int
		allow, deny []*apiv1.CIDREntry
	}{
		{"attachments_200/rules_0", 200, nil, nil},
		{"attachments_200/rules_10", 200, replayCIDRs(10), nil},
		{"attachments_200/rules_1000", 200, replayCIDRs(1000), nil},
		{"attachments_20/full_maps", 20, replayCIDRsBothFamilies(4094), replayCIDRsBothFamilies(4094)},
		{"attachments_200/full_maps", 200, replayCIDRsBothFamilies(4094), replayCIDRsBothFamilies(4094)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			open := pinnedFleet(b, tc.attachments, &apiv1.BulkUpdate{
				Mode: apiv1.PolicyMode_POLICY_MODE_ALLOWLIST, AllowCidrs: tc.allow, DenyCidrs: tc.deny,
				Dns: &apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST},
			})
			b.Run("start", func(b *testing.B) {
				for range b.N {
					b.StopTimer()
					s, stop := open()
					b.StartTimer()
					if err := s.Start(); err != nil {
						b.Fatal(err)
					}
					b.StopTimer()
					stop()
				}
			})
		})
	}
}

// pinnedFleet attaches n cgroups with one policy and returns a function that
// opens a new daemon generation over their pinned state.
func pinnedFleet(b *testing.B, n int, policy *apiv1.BulkUpdate) func() (*Server, func()) {
	b.Helper()
	root, err := os.MkdirTemp("/sys/fs/cgroup", "netfence-b-pinread-")
	if err != nil {
		b.Skipf("creating benchmark cgroup: %v", err)
	}
	b.Cleanup(func() { _ = os.Remove(root) })
	pins := filepath.Join("/sys/fs/bpf", filepath.Base(root))
	b.Cleanup(func() { _ = os.RemoveAll(pins) })
	data := b.TempDir()
	open := func() (*Server, func()) {
		st, err := store.New(filepath.Join(data, "netfence.db"))
		if err != nil {
			b.Fatal(err)
		}
		s, err := NewServer(&config.Config{
			DataDir:            data,
			DNS:                config.DNSConfig{ListenAddr: "127.0.0.1", PortMin: 21100, PortMax: 21100 + n, Upstream: "127.0.0.1:1"},
			Filter:             config.FilterConfig{BPFPinDir: pins},
			TTLJanitorInterval: time.Hour,
		}, st, zerolog.Nop(), "bench")
		if err != nil {
			b.Fatal(err)
		}
		return s, func() { s.Stop(); _ = st.Close() }
	}

	s, stop := open()
	defer stop()
	if err := s.Start(); err != nil {
		b.Fatal(err)
	}
	var workers sync.WaitGroup
	slots := make(chan struct{}, 4)
	for i := range n {
		dir := filepath.Join(root, fmt.Sprint(i))
		if err := os.Mkdir(dir, 0o755); err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _ = os.Remove(dir) })
		slots <- struct{}{}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots }()
			resp, err := s.Attach(context.Background(), &apiv1.AttachRequest{Target: &apiv1.AttachRequest_CgroupPath{CgroupPath: dir}})
			if err == nil {
				err = s.ApplyRules(resp.Id, policy)
			}
			if err != nil {
				b.Error(err)
			}
		}()
	}
	workers.Wait()
	if b.Failed() {
		b.FailNow()
	}
	return open
}
