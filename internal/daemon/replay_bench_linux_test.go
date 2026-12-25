//go:build linux

package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/danthegoodman1/netfence/internal/config"
	"github.com/danthegoodman1/netfence/internal/store"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// replayServer attaches one real cgroup filter through the daemon's own path.
func replayServer(b *testing.B) (*Server, string) {
	b.Helper()
	if os.Geteuid() != 0 {
		b.Skip("benchmark requires root")
	}
	cgroupPath, err := os.MkdirTemp("/sys/fs/cgroup", "netfence-b-replay-bench-")
	if err != nil {
		b.Skipf("creating benchmark cgroup: %v", err)
	}
	b.Cleanup(func() { _ = os.Remove(cgroupPath) })
	st, err := store.New(filepath.Join(b.TempDir(), "netfence.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = st.Close() })
	s, err := NewServer(&config.Config{
		DNS:                config.DNSConfig{ListenAddr: "127.0.0.1", PortMin: 21000, PortMax: 21050, Upstream: "127.0.0.1:1"},
		TTLJanitorInterval: time.Hour,
	}, st, zerolog.Nop(), "bench")
	if err != nil {
		b.Fatal(err)
	}
	if err := s.Start(); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { s.Stop() })
	resp, err := s.Attach(context.Background(), &apiv1.AttachRequest{Target: &apiv1.AttachRequest_CgroupPath{CgroupPath: cgroupPath}})
	if err != nil {
		b.Skipf("attaching cgroup filter: %v", err)
	}
	b.Cleanup(func() { _, _ = s.Detach(context.Background(), &apiv1.DetachRequest{Id: resp.Id}) })
	return s, resp.Id
}

// replayCIDRs mixes one /24 network with every three /32 hosts.
func replayCIDRs(n int) []*apiv1.CIDREntry {
	out := make([]*apiv1.CIDREntry, n)
	for i := range out {
		if i%4 == 0 {
			out[i] = &apiv1.CIDREntry{Cidr: fmt.Sprintf("10.%d.%d.0/24", i>>8, i&0xff)}
		} else {
			out[i] = &apiv1.CIDREntry{Cidr: fmt.Sprintf("172.%d.%d.%d/32", 16+(i>>12), (i>>4)&0xff, 1+(i&15))}
		}
	}
	return out
}

func replayCIDRsBothFamilies(n int) []*apiv1.CIDREntry {
	out := replayCIDRs(n)
	for i := range n {
		out = append(out, &apiv1.CIDREntry{Cidr: fmt.Sprintf("2001:db8:%x::/48", i)})
	}
	return out
}

// BenchmarkPolicyReplay applies a complete BulkUpdate, which shares its apply
// path with SubscribedAck, to an attachment that already enforces the same or
// nearly the same policy. full_maps holds 4,095 rules in each protected map.
func BenchmarkPolicyReplay(b *testing.B) {
	s, id := replayServer(b)
	apply := func(b *testing.B, u *apiv1.BulkUpdate) {
		if err := s.ApplyPolicyCommand(&apiv1.ControlCommand{Id: id, Command: &apiv1.ControlCommand_BulkUpdate{BulkUpdate: u}}); err != nil {
			b.Fatal(err)
		}
	}
	policy := func(allow, deny []*apiv1.CIDREntry) *apiv1.BulkUpdate {
		return &apiv1.BulkUpdate{Mode: apiv1.PolicyMode_POLICY_MODE_ALLOWLIST, AllowCidrs: allow, DenyCidrs: deny,
			Dns: &apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST}}
	}
	for _, tc := range []struct {
		name        string
		allow, deny []*apiv1.CIDREntry
	}{
		{"rules_10", replayCIDRs(10), nil},
		{"rules_1000", replayCIDRs(1000), nil},
		{"rules_4000", replayCIDRs(4000), nil},
		{"full_maps", replayCIDRsBothFamilies(4095), replayCIDRsBothFamilies(4095)},
	} {
		unchanged := policy(tc.allow, tc.deny)
		changedCIDRs := append([]*apiv1.CIDREntry{}, tc.allow...)
		changedCIDRs[1] = &apiv1.CIDREntry{Cidr: "192.0.2.77/32"}
		changed := policy(changedCIDRs, tc.deny)
		b.Run("unchanged/"+tc.name, func(b *testing.B) {
			apply(b, unchanged)
			apply(b, unchanged)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				apply(b, unchanged)
			}
		})
		b.Run("one_change/"+tc.name, func(b *testing.B) {
			apply(b, unchanged)
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				if i%2 == 0 {
					apply(b, changed)
				} else {
					apply(b, unchanged)
				}
			}
		})
	}
}
