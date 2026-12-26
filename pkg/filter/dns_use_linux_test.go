//go:build linux

package filter

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"
)

const dnsUseTestAge = time.Hour

// backdateDNSUse makes every use, and the start of recording, look an hour old.
func backdateDNSUse(t testing.TB, c *ruleMapCore) {
	t.Helper()
	now, err := dnsUseClock()
	require.NoError(t, err)
	used := now - uint64(dnsUseTestAge)
	c.recordingSince = min(c.recordingSince, used)
	ips, err := c.DNSAllowedIPs()
	require.NoError(t, err)
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			require.NoError(t, c.maps.exact4.Put([4]byte(ip4), used))
		} else {
			require.NoError(t, c.maps.exact6.Put([16]byte(ip), used))
		}
	}
}

func requireDNSUse(t testing.TB, c *ruleMapCore, addr netip.Addr, used bool, when string) {
	t.Helper()
	unused, err := c.DNSUnusedFor(addr)
	require.NoError(t, err)
	if used {
		require.Less(t, unused, time.Minute, "%s: %s was used", when, addr)
	} else {
		require.InDelta(t, dnsUseTestAge-time.Second, unused, float64(time.Minute), "%s: %s was not used", when, addr)
	}
}

// TestTCProgramRecordsDNSUse sends packets through the recording program and
// looks at the uses it records.
func TestTCProgramRecordsDNSUse(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		t.Run(fmt.Sprintf("v6=%t", v6), func(t *testing.T) {
			spec, err := tcSpec(true)
			require.NoError(t, err)
			objs := &tcObjects{}
			require.NoError(t, spec.LoadAndAssign(objs, nil))
			t.Cleanup(func() { objs.Close() })
			f := &TCFilter{objs: objs}
			f.syncRuleMaps()
			require.True(t, f.RecordsDNSUse())

			busy, quiet, blocked := netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("198.51.100.8"), netip.MustParseAddr("198.51.100.9")
			covering := "198.51.100.7/32"
			if v6 {
				busy, quiet, blocked = netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("2001:db8::8"), netip.MustParseAddr("2001:db8::9")
				covering = "2001:db8::7/128"
			}
			send := func(to netip.Addr, tags int) uint32 {
				t.Helper()
				packet := resolverTestPacket(v6, 17, 443)
				if v6 {
					copy(packet[38:54], to.AsSlice())
				} else {
					copy(packet[30:34], to.AsSlice())
				}
				if tags > 0 {
					packet = resolverVLANPacket(packet, tags)
				}
				verdict, _, err := objs.FilterEgress.Test(packet)
				require.NoError(t, err)
				return verdict
			}
			require.NoError(t, f.AddDNSAllowedIPs([]net.IP{busy.AsSlice(), quiet.AsSlice()}))
			requireDNSUse(t, &f.ruleMapCore, busy, true, "nothing is recorded in this mode")

			require.NoError(t, f.SetMode(ModeAllowlist))
			requireDNSUse(t, &f.ruleMapCore, busy, true, "the mode has just begun")
			for tags := range 3 {
				backdateDNSUse(t, &f.ruleMapCore)
				requireDNSUse(t, &f.ruleMapCore, busy, false, "before the packet")
				require.Zero(t, send(busy, tags))
				requireDNSUse(t, &f.ruleMapCore, busy, true, "after the packet")
				requireDNSUse(t, &f.ruleMapCore, quiet, false, "after the packet")
			}
			require.EqualValues(t, 2, send(blocked, 0))
			_, err = f.DNSUnusedFor(blocked)
			require.ErrorIs(t, err, ebpf.ErrKeyNotExist)

			_, cidr, err := net.ParseCIDR(covering)
			require.NoError(t, err)
			require.NoError(t, f.AllowIP(cidr))
			backdateDNSUse(t, &f.ruleMapCore)
			require.Zero(t, send(busy, 0))
			requireDNSUse(t, &f.ruleMapCore, busy, true, "a CIDR rule allows it too")

			backdateDNSUse(t, &f.ruleMapCore)
			require.NoError(t, f.ReplaceDNSAllowedIPs([]net.IP{quiet.AsSlice()}, []net.IP{blocked.AsSlice()}))
			requireDNSUse(t, &f.ruleMapCore, blocked, true, "it was added just now")
			require.NoError(t, f.ReplaceDNSAllowedIPs([]net.IP{blocked.AsSlice()}, []net.IP{quiet.AsSlice()}))

			// Only a rule change which leaves the allowlist mode ends the record.
			backdateDNSUse(t, &f.ruleMapCore)
			require.NoError(t, f.ReplaceProtectedRules([]*net.IPNet{cidr}, nil, ModeAllowlist))
			requireDNSUse(t, &f.ruleMapCore, busy, false, "after a rule change")
			for _, mode := range []PolicyMode{ModeDisabled, ModeDenylist, ModeBlockAll} {
				require.NoError(t, f.ReplaceProtectedRules([]*net.IPNet{cidr}, nil, mode))
				requireDNSUse(t, &f.ruleMapCore, busy, true, mode.String())
				require.NoError(t, f.SetMode(ModeAllowlist))
				requireDNSUse(t, &f.ruleMapCore, busy, true, "back from "+mode.String())
				backdateDNSUse(t, &f.ruleMapCore)
			}
		})
	}
}

// TestTCProgramRecordsDNSUseOnceASecond counts writes, which CPUs that send to
// one address would contend for.
func TestTCProgramRecordsDNSUseOnceASecond(t *testing.T) {
	spec, err := tcSpec(true)
	require.NoError(t, err)
	objs := &tcObjects{}
	require.NoError(t, spec.LoadAndAssign(objs, nil))
	t.Cleanup(func() { objs.Close() })
	f := &TCFilter{objs: objs}
	f.syncRuleMaps()
	require.NoError(t, f.SetMode(ModeAllowlist))
	require.NoError(t, f.AddDNSAllowedIPs([]net.IP{{198, 51, 100, 7}}))
	f.recordingSince = 1
	packet := resolverTestPacket(false, 17, 443)
	copy(packet[30:34], []byte{198, 51, 100, 7})
	for _, test := range []struct {
		age    time.Duration
		writes bool
	}{{900 * time.Millisecond, false}, {1100 * time.Millisecond, true}} {
		now, err := dnsUseClock()
		require.NoError(t, err)
		recorded, got := now-uint64(test.age), uint64(0)
		require.NoError(t, objs.DnsAllowedIpv4.Put([4]byte{198, 51, 100, 7}, recorded))
		_, _, err = objs.FilterEgress.Test(packet)
		require.NoError(t, err)
		require.NoError(t, objs.DnsAllowedIpv4.Lookup([4]byte{198, 51, 100, 7}, &got))
		require.Equal(t, test.writes, got != recorded, "%s after the recorded use", test.age)
		unused, err := f.DNSUnusedFor(netip.MustParseAddr("198.51.100.7"))
		require.NoError(t, err)
		require.Less(t, unused, 500*time.Millisecond, "an unrecorded use must not look old")
	}
}

// TestRecordingFilterPins creates, closes and adopts a recording filter of each
// kind. Its pins carry their own schema version, and nothing which reads them
// takes them for the pins of an ordinary filter, or the other way round.
func TestRecordingFilterPins(t *testing.T) {
	root := pinTestRoot(t)
	iface := fmt.Sprintf("nfuse%d", os.Getpid()%1_000_000)
	pinTestIPCommand(t, "link", "add", iface, "type", "dummy")
	t.Cleanup(func() { pinTestIPCommand(t, "link", "del", iface) })
	cgroupPath := fmt.Sprintf("/sys/fs/cgroup/netfence-use-%d", os.Getpid())
	require.NoError(t, os.MkdirAll(cgroupPath, 0o755))
	t.Cleanup(func() { _ = os.Remove(cgroupPath) })

	type pinnedFilter interface {
		Filter
		RecordsDNSUse() bool
	}
	core := func(f pinnedFilter) *ruleMapCore {
		if tc, ok := f.(*TCFilter); ok {
			return &tc.ruleMapCore
		}
		return &f.(*CgroupFilter).ruleMapCore
	}
	tc := func(direction TCDirection) [2]func(string, Options) (pinnedFilter, error) {
		return [2]func(string, Options) (pinnedFilter, error){
			func(dir string, opts Options) (pinnedFilter, error) {
				opts.PinDir = dir
				return NewTCFilterWithOptions(iface, ModeAllowlist, direction, DefaultCarveouts(), opts)
			},
			func(dir string, opts Options) (pinnedFilter, error) {
				return LoadPinnedTCFilterWithOptions(iface, direction, dir, DefaultCarveouts(), opts)
			},
		}
	}
	v4, v6 := netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7")
	for name, open := range map[string][2]func(string, Options) (pinnedFilter, error){
		"tc_egress":  tc(DirectionEgress),
		"tc_ingress": tc(DirectionIngress),
		"cgroup": {
			func(dir string, opts Options) (pinnedFilter, error) {
				opts.PinDir = dir
				return NewCgroupFilterWithOptions(cgroupPath, ModeAllowlist, DefaultCarveouts(), opts)
			},
			func(dir string, opts Options) (pinnedFilter, error) {
				return LoadPinnedCgroupFilterWithOptions(cgroupPath, dir, DefaultCarveouts(), opts)
			},
		},
	} {
		for _, recording := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/recording=%t", name, recording), func(t *testing.T) {
				dir := filepath.Join(root, fmt.Sprintf("%s-%t", name, recording))
				f, err := open[0](dir, Options{RecordDNSUse: recording})
				require.NoError(t, err)
				own, other := currentPinSchemaVersion, recordingPinSchemaVersion
				if recording {
					own, other = other, own
				}
				version, _ := readPinnedSchemaForTest(t, dir)
				require.Equal(t, own, version)
				require.NoError(t, f.AddDNSAllowedIPs([]net.IP{v4.AsSlice(), v6.AsSlice()}))
				if recording {
					backdateDNSUse(t, core(f))
				}

				reopen := func() (pinnedFilter, error) {
					t.Helper()
					require.NoError(t, f.Close())
					// The option chooses the program of a new filter only.
					return open[1](dir, Options{RecordDNSUse: !recording})
				}
				marker, _, err := loadOptionalPinnedMap(dir, pinSchemaVersion)
				require.NoError(t, err)
				defer marker.Close()
				require.NoError(t, writePinSchemaVersion(marker, other))
				_, err = reopen()
				require.ErrorIs(t, err, ErrPinnedSchemaIncompatible)
				_, err = InspectPinnedSchema(dir)
				require.ErrorIs(t, err, ErrPinnedSchemaIncompatible)

				// Zero marks an interrupted creation, which adoption completes.
				for _, version := range []uint32{0, own} {
					require.NoError(t, writePinSchemaVersion(marker, version))
					f, err = reopen()
					require.NoError(t, err)
					committed, _ := readPinnedSchemaForTest(t, dir)
					require.Equal(t, own, committed)
					state, err := InspectPinnedSchema(dir)
					require.NoError(t, err)
					require.Equal(t, PinnedSchemaCurrent, state)

					require.Equal(t, recording, f.RecordsDNSUse())
					ips, err := f.DNSAllowedIPs()
					require.NoError(t, err)
					require.Len(t, ips, 2)
					for _, addr := range []netip.Addr{v4, v6} {
						requireDNSUse(t, core(f), addr, true, "nobody knows how long the mode has lasted")
					}
					if recording {
						core(f).recordingSince -= uint64(dnsUseTestAge)
						for _, addr := range []netip.Addr{v4, v6} {
							requireDNSUse(t, core(f), addr, false, "the pins keep the time")
						}
					}
				}
				require.NoError(t, f.RemoveDNSAllowedIPs([]net.IP{v4.AsSlice()}))
				occupancy, err := f.DNSAllowOccupancy()
				require.NoError(t, err)
				require.EqualValues(t, 0, occupancy.IPv4Entries)
				require.EqualValues(t, 1, occupancy.IPv6Entries)
				require.NoError(t, f.ClearRules())
				ips, err := f.DNSAllowedIPs()
				require.NoError(t, err)
				require.Empty(t, ips)
				require.NoError(t, f.Detach())
			})
		}
	}
}

// TestStaleRecordingPinsOfDeletedTarget deletes the target of a recording filter.
// Its pins may go only after the kernel has detached every link.
func TestStaleRecordingPinsOfDeletedTarget(t *testing.T) {
	root, iface := pinTestRoot(t), fmt.Sprintf("nfused%d", os.Getpid()%1_000_000)
	cgroup, err := os.MkdirTemp("/sys/fs/cgroup", "netfence-use-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Remove(cgroup) })
	pinTestIPCommand(t, "link", "add", iface, "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", iface).Run() })
	for _, target := range []struct {
		name, path, link string
		create           func(Options) (Filter, error)
		remove           func()
	}{
		{"cgroup", cgroup, pinLinkConnect4, func(opts Options) (Filter, error) {
			return NewCgroupFilterWithOptions(cgroup, ModeAllowlist, DefaultCarveouts(), opts)
		}, func() { require.NoError(t, os.Remove(cgroup)) }},
		{"tc", iface, pinLinkTCX, func(opts Options) (Filter, error) {
			return NewTCFilterWithOptions(iface, ModeAllowlist, DirectionEgress, DefaultCarveouts(), opts)
		}, func() { pinTestIPCommand(t, "link", "del", iface) }},
	} {
		t.Run(target.name, func(t *testing.T) {
			dir := filepath.Join(root, target.name)
			f, err := target.create(Options{RecordDNSUse: true, PinDir: dir})
			require.NoError(t, err)
			require.NoError(t, f.Close())
			state, _ := InspectStalePins(dir, target.path)
			require.Equal(t, PinnedSchemaCurrent, state)
			target.remove()
			waitForDetach(t, dir, target.link)
			state, err = InspectStalePins(dir, target.path)
			require.NoError(t, err)
			require.Equal(t, PinnedSchemaDetached, state)
		})
	}
}
