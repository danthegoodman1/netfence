//go:build linux

package filter

import (
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/stretchr/testify/require"
)

// Every program must reach an allow trie only after the exact map of the same
// family. The order is invisible in verdicts, so this walks the bytecode.
func TestAllowPathsLookUpExactMapBeforeTrie(t *testing.T) {
	for _, recording := range []bool{false, true} {
		t.Run(fmt.Sprintf("recording=%t", recording), func(t *testing.T) { checkAllowPathOrder(t, recording) })
	}
}

func checkAllowPathOrder(t *testing.T, recording bool) {
	tc, err := tcSpec(recording)
	require.NoError(t, err)
	cgroup, err := cgroupSpec(recording)
	require.NoError(t, err)
	for name, check := range map[string]struct {
		insns    asm.Instructions
		families []string
	}{
		"filter_egress":     {tc.Programs["filter_egress"].Instructions, []string{"ipv4", "ipv6"}},
		"restrict_connect4": {cgroup.Programs["restrict_connect4"].Instructions, []string{"ipv4"}},
		"restrict_connect6": {cgroup.Programs["restrict_connect6"].Instructions, []string{"ipv6"}},
		"restrict_sendmsg4": {cgroup.Programs["restrict_sendmsg4"].Instructions, []string{"ipv4"}},
		"restrict_sendmsg6": {cgroup.Programs["restrict_sendmsg6"].Instructions, []string{"ipv6"}},
	} {
		for _, family := range check.families {
			trie, exact := "allowed_"+family, "dns_allowed_"+family
			require.True(t, mapReachable(t, check.insns, trie, ""), "%s must consult %s", name, trie)
			require.False(t, mapReachable(t, check.insns, trie, exact), "%s reaches %s before %s", name, trie, exact)
		}
	}
}

// mapReachable reports whether some path from the program entry loads target
// without first loading barrier.
func mapReachable(t *testing.T, insns asm.Instructions, target, barrier string) bool {
	t.Helper()
	byOffset := make(map[asm.RawInstructionOffset]*asm.Instruction)
	for iter := insns.Iterate(); iter.Next(); {
		byOffset[iter.Offset] = iter.Ins
	}
	seen := make(map[asm.RawInstructionOffset]bool)
	for pending := []asm.RawInstructionOffset{0}; len(pending) > 0; {
		at := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[at] {
			continue
		}
		seen[at] = true
		ins := byOffset[at]
		require.NotNil(t, ins, "no instruction at offset %d", at)
		if ins.IsLoadFromMap() {
			switch ins.Reference() {
			case target:
				return true
			case barrier:
				continue
			}
		}
		next := at + asm.RawInstructionOffset(ins.Size()/asm.InstructionSize)
		jump := next + asm.RawInstructionOffset(ins.Offset)
		switch ins.OpCode.JumpOp() {
		case asm.Exit:
		case asm.Ja:
			pending = append(pending, jump)
		case asm.InvalidJumpOp, asm.Call:
			pending = append(pending, next)
		default:
			pending = append(pending, next, jump)
		}
	}
	return false
}

// Compares kernel verdicts and counters with the policy stated directly, over
// overlapping random rules in every tier.
func TestTCVerdictMatchesPolicyModel(t *testing.T) {
	for _, build := range [][2]bool{{false, false}, {true, false}, {false, true}, {true, true}} {
		v6, recording := build[0], build[1]
		t.Run(fmt.Sprintf("v6=%t/recording=%t", v6, recording), func(t *testing.T) {
			spec, err := tcSpec(recording)
			require.NoError(t, err)
			objs := &tcObjects{}
			require.NoError(t, spec.LoadAndAssign(objs, nil))
			t.Cleanup(func() { objs.Close() })
			f := &TCFilter{objs: objs}
			f.syncRuleMaps()

			random := rand.New(rand.NewSource(1))
			destinations := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("169.254.169.254")}
			if v6 {
				destinations = []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("fe80::9"), netip.MustParseAddr("ff02::1")}
			}
			for len(destinations) < 64 {
				raw := make([]byte, destinations[0].BitLen()/8)
				random.Read(raw)
				addr, _ := netip.AddrFromSlice(raw)
				destinations = append(destinations, addr)
			}
			exact := make(map[netip.Addr]bool)
			var allowed, denied []netip.Prefix
			prefix := func(addr netip.Addr) (netip.Prefix, *net.IPNet) {
				p := netip.PrefixFrom(addr, 9+random.Intn(addr.BitLen()-8)).Masked()
				cidr, err := ParseCIDR(p.String())
				require.NoError(t, err)
				return p, cidr
			}
			for i, addr := range destinations {
				if i%3 == 0 {
					exact[addr] = true
					require.NoError(t, f.AddDNSAllowedIPs([]net.IP{addr.AsSlice()}))
				}
				if i%2 == 0 {
					p, cidr := prefix(addr)
					allowed = append(allowed, p)
					require.NoError(t, f.AllowIP(cidr))
				}
				if i%4 < 2 {
					p, cidr := prefix(addr)
					denied = append(denied, p)
					require.NoError(t, f.DenyIP(cidr))
				}
			}
			covers := func(prefixes []netip.Prefix, addr netip.Addr) bool {
				for _, p := range prefixes {
					if p.Contains(addr) {
						return true
					}
				}
				return false
			}
			resolver := destinations[6] // in the exact map and the allow trie
			require.NoError(t, f.SetResolverEndpoint(ResolverEndpoint{Address: resolver, PortMin: 11000, PortMax: 11500, Port: 11001}))

			var want Stats
			tiers := make(map[[2]bool]bool)
			for _, mode := range []PolicyMode{ModeDisabled, ModeAllowlist, ModeDenylist, ModeBlockAll} {
				require.NoError(t, f.SetMode(mode))
				for range 1000 {
					raw := destinations[random.Intn(len(destinations))].AsSlice()
					if random.Intn(4) == 0 {
						raw[random.Intn(len(raw))] ^= 1 << random.Intn(8)
					}
					addr, _ := netip.AddrFromSlice(raw)
					port := []uint16{443, 11001, 11002}[random.Intn(3)]
					packet := resolverTestPacket(v6, 17, port)
					if v6 {
						copy(packet[38:54], raw)
					} else {
						copy(packet[30:34], raw)
					}
					if tags := random.Intn(3); tags > 0 {
						packet = resolverVLANPacket(packet, tags)
					}

					carvedOut := addr.IsLoopback() || v6 && (addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast())
					allow, counted := true, true
					switch {
					case mode == ModeBlockAll || addr == resolver && port == 11002:
						allow = false
					case mode == ModeDisabled:
						counted = false
					case carvedOut:
					case mode == ModeAllowlist:
						inTrie := covers(allowed, addr)
						allow = exact[addr] || inTrie
						tiers[[2]bool{exact[addr], inTrie}] = true
					case mode == ModeDenylist:
						allow = !covers(denied, addr)
					}
					verdict := uint32(2)
					if allow {
						verdict = 0
					}
					if counted && allow {
						want.Allowed++
					} else if counted {
						want.Blocked++
					}
					got, _, err := objs.FilterEgress.Test(packet)
					require.NoError(t, err)
					require.Equal(t, verdict, got, "mode=%s destination=%s port=%d", mode, addr, port)
				}
				got, err := f.GetStats()
				require.NoError(t, err)
				require.Equal(t, want, got, "mode=%s", mode)
			}
			require.Len(t, tiers, 4, "allowlist packets must cover every exact/trie combination")
		})
	}
}

// BenchmarkTCAllowlistVerdict measures kernel execution time of one allowlist
// verdict by the tier that decides it, with a full exact map. Random rules
// spread over the address space; nested rules put one prefix beside the
// destination at every length and bound the trie walk.
func BenchmarkTCAllowlistVerdict(b *testing.B) {
	requireRootBenchmark(b)
	for _, destination := range []netip.Addr{
		netip.MustParseAddr("198.51.100.77"),
		netip.MustParseAddr("2001:db8:aa55:aa55:5aa5:5aa5:1234:5678"),
	} {
		family, packet := "ipv4", resolverTestPacket(destination.Is6(), 17, 443)
		if destination.Is6() {
			family = "ipv6"
			copy(packet[38:54], destination.AsSlice())
		} else {
			copy(packet[30:34], destination.AsSlice())
		}
		for _, rules := range []string{"none", "random_4095", "nested"} {
			for _, hit := range []string{"exact", "trie", "miss"} {
				b.Run(fmt.Sprintf("%s/other_rules_%s/hit_%s", family, rules, hit), func(b *testing.B) {
					objs := &tcObjects{}
					require.NoError(b, loadTcObjects(objs, nil))
					defer objs.Close()
					f := &TCFilter{objs: objs}
					f.syncRuleMaps()
					require.NoError(b, f.SetMode(ModeAllowlist))
					seedVerdictBenchmark(b, f, destination, rules, hit)
					want := uint32(0)
					if hit == "miss" {
						want = 2
					}
					b.ResetTimer()
					verdict, _, err := objs.FilterEgress.Benchmark(packet, b.N, b.ResetTimer)
					b.StopTimer()
					require.NoError(b, err)
					require.Equal(b, want, verdict)
				})
			}
		}
	}
}

func seedVerdictBenchmark(b *testing.B, f *TCFilter, destination netip.Addr, rules, hit string) {
	b.Helper()
	random := rand.New(rand.NewSource(1))
	address := func() netip.Addr {
		raw := make([]byte, destination.BitLen()/8)
		random.Read(raw)
		if destination.Is6() {
			raw[0] = 0x20 | raw[0]&0x1f // global unicast, 2000::/3
		}
		addr, _ := netip.AddrFromSlice(raw)
		return addr
	}
	prefixes := make(map[netip.Prefix]bool)
	switch rules {
	case "random_4095":
		for len(prefixes) < 4095 {
			p := netip.PrefixFrom(address(), 16+random.Intn(17)).Masked()
			if destination.Is6() {
				p = netip.PrefixFrom(address(), 32+random.Intn(33)).Masked()
			}
			if !p.Contains(destination) {
				prefixes[p] = true
			}
		}
	case "nested":
		// Flipping the last bit of each prefix excludes the destination.
		for bits := 1; bits < destination.BitLen(); bits++ {
			raw := destination.AsSlice()
			raw[(bits-1)/8] ^= 0x80 >> ((bits - 1) % 8)
			addr, _ := netip.AddrFromSlice(raw)
			prefixes[netip.PrefixFrom(addr, bits).Masked()] = true
		}
	}
	if hit == "trie" {
		prefixes[netip.PrefixFrom(destination, destination.BitLen())] = true
	}
	for p := range prefixes {
		cidr, err := ParseCIDR(p.String())
		require.NoError(b, err)
		require.NoError(b, f.AllowIP(cidr))
	}
	var ips []net.IP
	if hit == "exact" {
		ips = append(ips, destination.AsSlice())
	}
	for len(ips) < 4096 {
		ips = append(ips, address().AsSlice())
	}
	require.NoError(b, f.AddDNSAllowedIPs(ips))
}
