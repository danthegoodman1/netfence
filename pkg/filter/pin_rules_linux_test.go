//go:build linux

package filter

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"
)

// singleReadRules lists both maps with one NextKey and one Lookup per rule, the
// reference that dumpRuleMaps must match.
func singleReadRules(t *testing.T, m4, m6 *ebpf.Map) []string {
	t.Helper()
	var out []string
	var value uint8
	var k4 IPv4LPMKey
	iter := m4.Iterate()
	for iter.Next(&k4, &value) {
		out = append(out, keyToIPv4CIDR(k4).String())
	}
	require.NoError(t, iter.Err())
	var k6 IPv6LPMKey
	iter = m6.Iterate()
	for iter.Next(&k6, &value) {
		out = append(out, keyToIPv6CIDR(k6).String())
	}
	require.NoError(t, iter.Err())
	return out
}

func requireDumpedRules(t *testing.T, m4, m6 *ebpf.Map, want []string, path string) {
	t.Helper()
	rules, err := dumpRuleMaps(m4, m6)
	require.NoError(t, err, path)
	got := make([]string, len(rules))
	for i, rule := range rules {
		got[i] = rule.String()
	}
	require.True(t, slices.Equal(want, got), "%s: got %d rules, want these %d in the same order", path, len(got), len(want))
}

// randomRules returns n distinct masked prefixes, many of them nested, and
// always includes the default route when n > 0.
func randomRules(rng *rand.Rand, n, bits int) []*net.IPNet {
	var out []*net.IPNet
	seen := make(map[string]struct{}, n)
	for prefix := 0; len(out) < n; prefix = 8 + rng.IntN(bits-7) {
		ip := make(net.IP, bits/8)
		binary.BigEndian.PutUint32(ip, rng.Uint32()&0x0f0fffff)
		if bits == 128 {
			binary.BigEndian.PutUint64(ip[8:], rng.Uint64())
		}
		mask := net.CIDRMask(prefix, bits)
		cidr := &net.IPNet{IP: ip.Mask(mask), Mask: mask}
		if _, dup := seen[cidr.String()]; !dup {
			seen[cidr.String()] = struct{}{}
			out = append(out, cidr)
		}
	}
	return out
}

// Adoption must see every pinned rule, so a batch read returns exactly what
// single reads return, in the same order, on every path through readLPMKeys.
func TestDumpRuleMapsMatchesSingleReads(t *testing.T) {
	requireRoot(t)
	const capacity = 4096
	sizes := []int{0, 1, 2, lpmBatchSize - 1, lpmBatchSize, lpmBatchSize + 1, 5*lpmBatchSize - 3, capacity}
	rng := rand.New(rand.NewPCG(1, 2))
	for i, n4 := range sizes {
		n6 := sizes[len(sizes)-1-i]
		t.Run(fmt.Sprintf("ipv4_%d_ipv6_%d", n4, n6), func(t *testing.T) {
			m4, m6 := newLPMTestMap(t, 8, capacity), newLPMTestMap(t, 20, capacity)
			want := make(map[string]struct{}, n4+n6)
			for _, cidr := range randomRules(rng, n4, 32) {
				require.NoError(t, m4.Put(ipv4CIDRToKey(cidr), uint8(1)))
				want[cidr.String()] = struct{}{}
			}
			for _, cidr := range randomRules(rng, n6, 128) {
				require.NoError(t, m6.Put(ipv6CIDRToKey(cidr), uint8(1)))
				want[cidr.String()] = struct{}{}
			}
			reference := singleReadRules(t, m4, m6)
			require.Len(t, reference, n4+n6)
			for _, cidr := range reference {
				_, written := want[cidr]
				require.True(t, written, cidr)
			}

			calls := hookBatchLookup(t, nil)
			requireDumpedRules(t, m4, m6, reference, "batch")
			pages := *calls
			require.Equal(t, n4/lpmBatchSize+1+n6/lpmBatchSize+1, pages, "one syscall per page")

			for failAt := 1; failAt <= pages; failAt += 1 + pages/7 {
				hookBatchLookup(t, func(call int, _ any) (int, error, bool) {
					return 0, ebpf.ErrNotSupported, call == failAt
				})
				requireDumpedRules(t, m4, m6, reference, fmt.Sprintf("failure at batch %d", failAt))
			}
			hookBatchLookup(t, func(int, any) (int, error, bool) { return 0, ebpf.ErrNotSupported, true })
			requireDumpedRules(t, m4, m6, reference, "kernel without batch support")
		})
	}
}

func TestDumpRuleMapsReportsReadFailure(t *testing.T) {
	requireRoot(t)
	open := newLPMTestMap(t, 8, 1)
	for name, maps := range map[string][2]*ebpf.Map{
		"ipv4": {closedLPMMap(t, 8), newLPMTestMap(t, 20, 1)},
		"ipv6": {open, closedLPMMap(t, 20)},
	} {
		rules, err := dumpRuleMaps(maps[0], maps[1])
		require.Error(t, err, name)
		require.Nil(t, rules, name)
	}
}

func closedLPMMap(t *testing.T, keySize uint32) *ebpf.Map {
	t.Helper()
	m, err := newLPMTestMap(t, keySize, 1).Clone()
	require.NoError(t, err)
	require.NoError(t, m.Close())
	return m
}
