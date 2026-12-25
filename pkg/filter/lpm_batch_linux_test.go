//go:build linux

package filter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

type batchLookupFunc = func(*ebpf.Map, *ebpf.MapBatchCursor, any, any, *ebpf.BatchOptions) (int, error)

// hookBatchLookup replaces the batch syscall for one test and counts its calls.
// A nil hook result forwards the call to the kernel.
func hookBatchLookup(t *testing.T, hook func(call int, keys any) (int, error, bool)) *int {
	t.Helper()
	calls := new(int)
	real := lpmBatchLookup
	t.Cleanup(func() { lpmBatchLookup = real })
	lpmBatchLookup = batchLookupFunc(func(m *ebpf.Map, cursor *ebpf.MapBatchCursor, keys, values any, opts *ebpf.BatchOptions) (int, error) {
		*calls++
		if hook != nil {
			if n, err, handled := hook(*calls, keys); handled {
				return n, err
			}
		}
		return real(m, cursor, keys, values, opts)
	})
	return calls
}

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("creating BPF maps requires root")
	}
}

func newLPMTestMap(t *testing.T, keySize, capacity uint32) *ebpf.Map {
	t.Helper()
	requireRoot(t)
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.LPMTrie, KeySize: keySize, ValueSize: 1, MaxEntries: capacity, Flags: unix.BPF_F_NO_PREALLOC})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	return m
}

func fillLPMTestMap(t *testing.T, m *ebpf.Map, n int) map[IPv4LPMKey]struct{} {
	t.Helper()
	want := make(map[IPv4LPMKey]struct{}, n)
	for i := range n {
		// Nested prefixes exercise intermediate trie nodes.
		key := IPv4LPMKey{Prefixlen: 32}
		if i%4 == 0 {
			key.Prefixlen = 24
			binary.BigEndian.PutUint32(key.Addr[:], 10<<24|uint32(i)<<8)
		} else {
			binary.BigEndian.PutUint32(key.Addr[:], 10<<24|uint32(i))
		}
		require.NoError(t, m.Put(key, uint8(1)))
		want[key] = struct{}{}
	}
	require.Len(t, want, n)
	return want
}

func requireLPMKeys(t *testing.T, m *ebpf.Map, want map[IPv4LPMKey]struct{}) {
	t.Helper()
	got, err := readLPMKeys(m, func(key IPv4LPMKey) IPv4LPMKey { return key })
	require.NoError(t, err)
	require.Len(t, got, len(want))
	for _, key := range got {
		require.Contains(t, want, key)
	}
}

func TestReadLPMKeysUsesOneBatchPerPage(t *testing.T) {
	for _, n := range []int{0, 1, lpmBatchSize - 1, lpmBatchSize, lpmBatchSize + 1, 3 * lpmBatchSize} {
		for _, spare := range []int{0, 5} {
			t.Run(fmt.Sprintf("entries_%d_spare_%d", n, spare), func(t *testing.T) {
				m := newLPMTestMap(t, 8, uint32(max(1, n+spare)))
				want := fillLPMTestMap(t, m, n)
				calls := hookBatchLookup(t, nil)
				requireLPMKeys(t, m, want)
				require.LessOrEqual(t, *calls, n/min(lpmBatchSize, max(1, n+spare))+1)
			})
		}
	}
}

func TestReadLPMKeysFallsBackToIteration(t *testing.T) {
	m := newLPMTestMap(t, 8, 3*lpmBatchSize)
	want := fillLPMTestMap(t, m, 3*lpmBatchSize-7)
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"unsupported", ebpf.ErrNotSupported},
		{"interrupted", unix.EINTR},
		{"no_space", unix.ENOSPC},
	} {
		for failAt := 1; failAt <= 3; failAt++ {
			t.Run(fmt.Sprintf("%s_at_page_%d", tc.name, failAt), func(t *testing.T) {
				calls := hookBatchLookup(t, func(call int, _ any) (int, error, bool) {
					return 0, fmt.Errorf("map batch lookup: %w", tc.err), call == failAt
				})
				requireLPMKeys(t, m, want)
				require.Equal(t, failAt, *calls, "a failed batch must not be retried")
			})
		}
	}
	t.Run("stalled", func(t *testing.T) {
		hookBatchLookup(t, func(int, any) (int, error, bool) { return 0, nil, true })
		requireLPMKeys(t, m, want)
	})
	t.Run("endless", func(t *testing.T) {
		hookBatchLookup(t, func(_ int, keys any) (int, error, bool) { return len(keys.([]IPv4LPMKey)), nil, true })
		requireLPMKeys(t, m, want)
	})
}

func TestReadLPMKeysReportsIterationFailure(t *testing.T) {
	requireRoot(t)
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.LPMTrie, KeySize: 8, ValueSize: 1, MaxEntries: 1, Flags: unix.BPF_F_NO_PREALLOC})
	require.NoError(t, err)
	require.NoError(t, m.Close())
	_, err = readLPMKeys(m, func(key IPv4LPMKey) IPv4LPMKey { return key })
	require.Error(t, err)
}

func newKernelProtectedBackend(t *testing.T, capacity uint32) protectedRuleBackend {
	t.Helper()
	requireRoot(t)
	mode, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 1, MaxEntries: 1})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, mode.Close()) })
	return bpfProtectedRuleBackend{
		allowedIPv4: newLPMTestMap(t, 8, capacity),
		allowedIPv6: newLPMTestMap(t, 20, capacity),
		deniedIPv4:  newLPMTestMap(t, 8, capacity),
		deniedIPv6:  newLPMTestMap(t, 20, capacity),
		policyMode:  mode,
	}
}

// The iterated run proves the same transactions and rollbacks on a kernel
// without LPM batch lookups.
func TestKernelProtectedReplaceSurvivesEachBackendFault(t *testing.T) {
	t.Run("batched", func(t *testing.T) {
		proveProtectedFaults(t, newKernelProtectedBackend, appliedProtectedPolicy)
	})
	t.Run("iterated", func(t *testing.T) {
		hookBatchLookup(t, func(int, any) (int, error, bool) { return 0, ebpf.ErrNotSupported, true })
		proveProtectedFaults(t, newKernelProtectedBackend, appliedProtectedPolicy)
	})
}

// A rule set larger than one page fails part-way through its writes and must
// return to the exact preimage.
func TestKernelProtectedRollbackSpansBatchPages(t *testing.T) {
	const n = 2*lpmBatchSize + 11
	cidrs := func(second byte) (out []*net.IPNet) {
		for i := range n {
			out = append(out, &net.IPNet{IP: net.IPv4(10, second, byte(i>>8), byte(i)).To4(), Mask: net.CIDRMask(32, 32)})
		}
		return
	}
	b := newKernelProtectedBackend(t, n)
	oldRules, newRules := cidrs(1), cidrs(2)
	require.NoError(t, replaceProtectedRules(b, oldRules, nil, ModeAllowlist))
	before, _ := protectedBackendState(t, b)
	const preflight = 9 // four key listings, four capacities, one mode read
	for _, at := range []int{preflight + 1, preflight + n/2, preflight + n, preflight + n + 1, preflight + 2*n} {
		fb := &faultBackend{protectedRuleBackend: b, fail: map[int]bool{at: true}}
		err := replaceProtectedRules(fb, newRules, nil, ModeAllowlist)
		require.ErrorIs(t, err, unix.EIO)
		require.False(t, errors.Is(err, ErrProtectedRuleRollback), "call %d: %v", at, err)
		after, mode := protectedBackendState(t, b)
		require.Equal(t, before, after, "call %d", at)
		require.Equal(t, ModeBlockAll, mode)
		require.NoError(t, replaceProtectedRules(b, oldRules, nil, ModeAllowlist))
	}
	require.NoError(t, replaceProtectedRules(b, newRules, nil, ModeAllowlist))
}
