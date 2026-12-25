//go:build linux

package filter

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/stretchr/testify/require"
)

func pinnedTestCgroup(t *testing.T, pinDir string) string {
	t.Helper()
	cgroup, err := os.MkdirTemp("/sys/fs/cgroup", "netfence-deleted-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Remove(cgroup) })
	f, err := NewCgroupFilterWithOptions(cgroup, ModeBlockAll, DefaultCarveouts(), Options{PinDir: pinDir})
	require.NoError(t, err)
	require.NoError(t, f.Close())
	return cgroup
}

// waitForDetach waits until the kernel has released the deleted target.
func waitForDetach(t *testing.T, pinDir, name string) {
	t.Helper()
	l, err := link.LoadPinnedLink(filepath.Join(pinDir, name), nil)
	require.NoError(t, err)
	defer l.Close()
	require.Eventually(t, func() bool {
		info, err := l.Info()
		if err != nil {
			return false
		}
		if tcx := info.TCX(); tcx != nil {
			return tcx.Ifindex == 0
		}
		return info.Cgroup() != nil && info.Cgroup().CgroupId == 0
	}, 5*time.Second, 5*time.Millisecond)
}

func requirePinsRefused(t *testing.T, pinDir string, before []string) {
	t.Helper()
	state, err := InspectStalePins(pinDir)
	require.Error(t, err)
	require.NotEqual(t, PinnedSchemaDetached, state)
	require.Equal(t, before, pinDirectoryNames(t, pinDir))
}

func TestStalePinsOfDeletedCgroup(t *testing.T) {
	pinDir := filepath.Join(pinTestRoot(t), "att")
	cgroup := pinnedTestCgroup(t, pinDir)
	state, err := InspectStalePins(pinDir)
	require.NoError(t, err)
	require.Equal(t, PinnedSchemaCurrent, state)

	require.NoError(t, os.Remove(cgroup))
	waitForDetach(t, pinDir, pinLinkConnect4)
	state, err = InspectStalePins(pinDir)
	require.NoError(t, err)
	require.Equal(t, PinnedSchemaDetached, state)
	_, err = InspectPinnedSchema(pinDir)
	require.ErrorIs(t, err, ErrPinnedSchemaIncompatible)

	// A new cgroup at the path has no filter, so adoption must fail.
	require.NoError(t, os.Mkdir(cgroup, 0o755))
	before := pinDirectoryNames(t, pinDir)
	f, err := LoadPinnedCgroupFilter(cgroup, pinDir)
	require.Nil(t, f)
	require.ErrorIs(t, err, ErrPinnedSchemaIncompatible)
	require.False(t, errors.Is(err, ErrPinnedTargetMismatch) || errors.Is(err, ErrPinnedStateInvalid))
	require.Equal(t, before, pinDirectoryNames(t, pinDir))
	require.Zero(t, queryCgroupProgCount(t, cgroup, ebpf.AttachCGroupInet4Connect))
}

// Deleting the cgroup excuses only its missing ID. Every other fault still
// keeps the pins.
func TestStalePinsOfDeletedCgroupKeepOtherChecks(t *testing.T) {
	pin := func(dir, name string) string { return filepath.Join(dir, name) }
	for name, damage := range map[string]func(t *testing.T, pinDir string) (check func()){
		"one live link": func(t *testing.T, pinDir string) func() {
			other, err := os.MkdirTemp("/sys/fs/cgroup", "netfence-live-")
			require.NoError(t, err)
			t.Cleanup(func() { _ = os.Remove(other) })
			old, err := link.LoadPinnedLink(pin(pinDir, pinLinkConnect4), nil)
			require.NoError(t, err)
			defer old.Close()
			info, err := old.Info()
			require.NoError(t, err)
			program, err := ebpf.NewProgramFromID(info.Program)
			require.NoError(t, err)
			defer program.Close()
			live, err := link.AttachCgroup(link.CgroupOptions{Path: other, Attach: ebpf.AttachCGroupInet4Connect, Program: program})
			require.NoError(t, err)
			defer live.Close()
			require.NoError(t, os.Remove(pin(pinDir, pinLinkConnect4)))
			require.NoError(t, live.Pin(pin(pinDir, pinLinkConnect4)))
			return func() { require.Equal(t, 1, queryCgroupProgCount(t, other, ebpf.AttachCGroupInet4Connect)) }
		},
		"wrong attach type": func(t *testing.T, pinDir string) func() {
			swap := pin(filepath.Dir(pinDir), "swap")
			require.NoError(t, os.Rename(pin(pinDir, pinLinkConnect4), swap))
			require.NoError(t, os.Rename(pin(pinDir, pinLinkSendmsg4), pin(pinDir, pinLinkConnect4)))
			require.NoError(t, os.Rename(swap, pin(pinDir, pinLinkSendmsg4)))
			return func() {}
		},
		"wrong map": func(t *testing.T, pinDir string) func() {
			otherPins := pin(filepath.Dir(pinDir), "other")
			pinnedTestCgroup(t, otherPins)
			m, err := ebpf.LoadPinnedMap(pin(otherPins, pinPolicyMode), nil)
			require.NoError(t, err)
			defer m.Close()
			m, err = m.Clone()
			require.NoError(t, err)
			defer m.Close()
			require.NoError(t, os.Remove(pin(pinDir, pinPolicyMode)))
			require.NoError(t, m.Pin(pin(pinDir, pinPolicyMode)))
			return func() {}
		},
		"missing link": func(t *testing.T, pinDir string) func() {
			require.NoError(t, os.Remove(pin(pinDir, pinLinkSendmsg4)))
			return func() {}
		},
	} {
		t.Run(name, func(t *testing.T) {
			pinDir := pin(pinTestRoot(t), "att")
			cgroup := pinnedTestCgroup(t, pinDir)
			check := damage(t, pinDir)
			require.NoError(t, os.Remove(cgroup))
			waitForDetach(t, pinDir, pinLinkConnect6)
			requirePinsRefused(t, pinDir, pinDirectoryNames(t, pinDir))
			check()
		})
	}
}

// The kernel detaches the links some time after rmdir returns. Inspection must
// succeed at every moment.
func TestStalePinsWhileKernelReleasesCgroup(t *testing.T) {
	root := pinTestRoot(t)
	for i := range 25 {
		pinDir := filepath.Join(root, fmt.Sprintf("att%d", i))
		cgroup := pinnedTestCgroup(t, pinDir)
		require.NoError(t, os.Remove(cgroup))
		require.Eventually(t, func() bool {
			state, err := InspectStalePins(pinDir)
			require.NoError(t, err)
			return state == PinnedSchemaDetached
		}, 5*time.Second, time.Microsecond)
		require.NoError(t, os.RemoveAll(pinDir))
	}
}

func TestStalePinsOfDeletedInterface(t *testing.T) {
	root := pinTestRoot(t)
	for i, direction := range []TCDirection{DirectionEgress, DirectionIngress} {
		iface := fmt.Sprintf("nfdel%d-%d", os.Getpid()%10000, i)
		ip := func(args ...string) {
			t.Helper()
			out, err := exec.Command("ip", append([]string{"link"}, args...)...).CombinedOutput()
			require.NoError(t, err, "%s", out)
		}
		t.Cleanup(func() { _ = exec.Command("ip", "link", "del", iface).Run() })
		create := func(pinDir string) {
			t.Helper()
			f, err := NewTCFilterWithOptions(iface, ModeBlockAll, direction, DefaultCarveouts(), Options{PinDir: pinDir})
			require.NoError(t, err)
			require.NoError(t, f.Close())
		}
		ip("add", iface, "type", "dummy")
		pinDir, damaged := filepath.Join(root, fmt.Sprintf("att%d", i)), filepath.Join(root, fmt.Sprintf("damaged%d", i))
		create(pinDir)
		create(damaged)
		m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, pinPolicyMode), nil)
		require.NoError(t, err)
		clone, err := m.Clone()
		require.NoError(t, err)
		require.NoError(t, m.Close())
		require.NoError(t, os.Remove(filepath.Join(damaged, pinPolicyMode)))
		require.NoError(t, clone.Pin(filepath.Join(damaged, pinPolicyMode)))
		require.NoError(t, clone.Close())

		before := pinDirectoryNames(t, pinDir)
		requirePinsRefused(t, pinDir, before) // the interface is still there
		ip("del", iface)
		waitForDetach(t, pinDir, pinLinkTCX)
		state, err := InspectStalePins(pinDir)
		require.NoError(t, err)
		require.Equal(t, PinnedSchemaDetached, state)
		_, err = InspectPinnedSchema(pinDir)
		require.ErrorIs(t, err, ErrPinnedSchemaIncompatible)
		waitForDetach(t, damaged, pinLinkTCX)
		requirePinsRefused(t, damaged, pinDirectoryNames(t, damaged))

		// A new interface with the name has no filter, so adoption must fail.
		ip("add", iface, "type", "dummy")
		f, err := LoadPinnedTCFilter(iface, direction, pinDir)
		require.Nil(t, f)
		require.ErrorIs(t, err, ErrPinnedSchemaIncompatible)
		require.NotErrorIs(t, err, ErrPinnedTargetMismatch)
		require.Equal(t, before, pinDirectoryNames(t, pinDir))
	}
}
