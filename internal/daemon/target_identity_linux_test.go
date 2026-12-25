//go:build linux

package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/danthegoodman1/netfence/pkg/filter"
)

// Absence authorizes stale cleanup, so an invalid name must abort instead.
func TestInterfaceIdentityAbsence(t *testing.T) {
	for name, absent := range map[string]bool{
		"nfmissing0":             true,
		"longer-than-15-letters": true,
		"":                       false,
	} {
		_, err := currentInterfaceIdentity(name)
		require.Error(t, err, "name %q", name)
		require.Equal(t, absent, isExplicitTargetNotFound(err), "name %q: %v", name, err)
	}
	_, err := currentInterfaceIdentity("lo")
	require.NoError(t, err)
}

// Allocations count the links that identity checks, attach and adoption decode.
func TestTCWorkIndependentOfHostLinks(t *testing.T) {
	// The thread and its namespace end with the test goroutine.
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("creating a network namespace requires CAP_SYS_ADMIN: %v", err)
	}
	addLinks := func(prefix string, n int) {
		for i := range n {
			require.NoError(t, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: fmt.Sprintf("%s%d", prefix, i)}}))
		}
	}
	addLinks("nftarget", 1)

	pinRoot, err := os.MkdirTemp("/sys/fs/bpf", "netfence-links-")
	if err != nil {
		t.Skipf("creating a pin root requires bpffs: %v", err)
	}
	defer os.RemoveAll(pinRoot)
	pinDir := filepath.Join(pinRoot, "attachment")
	operations := map[string]func(){
		"identity": func() {
			_, err := currentInterfaceIdentity("nftarget0")
			require.NoError(t, err)
		},
		"create": func() {
			f, err := filter.NewTCFilter("nftarget0", filter.ModeDisabled, filter.DirectionIngress, filter.DefaultCarveouts())
			require.NoError(t, err)
			require.NoError(t, f.Detach())
		},
		"adopt": func() {
			f, err := filter.LoadPinnedTCFilter("nftarget0", filter.DirectionIngress, pinDir)
			require.NoError(t, err)
			require.NoError(t, f.Close())
		},
	}
	pinned, err := filter.NewTCFilterWithOptions("nftarget0", filter.ModeDisabled, filter.DirectionIngress, filter.DefaultCarveouts(), filter.Options{PinDir: pinDir})
	require.NoError(t, err)
	require.NoError(t, pinned.Close())

	few := make(map[string]float64)
	for name, run := range operations {
		few[name] = testing.AllocsPerRun(3, run)
	}
	const extra = 400
	addLinks("nfextra", extra)
	for name, run := range operations {
		many := testing.AllocsPerRun(3, run)
		t.Logf("%s: %v allocations, %v with %d more links", name, few[name], many, extra)
		if many > few[name]+extra {
			t.Errorf("%s allocations grew from %v to %v after adding %d links", name, few[name], many, extra)
		}
	}
}
