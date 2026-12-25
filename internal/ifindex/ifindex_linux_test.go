//go:build linux

package ifindex

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// enterPrivateNetns moves the test onto its own thread and network namespace.
// The thread stays locked, so both end with the test goroutine.
func enterPrivateNetns(t testing.TB) {
	t.Helper()
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("creating a network namespace requires CAP_SYS_ADMIN: %v", err)
	}
}

func addDummies(t testing.TB, prefix string, n int) {
	t.Helper()
	for i := range n {
		link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: fmt.Sprintf("%s%d", prefix, i)}}
		if err := netlink.LinkAdd(link); err != nil {
			t.Fatalf("adding %s: %v", link.Name, err)
		}
	}
}

// requireSameAsNet compares ByName and its RTM_GETLINK path with the standard
// library.
func requireSameAsNet(t *testing.T, name string) {
	t.Helper()
	want, wantErr := net.InterfaceByName(name)
	got, err := ByName(name)
	requested, requestErr := lookup(name, noMatch, requestLink)
	if wantErr != nil {
		require.EqualError(t, err, wantErr.Error(), "name %q", name)
		require.IsType(t, wantErr, err)
		require.ErrorIs(t, err, requestErr)
		require.Zero(t, got)
		return
	}
	require.NoError(t, err, "name %q", name)
	require.NoError(t, requestErr, "name %q", name)
	require.Equal(t, want.Index, got, "name %q", name)
	require.Equal(t, want.Index, requested, "name %q", name)
}

func noMatch(string) (int, bool) { return 0, false }

func TestByNameMatchesNetInterfaceByName(t *testing.T) {
	for _, name := range []string{
		"lo",
		"",
		"nfmissing0",
		"exactly15chars0",
		"exactly16chars00",
		strings.Repeat("x", 4096),
		"lo\x00suffix",
		"\x00lo",
		"LO",
		"l%d",
		"a/b c",
	} {
		requireSameAsNet(t, name)
	}
}

func TestByNameRejectsAlternativeNames(t *testing.T) {
	enterPrivateNetns(t)
	addDummies(t, "nfalt", 1)
	link, err := netlink.LinkByName("nfalt0")
	require.NoError(t, err)
	const short, long = "nfaltshort", "nf-alternative-name-over-15"
	require.NoError(t, netlink.LinkAddAltName(link, short))
	require.NoError(t, netlink.LinkAddAltName(link, long))

	for _, name := range []string{"nfalt0", short, long} {
		requireSameAsNet(t, name)
	}
	_, err = ByName(short)
	require.ErrorIs(t, err, errNotFound)

	require.NoError(t, netlink.LinkSetName(link, "nfrenamed0"))
	requireSameAsNet(t, "nfalt0")
	requireSameAsNet(t, "nfrenamed0")
}

func TestByNameUsesCallingThreadNamespace(t *testing.T) {
	enterPrivateNetns(t)
	const name = "nfthread0"
	addDummies(t, "nfthread", 1)
	_, err := ByName(name)
	require.NoError(t, err)

	other := make(chan error)
	go func() {
		_, err := ByName(name)
		other <- err
	}()
	require.ErrorIs(t, <-other, errNotFound)
	_, err = ByName(name)
	require.NoError(t, err)
}

// Allocations count the links that a lookup decodes.
func TestByNameWorkIndependentOfLinkCount(t *testing.T) {
	enterPrivateNetns(t)
	measure := func() float64 {
		return testing.AllocsPerRun(20, func() {
			if _, err := ByName("nffew0"); err != nil {
				t.Fatal(err)
			}
			if _, err := ByName("nfmissing0"); !errors.Is(err, errNotFound) {
				t.Fatal(err)
			}
		})
	}
	addDummies(t, "nffew", 1)
	few := measure()
	addDummies(t, "nfmany", 200)
	many := measure()
	if many > few+10 {
		t.Fatalf("lookup allocations grew from %v to %v after adding 200 links", few, many)
	}
}

// RTM_GETLINK waits for RTNL, which TCX attaches hold across an RCU grace
// period. A present interface must resolve without it.
func TestLookupResolvesPresentInterfaceWithoutNetlink(t *testing.T) {
	want, err := net.InterfaceByName("lo")
	require.NoError(t, err)
	got, err := lookup("lo", matchPrimaryName, unexpectedRequest)
	require.NoError(t, err)
	require.Equal(t, want.Index, got)
}

// Every netlink request takes the library's next sequence number, so the number
// counts the RTM_GETLINK requests that ByName sends.
func TestByNameRequestsLinkOnlyWhenMatchFails(t *testing.T) {
	requests := func(name string) uint32 {
		before := nl.NewNetlinkRequest(unix.RTM_GETLINK, 0).Seq
		_, _ = ByName(name)
		return nl.NewNetlinkRequest(unix.RTM_GETLINK, 0).Seq - before - 1
	}
	_, err := ByName("lo")
	require.NoError(t, err)
	require.Zero(t, requests("lo"), "a present interface")
	require.Equal(t, uint32(1), requests("nfmissing0"), "a missing interface")
}

func unexpectedRequest(string) ([][]byte, error) {
	return nil, errors.New("unexpected RTM_GETLINK")
}

func TestLookupReportsAbsenceOnlyWhenProven(t *testing.T) {
	const absent = "no such network interface"
	reply := func(index int32, name string) []byte {
		msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
		msg.Index = index
		return append(msg.Serialize(), nl.NewRtAttr(unix.IFLA_IFNAME, nl.ZeroTerminated(name)).Serialize()...)
	}
	answer := func(msgs [][]byte, err error) func(string) ([][]byte, error) {
		return func(string) ([][]byte, error) { return msgs, err }
	}

	index, err := lookup("eth0", noMatch, answer([][]byte{reply(7, "eth0")}, nil))
	require.NoError(t, err)
	require.Equal(t, 7, index)

	_, err = lookup("eth0", noMatch, answer(nil, unix.ENODEV))
	require.EqualError(t, err, absent)
	_, err = lookup("eth0", noMatch, answer([][]byte{reply(7, "wan")}, nil))
	require.EqualError(t, err, absent)

	for _, cause := range []error{
		unix.EPERM, unix.EACCES, unix.EBUSY, unix.ENOBUFS, unix.ENOMEM, unix.EMFILE,
		unix.EINTR, unix.EAGAIN, unix.EINVAL, unix.EMSGSIZE, nl.ErrDumpInterrupted,
	} {
		_, err := lookup("eth0", noMatch, answer(nil, cause))
		require.ErrorIs(t, err, cause)
		require.NotErrorIs(t, err, os.ErrNotExist)
		require.NotContains(t, err.Error(), absent)
	}

	unnamed := reply(7, "eth0")[:unix.SizeofIfInfomsg]
	corrupt := append(append([]byte{}, unnamed...), 0xff, 0xff, 3, 0)
	for _, msgs := range [][][]byte{
		nil, {}, {nil}, {unnamed[:4]}, {unnamed}, {corrupt}, {reply(7, "eth0"), reply(8, "eth0")},
	} {
		_, err := lookup("eth0", noMatch, answer(msgs, nil))
		require.Error(t, err)
		require.NotContains(t, err.Error(), absent)
	}

	_, err = lookup("", noMatch, unexpectedRequest)
	require.ErrorIs(t, err, errInvalidName)
	_, err = lookup("exactly16chars00", noMatch, unexpectedRequest)
	require.ErrorIs(t, err, errNotFound)
}

func TestByNameConcurrentCallsReleaseDescriptors(t *testing.T) {
	descriptors := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		require.NoError(t, err)
		return len(entries)
	}
	_, err := ByName("lo")
	require.NoError(t, err)
	before := descriptors()

	want, err := net.InterfaceByName("lo")
	require.NoError(t, err)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			for range 50 {
				if got, err := ByName("lo"); err != nil || got != want.Index {
					t.Errorf("lo resolved to %d, %v", got, err)
				}
				if _, err := ByName("nfmissing0"); !errors.Is(err, errNotFound) {
					t.Errorf("missing interface: %v", err)
				}
			}
		})
	}
	wg.Wait()
	require.LessOrEqual(t, descriptors(), before)
}
