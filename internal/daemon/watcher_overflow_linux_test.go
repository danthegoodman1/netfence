package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// newCgroupTestWatcher keeps the real inotify reader and replaces netlink.
func newCgroupTestWatcher(t testing.TB, onRemoved func(watchToken)) *TargetWatcher {
	t.Helper()
	w := NewTargetWatcher(zerolog.Nop(), onRemoved)
	w.subscribeLinks = newFakeLinkSubscriber().subscribe
	w.listLinks = func() ([]netlink.Link, error) { return nil, nil }
	w.findCgroup = findCgroupAtPath(func(path string) (uint64, error) { return w.cgroupIdentity(path) })
	return w
}

func currentCgroupWatch(w *TargetWatcher, path string) (watchToken, bool) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	token, ok := w.cgroups[path]
	return token, ok
}

// identities answers identity lookups, so a cgroup can vanish or change
// without an inotify event.
type identities struct {
	mu      sync.Mutex
	id      map[string]uint64
	err     map[string]error
	lookups int
	onCheck func(path string)
}

func (i *identities) lookup(path string) (uint64, error) {
	i.mu.Lock()
	hook := i.onCheck
	i.mu.Unlock()
	if hook != nil {
		hook(path)
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.lookups++
	return i.id[path], i.err[path]
}

func (i *identities) count() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.lookups
}

func TestWatcherOverflowDispatchesOnlyProvenRemovals(t *testing.T) {
	removed := make(chan watchToken, 16)
	w := newCgroupTestWatcher(t, func(token watchToken) { removed <- token })
	ids := &identities{id: map[string]uint64{}, err: map[string]error{}}
	w.cgroupIdentity = ids.lookup
	// The kernel still knows the cgroup of "moved", whatever its path says.
	const moved = 6
	atPath := w.findCgroup
	w.findCgroup = func(id uint64, near string) (string, error) {
		if id == moved {
			return "/elsewhere", nil
		}
		return atPath(id, near)
	}
	var logs logBuffer
	w.logger = zerolog.New(&logs)
	require.NoError(t, w.Start())
	t.Cleanup(w.Stop)

	parent := t.TempDir()
	tokens := map[string]watchToken{}
	for n, name := range []string{"live", "gone", "also-gone", "replaced", "unreadable", "moved", "also-unreadable"} {
		path := filepath.Join(parent, name)
		ids.id[path] = uint64(n + 1)
		token, err := w.WatchCgroup(path, uint64(n+1))
		require.NoError(t, err)
		tokens[name] = token
	}
	ids.mu.Lock()
	ids.err[tokens["gone"].target] = fmt.Errorf("lookup: %w", unix.ENOENT)
	ids.err[tokens["also-gone"].target] = fmt.Errorf("lookup: %w", unix.ENOENT)
	ids.id[tokens["replaced"].target] = 100
	for _, name := range []string{"unreadable", "also-unreadable"} {
		ids.err[tokens[name].target] = fmt.Errorf("lookup: %w", unix.EACCES)
	}
	ids.err[tokens["moved"].target] = fmt.Errorf("lookup: %w", unix.ENOENT)
	ids.mu.Unlock()

	// Only an overflow means that events are missing.
	before := ids.count()
	w.cgWatcher.Errors <- errors.New("another watcher error")
	w.cgWatcher.Errors <- errors.New("another watcher error")
	assert.Equal(t, before, ids.count(), "no scan without an overflow")
	w.cgWatcher.Errors <- fsnotify.ErrEventOverflow
	got := map[watchToken]bool{}
	for range 3 {
		select {
		case token := <-removed:
			got[token] = true
		case <-time.After(3 * time.Second):
			t.Fatalf("missed a lost removal; dispatched %v", got)
		}
	}
	assert.Equal(t, map[watchToken]bool{tokens["gone"]: true, tokens["also-gone"]: true, tokens["replaced"]: true}, got)

	// A second overflow is handled after the first scan ends, and finds nothing.
	w.cgWatcher.Errors <- fsnotify.ErrEventOverflow
	w.cgWatcher.Errors <- errors.New("another watcher error")
	select {
	case token := <-removed:
		t.Fatalf("dispatched %+v again or without proof", token)
	case <-time.After(100 * time.Millisecond):
	}
	assert.Equal(t, 2, strings.Count(logs.String(), "could not confirm every cgroup"), "each scan reports the cgroups that it kept")
	assert.Contains(t, logs.String(), `"failures":3`)
	for _, name := range []string{"live", "unreadable", "also-unreadable", "moved"} {
		token, watched := currentCgroupWatch(w, tokens[name].target)
		assert.True(t, watched, name)
		assert.Equal(t, tokens[name], token)
	}
}

// A cgroup can be detached and attached again while the scan looks at it. The
// scan then holds the old registration and must leave the new one alone.
func TestWatcherOverflowKeepsRegistrationMadeDuringScan(t *testing.T) {
	removed := make(chan watchToken, 4)
	w := newCgroupTestWatcher(t, func(token watchToken) { removed <- token })
	path := filepath.Join(t.TempDir(), "cgroup")
	ids := &identities{id: map[string]uint64{path: 1}, err: map[string]error{}}
	w.cgroupIdentity = ids.lookup
	require.NoError(t, w.Start())
	t.Cleanup(w.Stop)
	old, err := w.WatchCgroup(path, 1)
	require.NoError(t, err)

	var current watchToken
	rewatched := make(chan error, 1)
	ids.mu.Lock()
	ids.onCheck = func(string) {
		ids.mu.Lock()
		ids.onCheck = nil
		ids.id[path] = 2
		ids.mu.Unlock()
		w.UnwatchCgroup(old)
		var err error
		current, err = w.WatchCgroup(path, 2)
		rewatched <- err
	}
	ids.mu.Unlock()
	w.cgWatcher.Errors <- fsnotify.ErrEventOverflow
	select {
	case err := <-rewatched:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("the overflow did not start a scan")
	}
	w.cgWatcher.Errors <- errors.New("the scan has ended")

	token, watched := currentCgroupWatch(w, path)
	assert.True(t, watched)
	assert.Equal(t, current, token)
	select {
	case token := <-removed:
		t.Fatalf("removed %+v", token)
	case <-time.After(100 * time.Millisecond):
	}
}

// loseEvents ends the parent's kernel watch behind the watcher's back, so the
// events that follow are lost.
func loseEvents(t *testing.T, w *TargetWatcher, parent string) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	require.NoError(t, w.cgWatcher.Remove(parent))
}

func TestWatcherOverflowRecoversLostRemoval(t *testing.T) {
	removed := make(chan string, 8)
	w := newCgroupTestWatcher(t, func(token watchToken) { removed <- token.target })
	parent := t.TempDir()
	path := func(name string) string { return filepath.Join(parent, name) }
	require.NoError(t, w.Start())
	t.Cleanup(w.Stop)
	for _, name := range []string{"lost", "live"} {
		require.NoError(t, os.Mkdir(path(name), 0o755))
		watchTestCgroup(t, w, path(name))
	}

	loseEvents(t, w, parent)
	require.NoError(t, os.Remove(path("lost")))
	w.cgWatcher.Errors <- fsnotify.ErrEventOverflow
	expectRemoved(t, removed, path("lost"))

	_, watched := currentCgroupWatch(w, path("live"))
	assert.True(t, watched)
	require.NoError(t, os.Remove(path("live")))
	expectRemoved(t, removed, path("live"))
}

// The parent is recreated and a new child is attached while events are being
// lost. The old kernel watch is gone, so the scan must watch the new parent.
func TestWatcherOverflowWatchesRecreatedParents(t *testing.T) {
	removed := make(chan string, 8)
	w := newCgroupTestWatcher(t, func(token watchToken) { removed <- token.target })
	root := t.TempDir()
	parents := []string{filepath.Join(root, "a"), filepath.Join(root, "b"), filepath.Join(root, "c")}
	require.NoError(t, w.Start())
	t.Cleanup(w.Stop)
	for _, parent := range parents {
		lost, next := filepath.Join(parent, "lost"), filepath.Join(parent, "new")
		require.NoError(t, os.MkdirAll(lost, 0o755))
		watchTestCgroup(t, w, lost)
		loseEvents(t, w, parent)
		require.NoError(t, os.RemoveAll(parent))
		require.NoError(t, os.MkdirAll(next, 0o755))
		watchTestCgroup(t, w, next)
	}
	w.cgWatcher.Errors <- fsnotify.ErrEventOverflow
	var got, want []string
	for _, parent := range parents {
		want = append(want, filepath.Join(parent, "lost"))
		select {
		case path := <-removed:
			got = append(got, path)
		case <-time.After(3 * time.Second):
			t.Fatalf("missed a lost removal; dispatched %v", got)
		}
	}
	assert.ElementsMatch(t, want, got)

	for _, parent := range parents {
		next := filepath.Join(parent, "new")
		_, watched := currentCgroupWatch(w, next)
		assert.True(t, watched)
		require.NoError(t, os.Remove(next))
		expectRemoved(t, removed, next)
	}
}

// The scan must watch the parents before it checks the cgroups. In the other
// order, a cgroup removed in between is never reported.
func TestWatcherOverflowWatchesParentsBeforeChecks(t *testing.T) {
	w := newCgroupTestWatcher(t, func(token watchToken) { t.Errorf("removed %+v", token) })
	parent := t.TempDir()
	path := filepath.Join(parent, "cgroup")
	ids := &identities{id: map[string]uint64{path: 1}, err: map[string]error{}}
	w.cgroupIdentity = ids.lookup
	require.NoError(t, w.Start())
	t.Cleanup(w.Stop)
	_, err := w.WatchCgroup(path, 1)
	require.NoError(t, err)

	loseEvents(t, w, parent)
	watched := make(chan []string, 1)
	ids.mu.Lock()
	ids.onCheck = func(string) { watched <- w.cgWatcher.WatchList() }
	ids.mu.Unlock()
	w.cgWatcher.Errors <- fsnotify.ErrEventOverflow
	select {
	case dirs := <-watched:
		assert.Equal(t, []string{parent}, dirs)
	case <-time.After(3 * time.Second):
		t.Fatal("the overflow did not start a scan")
	}
}

// Stop can run between the overflow report and the scan.
func TestWatcherOverflowScanAfterStop(t *testing.T) {
	w := newCgroupTestWatcher(t, func(token watchToken) { t.Errorf("removed %+v", token) })
	path := filepath.Join(t.TempDir(), "cgroup")
	require.NoError(t, os.Mkdir(path, 0o755))
	require.NoError(t, w.Start())
	watchTestCgroup(t, w, path)
	w.Stop()
	w.reconcileCgroups()
}

// The scan runs on the event loop, so its cost is how long an overflow delays
// the next event.
func BenchmarkWatcherOverflowReconcile(b *testing.B) {
	if os.Geteuid() != 0 {
		b.Skip("benchmark requires root")
	}
	for _, c := range []struct{ cgroups, parents int }{{100, 1}, {1000, 1}, {5000, 1}, {5000, 5000}} {
		b.Run(fmt.Sprintf("cgroups=%d/parents=%d", c.cgroups, c.parents), func(b *testing.B) {
			parent, err := os.MkdirTemp("/sys/fs/cgroup", "netfence-overflow-bench-*")
			if err != nil {
				b.Skipf("creating benchmark cgroup: %v", err)
			}
			b.Cleanup(func() { assert.NoError(b, os.Remove(parent)) })
			w := newCgroupTestWatcher(b, func(token watchToken) { b.Errorf("removed live cgroup %s", token.target) })
			b.Cleanup(w.Stop)
			mkdir := func(path string) string {
				require.NoError(b, os.Mkdir(path, 0o755))
				b.Cleanup(func() { assert.NoError(b, os.Remove(path)) })
				return path
			}
			dirs := make([]string, c.parents)
			for i := range dirs {
				dirs[i] = mkdir(filepath.Join(parent, strconv.Itoa(i)))
			}
			for i := range c.cgroups {
				path := mkdir(filepath.Join(dirs[i%c.parents], "cgroup"+strconv.Itoa(i)))
				identity, err := w.cgroupIdentity(path)
				require.NoError(b, err)
				_, err = w.WatchCgroup(path, identity)
				require.NoError(b, err)
			}
			b.ResetTimer()
			for range b.N {
				w.reconcileCgroups()
			}
		})
	}
}
