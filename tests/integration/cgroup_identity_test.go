//go:build linux

package integration

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/danthegoodman1/netfence/internal/store"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// identityEnv has two cgroups, and path, which leads to the first one.
type identityEnv struct {
	t             *testing.T
	dir, pins     string
	first, second string
	path, port    string
	start         func() *daemonProc
}

func newIdentityEnv(t *testing.T, bin string) *identityEnv {
	t.Helper()
	parent, err := os.MkdirTemp("/sys/fs/cgroup", "netfence-identity-")
	require.NoError(t, err)
	pins, err := os.MkdirTemp("/sys/fs/bpf", "netfence-identity-")
	require.NoError(t, err)
	e := &identityEnv{t: t, dir: t.TempDir(), pins: pins, first: filepath.Join(parent, "first"), second: filepath.Join(parent, "second")}
	t.Cleanup(func() {
		_ = os.RemoveAll(pins)
		_ = os.Remove(e.first)
		_ = os.Remove(e.second)
		_ = os.Remove(parent)
	})
	require.NoError(t, os.Mkdir(e.first, 0o755))
	require.NoError(t, os.Mkdir(e.second, 0o755))
	e.path = filepath.Join(e.dir, "path")
	require.NoError(t, os.Symlink(e.first, e.path))
	port, closeTCP := listenTCP(t, vethAllowedIP)
	t.Cleanup(closeTCP)
	e.port = port
	socket := filepath.Join(e.dir, "s")
	cfg := writeDaemonConfig(t, e.dir, daemonConfig{socket: socket, dataDir: e.dir, pinRoot: pins, portMin: 23570, portMax: 23578})
	e.start = func() *daemonProc { return startDaemon(t, bin, cfg, socket, filepath.Join(e.dir, "log")) }
	return e
}

func (e *identityEnv) attach(d *daemonProc, path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := d.client.Attach(ctx, &apiv1.AttachRequest{Target: &apiv1.AttachRequest_CgroupPath{CgroupPath: path}})
	if err != nil {
		return "", err
	}
	_, err = d.client.ApplyCommand(ctx, &apiv1.ControlCommand{Id: res.Id, Command: &apiv1.ControlCommand_SetMode{SetMode: &apiv1.SetMode{Mode: apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL}}})
	return res.Id, err
}

// pointPath makes path lead to cgroup, or removes it if cgroup is empty.
func (e *identityEnv) pointPath(cgroup string) {
	e.t.Helper()
	if cgroup == "" {
		require.NoError(e.t, os.Remove(e.path))
		return
	}
	next := e.path + ".next"
	require.NoError(e.t, os.Symlink(cgroup, next))
	require.NoError(e.t, os.Rename(next, e.path))
}

func (e *identityEnv) targets(d *daemonProc) map[string]string {
	e.t.Helper()
	list, err := d.client.List(context.Background(), &apiv1.ListRequest{})
	require.NoError(e.t, err)
	targets := map[string]string{}
	for _, a := range list.Attachments {
		targets[a.Id] = a.Target
	}
	return targets
}

// requireFiltered checks that the daemon reports cgroup by its real path, that
// cgroup is blocked, and that the other cgroup is open if it exists.
func (e *identityEnv) requireFiltered(d *daemonProc, id, cgroup string) {
	e.t.Helper()
	require.Equal(e.t, map[string]string{id: cgroup}, e.targets(d))
	require.Equal(e.t, 1, connect4ProgCount(e.t, cgroup))
	require.False(e.t, runInCgroup(cgroup, vethAllowedIP+" "+e.port), "the attached cgroup must be blocked")
	other := e.first
	if cgroup == e.first {
		other = e.second
	}
	if _, err := os.Stat(other); err == nil {
		require.True(e.t, runInCgroup(other, vethAllowedIP+" "+e.port), "the other cgroup must be open")
	}
}

func (e *identityEnv) removeFirst() {
	e.t.Helper()
	require.NoError(e.t, os.Remove(e.first))
}

// holdOpenSocket keeps the cgroup's links attached after its removal.
func (e *identityEnv) holdOpenSocket(cgroup string) (release func()) {
	e.t.Helper()
	self, err := os.ReadFile("/proc/self/cgroup")
	require.NoError(e.t, err)
	home := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(strings.TrimSpace(string(self)), "0::"), "cgroup.procs")
	pid := []byte(strconv.Itoa(os.Getpid()))
	require.NoError(e.t, os.WriteFile(filepath.Join(cgroup, "cgroup.procs"), pid, 0))
	fd, socketErr := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	require.NoError(e.t, os.WriteFile(home, pid, 0))
	require.NoError(e.t, socketErr)
	return func() { _ = unix.Close(fd) }
}

func TestAttachmentKeepsItsCgroupWhileRunning(t *testing.T) {
	requireBpffs(t)
	bin := buildDaemonBinary(t)
	defer setupVethNetns(t)()
	for _, openSocket := range []bool{false, true} {
		t.Run(fmt.Sprintf("open_socket_%t", openSocket), func(t *testing.T) {
			e := newIdentityEnv(t, bin)
			d := e.start()
			defer func() { d.term(t) }()
			id, err := e.attach(d, e.path)
			require.NoError(t, err)
			e.requireFiltered(d, id, e.first)
			for _, path := range []string{e.path, e.first, e.first + "/"} {
				_, err = e.attach(d, path)
				require.ErrorContains(t, err, "already attached")
			}

			e.pointPath(e.second)
			time.Sleep(200 * time.Millisecond)
			e.requireFiltered(d, id, e.first)
			e.pointPath("")
			time.Sleep(200 * time.Millisecond)
			e.requireFiltered(d, id, e.first)
			_, err = e.attach(d, e.first)
			require.ErrorContains(t, err, "already attached")

			if openSocket {
				defer e.holdOpenSocket(e.first)()
			}
			removed := time.Now()
			require.NoError(t, os.Remove(e.first))
			require.True(t, waitForCondition(5*time.Second, func() bool { return len(e.targets(d)) == 0 }), "the removal must be noticed")
			t.Logf("cleaned up %v after the removal", time.Since(removed))
			require.NoDirExists(t, filepath.Join(e.pins, id))
		})
	}
}

// The saved row can hold a path that leads elsewhere by now. The attachment
// stays with its cgroup while that exists. Once it is gone, the cgroup at the
// saved path gets the filter.
func TestAttachmentKeepsItsCgroupAcrossRestart(t *testing.T) {
	requireBpffs(t)
	bin := buildDaemonBinary(t)
	defer setupVethNetns(t)()
	first := func(e *identityEnv) string { return e.first }
	second := func(e *identityEnv) string { return e.second }
	removed := func(*identityEnv) string { return "" }
	for _, tc := range []struct {
		name   string
		change func(e *identityEnv)
		want   func(e *identityEnv) string // the filtered cgroup
		real   bool                        // keep the real path in the row
	}{
		{"path unchanged", func(*identityEnv) {}, first, false},
		{"path missing", func(e *identityEnv) { e.pointPath("") }, first, false},
		{"path leads elsewhere", func(e *identityEnv) { e.pointPath(e.second) }, first, false},
		{"cgroup deleted", (*identityEnv).removeFirst, removed, false},
		{"cgroup deleted with an open socket", func(e *identityEnv) {
			e.t.Cleanup(e.holdOpenSocket(e.first))
			e.removeFirst()
		}, removed, false},
		{"cgroup deleted and created again", func(e *identityEnv) {
			e.removeFirst()
			require.NoError(e.t, os.Mkdir(e.first, 0o755))
		}, first, false},
		{"cgroup deleted and path leads elsewhere", func(e *identityEnv) {
			e.removeFirst()
			e.pointPath(e.second)
		}, second, false},
		{"cgroup deleted with an open socket and path leads elsewhere", func(e *identityEnv) {
			e.t.Cleanup(e.holdOpenSocket(e.first))
			e.removeFirst()
			e.pointPath(e.second)
		}, second, false},
		{"real path saved, cgroup deleted and path leads elsewhere", func(e *identityEnv) {
			e.removeFirst()
			e.pointPath(e.second)
		}, removed, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newIdentityEnv(t, bin)
			d := e.start()
			id, err := e.attach(d, e.path)
			require.NoError(t, err)
			d.term(t)

			withStore := func(use func(db *store.Store)) {
				db, err := store.New(filepath.Join(e.dir, "netfence.db"))
				require.NoError(t, err)
				defer func() { require.NoError(t, db.Close()) }()
				use(db)
			}
			requireRow := func(db *store.Store, target string) *store.Attachment {
				row, err := db.GetAttachment(id)
				require.NoError(t, err)
				require.Equal(t, target, row.Target, "the row must hold the real path")
				return row
			}
			// Older versions saved the path as given.
			withStore(func(db *store.Store) {
				row := requireRow(db, e.first)
				if !tc.real {
					row.Target = e.path
					require.NoError(t, db.SaveAttachment(row))
				}
			})

			tc.change(e)
			want := tc.want(e)
			for range 2 {
				d = e.start()
				if want == "" {
					require.Empty(t, e.targets(d))
					require.NoDirExists(t, filepath.Join(e.pins, id))
					require.True(t, runInCgroup(e.second, vethAllowedIP+" "+e.port))
				} else {
					e.requireFiltered(d, id, want)
				}
				d.term(t)
				if want != "" {
					withStore(func(db *store.Store) { requireRow(db, want) })
				}
			}
		})
	}
}

// The path can change at any moment of an attach. The filter must be on the
// cgroup that the daemon reports, and on no other.
func TestAttachWhilePathChanges(t *testing.T) {
	requireBpffs(t)
	bin := buildDaemonBinary(t)
	defer setupVethNetns(t)()
	e := newIdentityEnv(t, bin)
	d := e.start()
	defer func() { d.term(t) }()
	stop := make(chan struct{})
	var swaps sync.WaitGroup
	swaps.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			next := e.path + ".next"
			_ = os.Symlink([]string{e.first, e.second}[i%2], next)
			_ = os.Rename(next, e.path)
		}
	})
	defer swaps.Wait()
	defer close(stop)
	seen := map[string]int{}
	for range 60 {
		id, err := e.attach(d, e.path)
		require.NoError(t, err)
		target := e.targets(d)[id]
		seen[target]++
		for _, cgroup := range []string{e.first, e.second} {
			want := 0
			if cgroup == target {
				want = 1
			}
			require.Equal(t, want, connect4ProgCount(t, cgroup), "the daemon reports %s", target)
		}
		_, err = d.client.Detach(context.Background(), &apiv1.DetachRequest{Id: id})
		require.NoError(t, err)
	}
	require.Len(t, seen, 2, "both cgroups must have been attached: %v", seen)
}
