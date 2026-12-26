//go:build linux

package integration

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/stretchr/testify/require"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// waitForRelease waits until the kernel has detached the pinned links of a
// deleted target.
func waitForRelease(t *testing.T, pinDir, name string) {
	t.Helper()
	pinned, err := link.LoadPinnedLink(filepath.Join(pinDir, name), nil)
	require.NoError(t, err)
	defer pinned.Close()
	require.Eventually(t, func() bool {
		info, err := pinned.Info()
		require.NoError(t, err)
		if tcx := info.TCX(); tcx != nil {
			return tcx.Ifindex == 0
		}
		return info.Cgroup().CgroupId == 0
	}, 5*time.Second, 5*time.Millisecond, "the kernel must release the deleted target")
}

// Targets disappear while the daemon is stopped, and the kernel has detached
// their links by the time it starts. It must start, manage every target that
// exists, and filter a new object that has a deleted target's name.
func TestStartAfterTargetsDeleted(t *testing.T) {
	requireBpffs(t)
	bin := buildDaemonBinary(t)
	const cgroupA, cgroupB, iface = 0, 1, 2
	for _, tc := range []struct {
		name            string
		delete, restore []int
	}{
		{name: "one cgroup", delete: []int{cgroupA}},
		{name: "one interface", delete: []int{iface}},
		{name: "everything", delete: []int{cgroupA, cgroupB, iface}},
		{name: "cgroup created again", delete: []int{cgroupA}, restore: []int{cgroupA}},
		{name: "interface created again", delete: []int{iface}, restore: []int{iface}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cgroups, err := os.MkdirTemp("/sys/fs/cgroup", "netfence-deleted-")
			require.NoError(t, err)
			pins, err := os.MkdirTemp("/sys/fs/bpf", "netfence-deleted-")
			require.NoError(t, err)
			targets := []string{filepath.Join(cgroups, "a"), filepath.Join(cgroups, "b"), fmt.Sprintf("nfgone%d", os.Getpid()%100000)}
			t.Cleanup(func() {
				_ = os.RemoveAll(pins)
				_ = os.Remove(targets[cgroupA])
				_ = os.Remove(targets[cgroupB])
				_ = os.Remove(cgroups)
				_ = deleteDummyInterface(targets[iface])
			})
			create := func(i int) {
				if i == iface {
					require.NoError(t, createDummyInterface(targets[i]))
				} else {
					require.NoError(t, os.Mkdir(targets[i], 0o755))
				}
			}
			// The IDs of the programs that filter a target.
			programs := func(i int) []ebpf.ProgramID {
				opts := link.QueryOptions{Attach: ebpf.AttachTCXEgress}
				if i == iface {
					found, err := net.InterfaceByName(targets[i])
					require.NoError(t, err)
					opts.Target = found.Index
				} else {
					cgroup, err := os.Open(targets[i])
					require.NoError(t, err)
					defer cgroup.Close()
					opts.Target, opts.Attach = int(cgroup.Fd()), ebpf.AttachCGroupInet4Connect
				}
				res, err := link.QueryPrograms(opts)
				require.NoError(t, err)
				var ids []ebpf.ProgramID
				for _, p := range res.Programs {
					ids = append(ids, p.ID)
				}
				return ids
			}

			socket, logs := filepath.Join(dir, "s"), filepath.Join(dir, "log")
			cfg := writeDaemonConfig(t, dir, daemonConfig{socket: socket, dataDir: dir, pinRoot: pins, portMin: 23540, portMax: 23548})
			d := startDaemon(t, bin, cfg, socket, logs)
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			attach := func(i int) *apiv1.AttachResponse {
				req := &apiv1.AttachRequest{Target: &apiv1.AttachRequest_CgroupPath{CgroupPath: targets[i]}}
				if i == iface {
					req.Target = &apiv1.AttachRequest_InterfaceName{InterfaceName: targets[i]}
				}
				res, err := d.client.Attach(ctx, req)
				require.NoError(t, err)
				return res
			}
			ids, original := make([]string, len(targets)), make([][]ebpf.ProgramID, len(targets))
			for i := range targets {
				create(i)
				ids[i] = attach(i).Id
				_, err := d.client.ApplyCommand(ctx, &apiv1.ControlCommand{Id: ids[i], Command: &apiv1.ControlCommand_SetMode{SetMode: &apiv1.SetMode{Mode: apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL}}})
				require.NoError(t, err)
				original[i] = programs(i)
				require.Len(t, original[i], 1)
			}
			d.term(t)

			deleted, restored := map[int]bool{}, map[int]bool{}
			for _, i := range tc.delete {
				deleted[i] = true
				name := "link_connect4"
				if i == iface {
					name = "link_tcx"
					require.NoError(t, deleteDummyInterface(targets[i]))
				} else {
					require.NoError(t, os.Remove(targets[i]))
				}
				waitForRelease(t, filepath.Join(pins, ids[i]), name)
			}
			for _, i := range tc.restore {
				restored[i] = true
				create(i)
			}

			d = startDaemon(t, bin, cfg, socket, logs)
			defer func() { d.term(t) }()
			list, err := d.client.List(ctx, &apiv1.ListRequest{})
			require.NoError(t, err)
			listed := map[string]string{}
			for _, a := range list.Attachments {
				listed[a.Id] = a.Target
			}
			want := map[string]string{}
			for i := range targets {
				if deleted[i] && !restored[i] {
					require.NoDirExists(t, filepath.Join(pins, ids[i]))
					create(i)
					attach(i)
					require.Len(t, programs(i), 1, "the target can be attached again")
					continue
				}
				want[ids[i]] = targets[i]
				if restored[i] {
					require.Len(t, programs(i), 1, "a reported attachment must filter the new object")
					require.NotEqual(t, original[i], programs(i))
				} else {
					require.Equal(t, original[i], programs(i), "a surviving filter stays attached")
				}
				rules, err := d.client.GetRules(ctx, &apiv1.GetRulesRequest{Id: ids[i]})
				require.NoError(t, err)
				require.Equal(t, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL, rules.Mode)
			}
			require.Equal(t, want, listed)
		})
	}
}

// A recreated target starts without its deny rules. The new filter must block
// denied and unlisted addresses alike until the control plane replies.
func TestRecreatedDenylistTargetBlocksUntilReply(t *testing.T) {
	requireBpffs(t)
	bin := buildDaemonBinary(t)
	cp, cpURL, stopCP := startCP(t)
	defer stopCP()
	defer setupVethNetns(t)()
	port, closeTCP := listenTCP(t, "0.0.0.0")
	defer closeTCP()
	const denied, unlisted = vethBlockedIP, vethAllowedIP

	dir := t.TempDir()
	cgroup, err := os.MkdirTemp("/sys/fs/cgroup", "netfence-denylist-")
	require.NoError(t, err)
	defer func() { _ = os.Remove(cgroup) }()
	pins, err := os.MkdirTemp("/sys/fs/bpf", "netfence-denylist-")
	require.NoError(t, err)
	defer os.RemoveAll(pins)
	socket, logs := filepath.Join(dir, "s"), filepath.Join(dir, "log")
	cfg := writeDaemonConfig(t, dir, daemonConfig{socket: socket, dataDir: dir, cpURL: cpURL, pinRoot: pins, portMin: 23550, portMax: 23558})
	d := startDaemon(t, bin, cfg, socket, logs)
	defer func() { d.term(t) }()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	policy := &apiv1.SubscribedAck{Mode: apiv1.PolicyMode_POLICY_MODE_DENYLIST, DenyCidrs: []*apiv1.CIDREntry{{Cidr: denied + "/32"}}}
	targets := []struct {
		target, link, id string
		request          *apiv1.AttachRequest
		connects         func(ip string) bool
	}{
		{
			target: cgroup, link: "link_connect4",
			request:  &apiv1.AttachRequest{Target: &apiv1.AttachRequest_CgroupPath{CgroupPath: cgroup}},
			connects: func(ip string) bool { return runInCgroup(cgroup, ip+" "+port) },
		},
		{
			target: vethHostIf, link: "link_tcx",
			request:  &apiv1.AttachRequest{Target: &apiv1.AttachRequest_InterfaceName{InterfaceName: vethHostIf}, TcDirection: apiv1.TcDirection_TC_DIRECTION_INGRESS},
			connects: func(ip string) bool { return nsConnectTCP(ip, port) },
		},
	}
	requirePolicy := func() {
		t.Helper()
		for _, tg := range targets {
			require.True(t, waitForCondition(10*time.Second, func() bool { return tg.connects(unlisted) }), tg.target)
			require.False(t, tg.connects(denied), tg.target)
		}
	}
	for i := range targets {
		cp.SetConfig(targets[i].target, policy)
		res, err := d.client.Attach(ctx, targets[i].request)
		require.NoError(t, err)
		targets[i].id = res.Id
		cp.SetNoAck(targets[i].target, true)
	}
	requirePolicy()
	d.term(t)

	require.NoError(t, os.Remove(cgroup))
	require.NoError(t, ipCmd("link", "del", vethHostIf))
	for _, tg := range targets {
		waitForRelease(t, filepath.Join(pins, tg.id), tg.link)
	}
	require.NoError(t, os.Mkdir(cgroup, 0o755))
	setupVethNetns(t)
	for _, tg := range targets {
		require.True(t, tg.connects(denied), "nothing filters the new %s yet", tg.target)
	}

	d = startDaemon(t, bin, cfg, socket, logs)
	for _, tg := range targets {
		require.True(t, waitForCondition(10*time.Second, func() bool { return cp.SubscribedCount(tg.id) == 2 }), "the daemon asks for the policy")
		require.False(t, tg.connects(denied), tg.target)
		require.False(t, tg.connects(unlisted), tg.target)
		rules, err := d.client.GetRules(ctx, &apiv1.GetRulesRequest{Id: tg.id})
		require.NoError(t, err)
		require.Equal(t, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL, rules.Mode)
		require.Equal(t, "denylist_inventory_lost", rules.PolicyDegradedReason)
	}
	for _, tg := range targets {
		require.NoError(t, cp.SendCommand(tg.id, &apiv1.ControlCommand{Id: tg.id, Command: &apiv1.ControlCommand_SubscribedAck{SubscribedAck: policy}}))
	}
	requirePolicy()
}
