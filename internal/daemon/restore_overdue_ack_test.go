package daemon

import (
	"bytes"
	"context"
	"math/rand/v2"
	"net"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/emptypb"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// lateAckEnv is a restored ALLOWLIST attachment whose resolver holds DNS until
// fresh policy arrives.
type lateAckEnv struct {
	*restoreEnv
	client *ControlPlaneClient
	addr   string
}

func newLateAckEnv(t *testing.T, port int, timeout time.Duration) *lateAckEnv {
	t.Helper()
	env := newRestoreEnv(t, port, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
	prepareCompleteRestoreInfo(t, env)
	env.server.defaultDNSUpstream = startTestUpstream(t)
	client := NewControlPlaneClient("", env.server, zerolog.Nop(), nil, timeout, nil)
	return &lateAckEnv{restoreEnv: env, client: client, addr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
}

// start restores the attachment. In PROXY mode the control plane allows only
// cmd.test.
func (e *lateAckEnv) start(t *testing.T) {
	t.Helper()
	require.NoError(t, e.server.Start())
	t.Cleanup(e.server.Stop)
	resolver := e.server.getAttachmentState(e.id).dns
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	resolver.proxyFunc = func(_ context.Context, domain, _ string) (DnsProxyDecision, error) {
		return DnsProxyDecision{Allow: domain == "cmd.test.", AddToFilter: true}, nil
	}
}

// declare sends the restore declaration for one epoch. The returned function
// starts the response timeout and waits for it to pass.
func (e *lateAckEnv) declare(t *testing.T, epoch uint64) (*pendingSubscription, func()) {
	t.Helper()
	pending := registerTestRestore(t, e.client, epoch)
	window := pending.restoreWindow
	require.True(t, e.client.beginPendingSend(pending, epoch))
	return pending, func() {
		t.Helper()
		e.client.armRestoreTimeout(pending)
		require.Eventually(t, func() bool { return len(window) == 0 }, time.Second, 100*time.Microsecond)
	}
}

// ack delivers a complete policy that opens 192.0.2.7/32 and ack.test.
func (e *lateAckEnv) ack(epoch uint64) {
	e.client.handleCommandForEpoch(&apiv1.ControlCommand{
		Id: e.id,
		Command: &apiv1.ControlCommand_SubscribedAck{SubscribedAck: &apiv1.SubscribedAck{
			Mode:       apiv1.PolicyMode_POLICY_MODE_ALLOWLIST,
			AllowCidrs: []*apiv1.CIDREntry{{Cidr: "192.0.2.7/32"}},
			Dns:        &apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST, AllowDomains: []*apiv1.DomainEntry{{Domain: "ack.test"}}},
		}},
	}, epoch)
}

func (e *lateAckEnv) send(t *testing.T, local bool, epoch uint64, cmd *apiv1.ControlCommand) {
	t.Helper()
	if local {
		require.NoError(t, e.sendLocal(context.Background(), cmd))
		return
	}
	cmd = proto.Clone(cmd).(*apiv1.ControlCommand)
	cmd.Id = e.id
	e.client.handleCommandForEpoch(cmd, epoch)
}

func (e *lateAckEnv) sendLocal(ctx context.Context, cmd *apiv1.ControlCommand) error {
	cmd = proto.Clone(cmd).(*apiv1.ControlCommand)
	cmd.Id = e.id
	_, err := e.server.ApplyCommand(ctx, cmd)
	return err
}

func (e *lateAckEnv) rules(t *testing.T) *apiv1.GetRulesResponse {
	t.Helper()
	rules, err := e.server.GetRules(context.Background(), &apiv1.GetRulesRequest{Id: e.id})
	require.NoError(t, err)
	return rules
}

func (e *lateAckEnv) rcode(t *testing.T, name string) string {
	t.Helper()
	resp, _, err := (&dns.Client{Timeout: 2 * time.Second}).Exchange(new(dns.Msg).SetQuestion(name, dns.TypeA), e.addr)
	require.NoError(t, err)
	return dns.RcodeToString[resp.Rcode]
}

// ackName and cmdName are the DNS results for ack.test and cmd.test once the
// command has applied and the overdue ack has been ignored.
var lateAckCommands = []struct {
	name    string
	cmd     *apiv1.ControlCommand
	ackName string
	cmdName string
}{
	{"block_all", &apiv1.ControlCommand{Command: &apiv1.ControlCommand_SetMode{SetMode: &apiv1.SetMode{Mode: apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL}}}, "REFUSED", "REFUSED"},
	{"set_mode_denylist", &apiv1.ControlCommand{Command: &apiv1.ControlCommand_SetMode{SetMode: &apiv1.SetMode{Mode: apiv1.PolicyMode_POLICY_MODE_DENYLIST}}}, "REFUSED", "REFUSED"},
	{"allow_cidr", &apiv1.ControlCommand{Command: &apiv1.ControlCommand_AllowCidr{AllowCidr: &apiv1.CIDREntry{Cidr: "198.51.100.0/24"}}}, "REFUSED", "REFUSED"},
	{"deny_cidr", &apiv1.ControlCommand{Command: &apiv1.ControlCommand_DenyCidr{DenyCidr: &apiv1.CIDREntry{Cidr: "192.0.2.7/32"}}}, "REFUSED", "REFUSED"},
	{"remove_cidr", &apiv1.ControlCommand{Command: &apiv1.ControlCommand_RemoveCidr{RemoveCidr: "192.0.2.7/32"}}, "REFUSED", "REFUSED"},
	{"allow_domain", &apiv1.ControlCommand{Command: &apiv1.ControlCommand_AllowDomain{AllowDomain: &apiv1.DomainEntry{Domain: "cmd.test"}}}, "REFUSED", "NOERROR"},
	{"deny_domain", &apiv1.ControlCommand{Command: &apiv1.ControlCommand_DenyDomain{DenyDomain: &apiv1.DomainEntry{Domain: "cmd.test"}}}, "REFUSED", "REFUSED"},
	{"remove_domain", &apiv1.ControlCommand{Command: &apiv1.ControlCommand_RemoveDomain{RemoveDomain: "cmd.test"}}, "REFUSED", "REFUSED"},
	{"dns_mode_allowlist", &apiv1.ControlCommand{Command: &apiv1.ControlCommand_SetDnsMode{SetDnsMode: &apiv1.SetDnsMode{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST}}}, "REFUSED", "REFUSED"},
	{"dns_mode_denylist", &apiv1.ControlCommand{Command: &apiv1.ControlCommand_SetDnsMode{SetDnsMode: &apiv1.SetDnsMode{Mode: apiv1.DnsMode_DNS_MODE_DENYLIST}}}, "NOERROR", "NOERROR"},
	{"dns_mode_proxy", &apiv1.ControlCommand{Command: &apiv1.ControlCommand_SetDnsMode{SetDnsMode: &apiv1.SetDnsMode{Mode: apiv1.DnsMode_DNS_MODE_PROXY}}}, "REFUSED", "NOERROR"},
	{"dns_mode_disabled", &apiv1.ControlCommand{Command: &apiv1.ControlCommand_SetDnsMode{SetDnsMode: &apiv1.SetDnsMode{Mode: apiv1.DnsMode_DNS_MODE_DISABLED}}}, "NOERROR", "NOERROR"},
	{"bulk_update", &apiv1.ControlCommand{Command: &apiv1.ControlCommand_BulkUpdate{BulkUpdate: &apiv1.BulkUpdate{
		Mode: apiv1.PolicyMode_POLICY_MODE_ALLOWLIST, AllowCidrs: []*apiv1.CIDREntry{{Cidr: "203.0.113.0/24"}},
		Dns: &apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST, AllowDomains: []*apiv1.DomainEntry{{Domain: "cmd.test"}}},
	}}}, "REFUSED", "NOERROR"},
	{"bulk_update_block_all", &apiv1.ControlCommand{Command: &apiv1.ControlCommand_BulkUpdate{BulkUpdate: &apiv1.BulkUpdate{
		Mode: apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL, Dns: &apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST},
	}}}, "REFUSED", "REFUSED"},
}

// A policy command from either API, sent on either side of the timeout, keeps
// an overdue ack from replacing the newer state. The next stream still
// reconciles the attachment.
func TestOverdueRestoreAckYieldsToNewerCommand(t *testing.T) {
	for _, tt := range lateAckCommands {
		for _, local := range []bool{false, true} {
			for _, beforeTimeout := range []bool{false, true} {
				name := tt.name + map[bool]string{false: "/stream", true: "/local"}[local] + map[bool]string{false: "/after_timeout", true: "/before_timeout"}[beforeTimeout]
				t.Run(name, func(t *testing.T) {
					env := newLateAckEnv(t, 12340, time.Millisecond)
					env.start(t)
					require.Equal(t, "REFUSED", env.rcode(t, "cmd.test."))
					_, timeout := env.declare(t, 1)
					if beforeTimeout {
						env.send(t, local, 1, tt.cmd)
						timeout()
					} else {
						timeout()
						env.send(t, local, 1, tt.cmd)
					}
					want := env.rules(t)
					env.ack(1)
					assert.True(t, proto.Equal(want, env.rules(t)), "the newer state must stand")
					assert.False(t, env.client.hasPendingAck(env.id))
					assert.True(t, attachmentNeedsResync(t, env.server, env.id))
					assert.Equal(t, tt.ackName, env.rcode(t, "ack.test."))
					assert.Equal(t, tt.cmdName, env.rcode(t, "cmd.test."))

					env.client.cancelRestoreSubscriptions(1, context.Canceled)
					_, timeout = env.declare(t, 2)
					timeout()
					env.ack(2)
					assert.False(t, attachmentNeedsResync(t, env.server, env.id))
					assert.Equal(t, "NOERROR", env.rcode(t, "ack.test."))
				})
			}
		}
	}
}

// The command and the ack race for the mutation lease. Whichever enters first,
// the newer command's state stands.
func TestOverdueRestoreAckRacesCommandForLease(t *testing.T) {
	for _, first := range []string{"command", "ack"} {
		t.Run(first+"_takes_lease_first", func(t *testing.T) {
			env := newLateAckEnv(t, 12340, time.Millisecond)
			var atLease atomic.Pointer[func()]
			env.server.mutationAdmissionHook = func(string, *attachmentState) {
				if run := atLease.Swap(nil); run != nil {
					(*run)()
				}
			}
			env.start(t)
			_, timeout := env.declare(t, 1)
			timeout()
			command := func() { env.send(t, true, 1, lateAckCommands[0].cmd) }
			ack := func() { env.ack(1) }
			if first == "command" {
				atLease.Store(&command)
				ack()
			} else {
				atLease.Store(&ack)
				command()
			}
			assert.Equal(t, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL, env.rules(t).Mode)
			assert.Equal(t, "REFUSED", env.rcode(t, "ack.test."))
			assert.True(t, attachmentNeedsResync(t, env.server, env.id), "a command counts before it takes the lease")
		})
	}
}

// An ack, a local command and the timeout meet at the same moment. An overdue
// ack must never leave its older state in place.
func TestRestoreAckRacesCommandAtTimeout(t *testing.T) {
	const timeout = 300 * time.Microsecond
	env := newLateAckEnv(t, 12340, timeout)
	env.start(t)
	var onTime, overdue int
	for epoch := uint64(1); epoch <= 200; epoch++ {
		require.NoError(t, env.server.SetFilterMode(env.id, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST))
		env.server.mu.Lock()
		env.server.attachments[env.id].needsResync = true
		env.server.mu.Unlock()
		pending := registerTestRestore(t, env.client, epoch)
		require.True(t, env.client.beginPendingSend(pending, epoch))
		env.client.armRestoreTimeout(pending)
		var racers sync.WaitGroup
		for _, run := range []func(){
			func() { env.ack(epoch) },
			func() { env.send(t, true, epoch, lateAckCommands[0].cmd) },
		} {
			delay := time.Duration(rand.Int64N(int64(2 * timeout)))
			racers.Add(1)
			go func() {
				defer racers.Done()
				time.Sleep(delay)
				run()
			}()
		}
		racers.Wait()
		if !pending.overdue {
			onTime++
			continue
		}
		overdue++
		require.Equal(t, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL, env.rules(t).Mode, "epoch %d", epoch)
	}
	t.Logf("on time %d, overdue %d", onTime, overdue)
	require.NotZero(t, overdue)
}

// The daemon refuses each of these commands. The older ack lacks the change
// they asked for, so it must not apply either.
func TestOverdueRestoreAckYieldsToRefusedCommand(t *testing.T) {
	deny := func(cidr string) *apiv1.ControlCommand {
		return &apiv1.ControlCommand{Command: &apiv1.ControlCommand_DenyCidr{DenyCidr: &apiv1.CIDREntry{Cidr: cidr}}}
	}
	bulk := func(update *apiv1.BulkUpdate) *apiv1.ControlCommand {
		update.Mode = apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL
		return &apiv1.ControlCommand{Command: &apiv1.ControlCommand_BulkUpdate{BulkUpdate: update}}
	}
	correlated := proto.Clone(lateAckCommands[0].cmd).(*apiv1.ControlCommand)
	correlated.CommandId = "command-1"
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tt := range []struct {
		name      string
		cmd       *apiv1.ControlCommand
		degraded  bool
		localOnly context.Context
	}{
		{name: "over_ceiling_bulk_update", cmd: bulk(&apiv1.BulkUpdate{Dns: &apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST, MaxChurnUnits: 1 << 31}})},
		{name: "duplicate_cidrs", cmd: bulk(&apiv1.BulkUpdate{DenyCidrs: []*apiv1.CIDREntry{{Cidr: "192.0.2.7/32"}, {Cidr: "192.0.2.7/32"}}})},
		{name: "invalid_cidr", cmd: deny("invalid")},
		{name: "unknown_variant", cmd: &apiv1.ControlCommand{}},
		{name: "deny_while_degraded", cmd: deny("192.0.2.7/32"), degraded: true},
		{name: "local_command_id", cmd: correlated, localOnly: context.Background()},
		{name: "local_canceled", cmd: lateAckCommands[0].cmd, localOnly: canceled},
	} {
		for _, local := range []bool{false, true} {
			if tt.localOnly != nil && !local {
				continue
			}
			t.Run(tt.name+map[bool]string{false: "/stream", true: "/local"}[local], func(t *testing.T) {
				env := newLateAckEnv(t, 12340, time.Millisecond)
				env.start(t)
				_, timeout := env.declare(t, 1)
				timeout()
				if tt.degraded {
					env.server.mu.Lock()
					env.server.attachments[env.id].info.PolicyDegradedReason = policyDegradedMissingDenies
					env.server.mu.Unlock()
				}
				want := env.rules(t)
				if local {
					ctx := tt.localOnly
					if ctx == nil {
						ctx = context.Background()
					}
					require.Error(t, env.sendLocal(ctx, tt.cmd))
				} else {
					env.send(t, false, 1, tt.cmd)
				}
				env.ack(1)
				assert.True(t, proto.Equal(want, env.rules(t)), "neither the command nor the older ack may apply")
				assert.True(t, attachmentNeedsResync(t, env.server, env.id))
			})
		}
	}
}

// A command that started before the declaration can finish after it. The ack
// answers a declaration without that command's change.
func TestOverdueRestoreAckYieldsToCommandRunningAtDeclaration(t *testing.T) {
	env := newLateAckEnv(t, 12340, time.Millisecond)
	var atLease atomic.Pointer[func()]
	env.server.mutationAdmissionHook = func(string, *attachmentState) {
		if run := atLease.Swap(nil); run != nil {
			(*run)()
		}
	}
	env.start(t)
	declare := func() {
		_, timeout := env.declare(t, 1)
		timeout()
	}
	atLease.Store(&declare)
	env.send(t, true, 1, lateAckCommands[0].cmd)
	env.ack(1)
	assert.Equal(t, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL, env.rules(t).Mode)
	assert.True(t, attachmentNeedsResync(t, env.server, env.id))
}

// The declaration may miss a command that finishes while the daemon builds it.
// The test holds the server lock to stop the build halfway.
func TestOverdueRestoreAckYieldsToCommandFinishedDuringDeclaration(t *testing.T) {
	env := newLateAckEnv(t, 12340, time.Millisecond)
	env.start(t)
	candidates := env.server.restoreCandidates()
	require.Len(t, candidates, 1)
	window := make(chan struct{}, 1)
	window <- struct{}{}
	finish := env.server.trackPolicyCommand(&apiv1.ControlCommand{Id: env.id})

	declared := make(chan *pendingSubscription, 1)
	env.server.mu.Lock()
	go func() { declared <- env.client.registerRestore(context.Background(), 1, candidates[0], window) }()
	building := assert.Eventually(t, func() bool {
		stacks := make([]byte, 1<<20)
		return bytes.Contains(stacks[:runtime.Stack(stacks, true)], []byte("(*Server).restoreDeclaration("))
	}, 10*time.Second, time.Millisecond)
	finish()
	env.server.mu.Unlock()
	pending := <-declared
	require.True(t, building)
	require.NotNil(t, pending)

	require.True(t, env.client.beginPendingSend(pending, 1))
	env.client.armRestoreTimeout(pending)
	require.Eventually(t, func() bool { return len(window) == 0 }, time.Second, 100*time.Microsecond)
	want := env.rules(t)
	env.ack(1)
	assert.True(t, proto.Equal(want, env.rules(t)))
	assert.True(t, attachmentNeedsResync(t, env.server, env.id))
}

// A command path that skips the count would let an overdue ack replace its
// change. Every stream command except the three acks must count, with or without
// a command_id. ApplyCommand is the only local RPC that changes policy on a
// live attachment.
func TestEveryPolicyCommandCountsAgainstOverdueAck(t *testing.T) {
	var rpcs []string
	for _, method := range apiv1.DaemonService_ServiceDesc.Methods {
		rpcs = append(rpcs, method.MethodName)
	}
	assert.ElementsMatch(t, []string{"ApplyCommand", "Attach", "Detach", "GetRules", "GetStatus", "List"}, rpcs,
		"new RPC: route it through trackPolicyCommand if it changes policy, then list it here")

	env := newLateAckEnv(t, 12340, time.Minute)
	env.start(t)
	state := env.server.getAttachmentState(env.id)
	fields := (&apiv1.ControlCommand{}).ProtoReflect().Descriptor().Oneofs().ByName("command").Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		if slices.Contains([]protoreflect.Name{"sync_ack", "subscribed_ack", "stream_probe_ack"}, field.Name()) {
			continue
		}
		for _, commandID := range []string{"", "command-1"} {
			cmd := &apiv1.ControlCommand{Id: env.id, CommandId: commandID}
			cmd.ProtoReflect().Set(field, cmd.ProtoReflect().NewField(field))
			before := state.policyCommandsStarted.Load()
			env.client.handleCommandForEpoch(cmd, 1)
			assert.Equal(t, before+1, state.policyCommandsStarted.Load(), "%s %q", field.Name(), commandID)
			assert.Equal(t, before+1, state.policyCommandsFinished.Load(), "%s %q", field.Name(), commandID)
		}
	}
}

// Inside the timeout, stream order decides as it does for every other command.
func TestTimelyRestoreAckAppliesAfterCommand(t *testing.T) {
	env := newLateAckEnv(t, 12340, time.Minute)
	env.start(t)
	env.declare(t, 1)
	env.send(t, true, 1, lateAckCommands[0].cmd)
	env.ack(1)
	assert.Equal(t, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST, env.rules(t).Mode)
	assert.False(t, attachmentNeedsResync(t, env.server, env.id))
}

// Reads, heartbeats, DNS queries and maintenance leave policy alone, so the
// overdue ack still restores the attachment.
func TestOverdueRestoreAckAppliesAfterNonPolicyWork(t *testing.T) {
	env := newLateAckEnv(t, 12340, time.Millisecond)
	env.start(t)
	_, timeout := env.declare(t, 1)
	work := func() {
		ctx := context.Background()
		env.rules(t)
		_, err := env.server.List(ctx, &apiv1.ListRequest{})
		require.NoError(t, err)
		_, err = env.server.GetStatus(ctx, &emptypb.Empty{})
		require.NoError(t, err)
		require.Len(t, env.server.GetAttachmentStats(), 1)
		require.True(t, env.client.enqueue(staleHeartbeat()))
		env.server.sweepExpiredTTLs(time.Now().Add(time.Hour))
		require.Equal(t, "REFUSED", env.rcode(t, "ack.test."))
		env.client.handleCommandForEpoch(&apiv1.ControlCommand{Command: &apiv1.ControlCommand_SyncAck{SyncAck: &apiv1.SyncAck{}}}, 1)
	}
	work()
	timeout()
	work()
	env.ack(1)
	assert.False(t, attachmentNeedsResync(t, env.server, env.id))
	assert.Equal(t, "NOERROR", env.rcode(t, "ack.test."))
}
