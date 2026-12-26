package daemon

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/danthegoodman1/netfence/internal/config"
	"github.com/danthegoodman1/netfence/internal/store"
	"github.com/danthegoodman1/netfence/pkg/filter"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// restoreEnv drives Server.Start's restore path with a persisted attachment
// row, a plain-tempdir pin root (the ensurePinRoot/loadPinnedFilter seams
// stand in for bpffs), and full visibility into which construction path ran.
type restoreEnv struct {
	dbPath  string
	server  *Server
	st      *store.Store
	id      string
	port    int
	pinRoot string

	mu              sync.Mutex
	adopted         *fakeFilter // returned by the loadPinnedFilter seam
	loadPinnedCalls int
	newFilterCalls  int
	created         []*fakeFilter
}

func newRestoreEnv(t *testing.T, port int, storeMode apiv1.PolicyMode) *restoreEnv {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "netfence.db")
	st, err := store.New(dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	pinRoot := t.TempDir()
	id := "att-restore-1"
	// The target must be a REAL interface ("lo"): on linux the production
	// TargetWatcher runs during these tests, and a watched-but-nonexistent
	// interface would be reconciled away (handleTargetRemoved -> Detach),
	// poisoning the teardown-path assertions.
	require.NoError(t, st.SaveAttachment(&store.Attachment{
		ID:         id,
		Target:     "lo",
		Type:       apiv1.AttachmentType_ATTACHMENT_TYPE_TC.String(),
		Mode:       storeMode.String(),
		DnsMode:    apiv1.DnsMode_DNS_MODE_DISABLED.String(),
		DnsAddress: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		AttachedAt: time.Now().UTC(),
	}))

	cfg := &config.Config{
		DNS: config.DNSConfig{
			ListenAddr: "127.0.0.1",
			PortMin:    port,
			PortMax:    port,
			Upstream:   "127.0.0.1:1",
		},
		Filter: config.FilterConfig{BPFPinDir: pinRoot},
	}
	server, err := NewServer(cfg, st, zerolog.Nop(), "test")
	require.NoError(t, err)
	server.setTargetIdentityResolver(func(apiv1.AttachmentType, string) (uint64, error) { return 1, nil })

	env := &restoreEnv{dbPath: dbPath, server: server, st: st, id: id, port: port, pinRoot: server.pinRoot}

	// Seams: plain temp dirs stand in for bpffs, the fake target always
	// exists, and both construction paths are observable.
	server.ensurePinRoot = func(string) error { return nil }
	server.validatePinRoot = func(string) error { return nil }
	server.inspectPinSchema = func(string, string) (filter.PinnedSchemaState, error) { return filter.PinnedSchemaCurrent, nil }
	server.targetPresence = func(apiv1.AttachmentType, string) (bool, error) { return true, nil }
	server.loadPinnedFilter = func(pinDir, target string, attachType apiv1.AttachmentType, direction apiv1.TcDirection) (filter.Filter, error) {
		env.mu.Lock()
		defer env.mu.Unlock()
		env.loadPinnedCalls++
		return env.adopted, nil
	}
	server.newFilter = func(pinDir, target string, attachType apiv1.AttachmentType, mode apiv1.PolicyMode, direction apiv1.TcDirection, maxRuleEntries uint32) (filter.Filter, error) {
		env.mu.Lock()
		defer env.mu.Unlock()
		env.newFilterCalls++
		ff := &fakeFilter{mode: apiModeToFilterMode(mode)}
		env.created = append(env.created, ff)
		return ff, nil
	}

	return env
}

func TestRestoreCommitFailureRollsBackEarlierAdoptedBootstrapFailClosed(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "netfence.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	pinRoot := t.TempDir()
	firstID, secondID := "a-first", "b-second"
	firstPort, secondPort := 12328, 12329
	for _, row := range []*store.Attachment{
		{ID: firstID, Target: "first-if", Type: apiv1.AttachmentType_ATTACHMENT_TYPE_TC.String(), Mode: apiv1.PolicyMode_POLICY_MODE_ALLOWLIST.String(), DnsMode: apiv1.DnsMode_DNS_MODE_DISABLED.String(), DnsAddress: net.JoinHostPort("127.0.0.1", strconv.Itoa(firstPort)), AttachedAt: time.Now().UTC()},
		{ID: secondID, Target: "second-if", Type: apiv1.AttachmentType_ATTACHMENT_TYPE_TC.String(), Mode: apiv1.PolicyMode_POLICY_MODE_ALLOWLIST.String(), DnsMode: apiv1.DnsMode_DNS_MODE_DISABLED.String(), DnsAddress: net.JoinHostPort("127.0.0.1", strconv.Itoa(secondPort)), AttachedAt: time.Now().UTC()},
	} {
		require.NoError(t, st.SaveAttachment(row))
		require.NoError(t, os.MkdirAll(filepath.Join(pinRoot, row.ID), 0o755))
	}

	cfg := &config.Config{
		DNS:    config.DNSConfig{ListenAddr: "127.0.0.1", PortMin: firstPort, PortMax: secondPort, Upstream: "127.0.0.1:1"},
		Filter: config.FilterConfig{BPFPinDir: pinRoot},
	}
	server, err := NewServer(cfg, st, zerolog.Nop(), "test")
	require.NoError(t, err)
	server.ensurePinRoot = func(string) error { return nil }
	server.validatePinRoot = func(string) error { return nil }
	server.targetPresence = func(apiv1.AttachmentType, string) (bool, error) { return true, nil }
	server.setTargetIdentityResolver(func(_ apiv1.AttachmentType, target string) (uint64, error) {
		if target == "first-if" {
			return 1, nil
		}
		return 2, nil
	})
	server.startWatcher = func() error { return nil }
	server.stopWatcher = func() {}
	first := &fakeFilter{mode: filter.ModeAllowlist}
	first.setRemoveAllowedErr(syscall.EIO)
	second := &fakeFilter{mode: filter.ModeAllowlist}
	second.setAllowErr(syscall.ENOSPC)
	server.loadPinnedFilter = func(pinDir, _ string, _ apiv1.AttachmentType, _ apiv1.TcDirection) (filter.Filter, error) {
		switch filepath.Base(pinDir) {
		case firstID:
			return first, nil
		case secondID:
			return second, nil
		default:
			return nil, errors.New("unexpected pin directory")
		}
	}

	err = server.Start()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "installing protected DNS bootstrap route for attachment "+secondID)
	assert.Contains(t, err.Error(), "restoring bootstrap for "+firstID)
	assert.Zero(t, first.detachCallCount())
	assert.Zero(t, second.detachCallCount())
	assert.Equal(t, 1, first.closeCallCount())
	assert.Equal(t, 1, second.closeCallCount())
	firstMode, _, _, _ := first.snapshot()
	assert.Equal(t, filter.ModeBlockAll, firstMode)
	assert.DirExists(t, filepath.Join(pinRoot, firstID))
	assert.DirExists(t, filepath.Join(pinRoot, secondID))
	assertDNSPortFree(t, firstPort)
	assertDNSPortFree(t, secondPort)

	storedFirst, getErr := st.GetAttachment(firstID)
	require.NoError(t, getErr)
	assert.Equal(t, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL.String(), storedFirst.Mode)
	storedSecond, getErr := st.GetAttachment(secondID)
	require.NoError(t, getErr)
	assert.Equal(t, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST.String(), storedSecond.Mode)
	server.mu.RLock()
	for _, id := range []string{firstID, secondID} {
		state := server.attachments[id]
		require.NotNil(t, state)
		assert.Nil(t, state.filter)
		assert.Nil(t, state.dns)
		assert.False(t, state.needsResync)
		assert.False(t, state.watch.valid())
	}
	server.mu.RUnlock()
}

func TestRestoreHostnameResolvesExactlyOnceForBindAdvertisePersistAndBootstrap(t *testing.T) {
	env := newRestoreEnv(t, 12330, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
	hostnameAddress := net.JoinHostPort("resolver.internal", strconv.Itoa(env.port))
	env.server.mu.Lock()
	env.server.attachments[env.id].info.DnsAddress = hostnameAddress
	row := cloneAttachment(env.server.attachments[env.id].info)
	env.server.mu.Unlock()
	require.NoError(t, env.st.SaveAttachment(row))

	resolveCalls := 0
	env.server.resolveDNSListenIP = func(host string) (string, error) {
		resolveCalls++
		if resolveCalls > 1 {
			return "", errors.New("listener hostname resolved more than once")
		}
		if host != "resolver.internal" {
			return "", fmt.Errorf("unexpected listener hostname %q", host)
		}
		return "127.0.0.1", nil
	}

	require.NoError(t, env.server.Start())
	t.Cleanup(env.server.Stop)
	assert.Equal(t, 1, resolveCalls)
	canonical := net.JoinHostPort("127.0.0.1", strconv.Itoa(env.port))
	env.server.mu.RLock()
	state := env.server.attachments[env.id]
	require.NotNil(t, state)
	assert.Equal(t, canonical, state.info.DnsAddress, "advertised endpoint must use the one resolved IP")
	require.NotNil(t, state.dns)
	assert.Equal(t, canonical, state.dns.listenAddr, "listener bind must use the one resolved IP")
	env.server.mu.RUnlock()
	persisted, err := env.st.GetAttachment(env.id)
	require.NoError(t, err)
	assert.Equal(t, canonical, persisted.DnsAddress)
	require.Len(t, env.created, 1)
	_, allowed, _, _ := env.created[0].snapshot()
	assert.Equal(t, []string{testDNSBootstrapCIDR}, allowed, "bootstrap must derive from the same resolved IP")
}

func TestRestoreFilteringDNSModesStayRefusedUntilAuthoritativeAck(t *testing.T) {
	tests := []struct {
		name      string
		port      int
		adopted   bool
		delayedCP bool
	}{
		{name: "adopted_delayed_control_plane", port: 12334, adopted: true, delayedCP: true},
		{name: "recreated_without_control_plane", port: 12335},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newRestoreEnv(t, tt.port, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
			env.server.mu.Lock()
			env.server.attachments[env.id].info.DnsMode = apiv1.DnsMode_DNS_MODE_DENYLIST.String()
			row := cloneAttachment(env.server.attachments[env.id].info)
			env.server.mu.Unlock()
			require.NoError(t, env.st.SaveAttachment(row))
			if tt.adopted {
				env.adopted = &fakeFilter{mode: filter.ModeAllowlist}
				env.mkPinDir(t)
			}
			if tt.delayedCP {
				env.server.SetControlPlaneClient(NewControlPlaneClient("", env.server, zerolog.Nop(), nil, time.Second, nil))
			}

			require.NoError(t, env.server.Start())
			t.Cleanup(env.server.Stop)
			env.server.mu.RLock()
			dnsServer := env.server.attachments[env.id].dns
			addr := env.server.attachments[env.id].info.DnsAddress
			env.server.mu.RUnlock()
			dnsServer.mu.RLock()
			assert.Equal(t, apiv1.DnsMode_DNS_MODE_ALLOWLIST, dnsServer.mode)
			assert.Empty(t, dnsServer.allowedDomains)
			dnsServer.mu.RUnlock()

			req := new(dns.Msg)
			req.SetQuestion("blocked-until-resync.example.", dns.TypeA)
			resp, _, err := (&dns.Client{Net: "udp", Timeout: time.Second}).Exchange(req, addr)
			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.Equal(t, dns.RcodeRefused, resp.Rcode)
			assert.True(t, attachmentNeedsResync(t, env.server, env.id))
		})
	}
}

func TestRestoreDNSSetupFailureAbortsAndRetainsDurableRow(t *testing.T) {
	tests := []struct {
		name    string
		port    int
		adopted bool
		serve   bool
	}{
		{name: "adopted_bind", port: 12344, adopted: true},
		{name: "adopted_serve", port: 12345, adopted: true, serve: true},
		{name: "recreated_bind", port: 12346},
		{name: "recreated_serve", port: 12347, serve: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newRestoreEnv(t, tt.port, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
			stubRestoreWatcher(env.server)
			before, err := env.st.GetAttachment(env.id)
			require.NoError(t, err)
			if tt.adopted {
				env.adopted = &fakeFilter{mode: filter.ModeAllowlist, allowed: []string{"198.51.100.10/32"}}
				env.mkPinDir(t)
			}
			if tt.serve {
				env.server.serveDNSServer = func(*DNSServer) error { return syscall.EIO }
			} else {
				env.server.bindDNSServer = func(*DNSServer) error { return syscall.EIO }
			}

			err = env.server.Start()
			require.Error(t, err)
			if tt.adopted {
				assert.Contains(t, err.Error(), "starting DNS server for re-adopted attachment")
				assert.Equal(t, 1, env.adopted.closeCallCount())
				assert.Zero(t, env.adopted.detachCallCount())
				assert.DirExists(t, filepath.Join(env.pinRoot, env.id))
			} else {
				assert.Contains(t, err.Error(), "starting DNS server for recreated attachment")
				require.Len(t, env.created, 1)
				assert.Equal(t, 1, env.created[0].detachCallCount())
			}
			assertRestoreDurableOwnershipRetained(t, env, before)
			assertDNSPortFree(t, env.port)

			if tt.adopted {
				// Abort resets the watcher and adopted bookkeeping. Retrying this
				// same Server must inventory the pins again rather than reject a
				// second seed (including a non-empty inventory).
				env.adopted = &fakeFilter{mode: filter.ModeAllowlist, allowed: []string{"198.51.100.10/32"}}
				env.server.bindDNSServer = (*DNSServer).Bind
				env.server.serveDNSServer = (*DNSServer).Serve
				stubRestoreWatcher(env.server)
				require.NoError(t, env.server.Start())
				env.server.Stop()
			}
		})
	}
}

func TestRestoreAmbiguousNewFilterFailureAbortsAndRetainsDurableRow(t *testing.T) {
	env := newRestoreEnv(t, 12348, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
	stubRestoreWatcher(env.server)
	before, err := env.st.GetAttachment(env.id)
	require.NoError(t, err)
	removeCalls, deleteCalls := 0, 0
	env.server.newFilter = func(string, string, apiv1.AttachmentType, apiv1.PolicyMode, apiv1.TcDirection, uint32) (filter.Filter, error) {
		return nil, syscall.EACCES
	}
	env.server.removePinDir = func(string) error {
		removeCalls++
		return nil
	}
	env.server.deleteAttachment = func(string) error {
		deleteCalls++
		return nil
	}

	err = env.server.Start()
	require.ErrorContains(t, err, "while target remains present")
	assert.ErrorIs(t, err, syscall.EACCES)
	assert.Zero(t, removeCalls, "ambiguous construction failure must not remove enforcement state")
	assert.Zero(t, deleteCalls, "ambiguous construction failure must not delete ownership")
	assertRestoreDurableOwnershipRetained(t, env, before)
	assertDNSPortFree(t, env.port)
}

func TestRestoreConstructorErrorCleansReturnedPartialOwnership(t *testing.T) {
	for i, detachErr := range []error{nil, syscall.EIO} {
		name := "detach_succeeds"
		if detachErr != nil {
			name = "detach_ambiguous"
		}
		t.Run(name, func(t *testing.T) {
			env := newRestoreEnv(t, 12361+i, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
			stubRestoreWatcher(env.server)
			before, err := env.st.GetAttachment(env.id)
			require.NoError(t, err)
			partial := &fakeFilter{mode: filter.ModeBlockAll}
			partial.setDetachErr(detachErr)
			env.server.newFilter = func(string, string, apiv1.AttachmentType, apiv1.PolicyMode, apiv1.TcDirection, uint32) (filter.Filter, error) {
				return partial, syscall.EACCES
			}

			err = env.server.Start()
			require.Error(t, err)
			assert.ErrorIs(t, err, syscall.EACCES)
			if detachErr != nil {
				assert.ErrorIs(t, err, detachErr)
				assert.ErrorContains(t, err, "cleaning partially constructed replacement filter")
			}
			assert.Equal(t, 1, partial.detachCallCount(), "restore must clean constructor-returned partial ownership")
			assertRestoreDurableOwnershipRetained(t, env, before)
			assertDNSPortFree(t, env.port)
		})
	}
}

func TestRestoreAmbiguousTargetWatchFailureAbortsAndRetainsDurableRow(t *testing.T) {
	tests := []struct {
		name    string
		port    int
		adopted bool
	}{
		{name: "adopted", port: 12349, adopted: true},
		{name: "recreated", port: 12350},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newRestoreEnv(t, tt.port, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
			stubRestoreWatcher(env.server)
			before, err := env.st.GetAttachment(env.id)
			require.NoError(t, err)
			if tt.adopted {
				env.adopted = &fakeFilter{mode: filter.ModeAllowlist}
				env.mkPinDir(t)
			}
			identityCalls := 0
			env.server.setTargetIdentityResolver(func(apiv1.AttachmentType, string) (uint64, error) {
				identityCalls++
				return 1, nil
			})
			env.server.watchTarget = func(_ apiv1.AttachmentType, target string, identity uint64) (watchToken, error) {
				return watchToken{generation: 1, target: target, kind: watchKindInterface, identity: identity}, syscall.EIO
			}

			err = env.server.Start()
			require.Error(t, err)
			assert.Equal(t, 2, identityCalls, "target must remain stable through the pre-registration identity check")
			assert.ErrorIs(t, err, syscall.EIO)
			if tt.adopted {
				assert.Contains(t, err.Error(), "watching re-adopted attachment")
				assert.Equal(t, 1, env.adopted.closeCallCount())
				assert.Zero(t, env.adopted.detachCallCount())
				assert.DirExists(t, filepath.Join(env.pinRoot, env.id))
			} else {
				assert.Contains(t, err.Error(), "watching recreated attachment")
				require.Len(t, env.created, 1)
				assert.Equal(t, 1, env.created[0].detachCallCount())
			}
			assertRestoreDurableOwnershipRetained(t, env, before)
			assertDNSPortFree(t, env.port)
		})
	}
}

func TestRestoreExplicitTargetIdentityChangeCleansStaleAttachment(t *testing.T) {
	tests := []struct {
		name    string
		port    int
		adopted bool
	}{
		{name: "adopted", port: 12351, adopted: true},
		{name: "recreated", port: 12352},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newRestoreEnv(t, tt.port, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
			stubRestoreWatcher(env.server)
			if tt.adopted {
				env.adopted = &fakeFilter{mode: filter.ModeAllowlist}
				env.mkPinDir(t)
			}
			identityCalls := 0
			env.server.setTargetIdentityResolver(func(apiv1.AttachmentType, string) (uint64, error) {
				identityCalls++
				return 1, nil
			})
			env.server.watchTarget = func(_ apiv1.AttachmentType, target string, identity uint64) (watchToken, error) {
				return watchToken{generation: 1, target: target, kind: watchKindInterface, identity: identity},
					fmt.Errorf("interface identity changed during watch registration: was %d, now %d: %w", identity, identity+1, errTargetIdentityChanged)
			}

			require.NoError(t, env.server.Start())
			t.Cleanup(env.server.Stop)
			assert.Equal(t, 2, identityCalls, "target must remain stable until the watcher's exact registration check")
			if tt.adopted {
				assert.Equal(t, 1, env.adopted.closeCallCount())
				assert.Zero(t, env.adopted.detachCallCount())
				assert.NoDirExists(t, filepath.Join(env.pinRoot, env.id))
			} else {
				require.Len(t, env.created, 1)
				assert.Equal(t, 1, env.created[0].detachCallCount())
			}
			_, getErr := env.st.GetAttachment(env.id)
			assert.ErrorIs(t, getErr, sql.ErrNoRows)
			env.server.mu.RLock()
			_, live := env.server.attachments[env.id]
			_, targeted := env.server.targetIndex["lo"]
			portClaimed := env.server.portPool[env.port]
			env.server.mu.RUnlock()
			assert.False(t, live)
			assert.False(t, targeted)
			assert.False(t, portClaimed)
			assertDNSPortFree(t, env.port)
		})
	}
}

// mkPinDir simulates a pinned prior life for the attachment.
func (e *restoreEnv) mkPinDir(t *testing.T) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Join(e.pinRoot, e.id), 0o700))
}

func (e *restoreEnv) counts() (loadPinned, newFilter int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.loadPinnedCalls, e.newFilterCalls
}

func (e *restoreEnv) persistPinIdentity(t *testing.T, pinDir string, cleanupNeeded bool) {
	t.Helper()
	e.server.mu.Lock()
	state := e.server.attachments[e.id]
	require.NotNil(t, state)
	state.info.PinDir = pinDir
	state.info.PinPathKnown = true
	state.info.CleanupNeeded = cleanupNeeded
	state.cleanupNeeded = cleanupNeeded
	row := cloneAttachment(state.info)
	e.server.mu.Unlock()
	require.NoError(t, e.st.SaveAttachment(row))
}

func (e *restoreEnv) persistProtectedPolicyState(t *testing.T, mode apiv1.PolicyMode, reason string) {
	t.Helper()
	e.server.mu.Lock()
	state := e.server.attachments[e.id]
	require.NotNil(t, state)
	state.info.Mode = mode.String()
	state.info.PolicyDegradedReason = reason
	row := cloneAttachment(state.info)
	e.server.mu.Unlock()
	require.NoError(t, e.st.SaveAttachment(row))
}

func assertRestoreDurableOwnershipRetained(t *testing.T, env *restoreEnv, before *store.Attachment) {
	t.Helper()
	after, err := env.st.GetAttachment(env.id)
	require.NoError(t, err)
	assert.Equal(t, before, after, "startup rollback must retain the exact durable attachment row")
	env.server.mu.RLock()
	state, live := env.server.attachments[env.id]
	indexedID, targeted := env.server.targetIndex[before.Target]
	portClaimed := env.server.portPool[env.port]
	if live {
		assert.Nil(t, state.filter)
		assert.Nil(t, state.dns)
		assert.False(t, state.watch.valid())
	}
	env.server.mu.RUnlock()
	require.True(t, live, "ambiguous startup failure must retain attachment ownership")
	assert.True(t, targeted)
	assert.Equal(t, env.id, indexedID)
	assert.True(t, portClaimed, "ambiguous startup failure must retain DNS port ownership")
}

func stubRestoreWatcher(server *Server) {
	server.startWatcher = func() error { return nil }
	server.stopWatcher = func() {}
}

func canonicalTempDir(t *testing.T) string {
	t.Helper()
	root, err := canonicalizeConfiguredPath(t.TempDir())
	require.NoError(t, err)
	return root
}

// TestRestoreReadoptsPinsAndReconcileRemovesStale is the restore-reseed
// contract test: an attachment re-adopted from pins with rules {A,B} must
// survive a later control-plane BulkUpdate that declares {A,C} — B (removed
// while the daemon was down, from the CP's perspective) is deleted from the
// kernel map, C is added, and A is NEVER removed at any point (the complete
// mutation log proves there was no transient window for the survivor).
func TestRestoreReadoptsPinsAndReconcileRemovesStale(t *testing.T) {
	env := newRestoreEnv(t, 12300, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)

	cidrA := mustCIDR(t, "198.51.100.1/32")
	cidrB := mustCIDR(t, "203.0.113.5/32")
	cidrC := mustCIDR(t, "192.0.2.7/32")

	// The pinned maps come back holding {A, B} in allowlist mode.
	env.adopted = &fakeFilter{
		mode:    filter.ModeAllowlist,
		allowed: []string{cidrA.String(), cidrB.String()},
	}
	env.mkPinDir(t)

	require.NoError(t, env.server.Start())
	t.Cleanup(env.server.Stop)

	loadPinned, newFilter := env.counts()
	assert.Equal(t, 1, loadPinned, "restore must re-adopt from pins")
	assert.Zero(t, newFilter, "restore must NOT recreate a filter when pins are adoptable")

	// The registry was reseeded from the adopted maps and gained the protected
	// DNS-listener bootstrap route.
	env.server.mu.RLock()
	state := env.server.attachments[env.id]
	env.server.mu.RUnlock()
	require.NotNil(t, state)
	assert.Same(t, filter.Filter(env.adopted), state.filter)
	assert.Equal(t, 3, state.ttls.len(), "adopted rules and DNS bootstrap must be tracked")
	stats := env.server.GetAttachmentStats()
	require.Len(t, stats, 1)
	assert.Equal(t, uint32(3), stats[0].ProtectedAllowIpv4Entries)
	assert.Equal(t, uint32(3), stats[0].ProtectedAllowIpv4HighWater,
		"generation-local high-water initializes from adopted physical pins, including bootstrap")
	preReconcileEvents := env.adopted.eventLog()
	assert.NotContains(t, preReconcileEvents, "allow "+cidrA.String(),
		"adopted inventory seeding must not redundantly rewrite existing map keys")
	assert.NotContains(t, preReconcileEvents, "allow "+cidrB.String(),
		"adopted inventory seeding must not redundantly rewrite existing map keys")
	assert.Equal(t, []string{"allow " + testDNSBootstrapCIDR}, preReconcileEvents,
		"the DNS bootstrap is the only physical protected write during adopted startup")

	// Control-plane resync (BulkUpdate) now declares {A, C}.
	require.NoError(t, env.server.ReconcileCIDRs(env.id, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST,
		[]parsedCIDR{{cidr: cidrA}, {cidr: cidrC}}, nil))

	mode, allowed, _, _ := env.adopted.snapshot()
	assert.Equal(t, filter.ModeAllowlist, mode)
	assert.ElementsMatch(t, []string{cidrA.String(), cidrC.String(), testDNSBootstrapCIDR}, allowed,
		"B must be removed, C added, A kept")

	// The complete mutation log proves the survivor was never touched: no
	// remove of A ever happened, so there was no window in which A's traffic
	// could have been blocked.
	events := env.adopted.eventLog()
	assert.NotContains(t, events, "remove-allow "+cidrA.String(), "survivor A must never be removed")
	assert.Contains(t, events, "remove-allow "+cidrB.String(), "stale B must be removed")
	assert.Contains(t, events, "allow "+cidrC.String(), "new C must be added")
}

// TestRestoreStoreModeLagsPinnedMode: the pinned policy_mode map is what is
// actually enforcing, so when the store row lags it (crash between the map
// write and the store save), restore trusts the kernel and fixes the row.
func TestRestoreStoreModeLagsPinnedMode(t *testing.T) {
	env := newRestoreEnv(t, 12301, apiv1.PolicyMode_POLICY_MODE_DISABLED)
	env.adopted = &fakeFilter{mode: filter.ModeAllowlist}
	env.mkPinDir(t)

	require.NoError(t, env.server.Start())
	t.Cleanup(env.server.Stop)

	row, err := env.st.GetAttachment(env.id)
	require.NoError(t, err)
	assert.Equal(t, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST.String(), row.Mode,
		"store row must be corrected to the live (pinned) mode")
}

func TestRestoreInterruptedProtectedMutationLogsAndRecoversOnlyByFullUpdate(t *testing.T) {
	env := newRestoreEnv(t, 12380, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL)
	stubRestoreWatcher(env.server)
	env.adopted = &fakeFilter{mode: filter.ModeBlockAll}
	env.mkPinDir(t)
	env.persistProtectedPolicyState(t, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL, policyMutationInProgress)
	var logs bytes.Buffer
	env.server.logger = zerolog.New(&logs)

	require.NoError(t, env.server.Start())
	t.Cleanup(env.server.Stop)
	row, err := env.st.GetAttachment(env.id)
	require.NoError(t, err)
	assert.Equal(t, policyMutationInterrupted, row.PolicyDegradedReason)
	assert.Equal(t, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL.String(), row.Mode)
	assert.Equal(t, 1, bytes.Count(logs.Bytes(), []byte("attachment protected policy degraded after an interrupted mutation")))
	assert.Contains(t, logs.String(), `"degraded_reason":"`+policyMutationInterrupted+`"`)

	cidr := mustCIDR(t, "198.51.100.0/24")
	require.ErrorIs(t, env.server.AllowCIDR(env.id, cidr, 0), errPolicyDegraded)
	require.ErrorIs(t, env.server.DenyCIDR(env.id, cidr, 0), errPolicyDegraded)
	require.ErrorIs(t, env.server.RemoveAllowedCIDR(env.id, cidr), errPolicyDegraded)
	require.ErrorIs(t, env.server.RemoveDeniedCIDR(env.id, cidr), errPolicyDegraded)
	require.ErrorIs(t, env.server.ClearRules(env.id), errPolicyDegraded)
	require.ErrorIs(t, env.server.SetFilterMode(env.id, apiv1.PolicyMode_POLICY_MODE_DISABLED), errPolicyDegraded)
	require.ErrorIs(t, env.server.ReconcileCIDRs(env.id, apiv1.PolicyMode_POLICY_MODE_DENYLIST,
		nil, []parsedCIDR{{cidr: cidr}}), errPolicyDegraded)
	row, err = env.st.GetAttachment(env.id)
	require.NoError(t, err)
	assert.Equal(t, policyMutationInterrupted, row.PolicyDegradedReason)

	client := NewControlPlaneClient("", env.server, zerolog.Nop(), nil, 0, nil)
	require.NoError(t, client.applyBulkUpdate(env.id, &apiv1.BulkUpdate{
		Mode:      apiv1.PolicyMode_POLICY_MODE_DENYLIST,
		DenyCidrs: []*apiv1.CIDREntry{{Cidr: cidr.String()}},
		Dns:       &apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_DISABLED},
	}))
	row, err = env.st.GetAttachment(env.id)
	require.NoError(t, err)
	assert.Empty(t, row.PolicyDegradedReason)
	assert.Equal(t, apiv1.PolicyMode_POLICY_MODE_DENYLIST.String(), row.Mode)
	assert.Equal(t, 1, bytes.Count(logs.Bytes(), []byte("attachment protected policy recovered after authoritative reconciliation")))
}

func TestRestoreInfersInterruptedLiveBlockAllAndLogsTransition(t *testing.T) {
	env := newRestoreEnv(t, 12381, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
	stubRestoreWatcher(env.server)
	env.adopted = &fakeFilter{mode: filter.ModeBlockAll}
	env.mkPinDir(t)
	var logs bytes.Buffer
	env.server.logger = zerolog.New(&logs)

	require.NoError(t, env.server.Start())
	t.Cleanup(env.server.Stop)
	row, err := env.st.GetAttachment(env.id)
	require.NoError(t, err)
	assert.Equal(t, policyMutationInterrupted, row.PolicyDegradedReason)
	assert.Equal(t, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL.String(), row.Mode)
	assert.Equal(t, 1, bytes.Count(logs.Bytes(), []byte("attachment protected policy degraded after an interrupted mutation")))
}

func TestRestoreAdoptedAllFamilyHighWaterSurvivesSmallerReconcile(t *testing.T) {
	env := newRestoreEnv(t, 12385, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
	stubRestoreWatcher(env.server)
	env.adopted = &fakeFilter{
		mode:    filter.ModeAllowlist,
		allowed: []string{"192.0.2.1/32", "2001:db8::1/128"},
		denied:  []string{"198.51.100.1/32", "2001:db9::1/128"},
	}
	env.mkPinDir(t)

	require.NoError(t, env.server.Start())
	t.Cleanup(env.server.Stop)
	stats := env.server.GetAttachmentStats()
	require.Len(t, stats, 1)
	assert.Equal(t, uint32(2), stats[0].ProtectedAllowIpv4Entries, "adopted v4 allow plus DNS bootstrap")
	assert.Equal(t, uint32(1), stats[0].ProtectedAllowIpv6Entries)
	assert.Equal(t, uint32(1), stats[0].ProtectedDenyIpv4Entries)
	assert.Equal(t, uint32(1), stats[0].ProtectedDenyIpv6Entries)
	assert.Equal(t, uint32(2), stats[0].ProtectedAllowIpv4HighWater)
	assert.Equal(t, uint32(1), stats[0].ProtectedAllowIpv6HighWater)
	assert.Equal(t, uint32(1), stats[0].ProtectedDenyIpv4HighWater)
	assert.Equal(t, uint32(1), stats[0].ProtectedDenyIpv6HighWater)

	require.NoError(t, env.server.ReconcileCIDRs(env.id, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST, nil, nil))
	stats = env.server.GetAttachmentStats()
	require.Len(t, stats, 1)
	assert.Equal(t, uint32(1), stats[0].ProtectedAllowIpv4Entries, "system bootstrap survives authoritative empty CP state")
	assert.Zero(t, stats[0].ProtectedAllowIpv6Entries)
	assert.Zero(t, stats[0].ProtectedDenyIpv4Entries)
	assert.Zero(t, stats[0].ProtectedDenyIpv6Entries)
	assert.Equal(t, uint32(2), stats[0].ProtectedAllowIpv4HighWater)
	assert.Equal(t, uint32(1), stats[0].ProtectedAllowIpv6HighWater)
	assert.Equal(t, uint32(1), stats[0].ProtectedDenyIpv4HighWater)
	assert.Equal(t, uint32(1), stats[0].ProtectedDenyIpv6HighWater)
}

func TestRestoreProtectedJournalProofFailuresCloseAdoptedPins(t *testing.T) {
	for i, tc := range []struct {
		name string
		prep func(*fakeFilter)
	}{
		{name: "force_write", prep: func(f *fakeFilter) {
			f.mode = filter.ModeAllowlist
			f.setSetModeErr(syscall.EIO)
		}},
		{name: "readback", prep: func(f *fakeFilter) {
			f.mode = filter.ModeBlockAll
			f.setGetModeErr(syscall.EIO)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newRestoreEnv(t, 12382+i, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL)
			stubRestoreWatcher(env.server)
			env.adopted = &fakeFilter{}
			tc.prep(env.adopted)
			env.mkPinDir(t)
			env.persistProtectedPolicyState(t, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL, policyMutationInProgress)
			before, err := env.st.GetAttachment(env.id)
			require.NoError(t, err)

			err = env.server.Start()
			require.ErrorContains(t, err, "forcing restored degraded attachment")
			assert.Equal(t, 1, env.adopted.closeCallCount())
			assert.Zero(t, env.adopted.detachCallCount())
			assert.DirExists(t, filepath.Join(env.pinRoot, env.id))
			assertRestoreDurableOwnershipRetained(t, env, before)
		})
	}
}

func TestRestoreProtectedJournalConversionSaveFailureRetainsPinsAndRetries(t *testing.T) {
	env := newRestoreEnv(t, 12384, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL)
	stubRestoreWatcher(env.server)
	env.adopted = &fakeFilter{mode: filter.ModeBlockAll}
	env.mkPinDir(t)
	env.persistProtectedPolicyState(t, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL, policyMutationInProgress)
	before, err := env.st.GetAttachment(env.id)
	require.NoError(t, err)
	originalSave := env.server.saveAttachment
	env.server.saveAttachment = func(row *store.Attachment) error {
		if row.PolicyDegradedReason == policyMutationInterrupted {
			return syscall.EIO
		}
		return originalSave(row)
	}

	err = env.server.Start()
	require.ErrorContains(t, err, "persisting restored degraded attachment")
	assert.Equal(t, 1, env.adopted.closeCallCount())
	assert.Zero(t, env.adopted.detachCallCount())
	assert.DirExists(t, filepath.Join(env.pinRoot, env.id))
	assertRestoreDurableOwnershipRetained(t, env, before)
	env.server.mu.RLock()
	assert.Equal(t, policyMutationInProgress, env.server.attachments[env.id].info.PolicyDegradedReason,
		"failed candidate persistence must leave the retryable in-progress state published")
	env.server.mu.RUnlock()

	// A clean retry re-adopts a fresh userspace handle for the same pins and
	// completes the durable interrupted-state conversion.
	env.server.saveAttachment = originalSave
	env.adopted = &fakeFilter{mode: filter.ModeBlockAll}
	require.NoError(t, env.server.Start())
	t.Cleanup(env.server.Stop)
	row, err := env.st.GetAttachment(env.id)
	require.NoError(t, err)
	assert.Equal(t, policyMutationInterrupted, row.PolicyDegradedReason)
}

// TestRestoreFallsBackWithoutPins: no pin dir (detach_on_stop prior run or
// pre-pinning data) means the old recreate-empty path runs.
func TestRestoreFallsBackWithoutPins(t *testing.T) {
	env := newRestoreEnv(t, 12302, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)

	require.NoError(t, env.server.Start())
	t.Cleanup(env.server.Stop)

	loadPinned, newFilter := env.counts()
	assert.Zero(t, loadPinned, "no pins to adopt")
	assert.Equal(t, 1, newFilter, "must fall back to recreating the filter")
}

// TestRestoreDiscardsPinsWhenTargetGone: pins whose target vanished while
// the daemon was down are defunct; restore must discard them and clean up
// the attachment rather than adopt a zombie.
func TestRestoreDiscardsPinsWhenTargetGone(t *testing.T) {
	env := newRestoreEnv(t, 12303, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
	env.adopted = &fakeFilter{mode: filter.ModeAllowlist}
	env.mkPinDir(t)
	env.server.targetPresence = func(apiv1.AttachmentType, string) (bool, error) { return false, nil }

	require.NoError(t, env.server.Start())
	t.Cleanup(env.server.Stop)

	loadPinned, _ := env.counts()
	assert.Zero(t, loadPinned, "defunct pins must not be adopted")
	assert.NoDirExists(t, filepath.Join(env.pinRoot, env.id), "defunct pin dir must be removed")

	env.server.mu.RLock()
	_, present := env.server.attachments[env.id]
	env.server.mu.RUnlock()
	assert.False(t, present, "attachment for a gone target must be cleaned up")

	rows, err := env.st.GetAllAttachments()
	require.NoError(t, err)
	assert.Empty(t, rows, "store row for a gone target must be deleted")
}

// Missing storage does not establish that pinned enforcement is obsolete.
func TestRestorePreservesOrphanPinDirs(t *testing.T) {
	env := newRestoreEnv(t, 12304, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
	env.adopted = &fakeFilter{mode: filter.ModeAllowlist}
	env.mkPinDir(t)

	orphan := filepath.Join(env.pinRoot, "0198ffff-dead-beef-0000-000000000000")
	require.NoError(t, os.MkdirAll(orphan, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(orphan, "allowed_ipv4"), []byte{}, 0o600))

	require.ErrorContains(t, env.server.Start(), "no matching attachment")

	assert.DirExists(t, orphan, "orphaned enforcement must be preserved")
	assert.DirExists(t, filepath.Join(env.pinRoot, env.id), "live attachment's pin dir must be kept")
}

func TestRestoreRecreatedFilterStaysBlockedUntilResolverIsReady(t *testing.T) {
	env := newRestoreEnv(t, 12367, apiv1.PolicyMode_POLICY_MODE_DISABLED)
	var created *fakeFilter
	env.server.newFilter = func(_, _ string, _ apiv1.AttachmentType, mode apiv1.PolicyMode, _ apiv1.TcDirection, _ uint32) (filter.Filter, error) {
		require.Equal(t, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL, mode)
		created = &fakeFilter{mode: filter.ModeBlockAll}
		return created, nil
	}
	serve := env.server.serveDNSServer
	env.server.serveDNSServer = func(dns *DNSServer) error {
		mode, _, _, _ := created.snapshot()
		require.Equal(t, filter.ModeBlockAll, mode)
		return serve(dns)
	}
	require.NoError(t, env.server.Start())
	t.Cleanup(env.server.Stop)
	mode, _, _, _ := created.snapshot()
	require.Equal(t, filter.ModeDisabled, mode)
}

func TestRestoreDurableCleanupUsesPersistedPinPathAcrossConfigChanges(t *testing.T) {
	tests := []struct {
		name           string
		disablePinning bool
	}{
		{name: "pin_root_changed"},
		{name: "pinning_disabled", disablePinning: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newRestoreEnv(t, 12336, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL)
			oldRoot := canonicalTempDir(t)
			oldPinDir := filepath.Join(oldRoot, env.id)
			require.NoError(t, os.MkdirAll(oldPinDir, 0o700))
			env.persistPinIdentity(t, oldPinDir, true)
			if tt.disablePinning {
				env.server.pinRoot = ""
			}
			stubRestoreWatcher(env.server)

			var removed []string
			env.server.removePinDir = func(path string) error {
				removed = append(removed, path)
				return os.RemoveAll(path)
			}

			require.NoError(t, env.server.Start())
			t.Cleanup(env.server.Stop)
			assert.Equal(t, []string{oldPinDir}, removed)
			assert.NoDirExists(t, oldPinDir)
			rows, err := env.st.GetAllAttachments()
			require.NoError(t, err)
			assert.Empty(t, rows)
			env.server.mu.RLock()
			_, attached := env.server.attachments[env.id]
			_, targeted := env.server.targetIndex["lo"]
			env.server.mu.RUnlock()
			assert.False(t, attached)
			assert.False(t, targeted)
			assert.False(t, env.server.portPool[env.port], "cleanup must release the reserved DNS port")
		})
	}
}

func TestRestoreDurableCleanupFailureRemainsRetryable(t *testing.T) {
	tests := []struct {
		name       string
		failRemove bool
		failDelete bool
	}{
		{name: "pin_removal_failure", failRemove: true},
		{name: "row_deletion_failure", failDelete: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newRestoreEnv(t, 12337, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL)
			oldRoot := canonicalTempDir(t)
			oldPinDir := filepath.Join(oldRoot, env.id)
			require.NoError(t, os.MkdirAll(oldPinDir, 0o700))
			env.persistPinIdentity(t, oldPinDir, true)
			stubRestoreWatcher(env.server)

			removeCalls := 0
			env.server.removePinDir = func(path string) error {
				removeCalls++
				require.Equal(t, oldPinDir, path)
				if tt.failRemove && removeCalls == 1 {
					return syscall.EIO
				}
				return os.RemoveAll(path)
			}
			deleteCalls := 0
			env.server.deleteAttachment = func(id string) error {
				deleteCalls++
				require.Equal(t, env.id, id)
				if tt.failDelete && deleteCalls == 1 {
					return syscall.EIO
				}
				return env.st.DeleteAttachment(id)
			}

			err := env.server.Start()
			require.Error(t, err)
			row, getErr := env.st.GetAttachment(env.id)
			require.NoError(t, getErr)
			assert.True(t, row.CleanupNeeded)
			assert.Equal(t, oldPinDir, row.PinDir)
			env.server.mu.RLock()
			state := env.server.attachments[env.id]
			assert.Same(t, state, env.server.attachments[env.server.targetIndex["lo"]])
			env.server.mu.RUnlock()
			assert.True(t, env.server.portPool[env.port], "failed cleanup must retain the reserved DNS port")

			stubRestoreWatcher(env.server) // abortStart resets watcher seams
			require.NoError(t, env.server.Start())
			t.Cleanup(env.server.Stop)
			_, getErr = env.st.GetAttachment(env.id)
			assert.ErrorIs(t, getErr, sql.ErrNoRows)
			assert.NoDirExists(t, oldPinDir)
			assert.False(t, env.server.portPool[env.port])
			if tt.failRemove {
				assert.Equal(t, 2, removeCalls)
				assert.Equal(t, 1, deleteCalls)
			} else {
				assert.Equal(t, 2, removeCalls, "retry must tolerate the already-removed exact path")
				assert.Equal(t, 2, deleteCalls)
			}
		})
	}
}

func TestRestoreRejectsUnsafePersistedCleanupPinPathsWithoutMutation(t *testing.T) {
	tests := []struct {
		name string
		path func(*testing.T, *restoreEnv) string
	}{
		{name: "filesystem_root", path: func(_ *testing.T, _ *restoreEnv) string { return "/" }},
		{name: "unsafe_root_parent", path: func(_ *testing.T, env *restoreEnv) string { return filepath.Join(string(filepath.Separator), env.id) }},
		{name: "traversal", path: func(t *testing.T, env *restoreEnv) string { return t.TempDir() + "/child/../" + env.id }},
		{name: "wrong_attachment_leaf", path: func(t *testing.T, _ *restoreEnv) string { return filepath.Join(t.TempDir(), "some-other-attachment") }},
		{name: "relative", path: func(_ *testing.T, env *restoreEnv) string { return filepath.Join("pins", env.id) }},
		{name: "symlink_parent", path: func(t *testing.T, env *restoreEnv) string {
			realRoot := t.TempDir()
			link := filepath.Join(t.TempDir(), "linked-root")
			require.NoError(t, os.Symlink(realRoot, link))
			return filepath.Join(link, env.id)
		}},
		{name: "symlink_leaf", path: func(t *testing.T, env *restoreEnv) string {
			root := t.TempDir()
			require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(root, env.id)))
			return filepath.Join(root, env.id)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newRestoreEnv(t, 12338, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL)
			env.persistPinIdentity(t, tt.path(t, env), true)
			removeCalls, deleteCalls := 0, 0
			env.server.removePinDir = func(string) error {
				removeCalls++
				return nil
			}
			env.server.deleteAttachment = func(string) error {
				deleteCalls++
				return nil
			}

			err := env.server.Start()
			require.Error(t, err)
			assert.Zero(t, removeCalls, "invalid persisted identity must never reach recursive removal")
			assert.Zero(t, deleteCalls, "invalid persisted identity must retain its ownership row")
			row, getErr := env.st.GetAttachment(env.id)
			require.NoError(t, getErr)
			assert.True(t, row.CleanupNeeded)
		})
	}
}

func TestRestoreTargetGoneUsesOldPersistedPinRootAndAbortsOnRemovalFailure(t *testing.T) {
	tests := []struct {
		name         string
		removeErr    error
		wantStartErr bool
	}{
		{name: "cleanup_succeeds"},
		{name: "cleanup_fails", removeErr: syscall.EIO, wantStartErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newRestoreEnv(t, 12339, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
			oldRoot := canonicalTempDir(t)
			oldPinDir := filepath.Join(oldRoot, env.id)
			require.NoError(t, os.MkdirAll(oldPinDir, 0o700))
			env.persistPinIdentity(t, oldPinDir, false)
			env.server.targetPresence = func(apiv1.AttachmentType, string) (bool, error) { return false, nil }
			stubRestoreWatcher(env.server)
			newFilterCalls := 0
			env.server.newFilter = func(_, _ string, _ apiv1.AttachmentType, _ apiv1.PolicyMode, _ apiv1.TcDirection, _ uint32) (filter.Filter, error) {
				newFilterCalls++
				return nil, os.ErrNotExist
			}
			var removed []string
			env.server.removePinDir = func(path string) error {
				removed = append(removed, path)
				if tt.removeErr != nil {
					return tt.removeErr
				}
				return os.RemoveAll(path)
			}

			err := env.server.Start()
			if tt.wantStartErr {
				require.Error(t, err)
				assert.Zero(t, newFilterCalls, "ambiguous pin cleanup must prevent replacement attachment")
				require.Len(t, removed, 1)
				assert.Equal(t, oldPinDir, removed[0])
				_, getErr := env.st.GetAttachment(env.id)
				require.NoError(t, getErr)
				assert.DirExists(t, oldPinDir)
				return
			}

			require.NoError(t, err)
			t.Cleanup(env.server.Stop)
			assert.Zero(t, newFilterCalls, "proven target absence must authorize cleanup without probing a replacement filter")
			assert.Equal(t, []string{oldPinDir}, removed,
				"gone-target cleanup removes the proven current pin path once")
			_, getErr := env.st.GetAttachment(env.id)
			assert.ErrorIs(t, getErr, sql.ErrNoRows)
		})
	}
}

func TestRestoreMissingTargetPreservesUncommittedAndFuturePins(t *testing.T) {
	tests := []struct {
		name      string
		inspect   func(string, string) (filter.PinnedSchemaState, error)
		wantCause error
	}{
		{
			name: "uncommitted",
			inspect: func(string, string) (filter.PinnedSchemaState, error) {
				return filter.PinnedSchemaUncommitted, nil
			},
		},
		{
			name: "future",
			inspect: func(string, string) (filter.PinnedSchemaState, error) {
				return filter.PinnedSchemaUncommitted, fmt.Errorf("%w: future marker", filter.ErrPinnedSchemaIncompatible)
			},
			wantCause: filter.ErrPinnedSchemaIncompatible,
		},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newRestoreEnv(t, 12370+i, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
			stubRestoreWatcher(env.server)
			env.mkPinDir(t)
			pinDir := filepath.Join(env.pinRoot, env.id)
			before, err := env.st.GetAttachment(env.id)
			require.NoError(t, err)
			env.server.setTargetIdentityResolver(func(apiv1.AttachmentType, string) (uint64, error) {
				return 0, os.ErrNotExist
			})
			env.server.inspectPinSchema = tt.inspect
			removeCalls, deleteCalls, newFilterCalls := 0, 0, 0
			env.server.removePinDir = func(string) error { removeCalls++; return nil }
			env.server.deleteAttachment = func(string) error { deleteCalls++; return nil }
			env.server.newFilter = func(_, _ string, _ apiv1.AttachmentType, _ apiv1.PolicyMode, _ apiv1.TcDirection, _ uint32) (filter.Filter, error) {
				newFilterCalls++
				return &fakeFilter{}, nil
			}

			err = env.server.Start()
			require.ErrorContains(t, err, "preserving pinned state for missing attachment target")
			if tt.wantCause != nil {
				assert.ErrorIs(t, err, tt.wantCause)
			}
			assert.Zero(t, removeCalls)
			assert.Zero(t, deleteCalls)
			assert.Zero(t, newFilterCalls)
			assertRestoreDurableOwnershipRetained(t, env, before)
			assert.DirExists(t, pinDir)
		})
	}
}

func TestRestoreMissingTargetRemovesDetachedPins(t *testing.T) {
	env := newRestoreEnv(t, 12372, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
	stubRestoreWatcher(env.server)
	env.mkPinDir(t)
	env.server.setTargetIdentityResolver(func(apiv1.AttachmentType, string) (uint64, error) {
		return 0, os.ErrNotExist
	})
	env.server.inspectPinSchema = func(string, string) (filter.PinnedSchemaState, error) { return filter.PinnedSchemaDetached, nil }

	require.NoError(t, env.server.Start())
	t.Cleanup(env.server.Stop)
	assert.NoDirExists(t, filepath.Join(env.pinRoot, env.id))
	rows, err := env.st.GetAllAttachments()
	require.NoError(t, err)
	assert.Empty(t, rows)
}

// The target's name exists, but the loader refuses the pinned links. Only a pin
// set whose links are all detached may give way to a new filter.
func TestRestoreReplacesOnlyDetachedPins(t *testing.T) {
	refused := fmt.Errorf("%w: pinned link exposes no target identity", filter.ErrPinnedSchemaIncompatible)
	tests := []struct {
		name       string
		loadErr    error
		state      filter.PinnedSchemaState
		inspectErr error
		replaced   bool
	}{
		{name: "detached", loadErr: refused, state: filter.PinnedSchemaDetached, replaced: true},
		{name: "live", loadErr: refused, state: filter.PinnedSchemaCurrent},
		{name: "uncommitted", loadErr: refused, state: filter.PinnedSchemaUncommitted},
		{name: "inspection_fails", loadErr: refused, state: filter.PinnedSchemaDetached, inspectErr: syscall.EIO},
		{name: "other_load_error", loadErr: syscall.EIO, state: filter.PinnedSchemaDetached},
		{name: "handles_not_closed", loadErr: errors.Join(refused, filter.ErrPinnedStateCloseFailed), state: filter.PinnedSchemaDetached},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newRestoreEnv(t, 12373+i, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
			stubRestoreWatcher(env.server)
			env.mkPinDir(t)
			pinDir := filepath.Join(env.pinRoot, env.id)
			env.persistPinIdentity(t, pinDir, false)
			before, err := env.st.GetAttachment(env.id)
			require.NoError(t, err)
			env.server.loadPinnedFilter = func(string, string, apiv1.AttachmentType, apiv1.TcDirection) (filter.Filter, error) {
				return nil, tt.loadErr
			}
			env.server.inspectPinSchema = func(string, string) (filter.PinnedSchemaState, error) { return tt.state, tt.inspectErr }

			err = env.server.Start()
			_, newFilterCalls := env.counts()
			if !tt.replaced {
				require.ErrorIs(t, err, tt.loadErr)
				assert.Zero(t, newFilterCalls)
				assert.DirExists(t, pinDir)
				assertRestoreDurableOwnershipRetained(t, env, before)
				return
			}
			require.NoError(t, err)
			t.Cleanup(env.server.Stop)
			assert.NoDirExists(t, pinDir)
			require.Equal(t, 1, newFilterCalls)
			env.server.mu.RLock()
			state := env.server.attachments[env.id]
			env.server.mu.RUnlock()
			require.NotNil(t, state)
			assert.Same(t, filter.Filter(env.created[0]), state.filter)
			mode, err := env.created[0].GetMode()
			require.NoError(t, err)
			assert.Equal(t, filter.ModeAllowlist, mode)
		})
	}
}

func TestRestoreAmbiguousPinnedAdoptionFailureAbortsWithoutRemovingPins(t *testing.T) {
	tests := []struct {
		name             string
		port             int
		loadErr          error
		returnPartial    bool
		partialCloseErr  error
		wantCause        error
		wantCloseFailure bool
	}{
		{name: "io", port: 12340, loadErr: syscall.EIO, returnPartial: true, wantCause: syscall.EIO},
		{name: "permission", port: 12353, loadErr: syscall.EACCES, wantCause: syscall.EACCES},
		{name: "cgroup_wrong_kind_link_metadata", port: 12359, loadErr: fmt.Errorf("%w: pinned link has no cgroup metadata", filter.ErrPinnedSchemaIncompatible), wantCause: filter.ErrPinnedSchemaIncompatible},
		{name: "tcx_wrong_kind_link_metadata", port: 12360, loadErr: fmt.Errorf("%w: pinned link has no TCX metadata", filter.ErrPinnedSchemaIncompatible), wantCause: filter.ErrPinnedSchemaIncompatible},
		{
			name:             "discardable_primary_with_returned_partial_close_failure",
			port:             12357,
			loadErr:          fmt.Errorf("%w: required map missing", filter.ErrPinnedStateInvalid),
			returnPartial:    true,
			partialCloseErr:  syscall.EIO,
			wantCause:        syscall.EIO,
			wantCloseFailure: true,
		},
		{
			name: "discardable_primary_with_loader_propagated_close_failure",
			port: 12358,
			loadErr: errors.Join(
				fmt.Errorf("%w: required map missing", filter.ErrPinnedStateInvalid),
				fmt.Errorf("%w: %w", filter.ErrPinnedStateCloseFailed, syscall.EIO),
			),
			wantCause:        filter.ErrPinnedStateCloseFailed,
			wantCloseFailure: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newRestoreEnv(t, tt.port, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
			oldRoot := canonicalTempDir(t)
			oldPinDir := filepath.Join(oldRoot, env.id)
			require.NoError(t, os.MkdirAll(oldPinDir, 0o700))
			env.persistPinIdentity(t, oldPinDir, false)
			before, err := env.st.GetAttachment(env.id)
			require.NoError(t, err)
			stubRestoreWatcher(env.server)
			var partial *fakeFilter
			if tt.returnPartial {
				partial = &fakeFilter{mode: filter.ModeAllowlist}
				partial.setCloseErr(tt.partialCloseErr)
			}
			env.server.loadPinnedFilter = func(string, string, apiv1.AttachmentType, apiv1.TcDirection) (filter.Filter, error) {
				if partial == nil {
					return nil, tt.loadErr
				}
				return partial, tt.loadErr
			}
			removeCalls, newFilterCalls := 0, 0
			env.server.removePinDir = func(string) error { removeCalls++; return nil }
			env.server.newFilter = func(_, _ string, _ apiv1.AttachmentType, _ apiv1.PolicyMode, _ apiv1.TcDirection, _ uint32) (filter.Filter, error) {
				newFilterCalls++
				return &fakeFilter{}, nil
			}

			err = env.server.Start()
			require.ErrorContains(t, err, "re-adopting pinned BPF state")
			assert.ErrorIs(t, err, tt.wantCause)
			if tt.wantCloseFailure {
				assert.ErrorIs(t, err, syscall.EIO)
				assert.ErrorIs(t, err, filter.ErrPinnedStateInvalid)
			}
			assert.Zero(t, removeCalls, "ambiguous adoption failure must preserve potentially live pins")
			assert.Zero(t, newFilterCalls, "ambiguous adoption failure must not attach a replacement")
			if partial != nil {
				assert.Equal(t, 1, partial.closeCallCount(), "partial adoption handles must close without unpinning")
				assert.Zero(t, partial.detachCallCount())
			}
			assertRestoreDurableOwnershipRetained(t, env, before)
			assert.DirExists(t, oldPinDir)
			assertDNSPortFree(t, env.port)
		})
	}
}

func TestRestoreExplicitInvalidPinsAbortIfExactRemovalFails(t *testing.T) {
	env := newRestoreEnv(t, 12354, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
	oldRoot := canonicalTempDir(t)
	oldPinDir := filepath.Join(oldRoot, env.id)
	require.NoError(t, os.MkdirAll(oldPinDir, 0o700))
	env.persistPinIdentity(t, oldPinDir, false)
	before, err := env.st.GetAttachment(env.id)
	require.NoError(t, err)
	stubRestoreWatcher(env.server)
	env.server.loadPinnedFilter = func(string, string, apiv1.AttachmentType, apiv1.TcDirection) (filter.Filter, error) {
		return nil, fmt.Errorf("%w: required policy map is missing", filter.ErrPinnedStateInvalid)
	}
	removeCalls, newFilterCalls := 0, 0
	env.server.removePinDir = func(path string) error {
		removeCalls++
		require.Equal(t, oldPinDir, path)
		return syscall.EIO
	}
	env.server.newFilter = func(_, _ string, _ apiv1.AttachmentType, _ apiv1.PolicyMode, _ apiv1.TcDirection, _ uint32) (filter.Filter, error) {
		newFilterCalls++
		return &fakeFilter{}, nil
	}

	err = env.server.Start()
	require.ErrorContains(t, err, "removing unusable pin dir")
	assert.Equal(t, 1, removeCalls)
	assert.Zero(t, newFilterCalls)
	assertRestoreDurableOwnershipRetained(t, env, before)
	assert.DirExists(t, oldPinDir)
}

func TestRestoreInvalidPinsRecreateButTCMismatchPreserves(t *testing.T) {
	tests := []struct {
		name    string
		port    int
		loadErr error
	}{
		{
			name:    "structurally_incomplete",
			port:    12355,
			loadErr: fmt.Errorf("%w: required link is missing: %w", filter.ErrPinnedStateInvalid, os.ErrNotExist),
		},
		{
			name:    "target_reincarnated",
			port:    12356,
			loadErr: fmt.Errorf("%w: old ifindex no longer names target", filter.ErrPinnedTargetMismatch),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newRestoreEnv(t, tt.port, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
			oldPinDir := filepath.Join(env.pinRoot, env.id)
			require.NoError(t, os.MkdirAll(oldPinDir, 0o700))
			env.persistPinIdentity(t, oldPinDir, false)
			stubRestoreWatcher(env.server)
			env.server.loadPinnedFilter = func(string, string, apiv1.AttachmentType, apiv1.TcDirection) (filter.Filter, error) {
				return nil, tt.loadErr
			}
			var removed []string
			env.server.removePinDir = func(path string) error {
				removed = append(removed, path)
				return os.RemoveAll(path)
			}

			if errors.Is(tt.loadErr, filter.ErrPinnedTargetMismatch) {
				require.ErrorIs(t, env.server.Start(), filter.ErrPinnedTargetMismatch)
				require.Empty(t, removed)
				require.DirExists(t, oldPinDir)
				require.Empty(t, env.created)
				_, err := env.st.GetAttachment(env.id)
				require.NoError(t, err)
				return
			}
			require.NoError(t, env.server.Start())
			t.Cleanup(env.server.Stop)
			assert.Equal(t, []string{oldPinDir}, removed)
			assert.NoDirExists(t, oldPinDir)
			loadPinnedCalls, newFilterCalls := env.counts()
			assert.Zero(t, loadPinnedCalls, "overridden loader owns its own call accounting")
			assert.Equal(t, 1, newFilterCalls)
			require.Len(t, env.created, 1)
			env.server.mu.RLock()
			state := env.server.attachments[env.id]
			env.server.mu.RUnlock()
			require.NotNil(t, state)
			assert.Same(t, filter.Filter(env.created[0]), state.filter)
			_, getErr := env.st.GetAttachment(env.id)
			require.NoError(t, getErr)
		})
	}
}

// While the pinned cgroup exists, its ID decides which cgroup a row belongs to.
// Afterwards the saved path does.
func TestRestoredCgroupPath(t *testing.T) {
	const saved, realPath, other = "/saved", "/real", "/other"
	missing := errors.New("no such path")
	for _, tt := range []struct {
		name      string
		pinnedID  uint64
		pinnedErr error
		findErr   error
		realID    uint64 // the cgroup that realPath leads to
		leadsTo   string // where saved leads, to cgroup 9
		hidden    bool   // leadsTo leads to another cgroup in the daemon's mounts
		noPins    bool
		want      string
	}{
		{name: "found_by_id", pinnedID: 7, realID: 7, leadsTo: other, want: realPath},
		{name: "found_but_unreachable", pinnedID: 7, realID: 8, leadsTo: other, want: saved},
		{name: "lookup_fails", pinnedID: 7, findErr: syscall.EPERM, leadsTo: other, want: saved},
		{name: "links_unreadable", pinnedErr: syscall.EIO, leadsTo: other, want: saved},
		{name: "deleted_and_path_missing", pinnedID: 7, findErr: filter.ErrCgroupGone, want: saved},
		{name: "deleted_and_created_again", pinnedID: 7, findErr: filter.ErrCgroupGone, leadsTo: saved, want: saved},
		{name: "deleted_and_path_leads_elsewhere", pinnedID: 7, findErr: filter.ErrCgroupGone, leadsTo: other, want: other},
		{name: "detached_and_path_leads_elsewhere", leadsTo: other, want: other},
		{name: "no_pins", noPins: true, leadsTo: other, want: other},
		{name: "path_of_another_mount_namespace", noPins: true, leadsTo: other, hidden: true, want: saved},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pinDir := "/pins"
			if tt.noPins {
				pinDir = ""
			}
			s := &Server{
				pinnedCgroupID: func(string) (uint64, error) { return tt.pinnedID, tt.pinnedErr },
				findCgroup:     func(uint64, string) (string, error) { return realPath, tt.findErr },
				targetIdentity: func(_ apiv1.AttachmentType, path string) (uint64, error) {
					switch {
					case path == realPath:
						return tt.realID, nil
					case path == tt.leadsTo && !tt.hidden:
						return 9, nil
					}
					return 8, nil
				},
				openCgroup: func(string) (*os.File, string, uint64, error) {
					if tt.leadsTo == "" {
						return nil, "", 0, missing
					}
					return nil, tt.leadsTo, 9, nil
				},
			}
			assert.Equal(t, tt.want, s.restoredCgroupPath(pinDir, saved))
		})
	}
}

// Another cgroup is at the target path. The old pins may go only when the
// inspection finds that the original cgroup is gone.
func TestRestoreReplacedCgroupKeepsPinsOfLiveOriginal(t *testing.T) {
	alive := errors.New("cgroup 7 still exists")
	for i, tt := range []struct {
		name       string
		inspectErr error
	}{{name: "original_gone"}, {name: "original_alive", inspectErr: alive}} {
		t.Run(tt.name, func(t *testing.T) {
			env := newRestoreEnv(t, 12390+i, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
			stubRestoreWatcher(env.server)
			env.mkPinDir(t)
			pinDir := filepath.Join(env.pinRoot, env.id)
			env.server.mu.Lock()
			info := env.server.attachments[env.id].info
			info.Type, info.PinDir, info.PinPathKnown = apiv1.AttachmentType_ATTACHMENT_TYPE_CGROUP.String(), pinDir, true
			env.server.mu.Unlock()
			require.NoError(t, env.st.SaveAttachment(info))
			before, err := env.st.GetAttachment(env.id)
			require.NoError(t, err)
			mismatch := fmt.Errorf("%w: another cgroup", filter.ErrPinnedTargetMismatch)
			env.server.loadPinnedFilter = func(string, string, apiv1.AttachmentType, apiv1.TcDirection) (filter.Filter, error) {
				return nil, mismatch
			}
			env.server.inspectPinSchema = func(dir, target string) (filter.PinnedSchemaState, error) {
				assert.Equal(t, pinDir, dir)
				assert.Equal(t, before.Target, target)
				return filter.PinnedSchemaCurrent, tt.inspectErr
			}

			err = env.server.Start()
			_, newFilterCalls := env.counts()
			if tt.inspectErr != nil {
				require.ErrorIs(t, err, alive)
				require.ErrorIs(t, err, filter.ErrPinnedTargetMismatch)
				assert.Zero(t, newFilterCalls)
				assert.DirExists(t, pinDir)
				assertRestoreDurableOwnershipRetained(t, env, before)
				return
			}
			require.NoError(t, err)
			t.Cleanup(env.server.Stop)
			assert.Equal(t, 1, newFilterCalls)
			assert.NoDirExists(t, pinDir)
		})
	}
}

func TestRestoreAmbiguousTargetStateNeverCleansOrRecreates(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*restoreEnv)
	}{
		{name: "identity_lookup", configure: func(env *restoreEnv) {
			env.server.setTargetIdentityResolver(func(apiv1.AttachmentType, string) (uint64, error) { return 0, syscall.EIO })
		}},
		{name: "presence_lookup", configure: func(env *restoreEnv) {
			env.server.targetPresence = func(apiv1.AttachmentType, string) (bool, error) { return false, syscall.EIO }
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newRestoreEnv(t, 12341, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
			pinDir := filepath.Join(env.pinRoot, env.id)
			require.NoError(t, os.MkdirAll(pinDir, 0o700))
			env.persistPinIdentity(t, pinDir, false)
			stubRestoreWatcher(env.server)
			tt.configure(env)
			removeCalls, deleteCalls, newFilterCalls := 0, 0, 0
			env.server.removePinDir = func(string) error { removeCalls++; return nil }
			env.server.deleteAttachment = func(string) error { deleteCalls++; return nil }
			env.server.newFilter = func(_, _ string, _ apiv1.AttachmentType, _ apiv1.PolicyMode, _ apiv1.TcDirection, _ uint32) (filter.Filter, error) {
				newFilterCalls++
				return &fakeFilter{}, nil
			}

			err := env.server.Start()
			require.Error(t, err)
			assert.Zero(t, removeCalls)
			assert.Zero(t, deleteCalls)
			assert.Zero(t, newFilterCalls)
			_, getErr := env.st.GetAttachment(env.id)
			require.NoError(t, getErr)
			assert.DirExists(t, pinDir)
		})
	}
}

func TestRestoreOrphanScanFailuresAbortStartup(t *testing.T) {
	env := newRestoreEnv(t, 12342, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
	env.adopted = &fakeFilter{mode: filter.ModeAllowlist}
	env.mkPinDir(t)
	env.persistPinIdentity(t, filepath.Join(env.pinRoot, env.id), false)
	env.server.readPinRoot = func(string) ([]os.DirEntry, error) { return nil, syscall.EIO }
	require.ErrorIs(t, env.server.Start(), syscall.EIO)
	assert.DirExists(t, filepath.Join(env.pinRoot, env.id))
	_, err := env.st.GetAttachment(env.id)
	require.NoError(t, err)
	assert.Equal(t, 1, env.adopted.closeCallCount())
	assert.Zero(t, env.adopted.detachCallCount())
}

func TestRestorePreservesUncommittedCrashPartialOrphan(t *testing.T) {
	env := newRestoreEnv(t, 12352, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
	env.adopted = &fakeFilter{mode: filter.ModeAllowlist}
	env.mkPinDir(t)
	env.persistPinIdentity(t, filepath.Join(env.pinRoot, env.id), false)
	orphan := filepath.Join(env.pinRoot, "crash-partial")
	require.NoError(t, os.MkdirAll(orphan, 0o700))
	env.server.inspectPinSchema = func(path, _ string) (filter.PinnedSchemaState, error) {
		if path == orphan {
			return filter.PinnedSchemaUncommitted, nil
		}
		return filter.PinnedSchemaCurrent, nil
	}
	removeCalls := 0
	env.server.removePinDir = func(path string) error {
		if path == orphan {
			removeCalls++
		}
		return os.RemoveAll(path)
	}

	err := env.server.Start()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no matching attachment")
	assert.Zero(t, removeCalls, "possible live partial enforcement must never be unpinned")
	assert.DirExists(t, orphan)
	assert.Equal(t, 1, env.adopted.closeCallCount(), "startup abort closes adopted handles but retains pins")
}

func TestRestoreSameIDCurrentRootDirectoryIsOrphanWhenLiveRowOwnsOldRoot(t *testing.T) {
	env := newRestoreEnv(t, 12343, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
	oldRoot := canonicalTempDir(t)
	oldPinDir := filepath.Join(oldRoot, env.id)
	currentSameIDDir := filepath.Join(env.pinRoot, env.id)
	require.NoError(t, os.MkdirAll(oldPinDir, 0o700))
	require.NoError(t, os.MkdirAll(currentSameIDDir, 0o700))
	env.persistPinIdentity(t, oldPinDir, false)
	env.adopted = &fakeFilter{mode: filter.ModeAllowlist}
	var removed []string
	env.server.removePinDir = func(path string) error {
		removed = append(removed, path)
		return os.RemoveAll(path)
	}

	require.ErrorContains(t, env.server.Start(), "no matching attachment")
	assert.Empty(t, removed)
	assert.DirExists(t, oldPinDir)
	assert.DirExists(t, currentSameIDDir)
	loadPinned, newFilter := env.counts()
	assert.Equal(t, 1, loadPinned)
	assert.Zero(t, newFilter)
}

// TestStopTeardownRespectsDetachOnStop: default keep-enforcing Stop must
// Close (pins survive); detach_on_stop must Detach (pins destroyed).
func TestStopTeardownRespectsDetachOnStop(t *testing.T) {
	t.Run("default_keep_enforcing", func(t *testing.T) {
		env := newRestoreEnv(t, 12305, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
		env.adopted = &fakeFilter{mode: filter.ModeAllowlist}
		env.mkPinDir(t)
		require.NoError(t, env.server.Start())

		env.server.Stop()
		assert.Equal(t, 1, env.adopted.closeCallCount(), "stop must close the filter")
		assert.Zero(t, env.adopted.detachCallCount(), "default stop must NOT detach (pins keep enforcing)")
	})

	t.Run("detach_on_stop", func(t *testing.T) {
		env := newRestoreEnv(t, 12306, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
		env.adopted = &fakeFilter{mode: filter.ModeAllowlist}
		env.mkPinDir(t)
		env.server.detachOnStop = true
		require.NoError(t, env.server.Start())

		env.server.Stop()
		assert.Equal(t, 1, env.adopted.detachCallCount(), "detach_on_stop must detach the filter")
	})
}

func TestRestoreDNSRollbackRequiresFullRecovery(t *testing.T) {
	env := newRestoreEnv(t, 17446, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST)
	env.mkPinDir(t)
	env.adopted = &fakeFilter{mode: filter.ModeAllowlist, dnsAllowed: []string{"192.0.2.1"}}
	s := env.server
	require.NoError(t, s.Start())
	env.adopted.dnsRemoveErr = filter.ErrDNSAllowRollback
	update := &apiv1.BulkUpdate{Mode: apiv1.PolicyMode_POLICY_MODE_ALLOWLIST}
	require.ErrorIs(t, s.ApplyRules(env.id, update), filter.ErrDNSAllowRollback)
	s.Stop()
	require.NoError(t, env.st.Close())

	// Reopen SQLite and model a residual physical key, even on the second
	// restart after an interrupted recovery.
	for attempt := 0; attempt < 2; attempt++ {
		st, err := store.New(env.dbPath)
		require.NoError(t, err)
		server, err := NewServer(s.cfg, st, zerolog.Nop(), "restart")
		require.NoError(t, err)
		server.setTargetIdentityResolver(s.targetIdentity)
		server.ensurePinRoot = s.ensurePinRoot
		server.validatePinRoot = s.validatePinRoot
		server.targetPresence = s.targetPresence
		server.loadPinnedFilter = s.loadPinnedFilter
		env.adopted = &fakeFilter{mode: filter.ModeBlockAll, dnsAllowed: []string{"192.0.2.1"}}
		require.NoError(t, server.Start())
		inspection, err := server.GetRules(context.Background(), &apiv1.GetRulesRequest{Id: env.id})
		require.NoError(t, err)
		require.Equal(t, policyDegradedDNSRollback, inspection.PolicyDegradedReason)
		require.ErrorIs(t, server.SetFilterMode(env.id, update.Mode), errPolicyDegraded)
		if attempt == 0 {
			env.adopted.dnsRemoveErr = syscall.EIO
			require.ErrorIs(t, server.ApplyRules(env.id, update), syscall.EIO)
			mode, err := env.adopted.GetMode()
			require.NoError(t, err)
			require.Equal(t, filter.ModeBlockAll, mode)
		} else {
			require.NoError(t, server.ApplyRules(env.id, update))
			keys, _ := env.adopted.dnsSnapshot()
			require.Empty(t, keys)
			row, err := st.GetAttachment(env.id)
			require.NoError(t, err)
			require.Empty(t, row.PolicyDegradedReason)
			require.Equal(t, update.Mode.String(), row.Mode)
		}
		server.Stop()
		require.NoError(t, st.Close())
	}
}

func TestRestoreMissingDenylistWaitsForReplay(t *testing.T) {
	env := newRestoreEnv(t, 17447, apiv1.PolicyMode_POLICY_MODE_DENYLIST)
	require.NoError(t, env.server.Start())
	defer env.server.Stop()
	mode, _, _, _ := env.created[0].snapshot()
	require.Equal(t, filter.ModeBlockAll, mode)
	row, err := env.st.GetAttachment(env.id)
	require.NoError(t, err)
	require.Equal(t, policyDegradedMissingDenies, row.PolicyDegradedReason)
	require.ErrorIs(t, env.server.SetFilterMode(env.id, apiv1.PolicyMode_POLICY_MODE_DISABLED), errPolicyDegraded)
	cp := NewControlPlaneClient("", env.server, zerolog.Nop(), nil, time.Second, nil)
	dispatchRestoreAck(t, cp, env.id, 1, &apiv1.SubscribedAck{Mode: apiv1.PolicyMode_POLICY_MODE_DENYLIST, DenyCidrs: []*apiv1.CIDREntry{{Cidr: "192.0.2.0/24"}}})
	mode, _, denies, _ := env.created[0].snapshot()
	require.Equal(t, filter.ModeDenylist, mode)
	require.Equal(t, []string{"192.0.2.0/24"}, denies)
	row, err = env.st.GetAttachment(env.id)
	require.NoError(t, err)
	require.Empty(t, row.PolicyDegradedReason)
}

func TestDNSRollbackPersistenceFailureStopsAdmission(t *testing.T) {
	s, _, id, ff, resolver := newTestServerWithAttachment(t)
	require.NoError(t, s.ReplaceDNSRules(id, apiv1.DnsMode_DNS_MODE_ALLOWLIST, []*apiv1.DomainEntry{{Domain: "test.example"}}, nil))
	require.NoError(t, resolver.addIPToFilter("test.example", net.ParseIP("192.0.2.2"), 32, 60))
	ff.dnsRemoveErr = filter.ErrDNSAllowRollback
	s.saveAttachment = func(*store.Attachment) error { return syscall.EIO }
	err := s.RemoveDomain(id, "test.example")
	require.ErrorIs(t, err, syscall.EIO)
	require.ErrorIs(t, err, filter.ErrDNSAllowRollback)
	require.ErrorContains(t, s.SetFilterMode(id, apiv1.PolicyMode_POLICY_MODE_DISABLED), "stopping")
}

func TestInterruptedInitialActivationRequiresReplay(t *testing.T) {
	env := newRestoreEnv(t, 17448, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL)
	env.mkPinDir(t)
	// Crash after staging forwarding DNS and a mode write, before commit.
	env.adopted = &fakeFilter{mode: filter.ModeDenylist}
	row := env.server.attachments[env.id].info
	row.PolicyDegradedReason = policyInitialPending
	row.DnsMode = apiv1.DnsMode_DNS_MODE_DISABLED.String()
	require.NoError(t, env.st.SaveAttachment(row))
	require.NoError(t, env.server.Start())
	defer env.server.Stop()
	r, err := env.server.GetRules(context.Background(), &apiv1.GetRulesRequest{Id: env.id})
	require.NoError(t, err)
	require.Equal(t, policyMutationInterrupted, r.PolicyDegradedReason)
	require.Equal(t, apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL, r.Mode)
	require.Equal(t, apiv1.DnsMode_DNS_MODE_ALLOWLIST, r.Dns.Mode)
	require.ErrorIs(t, env.server.SetFilterMode(env.id, apiv1.PolicyMode_POLICY_MODE_DISABLED), errPolicyDegraded)
	require.NoError(t, env.server.ApplyRules(env.id, &apiv1.BulkUpdate{Mode: apiv1.PolicyMode_POLICY_MODE_DISABLED}))
}
