package daemon

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"path/filepath"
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

	"github.com/danthegoodman1/netfence/internal/config"
	"github.com/danthegoodman1/netfence/internal/store"
	"github.com/danthegoodman1/netfence/pkg/filter"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

const orderTestPort = 13200

func orderID(i int) string { return fmt.Sprintf("order-%03d", i) }

// startRestoredFleet starts a daemon over n persisted attachments. Resolvers
// and their sockets are real; filters are fakes.
func startRestoredFleet(t *testing.T, n int, dnsMode func(i int) apiv1.DnsMode) *Server {
	t.Helper()
	st, err := store.New(filepath.Join(t.TempDir(), "netfence.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	for i := range n {
		require.NoError(t, st.SaveAttachment(&store.Attachment{
			ID: orderID(i), Target: orderID(i), Type: apiv1.AttachmentType_ATTACHMENT_TYPE_TC.String(),
			Mode: apiv1.PolicyMode_POLICY_MODE_ALLOWLIST.String(), DnsMode: dnsMode(i).String(),
			DnsAddress: net.JoinHostPort("127.0.0.1", strconv.Itoa(orderTestPort+i)), AttachedAt: time.Now().UTC(),
		}))
	}
	s, err := NewServer(&config.Config{
		DNS: config.DNSConfig{ListenAddr: "127.0.0.1", PortMin: orderTestPort, PortMax: orderTestPort + n - 1, Upstream: startTestUpstream(t)},
	}, st, zerolog.Nop(), "test")
	require.NoError(t, err)
	s.setTargetIdentityResolver(func(apiv1.AttachmentType, string) (uint64, error) { return 1, nil })
	s.startWatcher, s.stopWatcher = func() error { return nil }, func() {}
	s.watchTarget = func(apiv1.AttachmentType, string, uint64) (watchToken, error) { return watchToken{}, nil }
	s.newFilter = func(_, _ string, _ apiv1.AttachmentType, mode apiv1.PolicyMode, _ apiv1.TcDirection, _ uint32) (filter.Filter, error) {
		return &fakeFilter{mode: apiModeToFilterMode(mode)}, nil
	}
	require.NoError(t, s.Start())
	t.Cleanup(s.Stop)
	return s
}

func filteringDNS(int) apiv1.DnsMode { return apiv1.DnsMode_DNS_MODE_ALLOWLIST }

func askOrderResolver(i int) (rcode int, err error) {
	resp, _, err := (&dns.Client{Timeout: 5 * time.Second}).Exchange(
		new(dns.Msg).SetQuestion("example.com.", dns.TypeA), net.JoinHostPort("127.0.0.1", strconv.Itoa(orderTestPort+i)))
	if err != nil {
		return 0, err
	}
	return resp.Rcode, nil
}

func requireRestoreRefused(t *testing.T, indexes ...int) {
	t.Helper()
	for _, i := range indexes {
		rcode, err := askOrderResolver(i)
		require.NoError(t, err)
		require.Equal(t, dns.RcodeRefused, rcode)
	}
}

// requireWaitingTurns checks that every other declaration, starting with the
// first, went to the first of refused not declared before it.
func requireWaitingTurns(t *testing.T, declared []string, refused ...int) {
	t.Helper()
	for i := 0; i < min(len(declared), 2*maxWaitingTurns); i += 2 {
		for len(refused) > 0 && slices.Contains(declared[:i], orderID(refused[0])) {
			refused = refused[1:]
		}
		if len(refused) == 0 {
			return
		}
		require.Equal(t, orderID(refused[0]), declared[i], "declaration %d", i+1)
	}
}

func orderAck(c *ControlPlaneClient, id string, epoch uint64) {
	c.handleCommandForEpoch(&apiv1.ControlCommand{Id: id, Command: &apiv1.ControlCommand_SubscribedAck{SubscribedAck: &apiv1.SubscribedAck{
		Mode: apiv1.PolicyMode_POLICY_MODE_ALLOWLIST,
		Dns:  &apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_ALLOWLIST, AllowDomains: []*apiv1.DomainEntry{{Domain: "example.com"}}},
	}}}, epoch)
}

// orderConn is one connection's sender over a scripted stream.
type orderConn struct {
	t      *testing.T
	c      *ControlPlaneClient
	epoch  uint64
	stream *scriptedBidiClient
	stop   func()
}

func startOrderConn(t *testing.T, c *ControlPlaneClient, epoch uint64) *orderConn {
	c.sendEpoch.Store(epoch)
	ctx, cancel := context.WithCancel(context.Background())
	conn := &orderConn{t: t, c: c, epoch: epoch, stream: &scriptedBidiClient{ctx: ctx}}
	done := make(chan struct{})
	go func() { defer close(done); c.sendLoop(ctx, conn.stream, epoch, make(chan error, 1)) }()
	conn.stop = sync.OnceFunc(func() {
		cancel()
		waitDone(t, done, "sender did not stop")
		c.cancelRestoreSubscriptions(epoch, errors.New("disconnected"))
	})
	t.Cleanup(conn.stop)
	return conn
}

func (o *orderConn) declared() []string {
	var ids []string
	for _, event := range o.stream.snapshot() {
		if sub := event.GetSubscribed(); sub != nil {
			ids = append(ids, sub.Id)
		}
	}
	return ids
}

func (o *orderConn) waitDeclared(n int) []string {
	o.t.Helper()
	require.Eventually(o.t, func() bool { return len(o.declared()) >= n }, 10*time.Second, time.Millisecond)
	got := o.declared()
	require.Len(o.t, got, n)
	return got
}

// ackAll answers every declaration until n have arrived, each a different ID.
func (o *orderConn) ackAll(acked, n int) []string {
	o.t.Helper()
	for ; acked < n; acked++ {
		require.Eventually(o.t, func() bool { return len(o.declared()) > acked }, 10*time.Second, 100*time.Microsecond)
		orderAck(o.c, o.declared()[acked], o.epoch)
	}
	got := o.waitDeclared(n)
	seen := make(map[string]bool, n)
	for _, id := range got {
		require.False(o.t, seen[id], "%s declared twice on one connection", id)
		seen[id] = true
	}
	return got
}

func undeclared(n int, declared []string) (out []int) {
	seen := make(map[string]bool)
	for _, id := range declared {
		seen[id] = true
	}
	for i := range n {
		if !seen[orderID(i)] {
			out = append(out, i)
		}
	}
	return out
}

// The queue moves no attachment back more than maxWaitingTurns places, or past
// twice its place in map order, for any mix of waiting, new and removed ones.
func TestRestoreQueueLimitsHowFarAttachmentsMoveBack(t *testing.T) {
	const n = 1000
	for _, waiting := range []int{0, 1, 20, maxWaitingTurns + 1, 300, 500, 900, n} {
		for _, tc := range []struct {
			name            string
			removed, starts int // of each 100 places, removals and new waiting ones
		}{{"steady", 0, 0}, {"removals", 60, 0}, {"arrivals", 0, 50}, {"both", 60, 50}} {
			t.Run(fmt.Sprintf("waiting_%d/%s", waiting, tc.name), func(t *testing.T) {
				rng := rand.New(rand.NewPCG(uint64(waiting), 1))
				s := &Server{attachments: make(map[string]*attachmentState)}
				var refused []string
				refuse := func(i int) {
					refused = append(refused, orderID(i))
					s.noteRefusedRestore(orderID(i))
				}
				for i := range n {
					s.attachments[orderID(i)] = &attachmentState{needsResync: true}
				}
				for i := range waiting {
					refuse(i)
				}
				q := s.newRestoreQueue()
				mapOrder := q.candidates
				place, removed := make(map[string]int, n), make(map[string]bool)
				starts := rng.Perm(n - waiting)
				turns := 0
				for !q.empty() {
					id := q.next().id
					if place[id] > 0 {
						t.Fatalf("%s handed out twice", id)
					}
					if removed[id] {
						continue
					}
					q.declared()
					place[id] = len(place) + 1
					if place[id] == 2*turns+1 && turns < maxWaitingTurns {
						for len(refused) > 0 && (removed[refused[0]] || place[refused[0]] > 0 && refused[0] != id) {
							refused = refused[1:]
						}
						if len(refused) > 0 {
							if refused[0] != id {
								t.Fatalf("waiting turn %d went to %s, not %s", turns+1, id, refused[0])
							}
							turns++
						}
					}
					if rng.IntN(100) < tc.removed {
						removed[orderID(rng.IntN(n))] = true
					}
					if rng.IntN(100) < tc.starts && len(starts) > 0 {
						refuse(waiting + starts[0])
						starts = starts[1:]
					}
				}
				var before []int // sorted places of the attachments ahead in map order
				for _, candidate := range mapOrder {
					at := place[candidate.id]
					if at == 0 {
						require.True(t, removed[candidate.id], "%s never handed out", candidate.id)
						continue
					}
					i, _ := slices.BinarySearch(before, at)
					before = slices.Insert(before, i, at)
					if p := i + 1; at > p+min(p, maxWaitingTurns) {
						t.Fatalf("place %d in map order moved back to %d", p, at)
					}
				}
			})
		}
	}
}

// A stream that keeps dropping draws on one budget of waiting turns.
func TestRestoreLimitsWaitingTurnsAcrossConnections(t *testing.T) {
	const n, waiting, perConnection = 400, 300, 10
	s := &Server{attachments: make(map[string]*attachmentState)}
	for i := range n {
		s.attachments[orderID(i)] = &attachmentState{needsResync: true}
	}
	for i := range waiting {
		s.noteRefusedRestore(orderID(i))
	}
	turns := 0
	for len(s.attachments) > 0 {
		q := s.newRestoreQueue()
		for i := 0; i < perConnection && !q.empty(); i++ {
			id := q.next().id
			q.declared()
			if q.waitingTurn {
				turns++
			}
			delete(s.attachments, id)
		}
	}
	require.Equal(t, maxWaitingTurns, turns)
}

func TestRestoreGivesRefusedResolversEveryOtherTurn(t *testing.T) {
	const n = 100
	s := startRestoredFleet(t, n, filteringDNS)
	c := NewControlPlaneClient("", s, zerolog.Nop(), nil, time.Minute, nil)

	// Queries before the connection set the order; repeats change nothing.
	requireRestoreRefused(t, 71, 3, 71, 98, 3, 71, 40, 12)
	conn := startOrderConn(t, c, 1)
	declared := conn.waitDeclared(maxPendingRestores)
	requireWaitingTurns(t, declared, 71, 3, 98, 40, 12)

	// Queries during the connection take every other free slot, in order.
	waiting := undeclared(n, declared)
	requireRestoreRefused(t, waiting[9], waiting[4], waiting[9], waiting[9])
	acked := 0
	for ; acked < 3; acked++ {
		orderAck(c, declared[acked], 1)
		declared = conn.waitDeclared(maxPendingRestores + acked + 1)
	}
	requireWaitingTurns(t, declared[maxPendingRestores:], waiting[9], waiting[4])

	conn.ackAll(acked, n)
	require.Empty(t, s.restoreCandidates())
	rcode, err := askOrderResolver(waiting[9])
	require.NoError(t, err)
	require.Equal(t, dns.RcodeSuccess, rcode)
}

// Most workloads query without pause while the control plane answers one
// declaration at a time. Every quiet attachment is still declared.
func TestRestoreReachesQuietAttachmentsUnderQueryFlood(t *testing.T) {
	const n, active = 100, 90
	s := startRestoredFleet(t, n, filteringDNS)
	c := NewControlPlaneClient("", s, zerolog.Nop(), nil, time.Minute, nil)
	var stop atomic.Bool
	var clients sync.WaitGroup
	refused := make([]int, active)
	for i := range active {
		refused[i] = i
		requireRestoreRefused(t, i)
		clients.Add(1)
		go func() {
			defer clients.Done()
			for !stop.Load() {
				if _, err := askOrderResolver(i); err != nil {
					t.Errorf("resolver %d: %v", i, err)
					return
				}
			}
		}()
	}
	defer clients.Wait()
	defer stop.Store(true)
	declared := startOrderConn(t, c, 1).ackAll(0, n)
	requireWaitingTurns(t, declared, refused...)
	inOrder := 0
	for inOrder < active && declared[inOrder] == orderID(inOrder) {
		inOrder++
	}
	require.Less(t, inOrder, maxWaitingTurns, "waiting attachments took every turn")
	require.Empty(t, s.restoreCandidates())
}

func TestRestoreOrderAcrossReconnects(t *testing.T) {
	const n = 100
	s := startRestoredFleet(t, n, filteringDNS)
	c := NewControlPlaneClient("", s, zerolog.Nop(), nil, time.Minute, nil)
	conn := startOrderConn(t, c, 1)
	waiting := undeclared(n, conn.waitDeclared(maxPendingRestores))
	requireRestoreRefused(t, waiting[7], waiting[2])
	conn.stop()

	conn = startOrderConn(t, c, 2)
	requireWaitingTurns(t, conn.waitDeclared(maxPendingRestores), waiting[7], waiting[2])
	conn.ackAll(0, n)
	require.Empty(t, s.restoreCandidates())
}

// A declaration that times out is not repeated on the same connection.
func TestRestoreDeclaresUnansweredAttachmentsOnce(t *testing.T) {
	const n = maxPendingRestores + 10
	s := startRestoredFleet(t, n, filteringDNS)
	c := NewControlPlaneClient("", s, zerolog.Nop(), nil, 20*time.Millisecond, nil)
	requireRestoreRefused(t, 30, 20, 10)
	conn := startOrderConn(t, c, 1)
	conn.waitDeclared(n)
	time.Sleep(100 * time.Millisecond)
	declared := conn.waitDeclared(n)
	require.Empty(t, undeclared(n, declared))
	requireWaitingTurns(t, declared, 30, 20, 10)
	require.Len(t, s.restoreCandidates(), n)
}

// ackingStream answers each declaration at once and breaks on one ID.
type ackingStream struct {
	scriptedBidiClient
	c       *ControlPlaneClient
	epoch   uint64
	breakOn string
}

func (s *ackingStream) Send(event *apiv1.DaemonEvent) error {
	if sub := event.GetSubscribed(); sub != nil {
		if sub.Id == s.breakOn {
			return errors.New("stream broke")
		}
		orderAck(s.c, sub.Id, s.epoch)
	}
	return nil
}

func TestRestoreOfOneBrokenAttachmentLeavesRoomForOthers(t *testing.T) {
	const n, broken = 20, 7
	s := startRestoredFleet(t, n, filteringDNS)
	c := NewControlPlaneClient("", s, zerolog.Nop(), nil, time.Minute, nil)
	// Each connection restores the attachments declared before the broken one.
	for epoch := uint64(1); len(s.restoreCandidates()) > 1; epoch++ {
		require.Less(t, epoch, uint64(2000), "the broken attachment always goes first")
		requireRestoreRefused(t, broken)
		errCh := make(chan error, 1)
		c.sendLoop(context.Background(), &ackingStream{c: c, epoch: epoch, breakOn: orderID(broken)}, epoch, errCh)
		require.Error(t, <-errCh)
		c.cancelRestoreSubscriptions(epoch, errors.New("disconnected"))
	}
	require.Equal(t, orderID(broken), s.restoreCandidates()[0].id)
}

func TestRestoreSkipsRefusedAttachmentRemovedWhileWaiting(t *testing.T) {
	const n = maxPendingRestores + 100
	s := startRestoredFleet(t, n, filteringDNS)
	c := NewControlPlaneClient("", s, zerolog.Nop(), nil, time.Minute, nil)
	conn := startOrderConn(t, c, 1)
	declared := conn.waitDeclared(maxPendingRestores)
	waiting := undeclared(n, declared)
	requireRestoreRefused(t, waiting[5], waiting[1])
	_, err := s.Detach(context.Background(), &apiv1.DetachRequest{Id: orderID(waiting[5])})
	require.NoError(t, err)

	// The removed attachment leaves its turn to the next one.
	orderAck(c, declared[0], 1)
	declared = conn.waitDeclared(maxPendingRestores + 1)
	require.Equal(t, orderID(waiting[1]), declared[maxPendingRestores])
	assert.NotContains(t, conn.ackAll(1, n-1), orderID(waiting[5]))
	require.Empty(t, s.restoreCandidates())
}

// A resolver in DISABLED mode answers without policy, so its queries leave the
// order alone.
func TestRestoreOrderIgnoresAnsweredQueries(t *testing.T) {
	const n = 100
	s := startRestoredFleet(t, n, func(i int) apiv1.DnsMode {
		if i < n/2 {
			return apiv1.DnsMode_DNS_MODE_DISABLED
		}
		return apiv1.DnsMode_DNS_MODE_ALLOWLIST
	})
	c := NewControlPlaneClient("", s, zerolog.Nop(), nil, time.Minute, nil)
	for i := range n / 2 {
		rcode, err := askOrderResolver(i)
		require.NoError(t, err)
		require.Equal(t, dns.RcodeSuccess, rcode)
	}
	requireRestoreRefused(t, n-1)
	conn := startOrderConn(t, c, 1)
	require.Equal(t, orderID(n-1), conn.waitDeclared(maxPendingRestores)[0])
	conn.ackAll(0, n)
}
