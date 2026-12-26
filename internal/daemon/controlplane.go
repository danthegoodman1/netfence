package daemon

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/danthegoodman1/netfence/pkg/filter"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

const (
	// defaultKeepaliveTime/-Timeout drive HTTP/2 keepalive pings on the
	// control-plane connection: a ping is sent after keepaliveTime of
	// inactivity and the connection is torn down if no ack arrives within
	// keepaliveTimeout, so a silently dead path (cable pull, dropped NAT
	// mapping, blackhole) is detected in ~Time+Timeout instead of waiting
	// for the kernel's multi-minute TCP retransmission timeout. Note that
	// grpc-go clamps the ping interval to a 10s minimum client-side.
	defaultKeepaliveTime    = 30 * time.Second
	defaultKeepaliveTimeout = 10 * time.Second
	// outboundQueueSize holds the results of a command burst that applies
	// faster than sendLoop can report it. A full queue drops events.
	outboundQueueSize = 8192
	// heartbeatQueueLimit stops heartbeats, which carry the stats of every
	// attachment, from piling up behind a peer that has stopped reading.
	heartbeatQueueLimit = 100
	// A configured subscribe_ack_timeout of zero deliberately lets a new
	// Attach return without waiting, but restored attachments must still be
	// ack-driven: otherwise their needsResync flag could never be cleared
	// safely. For a background restore this timeout bounds how long one
	// declaration holds a window slot; its ack may still arrive later.
	maxPendingRestores                = 32
	defaultRestoreSubscribeAckTimeout = 5 * time.Second

	// earlyReconnectWindow spreads the early dial. Half of it is the mean
	// PROXY-mode DNS outage of a routine close. Daemons that lose one control
	// plane together all redial within it.
	earlyReconnectWindow = 150 * time.Millisecond
)

// SubscribedAckResult contains the result of waiting for a SubscribedAck.
type SubscribedAckResult struct {
	Ack      *apiv1.SubscribedAck
	Err      error
	prepared *preparedBulkUpdate // bounded Attach hands off validation exactly once
}

type subscriptionPurpose uint8

const (
	subscriptionPurposeAttach subscriptionPurpose = iota
	subscriptionPurposeRestore
)

// pendingSubscription is the exact ownership token for one effective
// Subscribed -> SubscribedAck handshake. The pending map is put-if-absent by
// attachment ID, and outbound queue entries point back to this object, so a
// canceled attempt's stale event cannot become valid merely because a later
// attempt reused the same attachment ID.
type pendingSubscription struct {
	sub      *apiv1.Subscribed
	purpose  subscriptionPurpose
	resultCh chan SubscribedAckResult // nil for background/fire-and-forget waits
	// callerApplies is set only by Server.Attach. A bounded waiter receives a
	// validated ack and atomically commits/applies it itself; a zero-timeout
	// ack waits for Attach's setup barrier before applying in the recv path.
	callerApplies bool
	// state is the exact server attachment this ack may reconcile. It is set
	// for daemon Attach and restore handshakes and provides the per-state
	// reconcile-vs-teardown lock/identity token. It may be nil when callers use
	// SubscribeAndWait directly as a transport handshake without a registered
	// server attachment (kept for API/backward compatibility).
	state *attachmentState

	// Restore-only ownership. restoreEpoch scopes the attempt to one connection
	// so disconnect cleanup cannot clobber a newer retry or a normal Attach
	// subscription.
	restoreEpoch  uint64
	restoreWindow chan struct{} // one slot held until removal or timeout under pendingAcksMu
	// sentEpoch is the connection epoch on which this exact Subscribed was
	// most recently dispatched. Ack claims must match it, preventing a delayed
	// command from an older stream from consuming a newer retry. Guarded by
	// pendingAcksMu; zero means not dispatched in production (epochs start at 1).
	sentEpoch uint64
	timer     *time.Timer // guarded by pendingAcksMu
	// overdue is set under pendingAcksMu when the response timeout passes
	// first. An overdue ack applies only if no policy command was running at
	// the declaration or has started since. commandsAtDeclaration is the
	// attachment's finished-command count from just before the declaration.
	overdue               bool
	commandsAtDeclaration uint64
}

type ControlPlaneClient struct {
	url                 string
	server              *Server
	logger              zerolog.Logger
	metadata            map[string]string
	subscribeAckTimeout time.Duration
	// creds holds the transport (and optional per-RPC) credentials used to
	// dial the control plane, resolved once at startup. May be nil for
	// clients that never dial (unit tests); connect() refuses to dial
	// without a transport credential — there is no insecure fallback.
	creds *ControlPlaneCreds

	// Transport tuning (see SetTransportTuning): keepalive ping cadence for
	// dead-peer detection and the reconnect backoff cap. Always non-zero
	// after NewControlPlaneClient (defaults applied there).
	keepaliveTime       time.Duration
	keepaliveTimeout    time.Duration
	reconnectBackoffMax time.Duration
	earlyReconnect      bool // see EnableEarlyReconnect

	mu     sync.RWMutex
	state  apiv1.ConnectionState
	conn   *grpc.ClientConn
	client apiv1.ControlPlaneClient
	stream grpc.BidiStreamingClient[apiv1.DaemonEvent, apiv1.ControlCommand]
	cancel context.CancelFunc
	// synced reports that the control plane has acknowledged the current
	// stream, so it can send commands on it.
	synced bool

	// sendCh is created once and PERSISTS across reconnects, so events
	// queued against a dead connection are still sitting in it when the
	// next connection comes up. Each connection's sendLoop drops those
	// stale events instead of replaying them after the fresh SyncRequest —
	// see sendEpoch and sendLoop.
	sendCh chan outboundEvent

	// sendEpoch is the current connection epoch. connect() increments it
	// BEFORE snapshotting the attachment list for the SyncRequest, and
	// enqueue() stamps every outbound event with the epoch current at
	// enqueue time. An event carrying an older epoch was therefore produced
	// from state that predates the Sync snapshot, so the SyncRequest already
	// sent on the new stream supersedes it and sendLoop drops it (with the
	// single exception of a Subscribed whose ack is still pending).
	sendEpoch atomic.Uint64

	// pendingAcks tracks exact subscription handshakes awaiting a
	// SubscribedAck. A put-if-absent registration prevents duplicate effective
	// work for one attachment and, unlike the old channel-only map, lets
	// reconnect/detach cleanup remove only the attempt it owns.
	pendingAcksMu sync.Mutex
	pendingAcks   map[string]*pendingSubscription

	// admissionStopped is terminal for this client instance. Quarantine or
	// daemon Stop flips it before canceling the current stream so Run cannot
	// reconnect and an already-received ordinary command cannot mutate state.
	admissionStopped atomic.Bool

	probeInterval time.Duration // see dnsDecisionPool.nextProbe
}

type outboundEvent struct {
	event   *apiv1.DaemonEvent
	pending *pendingSubscription
	// epoch is the connection epoch current when the event was enqueued
	// (see ControlPlaneClient.sendEpoch). sendLoop drops events from an
	// older epoch: the fresh SyncRequest supersedes them.
	epoch uint64
}

var (
	errSubscriptionAlreadyPending = errors.New("subscription already pending")
	errSubscriptionQueueFull      = errors.New("send channel full")
	errOverdueAckSuperseded       = errors.New("ignoring overdue ack: a policy command was running at the declaration or arrived after it; send a complete BulkUpdate or reconnect")
)

// enqueue stamps the event with the current connection epoch and queues it
// without blocking. It returns false when the channel is full — callers
// treat outbound events as best-effort and drop with a warning rather than
// stalling.
func (c *ControlPlaneClient) enqueue(out outboundEvent) bool {
	out.epoch = c.sendEpoch.Load()
	select {
	case c.sendCh <- out:
		return true
	default:
		return false
	}
}

func NewControlPlaneClient(url string, server *Server, logger zerolog.Logger, metadata map[string]string, subscribeAckTimeout time.Duration, creds *ControlPlaneCreds) *ControlPlaneClient {
	return &ControlPlaneClient{
		url:                 url,
		server:              server,
		logger:              logger.With().Str("component", "controlplane").Logger(),
		metadata:            metadata,
		subscribeAckTimeout: subscribeAckTimeout,
		creds:               creds,
		keepaliveTime:       defaultKeepaliveTime,
		keepaliveTimeout:    defaultKeepaliveTimeout,
		reconnectBackoffMax: defaultReconnectBackoffMax,
		probeInterval:       dnsProbeInterval,
		state:               apiv1.ConnectionState_CONNECTION_STATE_DISCONNECTED,
		sendCh:              make(chan outboundEvent, outboundQueueSize),
		pendingAcks:         make(map[string]*pendingSubscription),
	}
}

// SetTransportTuning overrides the connection-liveness knobs: the HTTP/2
// keepalive ping interval and timeout (dead-peer detection) and the cap on
// the jittered exponential reconnect backoff. A zero value keeps the
// corresponding default — it never disables keepalive or the backoff cap
// (the same "0 means default, not off" convention as ttl_janitor_interval).
// Must be called before Run.
func (c *ControlPlaneClient) SetTransportTuning(keepaliveTime, keepaliveTimeout, reconnectBackoffMax time.Duration) {
	if keepaliveTime > 0 {
		c.keepaliveTime = keepaliveTime
	}
	if keepaliveTimeout > 0 {
		c.keepaliveTimeout = keepaliveTimeout
	}
	if reconnectBackoffMax > 0 {
		c.reconnectBackoffMax = reconnectBackoffMax
	}
}

// EnableEarlyReconnect lets a daemon with a PROXY-mode attachment dial once
// ahead of the backoff schedule after a healthy connection closes. Must be
// called before Run.
func (c *ControlPlaneClient) EnableEarlyReconnect() {
	c.earlyReconnect = true
}

func (c *ControlPlaneClient) State() apiv1.ConnectionState {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state
}

func (c *ControlPlaneClient) setState(state apiv1.ConnectionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state = state
}

func (c *ControlPlaneClient) Run(ctx context.Context) {
	// Reconnect pacing: jittered exponential backoff from the floor up to
	// reconnectBackoffMax, so a flapping or overloaded control plane is not
	// hammered on a fixed cadence. The schedule resets to the floor only
	// after a connection stayed CONNECTED for cpConnectionHealthyAge — an
	// instantly-dying connection keeps escalating instead of thrashing.
	backoff := newReconnectBackoff(reconnectBackoffFloor, c.reconnectBackoffMax, nil)
	// earlyUntil is set while an early dial runs: the time of the scheduled
	// dial it precedes, by which it must connect.
	var earlyUntil time.Time
	for {
		if c.admissionStopped.Load() {
			return
		}
		select {
		case <-ctx.Done():
			return
		default:
			connectedAt := c.connect(ctx, earlyUntil)
			if c.admissionStopped.Load() {
				return
			}
			now := time.Now()
			delay := earlyUntil.Sub(now)
			if earlyUntil.IsZero() || (!connectedAt.IsZero() && delay <= 0) {
				backoff.noteOutcome(connectedAt, now)
				delay = backoff.next()
			} // else the early dial ended first, and the scheduled dial stands
			earlyUntil = time.Time{}
			if c.earlyReconnect && !connectedAt.IsZero() && now.Sub(connectedAt) >= cpConnectionHealthyAge && c.server.hasProxyAttachment() {
				earlyUntil = now.Add(delay)
				delay = rand.N(earlyReconnectWindow)
			}
			c.logger.Debug().Dur("delay", delay).Msg("waiting before control plane reconnect")
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
		}
	}
}

// connect dials the control plane, runs the stream until it dies, and
// returns when it became CONNECTED (the zero time if it never did) so Run
// can distinguish a healthy-then-lost connection from one that failed
// outright when deciding whether to reset the reconnect backoff. A non-zero
// dialBy abandons an attempt that has no connection by then; a connection made
// in time keeps running.
func (c *ControlPlaneClient) connect(ctx context.Context, dialBy time.Time) (connectedAt time.Time) {
	if c.admissionStopped.Load() {
		return time.Time{}
	}
	c.setState(apiv1.ConnectionState_CONNECTION_STATE_CONNECTING)
	c.logger.Info().Str("url", c.url).Msg("connecting to control plane")

	// Fail closed: never fall back to plaintext when credentials are
	// missing. Production wiring always resolves them via
	// BuildControlPlaneCreds before constructing the client.
	if c.creds == nil || c.creds.Transport == nil {
		c.logger.Error().Msg("no transport credentials configured for control plane; refusing to dial")
		c.setState(apiv1.ConnectionState_CONNECTION_STATE_DISCONNECTED)
		return
	}

	opts := []grpc.DialOption{grpc.WithTransportCredentials(c.creds.Transport)}
	if c.creds.PerRPC != nil {
		opts = append(opts, grpc.WithPerRPCCredentials(c.creds.PerRPC))
	}
	// HTTP/2 keepalive: without it a silently dead TCP path leaves this
	// connection CONNECTED (and every proxied DNS query eating its timeout)
	// until the kernel's TCP retransmission timeout, which takes minutes.
	// PermitWithoutStream keeps liveness checks running even between
	// streams. The control plane must permit this cadence via its keepalive
	// enforcement policy (see README) or it will GOAWAY with
	// ENHANCE_YOUR_CALM ("too_many_pings").
	opts = append(opts, grpc.WithKeepaliveParams(keepalive.ClientParameters{
		Time:                c.keepaliveTime,
		Timeout:             c.keepaliveTimeout,
		PermitWithoutStream: true,
	}))

	conn, err := grpc.NewClient(c.url, opts...)
	if err != nil {
		c.logger.Error().Err(err).Msg("failed to create grpc client")
		c.setState(apiv1.ConnectionState_CONNECTION_STATE_DISCONNECTED)
		return
	}
	defer func() {
		conn.Close()
		c.mu.Lock()
		c.conn = nil
		c.client = nil
		c.mu.Unlock()
	}()

	client := apiv1.NewControlPlaneClient(conn)

	streamCtx, cancel := context.WithCancel(ctx)
	c.mu.Lock()
	c.conn = conn
	c.client = client
	c.cancel = cancel
	c.mu.Unlock()
	defer cancel()

	// Connect blocks until the transport is ready, so canceling its context
	// abandons a peer that accepts TCP and stays silent.
	var dialTimer *time.Timer
	if !dialBy.IsZero() {
		dialTimer = time.AfterFunc(time.Until(dialBy), cancel)
	}
	stream, err := client.Connect(streamCtx)
	if dialTimer != nil && !dialTimer.Stop() && err == nil {
		err = context.DeadlineExceeded // the timer already canceled this stream
	}
	if err != nil {
		c.logger.Error().Err(err).Msg("failed to connect stream")
		c.setState(apiv1.ConnectionState_CONNECTION_STATE_DISCONNECTED)
		return
	}

	c.mu.Lock()
	c.stream = stream
	c.synced = false
	c.mu.Unlock()

	// New connection epoch. Bumping BEFORE snapshotting the attachment list
	// below guarantees that any event still queued with an older epoch was
	// produced from state the snapshot already reflects, so the SyncRequest
	// supersedes it and sendLoop can safely drop it. Events enqueued after
	// this point may race the snapshot in either direction — the CP handles
	// that via the idempotency contract documented in control.proto.
	epoch := c.sendEpoch.Add(1)

	syncReq := &apiv1.DaemonEvent{
		Event: &apiv1.DaemonEvent_Sync{
			Sync: &apiv1.SyncRequest{
				DaemonId:    c.server.DaemonID(),
				Hostname:    c.server.Hostname(),
				Attachments: c.server.GetSyncAttachments(),
				Metadata:    c.metadata,
			},
		},
	}
	if err := stream.Send(syncReq); err != nil {
		c.logger.Error().Err(err).Msg("failed to send sync request")
		c.setState(apiv1.ConnectionState_CONNECTION_STATE_DISCONNECTED)
		return
	}

	c.setState(apiv1.ConnectionState_CONNECTION_STATE_CONNECTED)
	connectedAt = time.Now()
	c.logger.Info().Msg("connected to control plane")

	if err := c.runStreamEpoch(streamCtx, cancel, stream, epoch); err != nil {
		c.logger.Error().Err(err).Msg("stream error")
	}

	c.setState(apiv1.ConnectionState_CONNECTION_STATE_DISCONNECTED)
	c.logger.Info().Msg("disconnected from control plane")
	return connectedAt
}

// runStreamEpoch owns every worker that touches one exact gRPC stream after
// its SyncRequest has been sent. Cancellation is the only stream shutdown
// primitive used here: grpc-go permits one concurrent sender and receiver,
// but CloseSend must not race SendMsg. Canceling the stream context unblocks
// both directions; joining all workers before returning ensures the next
// connection epoch is the sole sendCh consumer and recv-loop owner.
func (c *ControlPlaneClient) runStreamEpoch(
	ctx context.Context,
	cancel context.CancelFunc,
	stream grpc.BidiStreamingClient[apiv1.DaemonEvent, apiv1.ControlCommand],
	epoch uint64,
) error {
	errCh := make(chan error, 2)
	var workers sync.WaitGroup
	workers.Add(3)
	go func() {
		defer workers.Done()
		c.sendLoop(ctx, stream, epoch, errCh)
	}()
	go func() {
		defer workers.Done()
		c.recvLoop(stream, epoch, errCh)
	}()
	go func() {
		defer workers.Done()
		c.heartbeatLoop(ctx)
	}()

	var streamErr error
	select {
	case <-ctx.Done():
	case streamErr = <-errCh:
	}

	// End restore attempts owned by this connection before returning. Their
	// needsResync flags deliberately remain set; the next connection registers
	// fresh exact attempts after its own SyncRequest. Cancel first to unwind blocked Send/Recv.
	// Registration checks cancellation under the same pending lock.
	cancel()
	c.cancelRestoreSubscriptions(epoch, fmt.Errorf("control plane disconnected"))
	workers.Wait()
	return streamErr
}

// sendLoop drains sendCh onto one connection's stream. epoch is that
// connection's epoch: events stamped with an older one were queued before
// this connection's SyncRequest snapshot (i.e. during or before a previous
// connection) and are dropped — the Sync already conveyed the authoritative
// attachment state, so replaying stale Heartbeats, Unsubscribeds, or
// CommandResults after it would only hand the CP superseded interleavings.
// The one exception is a Subscribed whose ack is STILL pending: a caller
// blocked in SubscribeAndWait across the reconnect needs the CP to see the
// Subscribed on the new stream, because the CP replies SubscribedAck to
// Subscribed, not to Sync. It is re-sent after the SyncRequest (which
// connect() sends directly before starting this loop, so ordering holds by
// construction) and the CP handles the possible re-delivery idempotently
// (see control.proto).
func (c *ControlPlaneClient) sendLoop(ctx context.Context, stream grpc.BidiStreamingClient[apiv1.DaemonEvent, apiv1.ControlCommand], epoch uint64, errCh chan<- error) {
	// Re-drive every exact pending subscription after this connection's Sync.
	// This closes the case where the previous sendLoop dequeued Subscribed but
	// stream.Send failed: the pending entry retains the full payload even though
	// its old queue item is gone. Queue duplicates are suppressed by sentEpoch.
	for _, pending := range c.snapshotPendingSubscriptions() {
		if !c.beginPendingSend(pending, epoch) {
			continue
		}
		if err := stream.Send(&apiv1.DaemonEvent{
			Event: &apiv1.DaemonEvent_Subscribed{Subscribed: pending.sub},
		}); err != nil {
			c.resetPendingSend(pending, epoch)
			errCh <- err
			return
		}
	}

	// Required declarations never compete for space in the lossy event
	// queue. A full window disables only the restore arm of the select.
	candidates := c.server.restoreCandidates()
	window := make(chan struct{}, maxPendingRestores)
	for {
		if len(candidates) == 0 {
			window = nil
		}
		var outbound outboundEvent
		select {
		case <-ctx.Done():
			return
		case window <- struct{}{}:
			candidate := candidates[0]
			candidates = candidates[1:]
			pending := c.registerRestore(ctx, epoch, candidate, window)
			if pending == nil {
				<-window
				continue
			}
			outbound = subscriptionEvent(pending, epoch)
		case outbound = <-c.sendCh:
		}
		if outbound.pending != nil {
			if !c.beginPendingSend(outbound.pending, epoch) {
				continue
			}
		} else if outbound.epoch < epoch {
			continue
		}
		if err := stream.Send(outbound.event); err != nil {
			if outbound.pending != nil {
				c.resetPendingSend(outbound.pending, epoch)
			}
			errCh <- err
			return
		}
		if outbound.pending != nil && outbound.pending.purpose == subscriptionPurposeRestore {
			c.armRestoreTimeout(outbound.pending)
		}
	}
}

func (c *ControlPlaneClient) snapshotPendingSubscriptions() []*pendingSubscription {
	c.pendingAcksMu.Lock()
	defer c.pendingAcksMu.Unlock()
	pending := make([]*pendingSubscription, 0, len(c.pendingAcks))
	for _, subscription := range c.pendingAcks {
		pending = append(pending, subscription)
	}
	return pending
}

// beginPendingSend both validates exact ownership and reserves this connection
// epoch before stream.Send. Reserving first permits an immediate CP response to
// claim the ack; resetPendingSend makes a failed Send eligible for redrive.
func (c *ControlPlaneClient) beginPendingSend(expected *pendingSubscription, epoch uint64) bool {
	if expected == nil || expected.sub == nil {
		return false
	}
	c.pendingAcksMu.Lock()
	defer c.pendingAcksMu.Unlock()
	if c.pendingAcks[expected.sub.Id] != expected {
		return false
	}
	if expected.purpose == subscriptionPurposeRestore && expected.restoreEpoch != epoch {
		return false
	}
	if expected.sentEpoch == epoch {
		return false
	}
	expected.sentEpoch = epoch
	return true
}

func (c *ControlPlaneClient) resetPendingSend(expected *pendingSubscription, epoch uint64) {
	if expected == nil || expected.sub == nil {
		return
	}
	c.pendingAcksMu.Lock()
	defer c.pendingAcksMu.Unlock()
	if c.pendingAcks[expected.sub.Id] == expected && expected.sentEpoch == epoch {
		expected.sentEpoch = 0
	}
}

func (c *ControlPlaneClient) hasPendingAck(id string) bool {
	c.pendingAcksMu.Lock()
	defer c.pendingAcksMu.Unlock()
	_, ok := c.pendingAcks[id]
	return ok
}

func subscriptionEvent(pending *pendingSubscription, epoch uint64) outboundEvent {
	return outboundEvent{
		event: &apiv1.DaemonEvent{
			Event: &apiv1.DaemonEvent_Subscribed{Subscribed: pending.sub},
		},
		pending: pending,
		epoch:   epoch,
	}
}

// publishPendingSubscription makes the pending-map entry and its initial queue
// item visible atomically with respect to sendLoop snapshots/beginPendingSend.
// Holding pendingAcksMu across the non-blocking enqueue means sendLoop can
// dequeue the item, but cannot validate/send it until publication either fully
// succeeds or is fully rolled back. No ack can therefore be sent and then
// invalidated by a late queue-full branch.
func (c *ControlPlaneClient) publishPendingSubscription(pending *pendingSubscription) error {
	if pending == nil || pending.sub == nil || pending.sub.Id == "" {
		return fmt.Errorf("invalid pending subscription")
	}
	c.pendingAcksMu.Lock()
	defer c.pendingAcksMu.Unlock()
	if _, exists := c.pendingAcks[pending.sub.Id]; exists {
		return errSubscriptionAlreadyPending
	}
	c.pendingAcks[pending.sub.Id] = pending
	outbound := subscriptionEvent(pending, c.sendEpoch.Load())
	select {
	case c.sendCh <- outbound:
		return nil
	default:
		delete(c.pendingAcks, pending.sub.Id)
		return errSubscriptionQueueFull
	}
}

// The caller owns pendingAcksMu and has checked exact ownership. Removal
// returns a restore slot exactly once, including immediate acks racing Send.
func (c *ControlPlaneClient) forgetPendingLocked(p *pendingSubscription) {
	delete(c.pendingAcks, p.sub.Id)
	if p.timer != nil {
		p.timer.Stop()
	}
	p.releaseRestoreSlotLocked()
}

// The caller owns pendingAcksMu.
func (p *pendingSubscription) releaseRestoreSlotLocked() {
	if p.restoreWindow != nil {
		<-p.restoreWindow
		p.restoreWindow = nil
	}
}

// takePendingSubscription atomically claims the only ack that may apply to an
// attachment ID. A late/duplicate ack finds no entry and is ignored.
func (c *ControlPlaneClient) takePendingSubscription(id string) *pendingSubscription {
	c.pendingAcksMu.Lock()
	pending := c.pendingAcks[id]
	if pending != nil {
		c.forgetPendingLocked(pending)
	}
	c.pendingAcksMu.Unlock()
	return pending
}

func (c *ControlPlaneClient) takePendingSubscriptionForEpoch(id string, epoch uint64) *pendingSubscription {
	c.pendingAcksMu.Lock()
	pending := c.pendingAcks[id]
	// Production connection epochs start at one. Rejecting zero also makes it
	// impossible for an undispatched pending entry (sentEpoch == 0) to accept a
	// synthetic/default-epoch ack.
	if epoch == 0 || pending == nil || pending.sentEpoch != epoch {
		c.pendingAcksMu.Unlock()
		return nil
	}
	c.forgetPendingLocked(pending)
	c.pendingAcksMu.Unlock()
	return pending
}

// removePendingSubscription removes only the exact attempt supplied, so an
// old timeout/disconnect cannot erase a newer retry that reused the ID.
func (c *ControlPlaneClient) removePendingSubscription(expected *pendingSubscription) bool {
	if expected == nil || expected.sub == nil {
		return false
	}
	c.pendingAcksMu.Lock()
	defer c.pendingAcksMu.Unlock()
	if c.pendingAcks[expected.sub.Id] != expected {
		return false
	}
	c.forgetPendingLocked(expected)
	return true
}

func (c *ControlPlaneClient) deliverSubscriptionResult(pending *pendingSubscription, result SubscribedAckResult) {
	if pending == nil || pending.resultCh == nil {
		return
	}
	select {
	case pending.resultCh <- result:
	default:
	}
}

// cancelSubscription is called by attachment teardown after the exact server
// state has been unregistered. It unblocks a waiting Attach and invalidates any
// queued Subscribed event; restore attempts retain needsResync automatically.
func (c *ControlPlaneClient) cancelSubscription(id string, err error) {
	pending := c.takePendingSubscription(id)
	if pending == nil {
		return
	}
	c.deliverSubscriptionResult(pending, SubscribedAckResult{Err: err})
}

func (c *ControlPlaneClient) cancelRestoreSubscriptions(epoch uint64, err error) {
	var canceled []*pendingSubscription
	c.pendingAcksMu.Lock()
	for _, pending := range c.pendingAcks {
		if pending.purpose != subscriptionPurposeRestore || pending.restoreEpoch != epoch {
			continue
		}
		c.forgetPendingLocked(pending)
		canceled = append(canceled, pending)
	}
	c.pendingAcksMu.Unlock()
	for _, pending := range canceled {
		c.deliverSubscriptionResult(pending, SubscribedAckResult{Err: err})
	}
}

// stopAdmission permanently shuts down this client's command stream. It is
// used for daemon terminal/quarantine state as well as graceful Stop: cancel
// the exact live stream, unblock every pending Attach, and prevent Run from
// reconnecting with the same client instance.
func (c *ControlPlaneClient) stopAdmission(err error) {
	c.admissionStopped.Store(true)
	c.mu.RLock()
	cancel := c.cancel
	c.mu.RUnlock()
	if cancel != nil {
		cancel()
	}

	var pending []*pendingSubscription
	c.pendingAcksMu.Lock()
	for _, subscription := range c.pendingAcks {
		c.forgetPendingLocked(subscription)
		pending = append(pending, subscription)
	}
	c.pendingAcksMu.Unlock()
	for _, subscription := range pending {
		c.deliverSubscriptionResult(subscription, SubscribedAckResult{Err: err})
	}
}

func (c *ControlPlaneClient) restoreSubscribeAckTimeout() time.Duration {
	if c.subscribeAckTimeout > 0 {
		return c.subscribeAckTimeout
	}
	return defaultRestoreSubscribeAckTimeout
}

// The sender owns a window slot before registration. If registration
// fails, the caller returns it. There is only one attempt per ID per epoch.
func (c *ControlPlaneClient) registerRestore(ctx context.Context, epoch uint64, candidate restoreCandidate, window chan struct{}) *pendingSubscription {
	// Count first: the declaration may miss a command that finishes while the
	// daemon builds it.
	commands := candidate.state.policyCommandsFinished.Load()
	sub := c.server.restoreDeclaration(candidate)
	if sub == nil {
		return nil
	}
	pending := &pendingSubscription{sub: sub, purpose: subscriptionPurposeRestore, state: candidate.state, restoreEpoch: epoch, restoreWindow: window, commandsAtDeclaration: commands}
	c.pendingAcksMu.Lock()
	if ctx.Err() != nil || c.admissionStopped.Load() || c.pendingAcks[sub.Id] != nil {
		c.pendingAcksMu.Unlock()
		return nil
	}
	c.pendingAcks[sub.Id] = pending
	c.pendingAcksMu.Unlock()
	// Close the gap between inspecting the attachment and publishing its
	// pending entry. Later detaches cancel the entry by identity.
	if !c.server.restoreResyncStillNeeded(sub.Id, candidate.state) {
		c.removePendingSubscription(pending)
		// The slot has been returned. beginPendingSend rejects this token.
	}
	return pending
}

// A slow Send cannot consume the peer's response budget. An ack may
// already have claimed this exact attempt by the time Send returns.
//
// The timeout frees the slot so the remaining restores can proceed. The
// attempt itself stays pending: its ack still applies on this stream unless a
// policy command was running at the declaration or arrived after it. A
// disconnect, teardown or stop removes it. Each restored attachment has at most
// one entry, which bounds the pending map.
func (c *ControlPlaneClient) armRestoreTimeout(pending *pendingSubscription) {
	c.pendingAcksMu.Lock()
	defer c.pendingAcksMu.Unlock()
	if c.pendingAcks[pending.sub.Id] != pending {
		return
	}
	timeout := c.restoreSubscribeAckTimeout()
	pending.timer = time.AfterFunc(timeout, func() {
		c.pendingAcksMu.Lock()
		waiting := c.pendingAcks[pending.sub.Id] == pending
		if waiting {
			pending.overdue = true
			pending.releaseRestoreSlotLocked()
		}
		c.pendingAcksMu.Unlock()
		if waiting {
			c.logger.Warn().Str("id", pending.sub.Id).Dur("timeout", timeout).Msg("restored attachment subscribed ack is overdue; still accepting it on this stream")
		}
	})
}

func (c *ControlPlaneClient) recvLoop(stream grpc.BidiStreamingClient[apiv1.DaemonEvent, apiv1.ControlCommand], epoch uint64, errCh chan<- error) {
	for first := true; ; first = false {
		cmd, err := stream.Recv()
		if err != nil {
			errCh <- err
			return
		}

		if first {
			// Commands sent during the outage are lost, so earlier lifetimes end
			// before the first command here. Until one arrives, a proxy may have
			// accepted this stream while the control plane is still down.
			c.server.revokeAllDNSDecisions()
		}
		c.handleCommandForEpoch(cmd, epoch)
		// Give sendLoop a turn before a burst of commands fills the queue. A
		// yield never waits for the peer.
		if len(c.sendCh) > cap(c.sendCh)/2 {
			runtime.Gosched()
		}
	}
}

func (c *ControlPlaneClient) heartbeatLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	probes := time.NewTicker(c.probeInterval)
	defer probes.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.sendHeartbeat()
		case <-probes.C:
			if id, due := c.server.dnsDecisions.nextProbe(c.server.now()); due {
				// A full queue drops the probe, and a later one replaces it.
				c.enqueue(outboundEvent{event: &apiv1.DaemonEvent{
					Event: &apiv1.DaemonEvent_StreamProbe{StreamProbe: &apiv1.StreamProbe{Id: id}},
				}})
			}
		}
	}
}

func (c *ControlPlaneClient) sendHeartbeat() {
	event := outboundEvent{
		event: &apiv1.DaemonEvent{
			Event: &apiv1.DaemonEvent_Heartbeat{
				Heartbeat: &apiv1.Heartbeat{
					Stats: c.server.GetAttachmentStats(),
				},
			},
		},
	}
	if len(c.sendCh) >= heartbeatQueueLimit || !c.enqueue(event) {
		c.logger.Warn().Msg("send channel full, dropping heartbeat")
	}
}

// handleCommand applies one control-plane command. Every applying case
// yields an outcome (nil = fully applied); when the command carried a
// non-empty command_id, that outcome is reported back as a CommandResult
// event so the control plane can converge on truth instead of assuming
// success. SyncAck and SubscribedAck are pure acks of daemon events and
// never produce results (SubscribedAck already has its own handshake via
// SubscribeAndWait).
func (c *ControlPlaneClient) handleCommand(cmd *apiv1.ControlCommand) {
	c.handleCommandForEpoch(cmd, c.sendEpoch.Load())
}

// handleCommandForEpoch applies a command received on one exact stream epoch.
// Only SubscribedAck uses the epoch: a delayed ack from an older recvLoop must
// not claim a newer restore retry for the same attachment ID.
func (c *ControlPlaneClient) handleCommandForEpoch(cmd *apiv1.ControlCommand, epoch uint64) {
	var err error
	reportResult := true
	if c.admissionStopped.Load() {
		switch cmd.Command.(type) {
		case *apiv1.ControlCommand_SyncAck, *apiv1.ControlCommand_SubscribedAck, *apiv1.ControlCommand_StreamProbeAck:
			return
		default:
			c.sendCommandResult(cmd.CommandId, cmd.Id, fmt.Errorf("control-plane command admission is stopped"))
			return
		}
	}
	if c.server != nil {
		done, ok := c.server.beginControlCommand(cmd.Id)
		if !ok {
			switch cmd.Command.(type) {
			case *apiv1.ControlCommand_SyncAck, *apiv1.ControlCommand_SubscribedAck, *apiv1.ControlCommand_StreamProbeAck:
				return
			default:
				c.sendCommandResult(cmd.CommandId, cmd.Id, fmt.Errorf("daemon is stopping"))
				return
			}
		}
		defer done()
	}

	switch v := cmd.Command.(type) {
	case *apiv1.ControlCommand_SyncAck:
		c.logger.Debug().Msg("received sync ack")
		reportResult = false
		c.mu.Lock()
		c.synced = true
		c.mu.Unlock()

	case *apiv1.ControlCommand_StreamProbeAck:
		reportResult = false
		c.server.dnsDecisions.confirm(v.StreamProbeAck.GetId())

	case *apiv1.ControlCommand_SubscribedAck:
		c.logger.Debug().Str("id", cmd.Id).Msg("received subscribed ack")
		reportResult = false
		pending := c.takePendingSubscriptionForEpoch(cmd.Id, epoch)
		if pending == nil {
			// The attempt disconnected, detached, or already consumed this ack.
			// Applying it now could mutate removed/replaced state.
			c.logger.Debug().Str("id", cmd.Id).Msg("ignoring subscribed ack with no exact pending subscription")
			break
		}

		var prepared *preparedBulkUpdate
		if pending.state != nil {
			prepared, err = c.prepareSubscribedAck(cmd.Id, v.SubscribedAck)
		}
		err = c.applyPendingSubscribedAck(cmd.Id, pending, prepared, err)
		if err != nil && !isReportedProtectedPressure(err) {
			c.logger.Error().Err(err).Str("id", cmd.Id).Msg("failed to apply subscribed ack")
		}
		c.deliverSubscriptionResult(pending, SubscribedAckResult{Ack: v.SubscribedAck, Err: err, prepared: prepared})
		if pending.purpose == subscriptionPurposeAttach && pending.callerApplies && pending.resultCh != nil && pending.state != nil {
			// Preserve control-stream order across the bounded Attach handoff. The
			// ack has been claimed and delivered, but Attach owns apply+commit; do
			// not let recvLoop process the following command until Attach either
			// applies/quarantines successfully or rolls setup back.
			if pending.state.setupDone != nil {
				<-pending.state.setupDone
			}
		}

	default:
		err = c.server.ApplyPolicyCommand(cmd)
		if err != nil && !isReportedProtectedPressure(err) {
			c.logger.Error().Err(err).Str("id", cmd.Id).Msg("failed to apply policy command")
		}
	}

	if reportResult {
		c.sendCommandResult(cmd.CommandId, cmd.Id, err)
	}
}

func isReportedProtectedPressure(err error) bool {
	return errors.Is(err, errPolicyDegraded) || errors.Is(err, errProtectedPolicyDurablyDegraded)
}

// sendCommandResult reports a command outcome back to the control plane,
// echoing its correlation id. Commands without a command_id (the default)
// produce no result — opt-in, backward compatible. The send is
// non-blocking: a saturated event channel drops the result with a warning
// rather than stalling the receive loop (results are best-effort by
// contract; the CP treats a missing result as unknown).
func (c *ControlPlaneClient) sendCommandResult(commandID, attachmentID string, cmdErr error) {
	if commandID == "" {
		return
	}
	result := &apiv1.CommandResult{
		CommandId: commandID,
		Id:        attachmentID,
		Success:   cmdErr == nil,
	}
	if cmdErr != nil {
		result.Error = cmdErr.Error()
	}
	if !c.enqueue(outboundEvent{event: &apiv1.DaemonEvent{
		Event: &apiv1.DaemonEvent_CommandResult{CommandResult: result},
	}}) {
		c.logger.Warn().Str("command_id", commandID).Str("id", attachmentID).Msg("send channel full, dropping command result")
	}
}

// SubscribeAndWait sends a Subscribed event and waits for the control plane to
// acknowledge it with initial configuration. Returns the ack, or an error if
// the timeout is reached or the connection is lost.
//
// If subscribeAckTimeout is 0, this returns immediately without waiting, but
// keeps an exact fire-and-forget pending entry so a later ack is still applied
// safely. (Restored-attachment handshakes use a separate bounded background
// timeout and are always ack-driven.)
func (c *ControlPlaneClient) SubscribeAndWait(ctx context.Context, sub *apiv1.Subscribed) (*apiv1.SubscribedAck, error) {
	result := c.subscribeAndWait(ctx, sub, false)
	return result.Ack, result.Err
}

func (c *ControlPlaneClient) subscribeForAttachAndWait(ctx context.Context, sub *apiv1.Subscribed) (*preparedBulkUpdate, error) {
	result := c.subscribeAndWait(ctx, sub, true)
	return result.prepared, result.Err
}

func (c *ControlPlaneClient) subscribeAndWait(ctx context.Context, sub *apiv1.Subscribed, callerApplies bool) SubscribedAckResult {
	if sub == nil || sub.Id == "" {
		return SubscribedAckResult{Err: fmt.Errorf("subscribed attachment id is required")}
	}

	pending := &pendingSubscription{
		sub:           sub,
		purpose:       subscriptionPurposeAttach,
		callerApplies: callerApplies,
	}
	if c.server != nil {
		pending.state = c.server.getAttachmentState(sub.Id)
	}
	if c.subscribeAckTimeout != 0 {
		pending.resultCh = make(chan SubscribedAckResult, 1)
	}
	if err := c.publishPendingSubscription(pending); err != nil {
		if errors.Is(err, errSubscriptionAlreadyPending) {
			return SubscribedAckResult{Err: fmt.Errorf("subscription already pending for attachment %s", sub.Id)}
		}
		return SubscribedAckResult{Err: err}
	}
	if c.subscribeAckTimeout == 0 {
		return SubscribedAckResult{}
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, c.subscribeAckTimeout)
	defer cancel()

	select {
	case result := <-pending.resultCh:
		return result
	case <-timeoutCtx.Done():
		if c.removePendingSubscription(pending) {
			return SubscribedAckResult{Err: fmt.Errorf("waiting for subscribed ack from control plane: %w", timeoutCtx.Err())}
		}
		// The receive loop already claimed this exact ack. It will deliver the
		// result and, for Attach-owned apply, wait on setupDone before processing
		// the next stream command. Consume the claimed result even though the
		// timer fired so Attach can finish that handoff and release the barrier.
		return <-pending.resultCh
	}
}

func (c *ControlPlaneClient) SendUnsubscribed(unsub *apiv1.Unsubscribed) {
	if !c.enqueue(outboundEvent{event: &apiv1.DaemonEvent{
		Event: &apiv1.DaemonEvent_Unsubscribed{Unsubscribed: unsub},
	}}) {
		c.logger.Warn().Str("id", unsub.Id).Msg("send channel full, dropping unsubscribed event")
	}
}

func (c *ControlPlaneClient) MakeProxyFunc(attachmentID string) DnsProxyFunc {
	return func(ctx context.Context, domain, queryType string) (DnsProxyDecision, error) {
		c.mu.RLock()
		client := c.client
		state := c.state
		synced := c.synced
		c.mu.RUnlock()

		if client == nil || state != apiv1.ConnectionState_CONNECTION_STATE_CONNECTED {
			return DnsProxyDecision{}, errDNSProxyUnavailable
		}

		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		resp, err := client.QueryDns(ctx, &apiv1.DnsQueryRequest{
			Id:        attachmentID,
			Domain:    domain,
			QueryType: queryType,
		})
		if err != nil {
			return DnsProxyDecision{}, err
		}

		decision := DnsProxyDecision{
			Allow:       resp.GetAllow(),
			AddToFilter: resp.GetAddToFilter(),
			IPs:         resp.GetIps(),
			TTLSeconds:  resp.GetTtlSeconds(),

			OutageSeconds: resp.GetOutageTtlSeconds(),
		}
		// Until the control plane acknowledges the stream, it may have no way to
		// revoke a lifetime. Checking before the question also covers an answer
		// that was decided earlier and arrives after the ack.
		if synced {
			decision.LifetimeSeconds = resp.GetDecisionTtlSeconds()
		}
		return decision, nil
	}
}

func (c *ControlPlaneClient) applyPendingSubscribedAck(id string, pending *pendingSubscription, prepared *preparedBulkUpdate, validationErr error) error {
	if pending == nil {
		return fmt.Errorf("subscription is nil")
	}
	if pending.state == nil {
		if pending.purpose == subscriptionPurposeRestore {
			return fmt.Errorf("restored subscription has no live attachment state")
		}
		// SubscribeAndWait predates server-owned attachment reconciliation and is
		// also used directly to verify/control the stream transport. Preserve that
		// handshake mode when no corresponding server state exists: the ack is
		// delivered to the caller but there is intentionally nothing to apply.
		return nil
	}
	zeroTimeoutAttach := pending.purpose == subscriptionPurposeAttach && pending.callerApplies && pending.resultCh == nil
	if pending.purpose == subscriptionPurposeAttach && pending.callerApplies {
		if pending.resultCh != nil {
			// The Attach goroutine owns the apply+commit boundary. Delivering a
			// validated immutable ack cannot change the staged BLOCK_ALL filter.
			return validationErr
		}
		// Zero-timeout fire-and-forget: an ack may beat Attach's final commit.
		// Wait without reconcileMu; Attach needs that lock to finish setup.
		if pending.state.setupDone == nil {
			return fmt.Errorf("attach subscription has no setup barrier")
		}
		<-pending.state.setupDone
		if !pending.state.setupCommitted.Load() {
			return fmt.Errorf("attachment setup did not commit")
		}
	}

	// Teardown never waits for reconcileMu while holding Server.mu. Whichever
	// side wins this exact-state lock completes atomically with respect to the
	// other: ack-first fully applies before teardown; teardown-first unregisters
	// the state, causing the exact-live check below to reject the stale ack.
	pending.state.reconcileMu.Lock()
	defer pending.state.reconcileMu.Unlock()
	if !c.server.attachmentStateStillLive(id, pending.state) {
		return fmt.Errorf("attachment is no longer live")
	}
	if pending.purpose == subscriptionPurposeRestore &&
		!c.server.restoreResyncStillNeeded(id, pending.state) {
		return fmt.Errorf("restored attachment no longer needs resync")
	}
	if validationErr != nil {
		if !zeroTimeoutAttach {
			return validationErr
		}
		quarantineErr := c.server.quarantineAttachment(id, pending.state)
		c.SendUnsubscribed(&apiv1.Unsubscribed{
			Id: id, Reason: apiv1.UnsubscribeReason_UNSUBSCRIBE_REASON_ERROR,
			Error: "initial control-plane policy failed validation",
		})
		return errors.Join(validationErr, quarantineErr)
	}

	if pending.overdue && prepared != nil {
		prepared.stillCurrent = func() bool {
			return pending.state.policyCommandsStarted.Load() == pending.commandsAtDeclaration
		}
	}
	if err := c.server.applyPreparedRules(id, prepared); err != nil {
		if zeroTimeoutAttach {
			if errors.Is(err, errProtectedPolicyDurablyDegraded) {
				return err
			}
			quarantineErr := c.server.quarantineAttachment(id, pending.state)
			c.SendUnsubscribed(&apiv1.Unsubscribed{
				Id: id, Reason: apiv1.UnsubscribeReason_UNSUBSCRIBE_REASON_ERROR,
				Error: "initial control-plane policy failed to apply",
			})
			return errors.Join(err, quarantineErr)
		}
		return err
	}
	if pending.purpose == subscriptionPurposeRestore {
		if !c.server.clearRestoreResync(id, pending.state) {
			return fmt.Errorf("restored attachment changed while applying subscribed ack")
		}
		c.logger.Info().Str("id", id).Msg("restored attachment converged to fresh control-plane state")
	}
	return nil
}

func (c *ControlPlaneClient) prepareSubscribedAck(id string, ack *apiv1.SubscribedAck) (*preparedBulkUpdate, error) {
	if ack == nil {
		return nil, fmt.Errorf("subscribed ack is nil")
	}
	return c.server.prepareBulkUpdate(id, &apiv1.BulkUpdate{
		Mode:       ack.Mode,
		AllowCidrs: ack.AllowCidrs,
		DenyCidrs:  ack.DenyCidrs,
		Dns:        ack.Dns,
	})
}

// applyBulkUpdate routes control-plane complete state through the same server
// transaction used by the local API. Keeping this wrapper preserves the
// control-plane command boundary (and its focused tests) without duplicating
// any validation, fail-closed staging, DNS, or recovery behavior.
func (c *ControlPlaneClient) applyBulkUpdate(id string, update *apiv1.BulkUpdate) error {
	return c.server.ApplyRules(id, update)
}

// ApplyRules reconciles the attachment to the declared state with
// add/remove deltas instead of the old wipe-then-rebuild: a rule present in
// both the old and new state is never removed from the kernel map, so a
// control-plane resync opens no transient allow/block window. CIDR reconcile
// leaves the independent DNS exact tier untouched; the authoritative DNS
// config in this same operation then remaps still-authorized ownership and
// promptly removes blocked or provisional keys. Any validation/parse error
// aborts BEFORE any mutation. The returned error aggregates every failed step
// — a partially-applied bulk update is a failure, never reported as success.
func (s *Server) ApplyRules(id string, update *apiv1.BulkUpdate) error {
	prepared, err := s.prepareBulkUpdate(id, update)
	if err != nil {
		return err
	}
	return s.applyPreparedRules(id, prepared)
}

type preparedBulkUpdate struct {
	update      *apiv1.BulkUpdate
	preparedDNS *preparedDNSRules
	allowCIDRs  []parsedCIDR
	denyCIDRs   []parsedCIDR
	// stillCurrent, when set, runs under the mutation lease before any change.
	stillCurrent func() bool
}

// prepareBulkUpdate validates every nested field before attachment mutation
// admission. It is shared by stream and local commands; applyPreparedRules is
// the only mutating authoritative implementation.
func (s *Server) prepareBulkUpdate(id string, update *apiv1.BulkUpdate) (*preparedBulkUpdate, error) {
	if update == nil {
		return nil, fmt.Errorf("bulk update is nil")
	}
	if err := validateFullDesiredModes(update.Mode, update.Dns); err != nil {
		return nil, err
	}
	allowCIDRs, denyCIDRs, err := s.parseBulkCIDRs(id, update)
	if err != nil {
		return nil, err
	}
	dnsConfig := update.Dns
	if dnsConfig == nil {
		dnsConfig = &apiv1.DnsConfig{Mode: apiv1.DnsMode_DNS_MODE_DISABLED}
	}
	dnsCeilings, err := s.dnsLimitCeilingsForAttachment(id)
	if err != nil {
		return nil, err
	}
	dnsChurnCeiling, err := s.dnsChurnCeilingForAttachment(id)
	if err != nil {
		return nil, err
	}
	preparedDNS, err := prepareDNSRules(dnsConfig.Mode, dnsConfig.AllowDomains, dnsConfig.DenyDomains,
		dnsConfig.UpstreamServers, s.defaultDNSUpstream, dnsCeilings,
		dnsLimitOverridesFromProto(dnsConfig), dnsChurnCeiling, dnsConfig.MaxChurnUnits)
	if err != nil {
		return nil, fmt.Errorf("validating DNS configuration: %w", err)
	}
	return &preparedBulkUpdate{
		update:      update,
		preparedDNS: preparedDNS,
		allowCIDRs:  allowCIDRs,
		denyCIDRs:   denyCIDRs,
	}, nil
}

func (s *Server) applyPreparedRules(id string, prepared *preparedBulkUpdate) error {
	if prepared == nil || prepared.update == nil || prepared.preparedDNS == nil {
		return fmt.Errorf("prepared bulk update is nil")
	}
	update := prepared.update
	preparedDNS := prepared.preparedDNS
	allowCIDRs, denyCIDRs := prepared.allowCIDRs, prepared.denyCIDRs
	state, done, admissionErr := s.beginAttachmentMutation(id)
	if admissionErr != nil {
		return admissionErr
	}
	defer done()
	defer s.revokeDNSDecisions(id)()
	if state.dns != nil {
		if preflightErr := state.dns.preflightPreparedRules(preparedDNS); preflightErr != nil {
			return fmt.Errorf("preflighting DNS configuration: %w", preflightErr)
		}
	}
	if prepared.stillCurrent != nil && !prepared.stillCurrent() {
		return errOverdueAckSuperseded
	}

	degradedActivationHeld, holdErr := s.holdAuthoritativeRecoveryIfNeededAdmitted(id, state)
	if holdErr != nil {
		return fmt.Errorf("preparing authoritative BLOCK_ALL recovery hold: %w", holdErr)
	}
	s.mu.RLock()
	dnsFirst := !degradedActivationHeld && update.Mode == apiv1.PolicyMode_POLICY_MODE_ALLOWLIST && state.info.Mode != apiv1.PolicyMode_POLICY_MODE_ALLOWLIST.String()
	s.mu.RUnlock()
	// Exact DNS allows are inert outside ALLOWLIST. Revoke obsolete keys
	// before activating that tier, including across a crash between stages.
	// Within ALLOWLIST, install protected survivors first: removing an exact
	// owner before its replacement CIDR exists would interrupt surviving traffic.
	if dnsFirst {
		if err := s.replaceDNSPreparedAdmitted(id, state, preparedDNS); err != nil {
			return fmt.Errorf("reconciling DNS before activating allowlist: %w", err)
		}
	}
	degradedActivationHeld, reconcileErr := s.stageAuthoritativeCIDRsAdmitted(id, state, update.Mode, allowCIDRs, denyCIDRs, degradedActivationHeld)
	if reconcileErr != nil {
		if !errors.Is(reconcileErr, errProtectedPolicyDurablyDegraded) {
			s.logger.Error().Err(reconcileErr).Str("id", id).Msg("failed to reconcile CIDRs in bulk update")
		}
		reconcileErr = fmt.Errorf("reconciling CIDRs: %w", reconcileErr)
		// A valid protected-policy projection that cannot complete is now
		// durable BLOCK_ALL. Do not apply the DNS half of the authoritative
		// update or claim partial recovery; a later complete retry owns both.
		return reconcileErr
	}

	// Apply the prepared authoritative DNS state after the CIDR delta. The
	// ownership manager preserves still-authorized exact keys (and their TTLs),
	// remaps owners when rule precedence changes, and promptly removes keys
	// whose queries no longer have an authorizing policy owner.
	var dnsErr error
	if !dnsFirst {
		if dnsErr = s.replaceDNSPreparedAdmitted(id, state, preparedDNS); dnsErr != nil {
			dnsErr = fmt.Errorf("replacing DNS rules: %w", dnsErr)
		}
	}
	if errors.Is(dnsErr, filter.ErrDNSAllowRollback) {
		return dnsErr // already quarantined under the mutation lease
	}
	if dnsErr != nil && degradedActivationHeld {
		// The pre-existing durable marker and effective BLOCK_ALL intentionally
		// remain until a later complete retry succeeds. Convert a transient
		// in-progress marker to the stable failure reason before returning.
		degradeErr := s.enterPolicyDegradedAdmitted(id, state, policyDegradedAuthoritative, dnsErr)
		return errors.Join(dnsErr, degradeErr)
	}
	if degradedActivationHeld {
		if activationErr := s.activateAuthoritativePolicyAdmitted(id, state, update.Mode); activationErr != nil {
			return fmt.Errorf("activating recovered protected policy: %w", activationErr)
		}
	}

	return errors.Join(reconcileErr, dnsErr)
}

// validateFullDesiredModes rejects unknown/UNSPECIFIED enum values before an
// authoritative update reaches any filter, DNS, TTL, or store mutation. In
// particular, the API-to-filter conversion defaults unknown values to
// DISABLED; allowing that fallback here would turn malformed full desired
// state into a successful fail-open mode change.
func validateFullDesiredModes(mode apiv1.PolicyMode, dns *apiv1.DnsConfig) error {
	switch mode {
	case apiv1.PolicyMode_POLICY_MODE_DISABLED,
		apiv1.PolicyMode_POLICY_MODE_ALLOWLIST,
		apiv1.PolicyMode_POLICY_MODE_BLOCK_ALL,
		apiv1.PolicyMode_POLICY_MODE_DENYLIST:
	default:
		return fmt.Errorf("invalid policy mode in full desired state: %d", mode)
	}
	if dns == nil {
		return nil
	}
	switch dns.Mode {
	case apiv1.DnsMode_DNS_MODE_DISABLED,
		apiv1.DnsMode_DNS_MODE_ALLOWLIST,
		apiv1.DnsMode_DNS_MODE_DENYLIST,
		apiv1.DnsMode_DNS_MODE_PROXY:
		return nil
	default:
		return fmt.Errorf("invalid DNS mode in full desired state: %d", dns.Mode)
	}
}

// parsedCIDR is a parsed CIDREntry: the network plus its TTL (0 = permanent).
type parsedCIDR struct {
	cidr *net.IPNet
	ttl  time.Duration
	// canonical is filter.CIDRString(cidr) when parsing already computed it.
	canonical string
}

func (d parsedCIDR) key() string {
	if d.canonical != "" {
		return d.canonical
	}
	return filter.CIDRString(d.cidr)
}

// parseIncrementalCIDREntry is shared by control-plane and local unary
// mutation paths. Validation is deliberately complete before either path
// enters attachment mutation admission: nil entries, malformed CIDRs, and
// negative/non-round-trippable protobuf durations are true no-ops. In
// particular, a malformed negative TTL must never be coerced to the
// incremental API's ttl<=0 permanent meaning.
func parseIncrementalCIDREntry(entry *apiv1.CIDREntry) (*net.IPNet, time.Duration, error) {
	if entry == nil {
		return nil, 0, fmt.Errorf("CIDR entry is required")
	}
	cidr, err := filter.ParseCIDR(entry.Cidr)
	if err != nil {
		return nil, 0, fmt.Errorf("parsing CIDR: %w", err)
	}
	ttl, err := exactNonNegativeDuration(entry.Ttl)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid TTL: %w", err)
	}
	return cidr, ttl, nil
}

// parseBulkCIDRs parses both CIDR lists up front; any invalid entry fails
// the whole bulk update before anything is mutated.
func (s *Server) parseBulkCIDRs(id string, update *apiv1.BulkUpdate) (allowCIDRs, denyCIDRs []parsedCIDR, err error) {
	allowCIDRs, err = s.parseDesiredCIDRs(id, "allow", update.AllowCidrs)
	if err != nil {
		return nil, nil, err
	}
	denyCIDRs, err = s.parseDesiredCIDRs(id, "deny", update.DenyCidrs)
	if err != nil {
		return nil, nil, err
	}
	return allowCIDRs, denyCIDRs, nil
}

func (s *Server) parseDesiredCIDRs(id, list string, entries []*apiv1.CIDREntry) ([]parsedCIDR, error) {
	parsed := make([]parsedCIDR, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for i, entry := range entries {
		if entry == nil {
			return nil, fmt.Errorf("%s CIDR entry %d is nil", list, i)
		}
		cidr, err := filter.ParseCIDR(entry.Cidr)
		if err != nil {
			s.logger.Error().Err(err).Str("id", id).Str("cidr", entry.Cidr).
				Msg("failed to parse CIDR in full desired state")
			return nil, fmt.Errorf("parsing %s CIDR %q: %w", list, entry.Cidr, err)
		}
		canonical := filter.CIDRString(cidr)
		if _, duplicate := seen[canonical]; duplicate {
			return nil, fmt.Errorf("duplicate %s CIDR %q (canonical %s)", list, entry.Cidr, canonical)
		}
		seen[canonical] = struct{}{}

		ttl, err := exactNonNegativeDuration(entry.Ttl)
		if err != nil {
			return nil, fmt.Errorf("invalid TTL for %s CIDR %q: %w", list, entry.Cidr, err)
		}
		parsed = append(parsed, parsedCIDR{cidr: cidr, ttl: ttl, canonical: canonical})
	}
	return parsed, nil
}

// exactNonNegativeDuration rejects protobuf durations that the generated
// AsDuration helper would normalize or clamp. In a full desired state, silently
// turning a negative/clamped TTL into a permanent or different lifetime is an
// over-allow and must fail before any mutation. Nil/zero means permanent.
func exactNonNegativeDuration(value *durationpb.Duration) (time.Duration, error) {
	if value == nil {
		return 0, nil
	}
	if err := value.CheckValid(); err != nil {
		return 0, err
	}
	duration := value.AsDuration()
	if duration < 0 {
		return 0, fmt.Errorf("negative duration")
	}
	roundTrip := durationpb.New(duration)
	if roundTrip.Seconds != value.Seconds || roundTrip.Nanos != value.Nanos {
		return 0, fmt.Errorf("duration is outside time.Duration range")
	}
	return duration, nil
}
