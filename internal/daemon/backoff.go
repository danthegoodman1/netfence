package daemon

import (
	"math/rand/v2"
	"time"
)

const (
	// reconnectBackoffFloor is the first delay of the exponential
	// control-plane reconnect schedule. Kept as an in-code constant; only the
	// cap is configurable (control_plane.reconnect_backoff_max).
	reconnectBackoffFloor = time.Second

	// earlyReconnectWindow spreads the one early dial that follows a healthy
	// connection. PROXY-mode DNS fails until the dial lands, so the window
	// sets the outage of a routine close: half the window on average. It also
	// sets how hard a fleet that lost one control plane arrives together:
	// fleet size divided by the window.
	earlyReconnectWindow = 150 * time.Millisecond

	// defaultReconnectBackoffMax caps the exponential reconnect schedule
	// when control_plane.reconnect_backoff_max is zero/unset.
	defaultReconnectBackoffMax = 30 * time.Second

	// backoffJitterFraction spreads each reconnect delay by ±20% so a fleet
	// of daemons that lost the same control plane at the same moment does
	// not reconnect in lockstep.
	backoffJitterFraction = 0.2

	// cpConnectionHealthyAge is how long a connection must have stayed
	// CONNECTED to earn one early dial and reset the reconnect backoff to
	// the floor. A connection that dies instantly keeps escalating instead of
	// thrashing at the floor (mirrors nlSubscriptionHealthyAge in watcher.go).
	cpConnectionHealthyAge = 30 * time.Second
)

// reconnectBackoff computes jittered, capped exponential delays between
// control-plane reconnect attempts: floor, 2×floor, 4×floor, … up to max,
// each spread by ±backoffJitterFraction. A connection that proved healthy
// resets the schedule to the floor and adds one early dial ahead of it (see
// noteOutcome). The early dial leaves the schedule in place: its first delay
// still counts from the close.
type reconnectBackoff struct {
	floor time.Duration // base of the schedule (first and post-reset delay)
	max   time.Duration // cap on the un-jittered base delay
	cur   time.Duration // next un-jittered base delay
	early bool          // the next dial is the early one
	// due is when the schedule's first dial starts after a healthy connection
	// closed. The early dial must connect by then or give way. Zero without an
	// early dial outstanding.
	due time.Time
	// rnd is the jitter source, returning values in [0, 1). Injected by
	// tests for determinism; production uses rand.Float64.
	rnd func() float64
}

// newReconnectBackoff builds a schedule from floor to max. Non-positive
// inputs fall back to the defaults (zero configures nothing off, matching
// the config convention); a max below the floor is raised to it. A nil rnd
// uses math/rand/v2.
func newReconnectBackoff(floor, max time.Duration, rnd func() float64) *reconnectBackoff {
	if floor <= 0 {
		floor = reconnectBackoffFloor
	}
	if max <= 0 {
		max = defaultReconnectBackoffMax
	}
	if max < floor {
		max = floor
	}
	if rnd == nil {
		rnd = rand.Float64
	}
	return &reconnectBackoff{floor: floor, max: max, cur: floor, rnd: rnd}
}

// next returns the delay to wait before the next reconnect attempt, counted
// from now, and the time by which that attempt must connect (zero for no limit
// beyond the transport's own). The schedule's delay is the current base spread
// by ±backoffJitterFraction, is always positive, and doubles the base toward
// the cap. The early dial falls uniformly within earlyReconnectWindow and must
// connect before the schedule's first dial is due. If it fails or runs out of
// time, the next call returns what is left until then.
func (b *reconnectBackoff) next(now time.Time) (delay time.Duration, dialBy time.Time) {
	if b.early {
		b.early = false
		b.due = now.Add(b.scheduled())
		return time.Duration(b.rnd() * float64(earlyReconnectWindow)), b.due
	}
	if !b.due.IsZero() {
		delay = max(b.due.Sub(now), 0)
		b.due = time.Time{}
		return delay, time.Time{}
	}
	return b.scheduled(), time.Time{}
}

// scheduled returns the jittered current base and doubles it toward the cap.
func (b *reconnectBackoff) scheduled() time.Duration {
	base := b.cur
	b.cur *= 2
	if b.cur > b.max {
		b.cur = b.max
	}
	// factor is in [1-backoffJitterFraction, 1+backoffJitterFraction).
	factor := 1 + backoffJitterFraction*(2*b.rnd()-1)
	d := time.Duration(float64(base) * factor)
	if d <= 0 {
		// Unreachable with a sane floor; guard against a pathological
		// floor rounding to zero so the caller can never hot-loop.
		d = time.Millisecond
	}
	return d
}

// noteOutcome records how the last connection attempt ended: connectedAt is
// when it reached CONNECTED (zero if it never did) and now is the time it
// ended. Only a connection that stayed up at least cpConnectionHealthyAge
// earns an early dial and resets the schedule to the floor — a dial failure or
// an instantly-dying connection keeps escalating.
func (b *reconnectBackoff) noteOutcome(connectedAt, now time.Time) {
	if connectedAt.IsZero() {
		return
	}
	if !b.due.IsZero() && !now.Before(b.due) {
		// The early dial connected and outlived the schedule's first dial, so
		// that dial never ran. Its successor starts from the floor.
		b.due = time.Time{}
		b.cur = b.floor
	}
	if now.Sub(connectedAt) >= cpConnectionHealthyAge {
		b.cur = b.floor
		b.early = true
	}
}
