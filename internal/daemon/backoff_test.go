package daemon

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// midJitter is a deterministic jitter source that always returns 0.5, which
// makes the jitter factor exactly 1.0 — next then returns the un-jittered
// base delay, so the exponential schedule can be asserted exactly.
func midJitter() float64 { return 0.5 }

func nextDelay(b *reconnectBackoff) time.Duration {
	delay, _ := b.next(time.Now())
	return delay
}

func TestReconnectBackoffStartsAtFloorDoublesAndCaps(t *testing.T) {
	b := newReconnectBackoff(time.Second, 30*time.Second, midJitter)

	want := []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		30 * time.Second, // 32s capped to the max
		30 * time.Second, // stays at the cap
		30 * time.Second,
	}
	for i, w := range want {
		require.Equal(t, w, nextDelay(b), "delay #%d", i)
	}
}

func TestReconnectBackoffJitterStaysWithinBounds(t *testing.T) {
	// A seeded PRNG keeps the test deterministic while still exercising
	// the full jitter range.
	rng := rand.New(rand.NewPCG(1, 2))
	b := newReconnectBackoff(time.Second, 30*time.Second, rng.Float64)

	base := time.Second
	for i := 0; i < 50; i++ {
		d := nextDelay(b)
		lo := time.Duration(float64(base) * (1 - backoffJitterFraction))
		hi := time.Duration(float64(base) * (1 + backoffJitterFraction))
		require.GreaterOrEqual(t, d, lo, "delay #%d below jitter lower bound", i)
		require.LessOrEqual(t, d, hi, "delay #%d above jitter upper bound", i)
		require.Positive(t, d, "delay #%d must be positive", i)
		if base *= 2; base > 30*time.Second {
			base = 30 * time.Second
		}
	}
}

func TestReconnectBackoffExtremeJitterNeverNonPositive(t *testing.T) {
	// rnd()==0 is the worst case (factor 1-backoffJitterFraction); even
	// with a pathological 1ns floor the delay must stay positive so Run
	// can never hot-loop.
	b := newReconnectBackoff(time.Nanosecond, time.Nanosecond, func() float64 { return 0 })
	for i := 0; i < 10; i++ {
		require.Positive(t, nextDelay(b), "delay #%d", i)
	}
}

func TestReconnectBackoffResetsAfterHealthyConnection(t *testing.T) {
	b := newReconnectBackoff(time.Second, 30*time.Second, midJitter)

	// Escalate to the cap.
	for i := 0; i < 8; i++ {
		nextDelay(b)
	}
	require.Equal(t, 30*time.Second, nextDelay(b))

	// A connection that stayed CONNECTED for the healthy age earns one early
	// dial and resets the schedule to the floor. The early dial must connect
	// before the schedule's first dial, one floor delay after the close.
	closed := time.Now()
	b.noteOutcome(closed.Add(-cpConnectionHealthyAge), closed)
	delay, dialBy := b.next(closed)
	require.Equal(t, earlyReconnectWindow/2, delay)
	require.Equal(t, closed.Add(time.Second), dialBy)
}

// TestReconnectBackoffKeepsScheduleAfterEarlyDial checks that the schedule's
// first dial starts one floor delay after the close however the early dial
// ends, and that later delays double from there.
func TestReconnectBackoffKeepsScheduleAfterEarlyDial(t *testing.T) {
	tests := []struct {
		name      string
		connected time.Duration // after the close; zero if it never connected
		ended     time.Duration // after the close
		next      time.Duration // schedule's next dial, after the close
		then      time.Duration // delay after that dial fails
	}{
		{"refused at once", 0, 75 * time.Millisecond, time.Second, 2 * time.Second},
		{"failed halfway", 0, 500 * time.Millisecond, time.Second, 2 * time.Second},
		{"abandoned at the deadline", 0, 1001 * time.Millisecond, 1001 * time.Millisecond, 2 * time.Second},
		{"connected and dropped at once", 80 * time.Millisecond, 90 * time.Millisecond, time.Second, 2 * time.Second},
		{"connected and dropped after 5s", 80 * time.Millisecond, 5 * time.Second, 6 * time.Second, 2 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newReconnectBackoff(time.Second, 30*time.Second, midJitter)
			closed := time.Now()
			b.noteOutcome(closed.Add(-cpConnectionHealthyAge), closed)
			b.next(closed)

			var connectedAt time.Time
			if tt.connected != 0 {
				connectedAt = closed.Add(tt.connected)
			}
			ended := closed.Add(tt.ended)
			b.noteOutcome(connectedAt, ended)
			delay, dialBy := b.next(ended)
			require.Equal(t, tt.next, tt.ended+delay)
			require.Zero(t, dialBy, "only the early dial has a deadline")

			b.noteOutcome(time.Time{}, closed.Add(tt.next))
			require.Equal(t, tt.then, nextDelay(b))
		})
	}
}

func TestReconnectBackoffSpreadsEarlyDialAcrossWindow(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	b := newReconnectBackoff(time.Second, 30*time.Second, rng.Float64)

	now := time.Now()
	quarters := make([]int, 4)
	for i := 0; i < 1000; i++ {
		b.noteOutcome(now.Add(-cpConnectionHealthyAge), now)
		d, dialBy := b.next(now)
		require.GreaterOrEqual(t, d, time.Duration(0))
		require.Less(t, d, earlyReconnectWindow)
		require.InDelta(t, time.Second, dialBy.Sub(now), backoffJitterFraction*float64(time.Second))
		quarters[d*4/earlyReconnectWindow]++
	}
	for i, n := range quarters {
		require.InDelta(t, 250, n, 50, "quarter %d of the window", i)
	}
}

// TestReconnectBackoffPacesFlappingControlPlane counts the dials one daemon
// makes in an hour against a control plane that accepts every connection and
// drops it after a fixed age.
func TestReconnectBackoffPacesFlappingControlPlane(t *testing.T) {
	tests := []struct {
		name     string
		age      time.Duration
		maxDials int
	}{
		{"drops at the healthy age", cpConnectionHealthyAge, 120},
		{"drops just before the healthy age", cpConnectionHealthyAge - time.Second, 65},
		{"drops at once", 0, 125},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newReconnectBackoff(time.Second, 30*time.Second, midJitter)
			start := time.Now()
			dials := 0
			for now := start; now.Sub(start) < time.Hour; dials++ {
				connectedAt := now
				now = now.Add(tt.age)
				b.noteOutcome(connectedAt, now)
				delay, _ := b.next(now)
				now = now.Add(delay)
			}
			require.LessOrEqual(t, dials, tt.maxDials)
		})
	}
}

func TestReconnectBackoffDoesNotResetOnUnhealthyOutcome(t *testing.T) {
	b := newReconnectBackoff(time.Second, 30*time.Second, midJitter)
	for i := 0; i < 8; i++ {
		nextDelay(b)
	}

	now := time.Now()
	// Never connected at all (dial failure): no reset.
	b.noteOutcome(time.Time{}, now)
	require.Equal(t, 30*time.Second, nextDelay(b), "dial failure must not reset the backoff")

	// Connected but died almost immediately: no reset (would thrash at
	// the floor against a flapping control plane).
	b.noteOutcome(now.Add(-cpConnectionHealthyAge/2), now)
	require.Equal(t, 30*time.Second, nextDelay(b), "instantly-dying connection must not reset the backoff")
}

func TestReconnectBackoffDefaultsForZeroInputs(t *testing.T) {
	// Zero floor/max mean "use the defaults", never "no delay" — the same
	// convention as the config knobs.
	b := newReconnectBackoff(0, 0, midJitter)
	require.Equal(t, reconnectBackoffFloor, nextDelay(b))
	last := time.Duration(0)
	for i := 0; i < 10; i++ {
		last = nextDelay(b)
	}
	require.Equal(t, defaultReconnectBackoffMax, last)

	// A cap below the floor is raised to the floor.
	b = newReconnectBackoff(5*time.Second, time.Second, midJitter)
	require.Equal(t, 5*time.Second, nextDelay(b))
	require.Equal(t, 5*time.Second, nextDelay(b))
}
