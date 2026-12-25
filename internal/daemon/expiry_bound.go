package daemon

import (
	"math/rand/v2"
	"time"
)

// expiryRescanInterval caps the time between full scans of a registry, and so
// caps how long an expired rule can outlive a mistake in its expiryBound.
const expiryRescanInterval = 30 * time.Second

// expiryBound tells the TTL janitor when a registry next needs a scan. A
// finished scan sets it, and include lowers it. The zero value is always due.
// The lock that guards the registry also guards its bound.
type expiryBound struct {
	next time.Time // a tick at or after next scans
	seen time.Time // latest tick that found nothing left to expire
}

func (b *expiryBound) due(now time.Time) bool {
	if now.Before(b.seen) { // the clock stepped back
		*b = expiryBound{}
	}
	if !now.Before(b.next) {
		return true
	}
	b.seen = now
	return false
}

// include lowers the bound to a deadline that is about to be written. No tick
// has checked that deadline yet, so seen starts over.
func (b *expiryBound) include(deadline time.Time) {
	if deadline.Before(b.next) {
		*b = expiryBound{next: deadline}
	}
}

// scan starts a full scan, which must visit every deadline. The registry stays
// due until the caller stores the scan's bound.
//
// Random waits spread the scans of many attachments. The first scan after a
// reset waits up to a full interval. Later waits vary by a quarter, so registries
// that one event has aligned drift apart again.
func (b *expiryBound) scan(now time.Time) expiryScan {
	seen := b.seen
	*b = expiryBound{}
	wait := expiryRescanInterval - rand.N(expiryRescanInterval/4)
	if seen.IsZero() {
		wait = rand.N(expiryRescanInterval)
	}
	return expiryScan{now: now, seen: seen, next: now.Add(wait)}
}

type expiryScan struct {
	now, seen time.Time
	next      time.Time // earliest live deadline, or the next rescan
	late      int       // expired deadlines that an earlier tick skipped
}

// expired reports whether deadline is due. A zero deadline is permanent. Callers
// test deadline.Before(s.next) first, because that call inlines and rules out most
// deadlines.
func (s *expiryScan) expired(deadline time.Time) bool {
	if deadline.IsZero() || !deadline.Before(s.next) {
		return false
	}
	if deadline.After(s.now) {
		s.next = deadline
		return false
	}
	if !deadline.After(s.seen) {
		s.late++
	}
	return true
}

func (s *expiryScan) bound() expiryBound {
	return expiryBound{next: s.next, seen: s.now}
}
