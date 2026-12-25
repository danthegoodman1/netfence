package daemon

import (
	"math/rand/v2"
	"time"
)

// expiryRescanInterval caps the time between full scans of a registry, and so
// caps how long an expired rule can outlive a mistake in its expiryBound.
const expiryRescanInterval = 30 * time.Second

// expiryBound tells the TTL janitor when a registry next needs a scan. Only a
// finished scan sets it. The zero value is always due.
type expiryBound struct {
	next time.Time // a tick at or after next scans
	seen time.Time // latest tick that found nothing left to expire
}

func (b *expiryBound) due(now time.Time) bool {
	b.observe(now)
	if !now.Before(b.next) {
		return true
	}
	b.seen = now
	return false
}

// observe forgets the bound if the clock stepped back, because new deadlines can
// then fall before next.
func (b *expiryBound) observe(now time.Time) {
	if now.Before(b.seen) {
		*b = expiryBound{}
	}
}

// scan starts a full scan, which must visit every deadline. The registry stays
// due until the caller stores the scan's bound. The random part of the limit
// spreads the scans of many attachments over many ticks.
func (b *expiryBound) scan(now time.Time, limit time.Duration) expiryScan {
	b.next = time.Time{}
	return expiryScan{now: now, seen: b.seen, next: now.Add(limit/2 + rand.N(limit/2+1))}
}

type expiryScan struct {
	now, seen time.Time
	next      time.Time // earliest live deadline, or the scan limit
	late      int       // expired deadlines that an earlier tick skipped
}

// expired reports whether deadline is due. A zero deadline is permanent.
func (s *expiryScan) expired(deadline time.Time) bool {
	return deadline.Before(s.next) && s.expiredBeforeNext(deadline)
}

func (s *expiryScan) expiredBeforeNext(deadline time.Time) bool {
	if deadline.IsZero() {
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
