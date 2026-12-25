package daemon

import "time"

// expiryBound tells the TTL janitor when a registry next needs a scan. While
// known, next is at or before every finite deadline in the registry, so a tick
// earlier than next has nothing to expire. The zero value is unknown, which is
// always due.
type expiryBound struct {
	known bool
	next  time.Time // zero when the registry has no finite deadline
}

func (b *expiryBound) due(now time.Time) bool {
	return !b.known || !b.next.IsZero() && !b.next.After(now)
}

// note lowers the bound to cover deadline. A zero deadline is permanent.
func (b *expiryBound) note(deadline time.Time) {
	if !deadline.IsZero() && (b.next.IsZero() || deadline.Before(b.next)) {
		b.next = deadline
	}
}

// schedule turns a TTL into a deadline and covers it before the caller
// publishes it. Extending or dropping a deadline leaves the bound early, which
// costs one scan.
func (b *expiryBound) schedule(now time.Time, ttl time.Duration) time.Time {
	deadline := now.Add(ttl)
	b.note(deadline)
	return deadline
}
