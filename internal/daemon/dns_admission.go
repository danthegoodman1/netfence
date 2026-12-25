package daemon

import (
	"container/list"
	"errors"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// dnsMaxQueryWait bounds the time a query waits for an active slot. Slots that
// turn over within the same bound answer a waiter within about a second, the
// shortest timeout stub resolvers commonly use.
const dnsMaxQueryWait = 500 * time.Millisecond

// dnsMaxWaitingOptions covers cookie, client subnet, keepalive, and padding
// with room to spare.
const dnsMaxWaitingOptions = 8

var (
	errDNSActiveLimit = errors.New("active query limit reached")
	errDNSWaitingFull = errors.New("waiting room full")
	errDNSWaitExpired = errors.New("wait for an active query slot expired")
	errDNSOverloaded  = errors.New("waiting room closed during sustained overload")
	errDNSSlowQueries = errors.New("waiting room closed by slow queries")
	errDNSStopping    = errors.New("DNS server stopping")
)

// dnsWaiters holds the queries of one attachment that wait for an active slot.
// A freed slot goes to the newest waiter, whose client is the likeliest to still
// want the answer.
//
// The room serves bursts and closes to arrivals when waiting stops paying off:
//   - A wait expires. The oldest waiter gets its slot last, so arrivals have
//     outpaced the slots for the whole wait. The room reopens once it has turned
//     nobody away for as long as a wait may last.
//   - A query holds its slot longer than a wait may last while every slot is
//     taken. The room reopens the same time after the last such query.
type dnsWaiters struct {
	mu              sync.Mutex
	turns           list.List // chan struct{}, oldest first; closed to grant a slot
	overloadedUntil time.Time
	slowUntil       time.Time
}

// maxQueryWait is shorter than dnsMaxQueryWait under a short query timeout, so a
// waiter keeps at least half of its deadline for the exchange.
func (s *DNSServer) maxQueryWait() time.Duration {
	return min(dnsMaxQueryWait, s.queryTimeout/2)
}

// admitQuery takes an active slot, waiting for one if the attachment has used
// all of its own. The caller returns the slot with releaseQuery.
func (s *DNSServer) admitQuery(req *dns.Msg) error {
	if acquireDNSSlots(s.resources.queries, s.globalResources.queries) {
		return nil
	}
	if cap(s.resources.waiting) == 0 || !mayWaitForDNSSlot(req) {
		return errDNSActiveLimit
	}
	place, err := s.joinWaiters()
	if err != nil || place == nil {
		return err
	}
	turn := place.Value.(chan struct{})
	timer := time.NewTimer(s.maxQueryWait())
	defer timer.Stop()
	stopping := s.lifecycleContext().Done()
	err = errDNSWaitExpired
	select {
	case <-turn:
	case <-timer.C:
	case <-stopping:
		err = errDNSStopping
	}

	s.waiters.mu.Lock()
	defer s.waiters.mu.Unlock()
	select {
	case <-turn:
	default:
		s.leaveWaitersLocked(place)
		if err == errDNSWaitExpired {
			s.waiters.overloadedUntil = time.Now().Add(s.maxQueryWait())
		}
		return err
	}
	select {
	case <-stopping:
		s.passSlotLocked()
		return errDNSStopping
	default:
		return nil
	}
}

// joinWaiters returns the caller's place, or nil if it took a slot that freed up
// meanwhile. Releases hold the same mutex, so a waiter never misses one.
func (s *DNSServer) joinWaiters() (*list.Element, error) {
	s.waiters.mu.Lock()
	defer s.waiters.mu.Unlock()
	if acquireDNSSlots(s.resources.queries, s.globalResources.queries) {
		return nil, nil
	}
	if dnsSlotsExhausted(s.globalResources.queries) {
		return nil, errDNSActiveLimit
	}
	now := time.Now()
	if now.Before(s.waiters.overloadedUntil) {
		s.waiters.overloadedUntil = now.Add(s.maxQueryWait())
		return nil, errDNSOverloaded
	}
	if now.Before(s.waiters.slowUntil) {
		return nil, errDNSSlowQueries
	}
	if !acquireDNSSlots(s.resources.waiting, s.globalResources.waiting) {
		return nil, errDNSWaitingFull
	}
	return s.waiters.turns.PushBack(make(chan struct{})), nil
}

func (s *DNSServer) leaveWaitersLocked(place *list.Element) {
	s.waiters.turns.Remove(place)
	releaseDNSSlots(s.resources.waiting, s.globalResources.waiting)
}

// releaseQuery returns the slot of a query that held it for the given time.
func (s *DNSServer) releaseQuery(held time.Duration) {
	s.waiters.mu.Lock()
	defer s.waiters.mu.Unlock()
	if held <= s.maxQueryWait() {
		s.passSlotLocked()
		return
	}
	// Slow answers come too late for most waiters, so the slot goes to the next
	// arrival. That answers more queries under sustained overload, although
	// waiters can expire while slots stand free.
	if dnsSlotsExhausted(s.resources.queries) {
		s.waiters.slowUntil = time.Now().Add(s.maxQueryWait())
	}
	releaseDNSSlots(s.resources.queries, s.globalResources.queries)
}

// passSlotLocked gives the caller's slot to the newest waiter or frees it. An
// exhausted daemon-wide limit belongs to every attachment, so waiters leave its
// slots to whichever query arrives next.
func (s *DNSServer) passSlotLocked() {
	newest := s.waiters.turns.Back()
	if newest == nil || dnsSlotsExhausted(s.globalResources.queries) {
		releaseDNSSlots(s.resources.queries, s.globalResources.queries)
		return
	}
	s.leaveWaitersLocked(newest)
	close(newest.Value.(chan struct{}))
}

// mayWaitForDNSSlot admits to the waiting room only what stub resolvers send:
// one question and at most an OPT record. Decoding compressed records can turn a
// 512-byte packet into 120 KB, which a waiting query must not hold.
func mayWaitForDNSSlot(req *dns.Msg) bool {
	if len(req.Question) != 1 || len(req.Answer)+len(req.Ns) != 0 {
		return false
	}
	if len(req.Extra) == 0 {
		return true
	}
	opt := req.IsEdns0()
	return len(req.Extra) == 1 && opt != nil && len(opt.Option) <= dnsMaxWaitingOptions
}
