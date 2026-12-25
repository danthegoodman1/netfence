package daemon

import (
	"container/list"
	"maps"
	"net"
	"slices"
	"sync"
	"time"
)

const (
	// maxDNSDecisionLifetime caps the lifetime that a control plane may grant.
	maxDNSDecisionLifetime = 5 * time.Minute

	// Reuse ends when the control plane has been out of touch for this long,
	// because a revocation may be waiting to reach the daemon. The default lasts
	// through the third redial, which starts at most 8.4 seconds after the daemon
	// loses the stream. The control plane may set another limit up to the maximum.
	defaultDNSOutageReuse = 10 * time.Second
	maxDNSOutageReuse     = 2 * time.Minute

	// dnsProbeInterval paces the probes that keep the daemon in touch.
	dnsProbeInterval = time.Second

	maxDNSDecisionBytes       = 256 << 10 // held by one attachment
	maxGlobalDNSDecisionBytes = 32 << 20  // held by the daemon
	maxDNSDecisionSize        = 8 << 10   // one decision; about 120 addresses

	// A decision is charged for its name, its addresses, and a fixed overhead
	// that covers the entry, map and list storage.
	dnsDecisionOverhead     = 384
	dnsDecisionAddressBytes = 64
)

// dnsDecisionPool bounds the decisions held by every attachment together. When
// it is full, the daemon's least recently used decision makes room.
//
// It also tracks whether the control plane can still revoke them. Commands and
// probe answers share one ordered stream, so an answered probe proves that the
// daemon has applied every command from before it sent the probe.
type dnsDecisionPool struct {
	mu     sync.Mutex // leaf lock; guards the pool and each attachment's decisions
	bytes  int
	recent list.List // of *dnsHeldDecision, most recently used first

	expires   time.Time // when the last held lifetime ends
	probeID   uint64    // of the newest probe
	probeSent time.Time // when the newest probe was sent; zero once answered
	confirmed time.Time // when the newest answered probe was sent
}

// nextProbe returns the ID of the probe to send now. It reports false while no
// decision is reusable or an earlier probe awaits its answer.
func (p *dnsDecisionPool) nextProbe(now time.Time) (uint64, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	waiting := !p.probeSent.IsZero() && dnsElapsed(now, p.probeSent) < defaultDNSOutageReuse
	if waiting || p.recent.Len() == 0 || !now.Before(p.expires) {
		return 0, false
	}
	p.probeID++
	p.probeSent = now
	return p.probeID, true
}

// confirm records the control plane's answer to a probe. The proof dates from
// when the daemon sent the probe, however long the answer took.
func (p *dnsDecisionPool) confirm(id uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if id == p.probeID && !p.probeSent.IsZero() {
		p.confirmed, p.probeSent = p.probeSent, time.Time{}
	}
}

// forgetStream drops the probe state of a stream that has ended.
func (p *dnsDecisionPool) forgetStream() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.confirmed, p.probeSent = time.Time{}, time.Time{}
}

// dnsElapsed returns the time from past to now. The monotonic clock stops while
// the host is suspended, so it also compares wall clocks and trusts the larger
// difference.
func dnsElapsed(now, past time.Time) time.Duration {
	return max(now.Sub(past), now.Round(0).Sub(past.Round(0)))
}

// dnsDecisions holds the control-plane decisions that one attachment may reuse.
// It replaces only the question to the control plane: a reused decision passes
// through the same generation check and filter admission as a fresh one.
//
// Lifetimes run from the moment the daemon asked, so they end no later than the
// control plane intended. Reuse pauses while the control plane is out of touch,
// because the daemon would miss a revocation.
type dnsDecisions struct {
	pool *dnsDecisionPool
	now  func() time.Time

	held     map[dnsDecisionKey]*dnsHeldDecision
	removed  int       // keys deleted since held was allocated
	recent   list.List // of *dnsHeldDecision, most recently used first
	bytes    int
	revision uint64 // advancing it rejects answers to questions already asked
}

type dnsDecisionKey struct {
	name  string // wire-canonical
	qtype uint16
}

type dnsHeldDecision struct {
	owner      *dnsDecisions
	key        dnsDecisionKey
	decision   DnsProxyDecision
	asked      time.Time
	lifetime   time.Duration
	outage     time.Duration // how long reuse may continue out of touch
	generation uint64
	size       int
	inOwner    *list.Element
	inPool     *list.Element
}

// dnsQuestion records when, and under which policy, the daemon asked the control
// plane, so that keep can reject a decision that a revocation overtook.
type dnsQuestion struct {
	key        dnsDecisionKey
	asked      time.Time
	generation uint64
	revision   uint64
}

func newDNSDecisions(sink DNSFilterSink) *dnsDecisions {
	if concrete, ok := sink.(*dnsFilterSink); ok {
		return &dnsDecisions{
			pool: &concrete.server.dnsDecisions,
			now:  func() time.Time { return concrete.server.now() },
		}
	}
	return &dnsDecisions{pool: new(dnsDecisionPool), now: time.Now}
}

// find returns the decision to reuse for key under the given DNS policy
// generation. Without one, it returns the question whose answer keep accepts.
func (d *dnsDecisions) find(key dnsDecisionKey, generation uint64) (DnsProxyDecision, dnsQuestion, bool) {
	now := d.now()
	d.pool.mu.Lock()
	defer d.pool.mu.Unlock()
	question := dnsQuestion{key: key, asked: now, generation: generation, revision: d.revision}
	held := d.held[key]
	if held == nil {
		return DnsProxyDecision{}, question, false
	}
	age := dnsElapsed(now, held.asked)
	decision := held.decision
	reusable := held.generation == generation && age < held.lifetime
	if len(decision.IPs) != 0 {
		// Round the age up so the reply never outlives the address in the filter.
		spent := uint32((age + time.Second - 1) / time.Second)
		reusable = reusable && spent < decision.TTLSeconds
		decision.TTLSeconds -= spent
		decision.age = age
	}
	if !reusable {
		d.removeLocked(held)
		return DnsProxyDecision{}, question, false
	}
	// The control plane stood by the decision when it answered the question and
	// when it answered the newest probe. The decision stays held without recent
	// proof, because a late probe answer can still provide it.
	if age >= held.outage && dnsElapsed(now, d.pool.confirmed) >= held.outage {
		return DnsProxyDecision{}, question, false
	}
	d.recent.MoveToFront(held.inOwner)
	d.pool.recent.MoveToFront(held.inPool)
	return decision, question, true
}

// newHeld returns the control plane's answer to question in the form that keep
// holds, or nil if the daemon may use the answer only once. An answer with
// override addresses is held no longer than its own TTL.
func (d *dnsDecisions) newHeld(question dnsQuestion, decision DnsProxyDecision) *dnsHeldDecision {
	if decision.LifetimeSeconds == 0 {
		return nil
	}
	lifetime := min(time.Duration(decision.LifetimeSeconds)*time.Second, maxDNSDecisionLifetime)
	if !decision.Allow {
		decision.IPs = nil
	}
	if len(decision.IPs) != 0 {
		if slices.ContainsFunc(decision.IPs, func(ip string) bool { return net.ParseIP(ip) == nil }) {
			return nil
		}
		decision.IPs = slices.Clone(decision.IPs)
		if decision.TTLSeconds == 0 {
			decision.TTLSeconds = defaultDNSTTLSeconds
		}
	}
	outage := defaultDNSOutageReuse
	if decision.OutageSeconds != 0 {
		outage = min(time.Duration(decision.OutageSeconds)*time.Second, maxDNSOutageReuse)
	}
	held := &dnsHeldDecision{
		owner:      d,
		key:        question.key,
		decision:   decision,
		asked:      question.asked,
		lifetime:   lifetime,
		outage:     outage,
		generation: question.generation,
		size:       dnsDecisionOverhead + len(question.key.name)*9/8 + len(decision.IPs)*dnsDecisionAddressBytes,
	}
	if held.size > maxDNSDecisionSize {
		return nil
	}
	return held
}

// keep takes the control plane's answer to question and holds it for the lifetime
// it grants. An answer ends the lifetime of an older question's answer for the
// same key, even if it grants none itself.
func (d *dnsDecisions) keep(question dnsQuestion, decision DnsProxyDecision) {
	held := d.newHeld(question, decision)
	d.pool.mu.Lock()
	defer d.pool.mu.Unlock()
	if d.revision != question.revision {
		return
	}
	if old := d.held[question.key]; old != nil {
		if old.asked.After(question.asked) {
			return
		}
		d.removeLocked(old)
	}
	if held == nil {
		return
	}
	if d.held == nil {
		d.held = make(map[dnsDecisionKey]*dnsHeldDecision)
	}
	d.held[held.key] = held
	held.inOwner, held.inPool = d.recent.PushFront(held), d.pool.recent.PushFront(held)
	d.bytes += held.size
	d.pool.bytes += held.size
	if ends := held.asked.Add(held.lifetime); ends.After(d.pool.expires) {
		d.pool.expires = ends
	}
	for d.bytes > maxDNSDecisionBytes {
		d.removeLocked(d.recent.Back().Value.(*dnsHeldDecision))
	}
	for d.pool.bytes > maxGlobalDNSDecisionBytes {
		oldest := d.pool.recent.Back().Value.(*dnsHeldDecision)
		oldest.owner.removeLocked(oldest)
	}
	// A Go map grows under steady insertion and deletion and never shrinks.
	// Rebuilding it keeps the attachment within its byte budget.
	if d.removed > len(d.held) {
		rebuilt := make(map[dnsDecisionKey]*dnsHeldDecision, len(d.held))
		maps.Copy(rebuilt, d.held)
		d.held, d.removed = rebuilt, 0
	}
}

// revoke drops every held decision and rejects the answer to every question
// already asked.
func (d *dnsDecisions) revoke() {
	d.pool.mu.Lock()
	defer d.pool.mu.Unlock()
	d.revision++
	for element := d.recent.Front(); element != nil; element = d.recent.Front() {
		d.removeLocked(element.Value.(*dnsHeldDecision))
	}
	d.held, d.removed = nil, 0
}

func (d *dnsDecisions) removeLocked(held *dnsHeldDecision) {
	delete(d.held, held.key)
	d.removed++
	d.recent.Remove(held.inOwner)
	d.pool.recent.Remove(held.inPool)
	d.bytes -= held.size
	d.pool.bytes -= held.size
}

// revokeDNSDecisions ends every decision lifetime granted to the attachment. It
// returns a second revocation for the caller to defer, which drops decisions
// made while the caller's policy change was under way.
func (s *Server) revokeDNSDecisions(id string) (again func()) {
	s.mu.RLock()
	state := s.attachments[id]
	s.mu.RUnlock()
	if state == nil || state.dns == nil {
		return func() {}
	}
	state.dns.decisions.revoke()
	return state.dns.decisions.revoke
}

// revokeAllDNSDecisions runs when a new control-plane stream starts. Commands
// sent while the daemon was away are lost, so every lifetime granted before the
// new stream ends with the old one.
func (s *Server) revokeAllDNSDecisions() {
	s.dnsDecisions.forgetStream()
	s.mu.RLock()
	states := slices.Collect(maps.Values(s.attachments))
	s.mu.RUnlock()
	for _, state := range states {
		if state.dns != nil {
			state.dns.decisions.revoke()
		}
	}
}
