package daemon

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	// dnsResendInterval is the wait before an unanswered upstream UDP query is
	// resent. Each later wait doubles, which allows four resends within
	// dnsExchangeTimeout.
	dnsResendInterval = 250 * time.Millisecond

	// A full budget holds one resend for every dnsResendShare concurrent queries,
	// and a run of dnsQuickAnswersPerToken quick answers earns one back.
	dnsResendShare          = 32
	dnsQuickAnswersPerToken = 8

	// All attachments together may spend dnsSharedResends more tokens than they
	// earn, plus one for every dnsSharedResendRefill that passes.
	dnsSharedResends      = 8
	dnsSharedResendRefill = 5 * time.Second
)

// exchangeUDP asks one upstream over UDP. The first copy of the query decides the
// result: its answer, failure or timeout is returned as is. If it stays unanswered
// for dnsResendInterval, resendUDP repeats it, and a definite answer to a repeat
// ends the wait early. The upstream may reply differently to each copy, so an answer
// to a repeat can win over a failure that the first copy would receive later.
func exchangeUDP(ctx context.Context, req *dns.Msg, upstream string, resends *dnsResendBudget) (*dns.Msg, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var resent atomic.Pointer[dns.Msg]
	timer := time.AfterFunc(dnsResendInterval, func() {
		if resp := resendUDP(ctx, req, upstream, resends); resp != nil {
			resent.Store(resp)
			cancel()
		}
	})
	client := &dns.Client{Net: "udp", Timeout: dnsExchangeTimeout}
	resp, err := exchangeDNSContext(ctx, client, req.Copy(), upstream)
	quick := timer.Stop() && err == nil && isDefiniteAnswer(resp)
	if err != nil {
		if resp = resent.Load(); resp == nil {
			return nil, err
		}
	}
	resends.recordAnswer(quick)
	return resp, nil
}

// resendUDP repeats an unanswered query at doubling intervals until ctx ends,
// skipping a repeat when resends does not allow it. It uses its own socket, so an
// error or a failure reply that a repeat causes stays apart from the first copy's
// exchange. It returns nil without a definite answer.
func resendUDP(ctx context.Context, req *dns.Msg, upstream string, resends *dnsResendBudget) *dns.Msg {
	resends.recordSilence()
	interval := dnsResendInterval
	for !resends.take() {
		interval *= 2
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
	req = req.Copy()
	client := &dns.Client{Net: "udp", Timeout: dnsExchangeTimeout}
	conn, err := client.DialContext(ctx, upstream)
	if err != nil {
		return nil
	}
	defer conn.Close()
	// Closing the socket wakes a blocked read when the first copy is answered.
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	if opt := req.IsEdns0(); opt != nil {
		conn.UDPSize = opt.UDPSize()
	}
	var sent time.Time
	for ctx.Err() == nil {
		if sent.IsZero() || resends.take() {
			sent = time.Now()
			_ = conn.WriteMsg(req)
		}
		interval *= 2
		_ = conn.SetReadDeadline(time.Now().Add(interval))
		for ctx.Err() == nil {
			resp, err := conn.ReadMsg()
			if err == nil && resp.Id == req.Id && isDefiniteAnswer(resp) && answersQuestion(resp, req) {
				if time.Since(sent) < dnsResendInterval {
					resends.recordUsefulResend()
				}
				return resp
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				break
			}
		}
	}
	return nil
}

// isDefiniteAnswer reports whether resp settles a query without a TCP retry or
// another upstream.
func isDefiniteAnswer(resp *dns.Msg) bool {
	return resp.Response && !resp.Truncated && (resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError)
}

func answersQuestion(resp, req *dns.Msg) bool {
	if len(resp.Question) != 1 {
		return false
	}
	got, want := resp.Question[0], req.Question[0]
	if got.Qtype != want.Qtype || got.Qclass != want.Qclass {
		return false
	}
	gotName, gotErr := validateAndNormalizeDomain(got.Name)
	wantName, wantErr := validateAndNormalizeDomain(want.Name)
	return gotErr == nil && wantErr == nil && gotName == wantName
}

// dnsResendBudget keeps useless resends from adding load to a struggling
// upstream. Every resend spends a token. An answer within dnsResendInterval shows
// that the resend replaced a lost datagram, and returns two. An overloaded or
// silent upstream answers later or not at all, so its tokens stay spent. One that
// drops queries above a rate limit answers some repeats quickly and keeps receiving
// them.
//
// Quick answers to other queries also earn tokens, but only in an unbroken run. An
// overloaded upstream may still answer cached names quickly, and those answers
// must not pay for resends of the rest.
//
// After an outage, stuck queries can hold every slot, so no new query reaches the
// recovered upstream. While that lasts, one resend per dnsResendInterval needs no
// token. Its answer returns two, which frees the other queries.
type dnsResendBudget struct {
	queries    chan struct{} // the attachment's query slots
	shared     *dnsResendLimit
	tokens     chan struct{}
	quickRun   atomic.Uint64
	lastAnswer atomic.Int64 // Unix nanoseconds, also set by a resend without a token
}

func newDNSResendBudget(queries chan struct{}, shared *dnsResendLimit) *dnsResendBudget {
	budget := &dnsResendBudget{
		queries: queries,
		shared:  shared,
		tokens:  make(chan struct{}, (cap(queries)+dnsResendShare-1)/dnsResendShare),
	}
	for range cap(budget.tokens) {
		budget.give()
	}
	return budget
}

// take reports whether a resend may leave now.
func (b *dnsResendBudget) take() bool {
	select {
	case <-b.tokens:
		if b.shared.take() {
			return true
		}
		b.give()
	default:
	}
	return len(b.queries) == cap(b.queries) && claimResendInterval(&b.lastAnswer) && claimResendInterval(&b.shared.lastProbe)
}

// give adds a token and reports whether the budget had room for it.
func (b *dnsResendBudget) give() bool {
	select {
	case b.tokens <- struct{}{}:
		return true
	default:
		return false
	}
}

func (b *dnsResendBudget) recordUsefulResend() {
	for range 2 {
		b.give()
		b.shared.give()
	}
}

func (b *dnsResendBudget) recordAnswer(quick bool) {
	b.lastAnswer.Store(time.Now().UnixNano())
	if quick && b.quickRun.Add(1)%dnsQuickAnswersPerToken == 0 && b.give() {
		b.shared.give()
	}
}

func (b *dnsResendBudget) recordSilence() {
	b.quickRun.Store(0)
}

// dnsResendLimit bounds the resends of all attachments together, because many
// attachments may share one struggling upstream. Its zero value is full.
//
// Every resend that spends an attachment's token also spends one here, and both
// return together. An attachment whose own budget is full returns nothing here, so
// healthy attachments do not pay for resends to an overloaded upstream. The refill
// over time replaces tokens held by attachments that never earn them back.
//
// While the limit is spent, queries run as if nothing were resent.
type dnsResendLimit struct {
	mu        sync.Mutex
	fullAt    time.Time    // when the refill alone will have replaced every spent token
	lastProbe atomic.Int64 // Unix nanoseconds of the last resend without a token
}

func (l *dnsResendLimit) take() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.fullAt.Before(now) {
		l.fullAt = now
	}
	if l.fullAt.Sub(now) > (dnsSharedResends-1)*dnsSharedResendRefill {
		return false
	}
	l.fullAt = l.fullAt.Add(dnsSharedResendRefill)
	return true
}

func (l *dnsResendLimit) give() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fullAt = l.fullAt.Add(-dnsSharedResendRefill)
}

// claimResendInterval moves mark to now and returns true if at least
// dnsResendInterval has passed since mark.
func claimResendInterval(mark *atomic.Int64) bool {
	last, now := mark.Load(), time.Now().UnixNano()
	return now-last >= int64(dnsResendInterval) && mark.CompareAndSwap(last, now)
}
