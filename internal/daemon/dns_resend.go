package daemon

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	// dnsResendDelay is the wait before an unanswered upstream UDP query is resent.
	dnsResendDelay = 250 * time.Millisecond

	// Once useless resends to an upstream outnumber useful ones by dnsFreeResends,
	// the next one waits for dnsResendPause. Every further one doubles the pause, up
	// to 64 times. The count stops there.
	dnsFreeResends         = 4
	dnsResendPause         = time.Second
	dnsResendPauseDoubling = 6

	dnsResendMaxUpstreams = 1024
)

// exchangeUDP asks one upstream over UDP. The first copy of the query decides the
// result: its answer, failure or timeout is returned as is. If it stays unanswered
// for dnsResendDelay, one more copy leaves from a second socket, under its own random
// ID, as soon as resends allows it. A definite answer to that copy ends the wait
// early. Any other outcome of the second copy is ignored.
func exchangeUDP(ctx context.Context, req *dns.Msg, upstream string, resends *dnsResendLimit) (*dns.Msg, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	client := &dns.Client{Net: "udp", Timeout: dnsExchangeTimeout}
	var resent atomic.Pointer[dns.Msg]
	defer time.AfterFunc(dnsResendDelay, func() {
		for !resends.allow(upstream) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(dnsResendDelay):
			}
		}
		second := req.Copy()
		second.Id = dns.Id()
		sent := time.Now()
		resp, err := exchangeDNSContext(ctx, client, second, upstream)
		if err != nil || !isDefiniteAnswer(resp) || !answersQuestion(resp, req) {
			return
		}
		if time.Since(sent) < dnsResendDelay {
			resends.recordUseful(upstream)
		}
		resp.Id = req.Id
		resent.Store(resp)
		cancel()
	}).Stop()
	resp, err := exchangeDNSContext(ctx, client, req.Copy(), upstream)
	if err != nil {
		if answer := resent.Load(); answer != nil {
			return answer, nil
		}
	}
	return resp, err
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

// dnsResendLimit stops resends to an upstream that they do not help. A resend is
// useful if it is answered within dnsResendDelay, which shows that it replaced a
// lost datagram. An overloaded, slow or silent upstream answers later or not at
// all, and soon gets one datagram per query apart from a rare resend that checks
// whether it has recovered. Quick answers to first copies count for nothing, and a
// useful resend makes up for only one useless one: an overloaded upstream may still
// answer cached names quickly. The count has a ceiling, so a few useful resends
// make up for any number of names that never answered.
//
// All attachments share one limit, because they may share an upstream. The zero
// value is ready to use.
type dnsResendLimit struct {
	mu         sync.Mutex
	byUpstream map[string]dnsUselessResends
}

type dnsUselessResends struct {
	count int // less the useful ones; a resend without an answer yet is useless
	next  time.Time
}

// allow reports whether a resend to upstream may leave now, and counts it.
func (l *dnsResendLimit) allow(upstream string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	useless, now := l.byUpstream[upstream], time.Now()
	if now.Before(useless.next) {
		return false
	}
	useless.count = min(useless.count+1, dnsFreeResends+dnsResendPauseDoubling)
	if pauses := useless.count - dnsFreeResends; pauses >= 0 {
		useless.next = now.Add(dnsResendPause << pauses)
	}
	if len(l.byUpstream) >= dnsResendMaxUpstreams {
		clear(l.byUpstream)
	}
	if l.byUpstream == nil {
		l.byUpstream = make(map[string]dnsUselessResends)
	}
	l.byUpstream[upstream] = useless
	return true
}

// recordUseful ends the pause of upstream and takes back two useless resends: the
// one that proved useful, and one earlier.
func (l *dnsResendLimit) recordUseful(upstream string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	count := l.byUpstream[upstream].count - 2
	if count <= 0 {
		delete(l.byUpstream, upstream)
		return
	}
	l.byUpstream[upstream] = dnsUselessResends{count: count}
}
