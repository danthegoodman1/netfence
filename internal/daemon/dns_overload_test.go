package daemon

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// dnsLoad describes the clients of one attachment. Each lookup is one query that
// its client repeats, up to attempts times, after every timeout.
type dnsLoad struct {
	rtt, jitter time.Duration // the upstream answers after rtt, give or take jitter
	slowShare   float64       // share of names that take slowRTT, or never answer if it is zero
	slowRTT     time.Duration
	outage      bool // the upstream goes silent for two seconds

	timeout  time.Duration
	attempts int

	burst int     // simultaneous lookups
	rate  float64 // or lookups per second, at random intervals
	even  bool    // at even intervals
	onOff bool    // doubled in the first half of each second, none in the second half
}

type dnsLoadWriter struct {
	captureDNSWriter
	answered chan struct{}
}

func (w *dnsLoadWriter) RemoteAddr() net.Addr { return &net.TCPAddr{} }

func (w *dnsLoadWriter) WriteMsg(msg *dns.Msg) error {
	if msg.Rcode == dns.RcodeRefused {
		close(w.answered)
	}
	return nil
}

// answers returns a timer for the upstream answer to one attempt of a lookup, or
// nil for a name that never answers.
func (l dnsLoad) answers(seed, lookup, attempt uint64) <-chan time.Time {
	rtt := l.rtt
	if rand.New(rand.NewPCG(seed, lookup)).Float64() < l.slowShare {
		rtt = l.slowRTT
	}
	if rtt == 0 {
		return nil
	}
	jitter := 2*rand.New(rand.NewPCG(seed+1, lookup*8+attempt)).Float64() - 1
	return time.After(rtt + time.Duration(jitter*float64(l.jitter)))
}

// run drives handleDNS in virtual time and returns the percentage of lookups
// answered before their client gave up.
func (l dnsLoad) run(t *testing.T, active, waiting int, seed uint64) (percent float64) {
	synctest.Test(t, func(t *testing.T) {
		var silent atomic.Bool
		s := NewDNSServer("load", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), nil,
			func(ctx context.Context, name, _ string) (DnsProxyDecision, error) {
				var lookup, attempt uint64
				if _, err := fmt.Sscanf(name, "%d-%d.", &lookup, &attempt); err != nil {
					return DnsProxyDecision{}, err
				}
				answer := l.answers(seed, lookup, attempt)
				if silent.Load() {
					answer = nil
				}
				select {
				case <-answer:
					return DnsProxyDecision{Allow: false}, nil
				case <-ctx.Done():
					return DnsProxyDecision{}, ctx.Err()
				}
			})
		s.mode = apiv1.DnsMode_DNS_MODE_PROXY
		s.resources.queries = make(chan struct{}, active)
		s.resources.waiting = make(chan struct{}, waiting)

		var answered atomic.Int64
		var clients sync.WaitGroup
		lookups := 0
		lookup := func() {
			id := lookups
			lookups++
			clients.Go(func() {
				for attempt := range l.attempts {
					req := new(dns.Msg)
					req.SetQuestion(fmt.Sprintf("%d-%d.", id, attempt), dns.TypeA)
					w := &dnsLoadWriter{answered: make(chan struct{})}
					clients.Go(func() { s.handleDNS(w, req) })
					select {
					case <-w.answered:
						answered.Add(1)
						return
					case <-time.After(l.timeout):
					}
				}
			})
		}
		for range l.burst {
			lookup()
		}
		if l.outage {
			time.AfterFunc(4*time.Second, func() { silent.Store(true) })
			time.AfterFunc(6*time.Second, func() { silent.Store(false) })
		}
		if l.rate > 0 {
			gaps := rand.New(rand.NewPCG(seed, 0))
			gap := float64(time.Second) / l.rate
			if l.onOff {
				gap /= 2
			}
			for start := time.Now(); time.Since(start) < 20*time.Second; {
				lookup()
				if l.even {
					time.Sleep(time.Duration(gap))
				} else {
					time.Sleep(time.Duration(gaps.ExpFloat64() * gap))
				}
				if phase := time.Since(start) % time.Second; l.onOff && phase >= time.Second/2 {
					time.Sleep(time.Second - phase)
				}
			}
		}
		clients.Wait()
		percent = 100 * float64(answered.Load()) / float64(lookups)
	})
	return percent
}

// requireNoLoss compares waiting with immediate rejection under the same load.
func (l dnsLoad) requireNoLoss(t *testing.T, active, waiting, seeds int, tolerance float64) {
	t.Helper()
	var with, without float64
	for seed := range uint64(seeds) {
		with += l.run(t, active, waiting, seed) / float64(seeds)
		without += l.run(t, active, 0, seed) / float64(seeds)
	}
	t.Logf("%.1f%% of lookups answered with waiting, %.1f%% without", with, without)
	if with < without-tolerance {
		t.Errorf("waiting costs answers under %+v", l)
	}
}

// Waiting must never cost answers. A queue that stays full can spend every slot
// on queries whose clients have left, above all when clients give up early.
func TestDNSWaitingKeepsGoodputUnderOverload(t *testing.T) {
	const active, waiting, seeds, tolerance = 32, 256, 1, 2
	for name, tc := range map[string]struct {
		load   float64 // relative to active/rtt
		outage bool
	}{
		"twice the capacity":            {load: 2},
		"outage at 62% of the capacity": {load: 0.62, outage: true},
		"outage at 90% of the capacity": {load: 0.9, outage: true},
	} {
		for _, attempts := range []int{1, 3} {
			for _, rtt := range []time.Duration{200 * time.Millisecond, 500 * time.Millisecond, 900 * time.Millisecond, 2600 * time.Millisecond, 3 * time.Second} {
				t.Run(fmt.Sprintf("%s, rtt %v, %d attempts", name, rtt, attempts), func(t *testing.T) {
					t.Parallel()
					for _, timeout := range []time.Duration{time.Second, 2 * time.Second, 3 * time.Second, 5 * time.Second} {
						if timeout <= rtt {
							continue
						}
						dnsLoad{
							rtt: rtt, jitter: rtt / 10, outage: tc.outage, rate: tc.load * active / rtt.Seconds(),
							timeout: timeout, attempts: attempts,
						}.requireNoLoss(t, active, waiting, seeds, tolerance)
					}
				})
			}
		}
	}
}

// Retries make a persistent queue expensive: they return in step with a constant
// upstream, and slow names hold the slots that a waiter would need.
func TestDNSWaitingKeepsGoodputWithRetries(t *testing.T) {
	const active, seeds, tolerance = 128, 4, 1.5
	for name, load := range map[string]dnsLoad{
		"bursts with 30% slow names": {
			rtt: 100 * time.Millisecond, jitter: 10 * time.Millisecond, slowShare: 0.3, slowRTT: 900 * time.Millisecond,
			timeout: time.Second, rate: 450, onOff: true,
		},
		"bursts with 5% dead names": {
			rtt: 50 * time.Millisecond, jitter: 5 * time.Millisecond, slowShare: 0.05,
			timeout: 2 * time.Second, rate: 300, onOff: true,
		},
		"constant upstream": {
			rtt: 200 * time.Millisecond, timeout: 5 * time.Second, rate: 1280,
		},
		"even arrivals": {
			rtt: 490 * time.Millisecond, timeout: 5 * time.Second, rate: 1.5 * active / 0.49, even: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			load.attempts = 3
			load.requireNoLoss(t, active, defaultMaxWaitingQueries, seeds, tolerance)
		})
	}
}

func TestDNSWaitingAnswersBursts(t *testing.T) {
	for _, tc := range []struct {
		rtt         time.Duration
		burst, want int
	}{
		{20 * time.Millisecond, 1152, 1152},
		{100 * time.Millisecond, 700, 640},
		{200 * time.Millisecond, 800, 384},
		{600 * time.Millisecond, 800, 128},
	} {
		load := dnsLoad{rtt: tc.rtt, jitter: tc.rtt / 10, timeout: 2 * time.Second, attempts: 1, burst: tc.burst}
		got := int(load.run(t, 128, defaultMaxWaitingQueries, 0)*float64(tc.burst)/100 + 0.5)
		if got < tc.want {
			t.Errorf("rtt %v: %d of %d lookups answered, want at least %d", tc.rtt, got, tc.burst, tc.want)
		}
		if without := int(load.run(t, 128, 0, 0)*float64(tc.burst)/100 + 0.5); without != 128 {
			t.Errorf("rtt %v: %d of %d lookups answered without waiting, want 128", tc.rtt, without, tc.burst)
		}
	}
}
