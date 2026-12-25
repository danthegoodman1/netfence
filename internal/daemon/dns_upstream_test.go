package daemon

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// startDatagramUpstream runs handle for every datagram it receives, in order,
// with a count that starts at one.
func startDatagramUpstream(t testing.TB, handle func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64)) (string, *atomic.Uint64) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	received := new(atomic.Uint64)
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	go func() {
		defer close(done)
		buf := make([]byte, dns.MaxMsgSize)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			query := new(dns.Msg)
			if err := query.Unpack(buf[:n]); err != nil {
				t.Errorf("upstream received an invalid query: %v", err)
				return
			}
			if query.Response {
				continue // meant for a finished exchange that had this port before
			}
			handle(conn, from, query, received.Add(1))
		}
	}()
	return conn.LocalAddr().String(), received
}

func addressReply(query *dns.Msg, ip string) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(query)
	resp.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP(ip).To4(),
	}}
	return resp
}

func sendDatagram(t testing.TB, conn net.PacketConn, to net.Addr, msg *dns.Msg) {
	wire, err := msg.Pack()
	if assert.NoError(t, err) {
		// The test may end while its upstream still answers.
		if _, err = conn.WriteTo(wire, to); !errors.Is(err, net.ErrClosed) {
			assert.NoError(t, err)
		}
	}
}

func askUpstreams(ctx context.Context, req *dns.Msg, upstreams ...string) (*dns.Msg, error) {
	return exchangeUpstreams(ctx, req, upstreams, new(dnsResendLimit))
}

// noResends is a limit that has paused every one of the upstreams.
func noResends(upstreams ...string) *dnsResendLimit {
	limit := new(dnsResendLimit)
	for _, upstream := range upstreams {
		for limit.allow(upstream) {
		}
	}
	for upstream, useless := range limit.byUpstream {
		useless.next = time.Now().Add(time.Hour)
		limit.byUpstream[upstream] = useless
	}
	return limit
}

func requireAddress(t testing.TB, want string, resp *dns.Msg) {
	t.Helper()
	require.NotNil(t, resp)
	require.Len(t, resp.Answer, 1)
	require.Equal(t, want, resp.Answer[0].(*dns.A).A.String())
}

func TestDNSResendRecoversLostQuery(t *testing.T) {
	type sent struct{ from, query string }
	describe := func(query *dns.Msg) string {
		query = query.Copy()
		query.Id = 0
		return query.String()
	}
	copies := make(chan sent, 8)
	upstream, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
		copies <- sent{from.String(), describe(query)}
		if count == 2 {
			sendDatagram(t, conn, from, addressReply(query, "192.0.2.1"))
		}
	})
	req := dnsQuery("lost.example", dns.TypeA)
	req.SetEdns0(1232, true)
	resp, err := askUpstreams(context.Background(), req, upstream)
	require.NoError(t, err)
	requireAddress(t, "192.0.2.1", resp)
	first, second := <-copies, <-copies
	assert.Equal(t, describe(req), first.query)
	assert.Equal(t, first.query, second.query)
	assert.NotEqual(t, first.from, second.from, "a separate socket keeps the results of a resend apart")
	assert.Empty(t, copies)
}

// A resend has its own ID, and the workload gets its answer under the ID it sent.
func TestDNSResendHasItsOwnID(t *testing.T) {
	ids := make(chan uint16, 4)
	upstream, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
		ids <- query.Id
		if count%2 == 0 {
			sendDatagram(t, conn, from, addressReply(query, "192.0.2.1"))
		}
	})
	own := 0
	for range 2 {
		req := dnsQuery("lost.example", dns.TypeA)
		resp, err := askUpstreams(context.Background(), req, upstream)
		require.NoError(t, err)
		requireAddress(t, "192.0.2.1", resp)
		assert.Equal(t, req.Id, resp.Id)
		<-ids
		if <-ids != req.Id {
			own++
		}
	}
	assert.Positive(t, own, "a random ID may match once by chance, but hardly twice")
}

// The reply to a resend can bring an answer but never a failure. The first copy
// alone decides whether to give up, to retry over TCP, or to ask the next upstream.
func TestDNSFirstCopyDecidesFailures(t *testing.T) {
	code := func(rcode int) func(*dns.Msg) *dns.Msg {
		return func(query *dns.Msg) *dns.Msg { return new(dns.Msg).SetRcode(query, rcode) }
	}
	change := func(f func(*dns.Msg)) func(*dns.Msg) *dns.Msg {
		return func(query *dns.Msg) *dns.Msg {
			resp := addressReply(query, "192.0.2.66")
			f(resp)
			return resp
		}
	}
	const slow = dnsResendDelay * 8 / 5
	useless := map[string]func(*dns.Msg) *dns.Msg{
		"SERVFAIL":        code(dns.RcodeServerFailure),
		"REFUSED":         code(dns.RcodeRefused),
		"FORMERR":         code(dns.RcodeFormatError),
		"NOTIMP":          code(dns.RcodeNotImplemented),
		"truncated":       change(func(m *dns.Msg) { m.Truncated = true }),
		"no question":     change(func(m *dns.Msg) { m.Question = nil }),
		"other name":      change(func(m *dns.Msg) { m.Question[0].Name = "other.example." }),
		"other type":      change(func(m *dns.Msg) { m.Question[0].Qtype = dns.TypeAAAA }),
		"other ID":        change(func(m *dns.Msg) { m.Id++ }),
		"query, no reply": change(func(m *dns.Msg) { m.Response = false }),
	}
	for name, reply := range useless {
		t.Run("resend gets "+name, func(t *testing.T) {
			t.Parallel()
			first, received := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
				if count == 1 {
					time.AfterFunc(slow, func() { sendDatagram(t, conn, from, code(dns.RcodeNameError)(query)) })
					return
				}
				sendDatagram(t, conn, from, reply(query))
			})
			second, secondReceived := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
				sendDatagram(t, conn, from, addressReply(query, "203.0.113.66"))
			})
			resp, err := askUpstreams(context.Background(), dnsQuery("blocked.example", dns.TypeA), first, second)
			require.NoError(t, err)
			assert.Equal(t, dns.RcodeNameError, resp.Rcode)
			assert.Equal(t, uint64(2), received.Load())
			assert.Zero(t, secondReceived.Load())
		})
	}
	t.Run("only resends fail", func(t *testing.T) {
		t.Parallel()
		first, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
			if count > 1 {
				sendDatagram(t, conn, from, code(dns.RcodeRefused)(query))
			}
		})
		second, secondReceived := startDatagramUpstream(t, func(net.PacketConn, net.Addr, *dns.Msg, uint64) {})
		ctx, cancel := context.WithTimeout(context.Background(), dnsResendDelay*5)
		defer cancel()
		_, err := askUpstreams(ctx, dnsQuery("blocked.example", dns.TypeA), first, second)
		require.Error(t, err)
		assert.Zero(t, secondReceived.Load())
	})
	t.Run("upstream exits holding the query", func(t *testing.T) {
		t.Parallel()
		first, _ := startDatagramUpstream(t, func(conn net.PacketConn, _ net.Addr, _ *dns.Msg, _ uint64) { _ = conn.Close() })
		second, secondReceived := startDatagramUpstream(t, func(net.PacketConn, net.Addr, *dns.Msg, uint64) {})
		ctx, cancel := context.WithTimeout(context.Background(), dnsResendDelay*5)
		defer cancel()
		_, err := askUpstreams(ctx, dnsQuery("blocked.example", dns.TypeA), first, second)
		require.Error(t, err)
		assert.Zero(t, secondReceived.Load())
	})
	t.Run("first copy fails after a resend", func(t *testing.T) {
		t.Parallel()
		// A resolver may answer two copies of one query once.
		first, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
			if count == 1 {
				time.AfterFunc(slow, func() { sendDatagram(t, conn, from, code(dns.RcodeServerFailure)(query)) })
			}
		})
		second, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
			sendDatagram(t, conn, from, addressReply(query, "192.0.2.2"))
		})
		started := time.Now()
		resp, err := askUpstreams(context.Background(), dnsQuery("failing.example", dns.TypeA), first, second)
		require.NoError(t, err)
		requireAddress(t, "192.0.2.2", resp)
		assert.Less(t, time.Since(started), slow+dnsResendDelay)
	})
}

func TestDNSUselessResendsPauseTheirUpstream(t *testing.T) {
	limit := new(dnsResendLimit)
	passed := func(wait time.Duration) {
		for upstream, useless := range limit.byUpstream {
			useless.next = useless.next.Add(-wait)
			limit.byUpstream[upstream] = useless
		}
	}
	const almost = 9 * dnsResendPause / 10
	for range 2 {
		for range dnsFreeResends {
			require.True(t, limit.allow("a"))
		}
		pause := dnsResendPause
		for range dnsResendPauseDoubling + 3 {
			assert.False(t, limit.allow("a"))
			passed(pause - dnsResendPause + almost)
			assert.False(t, limit.allow("a"))
			passed(dnsResendPause - almost)
			assert.True(t, limit.allow("a"), "one resend checks for recovery")
			pause = min(2*pause, dnsResendPause<<dnsResendPauseDoubling)
		}
		assert.True(t, limit.allow("b"), "every upstream has its own pause")
		limit.recordUseful("b")
		assert.False(t, limit.allow("a"))
		limit.recordUseful("a")
		assert.True(t, limit.allow("a"), "a useful resend ends the pause")
		assert.False(t, limit.allow("a"), "it makes up for one useless resend, not for all")
		for range dnsFreeResends + dnsResendPauseDoubling {
			limit.recordUseful("a")
		}
	}
	for range 10 * dnsFreeResends {
		assert.True(t, limit.allow("even"))
		assert.True(t, limit.allow("even"), "one useful resend for each useless one is enough")
		limit.recordUseful("even")
	}
	granted := 0
	for range 10 * dnsFreeResends {
		for range 3 {
			if limit.allow("uneven") {
				granted++
			}
		}
		limit.recordUseful("uneven")
	}
	assert.Less(t, granted, 3*10*dnsFreeResends, "one useful resend for two useless ones is not")
	for i := range 2 * dnsResendMaxUpstreams {
		assert.True(t, limit.allow(strconv.Itoa(i)))
	}
	assert.LessOrEqual(t, len(limit.byUpstream), dnsResendMaxUpstreams)
}

// Names that never answer make resends look useless for days. Once they stop, a few
// useful resends bring the rest back.
func TestDNSUselessResendsAreSoonForgotten(t *testing.T) {
	limit := new(dnsResendLimit)
	resend := func() {
		useless := limit.byUpstream["a"]
		useless.next = time.Time{}
		if useless.count > 0 {
			limit.byUpstream["a"] = useless
		}
		require.True(t, limit.allow("a"))
	}
	for range 1000 {
		resend()
	}
	for range dnsFreeResends + dnsResendPauseDoubling {
		resend()
		limit.recordUseful("a")
	}
	for range dnsFreeResends {
		assert.True(t, limit.allow("a"))
	}
	assert.False(t, limit.allow("a"))
}

// A query that ends during a pause leaves the next resend to the others.
func TestDNSFinishedQueryStopsWaitingToResend(t *testing.T) {
	upstream, received := startDatagramUpstream(t, func(net.PacketConn, net.Addr, *dns.Msg, uint64) {})
	limit := noResends(upstream)
	useless := limit.byUpstream[upstream]
	useless.next = time.Now().Add(dnsResendDelay * 3 / 2)
	limit.byUpstream[upstream] = useless
	ctx, cancel := context.WithTimeout(context.Background(), dnsResendDelay*5/4)
	defer cancel()
	_, err := exchangeUpstreams(ctx, dnsQuery("silent.example", dns.TypeA), []string{upstream}, limit)
	require.Error(t, err)
	time.Sleep(dnsResendDelay * 5 / 4)
	assert.True(t, limit.allow(upstream), "the pause is over and nobody has used it")
	assert.Equal(t, uint64(1), received.Load())
}

// An overloaded upstream may answer cached names quickly and the rest slowly. It
// must soon receive one datagram per query, or duplicates would keep it overloaded.
func TestDNSOverloadedUpstreamGetsFewResends(t *testing.T) {
	const slow = dnsResendDelay * 8 / 5
	upstream, received := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
		resp := addressReply(query, "192.0.2.1")
		if query.Question[0].Name == "cached.example." {
			sendDatagram(t, conn, from, resp)
			return
		}
		time.AfterFunc(slow, func() { sendDatagram(t, conn, from, resp) })
	})
	limit := new(dnsResendLimit)
	sent := uint64(dnsFreeResends)
	ask := func(name string, queries int) {
		var wg sync.WaitGroup
		for range queries {
			wg.Go(func() {
				resp, err := exchangeUpstreams(context.Background(), dnsQuery(name, dns.TypeA), []string{upstream}, limit)
				if assert.NoError(t, err) {
					assert.Len(t, resp.Answer, 1)
				}
			})
		}
		wg.Wait()
		sent += uint64(queries)
	}
	for range 2 {
		ask("slow.example", 20)
		ask("cached.example", 100)
	}
	assert.Equal(t, sent, received.Load())
}

// A resend that is itself answered late did not replace a lost datagram.
func TestDNSOnlyQuickAnswersMakeAResendUseful(t *testing.T) {
	for name, delay := range map[string]time.Duration{"quick": 0, "late": dnsResendDelay * 8 / 5} {
		upstream, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
			if count == 2 {
				time.AfterFunc(delay, func() { sendDatagram(t, conn, from, addressReply(query, "192.0.2.1")) })
			}
		})
		limit := new(dnsResendLimit)
		resp, err := exchangeUpstreams(context.Background(), dnsQuery("lost.example", dns.TypeA), []string{upstream}, limit)
		require.NoError(t, err)
		requireAddress(t, "192.0.2.1", resp)
		assert.Equal(t, name == "late", limit.byUpstream[upstream].count == 1, name)
	}
}

// Queries that wait through an outage take turns until one of them finds that the
// upstream has recovered, which frees the rest.
func TestDNSWaitingQueriesNoticeRecovery(t *testing.T) {
	const waiting = 20
	upstream, received := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
		if count > waiting+dnsFreeResends {
			sendDatagram(t, conn, from, addressReply(query, "192.0.2.1"))
		}
	})
	limit := new(dnsResendLimit)
	ctx, cancel := context.WithTimeout(context.Background(), dnsResendPause+5*dnsResendDelay)
	defer cancel()
	var answered atomic.Int64
	var wg sync.WaitGroup
	for range waiting {
		wg.Go(func() {
			if _, err := exchangeUpstreams(ctx, dnsQuery("stuck.example", dns.TypeA), []string{upstream}, limit); err == nil {
				answered.Add(1)
			}
		})
		time.Sleep(10 * time.Millisecond)
	}
	wg.Wait()
	assert.Equal(t, int64(waiting-dnsFreeResends), answered.Load(), "all but those whose resend was lost in the outage")
	assert.Equal(t, uint64(2*waiting), received.Load())
	assert.Empty(t, limit.byUpstream)
}

func TestDNSServersOfOneDaemonShareTheResendLimit(t *testing.T) {
	server, _, _, _, first := newTestServerWithAttachment(t)
	sink, err := server.newDNSFilterSink("att-2", &fakeFilter{})
	require.NoError(t, err)
	second := NewDNSServer("att-2", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), sink, nil, sink.LimitCeilings())
	assert.Same(t, &server.dnsResends, first.resends)
	assert.Same(t, first.resends, second.resends)
}

// scriptedReply is what an upstream does with one copy of a query. The delays keep
// all replies, and the resend, at least 100 ms apart.
type scriptedReply struct {
	silent bool
	after  time.Duration
	kind   string
}

func (r scriptedReply) definite() bool { return r.kind == "address" || r.kind == "NXDOMAIN" }

func randomReply(random *rand.Rand, delays ...time.Duration) scriptedReply {
	kinds := []string{"address", "address", "address", "NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR", "truncated"}
	return scriptedReply{
		silent: random.Intn(5) == 0,
		after:  delays[random.Intn(len(delays))],
		kind:   kinds[random.Intn(len(kinds))],
	}
}

// upstreamScript holds the replies to the first and the second copy.
type upstreamScript [2]scriptedReply

func randomScript(random *rand.Rand) upstreamScript {
	return upstreamScript{
		randomReply(random, 0, 100*time.Millisecond, 450*time.Millisecond, 800*time.Millisecond),
		randomReply(random, 0, 100*time.Millisecond, 350*time.Millisecond),
	}
}

// start serves the script afresh for every query name. Its answers name the
// upstream and the copy. The function it returns counts the datagrams for a name.
func (script upstreamScript) start(t *testing.T, upstream int) (string, func(name string) int) {
	var mu sync.Mutex
	copies := make(map[string]int)
	addr, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
		mu.Lock()
		copies[query.Question[0].Name]++
		copied := copies[query.Question[0].Name]
		mu.Unlock()
		if copied > len(script) || script[copied-1].silent {
			return
		}
		reply := script[copied-1]
		resp := addressReply(query, scriptedAddress(upstream, copied))
		switch reply.kind {
		case "NXDOMAIN":
			resp.Rcode, resp.Answer = dns.RcodeNameError, nil
		case "SERVFAIL":
			resp.Rcode, resp.Answer = dns.RcodeServerFailure, nil
		case "REFUSED":
			resp.Rcode, resp.Answer = dns.RcodeRefused, nil
		case "FORMERR":
			resp.Rcode, resp.Answer = dns.RcodeFormatError, nil
		case "truncated":
			resp.Truncated = true
		}
		time.AfterFunc(reply.after, func() { sendDatagram(t, conn, from, resp) })
	})
	return addr, func(name string) int {
		mu.Lock()
		defer mu.Unlock()
		return copies[dns.Fqdn(name)]
	}
}

func scriptedAddress(upstream, copied int) string {
	return fmt.Sprintf("192.0.2.%d", 10*(upstream+1)+copied)
}

func describeExchange(resp *dns.Msg, err error) string {
	switch {
	case err != nil && (errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "i/o timeout")):
		return "timeout"
	case err != nil:
		return err.Error()
	case len(resp.Answer) == 1:
		return resp.Answer[0].(*dns.A).A.String()
	default:
		return dns.RcodeToString[resp.Rcode]
	}
}

// exchangeUpstreamsOnce sends one copy of a query to each upstream it asks. It is
// the reference for exchangeUpstreams.
func exchangeUpstreamsOnce(ctx context.Context, req *dns.Msg, upstreams []string) (*dns.Msg, error) {
	var errs []error
	for _, upstream := range upstreams {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(append(errs, err)...)
		}
		udpClient := &dns.Client{Net: "udp", Timeout: dnsExchangeTimeout}
		resp, err := exchangeDNSContext(ctx, udpClient, req.Copy(), upstream)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s UDP: %w", upstream, err))
			continue
		}
		if !resp.Truncated {
			if resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
				errs = append(errs, fmt.Errorf("%s UDP returned %s", upstream, dns.RcodeToString[resp.Rcode]))
				continue
			}
			return resp, nil
		}
		tcpClient := &dns.Client{Net: "tcp", Timeout: dnsExchangeTimeout}
		_, err = exchangeDNSContext(ctx, tcpClient, req.Copy(), upstream)
		if err == nil {
			return nil, errors.New("a scripted upstream has no TCP listener")
		}
		errs = append(errs, fmt.Errorf("%s TCP retry after truncated UDP: %w", upstream, err))
	}
	return nil, errors.Join(errs...)
}

// eachHistory sets up many random histories, then runs the functions that prepare
// returned, at most 64 at a time.
func eachHistory(histories int, prepare func(seed int64, random *rand.Rand) func()) {
	var wg sync.WaitGroup
	defer wg.Wait()
	limit := make(chan struct{}, 64)
	for seed := range int64(histories) {
		run := prepare(seed, rand.New(rand.NewSource(seed)))
		limit <- struct{}{}
		wg.Go(func() {
			defer func() { <-limit }()
			run()
		})
	}
}

// With resends paused, an exchange equals the reference. Otherwise it differs in one
// way: a definite answer to a second copy can replace the wait for the first.
func TestDNSResendComparedWithSingleCopy(t *testing.T) {
	eachHistory(160, func(seed int64, random *rand.Rand) func() {
		scripts := []upstreamScript{randomScript(random), randomScript(random)}
		var upstreams []string
		var copies []func(string) int
		for i, script := range scripts {
			addr, counted := script.start(t, i)
			upstreams, copies = append(upstreams, addr), append(copies, counted)
		}
		type outcome struct {
			result string
			copies [2]int
		}
		run := func(name string, exchange func(context.Context, *dns.Msg) (*dns.Msg, error)) outcome {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			result := describeExchange(exchange(ctx, dnsQuery(name, dns.TypeA)))
			return outcome{result, [2]int{copies[0](name), copies[1](name)}}
		}
		return func() {
			var reference, paused, resent outcome
			var wg sync.WaitGroup
			wg.Go(func() {
				reference = run("reference.example", func(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
					return exchangeUpstreamsOnce(ctx, req, upstreams)
				})
			})
			wg.Go(func() {
				paused = run("paused.example", func(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
					return exchangeUpstreams(ctx, req, upstreams, noResends(upstreams...))
				})
			})
			wg.Go(func() {
				resent = run("resent.example", func(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
					return askUpstreams(ctx, req, upstreams...)
				})
			})
			wg.Wait()
			assert.Equal(t, reference, paused, "history %d: %+v", seed, scripts)

			want := reference
			for i, script := range scripts {
				first, second := script[0], script[1]
				if reference.copies[i] == 0 || !first.silent && first.after < dnsResendDelay {
					continue
				}
				want.copies[i] = 2
				if !second.silent && second.definite() && (first.silent || dnsResendDelay+second.after < first.after) {
					want.result = "NXDOMAIN"
					if second.kind == "address" {
						want.result = scriptedAddress(i, 2)
					}
					clear(want.copies[i+1:])
					break
				}
			}
			assert.Equal(t, want, resent, "history %d: %+v", seed, scripts)
		}
	})
}

// A resend repeats a query that the workload could repeat itself, so it admits no
// address beyond those that a repeated query admits without resends.
func TestDNSResendAdmitsOnlyWhatARepeatedQueryAdmits(t *testing.T) {
	var gained atomic.Int64
	eachHistory(96, func(seed int64, random *rand.Rand) func() {
		script := randomScript(random)
		upstream, _ := script.start(t, 0)
		admitted := func(name string, resends *dnsResendLimit, queries int) []string {
			sink := &recordingSink{}
			server := NewDNSServer("att-1", "127.0.0.1:0", upstream, zerolog.Nop(), sink, nil)
			assert.NoError(t, server.ReplaceRules(apiv1.DnsMode_DNS_MODE_ALLOWLIST, []*apiv1.DomainEntry{{Domain: name}}, nil, nil))
			server.resends, server.queryTimeout = resends, 2*time.Second
			var wg sync.WaitGroup
			for i := range queries {
				wg.Go(func() {
					time.Sleep(time.Duration(i) * dnsResendDelay)
					queryServer(server, name, dns.TypeA)
				})
			}
			wg.Wait()
			return sink.entries()
		}
		return func() {
			var once, twice, resent []string
			var wg sync.WaitGroup
			wg.Go(func() { once = admitted("once.example", noResends(upstream), 1) })
			wg.Go(func() { twice = admitted("twice.example", noResends(upstream), 2) })
			wg.Go(func() { resent = admitted("resent.example", new(dnsResendLimit), 1) })
			wg.Wait()
			assert.Subset(t, twice, resent, "history %d: %+v", seed, script)
			if len(resent) > len(once) {
				gained.Add(1)
			}
		}
	})
	assert.Positive(t, gained.Load(), "some resends bring an address that a single query misses")
}

// silentUpstream reads queries without answering and signals the first one.
func silentUpstream(t testing.TB) (string, <-chan struct{}) {
	asked := make(chan struct{})
	upstream, _ := startDatagramUpstream(t, func(_ net.PacketConn, _ net.Addr, _ *dns.Msg, count uint64) {
		if count == 1 {
			close(asked)
		}
	})
	return upstream, asked
}

func TestDNSSilentUpstreamFailsOverInOrder(t *testing.T) {
	const failoverAfter = 100 * time.Millisecond
	started := time.Now()
	first, firstAsked := silentUpstream(t)
	secondAsked := make(chan time.Duration, 1)
	second, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
		secondAsked <- time.Since(started)
		sendDatagram(t, conn, from, addressReply(query, "192.0.2.2"))
	})
	third, thirdQueries := startDatagramUpstream(t, func(net.PacketConn, net.Addr, *dns.Msg, uint64) {})

	resp, err := exchangeWithFailover(context.Background(), dnsQuery("silent.example", dns.TypeA), []string{first, second, third}, new(dnsResendLimit), failoverAfter)
	require.NoError(t, err)
	assert.Less(t, time.Since(started), 2*time.Second, "an answer must end the silent upstream's wait")
	requireAddress(t, "192.0.2.2", resp)
	<-firstAsked
	assert.GreaterOrEqual(t, <-secondAsked, failoverAfter)
	assert.Zero(t, thirdQueries.Load())
}

// A silent upstream pauses its own resends, not those of the next upstream.
func TestDNSResendRecoversLostQueryAfterFailover(t *testing.T) {
	first, _ := silentUpstream(t)
	second, received := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
		if count > 1 {
			sendDatagram(t, conn, from, addressReply(query, "192.0.2.2"))
		}
	})
	limit := new(dnsResendLimit)
	for limit.allow(first) {
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsResendDelay*5/2)
	defer cancel()
	resp, err := exchangeWithFailover(ctx, dnsQuery("lost.example", dns.TypeA), []string{first, second}, limit, dnsResendDelay/5)
	require.NoError(t, err)
	requireAddress(t, "192.0.2.2", resp)
	assert.Equal(t, uint64(2), received.Load())
}

func TestDNSConclusiveAnswerThatArrivesFirstWins(t *testing.T) {
	const failoverAfter = 20 * time.Millisecond
	rcodeReply := func(query *dns.Msg, rcode int) *dns.Msg {
		resp := new(dns.Msg)
		resp.SetRcode(query, rcode)
		return resp
	}
	// The second upstream is always asked while the first is pending.
	for _, test := range []struct {
		name        string
		secondRcode int // -1 stays silent
		firstRcode  int // sent after the second reply; -1 stays silent
		wantRcode   int
	}{
		{"late answer from the first", -1, dns.RcodeSuccess, dns.RcodeSuccess},
		{"second NXDOMAIN ends the wait", dns.RcodeNameError, -1, dns.RcodeNameError},
		{"second SERVFAIL waits for the first", dns.RcodeServerFailure, dns.RcodeSuccess, dns.RcodeSuccess},
		{"second REFUSED waits for the first", dns.RcodeRefused, dns.RcodeSuccess, dns.RcodeSuccess},
		{"second FORMERR waits for the first", dns.RcodeFormatError, dns.RcodeSuccess, dns.RcodeSuccess},
		{"second NOTIMP waits for the first", dns.RcodeNotImplemented, dns.RcodeNameError, dns.RcodeNameError},
		{"second NOTIMP counts once the first fails", dns.RcodeNotImplemented, dns.RcodeRefused, dns.RcodeNotImplemented},
	} {
		t.Run(test.name, func(t *testing.T) {
			type pending struct {
				conn  net.PacketConn
				from  net.Addr
				query *dns.Msg
			}
			firstPending := make(chan pending, 8)
			first, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
				firstPending <- pending{conn, from, query}
			})
			second, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
				if test.secondRcode >= 0 {
					sendDatagram(t, conn, from, rcodeReply(query, test.secondRcode))
				}
				if test.firstRcode >= 0 && count == 1 {
					p := <-firstPending
					// Let the second reply arrive before the first.
					time.Sleep(50 * time.Millisecond)
					sendDatagram(t, p.conn, p.from, rcodeReply(p.query, test.firstRcode))
				}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			resp, err := exchangeWithFailover(ctx, dnsQuery("race.example", dns.TypeA), []string{first, second}, new(dnsResendLimit), failoverAfter)
			require.NoError(t, err)
			require.NoError(t, ctx.Err(), "the winning answer must end the query")
			assert.Equal(t, test.wantRcode, resp.Rcode)
		})
	}
}

func TestDNSFailureAfterFailoverAdvancesAtOnce(t *testing.T) {
	const failoverAfter = 500 * time.Millisecond
	first, _ := silentUpstream(t)
	second, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
		resp := new(dns.Msg)
		resp.SetRcode(query, dns.RcodeRefused)
		sendDatagram(t, conn, from, resp)
	})
	third, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
		sendDatagram(t, conn, from, addressReply(query, "192.0.2.3"))
	})
	started := time.Now()
	resp, err := exchangeWithFailover(context.Background(), dnsQuery("advance.example", dns.TypeA), []string{first, second, third}, new(dnsResendLimit), failoverAfter)
	require.NoError(t, err)
	requireAddress(t, "192.0.2.3", resp)
	assert.Less(t, time.Since(started), 2*failoverAfter)
}

func TestDNSSilentUpstreamTCPRetryFailsOver(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	truncating := &dns.Server{PacketConn: udp, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Truncated = true
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = truncating.ActivateAndServe() }()
	t.Cleanup(func() { _ = truncating.Shutdown() })
	// The kernel completes handshakes; nothing reads the queries.
	tcp, err := net.Listen("tcp", udp.LocalAddr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = tcp.Close() })
	second, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
		sendDatagram(t, conn, from, addressReply(query, "192.0.2.2"))
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := exchangeWithFailover(ctx, dnsQuery("tcp-silent.example", dns.TypeA), []string{udp.LocalAddr().String(), second}, new(dnsResendLimit), 50*time.Millisecond)
	require.NoError(t, err)
	requireAddress(t, "192.0.2.2", resp)
}

// By default a server treats every history of upstream replies as the reference
// does: the same answer, the same admission and the same datagrams per upstream.
func TestDNSFailoverOffMatchesReference(t *testing.T) {
	eachHistory(160, func(seed int64, random *rand.Rand) func() {
		scripts := []upstreamScript{randomScript(random), randomScript(random)}
		var upstreams []string
		var copies []func(string) int
		for i, script := range scripts {
			addr, counted := script.start(t, i)
			upstreams, copies = append(upstreams, addr), append(copies, counted)
		}
		const timeout = 2 * time.Second
		sink := &recordingSink{}
		server := NewDNSServer("att-1", "127.0.0.1:0", upstreams[0], zerolog.Nop(), sink, nil)
		assert.NoError(t, server.ReplaceRules(apiv1.DnsMode_DNS_MODE_ALLOWLIST, []*apiv1.DomainEntry{{Domain: "server.example"}}, nil, upstreams))
		server.resends, server.queryTimeout = noResends(upstreams...), timeout
		return func() {
			var want, got *dns.Msg
			var wg sync.WaitGroup
			wg.Go(func() {
				ctx, cancel := context.WithTimeout(context.Background(), timeout)
				defer cancel()
				req := dnsQuery("reference.example", dns.TypeA)
				resp, err := exchangeUpstreamsOnce(ctx, req, upstreams)
				if err != nil {
					resp = servFailResponse(req)
				}
				want = resp
			})
			wg.Go(func() { got = queryServer(server, "server.example", dns.TypeA) })
			wg.Wait()
			assert.Equal(t, describeExchange(want, nil), describeExchange(got, nil), "history %d: %+v", seed, scripts)
			var admitted []string
			if len(want.Answer) == 1 {
				admitted = []string{describeExchange(want, nil) + "/32"}
			}
			assert.Equal(t, admitted, sink.entries(), "history %d: %+v", seed, scripts)
			for _, counted := range copies {
				assert.Equal(t, counted("reference.example"), counted("server.example"), "history %d: %+v", seed, scripts)
			}
		}
	})
}

// The first upstream filters: it answers NXDOMAIN, but goes silent when
// overloaded. The second upstream resolves everything, so any answer from it
// would admit a blocked name.
func TestDNSSilentFilterKeepsQueriesFromLaterUpstreamByDefault(t *testing.T) {
	const queries = 120
	filters := map[string]func(answer func()){
		"drops above 20 queries per second": func() func(func()) {
			var window time.Time
			answered := 0
			return func(answer func()) {
				if time.Since(window) > time.Second {
					window, answered = time.Now(), 0
				}
				if answered++; answered <= 20 {
					answer()
				}
			}
		}(),
		"takes 12 ms per query": func(answer func()) {
			time.Sleep(12 * time.Millisecond)
			answer()
		},
	}
	for name, filter := range filters {
		t.Run(name, func(t *testing.T) {
			first, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
				filter(func() {
					resp := new(dns.Msg)
					resp.SetRcode(query, dns.RcodeNameError)
					sendDatagram(t, conn, from, resp)
				})
			})
			second, secondQueries := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
				sendDatagram(t, conn, from, addressReply(query, "192.0.2.66"))
			})
			sink := &recordingSink{}
			server := NewDNSServer("att-1", "127.0.0.1:0", first, zerolog.Nop(), sink, nil)
			server.queryTimeout = 1500 * time.Millisecond
			require.NoError(t, server.ReplaceRules(apiv1.DnsMode_DNS_MODE_DENYLIST, nil, nil, []string{first, second}))

			rcodes := make(chan int, queries)
			for range queries {
				go func() { rcodes <- queryServer(server, "blocked.example", dns.TypeA).Rcode }()
			}
			blocked := 0
			for range queries {
				switch rcode := <-rcodes; rcode {
				case dns.RcodeNameError:
					blocked++
				default:
					assert.Equal(t, dns.RcodeServerFailure, rcode)
				}
			}
			assert.Positive(t, blocked)
			assert.Zero(t, secondQueries.Load())
			assert.Zero(t, sink.calls())
		})
	}
}

func TestDNSServerUsesConfiguredFailoverAfter(t *testing.T) {
	server, _, _, _, _ := newTestServerWithAttachment(t)
	server.cfg.DNS.FailoverAfter = 3 * time.Second
	sink, err := server.newDNSFilterSink("att-failover", &fakeFilter{})
	require.NoError(t, err)
	dnsServer := NewDNSServer("att-failover", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), sink, nil)
	assert.Equal(t, 3*time.Second, dnsServer.failoverAfter)
}

func TestDNSServerStopCancelsEveryUpstreamExchange(t *testing.T) {
	first, firstAsked := silentUpstream(t)
	second, secondAsked := silentUpstream(t)
	listen := freeDNSListenAddress(t)
	server := NewDNSServer("att-1", listen, first, zerolog.Nop(), nil, nil)
	server.failoverAfter = 20 * time.Millisecond
	require.NoError(t, server.ReplaceRules(apiv1.DnsMode_DNS_MODE_DISABLED, nil, nil, []string{first, second}))
	require.NoError(t, server.Start())
	conn, err := net.Dial("udp", listen)
	require.NoError(t, err)
	defer conn.Close()
	wire, err := dnsQuery("stopped.example", dns.TypeA).Pack()
	require.NoError(t, err)
	_, err = conn.Write(wire)
	require.NoError(t, err)
	for _, asked := range []<-chan struct{}{firstAsked, secondAsked} {
		select {
		case <-asked:
		case <-time.After(2 * time.Second):
			t.Fatal("query did not reach every upstream")
		}
	}

	started := time.Now()
	require.NoError(t, server.Stop())
	assert.Less(t, time.Since(started), time.Second)
	assert.Empty(t, server.resources.queries)
	_, _, queryErrors := server.Stats()
	assert.Equal(t, uint64(1), queryErrors)
}
