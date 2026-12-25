package daemon

import (
	"context"
	"errors"
	"net"
	"slices"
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

// resendBudget is the budget of an attachment that shares its daemon with no other.
func resendBudget(queries int) *dnsResendBudget {
	return newDNSResendBudget(make(chan struct{}, queries), new(dnsResendLimit))
}

// resendBudgets returns one budget per upstream position, as a server holds them.
func resendBudgets(queries int) []*dnsResendBudget {
	var budgets []*dnsResendBudget
	limit := new(dnsResendLimit)
	for range maxDNSUpstreams {
		budgets = append(budgets, newDNSResendBudget(make(chan struct{}, queries), limit))
	}
	return budgets
}

func askUpstreams(ctx context.Context, req *dns.Msg, upstreams ...string) (*dns.Msg, error) {
	return exchangeUpstreams(ctx, req, upstreams, resendBudgets(128), 0)
}

func requireAddress(t testing.TB, want string, resp *dns.Msg) {
	t.Helper()
	require.NotNil(t, resp)
	require.Len(t, resp.Answer, 1)
	require.Equal(t, want, resp.Answer[0].(*dns.A).A.String())
}

func TestDNSResendRecoversLostQuery(t *testing.T) {
	type sent struct{ from, query string }
	copies := make(chan sent, 8)
	upstream, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
		copies <- sent{from.String(), query.String()}
		if count == 3 {
			sendDatagram(t, conn, from, addressReply(query, "192.0.2.1"))
		}
	})
	req := dnsQuery("lost.example", dns.TypeA)
	req.SetEdns0(1232, true)
	resends := resendBudget(4 * dnsResendShare)
	require.True(t, resends.take())
	resp, err := exchangeUpstreams(context.Background(), req, []string{upstream}, []*dnsResendBudget{resends}, 0)
	require.NoError(t, err)
	requireAddress(t, "192.0.2.1", resp)
	first, second, third := <-copies, <-copies, <-copies
	assert.Equal(t, req.String(), first.query)
	assert.Equal(t, first.query, second.query)
	assert.NotEqual(t, first.from, second.from, "a separate socket keeps the results of a resend apart")
	assert.Equal(t, second, third)
	assert.Empty(t, copies)
	assert.Len(t, resends.tokens, 3, "two resends cost two tokens, and the one that brought the answer returns two")
}

func TestDNSResendsBackOffWithinDeadline(t *testing.T) {
	upstream, received := startDatagramUpstream(t, func(net.PacketConn, net.Addr, *dns.Msg, uint64) {})
	resends := resendBudget(8 * dnsResendShare)
	ctx, cancel := context.WithTimeout(context.Background(), dnsResendInterval*5)
	defer cancel()

	started := time.Now()
	resp, err := exchangeUpstreams(ctx, dnsQuery("silent.example", dns.TypeA), []string{upstream}, []*dnsResendBudget{resends}, 0)
	require.Error(t, err)
	assert.Nil(t, resp)
	assert.Less(t, time.Since(started), dnsResendInterval*7)
	// Copies leave at 0, 1 and 3 intervals; the next is due at 7.
	assert.Equal(t, uint64(3), received.Load())
	assert.Len(t, resends.tokens, 6, "resends without an answer spend their tokens")
}

// A reply to a resend can bring an answer but never a failure. The first copy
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
	const slow = dnsResendInterval * 8 / 5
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
		ctx, cancel := context.WithTimeout(context.Background(), dnsResendInterval*5)
		defer cancel()
		_, err := askUpstreams(ctx, dnsQuery("blocked.example", dns.TypeA), first, second)
		require.Error(t, err)
		assert.Zero(t, secondReceived.Load())
	})
	t.Run("upstream exits holding the query", func(t *testing.T) {
		t.Parallel()
		first, _ := startDatagramUpstream(t, func(conn net.PacketConn, _ net.Addr, _ *dns.Msg, _ uint64) { _ = conn.Close() })
		second, secondReceived := startDatagramUpstream(t, func(net.PacketConn, net.Addr, *dns.Msg, uint64) {})
		ctx, cancel := context.WithTimeout(context.Background(), dnsResendInterval*5)
		defer cancel()
		_, err := askUpstreams(ctx, dnsQuery("blocked.example", dns.TypeA), first, second)
		require.Error(t, err)
		assert.Zero(t, secondReceived.Load())
	})
	t.Run("first copy fails after a resend", func(t *testing.T) {
		t.Parallel()
		// A resolver may answer several copies of one query once.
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
		assert.Less(t, time.Since(started), slow+dnsResendInterval)
	})
}

// Resends that bring nothing must stop, or duplicates would keep an overloaded
// upstream overloaded.
func TestDNSUselessResendsExhaustTheBudget(t *testing.T) {
	const slow = dnsResendInterval * 8 / 5
	upstream, received := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
		if query.Question[0].Name == "quick.example." {
			sendDatagram(t, conn, from, addressReply(query, "192.0.2.1"))
			return
		}
		time.AfterFunc(slow, func() { sendDatagram(t, conn, from, addressReply(query, "192.0.2.1")) })
	})
	resends := resendBudget(4 * dnsResendShare)
	require.Len(t, resends.tokens, 4)
	const queries = 20
	ask := func(name string) {
		_, err := exchangeUpstreams(context.Background(), dnsQuery(name, dns.TypeA), []string{upstream}, []*dnsResendBudget{resends}, 0)
		assert.NoError(t, err)
	}
	for range 2 {
		var wg sync.WaitGroup
		for range queries {
			wg.Go(func() { ask("slow.example") })
		}
		wg.Wait()
	}
	assert.Equal(t, uint64(2*queries+4), received.Load())
	assert.Empty(t, resends.tokens)

	askQuick := func(n int) {
		for range n {
			ask("quick.example")
		}
	}
	askQuick(dnsQuickAnswersPerToken - 1)
	ask("slow.example")
	askQuick(dnsQuickAnswersPerToken - 1)
	assert.Empty(t, resends.tokens, "a slow answer ends a run of quick ones")
	askQuick(1)
	assert.Len(t, resends.tokens, 1, "a full run of quick answers earns a token")
}

// Under overload a resend may be answered in place of the first copy, only later.
// A refund would let such resends sustain the overload.
func TestDNSLateAnswerToResendSpendsItsToken(t *testing.T) {
	upstream, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
		if count == 2 {
			time.AfterFunc(dnsResendInterval*8/5, func() { sendDatagram(t, conn, from, addressReply(query, "192.0.2.1")) })
		}
	})
	resends := resendBudget(4 * dnsResendShare)
	resp, err := exchangeUpstreams(context.Background(), dnsQuery("late.example", dns.TypeA), []string{upstream}, []*dnsResendBudget{resends}, 0)
	require.NoError(t, err)
	requireAddress(t, "192.0.2.1", resp)
	assert.Len(t, resends.tokens, 3)
}

func TestDNSResendNeedsAToken(t *testing.T) {
	upstream, received := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
		if count > 1 {
			sendDatagram(t, conn, from, addressReply(query, "192.0.2.1"))
		}
	})
	resends := resendBudget(1)
	require.True(t, resends.take())
	time.AfterFunc(2*dnsResendInterval, func() { resends.give() })
	started := time.Now()
	resp, err := exchangeUpstreams(context.Background(), dnsQuery("patient.example", dns.TypeA), []string{upstream}, []*dnsResendBudget{resends}, 0)
	require.NoError(t, err)
	requireAddress(t, "192.0.2.1", resp)
	// The resend due after one interval is skipped; the next is due after three.
	assert.GreaterOrEqual(t, time.Since(started), 3*dnsResendInterval)
	assert.Equal(t, uint64(2), received.Load())
	assert.Len(t, resends.tokens, 1)
}

// Without a free slot no new query can find out that the upstream has recovered.
func TestDNSResendProbesWhenEverySlotWaits(t *testing.T) {
	upstream, received := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
		if count%2 == 0 {
			sendDatagram(t, conn, from, addressReply(query, "192.0.2.1"))
		}
	})
	queries := make(chan struct{}, dnsResendShare)
	resends := newDNSResendBudget(queries, new(dnsResendLimit))
	require.True(t, resends.take())
	for range cap(queries) - 1 {
		queries <- struct{}{}
	}
	require.False(t, resends.take(), "a free slot lets a new query probe")
	queries <- struct{}{}
	resends.recordAnswer(false)
	require.False(t, resends.take(), "the upstream is answering")

	resp, err := exchangeUpstreams(context.Background(), dnsQuery("stuck.example", dns.TypeA), []string{upstream}, []*dnsResendBudget{resends}, 0)
	require.NoError(t, err)
	requireAddress(t, "192.0.2.1", resp)
	assert.Equal(t, uint64(2), received.Load())
	require.True(t, resends.take(), "a useful probe earns tokens")
	require.False(t, resends.take(), "probes are at least one interval apart")
}

// Many attachments may share one upstream, so their budgets alone could swamp it.
func TestDNSSharedLimitBoundsAllAttachments(t *testing.T) {
	limit := new(dnsResendLimit)
	attachments := make([]*dnsResendBudget, 200)
	for i := range attachments {
		attachments[i] = newDNSResendBudget(make(chan struct{}, 4*dnsResendShare), limit)
	}
	resendAll := func() (granted int) {
		for range 4 {
			for _, resends := range attachments {
				if resends.take() {
					granted++
				}
			}
		}
		return granted
	}
	assert.Equal(t, dnsSharedResends, resendAll())
	assert.Zero(t, resendAll())
	assert.WithinDuration(t, time.Now().Add(dnsSharedResends*dnsSharedResendRefill), limit.fullAt, time.Second)
	spent, full := attachments[0], attachments[dnsSharedResends]
	assert.Len(t, spent.tokens, 3)
	assert.Len(t, full.tokens, 4, "a denied resend keeps its attachment's token")

	quickRun := func(resends *dnsResendBudget) {
		for range dnsQuickAnswersPerToken {
			resends.recordAnswer(true)
		}
	}
	quickRun(full)
	assert.Zero(t, resendAll(), "an attachment that spent nothing pays for no other")
	quickRun(spent)
	assert.Equal(t, 1, resendAll(), "a spent token returns to both budgets")
	full.recordUsefulResend()
	assert.Equal(t, 2, resendAll(), "a useful resend returns two")

	limit.fullAt = limit.fullAt.Add(-dnsSharedResendRefill)
	assert.Equal(t, 1, resendAll(), "time replaces one token")
	limit.fullAt = limit.fullAt.Add(-time.Hour)
	assert.Equal(t, dnsSharedResends, resendAll(), "time never overfills the limit")
}

func TestDNSRecoveryProbesShareOneInterval(t *testing.T) {
	limit := new(dnsResendLimit)
	attachments := make([]*dnsResendBudget, 200)
	for i := range attachments {
		queries := make(chan struct{}, 1)
		queries <- struct{}{}
		attachments[i] = newDNSResendBudget(queries, limit)
		<-attachments[i].tokens
	}
	probeAll := func() (granted int) {
		for _, resends := range attachments {
			if resends.take() {
				granted++
			}
		}
		return granted
	}
	assert.Equal(t, 1, probeAll())
	limit.lastProbe.Store(time.Now().Add(-dnsResendInterval).UnixNano())
	for _, resends := range attachments {
		resends.lastAnswer.Store(0)
	}
	assert.Equal(t, 1, probeAll())
}

// One attachment can spend the whole shared limit on names that never answer. The
// others then lose resends and nothing else.
func TestDNSSpentSharedLimitLeavesOtherAttachmentsWorking(t *testing.T) {
	limit := new(dnsResendLimit)
	silent, silentReceived := startDatagramUpstream(t, func(net.PacketConn, net.Addr, *dns.Msg, uint64) {})
	greedy := newDNSResendBudget(make(chan struct{}, 2*dnsSharedResends*dnsResendShare), limit)
	ctx, cancel := context.WithTimeout(context.Background(), 2*dnsResendInterval)
	defer cancel()
	var wg sync.WaitGroup
	const dead = 2 * dnsSharedResends
	for range dead {
		wg.Go(func() {
			_, err := exchangeUpstreams(ctx, dnsQuery("dead.example", dns.TypeA), []string{silent}, []*dnsResendBudget{greedy}, 0)
			assert.Error(t, err)
		})
	}
	wg.Wait()
	require.Equal(t, uint64(dead+dnsSharedResends), silentReceived.Load())

	const slow = dnsResendInterval * 8 / 5
	upstream, received := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
		resp := addressReply(query, "192.0.2.1")
		switch query.Question[0].Name {
		case "slow.example.":
			time.AfterFunc(slow, func() { sendDatagram(t, conn, from, resp) })
			return
		case "failing.example.":
			resp = servFailResponse(query)
		}
		sendDatagram(t, conn, from, resp)
	})
	next, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, _ uint64) {
		sendDatagram(t, conn, from, addressReply(query, "192.0.2.2"))
	})
	other := newDNSResendBudget(make(chan struct{}, 128), limit)
	for name, want := range map[string]string{"quick.example": "192.0.2.1", "slow.example": "192.0.2.1", "failing.example": "192.0.2.2"} {
		resp, err := exchangeUpstreams(context.Background(), dnsQuery(name, dns.TypeA), []string{upstream, next}, []*dnsResendBudget{other, other}, 0)
		require.NoError(t, err)
		requireAddress(t, want, resp)
	}
	assert.Equal(t, uint64(3), received.Load(), "every query sent exactly one datagram")
	assert.Len(t, other.tokens, 4)
}

func TestDNSServersOfOneDaemonShareTheResendLimit(t *testing.T) {
	server, _, _, _, first := newTestServerWithAttachment(t)
	sink, err := server.newDNSFilterSink("att-2", &fakeFilter{})
	require.NoError(t, err)
	second := NewDNSServer("att-2", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), sink, nil, sink.LimitCeilings())
	for _, resends := range slices.Concat(first.resends, second.resends) {
		assert.Same(t, &server.dnsResends, resends.shared)
	}
}

func TestDNSResentAnswerMayFillAdvertisedEDNSSize(t *testing.T) {
	const size = 4096
	upstream, _ := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
		if count == 1 {
			return
		}
		resp := addressReply(query, "192.0.2.1")
		for resp.Len() < size-512 {
			resp.Extra = append(resp.Extra, &dns.TXT{
				Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET},
				Txt: []string{strings.Repeat("x", 200)},
			})
		}
		sendDatagram(t, conn, from, resp)
	})
	req := dnsQuery("large.example", dns.TypeA)
	req.SetEdns0(size, false)
	resp, err := askUpstreams(context.Background(), req, upstream)
	require.NoError(t, err)
	requireAddress(t, "192.0.2.1", resp)
	assert.Greater(t, len(resp.Extra), 10)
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

	resp, err := exchangeUpstreams(context.Background(), dnsQuery("silent.example", dns.TypeA), []string{first, second, third}, resendBudgets(128), failoverAfter)
	require.NoError(t, err)
	assert.Less(t, time.Since(started), 2*time.Second, "an answer must end the silent upstream's wait")
	requireAddress(t, "192.0.2.2", resp)
	<-firstAsked
	assert.GreaterOrEqual(t, <-secondAsked, failoverAfter)
	assert.Zero(t, thirdQueries.Load())
}

// A silent upstream spends its own resends, not those of the next upstream.
func TestDNSResendRecoversLostQueryAfterFailover(t *testing.T) {
	first, _ := silentUpstream(t)
	second, received := startDatagramUpstream(t, func(conn net.PacketConn, from net.Addr, query *dns.Msg, count uint64) {
		if count > 1 {
			sendDatagram(t, conn, from, addressReply(query, "192.0.2.2"))
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), dnsResendInterval*5/2)
	defer cancel()
	resp, err := exchangeUpstreams(ctx, dnsQuery("lost.example", dns.TypeA), []string{first, second}, resendBudgets(1), dnsResendInterval/5)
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
			resp, err := exchangeUpstreams(ctx, dnsQuery("race.example", dns.TypeA), []string{first, second}, resendBudgets(128), failoverAfter)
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
	resp, err := exchangeUpstreams(context.Background(), dnsQuery("advance.example", dns.TypeA), []string{first, second, third}, resendBudgets(128), failoverAfter)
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
	resp, err := exchangeUpstreams(ctx, dnsQuery("tcp-silent.example", dns.TypeA), []string{udp.LocalAddr().String(), second}, resendBudgets(128), 50*time.Millisecond)
	require.NoError(t, err)
	requireAddress(t, "192.0.2.2", resp)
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
