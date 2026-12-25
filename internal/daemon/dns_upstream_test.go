package daemon

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func askUpstreams(ctx context.Context, req *dns.Msg, upstreams ...string) (*dns.Msg, error) {
	return exchangeUpstreams(ctx, req, upstreams, resendBudget(128))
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
	resp, err := exchangeUpstreams(context.Background(), req, []string{upstream}, resends)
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
	resp, err := exchangeUpstreams(ctx, dnsQuery("silent.example", dns.TypeA), []string{upstream}, resends)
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
		_, err := exchangeUpstreams(context.Background(), dnsQuery(name, dns.TypeA), []string{upstream}, resends)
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
	resp, err := exchangeUpstreams(context.Background(), dnsQuery("late.example", dns.TypeA), []string{upstream}, resends)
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
	resp, err := exchangeUpstreams(context.Background(), dnsQuery("patient.example", dns.TypeA), []string{upstream}, resends)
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

	resp, err := exchangeUpstreams(context.Background(), dnsQuery("stuck.example", dns.TypeA), []string{upstream}, resends)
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
			_, err := exchangeUpstreams(ctx, dnsQuery("dead.example", dns.TypeA), []string{silent}, greedy)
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
		resp, err := exchangeUpstreams(context.Background(), dnsQuery(name, dns.TypeA), []string{upstream, next}, other)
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
	assert.Same(t, &server.dnsResends, first.resends.shared)
	assert.Same(t, first.resends.shared, second.resends.shared)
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
