package daemon

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

const (
	rightAddress = "192.0.2.1"
	strayAddress = "203.0.113.66"
)

// startPacketUpstream passes every query it receives over UDP or TCP to handle,
// which may send any bytes in return.
func startPacketUpstream(t testing.TB, handle func(query *dns.Msg, tcp bool, send func([]byte))) string {
	t.Helper()
	var udp net.PacketConn
	var tcp net.Listener
	var err error
	// A free UDP port may be taken for TCP, so try several.
	for range 20 {
		udp, err = net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		if tcp, err = net.Listen("tcp", udp.LocalAddr().String()); err == nil {
			break
		}
		_ = udp.Close()
	}
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = udp.Close()
		_ = tcp.Close()
	})
	go func() {
		buf := make([]byte, dns.MaxMsgSize)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			query := new(dns.Msg)
			if query.Unpack(buf[:n]) == nil {
				handle(query, false, func(packet []byte) { _, _ = udp.WriteTo(packet, from) })
			}
		}
	}()
	go func() {
		for {
			accepted, err := tcp.Accept()
			if err != nil {
				return
			}
			conn := &dns.Conn{Conn: accepted}
			if query, err := conn.ReadMsg(); err == nil {
				handle(query, true, func(packet []byte) { _, _ = conn.Write(packet) })
			}
			_ = conn.Close()
		}
	}()
	return udp.LocalAddr().String()
}

// replyWith returns a reply to query that holds one address, after change.
func replyWith(query *dns.Msg, address string, change func(*dns.Msg)) []byte {
	resp := new(dns.Msg).SetReply(query)
	resp.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP(address).To4(),
	}}
	if change != nil {
		change(resp)
	}
	packet, err := resp.Pack()
	if err != nil {
		panic(err)
	}
	return packet
}

func truncated(resp *dns.Msg) { resp.Answer, resp.Truncated = nil, true }

// padTo adds a record that ends at byte size, and then a copy of the address.
func padTo(size int) func(*dns.Msg) {
	return func(resp *dns.Msg) {
		pad := &dns.NULL{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeNULL, Class: dns.ClassINET}}
		address := resp.Answer[0]
		resp.Answer = append(resp.Answer, pad)
		pad.Data = strings.Repeat("x", size-resp.Len())
		resp.Answer = append(resp.Answer, address)
	}
}

// strayPackets fail to answer the query. Those that parse carry strayAddress.
var strayPackets = []struct {
	name   string
	change func(*dns.Msg)
	size   func(whole int) int
}{
	{name: "other name", change: func(resp *dns.Msg) { resp.Question[0].Name = "attacker.test." }},
	{name: "child name", change: func(resp *dns.Msg) { resp.Question[0].Name = "evil." + resp.Question[0].Name }},
	{name: "name with the same ending", change: func(resp *dns.Msg) { resp.Question[0].Name = "evil" + resp.Question[0].Name }},
	{name: "other type", change: func(resp *dns.Msg) { resp.Question[0].Qtype = dns.TypeAAAA }},
	{name: "other class", change: func(resp *dns.Msg) { resp.Question[0].Qclass = dns.ClassCHAOS }},
	{name: "no question", change: func(resp *dns.Msg) { resp.Question = nil }},
	{name: "NXDOMAIN without a question", change: func(resp *dns.Msg) { resp.Question, resp.Rcode = nil, dns.RcodeNameError }},
	{name: "error without a question, wrong ID", change: func(resp *dns.Msg) {
		resp.Question, resp.Rcode = nil, dns.RcodeRefused
		resp.Id++
	}},
	{name: "error without a question, query instead of response", change: func(resp *dns.Msg) {
		resp.Question, resp.Rcode, resp.Response = nil, dns.RcodeRefused, false
	}},
	{name: "unlisted error without a question", change: func(resp *dns.Msg) { resp.Question, resp.Rcode = nil, dns.RcodeNotAuth }},
	{name: "extended error without a question, low bits of REFUSED", change: func(resp *dns.Msg) {
		resp.SetEdns0(dns.DefaultMsgSize, false)
		resp.Question, resp.Rcode = nil, 1<<4|dns.RcodeRefused
	}},
	{name: "error with two questions", change: func(resp *dns.Msg) {
		resp.Question, resp.Rcode = append(resp.Question, resp.Question[0]), dns.RcodeRefused
	}},
	{name: "error for another name", change: func(resp *dns.Msg) {
		resp.Question[0].Name, resp.Rcode = "attacker.test.", dns.RcodeRefused
	}},
	{name: "truncated without a question, wrong ID", change: func(resp *dns.Msg) {
		resp.Question, resp.Truncated = nil, true
		resp.Id++
	}},
	{name: "truncated without a question, query instead of response", change: func(resp *dns.Msg) {
		resp.Question, resp.Truncated, resp.Response = nil, true, false
	}},
	{name: "truncated for another name", change: func(resp *dns.Msg) {
		resp.Question[0].Name, resp.Truncated = "attacker.test.", true
	}},
	{name: "two questions", change: func(resp *dns.Msg) { resp.Question = append(resp.Question, resp.Question[0]) }},
	{name: "query instead of response", change: func(resp *dns.Msg) { resp.Response = false }},
	{name: "wrong ID", change: func(resp *dns.Msg) { resp.Id++ }},
	{name: "other name with TSIG", change: func(resp *dns.Msg) {
		resp.Question[0].Name = "attacker.test."
		resp.SetTsig("key.test.", dns.HmacSHA256, 300, time.Now().Unix())
	}},
	{name: "unreadable, wrong ID", change: func(resp *dns.Msg) { resp.Id++ }, size: func(whole int) int { return whole - 2 }},
	{name: "unreadable, query instead of response", change: func(resp *dns.Msg) { resp.Response = false }, size: func(whole int) int { return whole - 2 }},
	{name: "unreadable, other name", change: func(resp *dns.Msg) { resp.Question[0].Name = "attacker.test." }, size: func(whole int) int { return whole - 2 }},
	{name: "too long, wrong ID", change: func(resp *dns.Msg) {
		padTo(dns.MinMsgSize)(resp)
		resp.Id++
	}},
	{name: "too long, other name", change: func(resp *dns.Msg) {
		resp.Question[0].Name = "attacker.test."
		padTo(dns.MinMsgSize)(resp)
	}},
	{name: "shorter than a header", size: func(int) int { return 5 }},
	{name: "empty", size: func(int) int { return 0 }},
}

func strayPacket(query *dns.Msg, i int) []byte {
	packet := replyWith(query, strayAddress, strayPackets[i].change)
	if size := strayPackets[i].size; size != nil {
		packet = packet[:size(len(packet))]
	}
	return packet
}

// strictServer allows only app.example and its subdomains.
func strictServer(t testing.TB, upstreams ...string) (*DNSServer, *fakeFilter) {
	t.Helper()
	_, _, _, filter, server := newTestServerWithAttachment(t)
	require.NoError(t, server.ReplaceRules(apiv1.DnsMode_DNS_MODE_ALLOWLIST,
		[]*apiv1.DomainEntry{{Domain: "app.example", IncludeSubdomains: true}}, nil, upstreams))
	return server, filter
}

func askWithID(server *DNSServer, id uint16, name string) *dns.Msg {
	query := dnsQuery(name, dns.TypeA)
	query.Id = id
	writer := &captureDNSWriter{}
	server.handleDNS(writer, query)
	return writer.msg
}

// requireRightAnswer checks both what the workload receives and what the filter admits.
func requireRightAnswer(t testing.TB, resp *dns.Msg, id uint16, filter *fakeFilter) {
	t.Helper()
	require.Equal(t, dns.RcodeSuccess, resp.Rcode)
	assert.Equal(t, id, resp.Id)
	require.Len(t, resp.Answer, 1)
	assert.Equal(t, rightAddress, resp.Answer[0].(*dns.A).A.String())
	admitted, _ := filter.dnsSnapshot()
	assert.Equal(t, []string{rightAddress}, admitted)
}

// requireNoAnswer checks that nothing from upstream reaches the workload or the filter.
func requireNoAnswer(t testing.TB, resp *dns.Msg, id uint16, filter *fakeFilter) {
	t.Helper()
	require.Equal(t, dns.RcodeServerFailure, resp.Rcode)
	assert.Equal(t, id, resp.Id)
	assert.Len(t, resp.Question, 1)
	assert.Empty(t, append(append(resp.Answer, resp.Ns...), resp.Extra...))
	admitted, _ := filter.dnsSnapshot()
	assert.Empty(t, admitted)
}

func TestDNSDiscardsStrayUDPPackets(t *testing.T) {
	for i, stray := range strayPackets {
		t.Run(stray.name, func(t *testing.T) {
			upstream := startPacketUpstream(t, func(query *dns.Msg, _ bool, send func([]byte)) {
				send(strayPacket(query, i))
				send(replyWith(query, rightAddress, nil))
			})
			server, filter := strictServer(t, upstream)
			requireRightAnswer(t, askWithID(server, 4242, "app.example"), 4242, filter)
		})
	}
}

func TestDNSStrayTCPReplyMovesToNextUpstream(t *testing.T) {
	for i, stray := range strayPackets {
		t.Run(stray.name, func(t *testing.T) {
			first := startPacketUpstream(t, func(query *dns.Msg, tcp bool, send func([]byte)) {
				if tcp {
					send(strayPacket(query, i))
					send(replyWith(query, strayAddress, nil))
				} else {
					send(replyWith(query, strayAddress, truncated))
				}
			})
			second := startPacketUpstream(t, func(query *dns.Msg, _ bool, send func([]byte)) {
				send(replyWith(query, rightAddress, nil))
			})
			server, filter := strictServer(t, first, second)
			requireRightAnswer(t, askWithID(server, 4242, "app.example"), 4242, filter)
		})
	}
}

// An error without a question ends the exchange, so the reply that follows it from
// the same upstream goes unread and the next upstream is asked.
func TestDNSErrorWithoutQuestionMovesToNextUpstream(t *testing.T) {
	for _, rcode := range []int{dns.RcodeFormatError, dns.RcodeServerFailure, dns.RcodeNotImplemented, dns.RcodeRefused} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			first := startPacketUpstream(t, func(query *dns.Msg, _ bool, send func([]byte)) {
				send(replyWith(query, strayAddress, func(resp *dns.Msg) { resp.Question, resp.Rcode = nil, rcode }))
				send(replyWith(query, strayAddress, nil))
			})
			second := startPacketUpstream(t, func(query *dns.Msg, _ bool, send func([]byte)) {
				send(replyWith(query, rightAddress, nil))
			})
			server, filter := strictServer(t, first, second)
			requireRightAnswer(t, askWithID(server, 4242, "app.example"), 4242, filter)

			server, filter = strictServer(t, first)
			requireNoAnswer(t, askWithID(server, 4242, "app.example"), 4242, filter)
		})
	}
}

// A truncated reply without a question only starts the TCP retry. The answer
// comes from TCP, where a reply must repeat the question.
func TestDNSTruncationWithoutQuestionRetriesOverTCP(t *testing.T) {
	for _, rcode := range []int{dns.RcodeSuccess, dns.RcodeRefused} {
		for _, test := range []struct {
			name   string
			change func(*dns.Msg)
			right  bool
		}{
			{"answer", nil, true},
			{"answer without a question", func(resp *dns.Msg) { resp.Question = nil }, false},
			{"answer to another name", func(resp *dns.Msg) { resp.Question[0].Name = "attacker.test." }, false},
			{"truncated without a question", func(resp *dns.Msg) { resp.Question, resp.Truncated = nil, true }, false},
		} {
			t.Run(dns.RcodeToString[rcode]+", then over TCP "+test.name, func(t *testing.T) {
				upstream := startPacketUpstream(t, func(query *dns.Msg, tcp bool, send func([]byte)) {
					if tcp {
						send(replyWith(query, rightAddress, test.change))
						return
					}
					send(replyWith(query, strayAddress, func(resp *dns.Msg) {
						resp.Question, resp.Truncated, resp.Rcode = nil, true, rcode
					}))
				})
				server, filter := strictServer(t, upstream)
				resp := askWithID(server, 4242, "app.example")
				if test.right {
					requireRightAnswer(t, resp, 4242, filter)
				} else {
					requireNoAnswer(t, resp, 4242, filter)
				}
			})
		}
	}
}

func TestDNSTruncationSuppliesNoData(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*dns.Msg)
	}{
		{"with the question", func(resp *dns.Msg) { resp.Truncated = true }},
		{"without a question", func(resp *dns.Msg) { resp.Question, resp.Truncated = nil, true }},
		{"too long", padTo(dns.MinMsgSize)},
	} {
		t.Run(test.name, func(t *testing.T) {
			upstream := startPacketUpstream(t, func(query *dns.Msg, _ bool, send func([]byte)) {
				send(replyWith(query, strayAddress, test.change))
			})
			query := dnsQuery("app.example", dns.TypeA)
			retryOverTCP := new(dns.Msg).SetReply(query)
			retryOverTCP.Truncated = true
			resp, err := exchangeDNSContext(context.Background(), &dns.Client{Net: "udp", Timeout: dnsExchangeTimeout}, query, upstream)
			require.NoError(t, err)
			assert.Equal(t, retryOverTCP.String(), resp.String())
		})
	}
}

func TestDNSTruncationWithoutQuestionFailsOverTCP(t *testing.T) {
	upstream := startPacketUpstream(t, func(query *dns.Msg, _ bool, send func([]byte)) {
		send(replyWith(query, strayAddress, func(resp *dns.Msg) { resp.Question, resp.Truncated = nil, true }))
	})
	client := &dns.Client{Net: "tcp", Timeout: dnsExchangeTimeout}
	resp, err := exchangeDNSContext(context.Background(), client, dnsQuery("app.example", dns.TypeA), upstream)
	require.Error(t, err)
	assert.Nil(t, resp)
}

// Some servers ignore the size that a query allows. The part that fits ends at
// any byte, and if that is the end of a record it parses as a complete reply.
func TestDNSOversizedReplyRetriesOverTCP(t *testing.T) {
	for _, edns := range []uint16{0, dns.MinMsgSize, 1232, 4096} {
		for _, cut := range []struct {
			name     string
			overhang int
		}{{"between records", 0}, {"inside a record", 5}} {
			t.Run(fmt.Sprintf("EDNS size %d, cut %s", edns, cut.name), func(t *testing.T) {
				query := dnsQuery("app.example", dns.TypeA)
				if edns != 0 {
					query.SetEdns0(edns, false)
				}
				tooLong := func(query *dns.Msg) []byte {
					return replyWith(query, strayAddress, padTo(max(int(edns), dns.MinMsgSize)+cut.overhang))
				}
				ask := func(upstreams ...string) (*dns.Msg, *fakeFilter) {
					server, filter := strictServer(t, upstreams...)
					writer := &captureDNSWriter{}
					server.handleDNS(writer, query)
					return writer.msg, filter
				}
				withTCP := startPacketUpstream(t, func(query *dns.Msg, tcp bool, send func([]byte)) {
					if tcp {
						send(replyWith(query, rightAddress, nil))
					} else {
						send(tooLong(query))
					}
				})
				resp, filter := ask(withTCP)
				requireRightAnswer(t, resp, query.Id, filter)

				withoutTCP := startPacketUpstream(t, func(query *dns.Msg, tcp bool, send func([]byte)) {
					if !tcp {
						send(tooLong(query))
					}
				})
				resp, filter = ask(withoutTCP, withTCP)
				requireRightAnswer(t, resp, query.Id, filter)
				resp, filter = ask(withoutTCP)
				requireNoAnswer(t, resp, query.Id, filter)
			})
		}
	}
}

func TestDNSAcceptsReplyOfTheAllowedSize(t *testing.T) {
	upstream := startPacketUpstream(t, func(query *dns.Msg, tcp bool, send func([]byte)) {
		if tcp {
			return
		}
		packet := replyWith(query, rightAddress, func(resp *dns.Msg) {
			padTo(dns.MinMsgSize)(resp)
			resp.Answer = resp.Answer[:2]
		})
		assert.Len(t, packet, dns.MinMsgSize)
		send(packet)
	})
	server, filter := strictServer(t, upstream)
	resp := askWithID(server, 4242, "app.example")
	require.Equal(t, dns.RcodeSuccess, resp.Rcode)
	assert.Len(t, resp.Answer, 2)
	admitted, _ := filter.dnsSnapshot()
	assert.Equal(t, []string{rightAddress}, admitted)
}

// A reply that does not parse ends the exchange, so the reply that follows it
// goes unread and the next upstream is asked. It does not start the TCP retry.
func TestDNSUnreadableReplyMovesToNextUpstream(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*dns.Msg)
		size   func(whole int) int
	}{
		{"cut in the answer", nil, func(whole int) int { return whole - 2 }},
		{"cut in the question", nil, func(int) int { return 15 }},
		{"NXDOMAIN without a question", func(resp *dns.Msg) {
			resp.Question, resp.Rcode = nil, dns.RcodeNameError
		}, func(whole int) int { return whole - 2 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			first := startPacketUpstream(t, func(query *dns.Msg, tcp bool, send func([]byte)) {
				if !tcp {
					packet := replyWith(query, strayAddress, test.change)
					send(packet[:test.size(len(packet))])
				}
				send(replyWith(query, strayAddress, nil))
			})
			second := startPacketUpstream(t, func(query *dns.Msg, _ bool, send func([]byte)) {
				send(replyWith(query, rightAddress, nil))
			})
			server, filter := strictServer(t, first, second)
			requireRightAnswer(t, askWithID(server, 4242, "app.example"), 4242, filter)

			server, filter = strictServer(t, first)
			requireNoAnswer(t, askWithID(server, 4242, "app.example"), 4242, filter)
		})
	}
}

func TestDNSAcceptsQuestionInAnotherCase(t *testing.T) {
	for _, overTCP := range []bool{false, true} {
		upstream := startPacketUpstream(t, func(query *dns.Msg, tcp bool, send func([]byte)) {
			send(replyWith(query, rightAddress, func(resp *dns.Msg) {
				resp.Question[0].Name = "aPP.Example."
				if tcp != overTCP {
					truncated(resp)
				}
			}))
		})
		server, filter := strictServer(t, upstream)
		requireRightAnswer(t, askWithID(server, 4242, "App.exaMple"), 4242, filter)
	}
}

func TestDNSUpstreamQueriesCarryTheirOwnIDs(t *testing.T) {
	const id = 4242
	sent := make(chan uint16, 6)
	upstream := startPacketUpstream(t, func(query *dns.Msg, tcp bool, send func([]byte)) {
		sent <- query.Id
		if tcp {
			send(replyWith(query, rightAddress, nil))
		} else {
			send(replyWith(query, rightAddress, truncated))
		}
	})
	server, filter := strictServer(t, upstream)
	// A random ID can match another by chance, but not in three queries running.
	var workloadOverUDP, workloadOverTCP, udpOverTCP int
	for _, name := range []string{"a.app.example", "b.app.example", "c.app.example"} {
		requireRightAnswer(t, askWithID(server, id, name), id, filter)
		udp, tcp := <-sent, <-sent
		if udp == id {
			workloadOverUDP++
		}
		if tcp == id {
			workloadOverTCP++
		}
		if tcp == udp {
			udpOverTCP++
		}
	}
	assert.Less(t, workloadOverUDP, 3, "UDP queries repeat the workload's ID")
	assert.Less(t, workloadOverTCP, 3, "TCP queries repeat the workload's ID")
	assert.Less(t, udpOverTCP, 3, "TCP queries repeat the UDP query's ID")
}

// An upstream may answer a permissive attachment's query after the resolver gave
// up. If a strict attachment's query then reuses the source port, the late reply
// arrives on the strict query's socket.
func TestDNSLateReplyStaysOutOfAnotherAttachment(t *testing.T) {
	const id = 4242
	for _, test := range []struct {
		name   string
		sameID bool
	}{
		{"its own ID", false},
		{"the strict query's ID", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			queryCtx, giveUp := context.WithCancel(context.Background())
			defer giveUp()
			late := make(chan *dns.Msg, 1)
			upstream := startPacketUpstream(t, func(query *dns.Msg, _ bool, send func([]byte)) {
				if query.Question[0].Name == "attacker.test." {
					late <- query
					giveUp()
					return
				}
				asked := <-late
				if test.sameID {
					asked.Id = query.Id
				}
				send(replyWith(asked, strayAddress, nil))
				send(replyWith(query, rightAddress, nil))
			})

			permissive := NewDNSServer("permissive", "127.0.0.1:0", upstream, zerolog.Nop(), &recordingSink{}, nil)
			require.NoError(t, permissive.ReplaceRules(apiv1.DnsMode_DNS_MODE_DENYLIST, nil, nil))
			permissive.queryCtx = queryCtx
			require.Equal(t, dns.RcodeServerFailure, askWithID(permissive, id, "attacker.test").Rcode)

			strict, filter := strictServer(t, upstream)
			requireRightAnswer(t, askWithID(strict, id, "app.example"), id, filter)
		})
	}
}

func TestDNSStrayPacketsLeaveTheDeadlineInPlace(t *testing.T) {
	done := make(chan struct{})
	upstream := startPacketUpstream(t, func(query *dns.Msg, _ bool, send func([]byte)) {
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
				send(strayPacket(query, i%len(strayPackets)))
			}
		}
	})
	defer close(done)
	ctx, cancel := context.WithTimeout(context.Background(), dnsExchangeTimeout)
	defer cancel()
	client := &dns.Client{Net: "udp", Timeout: 200 * time.Millisecond}
	resp, err := exchangeDNSContext(ctx, client, dnsQuery("app.example", dns.TypeA), upstream)
	assert.Nil(t, resp)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	assert.NoError(t, ctx.Err(), "stray packets extended the client's timeout")
}

func TestDNSExchangeClosesItsSocket(t *testing.T) {
	answer := func(query *dns.Msg) []byte { return replyWith(query, rightAddress, nil) }
	stray := func(query *dns.Msg) []byte { return strayPacket(query, 0) }
	for _, test := range []struct {
		name, network string
		timeout       time.Duration
		reply         func(*dns.Msg) []byte
		cancel        bool
		want          error
	}{
		{name: "answer over UDP", network: "udp", timeout: dnsExchangeTimeout, reply: answer},
		{name: "answer over TCP", network: "tcp", timeout: dnsExchangeTimeout, reply: answer},
		{name: "stray packet until the deadline", network: "udp", timeout: 200 * time.Millisecond, reply: stray, want: os.ErrDeadlineExceeded},
		{name: "stray packet until cancelled", network: "udp", timeout: dnsExchangeTimeout, reply: stray, cancel: true, want: context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			upstream := startPacketUpstream(t, func(query *dns.Msg, _ bool, send func([]byte)) {
				send(test.reply(query))
				if test.cancel {
					cancel()
				}
			})
			var socket syscall.RawConn
			client := &dns.Client{Net: test.network, Timeout: test.timeout, Dialer: &net.Dialer{
				Control: func(_, _ string, conn syscall.RawConn) error { socket = conn; return nil },
			}}
			_, err := exchangeDNSContext(ctx, client, dnsQuery("app.example", dns.TypeA), upstream)
			require.ErrorIs(t, err, test.want)
			require.NotNil(t, socket)
			assert.ErrorIs(t, socket.Control(func(uintptr) {}), net.ErrClosed)
		})
	}
}

// A reply that answers the query but carries a signature the resolver cannot
// verify ends the exchange at once, so the next upstream answers in time.
func TestDNSUnverifiableTSIGMovesToNextUpstream(t *testing.T) {
	signed := startPacketUpstream(t, func(query *dns.Msg, _ bool, send func([]byte)) {
		send(replyWith(query, strayAddress, func(resp *dns.Msg) {
			resp.SetTsig("key.test.", dns.HmacSHA256, 300, time.Now().Unix())
		}))
	})
	second := startPacketUpstream(t, func(query *dns.Msg, _ bool, send func([]byte)) {
		send(replyWith(query, rightAddress, nil))
	})
	server, filter := strictServer(t, signed, second)
	requireRightAnswer(t, askWithID(server, 4242, "app.example"), 4242, filter)
}
