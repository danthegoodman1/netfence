package daemon

import (
	"context"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// fullPacketConn is a UDP socket whose send buffer has no room until a test
// opens it. It hides the descriptor, so the resolver cannot send around it.
type fullPacketConn struct {
	net.PacketConn
	open     atomic.Bool
	blocked  atomic.Int64
	mu       sync.Mutex
	deadline time.Time
}

func (c *fullPacketConn) SetWriteDeadline(deadline time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = deadline
	return nil
}

func (c *fullPacketConn) WriteTo(payload []byte, addr net.Addr) (int, error) {
	c.blocked.Add(1)
	defer c.blocked.Add(-1)
	for !c.open.Load() {
		c.mu.Lock()
		expired := !time.Now().Before(c.deadline)
		c.mu.Unlock()
		if expired {
			return 0, os.ErrDeadlineExceeded
		}
		time.Sleep(time.Millisecond)
	}
	return c.PacketConn.WriteTo(payload, addr)
}

func startWithFullUDPSocket(t testing.TB, s *DNSServer) *fullPacketConn {
	t.Helper()
	s.listenAddr = "127.0.0.1:0"
	bindSamePort(t, s.Bind)
	full := &fullPacketConn{PacketConn: s.udpConn}
	s.udpConn = full
	require.NoError(t, s.Serve())
	t.Cleanup(func() { _ = s.Stop() })
	return full
}

// stallUDPQueries sends one query from each of count clients and returns once
// all are active and one waits in the socket.
func stallUDPQueries(t testing.TB, s *DNSServer, full *fullPacketConn, count int) []*dns.Conn {
	t.Helper()
	clients := make([]*dns.Conn, count)
	for i := range clients {
		raw, err := net.Dial("udp", full.LocalAddr().String())
		require.NoError(t, err)
		t.Cleanup(func() { _ = raw.Close() })
		clients[i] = &dns.Conn{Conn: raw, UDPSize: dns.MaxMsgSize - 1}
		req := dnsQuery("large.example", dns.TypeTXT)
		req.Id = uint16(i + 1)
		req.SetEdns0(dns.MaxMsgSize-1, false)
		require.NoError(t, clients[i].WriteMsg(req))
	}
	require.Eventually(t, func() bool {
		return len(s.resources.queries) == count && full.blocked.Load() == 1
	}, 4*time.Second, time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	return clients
}

// Clients that fill the shared UDP socket must not delay policy, filter, or
// stats work, and every answer still leaves once the socket has room.
func TestDNSFullUDPSocketLeavesAttachmentAvailable(t *testing.T) {
	daemon, _, id, ff, s := newTestServerWithAttachment(t)
	allowLargeAnswers(t, s)
	full := startWithFullUDPSocket(t, s)
	clients := stallUDPQueries(t, s, full, 4)
	exact, _ := ff.dnsSnapshot()
	require.Equal(t, []string{"192.0.2.10"}, exact)

	start := time.Now()
	_, cidr, err := net.ParseCIDR("198.51.100.0/24")
	require.NoError(t, err)
	require.NoError(t, daemon.AllowCIDR(id, cidr, 0))
	require.Len(t, daemon.GetAttachmentStats(), 1)
	require.NoError(t, s.ReplaceRules(apiv1.DnsMode_DNS_MODE_ALLOWLIST, nil, nil))
	require.Less(t, time.Since(start), dnsClientIOTimeout/2, "a full UDP socket delayed attachment work")
	exact, _ = ff.dnsSnapshot()
	require.Empty(t, exact, "the replacement must remove the admission behind the unsent answers")

	full.open.Store(true)
	var succeeded, failed uint64
	for i, client := range clients {
		require.NoError(t, client.SetReadDeadline(time.Now().Add(10*time.Second)))
		resp, err := client.ReadMsg()
		require.NoError(t, err)
		require.Equal(t, uint16(i+1), resp.Id)
		if resp.Rcode == dns.RcodeSuccess {
			require.Len(t, resp.Answer, 2)
			succeeded++
		} else {
			// The rules changed before this query was admitted.
			require.Equal(t, dns.RcodeServerFailure, resp.Rcode)
			failed++
		}
	}
	require.NotZero(t, succeeded)
	require.Eventually(t, func() bool { return len(s.resources.queries) == 0 }, time.Second, time.Millisecond)
	allowed, blocked, errored := s.Stats()
	require.Equal(t, []uint64{succeeded, 0, failed}, []uint64{allowed, blocked, errored})
}

func TestDNSStopCutsWaitingUDPAnswers(t *testing.T) {
	s := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), &recordingSink{}, nil)
	allowLargeAnswers(t, s)
	full := startWithFullUDPSocket(t, s)
	stallUDPQueries(t, s, full, 8)

	start := time.Now()
	require.NoError(t, s.Stop())
	require.Less(t, time.Since(start), dnsClientIOTimeout/2)
	allowed, blocked, failed := s.Stats()
	require.Equal(t, []uint64{0, 0, 8}, []uint64{allowed, blocked, failed}, "an answer that never left is an error")
	require.Empty(t, s.resources.queries)
}

// Senders that wait behind a stuck one must give up with it, so a full socket
// holds each query slot for one timeout.
func TestDNSUDPDeadlineCoversTurnAndSend(t *testing.T) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	const senders, timeout = 8, 500 * time.Millisecond
	conn := newDNSWriteDeadlinePacketConn(context.Background(), &fullPacketConn{PacketConn: socket}, timeout)
	results := make(chan error, senders)
	start := time.Now()
	for range senders {
		go func() {
			client := &dnsUDPClient{Addr: socket.LocalAddr(), conn: conn}
			results <- client.sendTail([]byte("reply"))
		}()
	}
	for range senders {
		var netErr net.Error
		require.ErrorAs(t, <-results, &netErr)
		require.True(t, netErr.Timeout())
	}
	require.Less(t, time.Since(start), senders*timeout/2)
	require.Zero(t, conn.waiting.Load())
}

// The kernel wakes a waiting sender only once the buffer is half empty. A new
// answer that took the room first could starve it.
func TestDNSUDPAnswerQueuesBehindWaitingSender(t *testing.T) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	receiver, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer receiver.Close()
	receive := func(wait time.Duration) string {
		buffer := make([]byte, 64)
		require.NoError(t, receiver.SetReadDeadline(time.Now().Add(wait)))
		n, _, err := receiver.ReadFrom(buffer)
		if err != nil {
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		}
		return string(buffer[:n])
	}
	conn := newDNSWriteDeadlinePacketConn(context.Background(), socket, 10*time.Second)
	answer := func(payload string) *dnsUDPClient {
		client := &dnsUDPClient{Addr: receiver.LocalAddr(), conn: conn}
		client.answering = true
		n, err := conn.WriteTo([]byte(payload), client)
		require.NoError(t, err)
		require.Equal(t, len(payload), n)
		return client
	}

	conn.turn <- struct{}{} // a sender that waits for buffer space
	sent := make(chan error, 1)
	go func() {
		_, err := conn.sendInTurn([]byte("first"), receiver.LocalAddr())
		sent <- err
	}()
	require.Eventually(t, func() bool { return conn.waiting.Load() == 1 }, 5*time.Second, time.Millisecond)
	second := answer("second")
	require.Equal(t, "second", string(second.tail))
	require.Empty(t, receive(50*time.Millisecond), "the new answer overtook a waiting sender")

	<-conn.turn
	require.NoError(t, <-sent)
	require.Equal(t, "first", receive(5*time.Second))
	require.NoError(t, second.sendTail(second.tail))
	require.Equal(t, "second", receive(5*time.Second))

	require.Empty(t, answer("third").tail, "an idle socket takes the answer at once")
	require.Equal(t, "third", receive(5*time.Second))
}

func TestDNSUDPSendAvailableAddressesClient(t *testing.T) {
	for _, tt := range []struct {
		name, address, zone string
		sent                bool
	}{
		{name: "IPv4", address: "127.0.0.1:0", sent: true},
		{name: "IPv6", address: "[::1]:0", sent: true},
		{name: "scoped IPv6", address: "[::1]:0", zone: "lo"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			socket, err := net.ListenPacket("udp", tt.address)
			if err != nil {
				t.Skipf("address family unavailable: %v", err)
			}
			defer socket.Close()
			receiver, err := net.ListenPacket("udp", tt.address)
			require.NoError(t, err)
			defer receiver.Close()
			to := *receiver.LocalAddr().(*net.UDPAddr)
			to.Zone = tt.zone
			conn := newDNSWriteDeadlinePacketConn(context.Background(), socket, time.Second)
			sent, err := conn.sendAvailable([]byte("reply"), &to)
			require.NoError(t, err)
			require.Equal(t, tt.sent, sent)
			receive := func(want string) {
				buffer := make([]byte, 64)
				require.NoError(t, receiver.SetReadDeadline(time.Now().Add(5*time.Second)))
				n, from, err := receiver.ReadFrom(buffer)
				require.NoError(t, err)
				require.Equal(t, want, string(buffer[:n]))
				require.Equal(t, socket.LocalAddr().String(), from.String())
			}
			if tt.sent {
				receive("reply")
			}
			// miekg/dns sends its own error replies like this one.
			_, err = conn.WriteTo([]byte("error"), &dnsUDPClient{Addr: &to, conn: conn})
			require.NoError(t, err)
			receive("error")
			require.Zero(t, conn.waiting.Load())
		})
	}
}
