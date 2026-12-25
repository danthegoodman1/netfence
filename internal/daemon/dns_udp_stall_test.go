package daemon

import (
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
// opens it.
type fullPacketConn struct {
	net.PacketConn
	open     atomic.Bool
	closed   atomic.Bool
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

func (c *fullPacketConn) Close() error {
	defer c.closed.Store(true)
	return c.PacketConn.Close()
}

func (c *fullPacketConn) WriteTo(payload []byte, addr net.Addr) (int, error) {
	c.blocked.Add(1)
	defer c.blocked.Add(-1)
	for !c.open.Load() && !c.closed.Load() {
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

func TestDNSStopSendsUDPAnswersThatFindRoom(t *testing.T) {
	s := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), &recordingSink{}, nil)
	allowLargeAnswers(t, s)
	full := startWithFullUDPSocket(t, s)
	clients := stallUDPQueries(t, s, full, 8)

	time.AfterFunc(dnsStopGrace/10, func() { full.open.Store(true) })
	require.NoError(t, s.Stop())
	allowed, blocked, failed := s.Stats()
	require.Equal(t, []uint64{8, 0, 0}, []uint64{allowed, blocked, failed})
	for _, client := range clients {
		require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
		resp, err := client.ReadMsg()
		require.NoError(t, err)
		require.Len(t, resp.Answer, 2)
	}
}

// miekg/dns answers malformed queries itself, outside every query slot. Behind a
// full socket those replies must stay bounded, and a proper answer must still
// arrive.
func TestDNSMalformedUDPFloodStaysBounded(t *testing.T) {
	s := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), &recordingSink{}, nil)
	require.NoError(t, s.ReplaceRules(apiv1.DnsMode_DNS_MODE_ALLOWLIST, nil, nil))
	full := startWithFullUDPSocket(t, s)
	flood, err := net.Dial("udp", full.LocalAddr().String())
	require.NoError(t, err)
	defer flood.Close()
	socket := s.udp.PacketConn.(*dnsWriteDeadlinePacketConn)
	const waiting = 512 // as the README states
	for i := range 4 * waiting {
		header := make([]byte, 12) // without a question: FORMERR
		if i%2 == 0 {
			header[2] = dns.OpcodeStatus << 3 // NOTIMP
		}
		_, err := flood.Write(header)
		require.NoError(t, err)
		if i%64 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	require.Eventually(t, func() bool { return socket.writers.Load() == waiting }, 4*time.Second, time.Millisecond)

	raw, err := net.Dial("udp", full.LocalAddr().String())
	require.NoError(t, err)
	defer raw.Close()
	client := &dns.Conn{Conn: raw}
	require.NoError(t, client.WriteMsg(dnsQuery("refused.example", dns.TypeA)))
	require.Eventually(t, func() bool { return socket.writers.Load() == waiting+1 }, 4*time.Second, time.Millisecond)
	full.open.Store(true)
	require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
	resp, err := client.ReadMsg()
	require.NoError(t, err, "an answer that holds a query slot must wait for the socket")
	require.Equal(t, dns.RcodeRefused, resp.Rcode)
}
