package daemon

import (
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// smallSendBufferListener limits how much of an answer the kernel takes for a
// client that does not read.
type smallSendBufferListener struct{ net.Listener }

func (l smallSendBufferListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return conn, conn.(*net.TCPConn).SetWriteBuffer(4096)
}

// bindSamePort retries bind. The kernel picks a port that is free for one
// protocol, and an earlier connection may still hold it for the other.
func bindSamePort(t testing.TB, bind func() error) {
	t.Helper()
	err := bind()
	for tries := 1; errors.Is(err, syscall.EADDRINUSE) && tries < 100; tries++ {
		err = bind()
	}
	require.NoError(t, err)
}

// largeAnswerUpstream answers with one address and about 20 KB of text.
func largeAnswerUpstream(t testing.TB) string {
	t.Helper()
	text := make([]string, 80)
	for i := range text {
		text[i] = strings.Repeat("x", 250)
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		header := dns.RR_Header{Name: req.Question[0].Name, Class: dns.ClassINET, Ttl: 60}
		if _, tcp := w.RemoteAddr().(*net.TCPAddr); !tcp {
			resp.Truncated = true
			_ = w.WriteMsg(resp)
			return
		}
		txt, a := header, header
		txt.Rrtype, a.Rrtype = dns.TypeTXT, dns.TypeA
		resp.Answer = []dns.RR{&dns.TXT{Hdr: txt, Txt: text}, &dns.A{Hdr: a, A: net.IPv4(192, 0, 2, 10)}}
		_ = w.WriteMsg(resp)
	})
	var tcpLn net.Listener
	var udpConn net.PacketConn
	bindSamePort(t, func() (err error) {
		if tcpLn, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			return err
		}
		if udpConn, err = net.ListenPacket("udp", tcpLn.Addr().String()); err != nil {
			_ = tcpLn.Close()
		}
		return err
	})
	for _, server := range []*dns.Server{{Listener: tcpLn, Handler: handler}, {PacketConn: udpConn, Handler: handler}} {
		go func() { _ = server.ActivateAndServe() }()
		t.Cleanup(func() { _ = server.Shutdown() })
	}
	return tcpLn.Addr().String()
}

// dialSlowDNSClient connects with a receive buffer too small for one answer.
func dialSlowDNSClient(addr string) (net.Conn, error) {
	dialer := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var optErr error
		err := raw.Control(func(fd uintptr) {
			optErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096)
		})
		return errors.Join(err, optErr)
	}}
	return dialer.Dial("tcp", addr)
}

func newSlowDNSClient(t testing.TB, addr string) net.Conn {
	t.Helper()
	conn, err := dialSlowDNSClient(addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func pipelinedQueries(t testing.TB, domain string, firstID, count int) []byte {
	t.Helper()
	var stream []byte
	for i := range count {
		req := dnsQuery(domain, dns.TypeTXT)
		req.Id = uint16(firstID + i)
		wire, err := req.Pack()
		require.NoError(t, err)
		stream = binary.BigEndian.AppendUint16(stream, uint16(len(wire)))
		stream = append(stream, wire...)
	}
	return stream
}

func sendTCPQueries(t testing.TB, conn net.Conn, domain string, firstID, count int) {
	t.Helper()
	_, err := conn.Write(pipelinedQueries(t, domain, firstID, count))
	require.NoError(t, err)
}

func readTCPAnswer(t testing.TB, conn net.Conn) *dns.Msg {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(10*time.Second)))
	resp, err := (&dns.Conn{Conn: conn}).ReadMsg()
	require.NoError(t, err)
	return resp
}

// waitForStalledAnswer returns once one query is active and none completes.
func waitForStalledAnswer(t testing.TB, s *DNSServer) {
	t.Helper()
	require.Eventually(t, func() bool {
		allowed, blocked, failed := s.Stats()
		time.Sleep(100 * time.Millisecond)
		laterAllowed, laterBlocked, laterFailed := s.Stats()
		return len(s.resources.queries) == 1 && allowed == laterAllowed && blocked == laterBlocked && failed == laterFailed
	}, 4*time.Second, time.Millisecond)
}

func allowLargeAnswers(t testing.TB, s *DNSServer) {
	t.Helper()
	require.NoError(t, s.ReplaceRules(apiv1.DnsMode_DNS_MODE_ALLOWLIST,
		[]*apiv1.DomainEntry{{Domain: "large.example"}}, nil, []string{largeAnswerUpstream(t)}))
}

func startWithSmallSendBuffers(t testing.TB, s *DNSServer) {
	t.Helper()
	s.listenAddr = "127.0.0.1:0"
	bindSamePort(t, s.Bind)
	s.tcpLn = smallSendBufferListener{s.tcpLn}
	require.NoError(t, s.Serve())
	t.Cleanup(func() { _ = s.Stop() })
}

// A client that stops reading must not delay policy, filter, or stats work. An
// answer that outlives its admission still arrives whole, and its address is no
// longer admitted.
func TestDNSStalledTCPClientLeavesAttachmentAvailable(t *testing.T) {
	daemon, _, id, ff, s := newTestServerWithAttachment(t)
	allowLargeAnswers(t, s)
	startWithSmallSendBuffers(t, s)

	const queries = 8
	client := newSlowDNSClient(t, s.tcpLn.Addr().String())
	sendTCPQueries(t, client, "large.example", 1, queries)
	waitForStalledAnswer(t, s)
	exact, _ := ff.dnsSnapshot()
	require.Equal(t, []string{"192.0.2.10"}, exact)

	start := time.Now()
	_, cidr, err := net.ParseCIDR("198.51.100.0/24")
	require.NoError(t, err)
	require.NoError(t, daemon.AllowCIDR(id, cidr, 0))
	require.Len(t, daemon.GetAttachmentStats(), 1)
	require.NoError(t, s.ReplaceRules(apiv1.DnsMode_DNS_MODE_ALLOWLIST, nil, nil))
	require.Less(t, time.Since(start), dnsClientIOTimeout/2, "a stalled client delayed attachment work")
	exact, _ = ff.dnsSnapshot()
	require.Empty(t, exact, "the replacement must remove the admission behind the unsent answer")

	var succeeded, refused uint64
	for i := range queries {
		resp := readTCPAnswer(t, client)
		require.Equal(t, uint16(i+1), resp.Id)
		switch resp.Rcode {
		case dns.RcodeSuccess:
			require.Zero(t, refused, "an old answer followed the new policy")
			require.Len(t, resp.Answer, 2)
			succeeded++
		case dns.RcodeRefused:
			refused++
		default:
			t.Fatalf("answer %d: %s", i, dns.RcodeToString[resp.Rcode])
		}
	}
	require.NotZero(t, succeeded)
	require.NotZero(t, refused)
	require.Eventually(t, func() bool { return len(s.resources.queries) == 0 }, time.Second, time.Millisecond)
	allowed, blocked, failed := s.Stats()
	require.Equal(t, []uint64{succeeded, refused, 0}, []uint64{allowed, blocked, failed})
}

func TestDNSStopCutsStalledTCPAnswer(t *testing.T) {
	s := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), &recordingSink{}, nil)
	allowLargeAnswers(t, s)
	startWithSmallSendBuffers(t, s)
	client := newSlowDNSClient(t, s.tcpLn.Addr().String())
	sendTCPQueries(t, client, "large.example", 1, 8)
	waitForStalledAnswer(t, s)

	start := time.Now()
	require.NoError(t, s.Stop())
	require.Less(t, time.Since(start), dnsClientIOTimeout/2)
	_, _, failed := s.Stats()
	require.Equal(t, uint64(1), failed)
	require.Empty(t, s.resources.queries)
	require.Empty(t, s.resources.connections)
}

func TestDNSStopLetsReadingClientFinishItsAnswer(t *testing.T) {
	s := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), &recordingSink{}, nil)
	allowLargeAnswers(t, s)
	startWithSmallSendBuffers(t, s)
	client := newSlowDNSClient(t, s.tcpLn.Addr().String())
	sendTCPQueries(t, client, "large.example", 1, 1)
	waitForStalledAnswer(t, s)

	stopped := make(chan error, 1)
	go func() { stopped <- s.Stop() }()
	require.Len(t, readTCPAnswer(t, client).Answer, 2)
	require.NoError(t, <-stopped)
	allowed, _, failed := s.Stats()
	require.Equal(t, []uint64{1, 0}, []uint64{allowed, failed})
}
