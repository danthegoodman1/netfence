package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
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

// A client that stops reading must not delay policy, filter, or stats work. A
// tail that outlives its admission still arrives as one intact frame, and its
// address is no longer admitted.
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
	require.Empty(t, exact, "the replacement must remove the admission behind the unsent tail")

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

func TestDNSDroppedClientReleasesStalledAnswer(t *testing.T) {
	s := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), &recordingSink{}, nil)
	allowLargeAnswers(t, s)
	startWithSmallSendBuffers(t, s)
	client := newSlowDNSClient(t, s.tcpLn.Addr().String())
	sendTCPQueries(t, client, "large.example", 1, 8)
	waitForStalledAnswer(t, s)

	require.NoError(t, client.Close())
	require.Eventually(t, func() bool {
		return len(s.resources.connections) == 0 && len(s.resources.queries) == 0
	}, dnsClientIOTimeout/2, time.Millisecond)
	_, _, failed := s.Stats()
	require.Equal(t, uint64(1), failed, "the pipelined queries behind a dead connection must not run")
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

// serveDNSOverTCP runs the production handler and connection wrapper with a
// short client timeout.
func serveDNSOverTCP(t testing.TB, s *DNSServer, timeout time.Duration) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{
		Listener: &dnsWriteDeadlineListener{Listener: smallSendBufferListener{listener}, ctx: context.Background(), timeout: timeout, local: s.resources.connections},
		Handler:  dns.HandlerFunc(s.handleDNS),
	}
	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.ActivateAndServe()
	}()
	<-started
	t.Cleanup(func() {
		_ = server.Shutdown()
		<-served
	})
	return listener.Addr().String()
}

func TestDNSStalledTCPAnswerTimesOutOnce(t *testing.T) {
	s := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), &recordingSink{}, nil)
	allowLargeAnswers(t, s)
	client := newSlowDNSClient(t, serveDNSOverTCP(t, s, 50*time.Millisecond))
	sendTCPQueries(t, client, "large.example", 1, 8)
	require.Eventually(t, func() bool {
		return len(s.resources.connections) == 0 && s.queriesErrors.Load() != 0
	}, 5*time.Second, time.Millisecond, "a timed-out answer must close its connection")
	allowed, blocked, failed := s.Stats()
	require.Less(t, allowed, uint64(8))
	require.Zero(t, blocked)
	require.Equal(t, uint64(1), failed, "the stalled query counts once, as an error")

	// Every answer that arrives whole was counted as allowed. The stream then
	// fails instead of resuming with another frame.
	require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
	var whole uint64
	for {
		resp, err := (&dns.Conn{Conn: client}).ReadMsg()
		if err != nil {
			var netErr net.Error
			require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "the connection stayed open")
			break
		}
		whole++
		require.Equal(t, uint16(whole), resp.Id)
	}
	require.LessOrEqual(t, whole, allowed)
}

// Pipelined answers stay whole and ordered when a slow reader forces tails,
// when miekg/dns itself rejects a query between them, and after an earlier
// write deadline has passed.
func TestDNSPipelinedTCPAnswersKeepFraming(t *testing.T) {
	const timeout = time.Second
	s := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), &recordingSink{}, nil)
	allowLargeAnswers(t, s)
	client := newSlowDNSClient(t, serveDNSOverTCP(t, s, timeout))

	const rounds, perRound = 3, 20
	for round := range rounds {
		base := round * 100
		sendTCPQueries(t, client, "large.example", base, perRound/2)
		rejected := dnsQuery("large.example", dns.TypeTXT)
		rejected.Id = uint16(base + perRound/2)
		rejected.Question = append(rejected.Question, rejected.Question[0])
		wire, err := rejected.Pack()
		require.NoError(t, err)
		_, err = client.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...))
		require.NoError(t, err)
		sendTCPQueries(t, client, "large.example", base+perRound/2+1, perRound/2)
		for i := range perRound + 1 {
			if i%5 == 0 {
				time.Sleep(20 * time.Millisecond)
			}
			resp := readTCPAnswer(t, client)
			require.Equal(t, uint16(base+i), resp.Id)
			if i == perRound/2 {
				require.Equal(t, dns.RcodeFormatError, resp.Rcode)
				continue
			}
			require.Equal(t, dns.RcodeSuccess, resp.Rcode)
			require.Len(t, resp.Answer, 2)
		}
		time.Sleep(timeout + 50*time.Millisecond)
	}
	require.Eventually(t, func() bool { return s.queriesAllowed.Load() == rounds*perRound }, time.Second, time.Millisecond)
	require.Zero(t, s.queriesErrors.Load())
}

// The reset frees what a frozen client left in the send buffer. An ordinary
// close would deliver it, and then end the stream cleanly.
func TestDNSStalledTCPAnswerResetsConnection(t *testing.T) {
	s := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), &recordingSink{}, nil)
	allowLargeAnswers(t, s)
	client := newSlowDNSClient(t, serveDNSOverTCP(t, s, 50*time.Millisecond))
	// Unread queries would reset the connection on any close, so send the next
	// query only after the last one was answered.
	for sent := uint64(1); s.queriesErrors.Load() == 0; sent++ {
		require.Less(t, sent, uint64(100), "no answer stalled")
		sendTCPQueries(t, client, "large.example", int(sent), 1)
		require.Eventually(t, func() bool {
			return s.queriesAllowed.Load() == sent || s.queriesErrors.Load() == 1
		}, 5*time.Second, time.Millisecond)
	}
	require.Eventually(t, func() bool { return len(s.resources.connections) == 0 }, time.Second, time.Millisecond)
	require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err := io.Copy(io.Discard, client)
	require.ErrorIs(t, err, syscall.ECONNRESET)
}

// miekg/dns writes some replies itself, outside handleDNS. Shutdown must cut
// those writes too.
func TestDNSShutdownCutsBlockedTCPWrite(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	ctx, shutdown := context.WithCancel(context.Background())
	conn := &dnsWriteDeadlineConn{Conn: server, ctx: ctx, timeout: time.Minute}
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("reply"))
		written <- err
	}()
	shutdown()
	select {
	case err := <-written:
		require.Error(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown left the write blocked")
	}
}

// pipeDNSWriter answers over a connection whose peer accepts nothing until it
// reads, so every answer becomes a tail.
type pipeDNSWriter struct {
	captureDNSWriter
	conn *dnsWriteDeadlineConn
}

func (w *pipeDNSWriter) RemoteAddr() net.Addr { return w.conn.RemoteAddr() }
func (w *pipeDNSWriter) WriteMsg(msg *dns.Msg) error {
	return (&dns.Conn{Conn: w.conn}).WriteMsg(msg)
}

func TestDNSTailKeepsQueryOutcome(t *testing.T) {
	s := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), &recordingSink{}, nil)
	allowLargeAnswers(t, s)
	malformed := dnsQuery("large.example", dns.TypeTXT)
	malformed.Question = append(malformed.Question, malformed.Question[0])
	for _, tt := range []struct {
		name  string
		req   *dns.Msg
		rcode int
		gone  bool
		want  [3]uint64
	}{
		{name: "allowed", req: dnsQuery("large.example", dns.TypeTXT), rcode: dns.RcodeSuccess, want: [3]uint64{1, 0, 0}},
		{name: "blocked", req: dnsQuery("other.example", dns.TypeA), rcode: dns.RcodeRefused, want: [3]uint64{0, 1, 0}},
		{name: "error", req: malformed, rcode: dns.RcodeServerFailure, want: [3]uint64{0, 0, 1}},
		{name: "client gone", req: dnsQuery("large.example", dns.TypeTXT), gone: true, want: [3]uint64{0, 0, 1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer client.Close()
			writer := &pipeDNSWriter{conn: &dnsWriteDeadlineConn{Conn: server, ctx: context.Background(), timeout: 10 * time.Second}}
			allowed, blocked, failed := s.Stats()
			handled := make(chan struct{})
			go func() {
				defer close(handled)
				s.handleDNS(writer, tt.req)
			}()
			if tt.gone {
				require.NoError(t, client.Close())
			} else {
				require.Equal(t, tt.rcode, readTCPAnswer(t, client).Rcode)
			}
			<-handled
			nowAllowed, nowBlocked, nowFailed := s.Stats()
			require.Equal(t, tt.want, [3]uint64{nowAllowed - allowed, nowBlocked - blocked, nowFailed - failed})
		})
	}
}

// A handler may hold the policy lease while it writes, so Write must return
// even when the peer accepts nothing. Bytes written behind a tail stay behind it.
func TestDNSAnsweringWriteNeverWaitsForClient(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	client := newSlowDNSClient(t, listener.Addr().String())
	server, err := smallSendBufferListener{listener}.Accept()
	require.NoError(t, err)
	conn := &dnsWriteDeadlineConn{Conn: server, ctx: context.Background(), timeout: 10 * time.Second}
	conn.answering = true
	defer conn.Close()

	first, second := bytes.Repeat([]byte("a"), 1<<20), []byte("second")
	n, err := conn.Write(first)
	require.NoError(t, err)
	require.Equal(t, len(first), n)
	require.NotEmpty(t, conn.tail)
	// Drain the client so that the socket has room before the next write.
	received := make([]byte, len(first)+len(second))
	sent := len(first) - len(conn.tail)
	require.NoError(t, client.SetReadDeadline(time.Now().Add(10*time.Second)))
	_, err = io.ReadFull(client, received[:sent])
	require.NoError(t, err)
	n, err = conn.Write(second)
	require.NoError(t, err)
	require.Equal(t, len(second), n)

	s := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), &recordingSink{}, nil)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		s.finishAnswer(conn)
	}()
	_, err = io.ReadFull(client, received[sent:])
	require.NoError(t, err)
	<-finished
	require.True(t, bytes.Equal(append(first, second...), received))
	require.Equal(t, uint64(1), s.queriesAllowed.Load())
}
