//go:build linux

package daemon

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// inNewNetworkNamespace runs setup on a thread that then exits. The namespace
// lives as long as the sockets that setup opens.
func inNewNetworkNamespace(t testing.TB, setup func() error) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("creating a network namespace requires root")
	}
	result := make(chan error, 1)
	var enter func()
	enter = func() {
		runtime.LockOSThread()
		if unix.Gettid() == unix.Getpid() {
			// The main thread never exits and /proc/self follows it. Hold it
			// here while another thread runs setup.
			defer runtime.UnlockOSThread()
			done := make(chan struct{})
			go func() { defer close(done); enter() }()
			<-done
			return
		}
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			result <- err
			return
		}
		result <- setup()
	}
	go enter()
	err := <-result
	if err == unix.EPERM {
		t.Skip("creating a network namespace requires CAP_SYS_ADMIN")
	}
	require.NoError(t, err)
}

// addSilentLink gives the current namespace 198.18.0.1/24 on a link where nothing
// answers ARP.
func addSilentLink() error {
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "host0"}, PeerName: "peer0"}); err != nil {
		return err
	}
	for _, name := range []string{"lo", "host0", "peer0"} {
		link, err := netlink.LinkByName(name)
		if err != nil {
			return err
		}
		if name == "host0" {
			addr, err := netlink.ParseAddr("198.18.0.1/24")
			if err != nil {
				return err
			}
			if err := netlink.AddrAdd(link, addr); err != nil {
				return err
			}
		}
		if err := netlink.LinkSetUp(link); err != nil {
			return err
		}
	}
	// Fail ARP after one attempt. The default takes three seconds.
	_ = os.WriteFile("/proc/sys/net/ipv4/neigh/host0/mcast_solicit", []byte("1"), 0)
	return nil
}

// Datagrams for a client that never answers ARP stay in the send buffer. The
// lease-holding write must keep its answer then, and the answer must leave once
// the kernel gives up on ARP.
func TestDNSUnansweredARPFillsUDPSocket(t *testing.T) {
	var socket, receiver net.PacketConn
	inNewNetworkNamespace(t, func() error {
		err := addSilentLink()
		if err != nil {
			return err
		}
		if socket, err = net.ListenPacket("udp", "198.18.0.1:0"); err != nil {
			return err
		}
		receiver, err = net.ListenPacket("udp", "198.18.0.1:0")
		return err
	})
	defer socket.Close()
	defer receiver.Close()

	ctx, shutdown := context.WithCancel(context.Background())
	defer shutdown()
	conn := newDNSWriteDeadlinePacketConn(ctx, socket, 30*time.Second)
	fill := func() {
		start := time.Now()
		for i := 0; ; i++ {
			require.Less(t, i, 1000, "the socket never filled")
			silent := &dnsUDPClient{Addr: &net.UDPAddr{IP: net.IPv4(198, 18, 0, byte(100+i%50)), Port: 4000}, conn: conn}
			silent.answering = true
			_, err := conn.WriteTo(make([]byte, 8000), silent)
			require.NoError(t, err)
			if len(silent.tail) != 0 {
				break
			}
		}
		require.Less(t, time.Since(start), 500*time.Millisecond, "a lease-holding write waited for the socket")
	}

	fill()
	client := &dnsUDPClient{Addr: receiver.LocalAddr(), conn: conn}
	client.answering = true
	_, err := conn.WriteTo([]byte("answer"), client)
	require.NoError(t, err)
	require.Equal(t, "answer", string(client.tail))
	require.NoError(t, client.sendTail(client.tail))
	buffer := make([]byte, 64)
	require.NoError(t, receiver.SetReadDeadline(time.Now().Add(5*time.Second)))
	n, _, err := receiver.ReadFrom(buffer)
	require.NoError(t, err)
	require.Equal(t, "answer", string(buffer[:n]))

	fill()
	time.AfterFunc(20*time.Millisecond, shutdown)
	start := time.Now()
	require.ErrorIs(t, client.sendTail([]byte("answer")), os.ErrDeadlineExceeded)
	require.Less(t, time.Since(start), 500*time.Millisecond, "shutdown left a sender waiting")
}

// miekg/dns answers malformed queries itself, outside every query slot. Silent
// clients that keep the socket full must not make those replies pile up.
func TestDNSMalformedUDPFloodLeavesNoReplyWaiting(t *testing.T) {
	s := NewDNSServer("att-1", "198.18.0.1:5300", "127.0.0.1:1", zerolog.Nop(), &recordingSink{}, nil)
	require.NoError(t, s.ReplaceRules(apiv1.DnsMode_DNS_MODE_ALLOWLIST, nil, nil))
	var client net.Conn
	silent := make([]int, 64)
	inNewNetworkNamespace(t, func() error {
		err := addSilentLink()
		if err != nil {
			return err
		}
		for i := range silent {
			if silent[i], err = unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0); err != nil {
				return err
			}
			t.Cleanup(func() { _ = unix.Close(silent[i]) })
			if err := errors.Join(unix.SetsockoptInt(silent[i], unix.SOL_IP, unix.IP_TRANSPARENT, 1),
				unix.Bind(silent[i], &unix.SockaddrInet4{Addr: [4]byte{198, 18, 0, byte(100 + i)}, Port: 4000})); err != nil {
				return err
			}
		}
		if client, err = net.Dial("udp", s.listenAddr); err != nil {
			return err
		}
		return s.Bind()
	})
	defer client.Close()
	require.NoError(t, s.Serve())
	defer s.Stop()

	conn := s.udp.PacketConn.(*dnsWriteDeadlinePacketConn)
	full := func() bool {
		_, err := conn.sendAvailable(make([]byte, 8000), &net.UDPAddr{IP: net.IPv4(198, 18, 0, 200), Port: 4000})
		return errors.Is(err, errDNSSocketFull)
	}
	malformed := make([]byte, 12) // a header without a question
	filled := 0
	for round := range 500 {
		for _, fd := range silent {
			_ = unix.Sendto(fd, malformed, 0, &unix.SockaddrInet4{Addr: [4]byte{198, 18, 0, 1}, Port: 5300})
		}
		time.Sleep(time.Millisecond)
		if full() {
			filled++
		}
		require.Zero(t, conn.waiting.Load(), "a reply without a query slot waits, round %d", round)
	}
	require.NotZero(t, filled, "the flood never filled the socket")

	require.Eventually(t, full, 5*time.Second, time.Millisecond)
	exchange := &dns.Conn{Conn: client}
	require.NoError(t, exchange.WriteMsg(dnsQuery("refused.example", dns.TypeA)))
	require.NoError(t, exchange.SetReadDeadline(time.Now().Add(10*time.Second)))
	resp, err := exchange.ReadMsg()
	require.NoError(t, err, "an answer that holds a query slot must wait for the socket")
	require.Equal(t, dns.RcodeRefused, resp.Rcode)
}
