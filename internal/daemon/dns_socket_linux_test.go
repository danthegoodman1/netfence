//go:build linux

package daemon

import (
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Queries arrive before the reader starts, so the socket alone must hold them.
func TestDNSReceiveBufferHoldsBurst(t *testing.T) {
	s := NewDNSServer("buffer", "127.0.0.1:0", startTestUpstream(t), zerolog.Nop(), nil, nil)
	require.Eventually(t, func() bool { return s.Bind() == nil }, 5*time.Second, time.Millisecond)
	t.Cleanup(func() { s.Stop() })
	conn, err := net.Dial("udp", s.udpConn.LocalAddr().String())
	require.NoError(t, err)
	defer conn.Close()
	burst := (cap(s.resources.queries) + cap(s.resources.waiting)) * 4 / 5
	for i := range burst {
		req := new(dns.Msg)
		req.SetQuestion("example.com.", dns.TypeA)
		req.Id = uint16(i)
		wire, err := req.Pack()
		require.NoError(t, err)
		_, err = conn.Write(wire)
		require.NoError(t, err)
	}
	require.NoError(t, s.Serve())
	require.Eventually(t, func() bool { return s.queriesAllowed.Load() == uint64(burst) }, 10*time.Second, 5*time.Millisecond)
	require.Zero(t, s.queriesErrors.Load())
}

func dnsReceiveBufferSize(t *testing.T, conn net.PacketConn) (bytes int) {
	raw, err := conn.(syscall.Conn).SyscallConn()
	require.NoError(t, err)
	require.NoError(t, raw.Control(func(fd uintptr) {
		bytes, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
	}))
	require.NoError(t, err)
	return bytes
}

func TestDNSDefaultReceiveBufferFitsCommonLimit(t *testing.T) {
	const commonMax = 212992 // net.core.rmem_max on kernels that keep the traditional default
	s := NewDNSServer("limit", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), nil, nil)
	require.LessOrEqual(t, s.resources.receiveBufferBytes(), commonMax)
}

func TestDNSReceiveBufferOnlyGrows(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer conn.Close()
	udp := conn.(*net.UDPConn)
	require.NoError(t, growDNSReceiveBuffer(udp, 200<<10))
	require.Equal(t, 400<<10, dnsReceiveBufferSize(t, conn))
	require.NoError(t, growDNSReceiveBuffer(udp, 100<<10))
	require.Equal(t, 400<<10, dnsReceiveBufferSize(t, conn))
}

func TestDNSDisabledWaitingKeepsDefaultReceiveBuffer(t *testing.T) {
	plain, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer plain.Close()

	s := NewDNSServer("default", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), nil, nil)
	s.resources.waiting = nil
	require.Eventually(t, func() bool { return s.Bind() == nil }, 5*time.Second, time.Millisecond)
	t.Cleanup(func() { s.Stop() })
	require.Equal(t, dnsReceiveBufferSize(t, plain), dnsReceiveBufferSize(t, s.udpConn))
}
