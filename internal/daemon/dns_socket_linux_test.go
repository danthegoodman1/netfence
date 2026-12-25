//go:build linux

package daemon

import (
	"errors"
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
	probe, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	require.NoError(t, err)
	err = unix.SetsockoptInt(probe, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, s.resources.receiveBufferBytes())
	require.NoError(t, unix.Close(probe))
	if errors.Is(err, unix.EPERM) {
		t.Skip("exceeding net.core.rmem_max needs CAP_NET_ADMIN")
	}
	require.NoError(t, err)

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

func TestDNSDisabledWaitingKeepsDefaultReceiveBuffer(t *testing.T) {
	size := func(conn net.PacketConn) (bytes int) {
		raw, err := conn.(syscall.Conn).SyscallConn()
		require.NoError(t, err)
		require.NoError(t, raw.Control(func(fd uintptr) {
			bytes, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		}))
		require.NoError(t, err)
		return bytes
	}
	plain, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer plain.Close()

	s := NewDNSServer("default", "127.0.0.1:0", "127.0.0.1:1", zerolog.Nop(), nil, nil)
	s.resources.waiting = nil
	require.Eventually(t, func() bool { return s.Bind() == nil }, 5*time.Second, time.Millisecond)
	t.Cleanup(func() { s.Stop() })
	require.Equal(t, size(plain), size(s.udpConn))
}
