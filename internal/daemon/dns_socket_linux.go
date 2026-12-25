//go:build linux

package daemon

import (
	"net"

	"golang.org/x/sys/unix"
)

// raiseDNSReceiveBuffer grows the socket receive buffer to at least size bytes.
// SO_RCVBUFFORCE exceeds net.core.rmem_max and needs CAP_NET_ADMIN. Without the
// capability, the kernel clamps the request to that limit.
func raiseDNSReceiveBuffer(conn *net.UDPConn, size int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var forceErr error
	if err := raw.Control(func(fd uintptr) {
		// The kernel stores and reports double the requested size.
		current, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		if err == nil && current >= 2*size {
			return
		}
		forceErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, size)
	}); err != nil {
		return err
	}
	if forceErr != nil {
		return conn.SetReadBuffer(size)
	}
	return nil
}
