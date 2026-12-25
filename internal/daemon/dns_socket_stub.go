//go:build !linux

package daemon

import "net"

func raiseDNSReceiveBuffer(conn *net.UDPConn, size int) error {
	return conn.SetReadBuffer(size)
}
