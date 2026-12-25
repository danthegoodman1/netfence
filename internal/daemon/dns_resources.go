package daemon

import (
	"net"

	"github.com/danthegoodman1/netfence/internal/config"
	"golang.org/x/sys/unix"
)

const (
	// The default room and the active slots absorb 256 lookups of A and AAAA.
	// Their receive buffer fits a net.core.rmem_max of 208 KiB.
	defaultMaxWaitingQueries       = 384
	defaultMaxGlobalWaitingQueries = 2048

	// Linux doubles the requested buffer and charges about 960 bytes for a small
	// query, so 400 bytes per query hold five sixths of a burst. The reader
	// drains the rest as it arrives.
	dnsReceiveBytesPerQuery  = 400
	maxDNSReceiveBufferBytes = 1 << 20
)

// Slots bound active queries, the queries waiting for them, and accepted TCP
// connections, including idle ones. A query without either kind of query slot is
// dropped over UDP and closes its connection over TCP. An excess TCP connection
// closes on accept.
type dnsResources struct {
	queries     chan struct{}
	waiting     chan struct{}
	connections chan struct{}
}

// receiveBufferBytes sizes the UDP receive buffer for a burst that fills the
// active slots and the waiting room.
func (r dnsResources) receiveBufferBytes() int {
	return min(dnsReceiveBytesPerQuery*(cap(r.queries)+cap(r.waiting)), maxDNSReceiveBufferBytes)
}

// growDNSReceiveBuffer raises a smaller socket receive buffer to size bytes, or
// to net.core.rmem_max if that is lower.
func growDNSReceiveBuffer(conn *net.UDPConn, size int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var current int
	if controlErr := raw.Control(func(fd uintptr) {
		current, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
	}); controlErr != nil {
		return controlErr
	}
	// Linux stores and reports double the requested size.
	if err == nil && current >= 2*size {
		return nil
	}
	return conn.SetReadBuffer(size)
}

func defaultPositive(value, fallback int) int {
	if value <= 0 {
		return fallback
	}
	return value
}

func newGlobalDNSResources(cfg config.DNSConfig) *dnsResources {
	return &dnsResources{
		queries:     make(chan struct{}, defaultPositive(cfg.MaxGlobalQueries, 4096)),
		waiting:     make(chan struct{}, defaultPositive(cfg.MaxGlobalWaitingQueries, defaultMaxGlobalWaitingQueries)),
		connections: make(chan struct{}, defaultPositive(cfg.MaxGlobalTCPConnections, 1024)),
	}
}

func acquireDNSSlots(local, global chan struct{}) bool {
	select {
	case local <- struct{}{}:
	default:
		return false
	}
	if global != nil {
		select {
		case global <- struct{}{}:
		default:
			<-local
			return false
		}
	}
	return true
}

func dnsSlotsExhausted(slots chan struct{}) bool {
	return slots != nil && len(slots) == cap(slots)
}

func releaseDNSSlots(local, global chan struct{}) {
	if global != nil {
		<-global
	}
	<-local
}
