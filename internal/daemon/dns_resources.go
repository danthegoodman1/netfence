package daemon

import "github.com/danthegoodman1/netfence/internal/config"

const (
	defaultMaxWaitingQueries       = 1024
	defaultMaxGlobalWaitingQueries = 8192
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
