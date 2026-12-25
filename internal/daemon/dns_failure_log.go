package daemon

import (
	"errors"
	"net"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// A workload can make every query fail. In each window an attachment logs the
// first dnsFailureLogBurst failures of a kind at that kind's level and the
// rest at Debug, then logs how many went to Debug and the last one's error.
const (
	dnsFailureLogWindow = 30 * time.Second
	dnsFailureLogBurst  = 5
)

type dnsFailureKind uint8

const (
	dnsFailureProxyUnavailable dnsFailureKind = iota
	dnsFailureProxyQuery
	dnsFailureProxyAnswer
	dnsFailureUpstreamUnreachable
	dnsFailureUpstreamAnswer
	dnsFailureAdmission
	dnsFailureResponseWrite
	dnsFailureKinds
)

var dnsFailures = [dnsFailureKinds]struct {
	name  string
	level zerolog.Level
}{
	dnsFailureProxyUnavailable:    {"proxy_unavailable", zerolog.WarnLevel},
	dnsFailureProxyQuery:          {"proxy_query", zerolog.ErrorLevel},
	dnsFailureProxyAnswer:         {"proxy_answer", zerolog.ErrorLevel},
	dnsFailureUpstreamUnreachable: {"upstream_unreachable", zerolog.ErrorLevel},
	dnsFailureUpstreamAnswer:      {"upstream_answer", zerolog.ErrorLevel},
	dnsFailureAdmission:           {"admission", zerolog.WarnLevel},
	dnsFailureResponseWrite:       {"response_write", zerolog.ErrorLevel},
}

// upstreamFailureKind separates transport errors from bad answers, so a flood
// of SERVFAIL names leaves room for the errors of a dead upstream.
func upstreamFailureKind(err error) dnsFailureKind {
	var netErr net.Error
	if errors.As(err, &netErr) {
		return dnsFailureUpstreamUnreachable
	}
	return dnsFailureUpstreamAnswer
}

// dnsFailureLog limits one attachment's per-query failure lines.
type dnsFailureLog struct {
	logger  zerolog.Logger
	mu      sync.Mutex
	windows [dnsFailureKinds]dnsFailureWindow
}

type dnsFailureWindow struct {
	timer *time.Timer // reports the window when it ends
	count uint64
	last  error // the latest failure past the burst
}

// event starts the log line for one failure. The first failure of a kind
// opens its window.
func (l *dnsFailureLog) event(kind dnsFailureKind, err error) *zerolog.Event {
	l.mu.Lock()
	window := &l.windows[kind]
	window.count++
	count := window.count
	if count == 1 {
		window.timer = time.AfterFunc(dnsFailureLogWindow, func() { l.report(kind) })
	}
	if count > dnsFailureLogBurst {
		window.last = err
	}
	l.mu.Unlock()
	level := dnsFailures[kind].level
	if count > dnsFailureLogBurst {
		level = zerolog.DebugLevel
	}
	return l.logger.WithLevel(level).Err(err)
}

// report closes the kind's window and logs how many failures it suppressed.
func (l *dnsFailureLog) report(kind dnsFailureKind) {
	l.mu.Lock()
	window := l.windows[kind]
	l.windows[kind] = dnsFailureWindow{}
	if window.timer != nil {
		window.timer.Stop()
	}
	l.mu.Unlock()
	if window.count <= dnsFailureLogBurst {
		return
	}
	l.logger.WithLevel(dnsFailures[kind].level).
		Str("failure", dnsFailures[kind].name).
		Uint64("suppressed", window.count-dnsFailureLogBurst).
		AnErr("last_error", window.last).
		Msg("repeated DNS failures logged only at debug level; dns_queries_errors counts every failure")
}

func (l *dnsFailureLog) reportAll() {
	for kind := range dnsFailureKinds {
		l.report(kind)
	}
}
