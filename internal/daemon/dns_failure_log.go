package daemon

import (
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
)

// A workload can make every query fail. In each window an attachment logs the
// first dnsFailureLogBurst failures of a kind at that kind's level and the
// rest at Debug, then logs how many went to Debug.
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

// dnsFailureLog limits one attachment's per-query failure lines. Its timers
// outlive the DNSServer by up to one window, so it holds no reference to it.
type dnsFailureLog struct {
	logger zerolog.Logger
	counts [dnsFailureKinds]atomic.Uint64
}

// event starts the log line for one failure. The first failure of a window
// schedules that window's report.
func (l *dnsFailureLog) event(kind dnsFailureKind) *zerolog.Event {
	count := l.counts[kind].Add(1)
	if count == 1 {
		time.AfterFunc(dnsFailureLogWindow, func() { l.report(kind) })
	}
	if count > dnsFailureLogBurst {
		return l.logger.Debug()
	}
	return l.logger.WithLevel(dnsFailures[kind].level)
}

// report closes the kind's window and logs how many failures it suppressed.
func (l *dnsFailureLog) report(kind dnsFailureKind) {
	count := l.counts[kind].Swap(0)
	if count <= dnsFailureLogBurst {
		return
	}
	l.logger.WithLevel(dnsFailures[kind].level).
		Str("failure", dnsFailures[kind].name).
		Uint64("suppressed", count-dnsFailureLogBurst).
		Msg("repeated DNS failures logged only at debug level; dns_queries_errors counts every failure")
}

func (l *dnsFailureLog) reportAll() {
	for kind := range dnsFailureKinds {
		l.report(kind)
	}
}
