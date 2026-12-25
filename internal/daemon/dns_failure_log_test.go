package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/danthegoodman1/netfence/pkg/filter"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// logBuffer holds log lines that request and timer goroutines write.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *logBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

type dnsLogLine struct {
	Level      string
	Addr       string
	Message    string
	Error      string
	Failure    string
	Suppressed int
	LastError  string `json:"last_error"`
}

func dnsLogLines(t *testing.T, logs *logBuffer) (failures, reports []dnsLogLine) {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(logs.String()))
	for {
		var line dnsLogLine
		err := decoder.Decode(&line)
		if errors.Is(err, io.EOF) {
			return failures, reports
		}
		require.NoError(t, err)
		switch {
		case line.Suppressed != 0:
			reports = append(reports, line)
		case line.Level == "warn" || line.Level == "error":
			failures = append(failures, line)
		}
	}
}

func proxyAnswer(ip string) DnsProxyFunc {
	return func(context.Context, string, string) (DnsProxyDecision, error) {
		return DnsProxyDecision{Allow: true, AddToFilter: true, IPs: []string{ip}, TTLSeconds: 60}, nil
	}
}

func TestDNSFailureLogLimitsEveryKind(t *testing.T) {
	const queries = 20
	proxy, disabled := apiv1.DnsMode_DNS_MODE_PROXY, apiv1.DnsMode_DNS_MODE_DISABLED
	tests := []struct {
		failure  string
		message  string
		level    string
		mode     apiv1.DnsMode
		upstream string
		proxy    DnsProxyFunc
		writer   dns.ResponseWriter
	}{
		{failure: "proxy_unavailable", message: "DNS proxy unavailable", level: "warn", mode: proxy},
		{failure: "proxy_query", message: "control plane query failed", level: "error", mode: proxy, proxy: failingProxy},
		{failure: "proxy_answer", message: "invalid proxy override response", level: "error", mode: proxy, proxy: proxyAnswer("bogus")},
		{failure: "upstream_unreachable", message: "upstream DNS query failed", level: "error", mode: disabled, upstream: "127.0.0.1:1"},
		{failure: "upstream_answer", message: "upstream DNS query failed", level: "error", mode: disabled, upstream: startRcodeUpstream(t, dns.RcodeServerFailure)},
		{failure: "admission", message: "DNS response admission failed", level: "warn", mode: proxy, proxy: proxyAnswer("192.0.2.1")},
		{failure: "response_write", message: "failed to write DNS response", level: "error", mode: disabled, upstream: startTestUpstream(t), writer: &failingDNSWriter{}},
	}
	for _, tt := range tests {
		t.Run(tt.failure, func(t *testing.T) {
			if tt.upstream == "" {
				tt.upstream = "127.0.0.1:1"
			}
			if tt.writer == nil {
				tt.writer = &captureDNSWriter{}
			}
			var logs logBuffer
			sink := &recordingSink{err: errors.New("injected admission failure")}
			server := NewDNSServer("att-1", "127.0.0.1:0", tt.upstream, zerolog.New(&logs), sink, tt.proxy)
			require.NoError(t, server.SetMode(tt.mode))
			require.NoError(t, server.Start())
			for range queries {
				server.handleDNS(tt.writer, dnsQuery("example.com", dns.TypeA))
			}
			require.NoError(t, server.Stop())

			failures, reports := dnsLogLines(t, &logs)
			require.Len(t, failures, 5)
			for _, line := range failures {
				assert.Equal(t, tt.message, line.Message)
				assert.Equal(t, tt.level, line.Level)
			}
			require.Len(t, reports, 1, "Stop reports the open window")
			assert.Equal(t, tt.failure, reports[0].Failure)
			assert.Equal(t, tt.level, reports[0].Level)
			assert.Equal(t, queries-5, reports[0].Suppressed)
			_, _, queryErrors := server.Stats()
			assert.EqualValues(t, queries, queryErrors)
		})
	}
}

func TestDNSFailureLogReportsAfterTheFloodEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs logBuffer
		server := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.New(&logs), nil, failingProxy)
		require.NoError(t, server.SetMode(apiv1.DnsMode_DNS_MODE_PROXY))

		for range 1000 {
			queryServer(server, "example.com", dns.TypeA)
		}
		failures, reports := dnsLogLines(t, &logs)
		require.Len(t, failures, 5)
		require.Empty(t, reports)

		time.Sleep(dnsFailureLogWindow)
		synctest.Wait()
		_, reports = dnsLogLines(t, &logs)
		require.Len(t, reports, 1)
		assert.Equal(t, 995, reports[0].Suppressed)

		logs.Reset()
		for range 5 {
			queryServer(server, "example.com", dns.TypeA)
		}
		time.Sleep(2 * dnsFailureLogWindow)
		synctest.Wait()
		failures, reports = dnsLogLines(t, &logs)
		assert.Len(t, failures, 5, "a new window logs its first failures")
		assert.Empty(t, reports, "a window within the burst suppresses nothing")
	})
}

func TestDNSFailureLogAccountsForEveryConcurrentFailure(t *testing.T) {
	const clients, queries = 8, 2000
	synctest.Test(t, func(t *testing.T) {
		var logs logBuffer
		server := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.New(&logs), nil, failingProxy)
		require.NoError(t, server.SetMode(apiv1.DnsMode_DNS_MODE_PROXY))

		var wg sync.WaitGroup
		for range clients {
			wg.Go(func() {
				for range queries {
					queryServer(server, "example.com", dns.TypeA)
					time.Sleep(dnsFailureLogWindow / 500)
				}
			})
		}
		wg.Wait()
		time.Sleep(dnsFailureLogWindow)
		synctest.Wait()

		failures, reports := dnsLogLines(t, &logs)
		logged := len(failures)
		assert.LessOrEqual(t, logged, 5*(len(reports)+1))
		for _, report := range reports {
			logged += report.Suppressed
		}
		assert.Equal(t, clients*queries, logged)
		_, _, queryErrors := server.Stats()
		assert.EqualValues(t, clients*queries, queryErrors)
	})
}

func TestDNSFailureLogFloodHidesNoOtherFailure(t *testing.T) {
	var logs logBuffer
	logger := zerolog.New(&logs)
	noisy := NewDNSServer("noisy", "127.0.0.1:1001", startRcodeUpstream(t, dns.RcodeServerFailure), logger, nil, nil)
	quiet := NewDNSServer("quiet", "127.0.0.1:1002", startRcodeUpstream(t, dns.RcodeRefused), logger, nil, nil)
	for range 50 {
		queryServer(noisy, "broken.example", dns.TypeA)
	}

	logs.Reset()
	queryServer(quiet, "example.com", dns.TypeA)
	failures, _ := dnsLogLines(t, &logs)
	require.Len(t, failures, 1, "another attachment keeps its own allowance")
	assert.Equal(t, "127.0.0.1:1002", failures[0].Addr)
	assert.Contains(t, failures[0].Error, "REFUSED")

	logs.Reset()
	require.NoError(t, noisy.ReplaceRules(apiv1.DnsMode_DNS_MODE_DISABLED, nil, nil, []string{"127.0.0.1:1"}))
	queryServer(noisy, "example.com", dns.TypeA)
	failures, _ = dnsLogLines(t, &logs)
	require.Len(t, failures, 1, "a dead upstream shows through a SERVFAIL flood")
	assert.Contains(t, failures[0].Error, "connection refused")
}

func TestDNSFailureLogKeepsEveryLineAtDebug(t *testing.T) {
	var logs logBuffer
	server := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.New(&logs).Level(zerolog.DebugLevel), nil, failingProxy)
	require.NoError(t, server.SetMode(apiv1.DnsMode_DNS_MODE_PROXY))
	for range 20 {
		queryServer(server, "example.com", dns.TypeA)
	}
	assert.Equal(t, 20, strings.Count(logs.String(), "control plane query failed"))
	assert.Equal(t, 15, strings.Count(logs.String(), `"level":"debug"`))
}

func TestDNSFailureLogReportsTheLastSuppressedError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs logBuffer
		reason := errors.New("old reason")
		server := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.New(&logs), nil,
			func(context.Context, string, string) (DnsProxyDecision, error) { return DnsProxyDecision{}, reason })
		require.NoError(t, server.SetMode(apiv1.DnsMode_DNS_MODE_PROXY))
		for range 10 {
			queryServer(server, "example.com", dns.TypeA)
		}
		reason = errors.New("new reason")
		queryServer(server, "example.com", dns.TypeA)
		time.Sleep(dnsFailureLogWindow)
		synctest.Wait()

		failures, reports := dnsLogLines(t, &logs)
		require.Len(t, failures, 5)
		for _, line := range failures {
			assert.Equal(t, "old reason", line.Error)
		}
		require.Len(t, reports, 1)
		assert.Equal(t, "new reason", reports[0].LastError)
	})
}

func TestDNSFailureLogKeepsItsLimitAfterEarlyReports(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs logBuffer
		server := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.New(&logs), nil, failingProxy)
		require.NoError(t, server.SetMode(apiv1.DnsMode_DNS_MODE_PROXY))
		for range 10 { // as Stop does
			queryServer(server, "example.com", dns.TypeA)
			server.failures.reportAll()
			time.Sleep(time.Second)
		}
		logs.Reset()
		for range 1000 {
			queryServer(server, "example.com", dns.TypeA)
			time.Sleep(dnsFailureLogWindow / 100)
		}
		time.Sleep(dnsFailureLogWindow)
		synctest.Wait()
		_, reports := dnsLogLines(t, &logs)
		assert.InDelta(t, 10, len(reports), 1, "each window reports once")
	})
}

// An ambiguous rollback on an attachment that is already degraded has one
// line. Ordinary admission failures before it must leave that line visible.
func TestDNSFailureLogAlwaysShowsAnAmbiguousRollback(t *testing.T) {
	server, _, id, ff, dnsServer := newTestServerWithAttachment(t)
	var logs logBuffer
	logger := zerolog.New(&logs).Level(zerolog.InfoLevel)
	server.logger, dnsServer.logger, dnsServer.failures.logger = logger, logger, logger
	require.NoError(t, server.ReplaceDNSRules(id, apiv1.DnsMode_DNS_MODE_ALLOWLIST,
		[]*apiv1.DomainEntry{{Domain: "example.com"}}, nil, []string{startTestUpstream(t)}))
	cidr := mustCIDR(t, "192.0.2.0/24")
	require.NoError(t, server.AllowCIDR(id, cidr, 0))
	ff.removeAllowErr = syscall.EIO
	require.Error(t, server.RemoveAllowedCIDR(id, cidr))
	require.NotEmpty(t, server.attachments[id].info.PolicyDegradedReason)

	ff.dnsAddErr = syscall.EIO
	for range dnsFailureLogBurst {
		queryServer(dnsServer, "example.com", dns.TypeA)
	}
	logs.Reset()
	ff.dnsAddErr = errors.Join(syscall.EIO, filter.ErrDNSAllowRollback)
	for range 20 {
		assert.Equal(t, dns.RcodeServerFailure, queryServer(dnsServer, "example.com", dns.TypeA).Rcode)
	}
	require.True(t, server.attachments[id].mutationsClosed)
	failures, _ := dnsLogLines(t, &logs)
	require.Len(t, failures, 1, "closed admission allows one rollback")
	assert.Equal(t, "warn", failures[0].Level)
	assert.Contains(t, failures[0].Error, filter.ErrDNSAllowRollback.Error())
}
