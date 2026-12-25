package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

type dnsLogLine struct {
	Level      string
	Addr       string
	Message    string
	Error      string
	Failure    string
	Suppressed int
}

func dnsLogLines(t *testing.T, logs *bytes.Buffer) (failures, reports []dnsLogLine) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(logs.Bytes()))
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
			var logs bytes.Buffer
			sink := &recordingSink{err: errors.New("injected admission failure")}
			server := NewDNSServer("att-1", "127.0.0.1:0", tt.upstream, zerolog.New(zerolog.SyncWriter(&logs)), sink, tt.proxy)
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
		var logs bytes.Buffer
		server := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.New(zerolog.SyncWriter(&logs)), nil, failingProxy)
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
		var logs bytes.Buffer
		server := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.New(zerolog.SyncWriter(&logs)), nil, failingProxy)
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
	var logs bytes.Buffer
	logger := zerolog.New(zerolog.SyncWriter(&logs))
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
	var logs bytes.Buffer
	server := NewDNSServer("att-1", "127.0.0.1:0", "127.0.0.1:1", zerolog.New(&logs).Level(zerolog.DebugLevel), nil, failingProxy)
	require.NoError(t, server.SetMode(apiv1.DnsMode_DNS_MODE_PROXY))
	for range 20 {
		queryServer(server, "example.com", dns.TypeA)
	}
	assert.Equal(t, 20, bytes.Count(logs.Bytes(), []byte("control plane query failed")))
	assert.Equal(t, 15, bytes.Count(logs.Bytes(), []byte(`"level":"debug"`)))
}
