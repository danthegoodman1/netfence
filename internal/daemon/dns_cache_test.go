package daemon

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

const (
	cacheAllowlist = apiv1.DnsMode_DNS_MODE_ALLOWLIST
	cacheDisabled  = apiv1.DnsMode_DNS_MODE_DISABLED
	cacheProxy     = apiv1.DnsMode_DNS_MODE_PROXY
)

// cacheFixture is a real attachment and sink in front of a counting upstream.
// clock drives both the answer cache and exact-tier deadlines.
type cacheFixture struct {
	t        *testing.T
	server   *Server
	dns      *DNSServer
	filter   *fakeFilter
	upstream string
	queries  *atomic.Uint64
	ids      sync.Map // query IDs the upstream received
	clock    time.Time
}

func newCacheFixture(t *testing.T, answer func(resp, req *dns.Msg)) *cacheFixture {
	t.Helper()
	f := &cacheFixture{t: t, clock: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	f.upstream, f.queries = startLookupUpstream(t, func(w dns.ResponseWriter, req *dns.Msg) {
		f.ids.Store(req.Id, true)
		resp := new(dns.Msg)
		resp.SetReply(req)
		if opt := req.IsEdns0(); opt != nil {
			resp.SetEdns0(1232, opt.Do())
		}
		answer(resp, req)
		_ = w.WriteMsg(resp)
	})
	f.server, _, _, f.filter, f.dns = newTestServerWithAttachment(t)
	f.server.now = func() time.Time { return f.clock }
	f.setRules(cacheAllowlist, f.upstream)
	return f
}

func addressRR(name, ip string, ttl uint32) dns.RR {
	return &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP(ip).To4()}
}

func soaRR(ttl, minimum uint32) dns.RR {
	return &dns.SOA{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
		Ns: "ns.example.com.", Mbox: "root.example.com.", Serial: 1, Refresh: 1, Retry: 1, Expire: 1, Minttl: minimum}
}

func answerWith(ip string, ttl uint32) func(resp, req *dns.Msg) {
	return func(resp, req *dns.Msg) {
		resp.Answer = append(resp.Answer, addressRR(req.Question[0].Name, ip, ttl))
	}
}

func (f *cacheFixture) setRules(mode apiv1.DnsMode, upstream string) {
	f.t.Helper()
	require.NoError(f.t, f.dns.ReplaceRules(mode, []*apiv1.DomainEntry{{Domain: "example.com", IncludeSubdomains: true}}, nil, []string{upstream}))
}

func (f *cacheFixture) ask(req *dns.Msg) *dns.Msg {
	f.t.Helper()
	writer := &captureDNSWriter{}
	f.dns.handleDNS(writer, req)
	require.NotNil(f.t, writer.msg)
	require.Equal(f.t, req.Id, writer.msg.Id)
	return writer.msg
}

func (f *cacheFixture) lookup(name string, qtype uint16) *dns.Msg {
	f.t.Helper()
	return f.ask(dnsQuery(name, qtype))
}

func (f *cacheFixture) requireUpstreamQueries(want uint64, msg ...any) {
	f.t.Helper()
	require.Equal(f.t, want, f.queries.Load(), msg...)
}

func (f *cacheFixture) exactKeys() []string {
	keys, _ := f.filter.dnsSnapshot()
	return keys
}

// expireExactKeys empties the exact tier while cached answers stay valid.
func (f *cacheFixture) expireExactKeys() {
	f.t.Helper()
	done, err := f.dns.sink.BeginAdmission()
	require.NoError(f.t, err)
	defer done()
	require.NoError(f.t, f.dns.sink.Expire(f.clock.Add(24*time.Hour)))
	require.Empty(f.t, f.exactKeys())
}

func (f *cacheFixture) exactDeadline(ip string) time.Time {
	f.t.Helper()
	addr, err := canonicalDNSAddr(net.ParseIP(ip))
	require.NoError(f.t, err)
	entry, ok := f.dns.sink.(*dnsFilterSink).manager.entries[addr]
	require.True(f.t, ok)
	return entry.owners.inlineDeadline
}

func TestDNSCacheAnswersRepeatedQueryWithoutUpstream(t *testing.T) {
	f := newCacheFixture(t, answerWith("203.0.113.10", 60))
	for range 6 {
		require.Equal(t, "203.0.113.10", f.lookup("www.example.com", dns.TypeA).Answer[0].(*dns.A).A.String())
	}
	f.requireUpstreamQueries(1)
	allowed, blocked, queryErrors := f.dns.Stats()
	require.Equal(t, []uint64{6, 0, 0}, []uint64{allowed, blocked, queryErrors})
}

func TestDNSCacheHitReadmitsMissingAddressBeforeReply(t *testing.T) {
	f := newCacheFixture(t, answerWith("203.0.113.10", 3600))
	f.lookup("www.example.com", dns.TypeA)
	f.expireExactKeys()

	release := make(chan struct{})
	writer := &blockingDNSWriter{entered: make(chan struct{}), release: release}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		f.dns.handleDNS(writer, dnsQuery("www.example.com", dns.TypeA))
	}()
	<-writer.entered
	require.Equal(t, []string{"203.0.113.10"}, f.exactKeys())
	close(release)
	<-finished
	f.requireUpstreamQueries(1)
}

func TestDNSCacheHitFailsClosedWhenAdmissionFails(t *testing.T) {
	f := newCacheFixture(t, answerWith("203.0.113.10", 3600))
	f.lookup("www.example.com", dns.TypeA)
	f.expireExactKeys()
	f.filter.mu.Lock()
	f.filter.dnsAddErr = net.ErrClosed
	f.filter.mu.Unlock()
	resp := f.lookup("www.example.com", dns.TypeA)
	require.Equal(t, dns.RcodeServerFailure, resp.Rcode)
	require.Empty(t, resp.Answer)
	f.requireUpstreamQueries(1)
}

// Revoking a name forgets its answer, so allowing the name again opens what its
// record says then. Names that stay allowed keep their answers.
func TestDNSCacheForgetsRevokedNames(t *testing.T) {
	const name = "www.example.com"
	rules := func(f *cacheFixture, mode apiv1.DnsMode, allow, deny string) {
		require.NoError(t, f.dns.ReplaceRules(mode, []*apiv1.DomainEntry{{Domain: allow, IncludeSubdomains: true}},
			[]*apiv1.DomainEntry{{Domain: deny}}, []string{f.upstream}))
	}
	allowAll := func(f *cacheFixture) { f.setRules(cacheAllowlist, f.upstream) }
	denylist := apiv1.DnsMode_DNS_MODE_DENYLIST
	for _, tc := range []struct {
		name                   string
		start, revoke, restore func(f *cacheFixture)
		rcode                  int // while revoked
		keepsOthers            bool
	}{
		{"deny rule", allowAll, func(f *cacheFixture) { require.NoError(t, f.dns.DenyDomain(name, false)) },
			func(f *cacheFixture) { require.NoError(t, f.dns.RemoveDomain(name)) }, dns.RcodeRefused, true},
		{"deny rule after the address expired", allowAll, func(f *cacheFixture) {
			f.expireExactKeys()
			require.NoError(t, f.dns.DenyDomain(name, false))
		}, func(f *cacheFixture) { require.NoError(t, f.dns.RemoveDomain(name)) }, dns.RcodeRefused, true},
		{"narrowed allow rule", allowAll, func(f *cacheFixture) {
			require.NoError(t, f.dns.AllowDomain("other.example.com", false))
			require.NoError(t, f.dns.AllowDomain("example.com", false))
		}, allowAll, dns.RcodeRefused, true},
		{"bulk update", allowAll, func(f *cacheFixture) { rules(f, cacheAllowlist, "example.com", name) }, allowAll, dns.RcodeRefused, true},
		{"denylist", func(f *cacheFixture) { rules(f, denylist, "example.com", "denied.test") },
			func(f *cacheFixture) { rules(f, denylist, "example.com", name) },
			func(f *cacheFixture) { rules(f, denylist, "example.com", "denied.test") }, dns.RcodeRefused, true},
		{"mode change", allowAll, func(f *cacheFixture) { require.NoError(t, f.dns.SetMode(cacheDisabled)) },
			func(f *cacheFixture) { require.NoError(t, f.dns.SetMode(cacheAllowlist)) }, dns.RcodeSuccess, false},
		{"restore hold", allowAll, func(f *cacheFixture) { f.dns.setModeForRestore(cacheProxy) }, allowAll, dns.RcodeRefused, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var address atomic.Value
			address.Store("203.0.113.66")
			f := newCacheFixture(t, func(resp, req *dns.Msg) { answerWith(address.Load().(string), 86400)(resp, req) })
			f.dns.proxyFunc = func(context.Context, string, string) (DnsProxyDecision, error) { return DnsProxyDecision{}, nil }
			tc.start(f)
			f.lookup(name, dns.TypeA)
			f.lookup("other.example.com", dns.TypeA)
			f.requireUpstreamQueries(2)

			tc.revoke(f)
			require.Equal(t, tc.rcode, f.lookup(name, dns.TypeA).Rcode)
			address.Store("203.0.113.7")
			tc.restore(f)
			require.Equal(t, "203.0.113.7", f.lookup(name, dns.TypeA).Answer[0].(*dns.A).A.String())
			before := f.queries.Load()
			f.lookup("other.example.com", dns.TypeA)
			require.Equal(t, tc.keepsOthers, f.queries.Load() == before)
		})
	}
}

func TestDNSCacheStoresOnlyAdmittedAnswers(t *testing.T) {
	var addresses atomic.Int64
	addresses.Store(5)
	f := newCacheFixture(t, func(resp, req *dns.Msg) {
		for i := range addresses.Load() {
			answerWith(fmt.Sprintf("203.0.113.%d", i+1), 3600)(resp, req)
		}
	})
	limit := func(perResponse uint32) {
		prepared, err := f.dns.prepareConfig(&apiv1.DnsConfig{Mode: cacheAllowlist, UpstreamServers: []string{f.upstream},
			AllowDomains: []*apiv1.DomainEntry{{Domain: "example.com", IncludeSubdomains: true}}, MaxIpsPerResponse: perResponse})
		require.NoError(t, err)
		require.NoError(t, f.dns.applyPreparedRules(prepared))
	}
	rcode := func() int { return f.lookup("www.example.com", dns.TypeA).Rcode }
	limit(4)
	require.Equal(t, dns.RcodeServerFailure, rcode())
	addresses.Store(2)
	require.Equal(t, dns.RcodeSuccess, rcode(), "a retry after a rejected answer must reach the upstream")
	f.requireUpstreamQueries(2)

	limit(1)
	require.Equal(t, dns.RcodeServerFailure, rcode())
	f.requireUpstreamQueries(2)
	addresses.Store(1)
	require.Equal(t, dns.RcodeSuccess, rcode(), "a rejected cached answer must leave the cache")
	f.requireUpstreamQueries(3)
}

// A rule change between the policy snapshot and the reply suppresses a hit.
func TestDNSCacheHitRevalidatesGeneration(t *testing.T) {
	f := newCacheFixture(t, answerWith("203.0.113.10", 3600))
	f.lookup("www.example.com", dns.TypeA)
	req := dnsQuery("www.example.com", dns.TypeA)
	snapshot, shouldResolve, err := f.dns.snapshotQuery(req.Question[0].Name)
	require.NoError(t, err)
	require.True(t, shouldResolve)
	resp, err := resolveUpstream(t.Context(), req, &snapshot)
	require.NoError(t, err)
	require.Len(t, resp.Answer, 1)
	require.NoError(t, f.dns.RemoveDomain("example.com"))
	writer := &captureDNSWriter{}
	f.dns.admitAndWrite(writer, req, resp, snapshot, dnsOutcomeAllowed)
	require.Equal(t, dns.RcodeServerFailure, writer.msg.Rcode)
	require.Empty(t, writer.msg.Answer)
	require.Empty(t, f.exactKeys())
	f.requireUpstreamQueries(1)
}

func TestDNSCacheDecrementsTTLAndExpires(t *testing.T) {
	f := newCacheFixture(t, answerWith("203.0.113.10", 30))
	ttl := func() uint32 { return f.lookup("www.example.com", dns.TypeA).Answer[0].Header().Ttl }
	require.EqualValues(t, 30, ttl())
	f.clock = f.clock.Add(20 * time.Second)
	require.EqualValues(t, 10, ttl())
	f.clock = f.clock.Add(9500 * time.Millisecond)
	require.EqualValues(t, 0, ttl(), "a partial second counts as elapsed")
	f.requireUpstreamQueries(1)
	f.clock = f.clock.Add(500 * time.Millisecond)
	require.EqualValues(t, 30, ttl())
	f.requireUpstreamQueries(2, "min_filter_ttl must not extend a 30s answer")
}

func TestDNSCacheBoundsLongTTLs(t *testing.T) {
	f := newCacheFixture(t, answerWith("203.0.113.10", 86400))
	f.lookup("www.example.com", dns.TypeA)
	f.clock = f.clock.Add(time.Hour - time.Second)
	require.EqualValues(t, 86400-3599, f.lookup("www.example.com", dns.TypeA).Answer[0].Header().Ttl)
	f.requireUpstreamQueries(1)
	f.clock = f.clock.Add(time.Second)
	f.lookup("www.example.com", dns.TypeA)
	f.requireUpstreamQueries(2)
}

// A withdrawn address stays open for at most its TTL plus min_filter_ttl after
// the upstream last returned it. A caching recursive upstream, which hands out
// the remaining TTL, sets the same bound without this cache.
func TestDNSCacheBoundsWithdrawnAddresses(t *testing.T) {
	const withdrawn, replacement = "203.0.113.66", "203.0.113.7"
	for _, tc := range []struct {
		ttl                     uint32
		floor, cached, uncached time.Duration
	}{
		{5, time.Minute, 64 * time.Second, time.Minute},
		{60, time.Minute, 119 * time.Second, time.Minute},
		{300, time.Minute, 359 * time.Second, 5 * time.Minute},
		{60, 10 * time.Minute, 659 * time.Second, 10 * time.Minute},
		{3600, time.Second, time.Hour, time.Hour},
	} {
		// open polls every second and returns how long the withdrawn address
		// stays open after the upstream's only answer that carried it.
		open := func(caching, recursive bool) time.Duration {
			var ttl atomic.Uint32
			ttl.Store(tc.ttl)
			address := atomic.Value{}
			address.Store(withdrawn)
			f := newCacheFixture(t, func(resp, req *dns.Msg) { answerWith(address.Load().(string), ttl.Load())(resp, req) })
			f.dns.sink.(*dnsFilterSink).manager.minTTL = tc.floor
			if !caching {
				f.dns.answers = nil
			}
			start := f.clock
			f.lookup("www.example.com", dns.TypeA)
			if !recursive {
				address.Store(replacement)
			}
			for age := uint32(1); age < tc.ttl; age++ {
				f.clock = start.Add(time.Duration(age) * time.Second)
				ttl.Store(tc.ttl - age)
				f.lookup("www.example.com", dns.TypeA)
			}
			address.Store(replacement)
			ttl.Store(tc.ttl)
			f.clock = start.Add(time.Duration(tc.ttl) * time.Second)
			require.Equal(t, replacement, f.lookup("www.example.com", dns.TypeA).Answer[0].(*dns.A).A.String())
			return f.exactDeadline(withdrawn).Sub(start)
		}
		bound := time.Duration(tc.ttl)*time.Second + tc.floor
		require.Equal(t, tc.cached, open(true, false), "ttl %d floor %s", tc.ttl, tc.floor)
		require.LessOrEqual(t, tc.cached, bound)
		require.Equal(t, tc.cached, open(false, true), "a caching recursive upstream sets the same deadline")
		require.Equal(t, tc.uncached, open(false, false), "an authoritative upstream without the cache")
	}
}

func TestDNSCacheNegativeAnswers(t *testing.T) {
	for _, tc := range []struct {
		name            string
		rcode           int
		soaTTL, minimum uint32
		lifetime        time.Duration
	}{
		{"NXDOMAIN uses MINIMUM", dns.RcodeNameError, 900, 30, 30 * time.Second},
		{"NODATA uses SOA TTL", dns.RcodeSuccess, 20, 900, 20 * time.Second},
		{"long lifetimes are bounded", dns.RcodeNameError, 86400, 86400, 5 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCacheFixture(t, func(resp, _ *dns.Msg) {
				resp.Rcode = tc.rcode
				resp.Ns = append(resp.Ns, soaRR(tc.soaTTL, tc.minimum))
			})
			f.lookup("gone.example.com", dns.TypeA)
			f.clock = f.clock.Add(tc.lifetime - time.Second)
			resp := f.lookup("gone.example.com", dns.TypeA)
			require.Equal(t, tc.rcode, resp.Rcode)
			require.Equal(t, min(tc.soaTTL, tc.minimum)-uint32(tc.lifetime/time.Second)+1, resp.Ns[0].Header().Ttl)
			f.requireUpstreamQueries(1)
			f.clock = f.clock.Add(time.Second)
			f.lookup("gone.example.com", dns.TypeA)
			f.requireUpstreamQueries(2)
		})
	}
}

func TestDNSCacheRejectsUnsafeAnswers(t *testing.T) {
	for name, answer := range map[string]func(resp, req *dns.Msg){
		"zero TTL": answerWith("203.0.113.10", 0),
		"zero TTL in another section": func(resp, req *dns.Msg) {
			answerWith("203.0.113.10", 60)(resp, req)
			resp.Extra = append(resp.Extra, addressRR("ns.example.com.", "203.0.113.11", 0))
		},
		"NXDOMAIN without SOA": func(resp, _ *dns.Msg) { resp.Rcode = dns.RcodeNameError },
		"NODATA without SOA":   func(*dns.Msg, *dns.Msg) {},
		"NXDOMAIN with zero MINIMUM": func(resp, _ *dns.Msg) {
			resp.Rcode = dns.RcodeNameError
			resp.Ns = append(resp.Ns, soaRR(60, 0))
		},
		"SERVFAIL": func(resp, _ *dns.Msg) { resp.Rcode = dns.RcodeServerFailure },
		"REFUSED":  func(resp, _ *dns.Msg) { resp.Rcode = dns.RcodeRefused },
		"NOTIMP": func(resp, _ *dns.Msg) {
			resp.Rcode = dns.RcodeNotImplemented
			resp.Ns = append(resp.Ns, soaRR(60, 60))
		},
		"oversized": func(resp, req *dns.Msg) {
			answerWith("203.0.113.10", 60)(resp, req)
			for range 25 {
				resp.Extra = append(resp.Extra, textRR(req.Question[0].Name, 200))
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCacheFixture(t, answer)
			for range 2 {
				req := dnsQuery("www.example.com", dns.TypeA)
				req.SetEdns0(16384, false)
				f.ask(req)
			}
			f.requireUpstreamQueries(2)
			require.Empty(t, f.dns.answers.answers)
		})
	}
}

func TestDNSCacheRejectsAnswersToAnotherQuestion(t *testing.T) {
	req := dnsQuery("www.example.com", dns.TypeA)
	for name, tc := range map[string]struct {
		change func(*dns.Msg)
		want   time.Duration
	}{
		"same question":  {func(*dns.Msg) {}, time.Minute},
		"another case":   {func(resp *dns.Msg) { resp.Question[0].Name = "WWW.example.com." }, time.Minute},
		"another name":   {func(resp *dns.Msg) { resp.Question[0].Name = "other.example.com." }, 0},
		"another type":   {func(resp *dns.Msg) { resp.Question[0].Qtype = dns.TypeAAAA }, 0},
		"another class":  {func(resp *dns.Msg) { resp.Question[0].Qclass = dns.ClassCHAOS }, 0},
		"no question":    {func(resp *dns.Msg) { resp.Question = nil }, 0},
		"not a response": {func(resp *dns.Msg) { resp.Response = false }, 0},
		"truncated":      {func(resp *dns.Msg) { resp.Truncated = true }, 0},
	} {
		resp := new(dns.Msg)
		resp.SetReply(req)
		answerWith("203.0.113.10", 60)(resp, req)
		tc.change(resp)
		_, lifetime := dnsAnswerLifetime(req.Question[0], resp)
		require.Equal(t, tc.want, lifetime, name)
	}
}

func textRR(name string, size int) dns.RR {
	return &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{strings.Repeat("x", size)}}
}

func TestDNSCacheStripsAddressHintsOnHit(t *testing.T) {
	f := newCacheFixture(t, func(resp, req *dns.Msg) {
		resp.Answer = append(resp.Answer, &dns.HTTPS{SVCB: dns.SVCB{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60}, Priority: 1, Target: ".",
			Value: []dns.SVCBKeyValue{&dns.SVCBAlpn{Alpn: []string{"h2"}}, &dns.SVCBIPv4Hint{Hint: []net.IP{net.IPv4(203, 0, 113, 99).To4()}}}}})
	})
	for range 2 {
		values := f.lookup("www.example.com", dns.TypeHTTPS).Answer[0].(*dns.HTTPS).Value
		require.Len(t, values, 1)
		require.Equal(t, dns.SVCB_ALPN, values[0].Key())
	}
	f.requireUpstreamQueries(1)
}

func TestDNSCacheBypassesUnusualQueries(t *testing.T) {
	f := newCacheFixture(t, answerWith("203.0.113.10", 60))
	edns := func(req *dns.Msg, options ...dns.EDNS0) *dns.OPT {
		req.SetEdns0(1232, false)
		opt := req.IsEdns0()
		opt.Option = append(opt.Option, options...)
		return opt
	}
	for name, change := range map[string]func(*dns.Msg){
		"client subnet": func(req *dns.Msg) {
			edns(req, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0).To4()})
		},
		"cookie":             func(req *dns.Msg) { edns(req, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0011223344556677"}) },
		"unknown option":     func(req *dns.Msg) { edns(req, &dns.EDNS0_LOCAL{Code: 65001, Data: []byte{1}}) },
		"unknown EDNS flag":  func(req *dns.Msg) { edns(req).SetZ(1) },
		"EDNS version":       func(req *dns.Msg) { edns(req).SetVersion(1) },
		"non-recursive":      func(req *dns.Msg) { req.RecursionDesired = false },
		"another opcode":     func(req *dns.Msg) { req.Opcode = dns.OpcodeNotify },
		"another class":      func(req *dns.Msg) { req.Question[0].Qclass = dns.ClassCHAOS },
		"ANY":                func(req *dns.Msg) { req.Question[0].Qtype = dns.TypeANY },
		"additional records": func(req *dns.Msg) { req.Extra = append(req.Extra, addressRR("x.", "192.0.2.1", 1)) },
	} {
		req := dnsQuery("www.example.com", dns.TypeA)
		snapshot, _, err := f.dns.snapshotQuery(req.Question[0].Name)
		require.NoError(t, err)
		_, cacheable := newDNSAnswerKey(req, snapshot)
		require.True(t, cacheable)
		change(req)
		_, cacheable = newDNSAnswerKey(req, snapshot)
		require.False(t, cacheable, name)
	}

	f.lookup("www.example.com", dns.TypeA)
	f.setRules(cacheDisabled, f.upstream)
	f.lookup("www.example.com", dns.TypeA)
	f.lookup("www.example.com", dns.TypeA)
	f.requireUpstreamQueries(3, "DISABLED mode passes every query through")
}

func TestDNSCacheSeparatesAnswerChangingFlags(t *testing.T) {
	f := newCacheFixture(t, func(resp, req *dns.Msg) {
		resp.AuthenticatedData = req.AuthenticatedData
		resp.Ns = append(resp.Ns, soaRR(60, 60))
	})
	variants := []func(*dns.Msg){
		func(*dns.Msg) {},
		func(req *dns.Msg) { req.CheckingDisabled = true },
		func(req *dns.Msg) { req.AuthenticatedData = true },
		func(req *dns.Msg) { req.SetEdns0(1232, false) },
		func(req *dns.Msg) { req.SetEdns0(1232, true) },
		func(req *dns.Msg) { req.Question[0].Qtype = dns.TypeAAAA },
	}
	for range 2 {
		for _, change := range variants {
			req := dnsQuery("www.example.com", dns.TypeA)
			change(req)
			resp := f.ask(req)
			require.Equal(t, req.Question, resp.Question)
			require.Equal(t, req.CheckingDisabled, resp.CheckingDisabled)
			require.Equal(t, req.AuthenticatedData, resp.AuthenticatedData)
			opt, wantOpt := resp.IsEdns0(), req.IsEdns0()
			require.Equal(t, wantOpt == nil, opt == nil)
			require.True(t, wantOpt == nil || wantOpt.Do() == opt.Do())
		}
	}
	f.requireUpstreamQueries(uint64(len(variants)))
}

func TestDNSCacheKeepsQuestionCase(t *testing.T) {
	f := newCacheFixture(t, func(resp, req *dns.Msg) {
		resp.Answer = append(resp.Answer,
			&dns.CNAME{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "edge.example.net."},
			addressRR("edge.example.net.", "203.0.113.10", 60))
	})
	for _, name := range []string{"WwW.ExAmPlE.cOm.", "www.example.com.", "WWW.example.COM."} {
		resp := f.lookup(name, dns.TypeA)
		require.Equal(t, name, resp.Question[0].Name)
		require.Equal(t, name, resp.Answer[0].Header().Name)
		require.Equal(t, "edge.example.net.", resp.Answer[1].Header().Name)
	}
	f.requireUpstreamQueries(1)
}

func TestDNSUpstreamQueryIDIsIndependentOfWorkload(t *testing.T) {
	f := newCacheFixture(t, answerWith("203.0.113.10", 60))
	for i := range 40 {
		req := dnsQuery(fmt.Sprintf("host%d.example.com", i), dns.TypeA)
		req.Id, req.RecursionDesired = 7, i%2 == 0
		f.ask(req)
	}
	distinct := 0
	f.ids.Range(func(any, any) bool { distinct++; return true })
	require.Greater(t, distinct, 30)
}

// The control plane owns PROXY policy, so PROXY neither reads nor fills the
// cache, and entering or leaving the mode empties it.
func TestDNSCacheIsUnusedInProxyMode(t *testing.T) {
	f := newCacheFixture(t, answerWith("203.0.113.10", 3600))
	decisions := 0
	f.dns.proxyFunc = func(context.Context, string, string) (DnsProxyDecision, error) {
		decisions++
		return DnsProxyDecision{Allow: true, AddToFilter: true}, nil
	}
	f.lookup("www.example.com", dns.TypeA)
	require.Len(t, f.dns.answers.answers, 1)
	f.setRules(cacheProxy, f.upstream)
	require.Empty(t, f.dns.answers.answers)
	for range 3 {
		require.Len(t, f.lookup("www.example.com", dns.TypeA).Answer, 1)
	}
	require.Equal(t, 3, decisions)
	f.requireUpstreamQueries(4)
	require.Empty(t, f.dns.answers.answers)
	f.setRules(cacheAllowlist, f.upstream)
	f.lookup("www.example.com", dns.TypeA)
	f.requireUpstreamQueries(5)
}

func TestDNSCacheClearsWhenUpstreamsChange(t *testing.T) {
	f := newCacheFixture(t, answerWith("203.0.113.10", 60))
	other := newCacheFixture(t, answerWith("198.51.100.1", 60))
	f.lookup("www.example.com", dns.TypeA)
	req := dnsQuery("late.example.com", dns.TypeA)
	inFlight, _, err := f.dns.snapshotQuery(req.Question[0].Name)
	require.NoError(t, err)

	f.setRules(cacheAllowlist, other.upstream)
	resp, err := resolveUpstream(t.Context(), req, &inFlight)
	require.NoError(t, err)
	writer := &captureDNSWriter{}
	f.dns.admitAndWrite(writer, req, resp, inFlight, dnsOutcomeAllowed)
	require.Equal(t, dns.RcodeServerFailure, writer.msg.Rcode)
	for _, name := range []string{"www.example.com", "late.example.com"} {
		require.Equal(t, "198.51.100.1", f.lookup(name, dns.TypeA).Answer[0].(*dns.A).A.String())
	}
	f.requireUpstreamQueries(2)
	other.requireUpstreamQueries(2)
}

func TestDNSCacheIsPrivateToEachAttachment(t *testing.T) {
	f, other := newCacheFixture(t, answerWith("203.0.113.10", 60)), newCacheFixture(t, answerWith("203.0.113.10", 60))
	other.setRules(cacheAllowlist, f.upstream)
	f.lookup("www.example.com", dns.TypeA)
	other.lookup("www.example.com", dns.TypeA)
	f.requireUpstreamQueries(2)
}

func TestDNSCacheRotatesAddresses(t *testing.T) {
	addresses := []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"}
	f := newCacheFixture(t, func(resp, req *dns.Msg) {
		resp.Answer = append(resp.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "pool.example.net."})
		for _, address := range addresses {
			resp.Answer = append(resp.Answer, addressRR("pool.example.net.", address, 60))
		}
	})
	first := map[string]int{}
	for range 6 {
		resp := f.lookup("www.example.com", dns.TypeA)
		require.Equal(t, dns.TypeCNAME, resp.Answer[0].Header().Rrtype)
		var got []string
		for _, rr := range resp.Answer[1:] {
			got = append(got, rr.(*dns.A).A.String())
		}
		first[got[0]]++
		slices.Sort(got)
		require.Equal(t, addresses, got)
	}
	require.Equal(t, map[string]int{addresses[0]: 2, addresses[1]: 2, addresses[2]: 2}, first)
	f.requireUpstreamQueries(1)
}

func storeAnswer(cache *dnsAnswerCache, key dnsAnswerKey, req, resp *dns.Msg) {
	dnsAnswerLookup{cache: cache, key: key, fresh: newDNSCachedAnswer(key, req.Question[0], resp, cache.now())}.settle(true)
}

func TestDNSCacheStaysWithinItsBounds(t *testing.T) {
	fill := func(cache *dnsAnswerCache, i, records int) (dnsAnswerKey, *dns.Msg) {
		req := dnsQuery(fmt.Sprintf("host%05d.example.com", i), dns.TypeTXT)
		resp := new(dns.Msg)
		resp.SetReply(req)
		for range records {
			resp.Answer = append(resp.Answer, textRR(req.Question[0].Name, 200))
		}
		key := dnsAnswerKey{name: strings.TrimSuffix(req.Question[0].Name, "."), qtype: dns.TypeTXT}
		storeAnswer(cache, key, req, resp)
		return key, req
	}
	small := newDNSAnswerCache(4, time.Now)
	small.maxBytes = 1 << 20
	first, firstReq := fill(small, 0, 1)
	for i := 1; i <= 8; i++ {
		require.NotNil(t, small.get(first, firstReq), "the least recently used answer leaves first")
		fill(small, i, 1)
	}
	require.Len(t, small.answers, 4)

	large := newDNSAnswerCache(0, time.Now)
	for i := range 2 * dnsDefaultCachedAnswers {
		fill(large, i%(dnsDefaultCachedAnswers+100), 10)
	}
	require.LessOrEqual(t, large.bytes, dnsDefaultCachedAnswers*dnsCachedAnswerBudget)
	require.Equal(t, len(large.answers), large.recent.Len())
	total := 0
	for element := large.recent.Front(); element != nil; element = element.Next() {
		total += element.Value.(*dnsCachedAnswer).size()
	}
	require.Equal(t, total, large.bytes)
}

// Random names evict an answer on every lookup. The cache's real heap, map
// included, must stay within its budget however long that lasts.
func TestDNSCacheHeapStaysWithinBudgetUnderChurn(t *testing.T) {
	heap := func() int {
		runtime.GC()
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return int(stats.HeapAlloc)
	}
	for records, names := range map[int]int{3: 20_000, 200: 1_000} {
		before := heap()
		caches := make([]*dnsAnswerCache, 8)
		for i := range caches {
			caches[i] = newDNSAnswerCache(0, time.Now)
		}
		for i := range names {
			req := dnsQuery(fmt.Sprintf("%s.x%05d.example.com.", strings.Repeat("a", 63), i), dns.TypeA)
			resp := new(dns.Msg)
			resp.SetReply(req)
			for address := range records {
				answerWith(fmt.Sprintf("203.0.113.%d", address), 3600)(resp, req)
			}
			for _, cache := range caches {
				storeAnswer(cache, dnsAnswerKey{name: strings.Clone(req.Question[0].Name), qtype: dns.TypeA}, req, resp)
			}
		}
		require.LessOrEqual(t, (heap()-before)/len(caches), dnsDefaultCachedAnswers*dnsCachedAnswerBudget, "%d records", records)
		runtime.KeepAlive(caches)
	}
}

func TestDNSCacheCanBeDisabled(t *testing.T) {
	f := newCacheFixture(t, answerWith("203.0.113.10", 60))
	f.server.cfg.DNS.MaxCachedAnswers = -1
	f.dns = NewDNSServer("att-1", "127.0.0.1:0", f.upstream, zerolog.Nop(), f.dns.sink, nil)
	f.server.attachments["att-1"].dns = f.dns
	f.setRules(cacheAllowlist, f.upstream)
	f.lookup("www.example.com", dns.TypeA)
	f.lookup("www.example.com", dns.TypeA)
	f.requireUpstreamQueries(2)
}

func TestDNSCacheRacesPolicyChangesSafely(t *testing.T) {
	f := newCacheFixture(t, answerWith("203.0.113.10", 60))
	var wg sync.WaitGroup
	for worker := range 4 {
		wg.Go(func() {
			for i := range 200 {
				resp := queryServer(f.dns, fmt.Sprintf("host%d.example.com", (i+worker)%8), dns.TypeA)
				if resp.Rcode != dns.RcodeSuccess && len(resp.Answer) != 0 {
					t.Errorf("rcode %d returned %d addresses", resp.Rcode, len(resp.Answer))
				}
			}
		})
	}
	for i := range 100 {
		upstreams := []string{f.upstream}
		if i%4 == 0 {
			upstreams = append(upstreams, "127.0.0.1:1")
		}
		require.NoError(t, f.dns.ReplaceRules(cacheAllowlist, []*apiv1.DomainEntry{{Domain: "example.com", IncludeSubdomains: i%2 == 0}}, nil, upstreams))
	}
	wg.Wait()
}
