package daemon

import (
	"bytes"
	"container/list"
	"context"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

const (
	dnsDefaultCachedAnswers = 512
	// Each answer is charged its wire and name allocations and a fixed overhead
	// for the entry, map and list storage. A cache holds this many bytes per
	// configured answer, so large answers cannot grow it past its budget.
	dnsCachedAnswerBudget   = 512
	dnsCachedAnswerOverhead = 256
	dnsMaxCachedAnswerSize  = 4096

	dnsMaxPositiveLifetime = time.Hour
	dnsMaxNegativeLifetime = 5 * time.Minute

	dnsEDNSDOBit = 1 << 15
)

// dnsAnswerCache holds one attachment's upstream answers until their TTL
// expires. It decides only whether a query goes upstream: the caller takes the
// policy snapshot first and sends every answer, cached or fresh, through
// admitAndWrite, which stores a fresh answer once it is admitted. A nil cache is
// disabled.
type dnsAnswerCache struct {
	maxAnswers int
	maxBytes   int
	now        func() time.Time

	mu        sync.Mutex // leaf lock; acquired after DNSServer.mu
	bytes     int
	answers   map[dnsAnswerKey]*list.Element
	removed   int       // keys deleted since answers was allocated
	recent    list.List // of *dnsCachedAnswer, most recently used first
	mode      apiv1.DnsMode
	upstreams []string
}

// dnsAnswerLookup is one query's use of its attachment's cache.
type dnsAnswerLookup struct {
	cache *dnsAnswerCache
	key   dnsAnswerKey     // set when the cache may serve the query
	fresh *dnsCachedAnswer // upstream answer to store once admitted
}

// dnsAnswerKey is every part of a cacheable query that can change its answer.
type dnsAnswerKey struct {
	name              string
	qtype             uint16
	edns, dnssecOK    bool
	checkingDisabled  bool
	authenticatedData bool
}

type dnsCachedAnswer struct {
	key      dnsAnswerKey
	wire     []byte
	stored   time.Time
	lifetime time.Duration
	ttl      uint32
	hits     int
}

func (a *dnsCachedAnswer) size() int {
	// The name's allocation is rounded up by at most an eighth.
	return cap(a.wire) + len(a.key.name)*9/8 + dnsCachedAnswerOverhead
}

func newDNSAnswerCache(maxAnswers int, now func() time.Time) *dnsAnswerCache {
	if maxAnswers < 0 {
		return nil
	}
	maxAnswers = defaultPositive(maxAnswers, dnsDefaultCachedAnswers)
	return &dnsAnswerCache{
		maxAnswers: maxAnswers,
		maxBytes:   maxAnswers * dnsCachedAnswerBudget,
		now:        now,
		answers:    make(map[dnsAnswerKey]*list.Element),
	}
}

// dropRevokedAnswersLocked runs after every policy change, under the same lock.
// It drops the answers for each name the new policy blocks, so allowing the name
// again asks upstream again. A new mode or upstream list drops every answer.
func (s *DNSServer) dropRevokedAnswersLocked() {
	c := s.answers
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	all := c.mode != s.mode || !slices.Equal(c.upstreams, s.upstreams)
	c.mode, c.upstreams = s.mode, s.upstreams
	blocked := func(name string) bool {
		decision, err := s.queryDecisionLocked(name)
		return err != nil || decision.blocked
	}
	for element := c.recent.Front(); element != nil; {
		next := element.Next()
		if all || blocked(element.Value.(*dnsCachedAnswer).key.name) {
			c.removeLocked(element)
		}
		element = next
	}
}

// settle records whether the query's answer passed admission. An admitted fresh
// answer enters the cache; the caller has checked, under DNSServer.mu, that no
// policy change revoked the query. A rejected answer leaves the cache, so a
// retry asks upstream again.
func (l dnsAnswerLookup) settle(admitted bool) {
	c := l.cache
	if c == nil || l.key == (dnsAnswerKey{}) || (admitted && l.fresh == nil) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, exists := c.answers[l.key]; exists {
		c.removeLocked(old)
	}
	if !admitted {
		return
	}
	c.answers[l.key] = c.recent.PushFront(l.fresh)
	c.bytes += l.fresh.size()
	for len(c.answers) > c.maxAnswers || c.bytes > c.maxBytes {
		c.removeLocked(c.recent.Back())
	}
	// A Go map grows under steady insertion and deletion and never shrinks.
	// Rebuilding it keeps the cache within its byte budget.
	if c.removed > len(c.answers)/2 {
		answers := make(map[dnsAnswerKey]*list.Element, len(c.answers))
		maps.Copy(answers, c.answers)
		c.answers, c.removed = answers, 0
	}
}

// resolveUpstream answers req from the attachment's cache or its upstreams.
// admitAndWrite settles the snapshot's cache lookup.
func resolveUpstream(ctx context.Context, req *dns.Msg, snapshot *dnsQuerySnapshot) (*dns.Msg, error) {
	lookup := &snapshot.answers
	key, cacheable := newDNSAnswerKey(req, *snapshot)
	if cacheable {
		lookup.key = key
		if resp := lookup.cache.get(key, req); resp != nil {
			return resp, nil
		}
	}
	// The workload picks req.Id. A random upstream ID keeps it from telling an
	// off-path spoofer which ID to forge.
	query := *req
	query.Id = dns.Id()
	resp, err := exchangeUpstreams(ctx, &query, snapshot.upstreams)
	if err != nil {
		return nil, err
	}
	resp.Id = req.Id
	if cacheable {
		lookup.fresh = newDNSCachedAnswer(key, req.Question[0], resp, lookup.cache.now())
	}
	return resp, nil
}

// newDNSAnswerKey reports whether req is an ordinary recursive lookup whose
// answer depends only on the key. Everything else goes upstream: DISABLED mode,
// PROXY mode, whose policy lives in the control plane, EDNS options such as
// client subnet and cookies, unknown EDNS flags, zone transfers and ANY.
func newDNSAnswerKey(req *dns.Msg, snapshot dnsQuerySnapshot) (dnsAnswerKey, bool) {
	header := req.MsgHdr
	header.Id, header.CheckingDisabled, header.AuthenticatedData = 0, false, false
	q := req.Question[0]
	metaType := q.Qtype >= 128 && q.Qtype <= 255 // RFC 6895, section 3.1
	localPolicy := snapshot.mode == apiv1.DnsMode_DNS_MODE_ALLOWLIST || snapshot.mode == apiv1.DnsMode_DNS_MODE_DENYLIST
	if snapshot.answers.cache == nil || !localPolicy ||
		header != (dns.MsgHdr{RecursionDesired: true}) || q.Qclass != dns.ClassINET || metaType ||
		len(req.Answer) != 0 || len(req.Ns) != 0 || len(req.Extra) > 1 {
		return dnsAnswerKey{}, false
	}
	key := dnsAnswerKey{
		name:              snapshot.queryDomain,
		qtype:             q.Qtype,
		checkingDisabled:  req.CheckingDisabled,
		authenticatedData: req.AuthenticatedData,
	}
	if len(req.Extra) == 1 {
		opt := req.IsEdns0()
		// The OPT TTL packs the extended RCODE, the version and the flags.
		if opt == nil || len(opt.Option) != 0 || opt.Hdr.Ttl&^dnsEDNSDOBit != 0 {
			return dnsAnswerKey{}, false
		}
		key.edns, key.dnssecOK = true, opt.Do()
	}
	return key, true
}

// get returns a private copy of an unexpired answer, addressed to req.
func (c *dnsAnswerCache) get(key dnsAnswerKey, req *dns.Msg) *dns.Msg {
	c.mu.Lock()
	element, ok := c.answers[key]
	if !ok {
		c.mu.Unlock()
		return nil
	}
	answer := element.Value.(*dnsCachedAnswer)
	now := c.now()
	// The monotonic clock stops while the host is suspended, so also compare
	// wall clocks and trust the larger age.
	age := max(now.Sub(answer.stored), now.Round(0).Sub(answer.stored.Round(0)))
	if age >= answer.lifetime {
		c.removeLocked(element)
		c.mu.Unlock()
		return nil
	}
	c.recent.MoveToFront(element)
	answer.hits++
	hits := answer.hits
	c.mu.Unlock()

	resp := new(dns.Msg)
	if err := resp.Unpack(answer.wire); err != nil {
		return nil
	}
	resp.Id = req.Id
	resp.Authoritative = false
	resp.Question = slices.Clone(req.Question)
	name := req.Question[0].Name
	// Round the age up so a hit never extends an address past the upstream TTL.
	ttl := answer.ttl - uint32((age+time.Second-1)/time.Second)
	for _, section := range [][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range section {
			header := rr.Header()
			if header.Rrtype == dns.TypeOPT {
				continue
			}
			header.Ttl = ttl
			if strings.EqualFold(header.Name, name) {
				header.Name = name
			}
		}
	}
	rotateAddresses(resp.Answer, key.qtype, hits)
	return resp
}

// rotateAddresses starts the address set at a different record on every hit,
// so workloads that connect to the first address still spread their load.
func rotateAddresses(answer []dns.RR, qtype uint16, by int) {
	if qtype != dns.TypeA && qtype != dns.TypeAAAA {
		return
	}
	start := slices.IndexFunc(answer, func(rr dns.RR) bool { return rr.Header().Rrtype == qtype })
	if start < 0 {
		return
	}
	set := answer[start:]
	if end := slices.IndexFunc(set, func(rr dns.RR) bool { return rr.Header().Rrtype != qtype }); end >= 0 {
		set = set[:end]
	}
	by %= len(set)
	copy(set, slices.Concat(set[by:], set[:by]))
}

// newDNSCachedAnswer returns nil for an answer that must not be reused.
func newDNSCachedAnswer(key dnsAnswerKey, question dns.Question, resp *dns.Msg, now time.Time) *dnsCachedAnswer {
	ttl, lifetime := dnsAnswerLifetime(question, resp)
	if lifetime == 0 {
		return nil
	}
	compressed := *resp
	compressed.Compress = true
	wire, err := compressed.Pack()
	if err != nil || len(wire) > dnsMaxCachedAnswerSize {
		return nil
	}
	return &dnsCachedAnswer{key: key, wire: bytes.Clone(wire), stored: now, lifetime: lifetime, ttl: ttl}
}

func (c *dnsAnswerCache) removeLocked(element *list.Element) {
	answer := c.recent.Remove(element).(*dnsCachedAnswer)
	delete(c.answers, answer.key)
	c.removed++
	c.bytes -= answer.size()
}

// dnsAnswerLifetime returns the TTL shared by the whole answer and how long the
// cache may keep it. The TTL is the smallest in the message; a negative answer
// also needs an SOA and respects its MINIMUM (RFC 2308, section 5). A zero
// lifetime means the answer must not be reused.
func dnsAnswerLifetime(question dns.Question, resp *dns.Msg) (uint32, time.Duration) {
	if !resp.Response || resp.Truncated || len(resp.Question) != 1 ||
		resp.Question[0].Qtype != question.Qtype || resp.Question[0].Qclass != question.Qclass ||
		!strings.EqualFold(resp.Question[0].Name, question.Name) ||
		(resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError) {
		return 0, 0
	}
	ttl := uint32(math.MaxUint32)
	for _, section := range [][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype != dns.TypeOPT {
				ttl = min(ttl, rr.Header().Ttl)
			}
		}
	}
	limit := dnsMaxPositiveLifetime
	answered := slices.ContainsFunc(resp.Answer, func(rr dns.RR) bool { return rr.Header().Rrtype == question.Qtype })
	if resp.Rcode == dns.RcodeNameError || !answered {
		index := slices.IndexFunc(resp.Ns, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeSOA })
		if index < 0 {
			return 0, 0
		}
		soa, ok := resp.Ns[index].(*dns.SOA)
		if !ok {
			return 0, 0
		}
		ttl = min(ttl, soa.Minttl)
		limit = dnsMaxNegativeLifetime
	}
	return ttl, min(time.Duration(ttl)*time.Second, limit)
}
