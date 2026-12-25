package daemon

import (
	"context"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// modelPolicy restates the DNS policy independently of the resolver.
type modelPolicy struct {
	settings modelSettings
	allow    map[string]bool // domain -> includes subdomains
	deny     map[string]bool
}

// modelSettings is everything but the domain rules that shapes an answer.
type modelSettings struct {
	mode      apiv1.DnsMode
	upstreams string
	limits    [6]uint32 // zero selects the daemon default
	holds     int       // restore holds so far
}

func (p modelPolicy) clone() modelPolicy {
	p.allow, p.deny = cloneDomainRules(p.allow), cloneDomainRules(p.deny)
	return p
}

// verdict names the rule that decides name: the longest matching domain, with
// deny before allow on the same domain.
func (p modelPolicy) verdict(name string) (list, owner string) {
	for _, rules := range []struct {
		list    string
		domains map[string]bool
	}{{"deny", p.deny}, {"allow", p.allow}} {
		for domain, subdomains := range rules.domains {
			matches := name == domain ||
				subdomains && (domain == "." || strings.HasSuffix(name, "."+domain))
			if matches && len(domain) > len(owner) {
				list, owner = rules.list, domain
			}
		}
	}
	return list, owner
}

// admits reports whether the local rules allow name and put its addresses in
// the filter.
func (p modelPolicy) admits(name string) bool {
	list, _ := p.verdict(name)
	switch p.settings.mode {
	case allowlist:
		return list == "allow"
	case denylist:
		return list != "deny"
	}
	return false
}

func (p modelPolicy) config() *apiv1.DnsConfig {
	limits := p.settings.limits
	config := &apiv1.DnsConfig{
		Mode: p.settings.mode, UpstreamServers: strings.Fields(p.settings.upstreams),
		MaxIpsPerFamily: limits[0], MaxIpsPerResponse: limits[1], MaxIpsPerPolicyDomain: limits[2],
		MaxTrackedDomains: limits[3], MaxOwnershipEdges: limits[4], MaxChurnUnits: limits[5],
	}
	for domain, subdomains := range p.allow {
		config.AllowDomains = append(config.AllowDomains, &apiv1.DomainEntry{Domain: domain, IncludeSubdomains: subdomains})
	}
	for domain, subdomains := range p.deny {
		config.DenyDomains = append(config.DenyDomains, &apiv1.DomainEntry{Domain: domain, IncludeSubdomains: subdomains})
	}
	return config
}

// survives reports whether an answer requested under history[0] may be used
// under the last policy, after the edits in between. With no edit it always
// may. Across edits it may only while the local rules admit the name, every
// other setting stays the same, and one rule decides the name throughout.
func survives(history []modelPolicy, name string) bool {
	if len(history) == 1 {
		return true
	}
	first := history[0]
	list, owner := first.verdict(name)
	for _, policy := range history {
		l, o := policy.verdict(name)
		if !policy.admits(name) || policy.settings != first.settings || l != list || o != owner {
			return false
		}
	}
	return true
}

var (
	modelNames = []string{"www.example.com", "mail.example.com", "example.com", "a.www.example.com", "myexample.com", "other.test"}
	// modelDomains lists the names' own domains, their parents, and strangers.
	modelDomains = []string{"www.example.com", "mail.example.com", "example.com", "com", ".", "other.test", "test", "new.test", "x.new.test", "example.net"}
	modelModes   = []apiv1.DnsMode{allowlist, allowlist, denylist, denylist, passAll, apiv1.DnsMode_DNS_MODE_PROXY}
	// modelLimits holds a value below each daemon default.
	modelLimits    = [6]uint32{2048, 32, 512, 512, 4096, 4096}
	modelUpstreams = []string{"192.0.2.53:53", "192.0.2.54:53", "192.0.2.53:53 192.0.2.54:53", ""}
)

// modelRun drives one attachment and its model through the same edits.
type modelRun struct {
	t        *testing.T
	random   *rand.Rand
	server   *Server
	id       string
	filter   *fakeFilter
	resolver *DNSServer
	history  []modelPolicy
	log      []string
	admitted map[string]string // address -> name it was admitted for
	closed   bool              // quarantined or detached
}

func (r *modelRun) policy() modelPolicy { return r.history[len(r.history)-1] }

// editDomainRule changes one rule in the model and returns the same edit as a
// command.
func (r *modelRun) editDomainRule(next *modelPolicy) (string, func() error) {
	domain := modelDomains[r.random.Intn(len(modelDomains))]
	subdomains := r.random.Intn(2) == 0
	switch r.random.Intn(3) {
	case 0:
		next.allow[domain] = subdomains
		return fmt.Sprintf("allow %s %t", domain, subdomains), func() error { return r.server.AllowDomain(r.id, domain, subdomains) }
	case 1:
		next.deny[domain] = subdomains
		return fmt.Sprintf("deny %s %t", domain, subdomains), func() error { return r.server.DenyDomain(r.id, domain, subdomains) }
	default:
		delete(next.allow, domain)
		delete(next.deny, domain)
		return "remove " + domain, func() error { return r.server.RemoveDomain(r.id, domain) }
	}
}

func (r *modelRun) replay(policy modelPolicy) error {
	update := &apiv1.BulkUpdate{Mode: apiv1.PolicyMode_POLICY_MODE_ALLOWLIST, Dns: policy.config()}
	if r.random.Intn(2) == 0 {
		update.AllowCidrs = []*apiv1.CIDREntry{{Cidr: fmt.Sprintf("198.51.100.%d/32", r.random.Intn(256))}}
	}
	return r.server.ApplyRules(r.id, update)
}

// edit applies one random change to the resolver and the model.
func (r *modelRun) edit() {
	next := r.policy().clone()
	var name string
	var apply func() error
	switch choice := r.random.Intn(20); {
	case choice < 11:
		name, apply = r.editDomainRule(&next)
	case choice < 15:
		name = "replay"
		for range r.random.Intn(3) {
			change, _ := r.editDomainRule(&next)
			name += ", " + change
		}
	case choice < 16:
		i := r.random.Intn(len(modelLimits))
		next.settings.limits[i] = modelLimits[i] - next.settings.limits[i]
		name = fmt.Sprintf("replay, limit %d = %d", i, next.settings.limits[i])
	case choice < 17:
		next.settings.upstreams = modelUpstreams[r.random.Intn(len(modelUpstreams))]
		name = "replay, upstreams " + next.settings.upstreams
	case choice < 19:
		mode := modelModes[r.random.Intn(len(modelModes))]
		next.settings.mode = mode
		name, apply = "mode "+mode.String(), func() error { return r.server.SetDnsMode(r.id, mode) }
	default:
		next.settings.mode = allowlist
		next.settings.holds++
		name, apply = "hold for restore", func() error { r.resolver.setModeForRestore(allowlist); return nil }
	}
	if apply == nil {
		apply = func() error { return r.replay(next) }
	}
	r.log = append(r.log, name)
	require.NoError(r.t, apply(), r.log)
	if next.settings.holds == r.policy().settings.holds {
		// An edit drops the addresses of every name it stops admitting. A restore
		// hold leaves them for the replay that follows it.
		for address, owner := range r.admitted {
			if !next.admits(owner) {
				delete(r.admitted, address)
			}
		}
	}
	r.history = append(r.history, next)
	r.requireAdmitted()
}

// close ends the attachment's ability to admit addresses.
func (r *modelRun) close() {
	r.closed = true
	if r.random.Intn(2) == 0 {
		r.log = append(r.log, "quarantine")
		require.NoError(r.t, r.server.quarantineAttachment(r.id, r.server.getAttachmentState(r.id)))
		return
	}
	r.log = append(r.log, "detach")
	_, err := r.server.Detach(context.Background(), &apiv1.DetachRequest{Id: r.id})
	require.NoError(r.t, err)
}

func (r *modelRun) requireAdmitted() {
	want := make([]string, 0, len(r.admitted))
	for address := range r.admitted {
		want = append(want, address)
	}
	slices.Sort(want)
	got, _ := r.filter.dnsSnapshot()
	slices.Sort(got)
	require.True(r.t, slices.Equal(want, got), "admitted addresses\nwant %v\ngot  %v\nedits %q", want, got, r.log)
}

type modelQuery struct {
	name     string
	start    int // index in modelRun.history
	address  string
	snapshot dnsQuerySnapshot
}

func (r *modelRun) ask(name string, address string) modelQuery {
	snapshot, _, err := r.resolver.snapshotQuery(name)
	require.NoError(r.t, err)
	if snapshot.mode == apiv1.DnsMode_DNS_MODE_PROXY {
		snapshot.shouldAdmit = true // the control plane allows it with add_to_filter
	}
	return modelQuery{name: name, start: len(r.history) - 1, address: address, snapshot: snapshot}
}

// answer delivers the upstream's answer to query now and checks the reply.
func (r *modelRun) answer(query modelQuery) (rcode int) {
	start, mode := r.history[query.start], r.history[query.start].settings.mode
	filtered := mode == allowlist || mode == denylist
	want := dns.RcodeServerFailure
	if survives(r.history[query.start:], query.name) {
		switch {
		case filtered && !start.admits(query.name):
			want = dns.RcodeRefused
		case mode == passAll || !r.closed:
			want = dns.RcodeSuccess
		}
	}

	writer, req := &captureDNSWriter{}, dnsQuery(query.name, dns.TypeA)
	if query.snapshot.blocked {
		r.resolver.writeIfCurrent(writer, req, refusedResponse(req), query.snapshot, dnsOutcomeBlocked)
	} else {
		r.resolver.admitAndWrite(writer, req, addressResponse(req, query.address), query.snapshot, dnsOutcomeAllowed)
	}
	require.Equal(r.t, dns.RcodeToString[want], dns.RcodeToString[writer.msg.Rcode],
		"%s asked after edit %d of %q", query.name, query.start, r.log)
	if want == dns.RcodeSuccess && mode != passAll {
		r.admitted[query.address] = query.name
	}
	return want
}

// TestDNSInFlightAnswersMatchPolicyModel compares the resolver with an
// independent model over random edits. It asks for every name before and after
// each edit and delivers each answer at every later moment, so it covers every
// pair of query and answer times in a history. The model allows an answer that
// no edit overtook, and one overtaken only by edits of unrelated rules. It also
// predicts the exact set of admitted addresses.
func TestDNSInFlightAnswersMatchPolicyModel(t *testing.T) {
	const histories, edits = 150, 12
	var kept, rejected, revertedRejected int
	for seed := range int64(histories) {
		r := &modelRun{t: t, random: rand.New(rand.NewSource(seed)), admitted: map[string]string{}}
		r.server, _, r.id, r.filter, r.resolver = newTestServerWithAttachment(t)
		r.log = []string{fmt.Sprintf("seed %d", seed)}
		r.history = []modelPolicy{{
			settings: modelSettings{mode: modelModes[r.random.Intn(len(modelModes))], upstreams: modelUpstreams[0]},
			allow:    map[string]bool{"example.com": true, "other.test": false},
			deny:     map[string]bool{"mail.example.com": false},
		}}
		require.NoError(t, r.replay(r.policy()))

		var queries []modelQuery
		for step := range edits + 1 {
			switch {
			case step == edits:
				r.close()
			case step > 0:
				r.edit()
			}
			if !r.closed {
				for i, name := range modelNames {
					queries = append(queries, r.ask(name, fmt.Sprintf("192.0.%d.%d", step, i+1)))
				}
			}
			for _, query := range queries {
				rcode := r.answer(query)
				overtaken := query.start < len(r.history)-1
				start, now := r.history[query.start], r.policy()
				switch {
				case !overtaken || !start.admits(query.name):
				case rcode == dns.RcodeSuccess:
					kept++
				default:
					rejected++
					if survives([]modelPolicy{start, now}, query.name) {
						revertedRejected++
					}
				}
			}
			if !r.closed {
				r.requireAdmitted()
			}
		}
		for _, query := range queries {
			r.resolver.finishQuery(query.snapshot)
		}
		require.Empty(t, r.resolver.inFlight)
	}
	t.Logf("answers overtaken by an edit: %d kept, %d rejected, %d of those after the policy was restored", kept, rejected, revertedRejected)
	for name, count := range map[string]int{"kept": kept, "rejected": rejected, "rejected after a revert": revertedRejected} {
		require.Greater(t, count, 500, "the histories must cover answers that are %s", name)
	}
}
