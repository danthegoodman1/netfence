package daemon

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// exchangeWithFailover is exchangeUpstreams while failoverAfter is zero. If it is
// positive, the next upstream is asked not only when one fails but also after that
// much silence, and the silent exchange goes on. The first NOERROR or NXDOMAIN to
// arrive then wins; any other reply waits until every earlier upstream fails.
func exchangeWithFailover(ctx context.Context, req *dns.Msg, upstreams []string, resends *dnsResendLimit, failoverAfter time.Duration) (*dns.Msg, error) {
	if failoverAfter <= 0 || len(upstreams) < 2 {
		return exchangeUpstreams(ctx, req, upstreams, resends)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Failure and silence can both start the later upstreams; they run once.
	later := sync.OnceValues(func() (*dns.Msg, error) {
		resp, err := exchangeWithFailover(ctx, req, upstreams[1:], resends, failoverAfter)
		if err == nil && (resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError) {
			cancel()
		}
		return resp, err
	})
	defer time.AfterFunc(failoverAfter, func() { _, _ = later() }).Stop()
	resp, err := exchangeUpstreams(ctx, req, upstreams[:1], resends)
	if err == nil {
		return resp, nil
	}
	laterResp, laterErr := later()
	if laterErr != nil {
		return nil, errors.Join(err, laterErr)
	}
	return laterResp, nil
}
