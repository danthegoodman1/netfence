package daemon

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/danthegoodman1/netfence/internal/store"
)

// BenchmarkJanitorSweep times one janitor tick over every attachment. In the
// due cases one deny CIDR and one DNS key per attachment expire on each tick.
func BenchmarkJanitorSweep(b *testing.B) {
	for _, size := range []struct {
		name                          string
		attachments, perMap, dnsCount int
	}{
		{"typical", 400, 25, 240},
		{"full", 100, 4096, 4095},
	} {
		for _, due := range []bool{false, true} {
			name := fmt.Sprintf("%s/attachments%d/idle", size.name, size.attachments)
			if due {
				name = fmt.Sprintf("%s/attachments%d/due", size.name, size.attachments)
			}
			b.Run(name, func(b *testing.B) {
				now := time.Now()
				allowed, denied := protectedCapacitySeedCIDRs(b, size.perMap)
				_, dueCIDR, _ := net.ParseCIDR("192.0.2.0/24")
				s := &Server{attachments: make(map[string]*attachmentState)}
				for i := 0; i < size.attachments; i++ {
					id := fmt.Sprint(i)
					manager := populatedDNSOwnershipManager(b, size.dnsCount, now)
					manager.now = func() time.Time { return now.Add(-time.Second) }
					state := &attachmentState{
						info: &store.Attachment{ID: id}, filter: manager.filter, ttls: newTTLRegistry(),
						dnsSink: &dnsFilterSink{server: s, id: id, filter: manager.filter, manager: manager},
					}
					if err := state.ttls.seedAdopted(allowed, denied); err != nil {
						b.Fatal(err)
					}
					s.attachments[id] = state
				}
				schedule := func() {
					for _, state := range s.attachments {
						if err := state.ttls.addCP(state.filter, dueCIDR, listDeny, time.Second, now.Add(-time.Second)); err != nil {
							b.Fatal(err)
						}
						if err := state.dnsSink.manager.admit(dnsAdmissionRequest{
							queryDomain: "due.example", owner: dnsPolicyOwner{kind: dnsOwnerRule, domain: "due.example"},
							records: []dnsAdmissionRecord{{ip: dueCIDR.IP, ttl: time.Second}},
						}); err != nil {
							b.Fatal(err)
						}
					}
				}
				s.sweepExpiredTTLs(now)
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if due {
						b.StopTimer()
						schedule()
						b.StartTimer()
					}
					s.sweepExpiredTTLs(now)
				}
				b.StopTimer()
				for _, state := range s.attachments {
					if got := len(state.ttls.entries) + len(state.dnsSink.manager.entries); got != 4*size.perMap+size.dnsCount {
						b.Fatalf("%d entries after the sweep", got)
					}
				}
			})
		}
	}
}
