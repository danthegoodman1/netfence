package daemon

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/danthegoodman1/netfence/internal/store"
)

// BenchmarkJanitorSweep times one janitor tick over every attachment, with
// permanent CIDRs and long-lived DNS keys. Idle ticks are one second apart.
// Rescan ticks are far enough apart that every one scans. On each due tick, one
// deny CIDR and one DNS key per attachment expire.
func BenchmarkJanitorSweep(b *testing.B) {
	for _, size := range []struct {
		name                          string
		attachments, perMap, dnsCount int
	}{
		{"typical", 400, 25, 240},
		{"full", 100, 4096, 4095},
	} {
		for _, tick := range []struct {
			name  string
			every time.Duration
			due   bool
		}{
			{"idle", time.Second, false},
			{"rescan", time.Minute, false},
			{"due", time.Minute, true},
		} {
			b.Run(fmt.Sprintf("%s/attachments%d/%s", size.name, size.attachments, tick.name), func(b *testing.B) {
				now := time.Now()
				allowed, denied := protectedCapacitySeedCIDRs(b, size.perMap)
				_, dueCIDR, _ := net.ParseCIDR("192.0.2.0/24")
				s := &Server{attachments: make(map[string]*attachmentState)}
				for i := 0; i < size.attachments; i++ {
					id := fmt.Sprint(i)
					manager := populatedDNSOwnershipManager(b, size.dnsCount, now)
					manager.now = func() time.Time { return now }
					manager.minTTL = time.Minute
					for addr, entry := range manager.entries {
						entry.owners.inlineDeadline = now.AddDate(10, 0, 0)
						manager.entries[addr] = entry
					}
					state := &attachmentState{
						info: &store.Attachment{ID: id}, filter: manager.filter, ttls: newTTLRegistry(),
						dnsSink: &dnsFilterSink{server: s, id: id, filter: manager.filter, manager: manager},
					}
					if err := state.ttls.seedAdopted(allowed, denied); err != nil {
						b.Fatal(err)
					}
					s.attachments[id] = state
				}
				addDue := func() {
					for _, state := range s.attachments {
						if err := state.ttls.addCP(state.filter, dueCIDR, listDeny, tick.every, now); err != nil {
							b.Fatal(err)
						}
						if err := state.dnsSink.manager.admit(dnsAdmissionRequest{
							queryDomain: "due.example", owner: dnsPolicyOwner{kind: dnsOwnerRule, domain: "due.example"},
							records: []dnsAdmissionRecord{{ip: dueCIDR.IP, ttl: tick.every}},
						}); err != nil {
							b.Fatal(err)
						}
					}
				}
				s.sweepExpiredTTLs(now)
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if tick.due {
						b.StopTimer()
						addDue()
						b.StartTimer()
					}
					now = now.Add(tick.every)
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
