//go:build linux

package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/danthegoodman1/netfence/internal/config"
	"github.com/danthegoodman1/netfence/internal/store"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

type stallFixture struct {
	daemon   *Server
	commands *ControlPlaneClient
	upstream string
}

func newStallFixture(b *testing.B, listenIP string) *stallFixture {
	b.Helper()
	if os.Geteuid() != 0 {
		b.Skip("benchmark requires root")
	}
	st, err := store.New(":memory:")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = st.Close() })
	daemon, err := NewServer(&config.Config{DNS: config.DNSConfig{
		ListenAddr: listenIP, PortMin: 23000, PortMax: 23200, Upstream: "127.0.0.1:1",
	}}, st, zerolog.Nop(), "bench")
	if err != nil {
		b.Fatal(err)
	}
	if err := daemon.Start(); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(daemon.Stop)
	commands := NewControlPlaneClient("", daemon, zerolog.Nop(), nil, 0, nil)
	go func() {
		for range commands.sendCh {
		}
	}()
	return &stallFixture{daemon: daemon, commands: commands, upstream: largeAnswerUpstream(b)}
}

func (f *stallFixture) attach(b *testing.B) (string, *DNSServer) {
	b.Helper()
	cgroupPath, err := os.MkdirTemp("/sys/fs/cgroup", "netfence-dns-stall-bench-")
	if err != nil {
		b.Skipf("creating benchmark cgroup: %v", err)
	}
	b.Cleanup(func() { _ = os.Remove(cgroupPath) })
	resp, err := f.daemon.Attach(context.Background(), &apiv1.AttachRequest{Target: &apiv1.AttachRequest_CgroupPath{CgroupPath: cgroupPath}})
	if err != nil {
		b.Fatal(err)
	}
	if err := f.daemon.ReplaceDNSRules(resp.Id, apiv1.DnsMode_DNS_MODE_ALLOWLIST,
		[]*apiv1.DomainEntry{{Domain: "large.example"}}, nil, []string{f.upstream}); err != nil {
		b.Fatal(err)
	}
	return resp.Id, f.daemon.getAttachmentState(resp.Id).dns
}

// freezeClients keeps count TCP clients connected that pipeline large answers
// and never read. A client reconnects after the resolver drops it.
func freezeClients(b *testing.B, s *DNSServer, count int) (stop func()) {
	b.Helper()
	done := make(chan struct{})
	queries := pipelinedQueries(b, "large.example", 1, 127)
	var wg sync.WaitGroup
	for range count {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				client, err := dialSlowDNSClient(s.listenAddr)
				if err != nil {
					return // the attachment is gone
				}
				_, err = client.Write(queries)
				for err == nil {
					select {
					case <-done:
						_ = client.Close()
						return
					case <-time.After(20 * time.Millisecond):
						_, err = client.Write([]byte{0})
					}
				}
				_ = client.Close()
			}
		}()
	}
	for len(s.resources.queries) < count {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	return func() { close(done); wg.Wait() }
}

// inNewNetworkNamespace runs setup on a thread that then exits. The namespace
// lives as long as the sockets that setup opens.
func inNewNetworkNamespace(t testing.TB, setup func() error) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("creating a network namespace requires root")
	}
	result := make(chan error, 1)
	var enter func()
	enter = func() {
		runtime.LockOSThread()
		if unix.Gettid() == unix.Getpid() {
			// The main thread never exits and /proc/self follows it. Hold it
			// here while another thread runs setup.
			defer runtime.UnlockOSThread()
			done := make(chan struct{})
			go func() { defer close(done); enter() }()
			<-done
			return
		}
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			result <- err
			return
		}
		result <- setup()
	}
	go enter()
	err := <-result
	if err == unix.EPERM {
		t.Skip("creating a network namespace requires CAP_SYS_ADMIN")
	}
	require.NoError(t, err)
}

// newSilentNetwork connects a veth pair to a new network namespace and opens
// eight sockets there. Their source addresses belong to no interface, so answers
// to them wait for ARP. It also returns the address on this side.
func newSilentNetwork(b *testing.B) (listenIP string, sources []int) {
	b.Helper()
	home, err := os.Open("/proc/self/ns/net")
	if err != nil {
		b.Fatal(err)
	}
	defer home.Close()
	name := fmt.Sprintf("nfst%d", os.Getpid())
	configure := func(link netlink.Link, cidr string) error {
		addr, err := netlink.ParseAddr(cidr)
		return errors.Join(err, netlink.AddrAdd(link, addr), netlink.LinkSetUp(link))
	}
	inNewNetworkNamespace(b, func() error {
		link := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "peer0"}, PeerName: name, PeerNamespace: netlink.NsFd(home.Fd())}
		if err := netlink.LinkAdd(link); err != nil {
			return err
		}
		if err := configure(link, "198.18.0.2/24"); err != nil {
			return err
		}
		for i := range 8 {
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				return err
			}
			sources = append(sources, fd)
			b.Cleanup(func() { _ = unix.Close(fd) })
			if err := errors.Join(unix.SetsockoptInt(fd, unix.SOL_IP, unix.IP_TRANSPARENT, 1),
				unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{198, 18, 0, byte(100 + i)}, Port: 4000})); err != nil {
				return err
			}
		}
		return nil
	})
	link, err := netlink.LinkByName(name)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = netlink.LinkDel(link) })
	if err := configure(link, "198.18.0.1/24"); err != nil {
		b.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the pair needs carrier
	return "198.18.0.1", sources
}

// fillUDPSocket sends one query a millisecond, from each source in turn, for
// answers that carry an address.
func fillUDPSocket(b *testing.B, s *DNSServer, sources []int) (stop func()) {
	b.Helper()
	listen, err := netip.ParseAddrPort(s.listenAddr)
	if err != nil {
		b.Fatal(err)
	}
	req := dnsQuery("large.example", dns.TypeTXT)
	req.SetEdns0(dns.MaxMsgSize-1, false)
	query, err := req.Pack()
	if err != nil {
		b.Fatal(err)
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		to := &unix.SockaddrInet4{Addr: listen.Addr().As4(), Port: int(listen.Port())}
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
				_ = unix.Sendto(sources[i%len(sources)], query, 0, to)
			}
		}
	}()
	time.Sleep(500 * time.Millisecond)
	return func() { close(done); wg.Wait() }
}

// BenchmarkDNSFrozenClient measures daemon work while TCP clients of one
// attachment have stopped reading. Run it with a small fixed -benchtime.
func BenchmarkDNSFrozenClient(b *testing.B) {
	for _, frozen := range []int{0, 1, 32} {
		for _, op := range []string{"query-same", "command-same", "command-other", "list", "heartbeat", "ttl-sweep", "detach"} {
			b.Run(fmt.Sprintf("frozen_%d/%s", frozen, op), func(b *testing.B) {
				benchmarkStalledOperation(b, op, newStallFixture(b, "127.0.0.1"), func(s *DNSServer) func() {
					return freezeClients(b, s, frozen)
				})
			})
		}
	}
}

// BenchmarkDNSFullUDPSocket measures daemon work while clients that never answer
// ARP keep the UDP socket of one attachment full. Run it with -benchtime=1x:
// stopping the attacked resolver can take a minute.
func BenchmarkDNSFullUDPSocket(b *testing.B) {
	for _, op := range []string{"query-other", "command-same", "command-other", "list", "heartbeat", "ttl-sweep", "detach"} {
		b.Run(op, func(b *testing.B) {
			listenIP, sources := newSilentNetwork(b)
			benchmarkStalledOperation(b, op, newStallFixture(b, listenIP), func(s *DNSServer) func() {
				return fillUDPSocket(b, s, sources)
			})
		})
	}
}

// benchmarkStalledOperation times op while stall keeps the first attachment's
// answers from leaving.
func benchmarkStalledOperation(b *testing.B, op string, f *stallFixture, stall func(*DNSServer) (stop func())) {
	id, resolver := f.attach(b)
	otherID, other := f.attach(b)
	if op != "detach" {
		defer stall(resolver)()
	}
	allow := func(id string, i int) {
		f.commands.handleCommand(&apiv1.ControlCommand{Id: id, Command: &apiv1.ControlCommand_AllowCidr{
			AllowCidr: &apiv1.CIDREntry{Cidr: fmt.Sprintf("203.0.113.%d/32", i%250+1)}}})
	}
	query := func(s *DNSServer) {
		client := &dns.Client{Timeout: time.Minute}
		resp, _, err := client.Exchange(dnsQuery("large.example", dns.TypeTXT), s.listenAddr)
		if err != nil || !resp.Truncated {
			b.Fatalf("query: %v, %v", err, resp)
		}
	}
	samples := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for i := range b.N {
		b.StopTimer()
		var release func()
		if op == "detach" {
			if i > 0 {
				id, resolver = f.attach(b)
			}
			release = stall(resolver)
		}
		time.Sleep(10 * time.Millisecond)
		b.StartTimer()
		start := time.Now()
		switch op {
		case "query-same":
			query(resolver)
		case "query-other":
			query(other)
		case "command-same":
			allow(id, i)
		case "command-other":
			// One stream carries every tenant's commands in order.
			allow(id, i)
			allow(otherID, i)
		case "list":
			if _, err := f.daemon.List(context.Background(), &apiv1.ListRequest{PageSize: 100}); err != nil {
				b.Fatal(err)
			}
		case "heartbeat":
			if len(f.daemon.GetAttachmentStats()) != 2 {
				b.Fatal("missing attachment stats")
			}
		case "ttl-sweep":
			f.daemon.sweepExpiredTTLs(time.Now())
		case "detach":
			if _, err := f.daemon.Detach(context.Background(), &apiv1.DetachRequest{Id: id}); err != nil {
				b.Fatal(err)
			}
		}
		samples = append(samples, time.Since(start))
		b.StopTimer()
		if release != nil {
			release()
		}
		b.StartTimer()
	}
	b.StopTimer()
	slices.Sort(samples)
	b.ReportMetric(float64(samples[(len(samples)-1)/2].Microseconds())/1e3, "p50-ms")
	b.ReportMetric(float64(samples[len(samples)-1].Microseconds())/1e3, "max-ms")
}

// BenchmarkDNSTCPAnswer measures clients that read every answer promptly.
func BenchmarkDNSTCPAnswer(b *testing.B) {
	for _, domain := range []string{"example.com", "large.example"} {
		b.Run(domain, func(b *testing.B) {
			f := newStallFixture(b, "127.0.0.1")
			id, resolver := f.attach(b)
			upstream := f.upstream
			if domain == "example.com" {
				upstream = startTestUpstream(b)
			}
			if err := f.daemon.ReplaceDNSRules(id, apiv1.DnsMode_DNS_MODE_ALLOWLIST,
				[]*apiv1.DomainEntry{{Domain: domain}}, nil, []string{upstream}); err != nil {
				b.Fatal(err)
			}
			raw, err := net.Dial("tcp", resolver.listenAddr)
			if err != nil {
				b.Fatal(err)
			}
			conn := &dns.Conn{Conn: raw}
			defer func() { _ = conn.Close() }()
			req := dnsQuery(domain, dns.TypeA)
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				// The resolver closes a connection after 128 queries.
				if i%100 == 99 {
					_ = conn.Close()
					if raw, err = net.Dial("tcp", resolver.listenAddr); err != nil {
						b.Fatal(err)
					}
					conn = &dns.Conn{Conn: raw}
				}
				if err := conn.WriteMsg(req); err != nil {
					b.Fatal(err)
				}
				resp, err := conn.ReadMsg()
				if err != nil || resp.Rcode != dns.RcodeSuccess {
					b.Fatalf("query: %v, %v", err, resp)
				}
			}
		})
	}
}
