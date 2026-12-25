//go:build linux

package integration

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/danthegoodman1/netfence/internal/config"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

const idleTrafficHelperEnv = "NETFENCE_IDLE_TRAFFIC"

// idleTraffic uses an echo server on address every 100 ms, over one connection
// ("stream"), a new connection each time ("connect"), or datagrams from an
// unconnected socket ("datagram").
type idleTraffic struct{ kind, address string }

func (traffic idleTraffic) run(stop <-chan struct{}) error {
	var stream net.Conn
	var datagrams net.PacketConn
	var err error
	switch traffic.kind {
	case "stream":
		stream, err = net.DialTimeout("tcp", traffic.address, time.Second)
	case "datagram":
		datagrams, err = net.ListenPacket("udp", ":0")
	}
	for err == nil {
		conn := stream
		if traffic.kind == "connect" {
			if conn, err = net.DialTimeout("tcp", traffic.address, 500*time.Millisecond); err != nil {
				break
			}
		}
		if conn != nil {
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			if _, err = conn.Write([]byte{1}); err == nil {
				_, err = io.ReadFull(conn, make([]byte, 1))
			}
			if traffic.kind == "connect" {
				conn.Close()
			}
		} else {
			to, _ := net.ResolveUDPAddr("udp", traffic.address)
			_, err = datagrams.WriteTo([]byte{1}, to)
		}
		select {
		case <-stop:
			return err
		case <-time.After(100 * time.Millisecond):
		}
	}
	return err
}

// TestIdleTrafficHelperProcess runs inside the workload until its input closes.
func TestIdleTrafficHelperProcess(t *testing.T) {
	spec := os.Getenv(idleTrafficHelperEnv)
	if spec == "" {
		t.Skip("workload subprocess")
	}
	stop := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); close(stop) }()
	failed := make(chan error)
	flows := strings.Fields(spec)
	for _, flow := range flows {
		kind, address, _ := strings.Cut(flow, "=")
		go func() {
			err := idleTraffic{kind, address}.run(stop)
			if err != nil {
				err = fmt.Errorf("%s: %w", flow, err)
			}
			failed <- err
		}()
	}
	for range flows {
		require.NoError(t, <-failed)
	}
}

// startIdleTraffic runs the flows inside the workload. The returned function ends
// them and reports the first which failed.
func startIdleTraffic(t *testing.T, workload []string, flows ...idleTraffic) (stop func() error) {
	t.Helper()
	var spec []string
	for _, flow := range flows {
		spec = append(spec, flow.kind+"="+flow.address)
	}
	args := append(append([]string{}, workload...), os.Args[0], "-test.run", "^TestIdleTrafficHelperProcess$", "-test.count=1")
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(os.Environ(), idleTrafficHelperEnv+"="+strings.Join(spec, " "))
	var output strings.Builder
	cmd.Stdout, cmd.Stderr = &output, &output
	input, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return func() error {
		_ = input.Close()
		if err := cmd.Wait(); err != nil {
			return fmt.Errorf("%w: %s", err, output.String())
		}
		return nil
	}
}

// startIdleTrafficUpstream answers host cN with its own addresses and any other
// host with those of services.
func startIdleTrafficUpstream(t *testing.T, services map[string]string) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		question := req.Question[0]
		header := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: 300}
		address := services[strings.TrimSuffix(question.Name, ".")]
		host := 0
		if _, err := fmt.Sscanf(question.Name, "c%d.", &host); err == nil {
			address = fmt.Sprintf("10.77.%d.%d", host>>8, host&255)
			if question.Qtype == dns.TypeAAAA {
				address = fmt.Sprintf("2001:db8:77::%x", host+1)
			}
		}
		if ip := net.ParseIP(address); question.Qtype == dns.TypeAAAA {
			resp.Answer = append(resp.Answer, &dns.AAAA{Hdr: header, AAAA: ip})
		} else {
			resp.Answer = append(resp.Answer, &dns.A{Hdr: header, A: ip.To4()})
		}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}

func listenIdleTrafficEcho(t *testing.T, ip string) (address string) {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return listener.Addr().String()
}

// TestIdleEvictionSparesTraffic crawls new hosts through an attachment at its
// tracked-domain limit after the planning allowance is spent, so that only idle
// hosts make room. The hosts which the workload uses stay reachable, over both
// address families, until their traffic ends.
func TestIdleEvictionSparesTraffic(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("test requires root")
	}
	const idleAfter = 2 * time.Second
	qtypes := [2]uint16{dns.TypeA, dns.TypeAAAA}
	for _, hook := range []string{"cgroup", "tc_egress", "tc_ingress"} {
		t.Run(hook, func(t *testing.T) {
			device, prefixes := "lo", [2]string{"198.18.7.%d/32", "2001:db8:7::%d/128"}
			workload := []string{"env"}
			attach := &apiv1.AttachRequest{Target: &apiv1.AttachRequest_InterfaceName{InterfaceName: "lo"}, TcDirection: apiv1.TcDirection_TC_DIRECTION_EGRESS}
			switch hook {
			case "cgroup":
				group, cleanup := setupTestCgroup(t, "nf-idle-traffic")
				t.Cleanup(cleanup)
				attach = &apiv1.AttachRequest{Target: &apiv1.AttachRequest_CgroupPath{CgroupPath: group}}
				workload = []string{"sh", "-c", `echo $$ > "$0/cgroup.procs"; exec "$@"`, group}
			case "tc_ingress":
				t.Cleanup(setupVethNetns(t))
				setupVethIPv6(t)
				attach = &apiv1.AttachRequest{Target: &apiv1.AttachRequest_InterfaceName{InterfaceName: vethHostIf}, TcDirection: apiv1.TcDirection_TC_DIRECTION_INGRESS}
				device, prefixes = vethHostIf, [2]string{"10.199.0.1%d/24", "2001:db8:199::1%d/64"}
				workload = []string{"ip", "netns", "exec", vethNetns}
			}

			// Hosts 1 to 3 have an IPv4 address, and hosts 4 to 6 an IPv6 one.
			services, echo := map[string]string{}, map[int]string{}
			for i := 1; i <= 6; i++ {
				prefix, family := fmt.Sprintf(prefixes[(i-1)/3], i), []string{"-4", "-6"}[(i-1)/3]
				args := []string{family, "addr", "add", prefix, "dev", device}
				if family == "-6" {
					args = append(args, "nodad")
				}
				require.NoError(t, ipCmd(args...))
				t.Cleanup(func() { _ = ipCmd(family, "addr", "del", prefix, "dev", device) })
				ip, _, err := net.ParseCIDR(prefix)
				require.NoError(t, err)
				services[fmt.Sprintf("service%d.test", i)] = ip.String()
				echo[i] = listenIdleTrafficEcho(t, ip.String())
			}
			cfg := &config.Config{DNS: config.DNSConfig{
				ListenAddr: "127.0.0.1", PortMin: 24810, PortMax: 24810,
				Upstream:          startIdleTrafficUpstream(t, services),
				MaxIPsPerFamily:   32,
				MaxIPsPerResponse: 1,
				MaxTrackedDomains: 16,
				MaxOwnershipEdges: 32,
				EvictIdleAfter:    idleAfter,
			}, Filter: config.FilterConfig{MaxDNSRuleEntries: 32}}
			require.NoError(t, cfg.Validate())
			srv := newDNSWorkloadDaemonConfig(t, cfg)
			attachment, err := srv.Attach(context.Background(), attach)
			require.NoError(t, err)
			t.Cleanup(func() { _, _ = srv.Detach(context.Background(), &apiv1.DetachRequest{Id: attachment.Id}) })
			require.NoError(t, srv.ReplaceDNSRules(attachment.Id, apiv1.DnsMode_DNS_MODE_DENYLIST, nil, nil))
			require.NoError(t, srv.SetFilterMode(attachment.Id, apiv1.PolicyMode_POLICY_MODE_ALLOWLIST))

			resolve := func(host string, qtype uint16) bool {
				t.Helper()
				req := new(dns.Msg)
				req.SetQuestion(host+".", qtype)
				resp, _, err := (&dns.Client{Timeout: 2 * time.Second}).Exchange(req, attachment.DnsAddress)
				require.NoError(t, err)
				return resp.Rcode == dns.RcodeSuccess
			}
			crawled := 0
			crawl := func() bool {
				crawled++
				return resolve(fmt.Sprintf("c%d.test", crawled), qtypes[crawled%2])
			}
			crawlFor := func(duration time.Duration) (answered int) {
				for end := time.Now().Add(duration); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
					if crawl() {
						answered++
					}
				}
				return answered
			}
			for crawl() {
				require.Less(t, crawled, 1000, "the planning allowance must run out")
			}
			for i := 1; i <= 6; i++ {
				require.Eventually(t, func() bool { return resolve(fmt.Sprintf("service%d.test", i), qtypes[(i-1)/3]) }, 10*time.Second, 50*time.Millisecond)
			}

			busy := []idleTraffic{{"stream", echo[1]}, {"stream", echo[4]}}
			open := func() error { return nil }
			if hook == "cgroup" {
				open = startIdleTraffic(t, workload, idleTraffic{"stream", echo[3]}, idleTraffic{"stream", echo[6]})
				busy = []idleTraffic{{"connect", echo[1]}, {"connect", echo[4]}, {"datagram", echo[2]}, {"datagram", echo[5]}}
			}
			stop := startIdleTraffic(t, workload, busy...)
			require.GreaterOrEqual(t, crawlFor(3*idleAfter), 10, "idle hosts must keep making room")
			require.NoError(t, stop(), "a host in use was evicted")

			reachable := func(i int) bool {
				return startIdleTraffic(t, workload, idleTraffic{"connect", echo[i]})() == nil
			}
			for _, flow := range busy {
				for i := range echo {
					if echo[i] == flow.address {
						require.True(t, reachable(i), "service %d was in use until now", i)
					}
				}
			}
			for _, i := range []int{3, 6} {
				require.False(t, reachable(i), "service %d must have made room", i)
			}
			require.NoError(t, open(), "cgroup hooks check no packet of an open connection")
			crawlFor(2 * idleAfter)
			for i := 1; i <= 6; i++ {
				require.False(t, reachable(i), "service %d is idle", i)
			}
		})
	}
}
