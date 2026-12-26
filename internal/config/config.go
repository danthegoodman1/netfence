package config

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/spf13/viper"
)

type Config struct {
	DNS          DNSConfig          `mapstructure:"dns"`
	Filter       FilterConfig       `mapstructure:"filter"`
	ControlPlane ControlPlaneConfig `mapstructure:"control_plane"`
	DataDir      string             `mapstructure:"data_dir"`
	LogLevel     string             `mapstructure:"log_level"`
	Socket       string             `mapstructure:"socket"`
	// SocketGroup is the Unix group name or numeric GID allowed to use the
	// mode-0660 local control socket. Empty keeps the daemon's effective GID.
	SocketGroup string            `mapstructure:"socket_group"`
	Metadata    map[string]string `mapstructure:"metadata"`
	// TTLJanitorInterval is how often the daemon checks attachments for
	// expired TTL'd rules and removes them from the eBPF filters. It bounds
	// how long past its TTL an entry can linger. Zero (or unset) falls back
	// to the default of 1s — it does NOT disable the janitor.
	TTLJanitorInterval time.Duration `mapstructure:"ttl_janitor_interval"`
}

type DNSConfig struct {
	// Zero selects the defaults: 128/4096 active queries, 384/4096 queries
	// waiting for an active slot, and 32/1024 accepted TCP connections per
	// attachment/daemon, with a 5s query deadline that covers the wait.
	MaxConcurrentQueries    int `mapstructure:"max_concurrent_queries"`
	MaxGlobalQueries        int `mapstructure:"max_global_queries"`
	MaxWaitingQueries       int `mapstructure:"max_waiting_queries"`
	MaxGlobalWaitingQueries int `mapstructure:"max_global_waiting_queries"`
	// DisableQueryWaiting rejects queries beyond the active limits at once and
	// keeps the kernel's default receive buffer.
	DisableQueryWaiting     bool          `mapstructure:"disable_query_waiting"`
	MaxTCPConnections       int           `mapstructure:"max_tcp_connections"`
	MaxGlobalTCPConnections int           `mapstructure:"max_global_tcp_connections"`
	QueryTimeout            time.Duration `mapstructure:"query_timeout"`
	ListenAddr              string        `mapstructure:"listen_addr"`
	PortMin                 int           `mapstructure:"port_min"`
	PortMax                 int           `mapstructure:"port_max"`
	Upstream                string        `mapstructure:"upstream"`
	// MinFilterTTL is the minimum lifetime a DNS-resolved IP stays in the
	// eBPF filter, regardless of a smaller DNS record TTL (the filter
	// deadline is max(record TTL, this floor)). Prevents tiny record TTLs
	// from churning the rule maps. Zero (or unset) falls back to the default
	// of 60s — it does NOT disable the floor.
	MinFilterTTL time.Duration `mapstructure:"min_filter_ttl"`
	// MaxIPsPerFamily is the default and hard ceiling for one attachment's
	// logical DNS-derived IPv4 and IPv6 working sets. Zero derives the ceiling
	// from filter.max_dns_rule_entries (4096 when that setting is also zero).
	// Pressure reclaims expired ownership first, then uses deterministic,
	// collateral-aware DNS LRU within the rolling churn budget. If no eligible
	// state or budget remains, the response is rejected as SERVFAIL and the
	// admitted working set is preserved.
	MaxIPsPerFamily int `mapstructure:"max_ips_per_family"`
	// MaxIPsPerResponse bounds unique A/AAAA addresses admitted for one DNS
	// response. Zero uses the safe default (64).
	MaxIPsPerResponse int `mapstructure:"max_ips_per_response"`
	// MaxIPsPerPolicyDomain bounds the unique addresses owned by one matched
	// authorization owner (an explicit allow domain, implicit DENYLIST query
	// owner, or proxy query owner). Zero uses the safe default (1024, capped by
	// the aggregate exact-tier capacity).
	MaxIPsPerPolicyDomain int `mapstructure:"max_ips_per_policy_domain"`
	// MaxTrackedDomains bounds the union of normalized configured policy-rule
	// domains and live query-domain ownership metadata per attachment. Zero uses
	// the safe default (1024).
	MaxTrackedDomains int `mapstructure:"max_tracked_domains"`
	// MaxOwnershipEdges bounds (query domain, policy owner, IP) TTL records.
	// Zero uses the safe default (8192).
	MaxOwnershipEdges int `mapstructure:"max_ownership_edges"`
	// MaxChurnUnits is the daemon ceiling for one attachment's rolling DNS
	// admission/eviction budget and normalized slow-planning work allowance. A
	// new physical exact key and an unexpired LRU eviction each cost one mutation
	// unit. Expensive ownership-graph attempts use stable work units committed
	// before projection and retained even if planning or the filter later fails.
	// Zero uses the safe default (8192).
	MaxChurnUnits int `mapstructure:"max_churn_units"`
	// ChurnWindow is the daemon-global rolling budget window. It is fixed for
	// the daemon generation so a control-plane update cannot silently weaken
	// rate limiting by shortening the window. Zero uses one minute.
	ChurnWindow time.Duration `mapstructure:"churn_window"`
	// EvictIdleAfter lets new hosts replace old ones after the slow-planning work
	// allowance is spent, until the churn budget runs out too. Only hosts which
	// nobody has resolved and the workload has not used for this long give way,
	// and an address may leave the filter before its TTL ends. The allowance then
	// spares hosts in use as well. It applies to attachments created while it is
	// set. Zero, the default, returns SERVFAIL instead.
	EvictIdleAfter time.Duration `mapstructure:"evict_idle_after"`
}

type FilterConfig struct {
	// MaxRuleEntries sets the capacity of each eBPF rule map
	// (allowed/denied, IPv4/IPv6) per attachment at filter load time.
	// Zero (or unset) keeps the compiled-in default of 4096. This is
	// load-time map sizing only; it has no per-packet cost.
	MaxRuleEntries int `mapstructure:"max_rule_entries"`
	// MaxDNSRuleEntries sets the capacity of each exact DNS-derived host
	// allow map (IPv4 and IPv6) per attachment. It is deliberately independent
	// from MaxRuleEntries so regenerable DNS entries can never consume or evict
	// authoritative CIDR/deny capacity. Zero keeps the compiled default 4096.
	// This is load-time sizing; existing pinned maps cannot be resized in place.
	MaxDNSRuleEntries int `mapstructure:"max_dns_rule_entries"`
	// BPFPinDir is the bpffs directory the daemon pins each attachment's BPF
	// links and maps under (one subdirectory per attachment ID). Pinned state
	// is held by the kernel independent of the daemon process: enforcement
	// (and the rule set) survives daemon crashes, stops, and upgrades, and is
	// re-adopted on the next start. Default /sys/fs/bpf/netfence. An explicit
	// empty string disables pinning (BPF state dies with the process — every
	// daemon stop becomes fail-open).
	BPFPinDir string `mapstructure:"bpf_pin_dir"`
	// DetachOnStop controls what a daemon stop (SIGTERM/SIGINT) does with
	// attached filters. Default false: filters stay attached via their bpffs
	// pins and the kernel KEEPS ENFORCING the last-known policy while the
	// daemon is down (fail-closed; the next start re-adopts them). Set true
	// to detach filters and remove their pins on stop, leaving traffic
	// unfiltered while the daemon is down (fail-open).
	DetachOnStop bool `mapstructure:"detach_on_stop"`
}

type ControlPlaneConfig struct {
	URL string `mapstructure:"url"`
	// TLS configures transport security for the control-plane connection.
	// The presence of the block (even empty: `tls: {}`) enables TLS; an
	// empty/absent `ca` verifies the server against the system root pool.
	// When a URL is set, either this block or `insecure: true` MUST be
	// configured — there is no implicit-plaintext default (fail closed).
	TLS *ControlPlaneTLSConfig `mapstructure:"tls"`
	// Insecure explicitly opts into a plaintext (unencrypted,
	// unauthenticated) control-plane connection, e.g. for local
	// development. Mutually exclusive with the tls block.
	Insecure bool `mapstructure:"insecure"`
	// AuthToken, if set, is sent as `authorization: Bearer <token>`
	// metadata on every control-plane RPC. It is refused on a plaintext
	// channel unless `insecure: true` was explicitly set.
	AuthToken string `mapstructure:"auth_token"`
	// SubscribeAckTimeout is how long to wait for the control plane to acknowledge
	// a new subscription with initial config. If the timeout is reached, the
	// attachment is detached. Set to 0 to disable (attach proceeds without waiting).
	SubscribeAckTimeout time.Duration `mapstructure:"subscribe_ack_timeout"`
	// KeepaliveTime is how long the control-plane connection may be idle
	// before the daemon sends an HTTP/2 keepalive ping; KeepaliveTimeout is
	// how long it waits for the ping ack before declaring the peer dead and
	// reconnecting. Together they bound dead-peer detection to roughly
	// keepalive_time + keepalive_timeout instead of the kernel's
	// multi-minute TCP timeout. Zero (or unset) falls back to the defaults
	// of 30s / 10s — it does NOT disable keepalive. Note that gRPC clamps
	// the ping interval to a 10s client-side minimum, and the control plane
	// must permit this cadence in its keepalive enforcement policy.
	KeepaliveTime    time.Duration `mapstructure:"keepalive_time"`
	KeepaliveTimeout time.Duration `mapstructure:"keepalive_timeout"`
	// ReconnectBackoffMax caps the jittered exponential backoff between
	// control-plane reconnect attempts (starts at 1s, doubles, ±20%
	// jitter; resets to the floor only after a connection stayed healthy).
	// Zero (or unset) falls back to the default of 30s — it does NOT
	// disable the backoff.
	ReconnectBackoffMax time.Duration `mapstructure:"reconnect_backoff_max"`
}

// ControlPlaneTLSConfig configures TLS for the control-plane channel. Each
// certificate/key field accepts either a filesystem path or inline PEM
// (detected by a "-----BEGIN" marker).
type ControlPlaneTLSConfig struct {
	// CA is the certificate authority bundle used to verify the
	// control-plane server certificate. Empty uses the system root pool.
	CA string `mapstructure:"ca"`
	// Cert and Key are the daemon's client certificate and private key.
	// Setting both enables mTLS (the daemon presents the cert to the
	// server); setting only one is a config error.
	Cert string `mapstructure:"cert"`
	Key  string `mapstructure:"key"`
	// ServerName overrides the hostname used to verify the server
	// certificate (SNI), e.g. when dialing an IP address.
	ServerName string `mapstructure:"server_name"`
}

func Load(configPath string) (*Config, error) {
	v := viper.New()

	v.SetDefault("dns.listen_addr", "127.0.0.1")
	v.SetDefault("dns.port_min", 11000)
	v.SetDefault("dns.port_max", 11500)
	v.SetDefault("dns.upstream", "8.8.8.8:53")
	v.SetDefault("dns.evict_idle_after", 0)
	v.SetDefault("log_level", "info")
	v.SetDefault("data_dir", "/var/lib/netfence")
	v.SetDefault("socket", "/var/run/netfence.sock")
	v.SetDefault("socket_group", "")
	v.SetDefault("dns.min_filter_ttl", 60*time.Second)
	v.SetDefault("dns.max_churn_units", 8192)
	v.SetDefault("dns.churn_window", time.Minute)
	v.SetDefault("dns.disable_query_waiting", false)
	v.SetDefault("filter.max_rule_entries", 4096)
	v.SetDefault("filter.max_dns_rule_entries", 4096)
	v.SetDefault("filter.bpf_pin_dir", "/sys/fs/bpf/netfence")
	v.SetDefault("filter.detach_on_stop", false)
	v.SetDefault("control_plane.subscribe_ack_timeout", 5*time.Second)
	v.SetDefault("control_plane.keepalive_time", 30*time.Second)
	v.SetDefault("control_plane.keepalive_timeout", 10*time.Second)
	v.SetDefault("control_plane.reconnect_backoff_max", 30*time.Second)
	v.SetDefault("ttl_janitor_interval", time.Second)

	v.SetEnvPrefix("NETFENCE")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	if configPath != "" {
		v.SetConfigFile(configPath)
		if err := v.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("reading config file: %w", err)
		}
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshaling config: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validating config: %w", err)
	}

	return &cfg, nil
}

func (c *Config) Validate() error {
	if c.Filter.BPFPinDir != "" && c.DataDir == "" {
		return fmt.Errorf("data_dir must be durable when filter.bpf_pin_dir is enabled; disable pinning explicitly for ephemeral operation")
	}
	if c.DNS.PortMin > c.DNS.PortMax {
		return fmt.Errorf("dns.port_min (%d) must be <= dns.port_max (%d)", c.DNS.PortMin, c.DNS.PortMax)
	}
	if c.DNS.PortMin < 1 || c.DNS.PortMax > 65535 {
		return fmt.Errorf("dns port range must be within 1-65535")
	}
	if c.TTLJanitorInterval < 0 {
		return fmt.Errorf("ttl_janitor_interval must not be negative")
	}
	if c.DNS.MinFilterTTL < 0 {
		return fmt.Errorf("dns.min_filter_ttl must not be negative")
	}
	if c.DNS.ChurnWindow < 0 {
		return fmt.Errorf("dns.churn_window must not be negative")
	}
	if c.DNS.EvictIdleAfter != 0 && c.DNS.EvictIdleAfter < time.Second {
		return fmt.Errorf("dns.evict_idle_after must be zero or at least 1s, the resolution of the recorded uses")
	}
	if c.DNS.QueryTimeout < 0 {
		return fmt.Errorf("dns.query_timeout must not be negative")
	}
	for _, field := range []struct {
		name  string
		value int
	}{
		{"dns.max_concurrent_queries", c.DNS.MaxConcurrentQueries},
		{"dns.max_global_queries", c.DNS.MaxGlobalQueries},
		{"dns.max_waiting_queries", c.DNS.MaxWaitingQueries},
		{"dns.max_global_waiting_queries", c.DNS.MaxGlobalWaitingQueries},
		{"dns.max_tcp_connections", c.DNS.MaxTCPConnections},
		{"dns.max_global_tcp_connections", c.DNS.MaxGlobalTCPConnections},
		{"dns.max_ips_per_family", c.DNS.MaxIPsPerFamily},
		{"dns.max_ips_per_response", c.DNS.MaxIPsPerResponse},
		{"dns.max_ips_per_policy_domain", c.DNS.MaxIPsPerPolicyDomain},
		{"dns.max_tracked_domains", c.DNS.MaxTrackedDomains},
		{"dns.max_ownership_edges", c.DNS.MaxOwnershipEdges},
		{"dns.max_churn_units", c.DNS.MaxChurnUnits},
	} {
		name, value := field.name, field.value
		if value < 0 || int64(value) > math.MaxUint32 {
			return fmt.Errorf("%s must be between 0 (default) and %d", name, uint32(math.MaxUint32))
		}
	}
	// 0 means "use the compiled-in default" (4096); anything else must fit
	// the kernel's u32 max_entries without truncation.
	if c.Filter.MaxRuleEntries < 0 || int64(c.Filter.MaxRuleEntries) > math.MaxUint32 {
		return fmt.Errorf("filter.max_rule_entries must be between 0 (default) and %d", uint32(math.MaxUint32))
	}
	if c.Filter.MaxDNSRuleEntries < 0 || int64(c.Filter.MaxDNSRuleEntries) > math.MaxUint32 {
		return fmt.Errorf("filter.max_dns_rule_entries must be between 0 (default) and %d", uint32(math.MaxUint32))
	}
	exactCapacity := c.Filter.MaxDNSRuleEntries
	if exactCapacity == 0 {
		exactCapacity = 4096
	}
	logicalPerFamily := c.DNS.MaxIPsPerFamily
	if logicalPerFamily == 0 {
		logicalPerFamily = exactCapacity
	}
	if logicalPerFamily > exactCapacity {
		return fmt.Errorf("dns.max_ips_per_family (%d) must not exceed the effective filter.max_dns_rule_entries capacity (%d)", logicalPerFamily, exactCapacity)
	}
	aggregate := int64(logicalPerFamily) * 2
	if c.DNS.MaxIPsPerResponse > 0 && int64(c.DNS.MaxIPsPerResponse) > aggregate {
		return fmt.Errorf("dns.max_ips_per_response (%d) must not exceed the aggregate logical exact-tier capacity (%d)", c.DNS.MaxIPsPerResponse, aggregate)
	}
	if c.DNS.MaxIPsPerPolicyDomain > 0 && int64(c.DNS.MaxIPsPerPolicyDomain) > aggregate {
		return fmt.Errorf("dns.max_ips_per_policy_domain (%d) must not exceed the aggregate logical exact-tier capacity (%d)", c.DNS.MaxIPsPerPolicyDomain, aggregate)
	}
	effectiveEdges := c.DNS.MaxOwnershipEdges
	if effectiveEdges == 0 {
		effectiveEdges = 8192
	}
	if c.DNS.MaxIPsPerResponse > 0 && c.DNS.MaxIPsPerResponse > effectiveEdges {
		return fmt.Errorf("dns.max_ips_per_response (%d) must not exceed dns.max_ownership_edges (%d)", c.DNS.MaxIPsPerResponse, effectiveEdges)
	}
	return c.ControlPlane.validate()
}

// validate enforces the control-plane transport-security invariants. The
// key one is fail-closed: a configured URL with neither `tls` nor
// `insecure: true` is rejected instead of silently dialing plaintext (the
// pre-4A behavior). An empty URL (no control plane) is always valid.
func (c *ControlPlaneConfig) validate() error {
	if c.URL != "" {
		if c.TLS == nil && !c.Insecure {
			return fmt.Errorf("control_plane.url is set but transport security is not configured: set control_plane.tls (ca/cert/key/server_name; an empty block uses system roots) or explicitly opt into plaintext with control_plane.insecure: true")
		}
		if c.TLS != nil && c.Insecure {
			return fmt.Errorf("control_plane.tls and control_plane.insecure are mutually exclusive")
		}
	}
	if c.TLS != nil && (c.TLS.Cert == "") != (c.TLS.Key == "") {
		return fmt.Errorf("control_plane.tls.cert and control_plane.tls.key must be set together (both present enables mTLS)")
	}
	if c.KeepaliveTime < 0 {
		return fmt.Errorf("control_plane.keepalive_time must not be negative")
	}
	if c.KeepaliveTimeout < 0 {
		return fmt.Errorf("control_plane.keepalive_timeout must not be negative")
	}
	if c.ReconnectBackoffMax < 0 {
		return fmt.Errorf("control_plane.reconnect_backoff_max must not be negative")
	}
	return nil
}

func (c *Config) DBPath() string {
	if c.DataDir == "" {
		return ":memory:"
	}
	return c.DataDir + "/netfence.db"
}
