package config

import (
	"strings"
	"testing"
	"time"
)

func TestDNSEvictIdleAfterIsOptIn(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DNS.EvictIdleAfter != 0 {
		t.Fatalf("dns.evict_idle_after = %s, want 0", cfg.DNS.EvictIdleAfter)
	}
	t.Setenv("NETFENCE_DNS_EVICT_IDLE_AFTER", "5m")
	if cfg, err = Load(""); err != nil || cfg.DNS.EvictIdleAfter != 5*time.Minute {
		t.Fatalf("dns.evict_idle_after = %v, %v, want 5m", cfg, err)
	}
	invalid := validBase()
	for _, short := range []time.Duration{-time.Second, time.Second - 1} {
		invalid.DNS.EvictIdleAfter = short
		if err := invalid.Validate(); err == nil || !strings.Contains(err.Error(), "dns.evict_idle_after") {
			t.Fatalf("%s should name its setting, got %v", short, err)
		}
	}
}
