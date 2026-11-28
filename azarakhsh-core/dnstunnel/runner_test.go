package dnstunnel

import (
	"testing"

	"azarakhsh-core/dnstunnel/config"
)

func TestDefaultBlackoutResolversNotEmpty(t *testing.T) {
	res := DefaultBlackoutResolvers()
	if len(res) < 10 {
		t.Fatalf("expected at least 10 blackout resolvers, got %d", len(res))
	}
}

func TestApplyAzarakhshMobileProfile(t *testing.T) {
	cfg := config.DefaultClientConfig()
	ApplyAzarakhshMobileProfile(&cfg)
	if cfg.PacketDuplicationCount != 2 {
		t.Fatalf("expected PacketDuplicationCount=2, got %d", cfg.PacketDuplicationCount)
	}
	if !cfg.MicroBurstTestEnabled || !cfg.AutoRemoveLowMTUServers {
		t.Fatalf("expected micro-burst and auto-remove low MTU to be enabled")
	}
}

func TestBuildDNSProbeQueryTXT(t *testing.T) {
	pkt := buildDNSProbeQuery("v.example.com")
	if len(pkt) < 20 {
		t.Fatalf("probe packet too short: %d", len(pkt))
	}
	// QTYPE=TXT (0x00, 0x10)
	if pkt[len(pkt)-4] != 0x00 || pkt[len(pkt)-3] != 0x10 {
		t.Fatalf("expected TXT QTYPE (0x0010), got %02x%02x", pkt[len(pkt)-4], pkt[len(pkt)-3])
	}
}
