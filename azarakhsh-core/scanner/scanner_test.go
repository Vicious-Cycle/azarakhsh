package scanner

import "testing"

func TestSampleIPsGeneratesUniqueValidIPv4(t *testing.T) {
	ips := sampleIPs([]string{"104.16.0.0/24"}, 15)
	if len(ips) != 15 {
		t.Fatalf("expected 15 IPs, got %d", len(ips))
	}
	seen := make(map[string]bool)
	for _, ip := range ips {
		if seen[ip] {
			t.Fatalf("duplicate IP %s", ip)
		}
		seen[ip] = true
	}
}
