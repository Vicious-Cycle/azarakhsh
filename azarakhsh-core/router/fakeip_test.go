package router

import (
	"encoding/binary"
	"net"
	"testing"
)

func buildTestDNSQuery(domain string) []byte {
	pkt := make([]byte, 12)
	pkt[0] = 0xAB
	pkt[1] = 0xCD
	pkt[2] = 0x01 // RD
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	for _, lbl := range []string{"www", "example", "com"} {
		pkt = append(pkt, byte(len(lbl)))
		pkt = append(pkt, lbl...)
	}
	_ = domain
	pkt = append(pkt, 0, 0, 1, 0, 1) // QTYPE=A, QCLASS=IN
	return pkt
}

func TestFakeIPAssignAndLookup(t *testing.T) {
	p := NewFakeIPPool()
	ip1 := p.Assign("Example.COM")
	ip2 := p.Assign("example.com.")
	if !ip1.Equal(ip2) {
		t.Fatalf("expected same FakeIP for same domain, got %v vs %v", ip1, ip2)
	}
	if !IsFakeIP(ip1) {
		t.Fatalf("expected 198.18.0.0/15, got %v", ip1)
	}
	dom, ok := p.Lookup(ip1.String())
	if !ok || dom != "example.com" {
		t.Fatalf("lookup failed: ok=%v dom=%q", ok, dom)
	}
}

func TestFakeIPBuildDNSResponse(t *testing.T) {
	p := NewFakeIPPool()
	q := buildTestDNSQuery("www.example.com")
	resp, ok := p.BuildDNSResponse(q)
	if !ok || len(resp) < len(q)+16 {
		t.Fatalf("BuildDNSResponse failed: ok=%v len=%d", ok, len(resp))
	}
	if resp[0] != 0xAB || resp[1] != 0xCD {
		t.Fatalf("txid mismatch")
	}
	ipBytes := resp[len(resp)-4:]
	ip := net.IPv4(ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3])
	dom, found := p.Lookup(ip.String())
	if !found || dom != "www.example.com" {
		t.Fatalf("reverse lookup failed for %v: found=%v dom=%q", ip, found, dom)
	}
}
