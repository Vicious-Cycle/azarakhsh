package router

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
)

const maxFakeIPEntries = 4096

// FakeIPPool maps domain names to virtual 198.18.0.0/15 addresses so clients
// can start TCP handshakes in 0ms without waiting for remote DNS resolution.
type FakeIPPool struct {
	mu      sync.RWMutex
	domToIP map[string]uint32
	ipToDom map[uint32]string
	order   []uint32
	cursor  uint32
}

var defaultFakeIP = NewFakeIPPool()

// DefaultFakeIP returns the process-wide FakeIP pool.
func DefaultFakeIP() *FakeIPPool { return defaultFakeIP }

// NewFakeIPPool creates a new FakeIP pool in 198.18.0.0/15.
func NewFakeIPPool() *FakeIPPool {
	return &FakeIPPool{
		domToIP: make(map[string]uint32, 256),
		ipToDom: make(map[uint32]string, 256),
		order:   make([]uint32, 0, 256),
		cursor:  1,
	}
}

func fakeIPBase() uint32 {
	// 198.18.0.0
	return (198 << 24) | (18 << 16)
}

func uint32ToIPv4(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func ipv4ToUint32(ip net.IP) (uint32, bool) {
	v4 := ip.To4()
	if v4 == nil {
		return 0, false
	}
	return binary.BigEndian.Uint32(v4), true
}

// IsFakeIP reports whether ip belongs to 198.18.0.0/15.
func IsFakeIP(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

// Assign returns a virtual IPv4 in 198.18.0.0/15 for domain.
func (p *FakeIPPool) Assign(domain string) net.IP {
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if dom == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if ipNum, ok := p.domToIP[dom]; ok {
		return uint32ToIPv4(ipNum)
	}

	if len(p.order) >= maxFakeIPEntries {
		evict := p.order[0]
		p.order = p.order[1:]
		if oldDom, ok := p.ipToDom[evict]; ok {
			delete(p.domToIP, oldDom)
			delete(p.ipToDom, evict)
		}
	}

	// 198.18.0.1 .. 198.19.255.254 (131070 usable addresses)
	const span = 131070
	ipNum := fakeIPBase() + (p.cursor%span + 1)
	p.cursor++
	for {
		if _, used := p.ipToDom[ipNum]; !used {
			break
		}
		ipNum = fakeIPBase() + (p.cursor%span + 1)
		p.cursor++
	}

	p.domToIP[dom] = ipNum
	p.ipToDom[ipNum] = dom
	p.order = append(p.order, ipNum)
	return uint32ToIPv4(ipNum)
}

// Lookup resolves a FakeIP string or net.IP back to its original domain.
func (p *FakeIPPool) Lookup(hostOrIP string) (string, bool) {
	ip := net.ParseIP(strings.TrimSpace(hostOrIP))
	if ip == nil || !IsFakeIP(ip) {
		return "", false
	}
	v, ok := ipv4ToUint32(ip)
	if !ok {
		return "", false
	}
	p.mu.RLock()
	dom, found := p.ipToDom[v]
	p.mu.RUnlock()
	return dom, found
}

// BuildDNSResponse builds a minimal DNS A-record response for query using FakeIP.
// Returns (nil, false) for non-A queries or malformed packets.
func (p *FakeIPPool) BuildDNSResponse(query []byte) ([]byte, bool) {
	if len(query) < 17 {
		return nil, false
	}
	// Parse QNAME starting at offset 12
	var labels []string
	i := 12
	for i < len(query) {
		l := int(query[i])
		i++
		if l == 0 {
			break
		}
		if l > 63 || i+l > len(query) {
			return nil, false
		}
		labels = append(labels, string(query[i:i+l]))
		i += l
	}
	if len(labels) == 0 || i+4 > len(query) {
		return nil, false
	}
	qtype := binary.BigEndian.Uint16(query[i : i+2])
	qclass := binary.BigEndian.Uint16(query[i+2 : i+4])
	if qtype != 1 || qclass != 1 { // only A IN
		return nil, false
	}
	qEnd := i + 4
	domain := strings.Join(labels, ".")
	fakeIP := p.Assign(domain)
	v4 := fakeIP.To4()
	if v4 == nil {
		return nil, false
	}

	resp := make([]byte, 0, qEnd+16)
	resp = append(resp, query[:qEnd]...)
	// Flags: QR=1, RD=copied, RA=1, RCODE=0
	resp[2] = 0x81 | (query[2] & 0x01)
	resp[3] = 0x80
	// QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 1)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)

	// Answer RR: pointer to QNAME (0xC00C), Type A (1), Class IN (1), TTL=1s, RDLENGTH=4, IP
	resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4)
	resp = append(resp, v4...)
	return resp, true
}
