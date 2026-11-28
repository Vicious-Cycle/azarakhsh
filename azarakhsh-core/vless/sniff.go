package vless

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
)

// SniffDomain recovers the real destination name from the first client bytes (TLS ClientHello SNI or HTTP Host),
// because the TUN layer only knows IP addresses. Returns "" when nothing usable is found.
func SniffDomain(b []byte) string {
	if len(b) < 6 {
		return ""
	}
	if b[0] == 0x16 {
		return validDomain(sniffSNI(b))
	}
	return validDomain(sniffHTTPHost(b))
}

// NeedMoreTLS reports whether b starts a TLS handshake record that is not fully received yet.
func NeedMoreTLS(b []byte) bool {
	if len(b) < 5 || b[0] != 0x16 {
		return false
	}
	return len(b) < 5+int(binary.BigEndian.Uint16(b[3:5])) && 5+int(binary.BigEndian.Uint16(b[3:5])) <= 20_000
}

func sniffSNI(b []byte) string {
	if len(b) < 5 || b[0] != 0x16 {
		return ""
	}
	rl := int(binary.BigEndian.Uint16(b[3:5]))
	b = b[5:]
	if len(b) > rl {
		b = b[:rl]
	}
	if len(b) < 4 || b[0] != 0x01 { // ClientHello
		return ""
	}
	b = b[4:]
	skip := func(n int) bool {
		if len(b) < n {
			return false
		}
		b = b[n:]
		return true
	}
	if !skip(2 + 32) || len(b) < 1 { // version + random
		return ""
	}
	if !skip(1 + int(b[0])) || len(b) < 2 { // session id
		return ""
	}
	if !skip(2 + int(binary.BigEndian.Uint16(b))) || len(b) < 1 { // cipher suites
		return ""
	}
	if !skip(1+int(b[0])) || len(b) < 2 { // compression
		return ""
	}
	el := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	if len(b) > el {
		b = b[:el]
	}
	for len(b) >= 4 {
		t := binary.BigEndian.Uint16(b)
		l := int(binary.BigEndian.Uint16(b[2:]))
		b = b[4:]
		if l > len(b) {
			return ""
		}
		if t == 0 { // server_name
			d := b[:l]
			if len(d) < 5 {
				return ""
			}
			d = d[2:] // list length
			if d[0] != 0 {
				return ""
			}
			nl := int(binary.BigEndian.Uint16(d[1:]))
			if 3+nl > len(d) {
				return ""
			}
			return string(d[3 : 3+nl])
		}
		b = b[l:]
	}
	return ""
}

var httpMethods = [][]byte{[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "), []byte("DELETE "), []byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT ")}

func sniffHTTPHost(b []byte) string {
	ok := false
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, m) {
			ok = true
			break
		}
	}
	if !ok {
		return ""
	}
	if i := bytes.Index(b, []byte("\r\n\r\n")); i >= 0 {
		b = b[:i]
	}
	for _, line := range bytes.Split(b, []byte("\r\n")) {
		if len(line) > 5 && bytes.EqualFold(line[:5], []byte("host:")) {
			h := strings.TrimSpace(string(line[5:]))
			if strings.HasPrefix(h, "[") {
				return ""
			}
			if i := strings.LastIndexByte(h, ':'); i >= 0 {
				h = h[:i]
			}
			return h
		}
	}
	return ""
}

func validDomain(s string) string {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if len(s) < 3 || len(s) > 253 || !strings.Contains(s, ".") || net.ParseIP(s) != nil {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return ""
		}
	}
	return s
}
