// Package vless is a small VLESS client built into the Azarakhsh core.
//
// Supported: VLESS over TCP / WebSocket / HTTPUpgrade, with TLS, REALITY, or plain,
// xtls-rprx-vision flow, TCP and UDP (cmd 2), Clean-IP dialing, and TLS ClientHello fragmentation.
package vless

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Link is a parsed vless:// share link.
type Link struct {
	UUID        [16]byte
	Host        string
	Port        int
	Name        string
	Security    string // "none" | "tls" | "reality"
	Network     string // "tcp" | "ws" | "httpupgrade" | "grpc"
	ServiceName string // gRPC serviceName
	GrpcMode    string // gRPC mode ("gun" | "multi")
	Flow        string // "" | "xtls-rprx-vision"
	SNI         string
	HostHdr     string // HTTP Host header for ws / httpupgrade
	Path        string // request-URI (may carry a query string, e.g. /ws?ed=2560&proxyip=1.2.3.4)
	ALPN        []string
	Insecure    bool
	PublicKey   []byte // REALITY x25519 public key (32 bytes)
	ShortID     []byte // REALITY shortId (<= 8 bytes)
	Fingerprint string // uTLS fingerprint (chrome, firefox, safari, ios, android, random)
	SpiderX     string // REALITY spiderX
	ECHConfig   []byte // Encrypted ClientHello (ech=base64)
}

// ErrUnsupported is returned (wrapped) for links this core deliberately does not run.
var ErrUnsupported = errors.New("unsupported vless option")

func parseUUID(s string) ([16]byte, error) {
	var out [16]byte
	h := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(h) != 32 {
		return out, fmt.Errorf("bad uuid %q", s)
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return out, fmt.Errorf("bad uuid %q", s)
	}
	copy(out[:], b)
	return out, nil
}

func decodeRealityPubKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("missing reality publicKey (pbk)")
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("invalid reality publicKey (expected 32-byte base64)")
}

func decodeShortID(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if len(s)%2 != 0 {
		s = "0" + s
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) > 8 {
		return nil, errors.New("invalid reality shortId (expected <= 16 hex chars)")
	}
	return b, nil
}

// ParseLink parses vless://uuid@host:port?query#name.
func ParseLink(raw string) (*Link, error) {
	raw = strings.TrimSpace(raw)
	if i := strings.IndexAny(raw, "\r\n"); i >= 0 {
		raw = raw[:i]
	}
	if len(raw) < 8 || !strings.EqualFold(raw[:8], "vless://") {
		return nil, errors.New("not a vless:// link")
	}
	u, err := url.Parse("vless://" + raw[8:])
	if err != nil {
		return nil, fmt.Errorf("bad link: %w", err)
	}
	if u.User == nil {
		return nil, errors.New("missing uuid")
	}
	id, err := parseUUID(u.User.Username())
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("missing host")
	}
	port := 443
	if ps := u.Port(); ps != "" {
		port, err = strconv.Atoi(ps)
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New("bad port")
		}
	}
	q := u.Query()
	l := &Link{UUID: id, Host: host, Port: port, Name: u.Fragment}

	if enc := strings.ToLower(q.Get("encryption")); enc != "" && enc != "none" {
		return nil, fmt.Errorf("%w: encryption=%s", ErrUnsupported, enc)
	}

	flow := strings.ToLower(strings.TrimSpace(q.Get("flow")))
	switch flow {
	case "", "none":
		l.Flow = ""
	case "xtls-rprx-vision", "xtls-rprx-vision-udp443":
		l.Flow = "xtls-rprx-vision"
	default:
		return nil, fmt.Errorf("%w: flow=%s", ErrUnsupported, flow)
	}

	switch sec := strings.ToLower(q.Get("security")); sec {
	case "", "none":
		l.Security = "none"
	case "tls":
		l.Security = "tls"
	case "reality":
		l.Security = "reality"
		pbk, err := decodeRealityPubKey(q.Get("pbk"))
		if err != nil {
			return nil, err
		}
		sid, err := decodeShortID(q.Get("sid"))
		if err != nil {
			return nil, err
		}
		l.PublicKey = pbk
		l.ShortID = sid
		l.Fingerprint = strings.ToLower(strings.TrimSpace(q.Get("fp")))
		l.SpiderX = q.Get("spx")
	default:
		return nil, fmt.Errorf("%w: security=%s", ErrUnsupported, sec)
	}

	switch t := strings.ToLower(q.Get("type")); t {
	case "", "tcp", "raw":
		l.Network = "tcp"
		if q.Get("headerType") != "" && !strings.EqualFold(q.Get("headerType"), "none") {
			return nil, fmt.Errorf("%w: tcp headerType=%s", ErrUnsupported, q.Get("headerType"))
		}
	case "ws":
		l.Network = "ws"
	case "httpupgrade":
		l.Network = "httpupgrade"
	case "xhttp", "splithttp":
		l.Network = "xhttp"
	case "grpc":
		l.Network = "grpc"
		l.ServiceName = strings.Trim(q.Get("serviceName"), "/")
		if l.ServiceName == "" {
			l.ServiceName = "GunService"
		}
		l.GrpcMode = strings.ToLower(strings.TrimSpace(q.Get("mode")))
	default:
		return nil, fmt.Errorf("%w: type=%s (only tcp / ws / httpupgrade / grpc)", ErrUnsupported, t)
	}

	l.SNI = q.Get("sni")
	if l.SNI == "" {
		l.SNI = q.Get("peer")
	}
	l.HostHdr = q.Get("host")
	l.Path = q.Get("path")
	if l.Path == "" {
		l.Path = "/"
	}
	if !strings.HasPrefix(l.Path, "/") {
		l.Path = "/" + l.Path
	}
	if a := q.Get("alpn"); a != "" {
		for _, p := range strings.Split(a, ",") {
			if p = strings.TrimSpace(p); p != "" {
				l.ALPN = append(l.ALPN, p)
			}
		}
	}
	if v := q.Get("allowInsecure"); v == "1" || strings.EqualFold(v, "true") {
		l.Insecure = true
	}
	if v := q.Get("insecure"); v == "1" || strings.EqualFold(v, "true") {
		l.Insecure = true
	}
	if echRaw := strings.TrimSpace(q.Get("ech")); echRaw != "" {
		if b, err := base64.StdEncoding.DecodeString(echRaw); err == nil {
			l.ECHConfig = b
		} else if b, err := base64.RawStdEncoding.DecodeString(echRaw); err == nil {
			l.ECHConfig = b
		} else if b, err := base64.RawURLEncoding.DecodeString(echRaw); err == nil {
			l.ECHConfig = b
		}
	}
	return l, nil
}

// serverName is the TLS SNI to present.
func (l *Link) serverName() string {
	switch {
	case l.SNI != "":
		return l.SNI
	case l.HostHdr != "":
		return l.HostHdr
	default:
		return l.Host
	}
}

// httpHost is the HTTP Host header for ws / httpupgrade.
func (l *Link) httpHost() string {
	switch {
	case l.HostHdr != "":
		return l.HostHdr
	case l.SNI != "":
		return l.SNI
	default:
		return l.Host
	}
}
