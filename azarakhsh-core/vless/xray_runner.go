package vless

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	coreserial "github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
)

// XraySummary holds human-readable metadata about the started Xray outbound.
type XraySummary struct {
	Host     string
	Port     int
	Network  string
	Security string
	Protocol string
	Version  string
}

// PoolEntry represents one proxy share link with an optional clean IP override.
type PoolEntry struct {
	URL   string `json:"url"`
	Clean string `json:"clean,omitempty"`
}

// FragmentConfig configures Xray finalmask TCP fragmentation (matching v2rayNG defaults).
type FragmentConfig struct {
	Enabled  bool
	Packets  string // "auto", "tlshello", "1-3", etc.
	Length   string // default "50-100"
	Interval string // default "10-20"
	MaxSplit string // default "10"
}

// MuxConfig configures Xray Mux and XUDP (matching v2rayNG).
type MuxConfig struct {
	Enabled         bool
	Concurrency     int    // default 8; -1 when VLESS flow is set
	XudpConcurrency int    // default 16
	XudpProxyUDP443 string // "reject", "allow", "skip"
}

// XrayRuntimeOptions bundles optional Xray runtime tuning parameters.
type XrayRuntimeOptions struct {
	Fragment FragmentConfig
	Mux      MuxConfig
	FakeDNS  bool
	LogLevel string
}

// PingTask is a single JSON-line probe request for RunPingBatch*.
type PingTask struct {
	ID    int64  `json:"id"`
	URL   string `json:"url"`
	Clean string `json:"clean,omitempty"`
}

// PingResult is a single JSON-line probe response from RunPingBatch*.
type PingResult struct {
	ID  int64  `json:"id"`
	Ms  int    `json:"ms"`
	Err string `json:"err,omitempty"`
}

// InstallAndroidResolver configures net.DefaultResolver for Android (no /etc/resolv.conf).
// It rotates over the device's real DNS servers from AZX_DNS, then public fallback resolvers.
func InstallAndroidResolver() {
	var servers []string
	seen := make(map[string]bool)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(strings.Trim(s, "[]"), "53")
		}
		if !seen[s] {
			seen[s] = true
			servers = append(servers, s)
		}
	}
	for _, s := range strings.Split(os.Getenv("AZX_DNS"), ",") {
		add(s)
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"} {
		add(s)
	}
	var counter uint32
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			var last error
			for i := 0; i < len(servers); i++ {
				idx := int(atomic.AddUint32(&counter, 1)) % len(servers)
				c, err := d.DialContext(ctx, network, servers[idx])
				if err == nil {
					return c, nil
				}
				last = err
			}
			return nil, last
		},
	}
}

// parseQueryPreservingPlus parses URL query parameters without turning literal '+' into spaces,
// preventing silent corruption of base64 keys (pbk, sid, spx), passwords, and WS/XHTTP paths.
func parseQueryPreservingPlus(rawQuery string) url.Values {
	out := make(url.Values)
	if rawQuery == "" {
		return out
	}
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		k, v, hasEq := strings.Cut(pair, "=")
		if !hasEq {
			continue
		}
		dk, err := url.QueryUnescape(strings.ReplaceAll(k, "+", "%2B"))
		if err != nil {
			dk = k
		}
		dv, err := url.QueryUnescape(strings.ReplaceAll(v, "+", "%2B"))
		if err != nil {
			dv = v
		}
		out.Add(dk, dv)
	}
	return out
}

func sanitizeHTTPHeaderHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if idx := strings.IndexAny(h, "/?#"); idx >= 0 {
		h = h[:idx]
	}
	return strings.TrimSpace(h)
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseBoolQuery(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func isDomainName(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	return h != "" && net.ParseIP(h) == nil
}

func resolveDialTarget(origHost string, origPort int, cleanAddr string) (string, int) {
	c := strings.TrimSpace(cleanAddr)
	if c == "" {
		return origHost, origPort
	}
	if h, pStr, err := net.SplitHostPort(c); err == nil && h != "" {
		if p, err := strconv.Atoi(pStr); err == nil && p > 0 && p <= 65535 {
			return h, p
		}
		return h, origPort
	}
	c = strings.TrimPrefix(strings.TrimSuffix(c, "]"), "[")
	return c, origPort
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	return base64.StdEncoding.DecodeString(s)
}

func parsePort(raw string, fallback int) (int, error) {
	if raw == "" {
		return fallback, nil
	}
	p, err := strconv.Atoi(raw)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", raw)
	}
	return p, nil
}

func (f FragmentConfig) normalized(security string) (packets, length, interval, maxSplit string) {
	packets = strings.TrimSpace(f.Packets)
	if packets == "" || strings.EqualFold(packets, "auto") {
		packets = "tlshello"
	}
	if security == "reality" && strings.EqualFold(packets, "tlshello") {
		packets = "1-3"
	}
	length = strings.TrimSpace(f.Length)
	if length == "" {
		length = "50-100"
	}
	interval = strings.TrimSpace(f.Interval)
	if interval == "" {
		interval = "10-20"
	}
	maxSplit = strings.TrimSpace(f.MaxSplit)
	if maxSplit == "" {
		maxSplit = "10"
	}
	return
}

// applyFinalMaskFragment matches v2rayNG CoreOutboundBuilder.updateOutboundFragment.
func applyFinalMaskFragment(streamSettings map[string]any, security string, frag FragmentConfig) {
	if !frag.Enabled || (security != "tls" && security != "reality") {
		return
	}
	packets, length, interval, maxSplit := frag.normalized(security)
	streamSettings["finalmask"] = map[string]any{
		"tcp": []map[string]any{
			{
				"type": "fragment",
				"settings": map[string]any{
					"packets":  packets,
					"length":   length,
					"delay":    interval,
					"maxSplit": maxSplit,
				},
			},
		},
		"udp": []map[string]any{
			{
				"type": "noise",
				"settings": map[string]any{
					"noise": []map[string]any{
						{
							"rand":  "10-20",
							"delay": "10-16",
						},
					},
				},
			},
		},
	}
}

// buildTransportAndTLS mirrors v2rayNG CoreOutboundBuilder.populateTransportSettings + populateTlsSettings.
func buildTransportAndTLS(
	network, security, origHost string,
	q url.Values,
	streamSettings map[string]any,
	fragment FragmentConfig,
) {
	headerHost := sanitizeHTTPHeaderHost(q.Get("host"))
	sniParam := strings.TrimSpace(q.Get("sni"))

	effectiveHost := headerHost
	if effectiveHost == "" && isDomainName(sniParam) {
		effectiveHost = sniParam
	}
	if effectiveHost == "" && isDomainName(origHost) {
		effectiveHost = origHost
	}

	switch network {
	case "xhttp":
		path := strings.TrimSpace(q.Get("path"))
		if path == "" {
			path = "/"
		}
		mode := strings.ToLower(strings.TrimSpace(q.Get("mode")))
		if mode == "" {
			mode = "auto"
		}
		xhttpCfg := map[string]any{
			"path": path,
			"mode": mode,
		}
		if effectiveHost != "" {
			xhttpCfg["host"] = effectiveHost
		}
		if extraRaw := strings.TrimSpace(q.Get("extra")); extraRaw != "" {
			var extraObj any
			if err := json.Unmarshal([]byte(extraRaw), &extraObj); err == nil {
				xhttpCfg["extra"] = extraObj
			}
		}
		streamSettings["xhttpSettings"] = xhttpCfg

	case "ws":
		path := strings.TrimSpace(q.Get("path"))
		if path == "" {
			path = "/"
		}
		wsCfg := map[string]any{
			"path": path,
		}
		if effectiveHost != "" {
			wsCfg["host"] = effectiveHost
		}
		streamSettings["wsSettings"] = wsCfg

	case "httpupgrade":
		path := strings.TrimSpace(q.Get("path"))
		if path == "" {
			path = "/"
		}
		huCfg := map[string]any{
			"path": path,
		}
		if effectiveHost != "" {
			huCfg["host"] = effectiveHost
		}
		streamSettings["httpupgradeSettings"] = huCfg

	case "grpc":
		grpcCfg := map[string]any{}
		if sn := strings.TrimSpace(q.Get("serviceName")); sn != "" {
			grpcCfg["serviceName"] = sn
		}
		if strings.EqualFold(strings.TrimSpace(q.Get("mode")), "multi") {
			grpcCfg["multiMode"] = true
		}
		if auth := strings.TrimSpace(q.Get("authority")); auth != "" {
			grpcCfg["authority"] = auth
		} else if effectiveHost != "" {
			grpcCfg["authority"] = effectiveHost
		}
		streamSettings["grpcSettings"] = grpcCfg
	}

	sni := sniParam
	if sni == "" {
		switch {
		case headerHost != "" && isDomainName(headerHost):
			sni = headerHost
		case isDomainName(origHost):
			sni = origHost
		default:
			sni = headerHost
		}
	}

	fp := strings.TrimSpace(q.Get("fp"))
	if fp == "" && (security == "tls" || security == "reality") {
		fp = "chrome"
	}

	pcs := strings.TrimSpace(q.Get("pcs"))
	vcn := strings.TrimSpace(q.Get("vcn"))
	ech := strings.TrimSpace(q.Get("ech"))
	allowInsecure := (parseBoolQuery(q.Get("allowInsecure")) || parseBoolQuery(q.Get("insecure"))) && pcs == ""

	switch security {
	case "tls":
		tlsCfg := map[string]any{}
		if allowInsecure {
			tlsCfg["allowInsecure"] = true
		}
		if sni != "" {
			tlsCfg["serverName"] = sni
		}
		if fp != "" {
			tlsCfg["fingerprint"] = fp
		}
		alpn := splitCSV(q.Get("alpn"))
		if network == "ws" || network == "httpupgrade" {
			filtered := make([]string, 0, len(alpn))
			for _, a := range alpn {
				if !strings.EqualFold(a, "h3") {
					filtered = append(filtered, a)
				}
			}
			alpn = filtered
			if len(alpn) == 0 {
				alpn = []string{"http/1.1"}
			}
		}
		if len(alpn) > 0 {
			tlsCfg["alpn"] = alpn
		}
		if pcs != "" {
			tlsCfg["pinnedPeerCertSha256"] = pcs
		}
		if vcn != "" {
			tlsCfg["verifyPeerCertByName"] = vcn
		}
		if ech != "" {
			tlsCfg["echConfigList"] = ech
		}
		streamSettings["tlsSettings"] = tlsCfg

	case "reality":
		realityCfg := map[string]any{
			"publicKey":   strings.TrimSpace(q.Get("pbk")),
			"fingerprint": fp,
		}
		if sni != "" {
			realityCfg["serverName"] = sni
		}
		if sid := strings.TrimSpace(q.Get("sid")); sid != "" {
			realityCfg["shortId"] = sid
		}
		if spx := strings.TrimSpace(q.Get("spx")); spx != "" {
			realityCfg["spiderX"] = spx
		}
		if pqv := strings.TrimSpace(q.Get("pqv")); pqv != "" {
			realityCfg["mldsa65Verify"] = pqv
		}
		streamSettings["realitySettings"] = realityCfg
	}

	streamSettings["sockopt"] = map[string]any{
		"tcpNoDelay":           true,
		"tcpKeepAliveInterval": 30,
		"tcpKeepAliveIdle":     60,
	}
	applyFinalMaskFragment(streamSettings, security, fragment)
}

// applyMux mirrors v2rayNG CoreOutboundBuilder.updateOutboundWithGlobalSettings.
func applyMux(outbound map[string]any, mux MuxConfig, protocol, network, flow string) {
	if !mux.Enabled {
		return
	}
	switch protocol {
	case "shadowsocks", "socks", "http", "trojan", "wireguard", "hysteria2", "hysteria", "masque":
		return
	}
	if network == "xhttp" {
		return
	}
	conc := mux.Concurrency
	if conc == 0 {
		conc = 8
	}
	if protocol == "vless" && strings.TrimSpace(flow) != "" {
		conc = -1
	}
	xudpConc := mux.XudpConcurrency
	if xudpConc <= 0 {
		xudpConc = 16
	}
	udp443 := strings.TrimSpace(mux.XudpProxyUDP443)
	if udp443 == "" {
		udp443 = "reject"
	}
	outbound["mux"] = map[string]any{
		"enabled":         true,
		"concurrency":     conc,
		"xudpConcurrency": xudpConc,
		"xudpProxyUDP443": udp443,
	}
}

func buildOutbound(rawLink, cleanAddr, tag string, fragment FragmentConfig, mux MuxConfig) (map[string]any, XraySummary, error) {
	raw := strings.TrimSpace(rawLink)
	if i := strings.IndexAny(raw, "\r\n"); i >= 0 {
		raw = raw[:i]
	}
	lower := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(lower, "vless://"):
		return buildVlessOutbound(raw, cleanAddr, tag, fragment, mux)
	case strings.HasPrefix(lower, "trojan://"):
		return buildTrojanOutbound(raw, cleanAddr, tag, fragment)
	case strings.HasPrefix(lower, "vmess://"):
		return buildVmessOutbound(raw, cleanAddr, tag, fragment, mux)
	case strings.HasPrefix(lower, "ss://"):
		return buildShadowsocksOutbound(raw, cleanAddr, tag)
	case strings.HasPrefix(lower, "hy2://") || strings.HasPrefix(lower, "hysteria2://"):
		return buildHysteria2Outbound(raw, cleanAddr, tag)
	case strings.HasPrefix(lower, "socks://") || strings.HasPrefix(lower, "socks5://"):
		return buildSocksOutbound(raw, cleanAddr, tag)
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		return buildHttpOutbound(raw, cleanAddr, tag)
	default:
		return nil, XraySummary{}, errors.New("unsupported proxy scheme")
	}
}

func normalizeNetwork(raw string) string {
	n := strings.ToLower(strings.TrimSpace(raw))
	switch n {
	case "", "raw":
		return "tcp"
	case "splithttp":
		return "xhttp"
	default:
		return n
	}
}

func buildVlessOutbound(raw, cleanAddr, tag string, fragment FragmentConfig, mux MuxConfig) (map[string]any, XraySummary, error) {
	u, err := url.Parse("vless://" + raw[8:])
	if err != nil {
		return nil, XraySummary{}, fmt.Errorf("invalid vless link: %w", err)
	}
	if u.User == nil || strings.TrimSpace(u.User.Username()) == "" {
		return nil, XraySummary{}, errors.New("missing uuid")
	}
	uuid := strings.TrimSpace(u.User.Username())
	origHost := u.Hostname()
	if origHost == "" {
		return nil, XraySummary{}, errors.New("missing host")
	}
	origPort, err := parsePort(u.Port(), 443)
	if err != nil {
		return nil, XraySummary{}, err
	}
	q := parseQueryPreservingPlus(u.RawQuery)
	network := normalizeNetwork(q.Get("type"))
	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if security == "" {
		security = "none"
	}
	if security == "reality" && strings.TrimSpace(q.Get("pbk")) == "" {
		return nil, XraySummary{}, errors.New("missing reality publicKey (pbk)")
	}
	encryption := strings.TrimSpace(q.Get("encryption"))
	if encryption == "" {
		encryption = "none"
	}
	flow := strings.TrimSpace(q.Get("flow"))
	if strings.EqualFold(flow, "none") {
		flow = ""
	}
	if network == "xhttp" && strings.Contains(strings.ToLower(flow), "vision") {
		flow = ""
	}

	dialHost, dialPort := resolveDialTarget(origHost, origPort, cleanAddr)
	userObj := map[string]any{
		"id":         uuid,
		"encryption": encryption,
	}
	if flow != "" {
		userObj["flow"] = flow
	}
	streamSettings := map[string]any{
		"network":  network,
		"security": security,
	}
	buildTransportAndTLS(network, security, origHost, q, streamSettings, fragment)

	out := map[string]any{
		"tag":      tag,
		"protocol": "vless",
		"settings": map[string]any{
			"vnext": []map[string]any{
				{
					"address": dialHost,
					"port":    dialPort,
					"users":   []map[string]any{userObj},
				},
			},
		},
		"streamSettings": streamSettings,
	}
	applyMux(out, mux, "vless", network, flow)
	return out, XraySummary{
		Host: dialHost, Port: dialPort, Network: network, Security: security, Protocol: "vless", Version: core.Version(),
	}, nil
}

func buildTrojanOutbound(raw, cleanAddr, tag string, fragment FragmentConfig) (map[string]any, XraySummary, error) {
	u, err := url.Parse("trojan://" + raw[9:])
	if err != nil {
		return nil, XraySummary{}, fmt.Errorf("invalid trojan link: %w", err)
	}
	if u.User == nil || strings.TrimSpace(u.User.Username()) == "" {
		return nil, XraySummary{}, errors.New("missing trojan password")
	}
	password := u.User.Username()
	origHost := u.Hostname()
	if origHost == "" {
		return nil, XraySummary{}, errors.New("missing host")
	}
	origPort, err := parsePort(u.Port(), 443)
	if err != nil {
		return nil, XraySummary{}, err
	}
	q := parseQueryPreservingPlus(u.RawQuery)
	network := normalizeNetwork(q.Get("type"))
	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if security == "" {
		security = "tls"
	}

	dialHost, dialPort := resolveDialTarget(origHost, origPort, cleanAddr)
	streamSettings := map[string]any{
		"network":  network,
		"security": security,
	}
	buildTransportAndTLS(network, security, origHost, q, streamSettings, fragment)

	out := map[string]any{
		"tag":      tag,
		"protocol": "trojan",
		"settings": map[string]any{
			"servers": []map[string]any{
				{
					"address":  dialHost,
					"port":     dialPort,
					"password": password,
				},
			},
		},
		"streamSettings": streamSettings,
	}
	return out, XraySummary{
		Host: dialHost, Port: dialPort, Network: network, Security: security, Protocol: "trojan", Version: core.Version(),
	}, nil
}

func buildVmessOutbound(raw, cleanAddr, tag string, fragment FragmentConfig, mux MuxConfig) (map[string]any, XraySummary, error) {
	payload := strings.TrimSpace(raw[8:])
	if idx := strings.IndexByte(payload, '#'); idx >= 0 {
		payload = payload[:idx]
	}
	decoded, err := decodeBase64Flexible(payload)
	if err != nil {
		return nil, XraySummary{}, fmt.Errorf("invalid vmess base64: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(decoded, &m); err != nil {
		return nil, XraySummary{}, fmt.Errorf("invalid vmess json: %w", err)
	}
	strVal := func(k string) string {
		if v, ok := m[k]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprint(v))
		}
		return ""
	}
	origHost := strVal("add")
	origPort, err := parsePort(strVal("port"), 0)
	uuid := strVal("id")
	if origHost == "" || err != nil || origPort < 1 || uuid == "" {
		return nil, XraySummary{}, errors.New("incomplete vmess config")
	}
	scy := strVal("scy")
	if scy == "" {
		scy = "auto"
	}
	network := normalizeNetwork(strVal("net"))
	security := strings.ToLower(strVal("tls"))
	if security == "" {
		security = "none"
	}

	q := url.Values{}
	for _, k := range []string{"host", "path", "sni", "fp", "alpn", "insecure", "allowInsecure", "pcs", "vcn", "ech"} {
		if v := strVal(k); v != "" {
			q.Set(k, v)
		}
	}
	if mode := strVal("type"); mode != "" && (network == "grpc" || network == "xhttp") {
		q.Set("mode", mode)
	}
	if network == "grpc" && strVal("path") != "" {
		q.Set("serviceName", strVal("path"))
	}

	dialHost, dialPort := resolveDialTarget(origHost, origPort, cleanAddr)
	streamSettings := map[string]any{
		"network":  network,
		"security": security,
	}
	buildTransportAndTLS(network, security, origHost, q, streamSettings, fragment)

	out := map[string]any{
		"tag":      tag,
		"protocol": "vmess",
		"settings": map[string]any{
			"vnext": []map[string]any{
				{
					"address": dialHost,
					"port":    dialPort,
					"users": []map[string]any{
						{
							"id":       uuid,
							"security": scy,
						},
					},
				},
			},
		},
		"streamSettings": streamSettings,
	}
	applyMux(out, mux, "vmess", network, "")
	return out, XraySummary{
		Host: dialHost, Port: dialPort, Network: network, Security: security, Protocol: "vmess", Version: core.Version(),
	}, nil
}

func buildShadowsocksOutbound(raw, cleanAddr, tag string) (map[string]any, XraySummary, error) {
	body := raw[5:]
	if idx := strings.IndexByte(body, '#'); idx >= 0 {
		body = body[:idx]
	}
	if idx := strings.IndexByte(body, '?'); idx >= 0 {
		body = body[:idx]
	}
	var method, password, origHost string
	var origPort int
	if strings.Contains(body, "@") {
		parts := strings.SplitN(body, "@", 2)
		credBytes, err := decodeBase64Flexible(parts[0])
		cred := string(credBytes)
		if err != nil || !strings.Contains(cred, ":") {
			cred, _ = url.QueryUnescape(strings.ReplaceAll(parts[0], "+", "%2B"))
		}
		mp := strings.SplitN(cred, ":", 2)
		if len(mp) != 2 {
			return nil, XraySummary{}, errors.New("invalid ss credentials")
		}
		method, password = mp[0], mp[1]
		h, pStr, err := net.SplitHostPort(parts[1])
		if err != nil {
			return nil, XraySummary{}, err
		}
		origHost = h
		origPort, _ = strconv.Atoi(pStr)
	} else {
		decoded, err := decodeBase64Flexible(body)
		if err != nil {
			return nil, XraySummary{}, err
		}
		s := string(decoded)
		atIdx := strings.LastIndex(s, "@")
		if atIdx < 0 {
			return nil, XraySummary{}, errors.New("invalid legacy ss link")
		}
		mp := strings.SplitN(s[:atIdx], ":", 2)
		if len(mp) != 2 {
			return nil, XraySummary{}, errors.New("invalid ss method:pass")
		}
		method, password = mp[0], mp[1]
		h, pStr, err := net.SplitHostPort(s[atIdx+1:])
		if err != nil {
			return nil, XraySummary{}, err
		}
		origHost = h
		origPort, _ = strconv.Atoi(pStr)
	}
	if origHost == "" || origPort < 1 || origPort > 65535 {
		return nil, XraySummary{}, errors.New("invalid ss host/port")
	}
	dialHost, dialPort := resolveDialTarget(origHost, origPort, cleanAddr)
	out := map[string]any{
		"tag":      tag,
		"protocol": "shadowsocks",
		"settings": map[string]any{
			"servers": []map[string]any{
				{
					"address":  dialHost,
					"port":     dialPort,
					"method":   method,
					"password": password,
				},
			},
		},
	}
	return out, XraySummary{
		Host: dialHost, Port: dialPort, Network: "tcp", Security: "none", Protocol: "shadowsocks", Version: core.Version(),
	}, nil
}

func buildHysteria2Outbound(raw, cleanAddr, tag string) (map[string]any, XraySummary, error) {
	rest := raw
	if strings.HasPrefix(strings.ToLower(rest), "hy2://") {
		rest = rest[6:]
	} else {
		rest = rest[12:]
	}
	u, err := url.Parse("hy2://" + rest)
	if err != nil {
		return nil, XraySummary{}, fmt.Errorf("invalid hy2 link: %w", err)
	}
	auth := ""
	if u.User != nil {
		auth = u.User.Username()
	}
	origHost := u.Hostname()
	if origHost == "" {
		return nil, XraySummary{}, errors.New("missing hy2 host")
	}
	origPort, err := parsePort(u.Port(), 443)
	if err != nil {
		return nil, XraySummary{}, err
	}
	q := parseQueryPreservingPlus(u.RawQuery)
	dialHost, dialPort := resolveDialTarget(origHost, origPort, cleanAddr)
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" && isDomainName(origHost) {
		sni = origHost
	}
	tlsCfg := map[string]any{}
	if sni != "" {
		tlsCfg["serverName"] = sni
	}
	if parseBoolQuery(q.Get("insecure")) || parseBoolQuery(q.Get("allowInsecure")) {
		tlsCfg["allowInsecure"] = true
	}
	var udpMasks []map[string]any
	if obfs := strings.ToLower(strings.TrimSpace(q.Get("obfs"))); obfs == "salamander" {
		if obfsPass := strings.TrimSpace(q.Get("obfs-password")); obfsPass != "" {
			udpMasks = append(udpMasks, map[string]any{
				"type": "salamander",
				"settings": map[string]any{
					"password": obfsPass,
				},
			})
		}
	}
	if mport := strings.TrimSpace(q.Get("mport")); mport != "" {
		udpMasks = append(udpMasks, map[string]any{
			"type": "udphop",
			"settings": map[string]any{
				"mode":        "intervallocal,intervalremote",
				"interval":    "30",
				"remotePorts": mport,
			},
		})
	}
	streamSettings := map[string]any{
		"network":  "hysteria",
		"security": "tls",
		"hysteriaSettings": map[string]any{
			"version": 2,
			"auth":    auth,
		},
		"tlsSettings": tlsCfg,
	}
	if len(udpMasks) > 0 {
		streamSettings["finalmask"] = map[string]any{
			"udp": udpMasks,
		}
	}
	out := map[string]any{
		"tag":      tag,
		"protocol": "hysteria",
		"settings": map[string]any{
			"version": 2,
			"address": dialHost,
			"port":    dialPort,
		},
		"streamSettings": streamSettings,
	}
	return out, XraySummary{
		Host: dialHost, Port: dialPort, Network: "hysteria", Security: "tls", Protocol: "hysteria2", Version: core.Version(),
	}, nil
}

func buildSocksOutbound(raw, cleanAddr, tag string) (map[string]any, XraySummary, error) {
	norm := raw
	if strings.HasPrefix(strings.ToLower(norm), "socks5://") {
		norm = "socks://" + norm[9:]
	}
	u, err := url.Parse(norm)
	if err != nil {
		return nil, XraySummary{}, fmt.Errorf("invalid socks link: %w", err)
	}
	origHost := u.Hostname()
	if origHost == "" {
		return nil, XraySummary{}, errors.New("missing socks host")
	}
	origPort, err := parsePort(u.Port(), 1080)
	if err != nil {
		return nil, XraySummary{}, err
	}
	dialHost, dialPort := resolveDialTarget(origHost, origPort, cleanAddr)
	srv := map[string]any{
		"address": dialHost,
		"port":    dialPort,
	}
	if u.User != nil && u.User.Username() != "" {
		pass, _ := u.User.Password()
		srv["users"] = []map[string]any{
			{"user": u.User.Username(), "pass": pass},
		}
	}
	out := map[string]any{
		"tag":      tag,
		"protocol": "socks",
		"settings": map[string]any{
			"servers": []map[string]any{srv},
		},
	}
	return out, XraySummary{
		Host: dialHost, Port: dialPort, Network: "tcp", Security: "none", Protocol: "socks", Version: core.Version(),
	}, nil
}

func buildHttpOutbound(raw, cleanAddr, tag string) (map[string]any, XraySummary, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, XraySummary{}, fmt.Errorf("invalid http proxy link: %w", err)
	}
	origHost := u.Hostname()
	if origHost == "" {
		return nil, XraySummary{}, errors.New("missing http proxy host")
	}
	defaultPort := 8080
	if strings.EqualFold(u.Scheme, "https") {
		defaultPort = 443
	}
	origPort, err := parsePort(u.Port(), defaultPort)
	if err != nil {
		return nil, XraySummary{}, err
	}
	dialHost, dialPort := resolveDialTarget(origHost, origPort, cleanAddr)
	srv := map[string]any{
		"address": dialHost,
		"port":    dialPort,
	}
	if u.User != nil && u.User.Username() != "" {
		pass, _ := u.User.Password()
		srv["users"] = []map[string]any{
			{"user": u.User.Username(), "pass": pass},
		}
	}
	sec := "none"
	streamSettings := map[string]any{"network": "tcp"}
	if strings.EqualFold(u.Scheme, "https") {
		sec = "tls"
		streamSettings["security"] = "tls"
		streamSettings["tlsSettings"] = map[string]any{"serverName": origHost}
	}
	out := map[string]any{
		"tag":      tag,
		"protocol": "http",
		"settings": map[string]any{
			"servers": []map[string]any{srv},
		},
		"streamSettings": streamSettings,
	}
	return out, XraySummary{
		Host: dialHost, Port: dialPort, Network: "tcp", Security: sec, Protocol: "http", Version: core.Version(),
	}, nil
}

// BuildXrayConfigJSON converts a single proxy link into an Xray-core JSON configuration.
func BuildXrayConfigJSON(rawLink, socksAddr, cleanAddr string, fragment bool) ([]byte, XraySummary, error) {
	return BuildXrayConfigJSONWithOpts(rawLink, socksAddr, cleanAddr, fragment, false, false)
}

// BuildXrayConfigJSONWithOpts converts a single proxy link with optional fragment/mux/fakeDns.
func BuildXrayConfigJSONWithOpts(rawLink, socksAddr, cleanAddr string, fragment, mux, fakeDns bool) ([]byte, XraySummary, error) {
	return BuildXrayPoolConfigJSON([]PoolEntry{{URL: rawLink, Clean: cleanAddr}}, socksAddr, fragment, mux, fakeDns)
}

// BuildXrayPoolConfigJSON builds an Xray-core JSON configuration for one or more pool entries.
func BuildXrayPoolConfigJSON(entries []PoolEntry, socksAddr string, fragment, mux, fakeDns bool) ([]byte, XraySummary, error) {
	return BuildXrayPoolConfigJSONWithRuntime(entries, socksAddr, XrayRuntimeOptions{
		Fragment: FragmentConfig{Enabled: fragment},
		Mux:      MuxConfig{Enabled: mux},
		FakeDNS:  fakeDns,
	})
}

// BuildXrayPoolConfigJSONWithRuntime builds a clean v2rayNG-aligned Xray-core JSON config.
func BuildXrayPoolConfigJSONWithRuntime(entries []PoolEntry, socksAddr string, opts XrayRuntimeOptions) ([]byte, XraySummary, error) {
	if len(entries) == 0 {
		return nil, XraySummary{}, errors.New("empty proxy pool")
	}

	inbounds := []map[string]any{}
	if strings.TrimSpace(socksAddr) != "" {
		socksHost, socksPortStr, err := net.SplitHostPort(strings.TrimSpace(socksAddr))
		if err != nil {
			return nil, XraySummary{}, fmt.Errorf("invalid socks address %q: %w", socksAddr, err)
		}
		socksPort, err := strconv.Atoi(socksPortStr)
		if err != nil || socksPort < 1 || socksPort > 65535 {
			return nil, XraySummary{}, fmt.Errorf("invalid socks port %q", socksPortStr)
		}
		if socksHost == "" {
			socksHost = "127.0.0.1"
		}
		destOverride := []string{"http", "tls", "quic"}
		routeOnly := true
		if opts.FakeDNS {
			destOverride = []string{"http", "tls", "quic", "fakedns"}
			routeOnly = false
		}
		inbounds = append(inbounds, map[string]any{
			"tag":      "socks",
			"listen":   socksHost,
			"port":     socksPort,
			"protocol": "socks",
			"settings": map[string]any{
				"auth":      "noauth",
				"udp":       true,
				"userLevel": 8,
			},
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": destOverride,
				"routeOnly":    routeOnly,
			},
		})
	}

	outbounds := []map[string]any{}
	var firstSummary XraySummary
	multi := len(entries) > 1
	for i, e := range entries {
		tag := "proxy"
		if multi {
			tag = fmt.Sprintf("proxy-%d", i)
		}
		ob, sum, err := buildOutbound(e.URL, e.Clean, tag, opts.Fragment, opts.Mux)
		if err != nil {
			if !multi {
				return nil, XraySummary{}, err
			}
			continue
		}
		if len(outbounds) == 0 {
			firstSummary = sum
		}
		outbounds = append(outbounds, ob)
	}
	if len(outbounds) == 0 {
		return nil, XraySummary{}, errors.New("no valid proxy outbounds in pool")
	}
	multi = len(outbounds) > 1

	// Match v2rayNG v2ray_config.json freedom direct outbound with happyEyeballs.
	outbounds = append(outbounds, map[string]any{
		"tag":      "direct",
		"protocol": "freedom",
		"streamSettings": map[string]any{
			"sockopt": map[string]any{
				"domainStrategy": "UseIP",
				"happyEyeballs": map[string]any{
					"tryDelayMs": 250,
					"interleave": 2,
				},
			},
		},
	})
	outbounds = append(outbounds, map[string]any{
		"tag":      "block",
		"protocol": "blackhole",
		"settings": map[string]any{
			"response": map[string]any{
				"type": "http",
			},
		},
	})

	rules := []map[string]any{}
	if !strings.EqualFold(strings.TrimSpace(opts.Mux.XudpProxyUDP443), "allow") {
		rules = append(rules, map[string]any{
			"type":        "field",
			"network":     "udp",
			"port":        "443",
			"outboundTag": "block",
		})
	}
	rules = append(rules, map[string]any{
		"type": "field",
		"ip": []string{
			"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
			"169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
		},
		"outboundTag": "direct",
	})

	routing := map[string]any{
		"domainStrategy": "AsIs",
	}
	if multi {
		routing["balancers"] = []map[string]any{
			{
				"tag":      "auto-balancer",
				"selector": []string{"proxy-"},
				"strategy": map[string]any{"type": "leastPing"},
			},
		}
		rules = append(rules, map[string]any{
			"type":        "field",
			"network":     "tcp,udp",
			"balancerTag": "auto-balancer",
		})
	}
	routing["rules"] = rules

	logLevel := strings.ToLower(strings.TrimSpace(opts.LogLevel))
	switch logLevel {
	case "debug", "info", "warning", "error", "none":
	default:
		logLevel = "warning"
	}

	cfg := map[string]any{
		"log": map[string]any{
			"loglevel": logLevel,
		},
		"policy": map[string]any{
			"levels": map[string]any{
				"8": map[string]any{
					"handshake":    4,
					"connIdle":     300,
					"uplinkOnly":   1,
					"downlinkOnly": 1,
				},
			},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   routing,
	}

	if multi {
		cfg["observatory"] = map[string]any{
			"subjectSelector": []string{"proxy-"},
			"probeURL":        "https://www.gstatic.com/generate_204",
			"probeInterval":   "30s",
		}
	}

	if opts.FakeDNS {
		cfg["fakedns"] = []map[string]any{
			{
				"ipPool":   "198.18.0.0/15",
				"poolSize": 65535,
			},
		}
		cfg["dns"] = map[string]any{
			"servers": []any{"fakedns", "1.1.1.1", "8.8.8.8"},
		}
	} else {
		cfg["dns"] = map[string]any{
			"servers": []any{"1.1.1.1", "8.8.8.8"},
		}
	}

	rawJSON, err := json.Marshal(cfg)
	if err != nil {
		return nil, XraySummary{}, err
	}
	return rawJSON, firstSummary, nil
}

// StartXray starts an embedded Xray-core instance for a single link.
func StartXray(rawLink, socksAddr, cleanAddr string, fragment bool) (*core.Instance, XraySummary, error) {
	return StartXrayPool([]PoolEntry{{URL: rawLink, Clean: cleanAddr}}, socksAddr, fragment, false, false)
}

// StartXrayPool starts an embedded Xray-core instance with optional Mux, FakeDNS, and leastPing Balancer.
func StartXrayPool(entries []PoolEntry, socksAddr string, fragment, mux, fakeDns bool) (*core.Instance, XraySummary, error) {
	return StartXrayPoolWithRuntime(entries, socksAddr, XrayRuntimeOptions{
		Fragment: FragmentConfig{Enabled: fragment},
		Mux:      MuxConfig{Enabled: mux},
		FakeDNS:  fakeDns,
	})
}

// StartXrayPoolWithRuntime starts an embedded Xray-core instance with full Fragment/Mux/FakeDNS options.
func StartXrayPoolWithRuntime(entries []PoolEntry, socksAddr string, opts XrayRuntimeOptions) (*core.Instance, XraySummary, error) {
	rawJSON, summary, err := BuildXrayPoolConfigJSONWithRuntime(entries, socksAddr, opts)
	if err != nil {
		return nil, XraySummary{}, err
	}
	cfg, err := coreserial.LoadJSONConfig(strings.NewReader(string(rawJSON)))
	if err != nil {
		return nil, XraySummary{}, fmt.Errorf("xray load json config: %w", err)
	}
	inst, err := core.New(cfg)
	if err != nil {
		return nil, XraySummary{}, fmt.Errorf("xray core.New: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, XraySummary{}, fmt.Errorf("xray start: %w", err)
	}
	return inst, summary, nil
}

// MeasureDelay measures HTTP round-trip latency directly through Xray core.Dial.
func MeasureDelay(rawLink, cleanAddr, testURL string, timeout time.Duration) int {
	return MeasureDelayWithFragment(rawLink, cleanAddr, testURL, timeout, FragmentConfig{})
}

// MeasureDelayWithFragment measures HTTP round-trip latency with optional fragment settings.
func MeasureDelayWithFragment(rawLink, cleanAddr, testURL string, timeout time.Duration, frag FragmentConfig) int {
	ms, _ := measureDelayDetailed(rawLink, cleanAddr, testURL, timeout, frag)
	return ms
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	m := strings.ReplaceAll(err.Error(), "\n", " ")
	if len(m) > 180 {
		m = m[:180]
	}
	return m
}

func measureDelayDetailed(rawLink, cleanAddr, testURL string, timeout time.Duration, frag FragmentConfig) (int, string) {
	const defaultURL = "https://www.gstatic.com/generate_204"
	if testURL == "" {
		testURL = defaultURL
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	rawJSON, _, err := BuildXrayPoolConfigJSONWithRuntime(
		[]PoolEntry{{URL: rawLink, Clean: cleanAddr}},
		"",
		XrayRuntimeOptions{Fragment: frag, LogLevel: "none"},
	)
	if err != nil {
		return -1, "config: " + shortErr(err)
	}
	cfg, err := coreserial.LoadJSONConfig(strings.NewReader(string(rawJSON)))
	if err != nil {
		return -1, "load: " + shortErr(err)
	}
	inst, err := core.New(cfg)
	if err != nil {
		return -1, "new: " + shortErr(err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return -1, "start: " + shortErr(err)
	}
	defer inst.Close()

	tr := &http.Transport{
		DisableKeepAlives: false,
		MaxIdleConns:      4,
		IdleConnTimeout:   10 * time.Second,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dest, derr := xnet.ParseDestination(fmt.Sprintf("%s:%s", network, addr))
			if derr != nil {
				return nil, derr
			}
			return core.Dial(ctx, inst, dest)
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	urls := []string{testURL}
	if testURL == defaultURL {
		urls = append(urls, "https://cp.cloudflare.com/generate_204")
	}
	urls = append(urls, testURL)

	began := time.Now()
	lastErr := "no attempt"
	for _, u := range urls {
		if time.Since(began) > 2*timeout+timeout/2 {
			break
		}
		req, rerr := http.NewRequest(http.MethodGet, u, nil)
		if rerr != nil {
			return -1, "request: " + shortErr(rerr)
		}
		req.Header.Set("Cache-Control", "no-cache")
		start := time.Now()
		resp, derr := client.Do(req)
		if derr != nil {
			lastErr = shortErr(derr)
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent && (resp.StatusCode < 200 || resp.StatusCode >= 400) {
			lastErr = fmt.Sprintf("http %d", resp.StatusCode)
			continue
		}
		coldMs := int(time.Since(start).Milliseconds())
		if coldMs < 1 {
			coldMs = 1
		}
		bestWarm := -1
		for i := 0; i < 2; i++ {
			reqW, rerrW := http.NewRequest(http.MethodGet, u, nil)
			if rerrW != nil {
				break
			}
			reqW.Header.Set("Cache-Control", "no-cache")
			startW := time.Now()
			respW, derrW := client.Do(reqW)
			if derrW != nil {
				break
			}
			_, _ = io.Copy(io.Discard, respW.Body)
			_ = respW.Body.Close()
			if respW.StatusCode == http.StatusNoContent || (respW.StatusCode >= 200 && respW.StatusCode < 400) {
				wMs := int(time.Since(startW).Milliseconds())
				if wMs < 1 {
					wMs = 1
				}
				if bestWarm < 0 || wMs < bestWarm {
					bestWarm = wMs
				}
			}
		}
		if bestWarm > 0 {
			return bestWarm, ""
		}
		return coldMs, ""
	}
	return -1, lastErr
}

// RunPingBatch reads JSON-line PingTasks from r and streams JSON-line PingResults to w.
func RunPingBatch(r io.Reader, w io.Writer, testURL string, concurrency int) {
	RunPingBatchWithFragment(r, w, testURL, concurrency, FragmentConfig{})
}

// RunPingBatchWithFragment reads JSON-line PingTasks from r and runs concurrent Xray core.Dial probes.
func RunPingBatchWithFragment(r io.Reader, w io.Writer, testURL string, concurrency int, frag FragmentConfig) {
	if concurrency <= 0 {
		concurrency = 16
	}
	InstallAndroidResolver()
	var tasks []PingTask
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var t PingTask
		if err := json.Unmarshal([]byte(line), &t); err == nil && t.URL != "" {
			tasks = append(tasks, t)
		}
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var wmu sync.Mutex
	for _, t := range tasks {
		wg.Add(1)
		go func(task PingTask) {
			defer wg.Done()
			sem <- struct{}{}
			ms, why := measureDelayDetailed(task.URL, task.Clean, testURL, 5*time.Second, frag)
			<-sem
			out, _ := json.Marshal(PingResult{ID: task.ID, Ms: ms, Err: why})
			wmu.Lock()
			_, _ = w.Write(append(out, '\n'))
			wmu.Unlock()
		}(t)
	}
	wg.Wait()
}
