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

type PoolEntry struct {
	URL   string `json:"url"`
	Clean string `json:"clean,omitempty"`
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
	c = strings.TrimPrefix(c, "[")
	c = strings.TrimSuffix(c, "]")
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

// FragmentConfig configures Xray finalmask TCP fragmentation (matching v2rayNG).
type FragmentConfig struct {
	Enabled  bool
	Packets  string // "auto", "tlshello", "1-3", etc.
	Length   string // e.g. "50-100"
	Interval string // e.g. "10-20"
	MaxSplit string // e.g. "10"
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

func (f FragmentConfig) normalized(security string) (packets, length, interval, maxSplit string) {
	packets = strings.TrimSpace(f.Packets)
	if packets == "" || strings.EqualFold(packets, "auto") {
		if security == "reality" {
			packets = "1-3"
		} else {
			packets = "tlshello"
		}
	}
	length = strings.TrimSpace(f.Length)
	if length == "" {
		length = "10-20"
	}
	interval = strings.TrimSpace(f.Interval)
	if interval == "" {
		interval = "5-15"
	}
	maxSplit = strings.TrimSpace(f.MaxSplit)
	if maxSplit == "" {
		maxSplit = "20"
	}
	return
}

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

func buildTransportAndTLS(
	network, security, origHost string,
	q url.Values,
	streamSettings map[string]any,
	fragment FragmentConfig,
) {
	switch network {
	case "xhttp":
		xhttpCfg := map[string]any{}
		if p := strings.TrimSpace(q.Get("path")); p != "" {
			xhttpCfg["path"] = p
		} else {
			xhttpCfg["path"] = "/"
		}
		if h := sanitizeHTTPHeaderHost(q.Get("host")); h != "" {
			xhttpCfg["host"] = h
		} else if sni := sanitizeHTTPHeaderHost(q.Get("sni")); sni != "" {
			xhttpCfg["host"] = sni
		} else if net.ParseIP(origHost) == nil {
			// Clean-IP / pre-resolved IP dials must keep the original domain as the HTTP Host header.
			xhttpCfg["host"] = origHost
		}
		if m := strings.ToLower(strings.TrimSpace(q.Get("mode"))); m != "" {
			xhttpCfg["mode"] = m
		} else {
			xhttpCfg["mode"] = "auto"
		}
		if extraRaw := strings.TrimSpace(q.Get("extra")); extraRaw != "" {
			var extraObj any
			if err := json.Unmarshal([]byte(extraRaw), &extraObj); err == nil {
				xhttpCfg["extra"] = extraObj
			}
		} else {
			xhttpCfg["extra"] = map[string]any{
				"xmux": map[string]any{
					"maxConcurrency":   "16-32",
					"hMaxRequestTimes": "600-900",
					"hKeepAlivePeriod": 45,
				},
			}
		}
		streamSettings["xhttpSettings"] = xhttpCfg

	case "ws":
		wsCfg := map[string]any{}
		if p := strings.TrimSpace(q.Get("path")); p != "" {
			wsCfg["path"] = p
		} else {
			wsCfg["path"] = "/"
		}
		if h := sanitizeHTTPHeaderHost(q.Get("host")); h != "" {
			wsCfg["host"] = h
		} else if sniHdr := sanitizeHTTPHeaderHost(q.Get("sni")); sniHdr != "" {
			wsCfg["host"] = sniHdr
		} else if net.ParseIP(origHost) == nil {
			wsCfg["host"] = origHost
		}
		streamSettings["wsSettings"] = wsCfg

	case "httpupgrade":
		huCfg := map[string]any{}
		if p := strings.TrimSpace(q.Get("path")); p != "" {
			huCfg["path"] = p
		} else {
			huCfg["path"] = "/"
		}
		if h := sanitizeHTTPHeaderHost(q.Get("host")); h != "" {
			huCfg["host"] = h
		} else if sniHdr := sanitizeHTTPHeaderHost(q.Get("sni")); sniHdr != "" {
			huCfg["host"] = sniHdr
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
		} else if net.ParseIP(origHost) == nil {
			grpcCfg["authority"] = origHost
		}
		streamSettings["grpcSettings"] = grpcCfg
	}

	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = sanitizeHTTPHeaderHost(q.Get("host"))
	}
	if sni == "" && net.ParseIP(origHost) == nil {
		sni = origHost
	}
	fp := strings.TrimSpace(q.Get("fp"))
	if fp == "" && (security == "reality" || security == "tls") {
		fp = "chrome"
	}

	switch security {
	case "tls":
		tlsCfg := map[string]any{}
		if fp != "" {
			tlsCfg["fingerprint"] = fp
		}
		if sni != "" {
			tlsCfg["serverName"] = sni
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
		if parseBoolQuery(q.Get("allowInsecure")) || parseBoolQuery(q.Get("insecure")) {
			tlsCfg["allowInsecure"] = true
		}
		if pcs := strings.TrimSpace(q.Get("pcs")); pcs != "" {
			tlsCfg["pinnedPeerCertSha256"] = pcs
		}
		if vcn := strings.TrimSpace(q.Get("vcn")); vcn != "" {
			tlsCfg["verifyPeerCertByName"] = vcn
		}
		if ech := strings.TrimSpace(q.Get("ech")); ech != "" {
			tlsCfg["echConfigList"] = ech
		}
		streamSettings["tlsSettings"] = tlsCfg

	case "reality":
		pbk := strings.TrimSpace(q.Get("pbk"))
		realityCfg := map[string]any{
			"fingerprint": fp,
			"publicKey":   pbk,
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

func applyMux(outbound map[string]any, mux MuxConfig, protocol, network, flow string) {
	if !mux.Enabled {
		return
	}
	if protocol == "shadowsocks" || protocol == "socks" || protocol == "http" ||
		protocol == "hysteria" || (protocol == "trojan" && flow != "") ||
		network == "xhttp" {
		return
	}
	conc := mux.Concurrency
	if conc == 0 {
		conc = 8
	}
	// Match v2rayNG: when VLESS flow (e.g. xtls-rprx-vision) is active, disable TCP mux (-1) and keep XUDP.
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
		return buildTrojanOutbound(raw, cleanAddr, tag, fragment, mux)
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
	origPort := 443
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p < 1 || p > 65535 {
			return nil, XraySummary{}, errors.New("invalid port")
		}
		origPort = p
	}
	q := u.Query()
	network := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if network == "" || network == "raw" {
		network = "tcp"
	}
	if network == "splithttp" {
		network = "xhttp"
	}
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

func buildTrojanOutbound(raw, cleanAddr, tag string, fragment FragmentConfig, mux MuxConfig) (map[string]any, XraySummary, error) {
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
	origPort := 443
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p < 1 || p > 65535 {
			return nil, XraySummary{}, errors.New("invalid port")
		}
		origPort = p
	}
	q := u.Query()
	network := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if network == "" || network == "raw" {
		network = "tcp"
	}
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
	applyMux(out, mux, "trojan", network, "")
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
	origPort, _ := strconv.Atoi(strVal("port"))
	uuid := strVal("id")
	if origHost == "" || origPort < 1 || origPort > 65535 || uuid == "" {
		return nil, XraySummary{}, errors.New("incomplete vmess config")
	}
	scy := strVal("scy")
	if scy == "" {
		scy = "auto"
	}
	network := strings.ToLower(strVal("net"))
	if network == "" || network == "raw" {
		network = "tcp"
	}
	if network == "splithttp" {
		network = "xhttp"
	}
	security := strings.ToLower(strVal("tls"))
	if security == "" {
		security = "none"
	}
	q := url.Values{}
	if h := strVal("host"); h != "" {
		q.Set("host", h)
	}
	if p := strVal("path"); p != "" {
		q.Set("path", p)
	}
	if s := strVal("sni"); s != "" {
		q.Set("sni", s)
	}
	if fp := strVal("fp"); fp != "" {
		q.Set("fp", fp)
	}
	if alpn := strVal("alpn"); alpn != "" {
		q.Set("alpn", alpn)
	}
	if mode := strVal("type"); mode != "" && network == "grpc" {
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
			cred, _ = url.QueryUnescape(parts[0])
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
	origPort := 443
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p < 1 || p > 65535 {
			return nil, XraySummary{}, errors.New("invalid hy2 port")
		}
		origPort = p
	}
	q := u.Query()
	dialHost, dialPort := resolveDialTarget(origHost, origPort, cleanAddr)
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" && net.ParseIP(origHost) == nil {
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
	origPort := 1080
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p < 1 || p > 65535 {
			return nil, XraySummary{}, errors.New("invalid socks port")
		}
		origPort = p
	}
	dialHost, dialPort := resolveDialTarget(origHost, origPort, cleanAddr)
	srv := map[string]any{
		"address": dialHost,
		"port":    dialPort,
	}
	if u.User != nil && u.User.Username() != "" {
		user := u.User.Username()
		pass, _ := u.User.Password()
		srv["users"] = []map[string]any{
			{"user": user, "pass": pass},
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
	origPort := 8080
	if strings.EqualFold(u.Scheme, "https") {
		origPort = 443
	}
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p < 1 || p > 65535 {
			return nil, XraySummary{}, errors.New("invalid http proxy port")
		}
		origPort = p
	}
	dialHost, dialPort := resolveDialTarget(origHost, origPort, cleanAddr)
	srv := map[string]any{
		"address": dialHost,
		"port":    dialPort,
	}
	if u.User != nil && u.User.Username() != "" {
		user := u.User.Username()
		pass, _ := u.User.Password()
		srv["users"] = []map[string]any{
			{"user": user, "pass": pass},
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

// BuildXrayConfigJSON converts any vless://, trojan://, vmess://, ss://, or hy2:// link
// into an Xray-core JSON configuration.
func BuildXrayConfigJSON(rawLink, socksAddr, cleanAddr string, fragment bool) ([]byte, XraySummary, error) {
	return BuildXrayConfigJSONWithOpts(rawLink, socksAddr, cleanAddr, fragment, false, false)
}

func BuildXrayConfigJSONWithOpts(rawLink, socksAddr, cleanAddr string, fragment, mux, fakeDns bool) ([]byte, XraySummary, error) {
	return BuildXrayPoolConfigJSON([]PoolEntry{{URL: rawLink, Clean: cleanAddr}}, socksAddr, fragment, mux, fakeDns)
}

func BuildXrayPoolConfigJSON(entries []PoolEntry, socksAddr string, fragment, mux, fakeDns bool) ([]byte, XraySummary, error) {
	return BuildXrayPoolConfigJSONWithRuntime(entries, socksAddr, XrayRuntimeOptions{
		Fragment: FragmentConfig{Enabled: fragment},
		Mux:      MuxConfig{Enabled: mux},
		FakeDNS:  fakeDns,
	})
}

func BuildXrayPoolConfigJSONWithRuntime(entries []PoolEntry, socksAddr string, opts XrayRuntimeOptions) ([]byte, XraySummary, error) {
	fragment := opts.Fragment
	mux := opts.Mux
	fakeDns := opts.FakeDNS
	if len(entries) == 0 {
		return nil, XraySummary{}, errors.New("empty proxy pool")
	}

	var inbounds []map[string]any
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
		if fakeDns {
			destOverride = []string{"http", "tls", "quic", "fakedns"}
			routeOnly = false
		}
		inbounds = append(inbounds, map[string]any{
			"tag":      "socks-in",
			"listen":   socksHost,
			"port":     socksPort,
			"protocol": "socks",
			"settings": map[string]any{
				"auth": "noauth",
				"udp":  true,
			},
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": destOverride,
				"routeOnly":    routeOnly,
			},
		})
	} else {
		inbounds = []map[string]any{}
	}

	outbounds := []map[string]any{}
	var firstSummary XraySummary
	multi := len(entries) > 1
	for i, e := range entries {
		tag := "proxy"
		if multi {
			tag = fmt.Sprintf("proxy-%d", i)
		}
		ob, sum, err := buildOutbound(e.URL, e.Clean, tag, fragment, mux)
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

	outbounds = append(outbounds, map[string]any{
		"tag":      "direct",
		"protocol": "freedom",
	})
	outbounds = append(outbounds, map[string]any{
		"tag":      "block",
		"protocol": "blackhole",
	})

	rules := []map[string]any{
		{
			"type":        "field",
			"network":     "udp",
			"port":        "443",
			"outboundTag": "block",
		},
		{
			"type":        "field",
			"ip":          []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"},
			"outboundTag": "direct",
		},
	}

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
				"0": map[string]any{
					"handshake":    8,
					"connIdle":     300,
					"uplinkOnly":   2,
					"downlinkOnly": 5,
					"bufferSize":   128,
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
	if fakeDns {
		cfg["fakedns"] = []map[string]any{
			{
				"ipPool":   "198.18.0.0/15",
				"poolSize": 65535,
			},
		}
		cfg["dns"] = map[string]any{
			"servers": []any{
				"fakedns",
				"1.1.1.1",
				"8.8.8.8",
			},
		}
	} else {
		cfg["dns"] = map[string]any{
			"servers": []any{
				"1.1.1.1",
				"8.8.8.8",
			},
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

// MeasureDelay measures HTTP round-trip latency directly through Xray core.Dial
// (matching v2rayNG's Libv2ray.measureOutboundDelay, without SOCKS5 overhead).
func MeasureDelay(rawLink, cleanAddr, testURL string, timeout time.Duration) int {
	return MeasureDelayWithFragment(rawLink, cleanAddr, testURL, timeout, FragmentConfig{})
}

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

// measureDelayDetailed is MeasureDelay that also returns WHY it failed (empty string on success),
// so the app log can show the real reason instead of a bare -1.
func measureDelayDetailed(rawLink, cleanAddr, testURL string, timeout time.Duration, frag FragmentConfig) (int, string) {
	const defaultURL = "https://www.gstatic.com/generate_204"
	if testURL == "" {
		testURL = defaultURL
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	rawJSON, _, err := BuildXrayPoolConfigJSONWithRuntime([]PoolEntry{{URL: rawLink, Clean: cleanAddr}}, "", XrayRuntimeOptions{Fragment: frag})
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

	// Cold XHTTP / REALITY connections often need more than one try on a mobile network
	// (v2rayN retries too): primary URL, the Cloudflare fallback, then the primary once more.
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
		// Second & third requests reuse the warmed-up tunnel + TLS connection (1 RTT),
		// taking the minimum to filter out transient mobile jitter spikes.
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

// installPingResolver makes name lookups inside the throw-away ping process robust on Android
// (no /etc/resolv.conf there). It rotates over the phone's own DNS servers (env AZX_DNS, filled
// by the app from the real network) and then public resolvers, because a single blocked
// resolver (8.8.8.8 is often filtered on Iranian mobile networks) made every domain config fail.
func installPingResolver() {
	var servers []string
	seen := map[string]bool{}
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
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "9.9.9.9"} {
		add(s)
	}
	var counter uint32
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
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

type PingTask struct {
	ID    int64  `json:"id"`
	URL   string `json:"url"`
	Clean string `json:"clean,omitempty"`
}

type PingResult struct {
	ID  int64  `json:"id"`
	Ms  int    `json:"ms"`
	Err string `json:"err,omitempty"`
}

// RunPingBatch reads JSON-line PingTasks from r, runs up to concurrency concurrent
// MeasureDelay probes, and streams JSON-line PingResults to w.
func RunPingBatch(r io.Reader, w io.Writer, testURL string, concurrency int) {
	RunPingBatchWithFragment(r, w, testURL, concurrency, FragmentConfig{})
}

func RunPingBatchWithFragment(r io.Reader, w io.Writer, testURL string, concurrency int, frag FragmentConfig) {
	if concurrency <= 0 {
		concurrency = 24
	}
	installPingResolver()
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
