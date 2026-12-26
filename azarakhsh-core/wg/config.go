package wg

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Config holds parsed WireGuard [Interface] and [Peer] parameters.
type Config struct {
	ifaceParams map[string]string
	peerParams  map[string]string
}

// ParseConfFile reads a standard WireGuard .conf file.
func ParseConfFile(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	cfg := &Config{
		ifaceParams: make(map[string]string),
		peerParams:  make(map[string]string),
	}
	section := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			if idx > 0 && (line[idx-1] == ' ' || line[idx-1] == '\t') {
				line = strings.TrimSpace(line[:idx])
			}
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:eq]))
		v := strings.TrimSpace(line[eq+1:])
		switch section {
		case "interface":
			cfg.ifaceParams[k] = v
		case "peer":
			cfg.peerParams[k] = v
		}
	}
	return cfg, sc.Err()
}

func b64ToHex(val string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(val))
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("expected 32-byte key, got %d", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func (c *Config) Addresses() ([]netip.Addr, error) {
	raw := c.ifaceParams["address"]
	if raw == "" {
		return []netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil
	}
	var out []netip.Addr
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			out = append(out, p.Addr())
		} else if a, err := netip.ParseAddr(part); err == nil {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no valid Address in [Interface]")
	}
	return out, nil
}

func (c *Config) DNSServers() []netip.Addr {
	raw := c.ifaceParams["dns"]
	var out []netip.Addr
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if a, err := netip.ParseAddr(part); err == nil {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		out = append(out, netip.MustParseAddr("1.1.1.1"))
	}
	return out
}

// ObfsKey is the optional shared secret of the frame obfuscation
// (`ObfsKey = ...` in [Peer], or [Interface]). Empty = legacy decoy mode that
// talks to a stock WireGuard server. Use a key without spaces, '#' or ';'.
func (c *Config) ObfsKey() string {
	if v := strings.TrimSpace(c.peerParams["obfskey"]); v != "" {
		return v
	}
	return strings.TrimSpace(c.ifaceParams["obfskey"])
}

// AWGParams holds optional AmneziaWG obfuscation parameters from [Interface].
type AWGParams struct {
	Jc, Jmin, Jmax int
	S1, S2         int
	H1, H2, H3, H4 uint32
}

func (a AWGParams) Enabled() bool {
	return a.Jc > 0 || a.S1 > 0 || a.S2 > 0 || a.H1 != 0 || a.H2 != 0 || a.H3 != 0 || a.H4 != 0
}

func (c *Config) AWG() AWGParams {
	var a AWGParams
	a.Jc, _ = strconv.Atoi(c.ifaceParams["jc"])
	a.Jmin, _ = strconv.Atoi(c.ifaceParams["jmin"])
	a.Jmax, _ = strconv.Atoi(c.ifaceParams["jmax"])
	a.S1, _ = strconv.Atoi(c.ifaceParams["s1"])
	a.S2, _ = strconv.Atoi(c.ifaceParams["s2"])
	if v, err := strconv.ParseUint(c.ifaceParams["h1"], 10, 32); err == nil {
		a.H1 = uint32(v)
	}
	if v, err := strconv.ParseUint(c.ifaceParams["h2"], 10, 32); err == nil {
		a.H2 = uint32(v)
	}
	if v, err := strconv.ParseUint(c.ifaceParams["h3"], 10, 32); err == nil {
		a.H3 = uint32(v)
	}
	if v, err := strconv.ParseUint(c.ifaceParams["h4"], 10, 32); err == nil {
		a.H4 = uint32(v)
	}
	if a.Jmax < a.Jmin {
		a.Jmax = a.Jmin
	}
	return a
}

func (c *Config) HasExplicitMTU() bool {
	m, err := strconv.Atoi(c.ifaceParams["mtu"])
	return err == nil && m >= 576 && m <= 65535
}

func (c *Config) AllEndpoints() []string {
	var out []string
	add := func(raw string) {
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				out = append(out, part)
			}
		}
	}
	add(c.peerParams["endpoint"])
	add(c.peerParams["backupendpoint"])
	return out
}

func (c *Config) MTU() int {
	if m, err := strconv.Atoi(c.ifaceParams["mtu"]); err == nil && m >= 576 && m <= 65535 {
		if c.ObfsKey() != "" && m > 1320 {
			return 1320
		}
		return m
	}
	if c.ObfsKey() != "" {
		return 1240
	}
	return 1280
}

// IPCString builds the UAPI configuration string for wireguard-go device.IpcSet.
func (c *Config) IPCString() (string, error) {
	var b strings.Builder
	privHex, err := b64ToHex(c.ifaceParams["privatekey"])
	if err != nil {
		return "", fmt.Errorf("PrivateKey: %w", err)
	}
	fmt.Fprintf(&b, "private_key=%s\n", privHex)

	pubHex, err := b64ToHex(c.peerParams["publickey"])
	if err != nil {
		return "", fmt.Errorf("Peer PublicKey: %w", err)
	}
	fmt.Fprintf(&b, "public_key=%s\n", pubHex)

	if psk := c.peerParams["presharedkey"]; psk != "" {
		if pskHex, err := b64ToHex(psk); err == nil {
			fmt.Fprintf(&b, "preshared_key=%s\n", pskHex)
		}
	}

	if eps := c.AllEndpoints(); len(eps) > 0 {
		ep := eps[0]
		ua, err := net.ResolveUDPAddr("udp4", ep)
		if err != nil {
			return "", fmt.Errorf("resolve endpoint %q: %w", ep, err)
		}
		fmt.Fprintf(&b, "endpoint=%s\n", ua.String())
	}

	ka := 25
	if v, err := strconv.Atoi(c.peerParams["persistentkeepalive"]); err == nil && v >= 0 {
		ka = v
	}
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", ka)

	allowed := c.peerParams["allowedips"]
	if allowed == "" {
		allowed = "0.0.0.0/0, ::/0"
	}
	for _, cidr := range strings.Split(allowed, ",") {
		cidr = strings.TrimSpace(cidr)
		if cidr != "" {
			fmt.Fprintf(&b, "allowed_ip=%s\n", cidr)
		}
	}
	return b.String(), nil
}
