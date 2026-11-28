package dnstunnel

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"azarakhsh-core/dnstunnel/client"
	"azarakhsh-core/dnstunnel/config"
)

// RunOptions configures the integrated Azarakhsh DNS Tunnel engine.
type RunOptions struct {
	SocksListen        string
	Domains            []string
	EncryptionKey      string
	EncryptionMethod   int
	Resolvers          []string
	ResolversFile      string
	ConfigPath         string
	JSONConfig         string
	AdaptiveMobile     bool
	ScanBeforeStart    bool
	CompressionType    int
	MaxActiveResolvers int
	LogPath            string
}

// DefaultBlackoutResolvers returns a diverse set of public and regional DNS resolvers
// used as a fallback when no resolver list is explicitly supplied.
func DefaultBlackoutResolvers() []string {
	return []string{
		// Domestic Iranian resolvers (critical during total international UDP/53 blackouts)
		"178.22.122.100:53", // Shecan
		"185.51.200.2:53",   // Shecan
		"10.202.10.202:53",  // 403
		"10.202.10.102:53",  // 403
		"10.202.10.10:53",   // Radar
		"10.202.10.11:53",   // Radar
		"78.157.42.100:53",  // Electro
		"78.157.42.101:53",  // Electro
		"185.55.226.26:53",  // Begzar
		"185.55.225.25:53",  // Begzar
		"85.15.1.14:53",     // Shatel
		"85.15.1.15:53",     // Shatel
		"194.36.174.161:53", // Asiatech
		"91.99.101.12:53",   // ParsOnline
		"217.218.127.127:53",// Telecommunication / TIC
		"217.218.155.155:53",// Telecommunication / TIC
		// Public anycast resolvers
		"1.1.1.1:53",
		"1.0.0.1:53",
		"8.8.8.8:53",
		"8.8.4.4:53",
		"9.9.9.9:53",
		"149.112.112.112:53",
		"4.2.2.4:53",
		"4.2.2.1:53",
		"208.67.222.222:53",
		"77.88.8.8:53",
		"94.140.14.14:53",
	}
}

// ApplyAzarakhshMobileProfile tunes the tunnel configuration for Android devices
// operating under high packet loss, cellular radio constraints, and DPI throttling.
func ApplyAzarakhshMobileProfile(cfg *config.ClientConfig) {
	if cfg == nil {
		return
	}
	cfg.ProtocolType = "SOCKS5"
	cfg.ResolverBalancingStrategy = 9 // Common Score Ranking
	cfg.PacketDuplicationCount = 2    // Balanced resilience without 3x radio/battery drain
	cfg.SetupPacketDuplicationCount = 3
	cfg.StreamResolverFailoverResendThreshold = 2
	cfg.StreamResolverFailoverCooldownSec = 2.0

	cfg.RecheckInactiveServersEnabled = true
	cfg.AutoDisableTimeoutServers = true
	cfg.AutoDisableTimeoutWindowSeconds = 25.0
	cfg.AutoRemoveLowMTUServers = true

	cfg.MicroBurstTestEnabled = true
	cfg.MicroBurstPacketCount = 5
	cfg.MicroBurstParallelism = 6
	cfg.RecheckBurstTestEnabled = true
	cfg.RecheckBurstPacketCount = 4
	if cfg.MaxActiveResolvers <= 0 || cfg.MaxActiveResolvers > 12 {
		cfg.MaxActiveResolvers = 10
	}

	// Mobile-friendly worker counts and gentler keepalive pacing to avoid DPI rate-limits
	cfg.RX_TX_Workers = 3
	cfg.TunnelProcessWorkers = 4
	cfg.PingAggressiveIntervalSeconds = 0.35
	cfg.PingLazyIntervalSeconds = 1.50
	cfg.PingCooldownIntervalSeconds = 4.0
	cfg.PingColdIntervalSeconds = 20.0
}

// ProbeResult represents the health and latency of a single DNS resolver.
type ProbeResult struct {
	Resolver string `json:"resolver"`
	Alive    bool   `json:"alive"`
	RTTMs    int64  `json:"rtt_ms"`
}

// ScanResolvers concurrently tests candidate UDP/53 resolvers against the given tunnel domain
// and filters out unreachable or sinkholed (10.10.34.34-36) resolvers.
func ScanResolvers(ctx context.Context, domain string, candidates []string, timeout time.Duration) []ProbeResult {
	if len(candidates) == 0 {
		candidates = DefaultBlackoutResolvers()
	}
	if timeout <= 0 {
		timeout = 1800 * time.Millisecond
	}
	domain = strings.TrimSpace(strings.TrimSuffix(domain, "."))
	if domain == "" {
		domain = "google.com"
	}

	results := make([]ProbeResult, len(candidates))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup

	for i, cand := range candidates {
		wg.Add(1)
		go func(idx int, addr string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			norm := normalizeResolverHostPort(addr)
			rtt, ok := probeSingleResolver(ctx, norm, domain, timeout)
			results[idx] = ProbeResult{
				Resolver: norm,
				Alive:    ok,
				RTTMs:    rtt.Milliseconds(),
			}
		}(i, cand)
	}
	wg.Wait()

	alive := make([]ProbeResult, 0, len(results))
	for _, r := range results {
		if r.Alive {
			alive = append(alive, r)
		}
	}
	sort.Slice(alive, func(i, j int) bool {
		return alive[i].RTTMs < alive[j].RTTMs
	})
	return alive
}

func probeSingleResolver(ctx context.Context, addr, domain string, timeout time.Duration) (time.Duration, bool) {
	query := buildDNSProbeQuery(domain)
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return 0, false
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	start := time.Now()
	if _, err := conn.Write(query); err != nil {
		return 0, false
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		return 0, false
	}
	// Verify transaction ID and DNS response QR bit
	if buf[0] != query[0] || buf[1] != query[1] || (buf[2]&0x80) == 0 {
		return 0, false
	}
	// Reject SERVFAIL (2), FORMERR (1), NOTIMP (4), REFUSED (5); only NOERROR (0) or NXDOMAIN (3) prove live recursion
	rcode := buf[3] & 0x0F
	if rcode != 0 && rcode != 3 {
		return 0, false
	}
	// Reject common Iranian sinkhole IPs (10.10.34.34 - 10.10.34.36)
	for i := 12; i+3 < n; i++ {
		if buf[i] == 10 && buf[i+1] == 10 && buf[i+2] == 34 && (buf[i+3] >= 34 && buf[i+3] <= 36) {
			return 0, false
		}
	}
	return time.Since(start), true
}

func buildDNSProbeQuery(domain string) []byte {
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	sub := fmt.Sprintf("azx%x.%s", rnd[2:], domain)
	pkt := make([]byte, 0, 96)
	pkt = append(pkt, rnd[0], rnd[1], 0x01, 0x00) // Standard recursive query
	pkt = append(pkt, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(sub, ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0x00)       // Root label
	pkt = append(pkt, 0x00, 0x10) // QTYPE = TXT (matches real tunnel recursion path & bypasses A-record caches)
	pkt = append(pkt, 0x00, 0x01) // QCLASS = IN
	return pkt
}

func normalizeResolverHostPort(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(t); err == nil {
		return t
	}
	return net.JoinHostPort(strings.Trim(t, "[]"), "53")
}

func parseResolversList(raw []string) ([]config.ResolverAddress, map[string]int) {
	seen := make(map[string]struct{})
	out := make([]config.ResolverAddress, 0, len(raw))
	rmap := make(map[string]int, len(raw))
	for _, item := range raw {
		norm := normalizeResolverHostPort(item)
		if norm == "" {
			continue
		}
		host, portStr, err := net.SplitHostPort(norm)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			port = 53
		}
		key := fmt.Sprintf("%s:%d", host, port)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		rmap[key] = len(out)
		out = append(out, config.ResolverAddress{IP: host, Port: port})
	}
	return out, rmap
}

// Run starts the Azarakhsh DNS Tunnel client and blocks until ctx is cancelled.
func Run(ctx context.Context, opts RunOptions) error {
	var cfg config.ClientConfig

	switch {
	case strings.TrimSpace(opts.JSONConfig) != "":
		raw := strings.TrimSpace(opts.JSONConfig)
		if !strings.HasPrefix(raw, "{") {
			if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil {
				raw = string(decoded)
			}
		}
		cfg = config.DefaultClientConfig()
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return fmt.Errorf("parse dnstunnel json config: %w", err)
		}
	case strings.TrimSpace(opts.ConfigPath) != "":
		loaded, err := config.LoadClientConfig(opts.ConfigPath)
		if err != nil {
			return fmt.Errorf("load dnstunnel config: %w", err)
		}
		cfg = loaded
	default:
		cfg = config.DefaultClientConfig()
	}

	if opts.AdaptiveMobile {
		ApplyAzarakhshMobileProfile(&cfg)
	}

	if opts.SocksListen != "" {
		host, portStr, err := net.SplitHostPort(opts.SocksListen)
		if err != nil {
			return fmt.Errorf("invalid -socks address %q: %w", opts.SocksListen, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return fmt.Errorf("invalid -socks port %q", portStr)
		}
		cfg.ListenIP = host
		cfg.ListenPort = port
	}

	if len(opts.Domains) > 0 {
		cleanDomains := make([]string, 0, len(opts.Domains))
		for _, d := range opts.Domains {
			if t := strings.TrimSpace(d); t != "" {
				cleanDomains = append(cleanDomains, t)
			}
		}
		if len(cleanDomains) > 0 {
			cfg.Domains = cleanDomains
		}
	}
	if len(cfg.Domains) == 0 {
		return fmt.Errorf("dnstunnel requires at least one tunnel domain (-dns-domains)")
	}

	if opts.EncryptionKey != "" {
		cfg.EncryptionKey = opts.EncryptionKey
	}
	if opts.EncryptionMethod >= 0 {
		cfg.DataEncryptionMethod = opts.EncryptionMethod
	}
	if cfg.DataEncryptionMethod != 0 && strings.TrimSpace(cfg.EncryptionKey) == "" {
		return fmt.Errorf("dnstunnel requires -dns-key when encryption method > 0")
	}

	if opts.CompressionType >= 0 && opts.CompressionType <= 3 {
		cfg.UploadCompressionType = opts.CompressionType
		cfg.DownloadCompressionType = opts.CompressionType
	}
	if opts.MaxActiveResolvers > 0 {
		cfg.MaxActiveResolvers = opts.MaxActiveResolvers
	}

	// Populate resolvers from file, CLI list, or built-in blackout fallback pool
	if opts.ResolversFile != "" {
		if _, err := os.Stat(opts.ResolversFile); err == nil {
			res, rmap, err := config.LoadClientResolvers(opts.ResolversFile)
			if err == nil && len(res) > 0 {
				cfg.Resolvers = res
				cfg.ResolverMap = rmap
			}
		}
	}
	if len(cfg.Resolvers) == 0 {
		candidates := opts.Resolvers
		if len(candidates) == 0 {
			candidates = DefaultBlackoutResolvers()
		}
		if opts.ScanBeforeStart {
			probed := ScanResolvers(ctx, cfg.Domains[0], candidates, 1800*time.Millisecond)
			if len(probed) > 0 {
				filtered := make([]string, 0, len(probed))
				for _, p := range probed {
					filtered = append(filtered, p.Resolver)
				}
				candidates = filtered
			}
		}
		cfg.Resolvers, cfg.ResolverMap = parseResolversList(candidates)
	}
	if len(cfg.Resolvers) == 0 {
		return fmt.Errorf("dnstunnel: no valid DNS resolvers configured")
	}

	// Ensure binary endianness helper is linked cleanly (unused import guard)
	_ = binary.BigEndian

	app, err := client.BootstrapLoadedConfig(cfg, opts.LogPath)
	if err != nil {
		return err
	}
	app.ShortPrintBanner()
	return app.Run(ctx)
}
