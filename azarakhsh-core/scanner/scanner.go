package scanner

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	utls "github.com/refraction-networking/utls"
	"io"
	"math/rand"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var DefaultGoogleCIDRs = []string{
	"142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19",
	"172.253.0.0/16", "74.125.0.0/16", "108.177.0.0/17",
	"209.85.128.0/17", "64.233.160.0/19",
}

var DefaultCloudflareCIDRs = []string{
	"104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13",
	"162.158.0.0/15", "188.114.96.0/20", "141.101.64.0/18",
}

type Result struct {
	IP        string `json:"ip"`
	Port      int    `json:"port"`
	LatencyMs int    `json:"latency_ms"`
	JitterMs  int    `json:"jitter_ms,omitempty"`
	ConnectMs int    `json:"connect_ms,omitempty"`
	Score     int    `json:"score,omitempty"`
}

type Request struct {
	Provider     string   `json:"provider"` // "CLOUDFLARE" or "GOOGLE"
	CIDRs        []string `json:"cidrs,omitempty"`
	SeedIPs      []string `json:"seed_ips,omitempty"`
	Port         int      `json:"port,omitempty"`
	SNI          string   `json:"sni,omitempty"`
	SecondarySNI string   `json:"secondary_sni,omitempty"`
	SampleSize   int      `json:"sample_size,omitempty"`
	Concurrency  int      `json:"concurrency,omitempty"`
	TimeoutMs    int      `json:"timeout_ms,omitempty"`
	Deep         bool     `json:"deep,omitempty"`
	Expand       bool     `json:"expand,omitempty"`
	EarlyExit    int      `json:"early_exit,omitempty"`
}

func sampleIPs(cidrs []string, count int) []string {
	return sampleIPsUnique(cidrs, count, make(map[string]struct{}, count))
}

func sampleIPsUnique(cidrs []string, count int, seen map[string]struct{}) []string {
	if len(cidrs) == 0 || count <= 0 {
		return nil
	}
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	out := make([]string, 0, count)

	type netRange struct {
		base uint32
		mask uint32
	}
	var ranges []netRange
	for _, c := range cidrs {
		_, ipnet, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil {
			continue
		}
		ip4 := ipnet.IP.To4()
		if ip4 == nil {
			continue
		}
		base := binary.BigEndian.Uint32(ip4)
		mask := binary.BigEndian.Uint32(ipnet.Mask)
		ranges = append(ranges, netRange{base: base & mask, mask: mask})
	}
	if len(ranges) == 0 {
		return nil
	}

	attempts := count * 6
	for len(out) < count && attempts > 0 {
		attempts--
		r := ranges[rng.Intn(len(ranges))]
		hostBits := ^r.mask
		if hostBits < 2 {
			continue
		}
		host := 1 + uint32(rng.Int63n(int64(hostBits-1)))
		ipNum := r.base | host
		lastOct := ipNum & 0xFF
		if lastOct == 0 || lastOct == 255 {
			continue
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], ipNum)
		s := net.IP(b[:]).String()
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func neighborIPs(ip string, seen map[string]struct{}, count int) []string {
	parsed := net.ParseIP(ip).To4()
	if parsed == nil {
		return nil
	}
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	out := make([]string, 0, count)
	guard := count * 6
	for len(out) < count && guard > 0 {
		guard--
		cand := fmt.Sprintf("%d.%d.%d.%d", parsed[0], parsed[1], parsed[2], 1+rng.Intn(254))
		if _, dup := seen[cand]; !dup {
			seen[cand] = struct{}{}
			out = append(out, cand)
		}
	}
	return out
}

type probeOutcome struct {
	ip        string
	tcpMs     int
	tlsMs     int
	warmRTTs  []int
	connectMs int
	stage1    int
}

func probeUTLS(ctx context.Context, ip string, port int, sni, provider string, warmSamples int, timeout time.Duration) (*probeOutcome, bool) {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	t0 := time.Now()
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, false
	}
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	tcpMs := int(time.Since(t0).Milliseconds())
	if tcpMs < 1 {
		tcpMs = 1
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))
	t1 := time.Now()
	tlsConn := utls.UClient(conn, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: false,
		MinVersion:         utls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
	}, utls.HelloChrome_Auto)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, false
	}
	defer tlsConn.Close()
	tlsMs := int(time.Since(t1).Milliseconds())
	if tlsMs < 1 {
		tlsMs = 1
	}

	isCF := strings.EqualFold(provider, "CLOUDFLARE")
	method := "HEAD"
	path := "/"
	if isCF {
		method = "GET"
		if sni != "" && sni != "cloudflare.com" && sni != "speed.cloudflare.com" {
			path = "/ping"
		} else {
			path = "/cdn-cgi/trace"
		}
	}

	reader := bufio.NewReader(tlsConn)
	rtts := make([]int, 0, warmSamples)
	for i := 0; i < warmSamples; i++ {
		keep := i < warmSamples-1
		connHdr := "close"
		if keep {
			connHdr = "keep-alive"
		}
		req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: %s\r\n\r\n",
			method, path, sni, connHdr)
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
		reqStart := time.Now()
		if _, err := io.WriteString(tlsConn, req); err != nil {
			if i == 0 {
				return nil, false
			}
			break
		}
		statusLine, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(statusLine, "HTTP/1.") {
			if i == 0 {
				return nil, false
			}
			break
		}
		rtt := int(time.Since(reqStart).Milliseconds())
		if rtt < 1 {
			rtt = 1
		}
		parts := strings.SplitN(strings.TrimSpace(statusLine), " ", 3)
		if len(parts) < 2 {
			if i == 0 {
				return nil, false
			}
			break
		}
		code, _ := strconv.Atoi(parts[1])
		if code < 200 || code >= 500 || (isCF && code != 200) {
			if i == 0 {
				return nil, false
			}
			break
		}

		contentLength := -1
		connClose := false
		for h := 0; h < 64; h++ {
			line, err := reader.ReadString('\n')
			if err != nil {
				connClose = true
				break
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				break
			}
			lower := strings.ToLower(trimmed)
			if strings.HasPrefix(lower, "content-length:") {
				val := strings.TrimSpace(strings.TrimPrefix(lower, "content-length:"))
				if cl, err := strconv.Atoi(val); err == nil {
					contentLength = cl
				}
			}
			if strings.HasPrefix(lower, "connection:") && strings.Contains(lower, "close") {
				connClose = true
			}
		}
		if method != "HEAD" {
			if contentLength >= 0 && contentLength <= 65536 {
				if _, err := io.CopyN(io.Discard, reader, int64(contentLength)); err != nil {
					connClose = true
				}
			} else {
				connClose = true
			}
		}
		rtts = append(rtts, rtt)
		if !keep || connClose {
			break
		}
	}
	if len(rtts) == 0 {
		return nil, false
	}
	connMs := tcpMs + tlsMs
	return &probeOutcome{
		ip:        ip,
		tcpMs:     tcpMs,
		tlsMs:     tlsMs,
		warmRTTs:  rtts,
		connectMs: connMs,
		stage1:    connMs + rtts[len(rtts)-1],
	}, true
}

func verifySNIOnly(ctx context.Context, ip string, port int, sni string, timeout time.Duration) bool {
	if sni == "" {
		return true
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	tlsConn := utls.UClient(conn, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: false,
		MinVersion:         utls.VersionTLS12,
	}, utls.HelloChrome_Auto)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return false
	}
	_ = tlsConn.Close()
	return true
}

func medianInt(vals []int) int {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]int(nil), vals...)
	sort.Ints(cp)
	if len(cp)%2 == 1 {
		return cp[len(cp)/2]
	}
	return (cp[len(cp)/2-1] + cp[len(cp)/2]) / 2
}

func spreadInt(vals []int) int {
	if len(vals) < 2 {
		return 0
	}
	cp := append([]int(nil), vals...)
	sort.Ints(cp)
	idx := int(float64(len(cp)-1) * 0.9)
	return cp[idx] - cp[0]
}

// Scan probes seeds + CIDRs concurrently using uTLS Chrome fingerprint and returns sorted results.
func Scan(ctx context.Context, req Request) []Result {
	cidrs := req.CIDRs
	sni := req.SNI
	secondarySNI := req.SecondarySNI
	isGoogle := strings.EqualFold(req.Provider, "GOOGLE")
	if len(cidrs) == 0 {
		if isGoogle {
			cidrs = DefaultGoogleCIDRs
		} else {
			cidrs = DefaultCloudflareCIDRs
		}
	}
	if sni == "" {
		if isGoogle {
			sni = "script.google.com"
		} else {
			sni = "speed.cloudflare.com"
		}
	}
	if isGoogle && secondarySNI == "" {
		secondarySNI = "script.googleusercontent.com"
	}

	port := req.Port
	if port <= 0 {
		port = 443
	}
	sampleSize := req.SampleSize
	if sampleSize <= 0 || sampleSize > 500 {
		sampleSize = 72
	}
	concurrency := req.Concurrency
	if concurrency <= 0 || concurrency > 64 {
		concurrency = 32
	}
	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 1300 * time.Millisecond
	}

	seen := make(map[string]struct{}, sampleSize+len(req.SeedIPs))
	candidates := make([]string, 0, sampleSize+len(req.SeedIPs))
	for _, s := range req.SeedIPs {
		s = strings.TrimSpace(s)
		if net.ParseIP(s).To4() != nil {
			if _, dup := seen[s]; !dup {
				seen[s] = struct{}{}
				candidates = append(candidates, s)
			}
		}
	}
	candidates = append(candidates, sampleIPsUnique(cidrs, sampleSize, seen)...)

	var foundCount atomic.Int32
	earlyTarget := int32(req.EarlyExit)
	var mu sync.Mutex
	var stage1 []*probeOutcome

	runBatch := func(ips []string, warmSamples int) {
		sem := make(chan struct{}, concurrency)
		var wg sync.WaitGroup
		for _, ip := range ips {
			ip := ip
			wg.Add(1)
			go func() {
				defer wg.Done()
				if earlyTarget > 0 && foundCount.Load() >= earlyTarget {
					return
				}
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				if earlyTarget > 0 && foundCount.Load() >= earlyTarget {
					return
				}
				if out, ok := probeUTLS(ctx, ip, port, sni, req.Provider, warmSamples, timeout); ok {
					foundCount.Add(1)
					mu.Lock()
					stage1 = append(stage1, out)
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
	}

	s1Warm := 1
	if isGoogle && !req.Deep {
		s1Warm = 2
	}
	runBatch(candidates, s1Warm)

	if req.Expand && len(stage1) > 0 && (req.Deep || len(stage1) < 4) {
		sort.Slice(stage1, func(i, j int) bool { return stage1[i].stage1 < stage1[j].stage1 })
		limit := 8
		if len(stage1) < limit {
			limit = len(stage1)
		}
		var extra []string
		for _, b := range stage1[:limit] {
			extra = append(extra, neighborIPs(b.ip, seen, 6)...)
		}
		if len(extra) > 0 {
			earlyTarget = 0 // finish neighbor expansion
			runBatch(extra, s1Warm)
		}
	}

	sort.Slice(stage1, func(i, j int) bool { return stage1[i].stage1 < stage1[j].stage1 })

	if !req.Deep {
		topN := 10
		if len(stage1) < topN {
			topN = len(stage1)
		}
		var outMu sync.Mutex
		var results []Result
		var wg sync.WaitGroup
		for _, cand := range stage1[:topN] {
			cand := cand
			wg.Add(1)
			go func() {
				defer wg.Done()
				if secondarySNI != "" && !verifySNIOnly(ctx, cand.ip, port, secondarySNI, timeout) {
					return
				}
				warm := cand.warmRTTs[len(cand.warmRTTs)-1]
				score := warm + cand.connectMs/8
				outMu.Lock()
				results = append(results, Result{
					IP:        cand.ip,
					Port:      port,
					LatencyMs: warm,
					ConnectMs: cand.connectMs,
					Score:     score,
				})
				outMu.Unlock()
			}()
		}
		wg.Wait()
		sort.Slice(results, func(i, j int) bool { return results[i].Score < results[j].Score })
		return results
	}

	// Deep mode: 3 fresh connections x 4 warm requests per finalist
	finalists := 18
	if len(stage1) < finalists {
		finalists = len(stage1)
	}
	deepSem := make(chan struct{}, 6)
	var outMu sync.Mutex
	var results []Result
	var wg sync.WaitGroup
	for _, cand := range stage1[:finalists] {
		cand := cand
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case deepSem <- struct{}{}:
				defer func() { <-deepSem }()
			case <-ctx.Done():
				return
			}
			var tcps, tlss, warm []int
			fails := 0
			for r := 0; r < 3; r++ {
				o, ok := probeUTLS(ctx, cand.ip, port, sni, req.Provider, 4, timeout)
				if !ok {
					fails++
					if fails > 1 {
						return
					}
					continue
				}
				tcps = append(tcps, o.tcpMs)
				tlss = append(tlss, o.tlsMs)
				if len(o.warmRTTs) >= 3 {
					warm = append(warm, o.warmRTTs[1:]...)
				} else {
					warm = append(warm, o.warmRTTs...)
				}
			}
			if len(tcps) < 2 || len(warm) < 4 {
				return
			}
			if secondarySNI != "" && !verifySNIOnly(ctx, cand.ip, port, secondarySNI, timeout) {
				return
			}
			warmMed := medianInt(warm)
			jitter := spreadInt(warm)
			connMed := medianInt(tcps) + medianInt(tlss)
			score := warmMed + jitter/2 + connMed/8
			outMu.Lock()
			results = append(results, Result{
				IP:        cand.ip,
				Port:      port,
				LatencyMs: warmMed,
				JitterMs:  jitter,
				ConnectMs: connMed,
				Score:     score,
			})
			outMu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Score < results[j].Score })
	return results
}

// RegisterHTTP mounts /scanner/scan on the router control API mux.
func RegisterHTTP(mux *http.ServeMux) {
	mux.HandleFunc("/scanner/scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res := Scan(r.Context(), req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})
}
