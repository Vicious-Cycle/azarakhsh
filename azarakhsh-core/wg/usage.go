package wg

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DomainUsageJSON is one row in /wg-usage representing a single destination host/domain.
type DomainUsageJSON struct {
	Host      string `json:"host"`
	DownBytes int64  `json:"down_bytes"`
	UpBytes   int64  `json:"up_bytes"`
	DownBps   int64  `json:"down_bps"`
	UpBps     int64  `json:"up_bps"`
	Active    int64  `json:"active"`
	Conns     int64  `json:"conns"`
}

// UsageSnapshotJSON is returned by GET /wg-usage on the local control API (127.0.0.1:10813).
type UsageSnapshotJSON struct {
	Running           bool              `json:"running"`
	Mode              string            `json:"mode"`
	UptimeSec         int64             `json:"uptime_sec"`
	RxWire            uint64            `json:"rx_wire"`
	TxWire            uint64            `json:"tx_wire"`
	RxPay             uint64            `json:"rx_pay"`
	TxPay             uint64            `json:"tx_pay"`
	JunkWire          uint64            `json:"junk_wire"`
	ObfsOverheadBytes uint64            `json:"obfs_overhead_bytes"`
	ObfsOverheadPct   float64           `json:"obfs_overhead_pct"`
	DownBps           int64             `json:"down_bps"`
	UpBps             int64             `json:"up_bps"`
	ActiveConns       int64             `json:"active_conns"`
	Domains           []DomainUsageJSON `json:"domains"`
}

type domainCounter struct {
	host      string
	downBytes atomic.Int64
	upBytes   atomic.Int64
	active    atomic.Int64
	conns     atomic.Int64
	lastSeen  atomic.Int64

	// prev snapshot for 1s rate computation (protected by tracker.rateMu)
	prevDown int64
	prevUp   int64
	downBps  atomic.Int64
	upBps    atomic.Int64
}

type usageTracker struct {
	mu      sync.RWMutex
	domains map[string]*domainCounter

	totalDown   atomic.Int64
	totalUp     atomic.Int64
	activeConns atomic.Int64

	rateMu    sync.Mutex
	lastTick  time.Time
	prevTotal int64
	prevUp    int64
	downBps   atomic.Int64
	upBps     atomic.Int64
}

func newUsageTracker() *usageTracker {
	return &usageTracker{
		domains:  make(map[string]*domainCounter),
		lastTick: time.Now(),
	}
}

func (u *usageTracker) getOrCreate(host string) *domainCounter {
	if u == nil {
		return nil
	}
	host = normalizeUsageHost(host)
	u.mu.RLock()
	dc, ok := u.domains[host]
	u.mu.RUnlock()
	if ok {
		return dc
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if dc, ok := u.domains[host]; ok {
		return dc
	}
	// Cap map growth on long-running sessions by evicting oldest inactive entries if > 512.
	if len(u.domains) >= 512 {
		var oldestKey string
		var oldestTs int64 = 1<<62 - 1
		for k, v := range u.domains {
			if v.active.Load() > 0 {
				continue
			}
			ts := v.lastSeen.Load()
			if ts < oldestTs {
				oldestTs = ts
				oldestKey = k
			}
		}
		if oldestKey != "" {
			delete(u.domains, oldestKey)
		}
	}
	dc = &domainCounter{host: host}
	dc.lastSeen.Store(time.Now().Unix())
	u.domains[host] = dc
	return dc
}

func (u *usageTracker) openConn(host string) *domainCounter {
	if u == nil {
		return nil
	}
	dc := u.getOrCreate(host)
	dc.conns.Add(1)
	dc.active.Add(1)
	dc.lastSeen.Store(time.Now().Unix())
	u.activeConns.Add(1)
	return dc
}

func (u *usageTracker) closeConn(dc *domainCounter) {
	if u == nil || dc == nil {
		return
	}
	if dc.active.Add(-1) < 0 {
		dc.active.Store(0)
	}
	if u.activeConns.Add(-1) < 0 {
		u.activeConns.Store(0)
	}
}

func (u *usageTracker) addUp(dc *domainCounter, n int64) {
	if u == nil || n <= 0 {
		return
	}
	u.totalUp.Add(n)
	if dc != nil {
		dc.upBytes.Add(n)
		dc.lastSeen.Store(time.Now().Unix())
	}
}

func (u *usageTracker) addDown(dc *domainCounter, n int64) {
	if u == nil || n <= 0 {
		return
	}
	u.totalDown.Add(n)
	if dc != nil {
		dc.downBytes.Add(n)
		dc.lastSeen.Store(time.Now().Unix())
	}
}

func (u *usageTracker) tickRates() {
	if u == nil {
		return
	}
	u.rateMu.Lock()
	defer u.rateMu.Unlock()
	now := time.Now()
	dt := now.Sub(u.lastTick).Seconds()
	if dt < 0.4 {
		return
	}
	u.lastTick = now

	td := u.totalDown.Load()
	tu := u.totalUp.Load()
	dDown := td - u.prevTotal
	dUp := tu - u.prevUp
	if dDown < 0 {
		dDown = 0
	}
	if dUp < 0 {
		dUp = 0
	}
	u.prevTotal = td
	u.prevUp = tu
	u.downBps.Store(int64(float64(dDown) / dt))
	u.upBps.Store(int64(float64(dUp) / dt))

	u.mu.RLock()
	for _, dc := range u.domains {
		cd := dc.downBytes.Load()
		cu := dc.upBytes.Load()
		dd := cd - dc.prevDown
		du := cu - dc.prevUp
		if dd < 0 {
			dd = 0
		}
		if du < 0 {
			du = 0
		}
		dc.prevDown = cd
		dc.prevUp = cu
		dc.downBps.Store(int64(float64(dd) / dt))
		dc.upBps.Store(int64(float64(du) / dt))
	}
	u.mu.RUnlock()
}

func (u *usageTracker) topDomains(limit int) []DomainUsageJSON {
	if u == nil {
		return nil
	}
	u.mu.RLock()
	out := make([]DomainUsageJSON, 0, len(u.domains))
	for _, dc := range u.domains {
		d := dc.downBytes.Load()
		up := dc.upBytes.Load()
		if d+up == 0 {
			continue
		}
		out = append(out, DomainUsageJSON{
			Host:      dc.host,
			DownBytes: d,
			UpBytes:   up,
			DownBps:   dc.downBps.Load(),
			UpBps:     dc.upBps.Load(),
			Active:    dc.active.Load(),
			Conns:     dc.conns.Load(),
		})
	}
	u.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		ti := out[i].DownBytes + out[i].UpBytes
		tj := out[j].DownBytes + out[j].UpBytes
		if ti != tj {
			return ti > tj
		}
		return out[i].Host < out[j].Host
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func normalizeUsageHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if h == "" {
		return "unknown"
	}
	// Group well-known Telegram DC IPs so users immediately recognize Telegram traffic.
	if ip := net.ParseIP(h); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			if (v4[0] == 149 && v4[1] == 154 && v4[2] >= 160 && v4[2] <= 175) ||
				(v4[0] == 91 && v4[1] == 108 && (v4[2] == 4 || v4[2] == 8 || v4[2] == 12 || v4[2] == 16 || v4[2] == 20 || v4[2] == 56)) {
				return "telegram.org (DC)"
			}
		}
		return h
	}
	// Collapse noisy subdomains into readable root service labels where helpful.
	parts := strings.Split(h, ".")
	if len(parts) >= 3 {
		last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
		switch last2 {
		case "googlevideo.com", "ytimg.com", "youtube.com",
			"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com",
			"anthropic.com", "claude.ai",
			"telesco.pe", "telegram.org", "cdn-telegram.org",
			"cdninstagram.com", "instagram.com", "fbcdn.net",
			"googleapis.com", "gstatic.com", "googleusercontent.com",
			"cloudflare.com", "github.com", "githubusercontent.com":
			return last2
		}
	}
	return h
}

// Active global pointers for the currently running WireGuard tunnel so /wg-usage can serve live stats.
var (
	liveUsageMu sync.RWMutex
	liveUsage   *usageTracker
	liveTm      *telemetry
)

func setLiveUsage(u *usageTracker, tm *telemetry) {
	liveUsageMu.Lock()
	liveUsage = u
	liveTm = tm
	liveUsageMu.Unlock()
}

// RegisterUsageHTTP registers GET /wg-usage on the local control API mux.
func RegisterUsageHTTP(mux *http.ServeMux) {
	mux.HandleFunc("/wg-usage", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		liveUsageMu.RLock()
		u := liveUsage
		tm := liveTm
		liveUsageMu.RUnlock()

		snap := UsageSnapshotJSON{Running: u != nil}
		if u != nil {
			u.tickRates()
			snap.DownBps = u.downBps.Load()
			snap.UpBps = u.upBps.Load()
			snap.ActiveConns = u.activeConns.Load()
			snap.Domains = u.topDomains(30)
		}
		if tm != nil {
			snap.Mode = tm.mode
			snap.UptimeSec = int64(time.Since(tm.start).Seconds())
			snap.RxWire = tm.rxWire.Load()
			snap.TxWire = tm.txWire.Load()
			snap.RxPay = tm.rxPay.Load()
			snap.TxPay = tm.txPay.Load()
			snap.JunkWire = tm.txJunkWire.Load()

			totalWire := snap.RxWire + snap.TxWire + snap.JunkWire
			totalPay := snap.RxPay + snap.TxPay
			if totalWire > totalPay {
				snap.ObfsOverheadBytes = totalWire - totalPay
				if totalWire > 0 {
					snap.ObfsOverheadPct = float64(snap.ObfsOverheadBytes) * 100.0 / float64(totalWire)
				}
			}
		}
		_ = json.NewEncoder(w).Encode(snap)
	})
}

// sniffClientDomain extracts TLS ClientHello SNI or HTTP Host from the first client payload bytes.
func sniffClientDomain(b []byte) string {
	if len(b) < 6 {
		return ""
	}
	if b[0] == 0x16 {
		return validSniffDomain(sniffTLSSNI(b))
	}
	return validSniffDomain(sniffHTTPRequestHost(b))
}

func sniffTLSSNI(b []byte) string {
	if len(b) < 5 || b[0] != 0x16 {
		return ""
	}
	rl := int(binary.BigEndian.Uint16(b[3:5]))
	b = b[5:]
	if len(b) > rl {
		b = b[:rl]
	}
	if len(b) < 4 || b[0] != 0x01 {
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
	if !skip(2+32) || len(b) < 1 {
		return ""
	}
	if !skip(1+int(b[0])) || len(b) < 2 {
		return ""
	}
	if !skip(2+int(binary.BigEndian.Uint16(b))) || len(b) < 1 {
		return ""
	}
	if !skip(1+int(b[0])) || len(b) < 2 {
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
		if t == 0 {
			d := b[:l]
			if len(d) < 5 {
				return ""
			}
			d = d[2:]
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

var wgHTTPMethods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "),
	[]byte("DELETE "), []byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT "),
}

func sniffHTTPRequestHost(b []byte) string {
	ok := false
	for _, m := range wgHTTPMethods {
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

func validSniffDomain(s string) string {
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
