package router

import (
	"encoding/json"
	"math"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// LoadBalanceMode mirrors Kotlin's LoadBalanceMode enum.
type LoadBalanceMode string

const (
	ModeAdaptiveLatency    LoadBalanceMode = "ADAPTIVE_LATENCY"
	ModeParallelRoundRobin LoadBalanceMode = "PARALLEL_ROUND_ROBIN"
	ModeFailover           LoadBalanceMode = "FAILOVER"
)

// Endpoint mirrors the routing-relevant fields of ServerEndpointEntity.
type Endpoint struct {
	URL           string `json:"url"`
	Name          string `json:"name"`
	Type          string `json:"type"` // e.g. VLESS, WIREGUARD, GAS_SCRIPT, CF_WORKER
	Weight        int    `json:"weight"`
	IsHealthy     bool   `json:"is_healthy"`
	LastLatencyMs int    `json:"last_latency_ms"`
	CleanIP       string `json:"clean_ip,omitempty"`
}

type nodeState struct {
	failStreak    int
	coolLevel     int
	cooldownUntil time.Time
	ewmaMs        int
	inFlight      int64
}

// Engine is the Go implementation of ParallelTunnelEngine's pool,
// health/cooldown state machine, EWMA latency tracker, and telemetry.
type Engine struct {
	mu            sync.RWMutex
	pool          []Endpoint
	mode          LoadBalanceMode
	nodes         map[string]*nodeState
	rrIndex       atomic.Uint64
	activeStreams atomic.Int64
	upBytes       atomic.Int64
	downBytes     atomic.Int64
	doh           *dohResolver
}

func New(socksAddr ...string) *Engine {
	socks := ""
	if len(socksAddr) > 0 {
		socks = socksAddr[0]
	}
	return &Engine{
		mode:  ModeAdaptiveLatency,
		nodes: make(map[string]*nodeState),
		doh:   newDohResolver(socks),
	}
}

func (e *Engine) getOrCreateNodeLocked(url string) *nodeState {
	ns, ok := e.nodes[url]
	if !ok {
		ns = &nodeState{}
		e.nodes[url] = ns
	}
	return ns
}

// UpdatePool replaces the active endpoint pool and load-balance mode.
func (e *Engine) UpdatePool(endpoints []Endpoint, mode LoadBalanceMode) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pool = append([]Endpoint(nil), endpoints...)
	if mode != "" {
		e.mode = mode
	}
}

// NoteFailure increments consecutive failure count; 3 in a row triggers
// exponential cooldown: 60s, 120s, 240s, 480s, capped at 600s.
func (e *Engine) NoteFailure(url string) time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	ns := e.getOrCreateNodeLocked(url)
	ns.failStreak++
	if ns.failStreak < 3 {
		return 0
	}
	ns.failStreak = 0
	lvl := ns.coolLevel
	if lvl > 4 {
		lvl = 4
	}
	ns.coolLevel++
	dur := time.Duration(60<<lvl) * time.Second
	if dur > 600*time.Second {
		dur = 600 * time.Second
	}
	ns.cooldownUntil = time.Now().Add(dur)
	return dur
}

// NoteSuccess resets failure streak/cooldown and updates EWMA latency (70/30).
func (e *Engine) NoteSuccess(url string, rttMs int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ns := e.getOrCreateNodeLocked(url)
	ns.failStreak = 0
	ns.coolLevel = 0
	ns.cooldownUntil = time.Time{}
	if rttMs > 0 {
		if ns.ewmaMs <= 0 {
			ns.ewmaMs = rttMs
		} else {
			v := (ns.ewmaMs*7 + rttMs*3) / 10
			if v < 1 {
				v = 1
			}
			ns.ewmaMs = v
		}
	}
}

// Bench forces a node into cooldown for dur.
func (e *Engine) Bench(url string, dur time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ns := e.getOrCreateNodeLocked(url)
	ns.cooldownUntil = time.Now().Add(dur)
}

func (e *Engine) RecordTraffic(up, down int64) {
	if up > 0 {
		e.upBytes.Add(up)
	}
	if down > 0 {
		e.downBytes.Add(down)
	}
}

func (e *Engine) IncStreams(delta int64) int64 {
	v := e.activeStreams.Add(delta)
	if v < 0 {
		e.activeStreams.Store(0)
		return 0
	}
	return v
}

// SelectCandidates returns endpoints ordered by the active LoadBalanceMode,
// always pushing cooled-down nodes to the end.
func (e *Engine) SelectCandidates(preferredType string) []Endpoint {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var filtered []Endpoint
	if preferredType != "" {
		for _, ep := range e.pool {
			if ep.Type == preferredType {
				filtered = append(filtered, ep)
			}
		}
	}
	if len(filtered) == 0 {
		filtered = append([]Endpoint(nil), e.pool...)
	}
	if len(filtered) == 0 {
		return nil
	}

	now := time.Now()
	isCooling := func(url string) bool {
		ns, ok := e.nodes[url]
		return ok && ns.cooldownUntil.After(now)
	}
	ewma := func(ep Endpoint) int {
		if ns, ok := e.nodes[ep.URL]; ok && ns.ewmaMs > 0 {
			return ns.ewmaMs
		}
		if ep.LastLatencyMs > 0 {
			return ep.LastLatencyMs
		}
		return 9999
	}
	inFlight := func(url string) int64 {
		if ns, ok := e.nodes[url]; ok {
			return ns.inFlight
		}
		return 0
	}

	switch e.mode {
	case ModeParallelRoundRobin:
		n := uint64(len(filtered))
		start := int((e.rrIndex.Add(1) - 1) % n)
		rot := make([]Endpoint, len(filtered))
		for i := range filtered {
			rot[i] = filtered[(start+i)%len(filtered)]
		}
		filtered = rot
	case ModeFailover:
		sort.SliceStable(filtered, func(i, j int) bool {
			a, b := filtered[i], filtered[j]
			if a.IsHealthy != b.IsHealthy {
				return a.IsHealthy
			}
			if a.Weight != b.Weight {
				return a.Weight > b.Weight
			}
			la, lb := a.LastLatencyMs, b.LastLatencyMs
			if la <= 0 {
				la = math.MaxInt32
			}
			if lb <= 0 {
				lb = math.MaxInt32
			}
			return la < lb
		})
	default: // ModeAdaptiveLatency
		sort.SliceStable(filtered, func(i, j int) bool {
			a, b := filtered[i], filtered[j]
			ca, cb := isCooling(a.URL), isCooling(b.URL)
			if ca != cb {
				return !ca
			}
			if a.IsHealthy != b.IsHealthy {
				return a.IsHealthy
			}
			fa, fb := inFlight(a.URL), inFlight(b.URL)
			if fa != fb {
				return fa < fb
			}
			ea, eb := ewma(a), ewma(b)
			if ea != eb {
				return ea < eb
			}
			return a.Weight > b.Weight
		})
	}

	// Ensure cooled-down nodes are always at the tail across all modes.
	sort.SliceStable(filtered, func(i, j int) bool {
		return !isCooling(filtered[i].URL) && isCooling(filtered[j].URL)
	})
	return filtered
}

// Snapshot returns a JSON-serializable view of router health and traffic.
type Snapshot struct {
	Mode          LoadBalanceMode      `json:"mode"`
	PoolSize      int                  `json:"pool_size"`
	ActiveStreams int64                `json:"active_streams"`
	UpBytes       int64                `json:"up_bytes"`
	DownBytes     int64                `json:"down_bytes"`
	Nodes         map[string]NodeStats `json:"nodes"`
}

type NodeStats struct {
	FailStreak int   `json:"fail_streak"`
	CoolLevel  int   `json:"cool_level"`
	CoolingSec int64 `json:"cooling_sec"`
	EwmaMs     int   `json:"ewma_ms"`
}

func (e *Engine) Snapshot() Snapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	now := time.Now()
	nodes := make(map[string]NodeStats, len(e.nodes))
	for url, ns := range e.nodes {
		var rem int64
		if ns.cooldownUntil.After(now) {
			rem = int64(ns.cooldownUntil.Sub(now).Seconds())
		}
		nodes[url] = NodeStats{
			FailStreak: ns.failStreak,
			CoolLevel:  ns.coolLevel,
			CoolingSec: rem,
			EwmaMs:     ns.ewmaMs,
		}
	}
	return Snapshot{
		Mode:          e.mode,
		PoolSize:      len(e.pool),
		ActiveStreams: e.activeStreams.Load(),
		UpBytes:       e.upBytes.Load(),
		DownBytes:     e.downBytes.Load(),
		Nodes:         nodes,
	}
}

// RegisterHTTP mounts the router control plane endpoints onto mux.
func (e *Engine) RegisterHTTP(mux *http.ServeMux) {
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	mux.HandleFunc("/router/pool", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Mode      LoadBalanceMode `json:"mode"`
			Endpoints []Endpoint      `json:"endpoints"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		e.UpdatePool(req.Endpoints, req.Mode)
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("/router/candidates", func(w http.ResponseWriter, r *http.Request) {
		pref := r.URL.Query().Get("type")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(e.SelectCandidates(pref))
	})

	mux.HandleFunc("/router/node/fail", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			URL string `json:"url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.URL == "" {
			http.Error(w, "invalid url", http.StatusBadRequest)
			return
		}
		dur := e.NoteFailure(req.URL)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"cooldown_ms": dur.Milliseconds()})
	})

	mux.HandleFunc("/router/node/success", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			URL   string `json:"url"`
			RttMs int    `json:"rtt_ms"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.URL == "" {
			http.Error(w, "invalid url", http.StatusBadRequest)
			return
		}
		e.NoteSuccess(req.URL, req.RttMs)
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("/router/node/bench", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			URL string `json:"url"`
			Ms  int64  `json:"ms"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.URL == "" || req.Ms <= 0 {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		e.Bench(req.URL, time.Duration(req.Ms)*time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("/router/stats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(e.Snapshot())
	})

	mux.HandleFunc("/router/doh", e.handleDOH)
}
