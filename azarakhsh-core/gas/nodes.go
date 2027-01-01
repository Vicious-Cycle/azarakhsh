package gas

import (
	"math/rand"
	"sort"
	"sync/atomic"
	"time"
)

// Tuning for the Apps Script relay. One GAS call costs 1-3 s whatever the payload, so the pool has to
// (a) never wait on a single stuck deployment, (b) spread work over the healthy deployments and
// (c) stay under the per-account limits instead of triggering "invoked too many times".
const (
	// nodeMaxInflight caps simultaneous calls per deployment (consumer accounts are throttled well below the documented 30).
	nodeMaxInflight = 6
	// defaultNodeRTTMs is assumed for a deployment nobody has measured yet (slightly optimistic so it gets tried).
	defaultNodeRTTMs = 1800
	// inflightPenaltyMs is added to a node's score for every call already running on it.
	inflightPenaltyMs = 400
	quotaCooldown     = 10 * time.Minute
	failCooldownBase  = 15 * time.Second
	macDisableFor     = 30 * time.Minute
	hedgeMinDelay     = 3000 * time.Millisecond
	hedgeMaxDelay     = 6 * time.Second
	maxLiveHedges     = 3
)

type nodeState struct {
	ewmaMs      atomic.Int64
	inflight    atomic.Int32
	fails       atomic.Int32
	cooldownTil atomic.Int64 // unix nano
	macOffUntil atomic.Int64 // unix nano: deployed script predates enc:"mac"
	lastUsed    atomic.Int64 // unix nano: last real request on this node
}

func (s *nodeState) cooling(now time.Time) bool { return now.UnixNano() < s.cooldownTil.Load() }

func (s *nodeState) macAllowed(now time.Time) bool { return now.UnixNano() >= s.macOffUntil.Load() }

func (s *nodeState) disableMac(d time.Duration) {
	if d <= 0 {
		d = macDisableFor
	}
	s.macOffUntil.Store(time.Now().Add(d).UnixNano())
}

func (s *nodeState) markUsed() {
	s.lastUsed.Store(time.Now().UnixNano())
}

// observe records a successful call (EWMA, alpha 0.3) and clears the failure streak.
func (s *nodeState) observe(ms int64) {
	if ms < 1 {
		ms = 1
	}
	s.fails.Store(0)
	s.markUsed()
	for {
		prev := s.ewmaMs.Load()
		next := ms
		if prev > 0 {
			next = (prev*7 + ms*3) / 10
		}
		if s.ewmaMs.CompareAndSwap(prev, next) {
			return
		}
	}
}

// fail records a failed call. Quota/429 benches the node for a long time, transport errors back off progressively.
func (s *nodeState) fail(quota bool) {
	s.failWithNodeCount(quota, 2)
}

// failWithNodeCount softens transient cooldowns when there is only 1 GAS node in the pool so a brief
// hiccup does not freeze Telegram message sending for 15-90s.
func (s *nodeState) failWithNodeCount(quota bool, nodeCount int) {
	n := s.fails.Add(1)
	var d time.Duration
	if nodeCount <= 1 {
		switch {
		case quota:
			d = 2 * time.Minute
		case n >= 4:
			d = 3 * time.Second
		}
	} else {
		switch {
		case quota:
			d = quotaCooldown
		case n >= 3:
			k := n - 2
			if k > 6 {
				k = 6
			}
			d = failCooldownBase * time.Duration(k)
		}
	}
	if d > 0 {
		s.cooldownTil.Store(time.Now().Add(d).UnixNano())
	}
}

func (s *nodeState) score() float64 {
	ew := float64(s.ewmaMs.Load())
	if ew <= 0 {
		ew = defaultNodeRTTMs * 0.8
	}
	sc := ew + float64(s.inflight.Load())*inflightPenaltyMs + rand.Float64()*60
	if s.inflight.Load() >= nodeMaxInflight {
		sc += 10_000
	}
	return sc
}

// order returns node indexes best-first: healthy nodes by (smoothed RTT + load), then cooling nodes by how soon
// they come back. Cooling nodes stay in the list as a last resort so a pool where everything is benched still tries.
func (p *RelayPool) order() []int {
	now := time.Now()
	type cand struct {
		idx   int
		score float64
	}
	healthy := make([]cand, 0, len(p.nodes))
	var cooling []cand
	for i, s := range p.st {
		if s.cooling(now) {
			cooling = append(cooling, cand{i, float64(s.cooldownTil.Load())})
			continue
		}
		healthy = append(healthy, cand{i, s.score()})
	}
	sort.Slice(healthy, func(a, b int) bool { return healthy[a].score < healthy[b].score })
	sort.Slice(cooling, func(a, b int) bool { return cooling[a].score < cooling[b].score })
	out := make([]int, 0, len(p.nodes))
	for _, c := range healthy {
		out = append(out, c.idx)
	}
	for _, c := range cooling {
		out = append(out, c.idx)
	}
	return out
}

// hedgeDelay is how long an idempotent request waits on its first node before a second node is tried in parallel.
func (p *RelayPool) hedgeDelay(idx int) time.Duration {
	d := time.Duration(float64(p.st[idx].ewmaMs.Load())*1.6) * time.Millisecond
	if d < hedgeMinDelay {
		d = hedgeMinDelay
	}
	if d > hedgeMaxDelay {
		d = hedgeMaxDelay
	}
	return d
}
