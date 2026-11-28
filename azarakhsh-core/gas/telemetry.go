package gas

import "sync/atomic"

// Stats holds lock-free atomic counters for GAS relay performance and cache efficiency.
type Stats struct {
	Requests  int64 `json:"requests"`
	CacheHits int64 `json:"cache_hits"`
	Coalesced int64 `json:"coalesced"`
	Errors    int64 `json:"errors"`
	BytesUp   int64 `json:"bytes_up"`
	BytesDown int64 `json:"bytes_down"`
	LastRTTMs int64 `json:"last_rtt_ms"`
	Hedges    int64 `json:"hedges"`
	Batches   int64 `json:"batches"`
	Batched   int64 `json:"batched_items"`
}

type atomicStats struct {
	requests  atomic.Int64
	cacheHits atomic.Int64
	coalesced atomic.Int64
	errors    atomic.Int64
	bytesUp   atomic.Int64
	bytesDown atomic.Int64
	lastRTTMs atomic.Int64
	hedges    atomic.Int64
	batches   atomic.Int64
	batched   atomic.Int64
}

func (s *atomicStats) snapshot() Stats {
	return Stats{
		Requests:  s.requests.Load(),
		CacheHits: s.cacheHits.Load(),
		Coalesced: s.coalesced.Load(),
		Errors:    s.errors.Load(),
		BytesUp:   s.bytesUp.Load(),
		BytesDown: s.bytesDown.Load(),
		LastRTTMs: s.lastRTTMs.Load(),
		Hedges:    s.hedges.Load(),
		Batches:   s.batches.Load(),
		Batched:   s.batched.Load(),
	}
}
