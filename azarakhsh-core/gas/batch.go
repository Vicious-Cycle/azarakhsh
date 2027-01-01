package gas

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Batching: a page asks for dozens of small files at nearly the same moment, and every Apps Script call has a
// large fixed cost. Plain sub-resource GETs that arrive within batchWindow of each other travel in ONE call
// (action "batch" -> UrlFetchApp.fetchAll), which is both faster and a fraction of the daily invocation quota.
// Anything that goes wrong inside a batch falls back to the normal single-request path (with its failover).
const (
	batchWindow   = 45 * time.Millisecond
	batchMaxItems = 12
	batchOffFor   = 30 * time.Minute
	warmIdleLimit = 10 * time.Minute
)

type batchItem struct {
	rq   relayRequest
	ctx  context.Context
	done chan batchOutcome // buffered(1)
}

type batchOutcome struct {
	status   int
	headers  map[string]string
	body     []byte
	fallback bool // caller should relay it on its own
}

// batchable: small plain GETs, and only while other GETs are already in flight (a lone request is never delayed).
func (p *RelayPool) batchable(rq relayRequest) bool {
	if len(p.nodes) == 0 || !strings.EqualFold(rq.Method, http.MethodGet) && rq.Method != "" {
		return false
	}
	if len(rq.Body) > 0 || looksLikeMedia(rq) || isTelegramWebRPC(rq.URL) {
		return false
	}
	if time.Now().UnixNano() < p.batchOffUntil.Load() {
		return false
	}
	return p.activeGets.Load() > 1
}

func (p *RelayPool) tryBatch(ctx context.Context, rq relayRequest) (int, map[string]string, []byte, bool) {
	p.batchOnce.Do(func() { go p.batchLoop() })
	it := &batchItem{rq: rq, ctx: ctx, done: make(chan batchOutcome, 1)}
	select {
	case p.batchQ <- it:
	default:
		return 0, nil, nil, false
	}
	select {
	case o := <-it.done:
		if o.fallback {
			return 0, nil, nil, false
		}
		return o.status, o.headers, o.body, true
	case <-ctx.Done():
		return 0, nil, nil, false
	}
}

func (p *RelayPool) batchLoop() {
	for {
		var first *batchItem
		select {
		case first = <-p.batchQ:
		case <-p.stop:
			return
		}
		items := []*batchItem{first}
		timer := time.NewTimer(batchWindow)
	collect:
		for len(items) < batchMaxItems {
			select {
			case it := <-p.batchQ:
				items = append(items, it)
			case <-timer.C:
				break collect
			}
		}
		timer.Stop()
		go p.runBatch(items)
	}
}

func (p *RelayPool) runBatch(items []*batchItem) {
	live := make([]*batchItem, 0, len(items))
	for _, it := range items {
		if it.ctx.Err() != nil {
			it.done <- batchOutcome{fallback: true}
			continue
		}
		live = append(live, it)
	}
	fallbackAll := func() {
		for _, it := range live {
			it.done <- batchOutcome{fallback: true}
		}
	}
	if len(live) <= 1 {
		fallbackAll()
		return
	}
	env := gasBatchEnvelope{Action: "batch", Light: true, GzBody: true}
	for _, it := range live {
		env.Items = append(env.Items, gasBatchItemReq{URL: it.rq.URL, Method: "GET", Headers: it.rq.Headers, FollowRedirects: true, GzBody: true})
	}
	raw, err := json.Marshal(env)
	if err != nil {
		fallbackAll()
		return
	}
	comp, label := compressForSend(raw)

	order := p.order()
	if len(order) > 2 {
		order = order[:2]
	}
	var resp *gasResponseEnvelope
	var n int
	for _, idx := range order {
		r, rn, err := p.callNode(context.Background(), idx, raw, comp, label, false)
		if err != nil {
			if strings.Contains(err.Error(), "missing_url") { // deployed script predates the batch action
				p.batchOffUntil.Store(time.Now().Add(batchOffFor).UnixNano())
				break
			}
			continue
		}
		resp, n = r, rn
		break
	}
	if resp == nil || len(resp.Items) != len(live) {
		if resp != nil {
			p.batchOffUntil.Store(time.Now().Add(batchOffFor).UnixNano())
		}
		fallbackAll()
		return
	}
	p.stats.batches.Add(1)
	p.stats.batched.Add(int64(len(live)))
	p.stats.bytesDown.Add(int64(n))
	for i, it := range live {
		st, h, b, err := finishEnvelope(&resp.Items[i])
		if err != nil {
			it.done <- batchOutcome{fallback: true}
			continue
		}
		it.done <- batchOutcome{status: st, headers: h, body: b}
	}
}

// Warm opens the TLS / HTTP2 connections to every deployment so the first real request of a browsing session does
// not pay for handshakes on a bad link. Cheap: Apps Script answers ?ping=1 without touching UrlFetch.
// The round trip also seeds each node's RTT estimate, so the first page already goes to the fastest deployment.
func (p *RelayPool) Warm() {
	for i := range p.nodes {
		go func(i int) {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			u := p.nodes[i].URL
			if strings.Contains(u, "?") {
				u += "&ping=1"
			} else {
				u += "?ping=1"
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return
			}
			t0 := time.Now()
			resp, err := p.clients[i].Do(req)
			if err != nil {
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode/100 == 2 && p.st[i].ewmaMs.Load() == 0 {
				// a ping is cheaper than a real relay call: seed pessimistically
				p.st[i].ewmaMs.CompareAndSwap(0, time.Since(t0).Milliseconds()+700)
			}
		}(i)
	}
}

// keepWarm re-pings deployments every 5 minutes ONLY while the pool has been active recently,
// so idle apps burn zero background Apps Script invocations. Also writes a one-line relay summary every minute.
func (p *RelayPool) keepWarm() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	tick := 0
	var last Stats
	for {
		select {
		case <-t.C:
			tick++
			if tick%5 == 0 {
				lastAct := p.lastActivity.Load()
				if lastAct > 0 && time.Since(time.Unix(0, lastAct)) < warmIdleLimit {
					p.Warm()
				}
			}
			cur := p.stats.snapshot()
			if cur.Requests != last.Requests {
				log.Printf("gas-stats 60s: req=%d cache=%d coalesced=%d batches=%d batched=%d hedges=%d err=%d nodes=%s",
					cur.Requests-last.Requests, cur.CacheHits-last.CacheHits, cur.Coalesced-last.Coalesced,
					cur.Batches-last.Batches, cur.Batched-last.Batched, cur.Hedges-last.Hedges, cur.Errors-last.Errors, p.nodeSummary())
			}
			last = cur
		case <-p.stop:
			return
		}
	}
}

// nodeSummary: "0:1800ms/2" = node index : smoothed RTT / in-flight, "!" marks a benched node.
func (p *RelayPool) nodeSummary() string {
	now := time.Now()
	var b strings.Builder
	for i, s := range p.st {
		if i > 0 {
			b.WriteByte(' ')
		}
		if s.cooling(now) {
			b.WriteByte('!')
		}
		b.WriteString(strconv.Itoa(i) + ":" + strconv.FormatInt(s.ewmaMs.Load(), 10) + "ms/" + strconv.Itoa(int(s.inflight.Load())))
	}
	return b.String()
}
