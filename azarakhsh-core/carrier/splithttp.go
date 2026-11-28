package carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"azarakhsh-core/proto"
)

const (
	downlinkIdleTimeout = 60 * time.Second // server pings every 12-20s
	reorderLimit        = 512
)

type EndpointConfig struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Secret      string `json:"secret"`
	CleanIP     string `json:"clean_ip"`
	SNI         string `json:"sni"`
	TLSFragment bool   `json:"tls_fragment"`
	IsGAS       bool   `json:"is_gas"`
}

type StreamHandler interface {
	OnStreamData(streamID uint32, data []byte)
	OnStreamClose(streamID uint32)
}

type endpointState struct {
	cfg      EndpointConfig
	client   *http.Client
	keys     *proto.Keys
	ewmaMs   atomic.Int64
	failures atomic.Int32
	coolTil  atomic.Int64
}

type clientStream struct {
	h  StreamHandler
	mu sync.Mutex
	ro *proto.Reorder
}

type SessionClient struct {
	sessionID  [16]byte
	sessionHex string
	endpoints  []*endpointState
	maxPad     int

	mu       sync.RWMutex
	streams  map[uint32]*clientStream
	nextID   atomic.Uint32
	uplinkCh chan *proto.Frame

	// The uplink and downlink MUST talk to the same server, so both follow
	// one sticky "current" endpoint.
	cur      atomic.Pointer[endpointState]
	dlMu     sync.Mutex
	dlCancel context.CancelFunc

	ctx    context.Context
	cancel context.CancelFunc

	BytesUp      atomic.Uint64
	BytesDown    atomic.Uint64
	Reconnects   atomic.Uint64
	ActiveStream atomic.Int32
}

func NewSessionClient(cfgs []EndpointConfig, maxPad int) (*SessionClient, error) {
	if len(cfgs) == 0 {
		return nil, errors.New("azarakhsh: no endpoints configured")
	}
	var sid [16]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	sc := &SessionClient{
		sessionID:  sid,
		sessionHex: hex.EncodeToString(sid[:]),
		maxPad:     maxPad,
		streams:    make(map[uint32]*clientStream),
		uplinkCh:   make(chan *proto.Frame, 512),
		ctx:        ctx,
		cancel:     cancel,
	}
	for _, c := range cfgs {
		keys, err := proto.DeriveKeys(c.Secret)
		if err != nil {
			cancel()
			return nil, err
		}
		sni := c.SNI
		if sni == "" {
			sni = extractHost(c.URL)
		}
		es := &endpointState{
			cfg:    c,
			client: NewStealthHTTPClient(c.CleanIP, sni, c.TLSFragment, 25*time.Second),
			keys:   keys,
		}
		es.ewmaMs.Store(200)
		sc.endpoints = append(sc.endpoints, es)
	}
	go sc.uplinkLoop()
	go sc.downlinkLoop()
	return sc, nil
}

func (sc *SessionClient) Close() {
	sc.cancel()
}

func (sc *SessionClient) RegisterStream(h StreamHandler) uint32 {
	id := sc.nextID.Add(1)
	cs := &clientStream{h: h, ro: proto.NewReorder(1, reorderLimit)}
	sc.mu.Lock()
	sc.streams[id] = cs
	sc.mu.Unlock()
	sc.ActiveStream.Add(1)
	return id
}

func (sc *SessionClient) UnregisterStream(id uint32) {
	sc.mu.Lock()
	_, existed := sc.streams[id]
	delete(sc.streams, id)
	sc.mu.Unlock()
	if existed {
		sc.ActiveStream.Add(-1)
	}
}

// failStream closes one stream locally (used when its frames could not be sent).
func (sc *SessionClient) failStream(id uint32) {
	sc.mu.Lock()
	cs, ok := sc.streams[id]
	if ok {
		delete(sc.streams, id)
	}
	sc.mu.Unlock()
	if ok {
		sc.ActiveStream.Add(-1)
		cs.h.OnStreamClose(id)
	}
}

func (sc *SessionClient) failAllStreams() {
	sc.mu.Lock()
	old := sc.streams
	sc.streams = make(map[uint32]*clientStream)
	sc.mu.Unlock()
	for id, cs := range old {
		sc.ActiveStream.Add(-1)
		cs.h.OnStreamClose(id)
	}
}

func (sc *SessionClient) failBatchStreams(batch []*proto.Frame) {
	seen := make(map[uint32]struct{})
	for _, f := range batch {
		if f.Flags&(proto.FlagSYN|proto.FlagDATA) == 0 {
			continue
		}
		if _, ok := seen[f.StreamID]; ok {
			continue
		}
		seen[f.StreamID] = struct{}{}
		sc.failStream(f.StreamID)
	}
}

func (sc *SessionClient) SendFrame(f *proto.Frame) error {
	f.SessionID = sc.sessionID
	select {
	case sc.uplinkCh <- f:
		return nil
	case <-sc.ctx.Done():
		return sc.ctx.Err()
	}
}

func (sc *SessionClient) pickEndpoint() *endpointState {
	now := time.Now().UnixMilli()
	var best *endpointState
	bestScore := int64(1 << 60)
	for _, ep := range sc.endpoints {
		if ep.coolTil.Load() > now {
			continue
		}
		score := ep.ewmaMs.Load() + int64(ep.failures.Load())*250
		if ep.cfg.IsGAS {
			score += 1500 // prefer Split-HTTP over GAS unless Split-HTTP fails
		}
		if score < bestScore {
			bestScore = score
			best = ep
		}
	}
	if best == nil {
		return sc.endpoints[0]
	}
	return best
}

// activeEndpoint returns the sticky endpoint, switching only when it is cooling
// down. A switch drops all open streams (they live on the old server).
func (sc *SessionClient) activeEndpoint() *endpointState {
	now := time.Now().UnixMilli()
	if cur := sc.cur.Load(); cur != nil && cur.coolTil.Load() <= now {
		return cur
	}
	best := sc.pickEndpoint()
	prev := sc.cur.Swap(best)
	if prev != nil && prev != best {
		sc.cancelDownlink()
		sc.failAllStreams()
	}
	return best
}

func (sc *SessionClient) setDownlinkCancel(c context.CancelFunc) {
	sc.dlMu.Lock()
	sc.dlCancel = c
	sc.dlMu.Unlock()
}

func (sc *SessionClient) cancelDownlink() {
	sc.dlMu.Lock()
	c := sc.dlCancel
	sc.dlMu.Unlock()
	if c != nil {
		c()
	}
}

const (
	uplinkParallel = 3  // concurrent POSTs in flight
	uplinkBatchMax = 32 // frames per POST
)

// uplinkLoop sends batches with up to uplinkParallel POSTs in flight. Frames
// carry Seq and the server reorders them, so DATA/FIN batches may overlap.
// The server drops DATA for a stream it has not seen a SYN for, so any batch
// containing a SYN is sent synchronously: it finishes before the next batch
// starts, which keeps later frames of that stream behind their SYN.
func (sc *SessionClient) uplinkLoop() {
	sem := make(chan struct{}, uplinkParallel)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		select {
		case <-sc.ctx.Done():
			return
		case first := <-sc.uplinkCh:
			batch := make([]*proto.Frame, 1, uplinkBatchMax)
			batch[0] = first
		drain:
			for len(batch) < uplinkBatchMax {
				select {
				case f := <-sc.uplinkCh:
					batch = append(batch, f)
				default:
					break drain
				}
			}
			hasSYN := false
			for _, f := range batch {
				if f.Flags&proto.FlagSYN != 0 {
					hasSYN = true
					break
				}
			}
			if hasSYN {
				sc.sendBatch(batch)
				continue
			}
			select {
			case sem <- struct{}{}:
			case <-sc.ctx.Done():
				return
			}
			wg.Add(1)
			go func(b []*proto.Frame) {
				defer wg.Done()
				defer func() { <-sem }()
				sc.sendBatch(b)
			}(batch)
		}
	}
}

// sendBatch uploads one batch. Frames are lost on error: close their streams so
// the apps retry instead of hanging forever. Pooled payloads are returned after
// the last retry, because every attempt re-encodes the same frames.
func (sc *SessionClient) sendBatch(b []*proto.Frame) {
	if err := sc.flushBatch(b); err != nil {
		sc.failBatchStreams(b)
	}
	releasePayloads(b)
}

// payloadPool recycles full-size upload payload buffers.
var payloadPool = sync.Pool{New: func() any { return new([proto.MaxChunkSize]byte) }}

// poolMin is the smallest payload worth pooling: a pooled buffer is always
// MaxChunkSize, which would waste queue memory for tiny reads.
const poolMin = 4096

// GetPayloadBuf returns a buffer of length n for a DATA frame passed to
// SendFrame. Large buffers come from a pool and are recycled once the frame has
// been sent, so the caller must not touch the slice after SendFrame.
func GetPayloadBuf(n int) []byte {
	if n >= poolMin && n <= proto.MaxChunkSize {
		a := payloadPool.Get().(*[proto.MaxChunkSize]byte)
		return a[:n]
	}
	return make([]byte, n)
}

func releasePayloads(batch []*proto.Frame) {
	for _, f := range batch {
		if f.Flags&proto.FlagDATA != 0 && cap(f.Payload) == proto.MaxChunkSize {
			payloadPool.Put((*[proto.MaxChunkSize]byte)(f.Payload[:proto.MaxChunkSize]))
			f.Payload = nil
		}
	}
}

func (sc *SessionClient) flushBatch(batch []*proto.Frame) error {
	var lastErr error
	tries := len(sc.endpoints) + 1
	for attempt := 0; attempt < tries; attempt++ {
		if sc.ctx.Err() != nil {
			return sc.ctx.Err()
		}
		if attempt > 0 {
			time.Sleep(30 * time.Millisecond)
		}
		ep := sc.activeEndpoint()
		var buf bytes.Buffer
		// per frame: 4 length + 12 nonce + 16 GCM tag + header + payload + padding
		est := 0
		padMax := sc.maxPad
		if padMax > 255 {
			padMax = 255
		}
		for _, f := range batch {
			est += 4 + 12 + 16 + proto.HeaderSize + len(f.Payload) + padMax
		}
		buf.Grow(est)
		for _, f := range batch {
			if err := proto.WriteEncryptedFrame(&buf, ep.keys.AEAD, f, sc.maxPad); err != nil {
				return err
			}
		}
		start := time.Now()
		u := strings.TrimRight(ep.cfg.URL, "/") + "/u?s=" + sc.sessionHex + "&t=" + ep.keys.SessionToken(sc.sessionHex)
		if ep.cfg.IsGAS {
			u = ep.cfg.URL
		}
		req, err := http.NewRequestWithContext(sc.ctx, http.MethodPost, u, bytes.NewReader(buf.Bytes()))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/126.0.0.0 Mobile Safari/537.36")
		resp, err := ep.client.Do(req)
		if err != nil {
			ep.failures.Add(1)
			ep.coolTil.Store(time.Now().Add(4 * time.Second).UnixMilli())
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			rtt := time.Since(start).Milliseconds()
			prev := ep.ewmaMs.Load()
			ep.ewmaMs.Store((prev*7 + rtt*3) / 10)
			ep.failures.Store(0)
			sc.BytesUp.Add(uint64(buf.Len()))
			return nil
		}
		ep.failures.Add(1)
		ep.coolTil.Store(time.Now().Add(5 * time.Second).UnixMilli())
		lastErr = fmt.Errorf("uplink status %d", resp.StatusCode)
	}
	return lastErr
}

func (sc *SessionClient) downlinkLoop() {
	for {
		if sc.ctx.Err() != nil {
			return
		}
		ep := sc.activeEndpoint()
		if ep.cfg.IsGAS {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		sc.runDownlink(ep)
	}
}

func (sc *SessionClient) runDownlink(ep *endpointState) {
	ctx, cancel := context.WithCancel(sc.ctx)
	defer cancel()
	sc.setDownlinkCancel(cancel)

	u := strings.TrimRight(ep.cfg.URL, "/") + "/d?s=" + sc.sessionHex + "&t=" + ep.keys.SessionToken(sc.sessionHex)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		time.Sleep(50 * time.Millisecond)
		return
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/126.0.0.0 Mobile Safari/537.36")

	resp, err := ep.client.Do(req)
	if err != nil {
		ep.failures.Add(1)
		sc.Reconnects.Add(1)
		time.Sleep(50 * time.Millisecond)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		ep.failures.Add(1)
		ep.coolTil.Store(time.Now().Add(5 * time.Second).UnixMilli())
		sc.Reconnects.Add(1)
		time.Sleep(100 * time.Millisecond)
		return
	}
	ep.failures.Store(0)

	// If the server goes silent (no frame, no ping) the read would block forever.
	watchdog := time.AfterFunc(downlinkIdleTimeout, cancel)
	defer watchdog.Stop()
	br := bufio.NewReaderSize(resp.Body, 64<<10)
	for {
		f, err := proto.ReadEncryptedFrame(br, ep.keys.AEAD)
		if err != nil {
			break
		}
		watchdog.Reset(downlinkIdleTimeout)
		sc.BytesDown.Add(uint64(len(f.Payload)))
		sc.dispatch(f)
	}
	sc.Reconnects.Add(1)
	time.Sleep(25 * time.Millisecond)
}

func (sc *SessionClient) dispatch(f *proto.Frame) {
	if f.StreamID == 0 {
		return // PING / PONG
	}
	sc.mu.RLock()
	cs := sc.streams[f.StreamID]
	sc.mu.RUnlock()
	if cs == nil {
		return
	}
	cs.mu.Lock()
	ready, err := cs.ro.Push(f)
	cs.mu.Unlock()
	if err != nil {
		sc.failStream(f.StreamID)
		return
	}
	for _, rf := range ready {
		if len(rf.Payload) > 0 {
			cs.h.OnStreamData(rf.StreamID, rf.Payload)
		}
		if rf.Flags&proto.FlagFIN != 0 {
			cs.h.OnStreamClose(rf.StreamID)
			sc.UnregisterStream(rf.StreamID)
			return
		}
	}
}

func (sc *SessionClient) SnapshotStats() map[string]any {
	ep := sc.cur.Load()
	if ep == nil {
		ep = sc.endpoints[0]
	}
	return map[string]any{
		"session":        sc.sessionHex[:12],
		"active_streams": sc.ActiveStream.Load(),
		"bytes_up":       sc.BytesUp.Load(),
		"bytes_down":     sc.BytesDown.Load(),
		"reconnects":     sc.Reconnects.Load(),
		"active_node":    ep.cfg.Name,
		"ewma_ms":        ep.ewmaMs.Load(),
	}
}

func extractHost(raw string) string {
	s := strings.TrimPrefix(raw, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.SplitN(s, "/", 2)[0]
	s = strings.SplitN(s, ":", 2)[0]
	return s
}
