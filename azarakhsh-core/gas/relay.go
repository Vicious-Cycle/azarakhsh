package gas

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"azarakhsh-core/carrier"
	"golang.org/x/net/http2"
)

type NodeConfig struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Secret  string `json:"secret"`
	CleanIP string `json:"clean_ip"`
}

type Config struct {
	Listen      string       `json:"listen"`
	CACertPath  string       `json:"ca_cert_path"`
	CAKeyPath   string       `json:"ca_key_path"`
	TLSFragment bool         `json:"tls_fragment"`
	Nodes       []NodeConfig `json:"nodes"`
}

type inflightCall struct {
	done    chan struct{}
	status  int
	headers map[string]string
	body    []byte
	err     error
}

type RelayPool struct {
	nodes    []NodeConfig
	clients  []*http.Client
	st       []*nodeState
	cache    *ResponseCache
	stats    atomicStats
	mu       sync.Mutex
	inflight map[string]*inflightCall

	activeGets   atomic.Int32
	hedgesLive   atomic.Int32
	lastActivity atomic.Int64 // unix nano: used by keepWarm to skip idle pings

	batchQ        chan *batchItem
	batchOnce     sync.Once
	batchOffUntil atomic.Int64 // unix nano: batching disabled (script without "batch" action)
	stop          chan struct{}
	stopOnce      sync.Once
}

func NewRelayPool(nodes []NodeConfig, tlsFragment bool) *RelayPool {
	clients := make([]*http.Client, len(nodes))
	st := make([]*nodeState, len(nodes))
	for i, n := range nodes {
		// 65s timeout accommodates Gemini/AI non-streaming generations and Telegram ~25s long-polls over Apps Script.
		clients[i] = carrier.NewStealthHTTPClient(n.CleanIP, "", tlsFragment, 65*time.Second)
		st[i] = &nodeState{}
	}
	return &RelayPool{
		nodes:    nodes,
		clients:  clients,
		st:       st,
		cache:    NewResponseCache(16 * 1024 * 1024),
		inflight: make(map[string]*inflightCall),
		batchQ:   make(chan *batchItem, 256),
		stop:     make(chan struct{}),
	}
}

// Close stops the background warm-up loop.
func (p *RelayPool) Close() { p.stopOnce.Do(func() { close(p.stop) }) }

func (p *RelayPool) SnapshotStats() Stats {
	return p.stats.snapshot()
}

type gasRequestEnvelope struct {
	Action          string            `json:"action"`
	URL             string            `json:"url"`
	Method          string            `json:"method"`
	Headers         map[string]string `json:"headers"`
	FollowRedirects bool              `json:"followRedirects"`
	Light           bool              `json:"light"`
	GzBody          bool              `json:"gzBody"`
	NoGz            bool              `json:"nogz,omitempty"`
	BodyB64         string            `json:"bodyB64,omitempty"`
}

type gasBatchItemReq struct {
	URL             string            `json:"url"`
	Method          string            `json:"method"`
	Headers         map[string]string `json:"headers"`
	FollowRedirects bool              `json:"followRedirects"`
	GzBody          bool              `json:"gzBody"`
}

type gasBatchEnvelope struct {
	Action string            `json:"action"`
	Items  []gasBatchItemReq `json:"items"`
	Light  bool              `json:"light"`
	GzBody bool              `json:"gzBody"`
}

type gasOuterEnvelope struct {
	Enc  any    `json:"enc"`
	Comp string `json:"comp"`
	Data string `json:"data"`
}

// headerMap accepts both "k": "v" and "k": ["v1","v2"] (Apps Script getAllHeaders() returns an
// array for repeated headers such as Set-Cookie, which google.com/youtube.com always send).
// Repeated Set-Cookie values are joined with "\n" and split again when writing the response.
type headerMap map[string]string

func (h *headerMap) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		var str string
		if err := json.Unmarshal(v, &str); err == nil {
			out[k] = str
			continue
		}
		var arr []string
		if err := json.Unmarshal(v, &arr); err == nil {
			sep := ", "
			if strings.EqualFold(k, "set-cookie") {
				sep = "\n"
			}
			out[k] = strings.Join(arr, sep)
		}
	}
	*h = out
	return nil
}

type gasResponseEnvelope struct {
	Ok      *bool                 `json:"ok,omitempty"`
	Status  int                   `json:"status"`
	Headers headerMap             `json:"headers"`
	Body    string                `json:"body"`
	BodyB64 string                `json:"bodyB64"`
	BodyEnc string                `json:"bodyEnc"`
	Enc     bool                  `json:"enc"`
	Comp    string                `json:"comp"`
	Data    string                `json:"data"`
	Error   string                `json:"error"`
	Items   []gasResponseEnvelope `json:"items,omitempty"`
}

func (p *RelayPool) Do(ctx context.Context, targetURL, method string, headers map[string]string, body []byte) (int, map[string]string, []byte, error) {
	if len(p.nodes) == 0 {
		return 503, nil, nil, errors.New("no GAS nodes configured")
	}
	if isCacheableRequest(method, headers, body) {
		key := cacheKey(targetURL, headers)
		if st, hdrs, cachedBody, ok := p.cache.Get(key); ok {
			p.stats.cacheHits.Add(1)
			return st, hdrs, cachedBody, nil
		}
		p.mu.Lock()
		if call, waiting := p.inflight[key]; waiting {
			p.mu.Unlock()
			select {
			case <-call.done:
				p.stats.coalesced.Add(1)
				return call.status, call.headers, call.body, call.err
			case <-ctx.Done():
				return 504, nil, nil, ctx.Err()
			}
		}
		call := &inflightCall{done: make(chan struct{})}
		p.inflight[key] = call
		p.mu.Unlock()

		st, hdrs, outBody, err := p.doUncached(ctx, targetURL, method, headers, body)
		if err == nil {
			if ttl := cacheTTL(st, hdrs, targetURL); ttl > 0 {
				p.cache.Put(key, st, hdrs, outBody, ttl)
			}
		}
		call.status, call.headers, call.body, call.err = st, hdrs, outBody, err
		close(call.done)
		p.mu.Lock()
		delete(p.inflight, key)
		p.mu.Unlock()
		return st, hdrs, outBody, err
	}
	return p.doUncached(ctx, targetURL, method, headers, body)
}

func (p *RelayPool) doUncached(ctx context.Context, targetURL, method string, headers map[string]string, body []byte) (int, map[string]string, []byte, error) {
	p.stats.requests.Add(1)
	p.lastActivity.Store(time.Now().UnixNano())
	t0 := time.Now()
	rq := relayRequest{URL: targetURL, Method: method, Headers: headers, Body: body}

	isGet := strings.EqualFold(method, http.MethodGet) || method == ""
	if isGet {
		p.activeGets.Add(1)
		defer p.activeGets.Add(-1)
	}
	if p.batchable(rq) {
		if st, h, b, ok := p.tryBatch(ctx, rq); ok {
			p.stats.lastRTTMs.Store(time.Since(t0).Milliseconds())
			return st, h, b, nil
		}
	}
	return p.doSingle(ctx, rq, t0)
}

// doSingle sends one request to the best node. A slow answer on an idempotent non-media, non-heavy request
// starts a hedge on the next-best node (first answer wins); a failure falls over to the next node.
func (p *RelayPool) doSingle(ctx context.Context, rq relayRequest, t0 time.Time) (int, map[string]string, []byte, error) {
	isTg := isTelegramWebRPC(rq.URL)
	isHeavy := isGeminiOrHeavyAPI(rq.URL, rq.Method)
	inner := gasRequestEnvelope{
		Action:          "relay",
		URL:             rq.URL,
		Method:          rq.Method,
		Headers:         rq.Headers,
		FollowRedirects: !isTg,
		Light:           true,
		GzBody:          !isTg,
		NoGz:            isTg,
	}
	if len(rq.Body) > 0 {
		inner.BodyB64 = base64.StdEncoding.EncodeToString(rq.Body)
	}
	innerBytes, err := json.Marshal(inner)
	if err != nil {
		return 500, nil, nil, err
	}
	compBytes, compLabel := innerBytes, "none"
	if !isTg {
		compBytes, compLabel = compressForSend(innerBytes)
	}

	order := p.order()
	var hedgeAfter time.Duration
	if isIdempotentMethod(rq) && !looksLikeMedia(rq) && !isTg && !isHeavy && len(order) > 1 &&
		p.hedgesLive.Load() < maxLiveHedges {
		hedgeAfter = p.hedgeDelay(order[0])
	}

	type result struct {
		env *gasResponseEnvelope
		n   int
		idx int
		err error
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan result, len(order))
	launch := func(idx int) {
		go func() {
			env, n, err := p.callNode(cctx, idx, innerBytes, compBytes, compLabel, isTg)
			ch <- result{env, n, idx, err}
		}()
	}

	next, pending := 0, 0
	launch(order[next])
	next++
	pending++
	var timerC <-chan time.Time
	if hedgeAfter > 0 {
		tm := time.NewTimer(hedgeAfter)
		defer tm.Stop()
		timerC = tm.C
	}
	var lastErr error
	hedged := false
	for pending > 0 {
		select {
		case r := <-ch:
			pending--
			if r.err == nil {
				st, hdrs, out, ferr := finishEnvelope(r.env)
				if ferr == nil {
					if hedged {
						p.hedgesLive.Add(-1)
					}
					p.stats.bytesDown.Add(int64(r.n))
					p.stats.lastRTTMs.Store(time.Since(t0).Milliseconds())
					return st, hdrs, out, nil
				}
				r.err = ferr
			}
			lastErr = r.err
			if ctx.Err() != nil {
				pending = 0
				break
			}
			if next < len(order) {
				launch(order[next])
				next++
				pending++
			}
		case <-timerC:
			timerC = nil
			if next < len(order) {
				hedged = true
				p.hedgesLive.Add(1)
				p.stats.hedges.Add(1)
				launch(order[next])
				next++
				pending++
			}
		case <-ctx.Done():
			if hedged {
				p.hedgesLive.Add(-1)
			}
			return 504, nil, nil, ctx.Err()
		}
	}
	if hedged {
		p.hedgesLive.Add(-1)
	}
	if lastErr == nil {
		lastErr = errors.New("all GAS nodes failed")
	}
	p.stats.errors.Add(1)
	return 502, nil, nil, lastErr
}

func compressForSend(b []byte) ([]byte, string) {
	comp, ok := compressGzip(b)
	if ok {
		return comp, "gzip"
	}
	return comp, "none"
}

func isMacUnsupportedError(msg string) bool {
	return msg == "invalid_auth_or_encryption" || msg == "hmac_auth_failed"
}

// callNode performs one authenticated POST to node idx and returns the (unwrapped) response envelope.
// When allowMac is true (Telegram MTProto RPC), it uses the lightweight enc:"mac" fast path (1 HMAC call
// in Apps Script instead of ~30 SHA-256 calls) and automatically falls back to enc:true on older scripts.
func (p *RelayPool) callNode(ctx context.Context, idx int, plainBytes, compBytes []byte, compLabel string, allowMac bool) (*gasResponseEnvelope, int, error) {
	useMac := allowMac && p.st[idx].macAllowed(time.Now())
	env, n, err := p.callNodeOnce(ctx, idx, plainBytes, compBytes, compLabel, useMac)
	if err != nil && useMac && isMacUnsupportedError(err.Error()) && ctx.Err() == nil {
		// Deployed Apps Script predates the "mac" fast path: remember and retry with full encryption.
		p.st[idx].disableMac(macDisableFor)
		return p.callNodeOnce(ctx, idx, plainBytes, compBytes, compLabel, false)
	}
	return env, n, err
}

func (p *RelayPool) callNodeOnce(ctx context.Context, idx int, plainBytes, compBytes []byte, compLabel string, useMac bool) (*gasResponseEnvelope, int, error) {
	node, client, st := p.nodes[idx], p.clients[idx], p.st[idx]
	st.inflight.Add(1)
	defer st.inflight.Add(-1)
	t0 := time.Now()

	var (
		encBytes []byte
		encVal   any
		sendComp string
		err      error
	)
	if useMac {
		encBytes, err = MacOnly(plainBytes, node.Secret)
		encVal = "mac"
		sendComp = "none"
	} else {
		encBytes, err = EncryptStreamHmac(compBytes, node.Secret)
		encVal = true
		sendComp = compLabel
	}
	if err != nil {
		return nil, 0, err
	}
	payload, err := json.Marshal(gasOuterEnvelope{Enc: encVal, Comp: sendComp, Data: base64.StdEncoding.EncodeToString(encBytes)})
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, node.URL, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	p.stats.bytesUp.Add(int64(len(payload)))

	fail := func(err error, quota bool) (*gasResponseEnvelope, int, error) {
		if ctx.Err() == nil { // a cancelled hedge loser says nothing about the node
			if !(useMac && isMacUnsupportedError(err.Error())) {
				st.failWithNodeCount(quota, len(p.nodes))
			}
		}
		return nil, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fail(err, false)
	}
	respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	resp.Body.Close()
	if readErr != nil {
		return fail(readErr, false)
	}
	if resp.StatusCode == 429 {
		return fail(errors.New("GAS HTTP 429"), true)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fail(errors.New("GAS HTTP "+strconv.Itoa(resp.StatusCode)), false)
	}
	var env gasResponseEnvelope
	if err := json.Unmarshal(respBytes, &env); err != nil {
		return fail(err, false)
	}
	if env.Ok != nil && !*env.Ok {
		msg := env.Error
		if msg == "" {
			msg = "gas_error"
		}
		return fail(errors.New(msg), isQuotaError(msg))
	}
	if env.Data != "" {
		// Light mode (we always send light:true) answers enc:false: data is plain base64(+gzip).
		plain, err := base64.StdEncoding.DecodeString(env.Data)
		if err != nil {
			return fail(err, false)
		}
		if env.Enc {
			if plain, err = DecryptStreamHmac(plain, node.Secret); err != nil {
				return fail(err, false)
			}
		}
		if env.Comp == "gzip" {
			if plain, err = decompressGzip(plain); err != nil {
				return fail(err, false)
			}
		}
		var in gasResponseEnvelope
		if err := json.Unmarshal(plain, &in); err != nil {
			return fail(err, false)
		}
		env = in
	}
	if env.Error != "" && env.Status == 0 && len(env.Items) == 0 {
		return fail(errors.New(env.Error), isQuotaError(env.Error))
	}
	st.observe(time.Since(t0).Milliseconds())
	return &env, len(respBytes), nil
}

func isQuotaError(msg string) bool {
	l := strings.ToLower(msg)
	return strings.Contains(l, "too many times") || strings.Contains(l, "quota") || strings.Contains(l, "limit exceeded") || strings.Contains(l, "به دفعات زیاد") || strings.Contains(l, "فراخوان شده") || strings.Contains(l, ":urlfetch")
}

// finishEnvelope turns a decoded response envelope into status / headers / body.
func finishEnvelope(env *gasResponseEnvelope) (int, map[string]string, []byte, error) {
	if env.Ok != nil && !*env.Ok {
		if env.Error != "" {
			return 0, nil, nil, errors.New(env.Error)
		}
		return 0, nil, nil, errors.New("gas_error")
	}
	if env.Error != "" && env.Status == 0 {
		return 0, nil, nil, errors.New(env.Error)
	}
	var outBody []byte
	if env.BodyB64 != "" {
		if decoded, err := base64.StdEncoding.DecodeString(env.BodyB64); err == nil {
			outBody = decoded
		}
	} else if env.Body != "" {
		outBody = []byte(env.Body)
	}
	if env.BodyEnc == "gzip" && len(outBody) > 0 {
		if decomp, err := decompressGzip(outBody); err == nil {
			outBody = decomp
		}
	}
	status := env.Status
	if status == 0 {
		status = 200
	}
	return status, map[string]string(env.Headers), outBody, nil
}

// SocksServer serves local SOCKS5 connections by terminating HTTP/1.1 or HTTPS (MITM with HTTP/2)
// and forwarding requests through RelayPool.
type SocksServer struct {
	listenAddr string
	pool       *RelayPool
	ca         *CA
	tg         *tgBridgeState
	ln         net.Listener
}

func NewSocksServer(listenAddr string, pool *RelayPool, ca *CA) *SocksServer {
	return &SocksServer{
		listenAddr: listenAddr,
		pool:       pool,
		ca:         ca,
		tg:         newTgBridgeState(),
	}
}

func (s *SocksServer) Start() error {
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return err
	}
	s.ln = ln
	go s.pool.Warm()
	go s.pool.keepWarm()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handleConn(c)
		}
	}()
	return nil
}

func (s *SocksServer) Addr() string {
	if s.ln == nil {
		return s.listenAddr
	}
	return s.ln.Addr().String()
}

func (s *SocksServer) Close() error {
	s.pool.Close()
	if s.ln != nil {
		return s.ln.Close()
	}
	return nil
}

func (s *SocksServer) handleConn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil || l[0] == 0 {
			return
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))

	if host == "10.10.34.34" || host == "10.10.34.35" || host == "10.10.34.36" {
		_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	isTg := isTelegramTarget(host, port)
	if !isTg && port != 80 && port != 443 {
		log.Printf("gas-socks5: rejecting unsupported port %d for %s", port, host)
		_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})

	if isTg {
		_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
		initBuf := make([]byte, 64)
		n, readErr := io.ReadFull(c, initBuf)
		_ = c.SetReadDeadline(time.Time{})
		if readErr == nil && n == 64 {
			if info, ok := parseObfuscated2Init(initBuf, host); ok {
				s.handleTelegramObfuscated(c, host, port, info)
				return
			}
		}
		if n > 0 {
			c = newPrefixConn(c, initBuf[:n])
		}
		if port != 80 && port != 443 {
			return
		}
	}

	ln := newSingleConnListener()
	notifyConn := &onCloseConn{
		Conn: c,
		onClose: func() {
			_ = ln.Close()
		},
	}

	isHTTPS := port == 443
	if isHTTPS {
		if s.ca == nil {
			return
		}
		tlsConn := tls.Server(notifyConn, s.ca.TLSConfigForHost(host))
		if err := tlsConn.Handshake(); err != nil {
			log.Printf("gas-mitm tls handshake failed for %s: %v", host, err)
			return
		}
		ln.conn = tlsConn
		s.serveHTTPConn(ln, "https", host)
		return
	}

	ln.conn = notifyConn
	s.serveHTTPConn(ln, "http", host)
}

func (s *SocksServer) serveHTTPConn(ln *singleConnListener, scheme, defaultHost string) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// GAS cannot carry a WebSocket. Answer at once so the page falls back to its HTTP transport
		// (Telegram Web: /apiw1) instead of waiting for a GAS round trip that can only fail.
		if isWebSocketUpgrade(r) {
			w.Header().Set("Connection", "close")
			http.Error(w, "websocket not supported by the GAS relay", http.StatusNotImplemented)
			return
		}
		reqHost := r.Host
		if reqHost == "" {
			reqHost = defaultHost
		}
		targetURL := scheme + "://" + reqHost + r.URL.RequestURI()

		headers := make(map[string]string)
		for k, vals := range r.Header {
			lk := strings.ToLower(k)
			if lk == "host" || lk == "connection" || lk == "proxy-connection" || lk == "keep-alive" {
				continue
			}
			if len(vals) > 0 {
				headers[k] = strings.Join(vals, ", ")
			}
		}

		var body []byte
		if r.Body != nil {
			body, _ = io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
		}

		status, respHeaders, respBody, err := s.pool.Do(r.Context(), targetURL, r.Method, headers, body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		for k, v := range respHeaders {
			lk := strings.ToLower(k)
			if lk == "transfer-encoding" || lk == "content-encoding" || lk == "content-length" ||
				lk == "connection" || lk == "keep-alive" || lk == "alt-svc" ||
				lk == "public-key-pins" || lk == "public-key-pins-report-only" ||
				lk == "upgrade" || lk == "proxy-authenticate" || lk == "proxy-authorization" {
				continue
			}
			if lk == "set-cookie" {
				for _, c := range strings.Split(v, "\n") {
					if c != "" {
						w.Header().Add(k, c)
					}
				}
				continue
			}
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		if len(respBody) > 0 {
			_, _ = w.Write(respBody)
		}
	})

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed {
				_ = ln.Close()
			}
		},
	}
	if scheme == "https" {
		_ = http2.ConfigureServer(srv, &http2.Server{})
	}
	defer ln.Close()
	// Serve single accepted connection (works seamlessly for both HTTP/1.1 and HTTP/2 over tls.Conn).
	_ = srv.Serve(ln)
}

type onCloseConn struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

func (c *onCloseConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

type singleConnListener struct {
	conn      net.Conn
	once      sync.Once
	closeOnce sync.Once
	done      chan struct{}
}

func newSingleConnListener() *singleConnListener {
	return &singleConnListener{done: make(chan struct{})}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() {
		c = l.conn
	})
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.done)
	})
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}
