// Package tgx is a raw-TCP session tunnel over the unified Cloudflare Worker's
// /__tgx/ HTTP API (ported from the Android app's TgxBridge.kt).
//
// The Worker keeps ONE real TCP socket per session. The client pipes the app's
// byte stream through three calls:
//
//	POST /__tgx/o  open the session (+ first upstream bytes)
//	POST /__tgx/x  send upstream bytes at offset `uo`, fetch downstream from offset `dn` (long-poll `w` ms)
//	POST /__tgx/c  close
//
// Reply body: flags(1) | upAck(8, BE) | dnStart(8, BE) | data. Everything is
// addressed by byte offsets plus acks, so a retried call can never duplicate or
// lose data. Unlike the Android version this talks to the Worker directly (no
// Google Apps Script hop), over HTTP/2 when available.
package tgx

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	FlagEOF    byte = 1
	FlagErr    byte = 2
	FlagNoSess byte = 4
	FlagGap    byte = 8

	hdrSize = 17

	upChunk    = 128 << 10      // max upstream bytes per call
	dnMax      = 1024 << 10     // unified v14 Worker supports 1 MB replies
	maxReply   = dnMax + 1<<10  // read limit for one reply
	pollActive = 18 * time.Second
	pollIdle   = 25 * time.Second
	maxFails   = 6
	genericMax = 64 // concurrent non-Telegram sessions
	badHostTTL = 10 * time.Minute
)

var (
	ErrSkipped = errors.New("tgx: host skipped (Cloudflare address or recently failed)")
	ErrBusy    = errors.New("tgx: too many generic sessions")
)

// Reply is one decoded Worker answer.
type Reply struct {
	Flags   byte
	UpAck   uint64
	DnStart uint64
	Data    []byte
}

func parseReply(b []byte) (*Reply, bool) {
	if len(b) < hdrSize {
		return nil, false
	}
	return &Reply{
		Flags:   b[0],
		UpAck:   binary.BigEndian.Uint64(b[1:9]),
		DnStart: binary.BigEndian.Uint64(b[9:17]),
		Data:    b[hdrSize:],
	}, true
}

// newDownstream returns the part of data (which starts at downstream offset
// start) that is new for a reader that already has rx bytes.
func newDownstream(rx, start uint64, data []byte) []byte {
	if len(data) == 0 || start > rx {
		return nil
	}
	if start+uint64(len(data)) <= rx {
		return nil
	}
	return data[rx-start:]
}

// upBuffer holds upstream bytes the Worker has not acknowledged yet.
type upBuffer struct {
	mu    sync.Mutex
	buf   []byte
	head  int    // index in buf of the first unacked byte
	acked uint64 // stream offset of buf[head]
	total uint64 // stream offset after the last byte
}

func (u *upBuffer) append(b []byte) {
	if len(b) == 0 {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	live := int(u.total - u.acked)
	if u.head > 0 && (u.head >= len(u.buf)/2 || u.head+live+len(b) > len(u.buf)) {
		copy(u.buf, u.buf[u.head:u.head+live])
		u.head = 0
	}
	if need := u.head + live + len(b); need > len(u.buf) {
		n := len(u.buf) * 2
		if n < need {
			n = need
		}
		if n < 4096 {
			n = 4096
		}
		nb := make([]byte, n)
		copy(nb, u.buf[u.head:u.head+live])
		u.buf = nb
		u.head = 0
	}
	copy(u.buf[u.head+live:], b)
	u.total += uint64(len(b))
}

func (u *upBuffer) ackedOffset() uint64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.acked
}

func (u *upBuffer) hasPending() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.total > u.acked
}

// snapshot returns (offset, bytes) atomically, so the offset always matches the
// bytes even if an ack lands meanwhile. The bytes are a copy.
func (u *upBuffer) snapshot(max int) (uint64, []byte) {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := u.total - u.acked
	if n > uint64(max) {
		n = uint64(max)
	}
	out := make([]byte, n)
	copy(out, u.buf[u.head:u.head+int(n)])
	return u.acked, out
}

// ackTo moves the acked offset forward (never backwards, never past total).
func (u *upBuffer) ackTo(a uint64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if a > u.total {
		a = u.total
	}
	if a <= u.acked {
		return
	}
	u.head += int(a - u.acked)
	u.acked = a
	if u.acked == u.total {
		u.head = 0
	}
}

// ---------------------------------------------------------------- routing

// IsTelegramHost reports Telegram DC hosts/addresses (the only ones a default
// Worker accepts).
func IsTelegramHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "telegram.org" || strings.HasSuffix(h, ".telegram.org") || strings.HasSuffix(h, ".t.me") {
		return true
	}
	for _, p := range []string{"149.154.", "91.108.", "95.161.", "185.76.151.", "2001:b28:f23", "2001:67c:4e8"} {
		if strings.HasPrefix(h, p) {
			return true
		}
	}
	return false
}

var cfPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, c := range []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
		"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
		"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "1.1.1.0/24", "1.0.0.0/24",
	} {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

// IsCloudflareIP: a Worker's connect() cannot reach Cloudflare's own addresses,
// so TGX must not try them.
func IsCloudflareIP(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	for _, p := range []string{"2606:4700:", "2803:f800:", "2405:b500:", "2405:8100:"} {
		if strings.HasPrefix(h, p) {
			return true
		}
	}
	a, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range cfPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func normalizeBase(u string) string {
	u = strings.TrimRight(strings.TrimSpace(u), "/")
	switch {
	case strings.HasPrefix(u, "wss://"):
		u = "https://" + strings.TrimPrefix(u, "wss://")
	case strings.HasPrefix(u, "ws://"):
		u = "http://" + strings.TrimPrefix(u, "ws://")
	}
	if u != "" && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		u = "https://" + u
	}
	return u
}

// ---------------------------------------------------------------- client

// Client talks to one Worker. Safe for concurrent use.
type Client struct {
	base   string
	secret string
	hc     *http.Client

	generic     atomic.Int32
	bad         sync.Map // lower-case host -> time.Time of the failure
	wsSkipUntil atomic.Int64

	Sessions, OpenFail, TxBytes, RxBytes atomic.Uint64
}

// NewClient builds a client. hc should be carrier.NewStealthHTTPClient(...) when
// a clean IP / SNI / TLS fragmentation is needed; nil uses a plain client.
func NewClient(workerURL, secret string, hc *http.Client) (*Client, error) {
	base := normalizeBase(workerURL)
	if base == "" || secret == "" {
		return nil, errors.New("tgx: worker URL and secret are required")
	}
	if hc == nil {
		hc = &http.Client{Transport: &http.Transport{
			ForceAttemptHTTP2:     true,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       60 * time.Second,
			ResponseHeaderTimeout: 45 * time.Second,
		}}
	}
	return &Client{base: base, secret: secret, hc: hc}, nil
}

// Stats is a snapshot for a status API / logs.
func (c *Client) Stats() map[string]any {
	return map[string]any{
		"sessions":     c.Sessions.Load(),
		"open_fail":    c.OpenFail.Load(),
		"tx_bytes":     c.TxBytes.Load(),
		"rx_bytes":     c.RxBytes.Load(),
		"generic_open": c.generic.Load(),
	}
}

func (c *Client) markBad(host string) { c.bad.Store(strings.ToLower(host), time.Now()) }

// IsBadHost: hosts whose Worker connect() failed recently are skipped for 10 min.
func (c *Client) IsBadHost(host string) bool {
	k := strings.ToLower(host)
	v, ok := c.bad.Load(k)
	if !ok {
		return false
	}
	if time.Since(v.(time.Time)) > badHostTTL {
		c.bad.Delete(k)
		return false
	}
	return true
}

// ShouldTunnel decides whether a SOCKS target goes through the Worker.
// Telegram always does; everything else only with `all` (the Worker must have
// ALLOW_ANY_HOST=true), minus SMTP, Cloudflare addresses and recently bad hosts.
func (c *Client) ShouldTunnel(host string, port int, all bool) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	if IsTelegramHost(host) {
		return true
	}
	return all && port != 25 && !IsCloudflareIP(host) && !c.IsBadHost(host)
}

func (c *Client) call(ctx context.Context, op, query string, body []byte, wait time.Duration) (*Reply, error) {
	ctx, cancel := context.WithTimeout(ctx, wait+12*time.Second)
	defer cancel()
	var rd io.Reader
	if len(body) > 0 {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/__tgx/"+op+"?"+query, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Tunnel-Auth", c.secret)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("tgx %s: http %d", op, resp.StatusCode)
	}
	var data []byte
	if cl := resp.ContentLength; cl > 0 && cl <= maxReply {
		data = make([]byte, cl) // exact size: no ReadAll growth copies
		_, err = io.ReadFull(resp.Body, data)
	} else {
		data, err = io.ReadAll(io.LimitReader(resp.Body, maxReply))
	}
	if err != nil {
		return nil, err
	}
	r, ok := parseReply(data)
	if !ok {
		return nil, errors.New("tgx: short reply")
	}
	return r, nil
}

func newSID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ---------------------------------------------------------------- session

type session struct {
	c      *Client
	sid    string
	conn   net.Conn
	ctx    context.Context
	cancel context.CancelFunc

	up   upBuffer
	wake chan struct{}

	done     chan struct{}
	doneOnce sync.Once
	reason   string // written once before done is closed

	rxMu       sync.Mutex // keeps downstream writes to conn in order
	rx         atomic.Uint64
	fails      atomic.Int32
	clientEOF  atomic.Bool
	lastActive atomic.Int64
}

func (s *session) finish(reason string) {
	s.doneOnce.Do(func() {
		s.reason = reason
		close(s.done)
		s.cancel() // aborts in-flight long-polls: nothing lingers after the session
	})
}

func (s *session) touch() { s.lastActive.Store(time.Now().UnixNano()) }

func (s *session) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// deliver writes new downstream bytes to the app; reports whether the session is over.
func (s *session) deliver(r *Reply) bool {
	if len(r.Data) > 0 {
		s.rxMu.Lock()
		fresh := newDownstream(s.rx.Load(), r.DnStart, r.Data)
		if len(fresh) > 0 {
			_ = s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if _, err := s.conn.Write(fresh); err != nil {
				s.rxMu.Unlock()
				s.finish("writeErr")
				return true
			}
			s.rx.Add(uint64(len(fresh)))
			s.c.RxBytes.Add(uint64(len(fresh)))
			s.touch()
		}
		s.rxMu.Unlock()
	}
	return r.Flags&FlagEOF != 0
}

func (s *session) exchange(uo uint64, body []byte, wait time.Duration) (*Reply, error) {
	q := fmt.Sprintf("sid=%s&uo=%d&dn=%d&w=%d&m=%d", s.sid, uo, s.rx.Load(), wait.Milliseconds(), dnMax)
	return s.c.call(s.ctx, "x", q, body, wait)
}

// handle processes one reply or error; true means the session is over.
func (s *session) handle(r *Reply, err error, source string) bool {
	if err != nil {
		if s.ctx.Err() != nil {
			return true // cancelled by finish(): not a failure
		}
		if s.fails.Add(1) >= maxFails {
			s.finish(source + ":maxFails")
			return true
		}
		return false
	}
	s.fails.Store(0)
	s.up.ackTo(r.UpAck)
	over := s.deliver(r)
	if r.Flags&(FlagNoSess|FlagErr) != 0 || over {
		why := source + ":"
		if r.Flags&FlagNoSess != 0 {
			why += "NOSESS"
		}
		if r.Flags&FlagErr != 0 {
			why += "ERR"
		}
		if over {
			why += "EOF"
		}
		s.finish(why)
		return true
	}
	return false
}

func (s *session) backoff() {
	n := s.fails.Load()
	if n < 1 {
		n = 1
	}
	select {
	case <-time.After(time.Duration(n) * 300 * time.Millisecond):
	case <-s.done:
	}
}

// readLoop: app -> upload buffer.
func (s *session) readLoop() {
	buf := make([]byte, 32<<10)
	for {
		n, err := s.conn.Read(buf)
		if n > 0 {
			s.up.append(buf[:n])
			s.c.TxBytes.Add(uint64(n))
			s.touch()
			s.signal()
		}
		if err != nil {
			break
		}
	}
	s.clientEOF.Store(true)
	s.signal()
}

// sendLoop: upload buffer -> Worker, sequential and batched (everything that
// piled up during one call goes into the next).
func (s *session) sendLoop() {
	for {
		if !s.up.hasPending() {
			if s.clientEOF.Load() {
				s.finish("clientEof")
				return
			}
			select {
			case <-s.wake:
				continue
			case <-s.done:
				return
			}
		}
		select {
		case <-s.done:
			return
		default:
		}
		uo, chunk := s.up.snapshot(upChunk)
		r, err := s.exchange(uo, chunk, 0)
		if s.handle(r, err, "send") {
			return
		}
		if err != nil {
			s.backoff()
		}
	}
}

// pollLoop: Worker -> app, always one long-poll outstanding.
func (s *session) pollLoop() {
	for {
		select {
		case <-s.done:
			return
		default:
		}
		w := pollActive
		if time.Since(time.Unix(0, s.lastActive.Load())) > 30*time.Second {
			w = pollIdle
		}
		r, err := s.exchange(s.up.ackedOffset(), nil, w)
		if s.handle(r, err, "poll") {
			return
		}
		if err != nil {
			s.backoff()
		}
	}
}

// Bridge pipes one app TCP stream (conn) to host:port through the Worker. first
// are the app's first bytes; they ride in the open call (saves a round trip).
// It returns opened=false only if the session could not be opened (nothing was
// written to conn), so the caller may fall back; opened=true once it was served.
func (c *Client) Bridge(ctx context.Context, host string, port int, first []byte, conn net.Conn, generic bool) (bool, error) {
	if generic {
		if IsCloudflareIP(host) || c.IsBadHost(host) {
			return false, ErrSkipped
		}
		if c.generic.Add(1) > genericMax {
			c.generic.Add(-1)
			return false, ErrBusy
		}
		defer c.generic.Add(-1)
	}

	isGAS := strings.Contains(strings.ToLower(c.base), "script.google")
	if !isGAS && time.Now().Unix() >= c.wsSkipUntil.Load() {
		if handled, werr := c.bridgeWS(ctx, host, port, first, conn); handled {
			return true, werr
		}
	}

	sid := newSID()
	q := "sid=" + sid + "&h=" + url.QueryEscape(host) + "&p=" + strconv.Itoa(port)
	var opened *Reply
	var lastErr error
	for i := 0; i < 2 && opened == nil; i++ {
		r, err := c.call(ctx, "o", q, first, 0)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		opened = r
	}
	if opened == nil {
		c.OpenFail.Add(1)
		return false, lastErr
	}
	if opened.Flags&FlagErr != 0 {
		c.OpenFail.Add(1)
		why := string(opened.Data)
		if generic && strings.Contains(why, "connect_failed") {
			c.markBad(host)
		}
		return false, errors.New("tgx open: " + why)
	}
	c.Sessions.Add(1)
	c.TxBytes.Add(uint64(len(first)))

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &session{
		c:      c,
		sid:    sid,
		conn:   conn,
		ctx:    sctx,
		cancel: cancel,
		wake:   make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
	s.up.append(first)
	s.up.ackTo(opened.UpAck)
	s.touch()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); s.readLoop() }()
	go func() { defer wg.Done(); s.sendLoop() }()
	go func() { defer wg.Done(); s.pollLoop() }()

	select {
	case <-s.done:
	case <-ctx.Done():
		s.finish("ctx")
	}
	_ = conn.Close() // unblocks readLoop
	wg.Wait()

	// best effort: tell the Worker to drop the socket (it drops idle ones after 90 s anyway)
	if ctx.Err() == nil {
		cctx, cc := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = c.call(cctx, "c", "sid="+sid, nil, 0)
		cc()
	}
	return true, nil
}
