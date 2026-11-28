package tgx

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewDownstream(t *testing.T) {
	d := []byte("abcdef")
	if got := newDownstream(0, 0, d); string(got) != "abcdef" {
		t.Fatalf("fresh: %q", got)
	}
	if got := newDownstream(3, 0, d); string(got) != "def" {
		t.Fatalf("overlap: %q", got)
	}
	if got := newDownstream(6, 0, d); len(got) != 0 {
		t.Fatalf("dup: %q", got)
	}
	if got := newDownstream(0, 5, d); len(got) != 0 {
		t.Fatalf("gap: %q", got)
	}
}

func TestUpBuffer(t *testing.T) {
	var u upBuffer
	u.append([]byte("hello"))
	u.append([]byte(" world"))
	off, b := u.snapshot(100)
	if off != 0 || string(b) != "hello world" {
		t.Fatalf("snap %d %q", off, b)
	}
	u.ackTo(6)
	off, b = u.snapshot(100)
	if off != 6 || string(b) != "world" {
		t.Fatalf("after ack %d %q", off, b)
	}
	u.ackTo(3) // never backwards
	u.ackTo(999)
	if u.hasPending() || u.ackedOffset() != 11 {
		t.Fatalf("ack clamp: pending=%v acked=%d", u.hasPending(), u.ackedOffset())
	}
	for i := 0; i < 50; i++ { // compaction / growth
		u.append(make([]byte, 1000))
		u.ackTo(u.ackedOffset() + 700)
	}
	if !u.hasPending() {
		t.Fatal("expected pending bytes")
	}
}

func TestParseReply(t *testing.T) {
	b := make([]byte, 17+3)
	b[0] = FlagEOF
	binary.BigEndian.PutUint64(b[1:], 7)
	binary.BigEndian.PutUint64(b[9:], 9)
	copy(b[17:], "xyz")
	r, ok := parseReply(b)
	if !ok || r.Flags != FlagEOF || r.UpAck != 7 || r.DnStart != 9 || string(r.Data) != "xyz" {
		t.Fatalf("%+v", r)
	}
	if _, ok := parseReply(b[:5]); ok {
		t.Fatal("short reply accepted")
	}
}

func TestRouting(t *testing.T) {
	for _, h := range []string{"149.154.167.51", "web.telegram.org", "91.108.56.130", "x.t.me"} {
		if !IsTelegramHost(h) {
			t.Errorf("%s should be Telegram", h)
		}
	}
	if IsTelegramHost("example.com") {
		t.Error("example.com is not Telegram")
	}
	for _, h := range []string{"104.16.1.1", "1.1.1.1", "172.67.0.1", "2606:4700::1"} {
		if !IsCloudflareIP(h) {
			t.Errorf("%s should be Cloudflare", h)
		}
	}
	if IsCloudflareIP("8.8.8.8") {
		t.Error("8.8.8.8 is not Cloudflare")
	}
	c, _ := NewClient("worker.example", "s", nil)
	if !c.ShouldTunnel("149.154.167.51", 443, false) || c.ShouldTunnel("example.com", 443, false) {
		t.Error("telegram-only policy")
	}
	if !c.ShouldTunnel("example.com", 443, true) || c.ShouldTunnel("example.com", 25, true) || c.ShouldTunnel("1.1.1.1", 443, true) {
		t.Error("all policy")
	}
	if normalizeBase("wss://w.dev/") != "https://w.dev" || normalizeBase("w.dev") != "https://w.dev" {
		t.Error("normalizeBase")
	}
}

// ---- end-to-end against a fake Worker (same wire protocol, plain TCP behind it) ----

type fakeSess struct {
	mu     sync.Mutex
	cond   *sync.Cond
	conn   net.Conn
	dn     []byte
	eof    bool
	upNext uint64
}

func newFakeWorker() *httptest.Server {
	var mu sync.Mutex
	sessions := map[string]*fakeSess{}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Tunnel-Auth") != "sek" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		op := strings.TrimPrefix(r.URL.Path, "/__tgx/")
		q := r.URL.Query()
		sid := q.Get("sid")
		body, _ := io.ReadAll(r.Body)
		reply := func(flags byte, upAck, dnStart uint64, data []byte) {
			out := make([]byte, 17+len(data))
			out[0] = flags
			binary.BigEndian.PutUint64(out[1:], upAck)
			binary.BigEndian.PutUint64(out[9:], dnStart)
			copy(out[17:], data)
			_, _ = w.Write(out)
		}
		switch op {
		case "o":
			c, err := net.Dial("tcp", net.JoinHostPort(q.Get("h"), q.Get("p")))
			if err != nil {
				reply(FlagErr, 0, 0, []byte("connect_failed: "+err.Error()))
				return
			}
			s := &fakeSess{conn: c}
			s.cond = sync.NewCond(&s.mu)
			go func() {
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					s.mu.Lock()
					if n > 0 {
						s.dn = append(s.dn, buf[:n]...)
					}
					if err != nil {
						s.eof = true
					}
					s.cond.Broadcast()
					s.mu.Unlock()
					if err != nil {
						return
					}
				}
			}()
			mu.Lock()
			sessions[sid] = s
			mu.Unlock()
			if len(body) > 0 {
				_, _ = c.Write(body)
				s.upNext = uint64(len(body))
			}
			reply(0, s.upNext, 0, nil)
		case "x":
			mu.Lock()
			s := sessions[sid]
			mu.Unlock()
			if s == nil {
				reply(FlagNoSess|FlagEOF, 0, 0, nil)
				return
			}
			uo, _ := strconv.ParseUint(q.Get("uo"), 10, 64)
			dn, _ := strconv.ParseUint(q.Get("dn"), 10, 64)
			wms, _ := strconv.Atoi(q.Get("w"))
			s.mu.Lock()
			var flags byte
			if len(body) > 0 {
				switch {
				case uo == s.upNext:
					_, _ = s.conn.Write(body)
					s.upNext += uint64(len(body))
				case uo < s.upNext && uo+uint64(len(body)) > s.upNext:
					skip := s.upNext - uo
					_, _ = s.conn.Write(body[skip:])
					s.upNext += uint64(len(body)) - skip
				case uo > s.upNext:
					flags |= FlagGap
				}
			}
			if flags&FlagGap != 0 {
				up := s.upNext
				s.mu.Unlock()
				reply(flags, up, dn, nil)
				return
			}
			deadline := time.Now().Add(time.Duration(wms) * time.Millisecond)
			timer := time.AfterFunc(time.Until(deadline), func() {
				s.mu.Lock()
				s.cond.Broadcast()
				s.mu.Unlock()
			})
			for uint64(len(s.dn)) <= dn && !s.eof && time.Now().Before(deadline) {
				s.cond.Wait()
			}
			timer.Stop()
			var data []byte
			if uint64(len(s.dn)) > dn {
				data = append([]byte(nil), s.dn[dn:]...)
			} else if s.eof {
				flags |= FlagEOF
			}
			up := s.upNext
			s.mu.Unlock()
			reply(flags, up, dn, data)
		case "c":
			mu.Lock()
			s := sessions[sid]
			delete(sessions, sid)
			mu.Unlock()
			if s != nil {
				_ = s.conn.Close()
			}
			reply(FlagEOF, 0, 0, nil)
		default:
			http.Error(w, "bad op", http.StatusBadRequest)
		}
	}))
}

func startEcho(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	host, ps, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(ps)
	return host, port
}

func TestBridgeEcho(t *testing.T) {
	host, port := startEcho(t)
	ws := newFakeWorker()
	defer ws.Close()
	cl, err := NewClient(ws.URL, "sek", ws.Client())
	if err != nil {
		t.Fatal(err)
	}

	app, srv := net.Pipe()
	type result struct {
		opened bool
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		o, err := cl.Bridge(context.Background(), host, port, []byte("hello"), srv, false)
		ch <- result{o, err}
	}()

	_ = app.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(app, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("first echo: %q %v", buf, err)
	}
	if _, err := app.Write([]byte("world")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(app, buf); err != nil || string(buf) != "world" {
		t.Fatalf("second echo: %q %v", buf, err)
	}
	app.Close()
	select {
	case r := <-ch:
		if !r.opened || r.err != nil {
			t.Fatalf("bridge result: %+v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("bridge did not finish after the app closed")
	}
	if cl.Sessions.Load() != 1 {
		t.Fatalf("sessions=%d", cl.Sessions.Load())
	}
}

func TestBridgeOpenFail(t *testing.T) {
	ws := newFakeWorker()
	defer ws.Close()
	cl, _ := NewClient(ws.URL, "sek", ws.Client())
	app, srv := net.Pipe()
	defer app.Close()
	defer srv.Close()
	// port 1 on loopback: nothing listens, the fake worker answers connect_failed
	opened, err := cl.Bridge(context.Background(), "127.0.0.1", 1, nil, srv, true)
	if opened || err == nil {
		t.Fatalf("expected open failure, got opened=%v err=%v", opened, err)
	}
	if !cl.IsBadHost("127.0.0.1") {
		t.Fatal("host should be marked bad after connect_failed")
	}
}
