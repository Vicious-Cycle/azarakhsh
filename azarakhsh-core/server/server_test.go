package server

import (
	"bytes"
	"io"
	"net"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"azarakhsh-core/carrier"
	"azarakhsh-core/proto"
)

type collector struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	closed chan struct{}
	once   sync.Once
}

func newCollector() *collector { return &collector{closed: make(chan struct{})} }

func (c *collector) OnStreamData(_ uint32, d []byte) {
	c.mu.Lock()
	c.buf.Write(d)
	c.mu.Unlock()
}

func (c *collector) OnStreamClose(uint32) { c.once.Do(func() { close(c.closed) }) }

func (c *collector) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

func newPair(t *testing.T, allowPrivate bool) *carrier.SessionClient {
	t.Helper()
	srv, err := New("s3cret")
	if err != nil {
		t.Fatal(err)
	}
	srv.AllowPrivate = allowPrivate
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sc, err := carrier.NewSessionClient([]carrier.EndpointConfig{{Name: "t", URL: ts.URL, Secret: "s3cret"}}, 16)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sc.Close)
	return sc
}

func waitFor(t *testing.T, c *collector, want string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if c.String() == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout: got %q want %q", c.String(), want)
}

func TestEchoAndOutOfOrder(t *testing.T) {
	echo := startEcho(t)
	sc := newPair(t, true)
	c := newCollector()
	id := sc.RegisterStream(c)

	_ = sc.SendFrame(&proto.Frame{Flags: proto.FlagSYN, StreamID: id, Payload: []byte(echo)})
	// sent in the wrong order on purpose: the server must reorder them
	_ = sc.SendFrame(&proto.Frame{Flags: proto.FlagDATA, StreamID: id, Seq: 2, Payload: []byte("B")})
	_ = sc.SendFrame(&proto.Frame{Flags: proto.FlagDATA, StreamID: id, Seq: 1, Payload: []byte("A")})
	waitFor(t, c, "AB")

	_ = sc.SendFrame(&proto.Frame{Flags: proto.FlagFIN, StreamID: id, Seq: 3})
	select {
	case <-c.closed:
	case <-time.After(8 * time.Second):
		t.Fatal("stream not closed after FIN")
	}
}

func TestPrivateTargetBlocked(t *testing.T) {
	echo := startEcho(t) // 127.0.0.1 -> must be refused
	sc := newPair(t, false)
	c := newCollector()
	id := sc.RegisterStream(c)
	_ = sc.SendFrame(&proto.Frame{Flags: proto.FlagSYN, StreamID: id, Payload: []byte(echo)})
	select {
	case <-c.closed:
	case <-time.After(8 * time.Second):
		t.Fatal("private target was not refused")
	}
}

func TestIsBlockedIP(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "192.168.0.5", "169.254.169.254", "100.64.0.1", "::1", "0.0.0.0"} {
		if !isBlockedIP(net.ParseIP(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if isBlockedIP(net.ParseIP(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}
