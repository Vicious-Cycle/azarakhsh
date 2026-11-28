package wg

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

func wgPacket(typ byte, n int) []byte {
	p := make([]byte, n)
	_, _ = rand.Read(p)
	p[0], p[1], p[2], p[3] = typ, 0, 0, 0
	return p
}

func mustCodec(t *testing.T, key string) *frameCodec {
	t.Helper()
	c, err := newFrameCodec(key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestFrameRoundTripAndNoWGHeader(t *testing.T) {
	c := mustCodec(t, "round-trip-key")
	cases := []struct {
		typ byte
		n   int
	}{{1, 148}, {2, 92}, {3, 64}, {4, 32}, {4, 100}, {4, 700}, {4, 1312}}
	for i := 0; i < 400; i++ {
		for _, tc := range cases {
			pkt := wgPacket(tc.typ, tc.n)
			frame := c.wrap(pkt)
			if len(frame) > frameMaxTotal {
				t.Fatalf("frame %d bytes for a %d byte packet exceeds %d", len(frame), tc.n, frameMaxTotal)
			}
			if looksLikeWGType(frame) {
				t.Fatalf("frame starts like a WireGuard message: % x", frame[:4])
			}
			got, junk, err := c.open(append([]byte(nil), frame...))
			if err != nil || junk {
				t.Fatalf("open: err=%v junk=%v", err, junk)
			}
			if !bytes.Equal(got, pkt) {
				t.Fatalf("payload mismatch for type %d len %d", tc.typ, tc.n)
			}
		}
	}
}

func TestFrameSizesAreSpread(t *testing.T) {
	c := mustCodec(t, "sizes-key")
	initSizes := map[int]bool{}
	kaSizes := map[int]bool{}
	for i := 0; i < 600; i++ {
		f := c.wrap(wgPacket(1, 148))
		if len(f) < 220 || len(f) > 640 {
			t.Fatalf("handshake init datagram is %d bytes, want 220..640", len(f))
		}
		initSizes[len(f)] = true
		kaSizes[len(c.wrap(wgPacket(4, 32)))] = true
	}
	if len(initSizes) < 50 {
		t.Fatalf("only %d distinct handshake sizes", len(initSizes))
	}
	if len(kaSizes) < 50 {
		t.Fatalf("only %d distinct keepalive sizes", len(kaSizes))
	}
	if initSizes[148] || initSizes[148+frameOverhead] || kaSizes[32] || kaSizes[32+frameOverhead] {
		t.Fatal("a fixed WireGuard size leaked")
	}
}

func TestFrameRejectsGarbageTamperAndWrongKey(t *testing.T) {
	c := mustCodec(t, "key-A")
	other := mustCodec(t, "key-B")
	frame := c.wrap(wgPacket(4, 200))

	if _, _, err := other.open(append([]byte(nil), frame...)); err == nil {
		t.Fatal("wrong key must fail")
	}
	bad := append([]byte(nil), frame...)
	bad[len(bad)/2] ^= 0x40
	if _, _, err := c.open(bad); err == nil {
		t.Fatal("tampered frame must fail")
	}
	if _, _, err := c.open(make([]byte, 10)); err == nil {
		t.Fatal("short frame must fail")
	}
	rnd := make([]byte, 300)
	_, _ = rand.Read(rnd)
	if _, _, err := c.open(rnd); err == nil {
		t.Fatal("random bytes must fail")
	}
	if _, err := newFrameCodec(""); err == nil {
		t.Fatal("empty key must be rejected")
	}
}

func TestFrameJunk(t *testing.T) {
	c := mustCodec(t, "junk-key")
	for i := 0; i < 200; i++ {
		f := c.junkFrame()
		if len(f) < 51 || len(f) > 640 || len(f) > frameMaxTotal {
			t.Fatalf("junk frame size %d", len(f))
		}
		_, junk, err := c.open(f)
		if err != nil || !junk {
			t.Fatalf("junk frame: err=%v junk=%v", err, junk)
		}
	}
	if n := len(c.junkBurst()); n < 2 || n > 4 {
		t.Fatalf("junk burst of %d frames", n)
	}
	// maybeJunk must be rare and rate-limited.
	got := 0
	for i := 0; i < 10000; i++ {
		if c.maybeJunk() != nil {
			got++
		}
	}
	if got > 5 {
		t.Fatalf("%d junk frames in a burst of 10000 sends within a few ms; rate limit broken", got)
	}
}

func TestFrameOversizedPayloadDoesNotPanic(t *testing.T) {
	c := mustCodec(t, "big-key")
	big := wgPacket(4, 1500)
	got, _, err := c.open(c.wrap(big))
	if err != nil || !bytes.Equal(got, big) {
		t.Fatalf("oversized payload: err=%v", err)
	}
}

func TestShimRelay(t *testing.T) {
	upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	s, err := newShim("127.0.0.1:0", upstream.LocalAddr().String(), "shim-key", false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx) }()
	defer func() { cancel(); <-done }()

	codec := mustCodec(t, "shim-key")
	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	shimAddr := s.pc.LocalAddr()
	buf := make([]byte, 4096)

	// Garbage: no answer and nothing reaches the WireGuard server.
	garbage := make([]byte, 120)
	_, _ = rand.Read(garbage)
	_, _ = client.WriteTo(garbage, shimAddr)
	_ = upstream.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, _, err := upstream.ReadFrom(buf); err == nil {
		t.Fatal("garbage reached the upstream")
	}
	_ = client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := client.ReadFrom(buf); err == nil {
		t.Fatal("shim answered garbage")
	}

	// A real frame arrives as a plain WireGuard packet.
	msg := wgPacket(1, 148)
	_, _ = client.WriteTo(codec.wrap(msg), shimAddr)
	_ = upstream.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := upstream.ReadFrom(buf)
	if err != nil {
		t.Fatalf("upstream read: %v", err)
	}
	if !bytes.Equal(buf[:n], msg) {
		t.Fatal("upstream did not get the plain WireGuard packet")
	}

	// The reply comes back wrapped (possibly after junk frames).
	reply := wgPacket(2, 92)
	_, _ = upstream.WriteTo(reply, from)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		n, _, err := client.ReadFrom(buf)
		if err != nil {
			t.Fatalf("client read: %v", err)
		}
		if looksLikeWGType(buf[:n]) {
			t.Fatal("reply leaked a plain WireGuard header")
		}
		pl, junk, oerr := codec.open(buf[:n])
		if oerr != nil {
			t.Fatalf("reply frame: %v", oerr)
		}
		if junk {
			continue
		}
		if !bytes.Equal(pl, reply) {
			t.Fatal("reply payload mismatch")
		}
		break
	}
}

func TestFramedBindLoopback(t *testing.T) {
	codec := mustCodec(t, "bind-key")
	a := NewFramedBind(codec)
	b := NewFramedBind(codec)
	if _, _, err := a.Open(0); err != nil {
		t.Fatal(err)
	}
	recvB, portB, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	defer b.Close()

	ep, err := a.ParseEndpoint(fmt.Sprintf("127.0.0.1:%d", portB))
	if err != nil {
		t.Fatal(err)
	}
	pkts := [][]byte{wgPacket(1, 148), wgPacket(4, 32), wgPacket(4, 700)}
	if err := a.Send(pkts, ep); err != nil {
		t.Fatal(err)
	}

	ch := make(chan []byte, 16)
	go func() {
		packets := make([][]byte, obfsBatch)
		for i := range packets {
			packets[i] = make([]byte, 65535)
		}
		sizes := make([]int, obfsBatch)
		eps := make([]conn.Endpoint, obfsBatch)
		for {
			n, err := recvB[0](packets, sizes, eps)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				ch <- append([]byte(nil), packets[i][:sizes[i]]...)
			}
		}
	}()

	want := map[string]bool{}
	for _, p := range pkts {
		want[string(p)] = true
	}
	deadline := time.After(3 * time.Second)
	for len(want) > 0 {
		select {
		case p := <-ch:
			if !want[string(p)] {
				t.Fatalf("received an unexpected packet of %d bytes (junk must never be delivered)", len(p))
			}
			delete(want, string(p))
		case <-deadline:
			t.Fatalf("%d packets never arrived", len(want))
		}
	}
}

func TestObfsKeyFromConfig(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	conf := "[Interface]\nPrivateKey = " + key + "\nAddress = 10.0.0.2/32\n\n" +
		"[Peer]\nPublicKey = " + key + "\nEndpoint = 127.0.0.1:443\nObfsKey = abc123+/=\n"
	path := filepath.Join(t.TempDir(), "wg.conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.ObfsKey(); got != "abc123+/=" {
		t.Fatalf("ObfsKey = %q", got)
	}
	cfg.peerParams = map[string]string{}
	if cfg.ObfsKey() != "" {
		t.Fatal("no key must mean legacy mode")
	}
}
