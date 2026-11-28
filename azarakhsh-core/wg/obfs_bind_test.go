package wg

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func looksLikeWGType(d []byte) bool {
	return len(d) >= 4 && d[0] >= 1 && d[0] <= 4 && d[1] == 0 && d[2] == 0 && d[3] == 0
}

func TestIsDecoyTarget(t *testing.T) {
	hs := make([]byte, 148)
	hs[0] = 1
	if !isDecoyTarget(hs) {
		t.Fatal("handshake initiation must be a decoy target")
	}
	ka := make([]byte, 32)
	ka[0] = 4
	if isDecoyTarget(ka) {
		t.Fatal("keepalive must not get decoys")
	}
	other := make([]byte, 148)
	other[0] = 4
	if isDecoyTarget(other) {
		t.Fatal("only type 1 is a handshake initiation")
	}
	if isDecoyTarget(nil) || isDecoyTarget([]byte{1, 0, 0}) {
		t.Fatal("short packets are never targets")
	}
}

func TestDecoyShapes(t *testing.T) {
	for i := 0; i < 300; i++ {
		q := buildDecoyPacket(0)
		if len(q) < 1200 || len(q) > 1252 {
			t.Fatalf("quic decoy size %d", len(q))
		}
		if q[0]&0xC0 != 0xC0 {
			t.Fatalf("quic decoy must be a long header, got %#x", q[0])
		}
		s := buildDecoyPacket(1)
		if len(s) < 44 || len(s) > 96 || len(s)%4 != 0 {
			t.Fatalf("stun decoy size %d", len(s))
		}
		if s[0] != 0 || s[1] != 1 || s[4] != 0x21 || s[5] != 0x12 || s[6] != 0xA4 || s[7] != 0x42 {
			t.Fatalf("stun header wrong: % x", s[:8])
		}
		d := buildDecoyPacket(2)
		if len(d) < 56 || len(d) > 140 {
			t.Fatalf("dtls decoy size %d", len(d))
		}
		if (d[0] != 0x16 && d[0] != 0x17) || d[1] != 0xFE || d[2] != 0xFD {
			t.Fatalf("dtls header wrong: % x", d[:3])
		}
		for _, p := range [][]byte{q, s, d} {
			if looksLikeWGType(p) {
				t.Fatalf("a decoy must never look like a WireGuard message: % x", p[:4])
			}
		}
	}
}

func TestSocksReplyCode(t *testing.T) {
	if c := socksReplyCode(os.ErrDeadlineExceeded); c != 6 {
		t.Fatalf("timeout -> 6, got %d", c)
	}
	if c := socksReplyCode(errString("dial tcp 1.2.3.4:443: connect: connection refused")); c != 5 {
		t.Fatalf("refused -> 5, got %d", c)
	}
	if c := socksReplyCode(errString("lookup example.invalid: no such host")); c != 4 {
		t.Fatalf("dns -> 4, got %d", c)
	}
	if c := socksReplyCode(errString("something else")); c != 1 {
		t.Fatalf("other -> 1, got %d", c)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestIPCString(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	conf := "[Interface]\nPrivateKey = " + key + "\nAddress = 10.0.0.2/32\n\n" +
		"[Peer]\nPublicKey = " + key + "\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 0.0.0.0/0\n"
	path := filepath.Join(t.TempDir(), "wg.conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ipc, err := cfg.IPCString()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"endpoint=127.0.0.1:51820", "persistent_keepalive_interval=15", "allowed_ip=0.0.0.0/0"} {
		if !strings.Contains(ipc, want) {
			t.Fatalf("ipc is missing %q:\n%s", want, ipc)
		}
	}
	if cfg.MTU() != 1380 {
		t.Fatalf("default mtu = %d", cfg.MTU())
	}
}

func TestAmneziaWGWrapUnwrap(t *testing.T) {
	b := NewObfsBind(true)
	b.awg = AWGParams{S1: 12, S2: 8, H1: 1001, H2: 1002, H3: 1003, H4: 1004}
	initPkt := make([]byte, 148)
	initPkt[0] = 1
	wrapped := b.awgWrap(initPkt)
	if len(wrapped) != 148+12 {
		t.Fatalf("unexpected wrapped len %d", len(wrapped))
	}
	unwrapped := b.awgUnwrap(append([]byte(nil), wrapped...))
	if len(unwrapped) != 148 || unwrapped[0] != 1 {
		t.Fatalf("unwrap failed: len=%d type=%d", len(unwrapped), unwrapped[0])
	}
}
