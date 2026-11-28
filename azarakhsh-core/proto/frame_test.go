package proto

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	k, err := DeriveKeys("secret")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	in := &Frame{Flags: FlagDATA, StreamID: 7, Seq: 3, Payload: []byte("hello")}
	if err := WriteEncryptedFrame(&buf, k.AEAD, in, 32); err != nil {
		t.Fatal(err)
	}
	out, err := ReadEncryptedFrame(&buf, k.AEAD)
	if err != nil {
		t.Fatal(err)
	}
	if out.StreamID != 7 || out.Seq != 3 || string(out.Payload) != "hello" {
		t.Fatalf("bad frame: %+v", out)
	}
}

func TestWrongSecretRejected(t *testing.T) {
	a, _ := DeriveKeys("one")
	b, _ := DeriveKeys("two")
	var buf bytes.Buffer
	if err := WriteEncryptedFrame(&buf, a.AEAD, &Frame{Flags: FlagDATA, Payload: []byte("x")}, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEncryptedFrame(&buf, b.AEAD); err == nil {
		t.Fatal("frame decrypted with the wrong secret")
	}
}

func TestSessionToken(t *testing.T) {
	k, _ := DeriveKeys("secret")
	other, _ := DeriveKeys("other")
	sid := "00112233445566778899aabbccddeeff"
	tok := k.SessionToken(sid)
	if !k.CheckSessionToken(sid, tok) {
		t.Fatal("valid token rejected")
	}
	if other.CheckSessionToken(sid, tok) {
		t.Fatal("token accepted under another secret")
	}
	if k.CheckSessionToken(sid, "") {
		t.Fatal("empty token accepted")
	}
}

func TestReorder(t *testing.T) {
	r := NewReorder(1, 4)
	mk := func(seq uint32) *Frame { return &Frame{Seq: seq} }

	if got, _ := r.Push(mk(2)); len(got) != 0 {
		t.Fatal("seq 2 delivered before seq 1")
	}
	got, _ := r.Push(mk(1))
	if len(got) != 2 || got[0].Seq != 1 || got[1].Seq != 2 {
		t.Fatalf("expected [1 2], got %d frames", len(got))
	}
	if got, _ := r.Push(mk(1)); len(got) != 0 {
		t.Fatal("duplicate delivered")
	}
	for _, s := range []uint32{4, 5, 6, 7} {
		if _, err := r.Push(mk(s)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.Push(mk(8)); err != ErrReorderOverflow {
		t.Fatalf("expected overflow, got %v", err)
	}
}

func TestNoncesUnique(t *testing.T) {
	seen := make(map[string]struct{}, 100000)
	n := make([]byte, 12)
	for i := 0; i < 100000; i++ {
		fillNonce(n)
		if _, dup := seen[string(n)]; dup {
			t.Fatal("duplicate nonce")
		}
		seen[string(n)] = struct{}{}
	}
}

func TestRoundTripSizesAndPadding(t *testing.T) {
	k, _ := DeriveKeys("rt")
	for _, size := range []int{0, 1, 100, MaxChunkSize} {
		for _, pad := range []int{0, 48, 255} {
			p := make([]byte, size)
			for i := range p {
				p[i] = byte(i * 7)
			}
			var buf bytes.Buffer
			if err := WriteEncryptedFrame(&buf, k.AEAD, &Frame{Flags: FlagDATA, StreamID: 9, Seq: 5, Payload: p}, pad); err != nil {
				t.Fatal(err)
			}
			out, err := ReadEncryptedFrame(&buf, k.AEAD)
			if err != nil {
				t.Fatalf("size %d pad %d: %v", size, pad, err)
			}
			if out.StreamID != 9 || out.Seq != 5 || !bytes.Equal(out.Payload, p) {
				t.Fatalf("size %d pad %d: mismatch", size, pad)
			}
		}
	}
}
