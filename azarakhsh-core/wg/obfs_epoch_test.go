package wg

import (
	"bytes"
	"testing"
	"time"
)

func codecAt(t *testing.T, key string, at *time.Time) *frameCodec {
	t.Helper()
	c := mustCodec(t, key)
	c.now = func() time.Time { return *at }
	return c
}

// A peer whose clock is up to one epoch off must still interoperate.
func TestFrameEpochSkewTolerated(t *testing.T) {
	base := time.Unix(1_800_000_000, 0)
	for _, skew := range []time.Duration{0, frameEpochSecs * time.Second, -frameEpochSecs * time.Second} {
		ta, tb := base, base.Add(skew)
		a := codecAt(t, "epoch-skew-test-key-0123456789", &ta)
		b := codecAt(t, "epoch-skew-test-key-0123456789", &tb)
		for i := 0; i < 200; i++ {
			pkt := wgPacket(4, 200)
			got, junk, err := b.open(a.wrap(pkt))
			if err != nil || junk || !bytes.Equal(got, pkt) {
				t.Fatalf("skew %v: err=%v junk=%v", skew, err, junk)
			}
		}
	}
}

// Two or more epochs apart must be rejected, and the key really changes
// between epochs (a frame from epoch N does not open under epoch N+4 even
// though the 2-bit epoch hint collides).
func TestFrameEpochTooFarRejected(t *testing.T) {
	base := time.Unix(1_800_000_000, 0)
	for _, steps := range []int{2, 3, 4, 8} {
		ta := base
		tb := base.Add(time.Duration(steps) * frameEpochSecs * time.Second)
		a := codecAt(t, "epoch-far-test-key-0123456789", &ta)
		b := codecAt(t, "epoch-far-test-key-0123456789", &tb)
		for i := 0; i < 50; i++ {
			if _, _, err := b.open(a.wrap(wgPacket(4, 200))); err == nil {
				t.Fatalf("frame from %d epochs ago was accepted", steps)
			}
		}
	}
}

// The nonce must stay random on the wire apart from the 2 epoch bits.
func TestFrameNonceLooksRandom(t *testing.T) {
	c := mustCodec(t, "nonce-random-test-key-0123456789")
	seen := map[[frameNonceLen]byte]bool{}
	var ones [frameNonceLen * 8]int
	const n = 4000
	for i := 0; i < n; i++ {
		f := c.wrap(wgPacket(4, 100))
		var nn [frameNonceLen]byte
		copy(nn[:], f[:frameNonceLen])
		if seen[nn] {
			t.Fatal("nonce repeated")
		}
		seen[nn] = true
		for bit := 0; bit < frameNonceLen*8; bit++ {
			if nn[bit/8]>>(uint(7-bit%8))&1 == 1 {
				ones[bit]++
			}
		}
	}
	for bit, k := range ones {
		if bit >= frameNonceLen*8-2 {
			continue // the two epoch bits are deterministic within an epoch
		}
		if k < n*40/100 || k > n*60/100 {
			t.Fatalf("nonce bit %d is biased: %d/%d ones", bit, k, n)
		}
	}
}
