package wg

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	mrand "math/rand/v2"

	"golang.org/x/net/ipv4"
)

// Frame obfuscation (v101).
//
// Every UDP datagram that leaves the client is wrapped:
//
//	nonce(12, random) | AES-256-GCM( flags(1) | padLen(2) | pad(padLen) | payload ) | tag(16)
//
// Nothing of the WireGuard header (type byte, three zero bytes, fixed
// 148 / 92 / 32 byte sizes) is visible on the wire; every byte looks random
// and the datagram sizes are spread out. A frame that fails authentication is
// dropped silently, so an active prober gets no answer. A frame with
// frameFlagJunk carries no payload and is dropped by the receiver: junk frames
// are sprinkled through the whole session, not only before a handshake.
//
// The other end must unwrap the frames: run `azarakhsh -mode wg-shim` next to
// the WireGuard server (see shim.go) with the same key.
const (
	frameNonceLen = 12
	frameTagLen   = 16
	frameHdrLen   = 3
	frameOverhead = frameNonceLen + frameHdrLen + frameTagLen // 31
	// A whole datagram never exceeds this (path MTU 1500 minus IP/UDP headers
	// minus a safety margin for tunnels / mobile networks).
	frameMaxTotal = 1400
	frameFlagJunk = 0x01

	// v103: the AEAD key rotates every frameEpochSecs (HKDF of the stretched
	// secret and the epoch number), so a random 96-bit GCM nonce is never
	// drawn more than ~2^31 times under one key (birthday risk ~1e-9 even at
	// 1M packets/s). The two low bits of the nonce carry epoch mod 4: it
	// stays random-looking on the wire, and the receiver, whose clock may be
	// off by up to one epoch, finds the right key with ONE in-place Open
	// (a failed GCM Open wipes its buffer, so retrying is not possible).
	frameEpochSecs = 6 * 3600
)

var errBadFrame = errors.New("wg: bad obfs frame")

// fastInt returns a non-cryptographic random int in [0, n). Padding sizes and
// junk timing do not need crypto/rand; the AEAD nonce does and uses it.
func fastInt(n int) int {
	if n <= 1 {
		return 0
	}
	return mrand.IntN(n)
}

// deriveFrameKey derives the 256-bit frame master key from the shared secret
// using HKDF-SHA256 with a versioned domain-separation salt/info. Use a long
// random key (16+ chars) since the wire format has no per-user salt.
func deriveFrameKey(secret string) ([32]byte, error) {
	var k [32]byte
	b, err := hkdf.Key(sha256.New, []byte(secret), []byte("azx-wg-frame-v2"), "frame-master", 32)
	if err != nil {
		return k, err
	}
	copy(k[:], b)
	return k, nil
}

type epochAEAD struct {
	epoch int64
	aead  cipher.AEAD
}

type frameCodec struct {
	base      [32]byte
	nonceBase [frameNonceLen]byte
	nonceCtr  atomic.Uint64
	now       func() time.Time // test hook

	cur atomic.Pointer[epochAEAD] // AEAD of the epoch used for sealing

	kmu   sync.Mutex
	aeads map[int64]cipher.AEAD

	mu       sync.Mutex
	lastJunk time.Time
}

func newFrameCodec(secret string) (*frameCodec, error) {
	if secret == "" {
		return nil, errors.New("empty obfuscation key")
	}
	if len(secret) < 16 {
		log.Printf("azx-wg: WARNING obfuscation key is shorter than 16 characters; use a long random key")
	}
	k, err := deriveFrameKey(secret)
	if err != nil {
		return nil, err
	}
	c := &frameCodec{base: k, now: time.Now, aeads: make(map[int64]cipher.AEAD, 3)}
	_, _ = rand.Read(c.nonceBase[:])
	if _, err := c.aeadFor(c.epoch()); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *frameCodec) epoch() int64 { return c.now().Unix() / frameEpochSecs }

// aeadFor returns the AES-256-GCM instance of one epoch (cached; old epochs
// are dropped).
func (c *frameCodec) aeadFor(epoch int64) (cipher.AEAD, error) {
	c.kmu.Lock()
	defer c.kmu.Unlock()
	if a, ok := c.aeads[epoch]; ok {
		return a, nil
	}
	key, err := hkdf.Key(sha256.New, c.base[:], binary.BigEndian.AppendUint64(nil, uint64(epoch)), "azx-wg-epoch-v2", 32)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	for e := range c.aeads {
		if e < epoch-2 || e > epoch+2 {
			delete(c.aeads, e)
		}
	}
	c.aeads[epoch] = a
	return a, nil
}

// wgMsgType reports the WireGuard message type (1..4) of p, if p looks like one.
func wgMsgType(p []byte) byte {
	if len(p) >= 4 && p[0] >= 1 && p[0] <= 4 && p[1] == 0 && p[2] == 0 && p[3] == 0 {
		return p[0]
	}
	return 0
}

// isHandshakeResp reports whether p is a WireGuard handshake response.
func isHandshakeResp(p []byte) bool {
	return len(p) == 92 && wgMsgType(p) == 2
}

// padFor picks the padding for one payload.
//
//   - handshake init / response / cookie: the whole datagram is 220..640 bytes
//     instead of the fixed 148 / 92 / 64 (+ overhead) that identifies WireGuard.
//   - tiny data packets (keepalives are 32 bytes): 100..320 bytes in total.
//   - small data packets: 0..128 extra bytes; large ones: 0..48.
//
// A datagram never grows past frameMaxTotal.
func padFor(p []byte) int {
	n := len(p)
	pad := 0
	switch {
	case wgMsgType(p) >= 1 && wgMsgType(p) <= 3:
		pad = 220 + fastInt(421) - frameOverhead - n
	case n <= 64:
		// Keepalives (32B): spread across 80..180 bytes (101 distinct sizes) to hide fixed size with ~40% less overhead.
		pad = 80 + fastInt(101) - frameOverhead - n
	case n <= 400:
		// Small data packets & TCP ACKs: light jitter (0..24B instead of 0..128B) cuts chat/AI streaming overhead drastically.
		pad = fastInt(25)
	default:
		// Bulk data packets: light jitter (0..16B instead of 0..48B).
		pad = fastInt(17)
	}
	if limit := frameMaxTotal - frameOverhead - n; pad > limit {
		pad = limit
	}
	if pad < 0 {
		pad = 0
	}
	return pad
}

// junkPad: a junk frame is 51..270 bytes in total (lighter data footprint while staying above 51B).
func junkPad() int { return 20 + fastInt(220) }

var wgSealBodyPool = sync.Pool{New: func() any { b := make([]byte, frameMaxTotal); return &b }}

// mix64 is the splitmix64 finalizer: a bijection on uint64 with good avalanche.
func mix64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

func (c *frameCodec) seal(payload []byte, pad int, flags byte) []byte {
	e := c.epoch()
	cur := c.cur.Load()
	if cur == nil || cur.epoch != e {
		a, err := c.aeadFor(e)
		if err != nil {
			return nil // cannot happen: key length is fixed; caller drops an empty frame
		}
		cur = &epochAEAD{epoch: e, aead: a}
		c.cur.Store(cur)
	}
	bodyLen := frameHdrLen + pad + len(payload)
	var bp *[]byte
	var body []byte
	if bodyLen <= frameMaxTotal {
		bp = wgSealBodyPool.Get().(*[]byte)
		body = (*bp)[:bodyLen]
		defer wgSealBodyPool.Put(bp)
	} else {
		body = make([]byte, bodyLen)
	}
	body[0] = flags
	binary.BigEndian.PutUint16(body[1:3], uint16(pad))
	copy(body[frameHdrLen+pad:], payload)
	var nonce [frameNonceLen]byte
	copy(nonce[:], c.nonceBase[:])
	// The counter is run through a bijective 64-bit mixer, so every frame of
	// a codec still gets a unique nonce, but all 96 bits look random on the
	// wire (a plain counter XOR left bits 8..15 and bytes 8..11 constant, a
	// trivial fingerprint for DPI).
	seq := c.nonceCtr.Add(1)
	lo := mix64(seq)
	hi := mix64(seq ^ 0x9e3779b97f4a7c15)
	for i := 0; i < 8; i++ {
		nonce[i] ^= byte(lo >> (8 * i))
	}
	for i := 0; i < 4; i++ {
		nonce[8+i] ^= byte(hi >> (8 * i))
	}
	nonce[frameNonceLen-1] = nonce[frameNonceLen-1]&^3 | byte(e&3)
	out := make([]byte, frameNonceLen, frameNonceLen+bodyLen+frameTagLen)
	copy(out, nonce[:])
	return cur.aead.Seal(out, nonce[:], body, nil)
}

// wrap turns one WireGuard packet into one wire datagram.
func (c *frameCodec) wrap(payload []byte) []byte {
	return c.seal(payload, padFor(payload), 0)
}

// junkFrame builds one random-size frame that the receiver discards.
func (c *frameCodec) junkFrame() []byte {
	return c.seal(nil, junkPad(), frameFlagJunk)
}

func (c *frameCodec) junkFrames(n int) [][]byte {
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, c.junkFrame())
	}
	return out
}

// junkBurst is sent in front of a handshake initiation: 2..4 junk frames.
func (c *frameCodec) junkBurst() [][]byte { return c.junkFrames(2 + fastInt(3)) }

// maybeJunk is called once per outgoing packet. About one packet in 48 is
// followed by a junk frame, at most one every 400 ms, so the extra traffic is
// a few percent of the packets and the pattern is not periodic.
func (c *frameCodec) maybeJunk() []byte {
	if fastInt(180) != 0 {
		return nil
	}
	now := c.now()
	c.mu.Lock()
	if now.Sub(c.lastJunk) < 1500*time.Millisecond {
		c.mu.Unlock()
		return nil
	}
	c.lastJunk = now
	c.mu.Unlock()
	return c.junkFrame()
}

// open authenticates and decrypts a datagram IN PLACE. The returned payload
// aliases buf. junk is true for a junk frame (nothing to deliver).
func (c *frameCodec) open(buf []byte) (payload []byte, junk bool, err error) {
	if len(buf) < frameOverhead {
		return nil, false, errBadFrame
	}
	e := c.epoch()
	m := int64(buf[frameNonceLen-1] & 3)
	cand := int64(-1)
	for _, d := range [...]int64{0, -1, 1} {
		if (e+d)&3 == m {
			cand = e + d
			break
		}
	}
	if cand < 0 {
		return nil, false, errBadFrame // epoch more than one step away
	}
	aead, kerr := c.aeadFor(cand)
	if kerr != nil {
		return nil, false, errBadFrame
	}
	ct := buf[frameNonceLen:]
	pt, oerr := aead.Open(ct[:0], buf[:frameNonceLen], ct, nil)
	if oerr != nil || len(pt) < frameHdrLen {
		return nil, false, errBadFrame
	}
	padLen := int(binary.BigEndian.Uint16(pt[1:3]))
	if frameHdrLen+padLen > len(pt) {
		return nil, false, errBadFrame
	}
	return pt[frameHdrLen+padLen:], pt[0]&frameFlagJunk != 0, nil
}

// NewFramedBind returns a bind that wraps every datagram with codec. The peer
// must run the matching wg-shim.
func NewFramedBind(codec *frameCodec) *ObfsBind {
	return &ObfsBind{obfsEnabled: true, codec: codec}
}

// sendFramed wraps and sends bufs (one sendmmsg for the whole batch). A
// handshake initiation is preceded by a junk burst; any packet may be
// followed by a junk frame. Uses activeDest so backup endpoint failover works
// in frame mode too.
func (b *ObfsBind) sendFramed(pc net.PacketConn, pc4 *ipv4.PacketConn, fallback *net.UDPAddr, bufs [][]byte) error {
	c := b.codec
	dst := b.activeDest(fallback)
	sb := sendBatchPool.Get().(*sendBatch)
	sb.msgs = sb.msgs[:0]
	needed := len(bufs) * 2
	if cap(sb.slots) < needed {
		sb.slots = make([][]byte, needed)
	}
	msgs := sb.msgs
	slots := sb.slots[:needed]
	defer func() {
		clear(slots[:needed])
		sb.msgs = msgs[:0]
		sendBatchPool.Put(sb)
	}()
	slotIdx := 0
	flush := func() error {
		for len(msgs) > 0 {
			n, err := pc4.WriteBatch(msgs, 0)
			if err != nil {
				return err
			}
			if n <= 0 {
				return io.ErrShortWrite
			}
			msgs = msgs[n:]
		}
		return nil
	}
	for _, buf := range bufs {
		if isDecoyTarget(buf) {
			if err := flush(); err != nil {
				return err
			}
			for _, jf := range c.junkBurst() {
				_, _ = pc.WriteTo(jf, dst)
				b.tm.txJunkFrame(len(jf))
				time.Sleep(time.Duration(1+fastInt(4)) * time.Millisecond)
			}
		}
		fr := c.wrap(buf)
		b.tm.txWG(len(fr), buf)
		slots[slotIdx] = fr
		msgs = append(msgs, ipv4.Message{Buffers: slots[slotIdx : slotIdx+1], Addr: dst})
		slotIdx++
		if jf := c.maybeJunk(); jf != nil {
			b.tm.txJunkFrame(len(jf))
			slots[slotIdx] = jf
			msgs = append(msgs, ipv4.Message{Buffers: slots[slotIdx : slotIdx+1], Addr: dst})
			slotIdx++
		}
	}
	return flush()
}
