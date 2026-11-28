package proto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	mrand "math/rand/v2"
	"sync"
	"sync/atomic"
)

const (
	Magic0  byte = 0xA2
	Magic1  byte = 0x58
	Version byte = 0x02 // v2: PBKDF2 key derivation, per-stream sequence numbers

	FlagSYN  byte = 1 << 0
	FlagDATA byte = 1 << 1
	FlagACK  byte = 1 << 2
	FlagFIN  byte = 1 << 3
	FlagPING byte = 1 << 4
	FlagPONG byte = 1 << 5

	HeaderSize   = 30
	MaxChunkSize = 16384

	kdfIterations = 60000
)

var (
	ErrInvalidMagic    = errors.New("azarakhsh: invalid frame magic")
	ErrInvalidVersion  = errors.New("azarakhsh: unsupported version")
	ErrTooShort        = errors.New("azarakhsh: frame too short")
	ErrReorderOverflow = errors.New("azarakhsh: reorder buffer overflow")
)

// Frame sequence rules (per stream, per direction):
//
//	SYN  carries Seq 0 and the target "host:port" (client -> server only).
//	DATA frames are numbered 1, 2, 3, ...
//	FIN  carries lastDataSeq+1 (or 1 when no data was sent).
//
// The receiver delivers frames strictly in order and drops duplicates
// (see Reorder), which also stops replayed frames.
type Frame struct {
	Flags     byte
	SessionID [16]byte
	StreamID  uint32
	Seq       uint32
	PadLen    byte
	Payload   []byte
}

// Keys holds everything derived from the shared secret.
type Keys struct {
	AEAD cipher.AEAD
	auth []byte
}

// DeriveKeys stretches the (possibly weak) secret with PBKDF2-HMAC-SHA256
// into an AES-256-GCM key and a separate HMAC key used for session tokens.
func DeriveKeys(secret string) (*Keys, error) {
	if secret == "" {
		return nil, errors.New("azarakhsh: empty secret")
	}
	raw, err := pbkdf2.Key(sha256.New, secret, []byte("azarakhsh-proto-v2-salt"), kdfIterations, 64)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(raw[:32])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Keys{AEAD: aead, auth: raw[32:64]}, nil
}

// SessionToken is sent in the URL so the server can reject unauthenticated
// requests (and not allocate a session for them) before reading any body.
func (k *Keys) SessionToken(sidHex string) string {
	m := hmac.New(sha256.New, k.auth)
	m.Write([]byte("azarakhsh-session:" + sidHex))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

func (k *Keys) CheckSessionToken(sidHex, tok string) bool {
	return hmac.Equal([]byte(k.SessionToken(sidHex)), []byte(tok))
}

// fillPad fills b with cheap pseudo-random bytes. Padding sits inside the AEAD
// plaintext, so it only has to be incompressible, not cryptographically random
// (this avoids one getrandom syscall per frame).
func fillPad(b []byte) {
	for len(b) >= 8 {
		binary.LittleEndian.PutUint64(b, mrand.Uint64())
		b = b[8:]
	}
	if len(b) > 0 {
		v := mrand.Uint64()
		for i := range b {
			b[i] = byte(v)
			v >>= 8
		}
	}
}

func randPadLen(maxPad int) int {
	if maxPad <= 0 {
		return 0
	}
	return mrand.IntN(maxPad+1) % 256
}

// putPlain encodes f plus padLen padding bytes into dst (len >= HeaderSize+len(Payload)+padLen).
func putPlain(dst []byte, f *Frame, padLen int) {
	dst[0] = Magic0
	dst[1] = Magic1
	dst[2] = Version
	dst[3] = f.Flags
	copy(dst[4:20], f.SessionID[:])
	binary.BigEndian.PutUint32(dst[20:24], f.StreamID)
	binary.BigEndian.PutUint32(dst[24:28], f.Seq)
	binary.BigEndian.PutUint16(dst[28:30], uint16(len(f.Payload)))
	copy(dst[HeaderSize:], f.Payload)
	if padLen > 0 {
		fillPad(dst[HeaderSize+len(f.Payload) : HeaderSize+len(f.Payload)+padLen])
	}
}

func EncodePlain(f *Frame, maxPad int) ([]byte, error) {
	if len(f.Payload) > MaxChunkSize {
		return nil, errors.New("azarakhsh: payload exceeds MaxChunkSize")
	}
	padLen := randPadLen(maxPad)
	buf := make([]byte, HeaderSize+len(f.Payload)+padLen)
	putPlain(buf, f, padLen)
	return buf, nil
}

func DecodePlain(raw []byte) (*Frame, error) {
	if len(raw) < HeaderSize {
		return nil, ErrTooShort
	}
	if raw[0] != Magic0 || raw[1] != Magic1 {
		return nil, ErrInvalidMagic
	}
	if raw[2] != Version {
		return nil, ErrInvalidVersion
	}
	plen := int(binary.BigEndian.Uint16(raw[28:30]))
	if HeaderSize+plen > len(raw) {
		return nil, ErrTooShort
	}
	f := &Frame{
		Flags:    raw[3],
		StreamID: binary.BigEndian.Uint32(raw[20:24]),
		Seq:      binary.BigEndian.Uint32(raw[24:28]),
		Payload:  make([]byte, plen),
	}
	copy(f.SessionID[:], raw[4:20])
	copy(f.Payload, raw[HeaderSize:HeaderSize+plen])
	return f, nil
}

// Nonces: a per-process random base XOR a 64-bit counter. Every nonce is unique
// within the process (no birthday risk like random 96-bit nonces) and the random
// base keeps different processes sharing one key from overlapping. No syscall.
var (
	nonceBase [24]byte
	nonceCtr  atomic.Uint64
)

func init() {
	if _, err := rand.Read(nonceBase[:]); err != nil {
		panic("azarakhsh: no entropy for nonce base: " + err.Error())
	}
}

func fillNonce(dst []byte) {
	n := copy(dst, nonceBase[:])
	c := nonceCtr.Add(1)
	for i := 0; i < 8 && i < n; i++ {
		dst[n-1-i] ^= byte(c >> (8 * i))
	}
}

// Reusable I/O buffers (one frame fits comfortably in 20 KiB).
const ioBufSize = 20 * 1024

var ioBufPool = sync.Pool{New: func() any { b := make([]byte, ioBufSize); return &b }}

func getIOBuf(n int) (*[]byte, []byte) {
	if n > ioBufSize {
		b := make([]byte, n)
		return nil, b
	}
	bp := ioBufPool.Get().(*[]byte)
	return bp, (*bp)[:n]
}

func putIOBuf(bp *[]byte) {
	if bp != nil {
		ioBufPool.Put(bp)
	}
}

// WriteEncryptedFrame writes [4-byte length][nonce][ciphertext] with ONE Write call.
// The frame is encoded and sealed in place in a pooled buffer; w must not retain it
// (the io.Writer contract).
func WriteEncryptedFrame(w io.Writer, aead cipher.AEAD, f *Frame, maxPad int) error {
	if len(f.Payload) > MaxChunkSize {
		return errors.New("azarakhsh: payload exceeds MaxChunkSize")
	}
	padLen := randPadLen(maxPad)
	plainLen := HeaderSize + len(f.Payload) + padLen
	ns := aead.NonceSize()
	bp, out := getIOBuf(4 + ns + plainLen + aead.Overhead())
	defer putIOBuf(bp)

	fillNonce(out[4 : 4+ns])
	body := out[4+ns : 4+ns+plainLen]
	putPlain(body, f, padLen)
	// Seal in place: plaintext and dst overlap exactly, which crypto/cipher allows.
	sealed := aead.Seal(body[:0], out[4:4+ns], body, nil)
	total := 4 + ns + len(sealed)
	binary.BigEndian.PutUint32(out[:4], uint32(total-4))
	_, err := w.Write(out[:total])
	return err
}

func ReadEncryptedFrame(r io.Reader, aead cipher.AEAD) (*Frame, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	totalLen := int(binary.BigEndian.Uint32(lenBuf[:]))
	ns := aead.NonceSize()
	if totalLen <= ns || totalLen > MaxChunkSize+HeaderSize+1024 {
		return nil, ErrTooShort
	}
	bp, packet := getIOBuf(totalLen)
	defer putIOBuf(bp)
	if _, err := io.ReadFull(r, packet); err != nil {
		return nil, err
	}
	// Open in place (dst = ciphertext[:0]); DecodePlain copies the payload out
	// before the buffer returns to the pool.
	plain, err := aead.Open(packet[ns:ns], packet[:ns], packet[ns:], nil)
	if err != nil {
		return nil, err
	}
	return DecodePlain(plain)
}

// Reorder delivers the frames of ONE stream/direction strictly in sequence.
// Old or duplicate frames are dropped; frames that arrive early are buffered
// (at most `limit`). Not goroutine-safe: the caller must lock.
type Reorder struct {
	next    uint32
	pending map[uint32]*Frame
	limit   int
}

func NewReorder(first uint32, limit int) *Reorder {
	return &Reorder{next: first, pending: make(map[uint32]*Frame), limit: limit}
}

func (r *Reorder) Push(f *Frame) ([]*Frame, error) {
	if f.Seq < r.next {
		return nil, nil
	}
	if f.Seq > r.next {
		if _, dup := r.pending[f.Seq]; dup {
			return nil, nil
		}
		if len(r.pending) >= r.limit {
			return nil, ErrReorderOverflow
		}
		r.pending[f.Seq] = f
		return nil, nil
	}
	out := []*Frame{f}
	r.next++
	for {
		nf, ok := r.pending[r.next]
		if !ok {
			break
		}
		delete(r.pending, r.next)
		out = append(out, nf)
		r.next++
	}
	return out, nil
}
