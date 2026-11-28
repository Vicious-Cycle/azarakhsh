package vless

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const userAgent = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"

// upgrade sends the HTTP/1.1 Upgrade request and returns the bufio.Reader that may already hold stream bytes.
// checkAccept: verify Sec-WebSocket-Accept (real WebSocket); HTTPUpgrade transport does not do that.
func parseEarlyDataLimit(path string) int {
	idx := strings.IndexByte(path, '?')
	if idx < 0 {
		return 0
	}
	for _, part := range strings.Split(path[idx+1:], "&") {
		if strings.HasPrefix(part, "ed=") {
			if n, err := strconv.Atoi(strings.TrimPrefix(part, "ed=")); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

func upgrade(conn net.Conn, host, path string, checkAccept bool, early []byte) (*bufio.Reader, error) {
	var kb [16]byte
	_, _ = rand.Read(kb[:])
	key := base64.StdEncoding.EncodeToString(kb[:])
	protoHdr := ""
	if len(early) > 0 {
		protoHdr = "\r\nSec-WebSocket-Protocol: " + base64.RawURLEncoding.EncodeToString(early)
	}
	req := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + userAgent +
		"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key +
		protoHdr + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(conn, 16*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("upgrade refused: HTTP %d", resp.StatusCode)
	}
	if checkAccept {
		sum := sha1.Sum([]byte(key + wsGUID))
		if resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
			return nil, errors.New("websocket: bad Sec-WebSocket-Accept")
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return br, nil
}

// httpupgrade: after the 101 the connection is a raw stream (bytes already buffered must not be lost).
type bufConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.br.Read(p) }

func dialHTTPUpgrade(conn net.Conn, host, path string) (net.Conn, error) {
	br, err := upgrade(conn, host, path, false, nil)
	if err != nil {
		return nil, err
	}
	return &bufConn{Conn: conn, br: br}, nil
}

// WebSocket (RFC 6455) client framing. Binary payload in, binary payload out; control frames handled inline.
type wsConn struct {
	net.Conn
	br  *bufio.Reader
	rem int64 // bytes left in the current data frame

	wmu    sync.Mutex
	closed bool
	rnd    [4]byte
	cnt    uint32
}

func dialWS(conn net.Conn, host, path string) (net.Conn, error) {
	br, err := upgrade(conn, host, path, true, nil)
	if err != nil {
		return nil, err
	}
	return &wsConn{Conn: conn, br: br}, nil
}

func dialWSEarly(conn net.Conn, host, path string, early []byte) (net.Conn, bool, error) {
	var sendEarly []byte
	if edMax := parseEarlyDataLimit(path); edMax > 0 && len(early) > 0 && len(early) <= edMax {
		sendEarly = early
	}
	br, err := upgrade(conn, host, path, true, sendEarly)
	if err != nil {
		return nil, false, err
	}
	return &wsConn{Conn: conn, br: br}, len(sendEarly) > 0, nil
}

func (w *wsConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if w.rem > 0 {
			n := int64(len(p))
			if n > w.rem {
				n = w.rem
			}
			got, err := w.br.Read(p[:n])
			w.rem -= int64(got)
			if got > 0 {
				return got, nil
			}
			if err != nil {
				return 0, err
			}
			continue
		}
		var h [2]byte
		if _, err := io.ReadFull(w.br, h[:]); err != nil {
			return 0, err
		}
		op := h[0] & 0x0f
		masked := h[1]&0x80 != 0
		plen := int64(h[1] & 0x7f)
		switch plen {
		case 126:
			var e [2]byte
			if _, err := io.ReadFull(w.br, e[:]); err != nil {
				return 0, err
			}
			plen = int64(binary.BigEndian.Uint16(e[:]))
		case 127:
			var e [8]byte
			if _, err := io.ReadFull(w.br, e[:]); err != nil {
				return 0, err
			}
			v := binary.BigEndian.Uint64(e[:])
			if v > 1<<40 {
				return 0, errors.New("websocket: frame too large")
			}
			plen = int64(v)
		}
		if masked { // servers must not mask
			return 0, errors.New("websocket: masked server frame")
		}
		switch op {
		case 0x0, 0x1, 0x2: // continuation / text / binary: all carry stream bytes
			w.rem = plen
		case 0x8: // close
			_ = w.writeFrame(0x8, nil)
			return 0, io.EOF
		case 0x9: // ping -> pong
			if plen > 125 {
				return 0, errors.New("websocket: bad ping")
			}
			pl := make([]byte, plen)
			if _, err := io.ReadFull(w.br, pl); err != nil {
				return 0, err
			}
			_ = w.writeFrame(0xA, pl)
		case 0xA: // pong
			if _, err := io.CopyN(io.Discard, w.br, plen); err != nil {
				return 0, err
			}
		default:
			return 0, fmt.Errorf("websocket: unknown opcode %d", op)
		}
	}
}

func (w *wsConn) maskKey() [4]byte {
	// xorshift seeded from crypto/rand once; masks only need to be unpredictable to intermediaries
	if w.cnt == 0 {
		_, _ = rand.Read(w.rnd[:])
	}
	w.cnt++
	x := binary.LittleEndian.Uint32(w.rnd[:])
	x ^= x << 13
	x ^= x >> 17
	x ^= x << 5
	binary.LittleEndian.PutUint32(w.rnd[:], x)
	return w.rnd
}

func (w *wsConn) writeFrame(op byte, payload []byte) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if w.closed && op != 0x8 {
		return net.ErrClosed
	}
	n := len(payload)
	hl := 2
	switch {
	case n >= 65536:
		hl += 8
	case n >= 126:
		hl += 2
	}
	need := hl + 4 + n
	var bp *[]byte
	var buf []byte
	if need <= wsBufSize {
		bp = wsBufPool.Get().(*[]byte)
		buf = (*bp)[:need]
		defer wsBufPool.Put(bp)
	} else {
		buf = make([]byte, need)
	}
	buf[0] = 0x80 | op
	switch {
	case n >= 65536:
		buf[1] = 0x80 | 127
		binary.BigEndian.PutUint64(buf[2:], uint64(n))
	case n >= 126:
		buf[1] = 0x80 | 126
		binary.BigEndian.PutUint16(buf[2:], uint16(n))
	default:
		buf[1] = 0x80 | byte(n)
	}
	mk := w.maskKey()
	copy(buf[hl:], mk[:])
	dst := buf[hl+4:]
	// mask while copying: one pass over the payload instead of copy + XOR
	i := 0
	if n >= 8 {
		k := uint64(binary.LittleEndian.Uint32(mk[:]))
		k |= k << 32
		for ; i+8 <= n; i += 8 {
			binary.LittleEndian.PutUint64(dst[i:], binary.LittleEndian.Uint64(payload[i:])^k)
		}
	}
	for ; i < n; i++ {
		dst[i] = payload[i] ^ mk[i&3]
	}
	_, err := w.Conn.Write(buf)
	return err
}

const wsMaxChunk = 32 * 1024

// Reusable frame buffers: Conn.Write is synchronous, so the buffer can go back to the pool right after.
const wsBufSize = wsMaxChunk + 14

var wsBufPool = sync.Pool{New: func() any { b := make([]byte, wsBufSize); return &b }}

func (w *wsConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		c := p
		if len(c) > wsMaxChunk {
			c = c[:wsMaxChunk]
		}
		if err := w.writeFrame(0x2, c); err != nil {
			return total, err
		}
		total += len(c)
		p = p[len(c):]
	}
	return total, nil
}

func (w *wsConn) Close() error {
	w.wmu.Lock()
	already := w.closed
	w.closed = true
	w.wmu.Unlock()
	if !already {
		_ = w.Conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		_ = w.writeFrame(0x8, []byte{0x03, 0xe8})
	}
	return w.Conn.Close()
}
