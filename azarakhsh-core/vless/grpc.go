package vless

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// grpcConn implements net.Conn over an HTTP/2 Gun gRPC stream (/serviceName/Tun).
type grpcConn struct {
	raw    net.Conn
	h2cc   *http2.ClientConn
	shared bool
	pw     *io.PipeWriter

	respOnce sync.Once
	respCh   chan struct{}
	respBody io.ReadCloser
	respErr  error

	rmu     sync.Mutex
	readBuf []byte

	wmu    sync.Mutex
	closed bool
}

func dialGRPC(conn net.Conn, host, serviceName, mode string) (net.Conn, error) {
	tr := &http2.Transport{AllowHTTP: true}
	h2cc, err := tr.NewClientConn(conn)
	if err != nil {
		return nil, fmt.Errorf("grpc http2: %w", err)
	}
	return openGRPCStream(conn, h2cc, false, host, serviceName, mode)
}

func openGRPCStream(raw net.Conn, h2cc *http2.ClientConn, shared bool, host, serviceName, mode string) (net.Conn, error) {

	svc := strings.Trim(serviceName, "/")
	if svc == "" {
		svc = "GunService"
	}
	method := "Tun"
	if mode == "multi" {
		method = "TunMulti"
	}
	reqURL := &url.URL{
		Scheme: "https",
		Host:   host,
		Path:   "/" + svc + "/" + method,
	}

	pr, pw := io.Pipe()
	req := &http.Request{
		Method:        http.MethodPost,
		URL:           reqURL,
		Host:          host,
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
		ProtoMinor:    0,
		Body:          pr,
		ContentLength: -1,
		Header: http.Header{
			"Content-Type": []string{"application/grpc"},
			"TE":           []string{"trailers"},
			"User-Agent":   []string{"grpc-go/1.60.0"},
		},
	}

	gc := &grpcConn{
		raw:    raw,
		h2cc:   h2cc,
		shared: shared,
		pw:     pw,
		respCh: make(chan struct{}),
	}

	go func() {
		resp, rerr := h2cc.RoundTrip(req)
		if rerr != nil {
			gc.respErr = rerr
			close(gc.respCh)
			return
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			gc.respErr = fmt.Errorf("grpc status %d", resp.StatusCode)
			close(gc.respCh)
			return
		}
		gc.respBody = resp.Body
		close(gc.respCh)
	}()

	return gc, nil
}

func (g *grpcConn) Read(p []byte) (int, error) {
	g.rmu.Lock()
	defer g.rmu.Unlock()

	if len(g.readBuf) > 0 {
		n := copy(p, g.readBuf)
		g.readBuf = g.readBuf[n:]
		return n, nil
	}

	<-g.respCh
	if g.respErr != nil {
		return 0, g.respErr
	}
	if g.respBody == nil {
		return 0, io.EOF
	}

	for {
		var hdr [5]byte
		if _, err := io.ReadFull(g.respBody, hdr[:]); err != nil {
			return 0, err
		}
		msgLen := int(binary.BigEndian.Uint32(hdr[1:5]))
		if msgLen == 0 {
			continue
		}
		if msgLen > 4*1024*1024 {
			return 0, errors.New("grpc: frame too large")
		}
		msg := make([]byte, msgLen)
		if _, err := io.ReadFull(g.respBody, msg); err != nil {
			return 0, err
		}
		payload, err := decodeGunHunk(msg)
		if err != nil {
			return 0, err
		}
		if len(payload) == 0 {
			continue
		}
		n := copy(p, payload)
		if n < len(payload) {
			g.readBuf = payload[n:]
		}
		return n, nil
	}
}

var grpcFramePool = sync.Pool{New: func() any { b := make([]byte, 5+1+binary.MaxVarintLen64+32768); return &b }}

func (g *grpcConn) Write(p []byte) (int, error) {
	g.wmu.Lock()
	defer g.wmu.Unlock()
	if g.closed {
		return 0, net.ErrClosed
	}

	total := len(p)
	off := 0
	for off < len(p) {
		end := off + 32768
		if end > len(p) {
			end = len(p)
		}
		chunk := p[off:end]
		off = end

		var varintBuf [binary.MaxVarintLen64]byte
		vn := binary.PutUvarint(varintBuf[:], uint64(len(chunk)))
		msgLen := 1 + vn + len(chunk)

		bp := grpcFramePool.Get().(*[]byte)
		frame := (*bp)[:5+msgLen]
		frame[0] = 0x00
		binary.BigEndian.PutUint32(frame[1:5], uint32(msgLen))
		frame[5] = 0x0A // protobuf field 1 (bytes data)
		copy(frame[6:6+vn], varintBuf[:vn])
		copy(frame[6+vn:], chunk)

		_, werr := g.pw.Write(frame)
		grpcFramePool.Put(bp)
		if werr != nil {
			return 0, werr
		}
	}
	return total, nil
}

// decodeGunHunk extracts the concatenated field-1 byte slices from a Gun Hunk/MultiHunk protobuf message.
func decodeGunHunk(msg []byte) ([]byte, error) {
	var out []byte
	i := 0
	for i < len(msg) {
		tag, n := binary.Uvarint(msg[i:])
		if n <= 0 {
			return nil, errors.New("grpc: bad protobuf tag")
		}
		i += n
		fieldNum := tag >> 3
		wireType := tag & 0x07
		switch wireType {
		case 2: // length-delimited
			l, ln := binary.Uvarint(msg[i:])
			if ln <= 0 || i+ln+int(l) > len(msg) {
				return nil, errors.New("grpc: bad protobuf length")
			}
			i += ln
			if fieldNum == 1 {
				out = append(out, msg[i:i+int(l)]...)
			}
			i += int(l)
		case 0: // varint
			_, vn := binary.Uvarint(msg[i:])
			if vn <= 0 {
				return nil, errors.New("grpc: bad varint")
			}
			i += vn
		case 1:
			i += 8
		case 5:
			i += 4
		default:
			return nil, fmt.Errorf("grpc: unsupported protobuf wireType %d", wireType)
		}
	}
	return out, nil
}

func (g *grpcConn) Close() error {
	g.wmu.Lock()
	g.closed = true
	g.wmu.Unlock()
	_ = g.pw.Close()
	if g.respBody != nil {
		_ = g.respBody.Close()
	}
	if !g.shared {
		_ = g.h2cc.Close()
		return g.raw.Close()
	}
	return nil
}

func (g *grpcConn) LocalAddr() net.Addr                { return g.raw.LocalAddr() }
func (g *grpcConn) RemoteAddr() net.Addr               { return g.raw.RemoteAddr() }
func (g *grpcConn) SetDeadline(t time.Time) error      { return g.raw.SetDeadline(t) }
func (g *grpcConn) SetReadDeadline(t time.Time) error  { return g.raw.SetReadDeadline(t) }
func (g *grpcConn) SetWriteDeadline(t time.Time) error { return g.raw.SetWriteDeadline(t) }
