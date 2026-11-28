package vless

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// xhttpConn implements net.Conn over XHTTP / SplitHTTP (GET downlink + pipelined keep-alive POST uplink).
type xhttpConn struct {
	downConn net.Conn
	downBody io.ReadCloser

	dialBase func(context.Context) (net.Conn, error)
	host     string
	basePath string
	sessID   string

	wmu    sync.Mutex
	upConn net.Conn
	upBr   *bufio.Reader
	seq    uint64
	closed atomic.Bool
}

func randomSessionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func normalizeXHTTPBase(path string) (cleanPath, query string) {
	p := strings.TrimSpace(path)
	if p == "" {
		return "/", ""
	}
	if idx := strings.IndexByte(p, '?'); idx >= 0 {
		query = p[idx:]
		p = p[:idx]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if p != "/" {
		p = strings.TrimRight(p, "/")
	}
	return p, query
}

func dialXHTTP(downConn net.Conn, dialBase func(context.Context) (net.Conn, error), host, path string) (net.Conn, error) {
	sessID := randomSessionID()
	base, query := normalizeXHTTPBase(path)
	reqPath := base
	if base == "/" {
		reqPath = "/" + sessID + query
	} else {
		reqPath = base + "/" + sessID + query
	}

	req := "GET " + reqPath + " HTTP/1.1\r\nHost: " + host +
		"\r\nUser-Agent: " + userAgent +
		"\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
	_ = downConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(downConn, req); err != nil {
		return nil, err
	}
	_ = downConn.SetWriteDeadline(time.Time{})

	br := bufio.NewReaderSize(downConn, 32*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return nil, fmt.Errorf("xhttp get: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("xhttp get status %d", resp.StatusCode)
	}

	return &xhttpConn{
		downConn: downConn,
		downBody: resp.Body,
		dialBase: dialBase,
		host:     host,
		basePath: base,
		sessID:   sessID,
	}, nil
}

func (x *xhttpConn) Read(p []byte) (int, error) {
	return x.downBody.Read(p)
}

func (x *xhttpConn) ensureUpConn() error {
	if x.upConn != nil {
		return nil
	}
	if x.dialBase == nil {
		return errors.New("xhttp: missing uplink dialer")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := x.dialBase(ctx)
	if err != nil {
		return err
	}
	x.upConn = c
	x.upBr = bufio.NewReaderSize(c, 8*1024)
	return nil
}

func (x *xhttpConn) Write(p []byte) (int, error) {
	if x.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	x.wmu.Lock()
	defer x.wmu.Unlock()

	if err := x.ensureUpConn(); err != nil {
		return 0, err
	}

	seqStr := strconv.FormatUint(x.seq, 10)
	x.seq++
	postPath := "/" + x.sessID + "/" + seqStr
	if x.basePath != "/" {
		postPath = x.basePath + postPath
	}

	hdr := "POST " + postPath + " HTTP/1.1\r\nHost: " + x.host +
		"\r\nUser-Agent: " + userAgent +
		"\r\nContent-Type: application/octet-stream\r\nContent-Length: " +
		strconv.Itoa(len(p)) + "\r\nConnection: keep-alive\r\n\r\n"

	_ = x.upConn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.WriteString(x.upConn, hdr); err != nil {
		_ = x.upConn.Close()
		x.upConn = nil
		return 0, err
	}
	if _, err := x.upConn.Write(p); err != nil {
		_ = x.upConn.Close()
		x.upConn = nil
		return 0, err
	}
	resp, err := http.ReadResponse(x.upBr, &http.Request{Method: http.MethodPost})
	if err != nil {
		_ = x.upConn.Close()
		x.upConn = nil
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	_ = x.upConn.SetDeadline(time.Time{})
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("xhttp post status %d", resp.StatusCode)
	}
	return len(p), nil
}

func (x *xhttpConn) Close() error {
	x.closed.Store(true)
	_ = x.downBody.Close()
	x.wmu.Lock()
	if x.upConn != nil {
		_ = x.upConn.Close()
		x.upConn = nil
	}
	x.wmu.Unlock()
	return x.downConn.Close()
}

func (x *xhttpConn) LocalAddr() net.Addr                { return x.downConn.LocalAddr() }
func (x *xhttpConn) RemoteAddr() net.Addr               { return x.downConn.RemoteAddr() }
func (x *xhttpConn) SetDeadline(t time.Time) error      { return x.downConn.SetDeadline(t) }
func (x *xhttpConn) SetReadDeadline(t time.Time) error  { return x.downConn.SetReadDeadline(t) }
func (x *xhttpConn) SetWriteDeadline(t time.Time) error { return x.downConn.SetWriteDeadline(t) }
