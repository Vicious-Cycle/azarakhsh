package tgx

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const tgxWSGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// bridgeWS attempts a full-duplex WebSocket tunnel to /__tgx/ws on the Worker.
// Returns (handled=false, nil) if the Worker does not support /__tgx/ws (e.g. 404),
// allowing the caller to fall back cleanly to HTTP long-polling.
func (c *Client) bridgeWS(ctx context.Context, host string, port int, first []byte, appConn net.Conn) (bool, error) {
	u, err := url.Parse(c.base)
	if err != nil {
		return false, err
	}
	targetHost := u.Hostname()
	targetPort := u.Port()
	if targetPort == "" {
		if u.Scheme == "http" {
			targetPort = "80"
		} else {
			targetPort = "443"
		}
	}
	dialAddr := net.JoinHostPort(targetHost, targetPort)

	dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	var raw net.Conn
	if u.Scheme == "http" {
		raw, err = (&net.Dialer{Timeout: 8 * time.Second}).DialContext(dctx, "tcp", dialAddr)
	} else {
		raw, err = (&tls.Dialer{
			NetDialer: &net.Dialer{Timeout: 8 * time.Second},
			Config:    &tls.Config{ServerName: targetHost, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12},
		}).DialContext(dctx, "tcp", dialAddr)
	}
	cancel()
	if err != nil {
		return false, err
	}

	var kb [16]byte
	_, _ = rand.Read(kb[:])
	wsKey := base64.StdEncoding.EncodeToString(kb[:])
	wsPath := strings.TrimRight(u.Path, "/") + "/__tgx/ws?h=" + url.QueryEscape(host) + "&p=" + strconv.Itoa(port)
	req := "GET " + wsPath + " HTTP/1.1\r\nHost: " + u.Host +
		"\r\nX-Tunnel-Auth: " + c.secret +
		"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + wsKey +
		"\r\nSec-WebSocket-Version: 13\r\n\r\n"

	_ = raw.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.WriteString(raw, req); err != nil {
		_ = raw.Close()
		return false, err
	}
	br := bufio.NewReaderSize(raw, 32*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = raw.Close()
		return false, err
	}
	_ = raw.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		_ = raw.Close()
		// Cache negative result for 10 minutes so legacy Workers don't retry WS on every stream.
		c.wsSkipUntil.Store(time.Now().Add(10 * time.Minute).Unix())
		return false, nil
	}
	sum := sha1.Sum([]byte(wsKey + tgxWSGUID))
	if resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		_ = raw.Close()
		return false, errors.New("tgx ws: invalid Sec-WebSocket-Accept")
	}

	c.Sessions.Add(1)
	defer raw.Close()

	var wmu sync.Mutex
	writeWS := func(op byte, payload []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		n := len(payload)
		hl := 2
		if n >= 65536 {
			hl += 8
		} else if n >= 126 {
			hl += 2
		}
		buf := make([]byte, hl+4+n)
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
		var mk [4]byte
		_, _ = rand.Read(mk[:])
		copy(buf[hl:], mk[:])
		for i := 0; i < n; i++ {
			buf[hl+4+i] = payload[i] ^ mk[i&3]
		}
		_, werr := raw.Write(buf)
		return werr
	}

	if len(first) > 0 {
		if err := writeWS(0x2, first); err != nil {
			return true, err
		}
		c.TxBytes.Add(uint64(len(first)))
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// appConn -> WebSocket
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := appConn.Read(buf)
			if n > 0 {
				if werr := writeWS(0x2, buf[:n]); werr != nil {
					break
				}
				c.TxBytes.Add(uint64(n))
			}
			if rerr != nil {
				break
			}
		}
		_ = writeWS(0x8, nil)
		_ = raw.Close()
	}()

	// WebSocket -> appConn
	go func() {
		defer wg.Done()
		defer appConn.Close()
		for {
			var h [2]byte
			if _, rerr := io.ReadFull(br, h[:]); rerr != nil {
				break
			}
			op := h[0] & 0x0F
			plen := int64(h[1] & 0x7F)
			if plen == 126 {
				var e [2]byte
				if _, rerr := io.ReadFull(br, e[:]); rerr != nil {
					break
				}
				plen = int64(binary.BigEndian.Uint16(e[:]))
			} else if plen == 127 {
				var e [8]byte
				if _, rerr := io.ReadFull(br, e[:]); rerr != nil {
					break
				}
				plen = int64(binary.BigEndian.Uint64(e[:]))
			}
			if plen > 4*1024*1024 {
				break
			}
			pl := make([]byte, plen)
			if plen > 0 {
				if _, rerr := io.ReadFull(br, pl); rerr != nil {
					break
				}
			}
			if op == 0x8 {
				break
			}
			if op == 0x9 {
				_ = writeWS(0xA, pl)
				continue
			}
			if op == 0x0 || op == 0x1 || op == 0x2 {
				if _, werr := appConn.Write(pl); werr != nil {
					break
				}
				c.RxBytes.Add(uint64(len(pl)))
			}
		}
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		_ = raw.Close()
		_ = appConn.Close()
		<-done
	}
	return true, nil
}
