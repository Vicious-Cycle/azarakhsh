package wg

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type dialCtxFunc func(ctx context.Context, network, addr string) (net.Conn, error)

var socksCopyPool = sync.Pool{New: func() any { b := make([]byte, 64*1024); return &b }}

func copyPooled(dst io.Writer, src io.Reader) (int64, error) {
	bp := socksCopyPool.Get().(*[]byte)
	defer socksCopyPool.Put(bp)
	return io.CopyBuffer(dst, src, *bp)
}

type countingWriter struct {
	w       io.Writer
	usage   *usageTracker
	dc      *atomic.Pointer[domainCounter]
	isDown  bool
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	if n > 0 && cw.usage != nil {
		dc := cw.dc.Load()
		if cw.isDown {
			cw.usage.addDown(dc, int64(n))
		} else {
			cw.usage.addUp(dc, int64(n))
		}
	}
	return n, err
}

func serveSocks5(ctx context.Context, listenAddr string, dial dialCtxFunc, usage *usageTracker) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleSocks5Conn(ctx, c, dial, usage)
	}
}

func handleSocks5Conn(ctx context.Context, c net.Conn, dial dialCtxFunc, usage *usageTracker) {
	defer c.Close()

	// 1. Greeting: VER(1) NMETHODS(1) METHODS(N)
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}

	// 2. Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 {
		return
	}
	cmd := req[1]
	atyp := req[3]

	host, port, err := readSocksAddr(c, atyp)
	if err != nil {
		_, _ = c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}

	switch cmd {
	case 1: // CONNECT
		if isPoisonedSinkholeIP(host) {
			_, _ = c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		remote, err := dial(dctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
		cancel()
		if err != nil {
			// v100: a real RFC 1928 reply code (was always 5) + the reason in the log,
			// so "handshake ok but no data" can be told apart from refused / DNS / timeout.
			code := socksReplyCode(err)
			log.Printf("azx-wg dial-err %s:%d code=%d: %v", host, port, code, err)
			_, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer remote.Close()
		if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		var wg sync.WaitGroup
		wg.Add(2)
		// Half-close is propagated (v100): without CloseWrite the other side never saw
		// the FIN and the pair hung until the remote gave up.
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetReadBuffer(256 * 1024)
			_ = tc.SetWriteBuffer(256 * 1024)
		}
		var dcPtr atomic.Pointer[domainCounter]
		if usage != nil {
			dcPtr.Store(usage.openConn(host))
			defer func() {
				usage.closeConn(dcPtr.Load())
			}()
		}
		needSniff := usage != nil && net.ParseIP(host) != nil
		upWriter := &countingWriter{w: remote, usage: usage, dc: &dcPtr, isDown: false}
		downWriter := &countingWriter{w: c, usage: usage, dc: &dcPtr, isDown: true}

		go func() {
			defer wg.Done()
			if needSniff {
				var peekBuf [2048]byte
				rn, rerr := c.Read(peekBuf[:])
				if rn > 0 {
					if dom := sniffClientDomain(peekBuf[:rn]); dom != "" {
						oldDC := dcPtr.Load()
						newDC := usage.openConn(dom)
						if dcPtr.CompareAndSwap(oldDC, newDC) {
							usage.closeConn(oldDC)
						} else {
							usage.closeConn(newDC)
						}
					}
					if _, werr := upWriter.Write(peekBuf[:rn]); werr != nil {
						if cw, ok := remote.(interface{ CloseWrite() error }); ok {
							_ = cw.CloseWrite()
						}
						return
					}
				}
				if rerr != nil {
					if cw, ok := remote.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					return
				}
			}
			_, _ = copyPooled(upWriter, c)
			if cw, ok := remote.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = copyPooled(downWriter, remote)
			if cw, ok := c.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		wg.Wait()

	case 3: // UDP ASSOCIATE
		handleSocks5UDP(ctx, c, dial, usage)

	default:
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
	}
}

// socksReplyCode maps a dial error to an RFC 1928 REP value.
func socksReplyCode(err error) byte {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return 6 // TTL expired: nothing answered in time
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "refused"):
		return 5
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "lookup"), strings.Contains(msg, "dns"):
		return 4
	case strings.Contains(msg, "unreachable"), strings.Contains(msg, "no route"):
		return 3
	}
	return 1
}

func readSocksAddr(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case 1: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 3: // Domain
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", 0, err
		}
		host = string(dom)
	case 4: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", 0, fmt.Errorf("unsupported atyp %d", atyp)
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(pb[:]), nil
}

// udpFlowBuf is the per-remote read buffer. Replies come through the WireGuard
// tunnel (MTU ~1280-1500), so 64KB per flow was wasted phone RAM; 8KB covers
// DNS/EDNS, QUIC and game traffic with room to spare.
const udpFlowBuf = 8 << 10

func handleSocks5UDP(ctx context.Context, ctl net.Conn, dial dialCtxFunc, usage *usageTracker) {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_, _ = ctl.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpConn.Close()

	laddr := udpConn.LocalAddr().(*net.UDPAddr)
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(laddr.Port >> 8), byte(laddr.Port)}
	if _, err := ctl.Write(reply); err != nil {
		return
	}

	var mu sync.Mutex
	var clientAddr *net.UDPAddr
	remotes := make(map[string]net.Conn)
	defer func() {
		mu.Lock()
		for _, rc := range remotes {
			rc.Close()
		}
		mu.Unlock()
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			n, from, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			dstHost, dstPort, payload, ok := parseSocksUDPDatagram(buf[:n])
			if !ok {
				continue
			}
			// QUIC/HTTP3 (UDP/443) over UDP-in-UDP stalls on uploads (no pacing, MTU, carrier
			// policing). Closing the association makes tun2socks tear the flow down so the app
			// falls back to TCP at once, same as LocalSocks5Server does in the other modes.
			if dstPort == 443 {
				log.Printf("azx-wg udp/443 (QUIC) rejected -> TCP fallback: %s", dstHost)
				return
			}
			mu.Lock()
			if clientAddr == nil {
				clientAddr = from
			}
			target := net.JoinHostPort(dstHost, fmt.Sprintf("%d", dstPort))
			rc := remotes[target]
			if rc == nil {
				dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
				newRc, derr := dial(dctx, "udp", target)
				cancel()
				if derr != nil {
					mu.Unlock()
					continue
				}
				remotes[target] = newRc
				rc = newRc
				go func(t string, conn net.Conn, h string, p uint16) {
					rbuf := make([]byte, udpFlowBuf)
					for {
						_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
						rn, rerr := conn.Read(rbuf)
						if rerr != nil {
							mu.Lock()
							delete(remotes, t)
							mu.Unlock()
							conn.Close()
							return
						}
						mu.Lock()
						ca := clientAddr
						mu.Unlock()
						if usage != nil && rn > 0 {
							usage.addDown(usage.getOrCreate(h), int64(rn))
						}
						if ca != nil {
							pkt := buildSocksUDPDatagram(h, p, rbuf[:rn])
							if pkt != nil {
								_, _ = udpConn.WriteToUDP(pkt, ca)
							}
						}
					}
				}(target, rc, dstHost, dstPort)
			}
			mu.Unlock()
			if wn, werr := rc.Write(payload); werr == nil && wn > 0 && usage != nil {
				usage.addUp(usage.getOrCreate(dstHost), int64(wn))
			}
		}
	}()

	// Hold open until TCP control connection closes or ctx is canceled
	go func() {
		var tmp [64]byte
		for {
			if _, err := ctl.Read(tmp[:]); err != nil {
				udpConn.Close()
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		udpConn.Close()
	case <-done:
	}
}

func parseSocksUDPDatagram(b []byte) (string, uint16, []byte, bool) {
	if len(b) < 10 || b[2] != 0 {
		return "", 0, nil, false
	}
	atyp := b[3]
	off := 4
	var host string
	switch atyp {
	case 1:
		if len(b) < off+4+2 {
			return "", 0, nil, false
		}
		host = net.IP(b[off : off+4]).String()
		off += 4
	case 3:
		if len(b) < off+1 {
			return "", 0, nil, false
		}
		l := int(b[off])
		off++
		if len(b) < off+l+2 {
			return "", 0, nil, false
		}
		host = string(b[off : off+l])
		off += l
	case 4:
		if len(b) < off+16+2 {
			return "", 0, nil, false
		}
		host = net.IP(b[off : off+16]).String()
		off += 16
	default:
		return "", 0, nil, false
	}
	port := binary.BigEndian.Uint16(b[off : off+2])
	off += 2
	return host, port, b[off:], true
}

func buildSocksUDPDatagram(host string, port uint16, payload []byte) []byte {
	ip := net.ParseIP(host)
	var out []byte
	if ip4 := ip.To4(); ip4 != nil {
		out = make([]byte, 0, 10+len(payload))
		out = append(out, 0, 0, 0, 1)
		out = append(out, ip4...)
	} else if ip != nil && len(ip) == net.IPv6len {
		out = make([]byte, 0, 22+len(payload))
		out = append(out, 0, 0, 0, 4)
		out = append(out, ip...)
	} else {
		if len(host) > 255 {
			return nil
		}
		out = make([]byte, 0, 7+len(host)+len(payload))
		out = append(out, 0, 0, 0, 3, byte(len(host)))
		out = append(out, host...)
	}
	out = append(out, byte(port>>8), byte(port))
	out = append(out, payload...)
	return out
}

// isPoisonedSinkholeIP detects Iran DNS-poisoned sinkhole IPs (10.10.34.0/24).
func isPoisonedSinkholeIP(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	return v4 != nil && v4[0] == 10 && v4[1] == 10 && v4[2] == 34
}
