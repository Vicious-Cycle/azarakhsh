package socks

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"azarakhsh-core/router"
	"azarakhsh-core/vless"
)

// NewVlessServer returns a SOCKS5 server (CONNECT + UDP ASSOCIATE) whose outbound is a VLESS server.
func NewVlessServer(listenAddr string, d *vless.Dialer) *Server {
	return &Server{listenAddr: listenAddr, vl: d}
}

func isLocalTarget(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
	}
	return false
}

// readFirstFlight waits briefly for the client's first bytes (TLS ClientHello / HTTP request).
func readFirstFlight(conn net.Conn) []byte {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 16*1024)
	_ = conn.SetReadDeadline(time.Now().Add(45 * time.Millisecond))
	n, _ := conn.Read(tmp)
	buf = append(buf, tmp[:n]...)
	if n > 0 && vless.NeedMoreTLS(buf) {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
		for vless.NeedMoreTLS(buf) {
			n, err := conn.Read(tmp)
			buf = append(buf, tmp[:n]...)
			if err != nil || n == 0 {
				break
			}
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	return buf
}

func (s *Server) vlessConnect(conn net.Conn, host string, port uint16) {
	if isLocalTarget(host) {
		remote, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 6*time.Second)
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer remote.Close()
		_ = conn.SetDeadline(time.Time{})
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		go func() { _, _ = copyPooled(remote, conn); _ = remote.Close() }()
		_, _ = copyPooled(conn, remote)
		return
	}

	_ = conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	// the client talks first (TLS / HTTP): grab it so it rides in the same packet as the VLESS header, and sniff the domain
	first := readFirstFlight(conn)
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	dst := host
	if dom, ok := router.DefaultFakeIP().Lookup(host); ok {
		dst = dom
	} else if net.ParseIP(host) != nil && len(first) > 0 {
		if dom := vless.SniffDomain(first); dom != "" {
			dst = dom
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	remote, err := s.vl.DialTCP(ctx, dst, port, first)
	cancel()
	if err != nil {
		return
	}
	defer remote.Close()
	go func() {
		_, _ = copyPooled(remote, conn)
		if cw, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, _ = copyPooled(conn, remote)
}

// ---------------------------------------------------------------- UDP ASSOCIATE

type udpFlow struct {
	ch   chan []byte
	pc   *vless.PacketConn
	addr []byte // SOCKS address block (ATYP+addr+port) of the destination, echoed in replies
}

const (
	maxUDPFlows = 128
	udpIdle     = 60 * time.Second
)

func (s *Server) vlessUDPAssociate(ctrl net.Conn) {
	pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer pconn.Close()
	port := pconn.LocalAddr().(*net.UDPAddr).Port
	rep := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	if _, err := ctrl.Write(rep); err != nil {
		return
	}
	_ = ctrl.SetDeadline(time.Time{})

	done := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(done); _ = pconn.Close() }) }
	// the association lives as long as the control TCP connection
	go func() {
		_, _ = io.Copy(io.Discard, ctrl)
		stop()
	}()

	var (
		mu     sync.Mutex
		flows  = map[string]*udpFlow{}
		client atomic.Pointer[net.UDPAddr] // read per reply packet without taking mu
	)
	closeFlow := func(key string, f *udpFlow) {
		mu.Lock()
		if flows[key] == f {
			delete(flows, key)
		}
		pc := f.pc
		mu.Unlock()
		if pc != nil {
			_ = pc.Close()
		}
	}
	defer func() {
		mu.Lock()
		for _, f := range flows {
			if f.pc != nil {
				_ = f.pc.Close()
			}
		}
		mu.Unlock()
	}()

	buf := make([]byte, 65535)
	for {
		n, from, err := pconn.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 10 || buf[2] != 0 { // RSV(2) FRAG(1): fragments are not supported
			continue
		}
		var host string
		var hl int // header length
		switch buf[3] {
		case 0x01:
			host, hl = net.IP(buf[4:8]).String(), 10
		case 0x04:
			if n < 22 {
				continue
			}
			host, hl = net.IP(buf[4:20]).String(), 22
		case 0x03:
			dl := int(buf[4])
			if n < 7+dl {
				continue
			}
			host, hl = string(buf[5:5+dl]), 7+dl
		default:
			continue
		}
		dport := binary.BigEndian.Uint16(buf[hl-2 : hl])
		// Drop QUIC (UDP/443) so browsers/apps fall back to TCP/HTTPS over VLESS instead of opening slow UDP streams.
		if dport == 443 || isLocalTarget(host) {
			continue
		}
		payload := append([]byte(nil), buf[hl:n]...) // buf is reused; the flow keeps payload
		if ua, ok := from.(*net.UDPAddr); ok {
			if cur := client.Load(); cur == nil || cur.Port != ua.Port || !cur.IP.Equal(ua.IP) {
				client.Store(ua)
			}
		}
		mu.Lock()
		key := host + ":" + strconv.Itoa(int(dport))
		f := flows[key]
		if f == nil {
			if len(flows) >= maxUDPFlows {
				mu.Unlock()
				continue
			}
			f = &udpFlow{ch: make(chan []byte, 64), addr: append([]byte(nil), buf[3:hl]...)}
			flows[key] = f
			mu.Unlock()
			// dial in the background so a slow flow never stalls the read loop
			go func(key, host string, dport uint16, first []byte, f *udpFlow) {
				ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				pc, err := s.vl.DialUDP(ctx, host, dport, first)
				cancel()
				if err != nil {
					closeFlow(key, f)
					return
				}
				mu.Lock()
				f.pc = pc
				mu.Unlock()
				select {
				case <-done:
					_ = pc.Close()
					return
				default:
				}
				// writer
				go func() {
					for {
						select {
						case p := <-f.ch:
							if pc.WritePacket(p) != nil {
								closeFlow(key, f)
								return
							}
						case <-done:
							return
						}
					}
				}()
				// idle watchdog
				go func() {
					t := time.NewTicker(10 * time.Second)
					defer t.Stop()
					for {
						select {
						case <-t.C:
							if time.Since(pc.LastActive()) > udpIdle {
								closeFlow(key, f)
								return
							}
						case <-done:
							return
						}
					}
				}()
				// reader: server -> client (one reusable output buffer per flow;
				// WriteTo copies synchronously)
				var out []byte
				for {
					p, err := pc.ReadPacket()
					if err != nil {
						closeFlow(key, f)
						return
					}
					dst := client.Load()
					if dst == nil {
						continue
					}
					out = append(out[:0], 0, 0, 0)
					out = append(out, f.addr...)
					out = append(out, p...)
					_, _ = pconn.WriteTo(out, dst)
				}
			}(key, host, dport, payload, f)
			continue
		}
		mu.Unlock()
		select {
		case f.ch <- payload:
		default: // queue full: UDP is lossy by nature
		}
	}
}
