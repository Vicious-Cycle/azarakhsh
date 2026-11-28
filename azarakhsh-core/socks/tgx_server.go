package socks

import (
	"context"
	"net"
	"strconv"
	"time"

	"azarakhsh-core/tgx"
)

// NewTgxServer returns a SOCKS5 server (CONNECT only) whose Telegram traffic
// (and, with all=true, every TCP stream) is tunnelled through the Cloudflare
// Worker's /__tgx/ API. Everything else is connected directly.
func NewTgxServer(listenAddr string, c *tgx.Client, all bool) *Server {
	return &Server{listenAddr: listenAddr, tgx: c, tgxAll: all}
}

var (
	socksOK   = []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	socksFail = []byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
)

func (s *Server) tgxConnect(conn net.Conn, host string, port uint16) {
	_ = conn.SetDeadline(time.Time{})
	if !s.tgx.ShouldTunnel(host, int(port), s.tgxAll) {
		remote, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 6*time.Second)
		if err != nil {
			_, _ = conn.Write(socksFail)
			return
		}
		defer remote.Close()
		if _, err := conn.Write(socksOK); err != nil {
			return
		}
		pipe(conn, remote)
		return
	}

	// Reply first, then grab the app's first bytes so they ride in the open call
	// (Telegram's obfuscated2 init, a TLS ClientHello, an HTTP request ...).
	if _, err := conn.Write(socksOK); err != nil {
		return
	}
	first := readFirstFlight(conn)
	generic := !tgx.IsTelegramHost(host)
	opened, _ := s.tgx.Bridge(context.Background(), host, int(port), first, conn, generic)
	if opened || !generic {
		return
	}
	// The Worker refused or could not reach a non-Telegram host: connect directly.
	remote, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 6*time.Second)
	if err != nil {
		return
	}
	defer remote.Close()
	if len(first) > 0 {
		if _, err := remote.Write(first); err != nil {
			return
		}
	}
	pipe(conn, remote)
}

// pipe copies both ways until either side ends.
func pipe(a, b net.Conn) {
	go func() { _, _ = copyPooled(b, a); _ = b.Close() }()
	_, _ = copyPooled(a, b)
}
