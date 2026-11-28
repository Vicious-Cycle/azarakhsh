package socks

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"azarakhsh-core/carrier"
	"azarakhsh-core/proto"
	"azarakhsh-core/tgx"
	"azarakhsh-core/vless"
)

type Server struct {
	listenAddr string
	session    *carrier.SessionClient
	vl         *vless.Dialer // when set, the outbound is a VLESS server instead of the Azarakhsh session
	tgx        *tgx.Client   // when set, the outbound is the Cloudflare Worker TGX API
	tgxAll     bool          // tgx: tunnel every TCP stream, not only Telegram
	ln         net.Listener
}

func NewServer(listenAddr string, session *carrier.SessionClient) *Server {
	return &Server{listenAddr: listenAddr, session: session}
}

func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return err
	}
	s.ln = ln
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handleConn(conn)
		}
	}()
	return nil
}

func (s *Server) Close() {
	if s.ln != nil {
		_ = s.ln.Close()
	}
}

// tcpStreamQueue is how many downlink frames may wait for a slow app socket
// before the shared downlink goroutine has to wait for it.
const tcpStreamQueue = 64

// tcpStream writes downlink data to the app socket from its own goroutine, so
// one slow app never stalls the single downlink reader (and with it every other
// stream). A nil entry in q is the close marker: it travels through the queue so
// data that arrived before the FIN is still written.
type tcpStream struct {
	id       uint32
	conn     net.Conn
	sc       *carrier.SessionClient
	closed   sync.Once
	q        chan []byte
	done     chan struct{}
	doneOnce sync.Once
}

func newTCPStream(conn net.Conn, sc *carrier.SessionClient) *tcpStream {
	st := &tcpStream{
		conn: conn,
		sc:   sc,
		q:    make(chan []byte, tcpStreamQueue),
		done: make(chan struct{}),
	}
	go st.writeLoop()
	return st
}

func (st *tcpStream) closeConn() { st.closed.Do(func() { _ = st.conn.Close() }) }

// shutdown stops the writer goroutine (idempotent).
func (st *tcpStream) shutdown() { st.doneOnce.Do(func() { close(st.done) }) }

func (st *tcpStream) writeLoop() {
	defer st.shutdown()
	for {
		select {
		case <-st.done:
			return
		case data := <-st.q:
			if data == nil { // close marker
				st.closeConn()
				return
			}
			_ = st.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
			if _, err := st.conn.Write(data); err != nil {
				st.closeConn()
				return
			}
		}
	}
}

func (st *tcpStream) OnStreamData(_ uint32, data []byte) {
	if len(data) == 0 {
		return
	}
	select {
	case st.q <- data:
		return
	case <-st.done:
		return
	default:
	}
	// Queue full: wait like the old direct write did (bounded), then give up.
	t := time.NewTimer(15 * time.Second)
	defer t.Stop()
	select {
	case st.q <- data:
	case <-st.done:
	case <-t.C:
		st.closeConn()
		st.shutdown()
	}
}

func (st *tcpStream) OnStreamClose(_ uint32) {
	select {
	case st.q <- nil:
	default:
		// queue full: close right away rather than wait behind it
		st.closeConn()
		st.shutdown()
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 || (req[1] != 0x01 && !(s.vl != nil && req[1] == 0x03)) {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(conn, ln[:]); err != nil {
			return
		}
		dom := make([]byte, int(ln[0]))
		if _, err := io.ReadFull(conn, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		return
	}

	var pbuf [2]byte
	if _, err := io.ReadFull(conn, pbuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pbuf[:])
	if s.tgx != nil {
		s.tgxConnect(conn, host, port)
		return
	}
	if s.vl != nil {
		if req[1] == 0x03 {
			s.vlessUDPAssociate(conn)
		} else {
			s.vlessConnect(conn, host, port)
		}
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	// Direct bypass for .ir domains and private/loopback IPs
	if isDirectTarget(host) {
		remote, err := net.DialTimeout("tcp", target, 6*time.Second)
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
	st := newTCPStream(conn, s.session)
	defer st.shutdown()
	st.id = s.session.RegisterStream(st)
	var seq uint32 // last DATA seq sent; FIN carries seq+1
	defer func() {
		_ = s.session.SendFrame(&proto.Frame{Flags: proto.FlagFIN, StreamID: st.id, Seq: seq + 1})
		s.session.UnregisterStream(st.id)
	}()

	if err := s.session.SendFrame(&proto.Frame{
		Flags:    proto.FlagSYN,
		StreamID: st.id,
		Payload:  []byte(target),
	}); err != nil {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	buf := make([]byte, proto.MaxChunkSize)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			seq++
			payload := carrier.GetPayloadBuf(n) // recycled by the carrier after sending
			copy(payload, buf[:n])
			if sendErr := s.session.SendFrame(&proto.Frame{
				Flags:    proto.FlagDATA,
				StreamID: st.id,
				Seq:      seq,
				Payload:  payload,
			}); sendErr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func isDirectTarget(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if strings.HasSuffix(h, ".ir") || h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	return false
}
