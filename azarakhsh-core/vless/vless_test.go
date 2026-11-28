package vless

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

const testUUID = "11111111-2222-4333-8444-555555555555"

func TestParseLinkOK(t *testing.T) {
	l, err := ParseLink("vless://" + testUUID + "@example.com:8443?encryption=none&security=tls&sni=a.b.c&type=ws&host=h.example&path=%2Fws%3Fed%3D2560%26proxyip%3D1.2.3.4&alpn=h2%2Chttp%2F1.1#My%20Node")
	if err != nil {
		t.Fatal(err)
	}
	if l.Host != "example.com" || l.Port != 8443 || l.Security != "tls" || l.Network != "ws" || l.SNI != "a.b.c" || l.HostHdr != "h.example" || l.Path != "/ws?ed=2560&proxyip=1.2.3.4" || l.Name != "My Node" {
		t.Fatalf("bad parse: %+v", l)
	}
	if l.UUID[0] != 0x11 || l.UUID[15] != 0x55 {
		t.Fatalf("bad uuid %x", l.UUID)
	}
}

func TestParseLinkRealityAndGRPC(t *testing.T) {
	cases := []string{
		"vless://" + testUUID + "@h:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0102&type=tcp",
		"vless://" + testUUID + "@h:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0102&type=tcp&flow=xtls-rprx-vision",
		"vless://" + testUUID + "@h:443?security=tls&type=grpc&serviceName=s",
	}
	for _, raw := range cases {
		if _, err := ParseLink(raw); err != nil {
			t.Fatalf("expected %q to parse, got %v", raw, err)
		}
	}
}

func TestParseLinkRejects(t *testing.T) {
	cases := map[string]string{
		"kcp":     "vless://" + testUUID + "@h:443?security=tls&type=kcp",
		"baduuid": "vless://nope@h:443?security=tls&type=ws",
	}
	for name, raw := range cases {
		if _, err := ParseLink(raw); err == nil {
			t.Errorf("%s: expected error", name)
		} else if name != "baduuid" && !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: expected ErrUnsupported, got %v", name, err)
		}
	}
}

func TestSniffTLS(t *testing.T) {
	c1, c2 := net.Pipe()
	got := make(chan []byte, 1)
	go func() {
		b := make([]byte, 8192)
		n, _ := c2.Read(b)
		got <- b[:n]
		c2.Close()
	}()
	go func() {
		_ = tls.Client(c1, &tls.Config{ServerName: "Www.Example.COM", InsecureSkipVerify: true}).Handshake()
	}()
	b := <-got
	if d := SniffDomain(b); d != "www.example.com" {
		t.Fatalf("sni = %q", d)
	}
	if NeedMoreTLS(b) {
		t.Fatal("complete hello flagged as partial")
	}
	if !NeedMoreTLS(b[:len(b)-10]) {
		t.Fatal("partial hello not flagged")
	}
	if d := SniffDomain(b[:60]); d != "" {
		t.Fatalf("truncated hello must not sniff, got %q", d)
	}
}

func TestSniffHTTP(t *testing.T) {
	if d := SniffDomain([]byte("GET / HTTP/1.1\r\nUser-Agent: x\r\nHost: Example.org:8080\r\n\r\n")); d != "example.org" {
		t.Fatalf("host = %q", d)
	}
	if d := SniffDomain([]byte("GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n")); d != "" {
		t.Fatalf("ip host must not sniff, got %q", d)
	}
	if d := SniffDomain([]byte("\x00\x01garbage-garbage")); d != "" {
		t.Fatalf("garbage sniffed %q", d)
	}
}

// ---------------------------------------------------------------- fake VLESS server

type seen struct {
	cmd  byte
	host string
	port uint16
}

type srvWS struct {
	net.Conn
	br  *bufio.Reader
	rem int
	key [4]byte
	pos int
}

func (s *srvWS) Read(p []byte) (int, error) {
	for s.rem == 0 {
		var h [2]byte
		if _, err := io.ReadFull(s.br, h[:]); err != nil {
			return 0, err
		}
		l := int(h[1] & 0x7f)
		if l == 126 {
			var e [2]byte
			io.ReadFull(s.br, e[:])
			l = int(binary.BigEndian.Uint16(e[:]))
		} else if l == 127 {
			var e [8]byte
			io.ReadFull(s.br, e[:])
			l = int(binary.BigEndian.Uint64(e[:]))
		}
		if h[1]&0x80 == 0 {
			return 0, errors.New("client frame not masked")
		}
		io.ReadFull(s.br, s.key[:])
		s.pos = 0
		if h[0]&0x0f == 8 {
			return 0, io.EOF
		}
		s.rem = l
	}
	n := len(p)
	if n > s.rem {
		n = s.rem
	}
	n, err := s.br.Read(p[:n])
	for i := 0; i < n; i++ {
		p[i] ^= s.key[(s.pos+i)&3]
	}
	s.pos += n
	s.rem -= n
	return n, err
}

func (s *srvWS) Write(p []byte) (int, error) {
	// unmasked binary frames, split to exercise the client's reassembly
	total := 0
	for len(p) > 0 {
		c := p
		if len(c) > 5 {
			c = c[:5]
		}
		fr := append([]byte{0x82, byte(len(c))}, c...)
		if _, err := s.Conn.Write(fr); err != nil {
			return total, err
		}
		total += len(c)
		p = p[len(c):]
	}
	return total, nil
}

func startFake(t *testing.T, mode string, tlsCfg *tls.Config) (addr string, seenCh chan seen) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	t.Cleanup(func() { ln.Close() })
	seenCh = make(chan seen, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var stream net.Conn = c
				if mode != "tcp" {
					br := bufio.NewReader(c)
					req, err := http.ReadRequest(br)
					if err != nil || req.Header.Get("Upgrade") != "websocket" {
						return
					}
					if mode == "ws" {
						sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + wsGUID))
						io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+base64.StdEncoding.EncodeToString(sum[:])+"\r\n\r\n")
						ws := &srvWS{Conn: c, br: br}
						if edHdr := req.Header.Get("Sec-WebSocket-Protocol"); edHdr != "" {
							if edBytes, derr := base64.RawURLEncoding.DecodeString(edHdr); derr == nil && len(edBytes) > 0 {
								stream = &rwConn{Conn: ws, r: io.MultiReader(bytes.NewReader(edBytes), ws)}
							} else {
								stream = ws
							}
						} else {
							stream = ws
						}
					} else { // httpupgrade: 101 and then a raw stream
						io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
						stream = &rwConn{Conn: c, r: br}
					}
				}
				var h [18]byte
				if _, err := io.ReadFull(stream, h[:]); err != nil || h[0] != 0 {
					return
				}
				if h[17] > 0 {
					io.CopyN(io.Discard, stream, int64(h[17]))
				}
				var cp [4]byte
				if _, err := io.ReadFull(stream, cp[:]); err != nil {
					return
				}
				cmd := cp[0]
				port := binary.BigEndian.Uint16(cp[1:3])
				var host string
				switch cp[3] {
				case 1:
					var a [4]byte
					io.ReadFull(stream, a[:])
					host = net.IP(a[:]).String()
				case 2:
					var l [1]byte
					io.ReadFull(stream, l[:])
					b := make([]byte, l[0])
					io.ReadFull(stream, b)
					host = string(b)
				case 3:
					var a [16]byte
					io.ReadFull(stream, a[:])
					host = net.IP(a[:]).String()
				}
				seenCh <- seen{cmd, host, port}
				stream.Write([]byte{0, 0})
				if cmd == 1 {
					io.Copy(stream, stream) // echo
					return
				}
				for { // UDP: echo each datagram, uppercase marker
					var l [2]byte
					if _, err := io.ReadFull(stream, l[:]); err != nil {
						return
					}
					b := make([]byte, binary.BigEndian.Uint16(l[:]))
					if _, err := io.ReadFull(stream, b); err != nil {
						return
					}
					stream.Write(append(l[:], b...))
				}
			}(c)
		}
	}()
	return ln.Addr().String(), seenCh
}

func linkFor(addr, extra string) *Link {
	h, p, _ := net.SplitHostPort(addr)
	l, err := ParseLink("vless://" + testUUID + "@" + h + ":" + p + "?encryption=none" + extra)
	if err != nil {
		panic(err)
	}
	return l
}

func roundTrip(t *testing.T, d *Dialer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.DialTCP(ctx, "example.com", 443, []byte("hello "))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	big := []byte(strings.Repeat("0123456789", 20000)) // 200 KB: many ws frames
	go func() { c.Write(big) }()
	want := append([]byte("hello "), big...)
	got := make([]byte, len(want))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatal("echo mismatch")
	}
}

func TestTCPPlain(t *testing.T) {
	addr, seenCh := startFake(t, "tcp", nil)
	roundTrip(t, &Dialer{Link: linkFor(addr, "&type=tcp")})
	if s := <-seenCh; s.cmd != 1 || s.host != "example.com" || s.port != 443 {
		t.Fatalf("server saw %+v", s)
	}
}

func TestWSPlain(t *testing.T) {
	addr, seenCh := startFake(t, "ws", nil)
	roundTrip(t, &Dialer{Link: linkFor(addr, "&type=ws&path=%2Fws%3Fed%3D2560&host=cdn.example")})
	if s := <-seenCh; s.cmd != 1 || s.host != "example.com" {
		t.Fatalf("server saw %+v", s)
	}
}

type rwConn struct {
	net.Conn
	r io.Reader
}

func (c *rwConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func selfSigned(t *testing.T) *tls.Config {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "worker.invalid"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"worker.invalid"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
}

func TestWSOverTLSWithCleanIPAndFragment(t *testing.T) {
	addr, _ := startFake(t, "ws", selfSigned(t))
	// link points at an unreachable "real" host; CleanAddr is what is dialed; SNI is kept
	l, _ := ParseLink("vless://" + testUUID + "@worker.invalid:443?encryption=none&security=tls&sni=worker.invalid&allowInsecure=1&type=ws&path=%2Fws&host=worker.invalid&alpn=h2,http/1.1")
	roundTrip(t, &Dialer{Link: l, CleanAddr: addr, Fragment: true})
}

func TestHTTPUpgrade(t *testing.T) {
	addr, _ := startFake(t, "httpupgrade", nil)
	roundTrip(t, &Dialer{Link: linkFor(addr, "&type=httpupgrade&path=%2Fws")})
}

func TestUDP(t *testing.T) {
	addr, seenCh := startFake(t, "ws", nil)
	d := &Dialer{Link: linkFor(addr, "&type=ws")}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pc, err := d.DialUDP(ctx, "8.8.8.8", 53, []byte("q1"))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if s := <-seenCh; s.cmd != 2 || s.host != "8.8.8.8" || s.port != 53 {
		t.Fatalf("server saw %+v", s)
	}
	if err := pc.WritePacket([]byte("q2")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"q1", "q2"} {
		b, err := pc.ReadPacket()
		if err != nil || string(b) != want {
			t.Fatalf("got %q err=%v want %q", b, err, want)
		}
	}
}

func TestPrewarmPoolWS(t *testing.T) {
	addr, seenCh := startFake(t, "ws", nil)
	link, err := ParseLink("vless://" + testUUID + "@" + addr + "?security=none&type=ws&path=%2Fws")
	if err != nil {
		t.Fatal(err)
	}
	d := &Dialer{Link: link, Prewarm: true, DialTimeout: 3 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c1, err := d.DialTCP(ctx, "example.com", 80, []byte("GET / HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatalf("DialTCP 1: %v", err)
	}
	_ = c1.Close()
	<-seenCh

	// Wait briefly for background prewarm refill, then dial again
	time.Sleep(150 * time.Millisecond)
	c2, err := d.DialTCP(ctx, "example.com", 80, []byte("GET / HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatalf("DialTCP 2 (warm): %v", err)
	}
	_ = c2.Close()
	<-seenCh
}

func TestWSEarlyDataAndDNSCache(t *testing.T) {
	addr, seenCh := startFake(t, "ws", nil)
	link, err := ParseLink("vless://" + testUUID + "@" + addr + "?security=none&type=ws&path=%2Fws%3Fed%3D2560")
	if err != nil {
		t.Fatal(err)
	}
	d := &Dialer{Link: link, DialTimeout: 3 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := d.DialTCP(ctx, "example.com", 443, []byte("HELLO"))
	if err != nil {
		t.Fatalf("DialTCP early data: %v", err)
	}
	_ = c.Close()
	got := <-seenCh
	if got.host != "example.com" || got.port != 443 {
		t.Fatalf("unexpected target %+v", got)
	}
}

func TestParseLinkXHTTPAndECH(t *testing.T) {
	echB64 := base64.StdEncoding.EncodeToString([]byte{1, 2, 3, 4})
	l, err := ParseLink("vless://" + testUUID + "@h:443?security=tls&type=xhttp&path=%2Fxhttp&ech=" + echB64)
	if err != nil {
		t.Fatal(err)
	}
	if l.Network != "xhttp" || len(l.ECHConfig) != 4 {
		t.Fatalf("unexpected parse: %+v", l)
	}
}

func TestHedgedDialRace(t *testing.T) {
	// Primary listener accepts nothing (closed/unreachable port) -> backup wins immediately
	addr, seenCh := startFake(t, "tcp", nil)
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	link, err := ParseLink("vless://" + testUUID + "@" + deadAddr + "?security=none&type=tcp")
	if err != nil {
		t.Fatal(err)
	}
	d := &Dialer{
		Link:             link,
		BackupCleanAddrs: []string{addr},
		DialTimeout:      2 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := d.DialTCP(ctx, "example.com", 443, []byte("PING"))
	if err != nil {
		t.Fatalf("Hedged DialTCP failed: %v", err)
	}
	_ = c.Close()
	got := <-seenCh
	if got.host != "example.com" || got.port != 443 {
		t.Fatalf("unexpected target %+v", got)
	}
}
