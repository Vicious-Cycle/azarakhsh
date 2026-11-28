package socks

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"azarakhsh-core/vless"
)

// minimal plain-TCP VLESS server: records the destination of the first connection, then echoes.
func fakeVless(t *testing.T) (addr string, dest chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	dest = make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var h [22]byte // ver+uuid+addons(0)+cmd+port+atyp
				if _, err := io.ReadFull(c, h[:]); err != nil {
					return
				}
				// h: [0]=ver [1:17]=uuid [17]=addons len [18]=cmd [19:21]=port [21]=atyp
				cmd, port, at := h[18], binary.BigEndian.Uint16(h[19:21]), h[21]
				var host string
				switch at {
				case 1:
					a := make([]byte, 4)
					io.ReadFull(c, a)
					host = net.IP(a).String()
				case 2:
					var l [1]byte
					io.ReadFull(c, l[:])
					b := make([]byte, l[0])
					io.ReadFull(c, b)
					host = string(b)
				}
				_ = port
				dest <- host
				c.Write([]byte{0, 0})
				if cmd == 1 {
					io.Copy(c, c)
					return
				}
				for {
					var l [2]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					b := make([]byte, binary.BigEndian.Uint16(l[:]))
					io.ReadFull(c, b)
					c.Write(append(l[:], b...))
				}
			}(c)
		}
	}()
	return ln.Addr().String(), dest
}

func startSocks(t *testing.T, vlAddr string) string {
	h, p, _ := net.SplitHostPort(vlAddr)
	l, err := vless.ParseLink("vless://11111111-2222-4333-8444-555555555555@" + h + ":" + p + "?encryption=none&type=tcp")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewVlessServer("127.0.0.1:0", &vless.Dialer{Link: l})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleConn(c)
		}
	}()
	t.Cleanup(srv.Close)
	return ln.Addr().String()
}

func socksHello(t *testing.T, c net.Conn) {
	c.Write([]byte{5, 1, 0})
	r := make([]byte, 2)
	if _, err := io.ReadFull(c, r); err != nil || r[1] != 0 {
		t.Fatalf("greet: %v %v", err, r)
	}
}

func TestSocksConnectSniffsHTTPHost(t *testing.T) {
	vl, dest := fakeVless(t)
	sa := startSocks(t, vl)
	c, err := net.Dial("tcp", sa)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	socksHello(t, c)
	// CONNECT 93.184.216.34:80 (public IP -> goes through the tunnel)
	c.Write([]byte{5, 1, 0, 1, 93, 184, 216, 34, 0, 80})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0 {
		t.Fatalf("connect reply: %v %v", err, rep)
	}
	c.Write([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"))
	select {
	case d := <-dest:
		if d != "example.org" {
			t.Fatalf("tunnel destination = %q, want sniffed example.org", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no connection reached the VLESS server")
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	req, err := http.ReadRequest(bufio.NewReader(c)) // the echo returns our own request
	if err != nil || req.Host != "example.org" {
		t.Fatalf("echo: %v %v", err, req)
	}
}

func TestSocksUDPAssociate(t *testing.T) {
	vl, dest := fakeVless(t)
	sa := startSocks(t, vl)
	c, err := net.Dial("tcp", sa)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	socksHello(t, c)
	c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0 {
		t.Fatalf("assoc reply: %v %v", err, rep)
	}
	relay := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(binary.BigEndian.Uint16(rep[8:10]))}
	u, _ := net.DialUDP("udp", nil, relay)
	defer u.Close()
	pkt := append([]byte{0, 0, 0, 1, 8, 8, 8, 8, 0, 53}, []byte("dnsq")...)
	u.Write(pkt)
	select {
	case d := <-dest:
		if d != "8.8.8.8" {
			t.Fatalf("udp dest %q", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("udp flow never reached server")
	}
	buf := make([]byte, 100)
	_ = u.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := u.Read(buf)
	if err != nil || n != 14 || string(buf[10:n]) != "dnsq" || buf[3] != 1 || buf[4] != 8 {
		t.Fatalf("udp reply n=%d err=%v % x", n, err, buf[:n])
	}
	_ = context.Background
}
