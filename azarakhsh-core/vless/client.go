package vless

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"go.arpabet.com/obfs/xrayreality"
)

const (
	cmdTCP = 1
	cmdUDP = 2
)

// Dialer opens VLESS streams to one server described by Link.
type Dialer struct {
	Link *Link
	// CleanAddr ("ip" or "ip:port") replaces the server address that is actually dialed; SNI / Host stay as in the link.
	CleanAddr        string
	BackupCleanAddrs []string
	// Fragment splits the TLS ClientHello into small pieces (anti-DPI).
	Fragment    bool
	// Prewarm keeps a small pool of ready WS/HTTPUpgrade connections for 0ms stream startup.
	Prewarm     bool
	DialTimeout time.Duration

	dialer net.Dialer
	once   sync.Once

	grpcMu sync.Mutex
	h2cc   *http2.ClientConn
	h2Raw  net.Conn

	warmMu sync.Mutex
	warmCh chan warmConn

	autoFrag atomic.Bool

	dnsMu  sync.RWMutex
	dnsIP  string
	dnsExp time.Time
}

type warmConn struct {
	conn net.Conn
	at   time.Time
}

func (d *Dialer) init() {
	d.once.Do(func() {
		if d.DialTimeout <= 0 {
			d.DialTimeout = 10 * time.Second
		}
		d.dialer = net.Dialer{Timeout: d.DialTimeout, KeepAlive: 20 * time.Second}
		if d.Prewarm && (d.Link.Network == "ws" || d.Link.Network == "httpupgrade") {
			d.warmCh = make(chan warmConn, 3)
		}
	})
}

func (d *Dialer) popWarm() net.Conn {
	if d.warmCh == nil {
		return nil
	}
	for {
		select {
		case wc := <-d.warmCh:
			if time.Since(wc.at) <= 25*time.Second {
				return wc.conn
			}
			_ = wc.conn.Close()
		default:
			return nil
		}
	}
}

func (d *Dialer) refillWarm() {
	if d.warmCh == nil {
		return
	}
	d.warmMu.Lock()
	defer d.warmMu.Unlock()
	for len(d.warmCh) < cap(d.warmCh) {
		ctx, cancel := context.WithTimeout(context.Background(), d.DialTimeout)
		c, err := d.dialTransportDirect(ctx)
		cancel()
		if err != nil {
			return
		}
		select {
		case d.warmCh <- warmConn{conn: c, at: time.Now()}:
		default:
			_ = c.Close()
			return
		}
	}
}

func (d *Dialer) dialGRPCShared(ctx context.Context) (net.Conn, error) {
	d.grpcMu.Lock()
	defer d.grpcMu.Unlock()
	l := d.Link
	if d.h2cc != nil && d.h2cc.CanTakeNewRequest() {
		if c, err := openGRPCStream(d.h2Raw, d.h2cc, true, l.httpHost(), l.ServiceName, l.GrpcMode); err == nil {
			return c, nil
		}
	}
	if d.h2cc != nil {
		_ = d.h2cc.Close()
		d.h2cc = nil
	}
	if d.h2Raw != nil {
		_ = d.h2Raw.Close()
		d.h2Raw = nil
	}
	raw, err := d.dialBaseConn(ctx)
	if err != nil {
		return nil, err
	}
	tr := &http2.Transport{AllowHTTP: true}
	h2cc, err := tr.NewClientConn(raw)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("grpc http2: %w", err)
	}
	d.h2cc = h2cc
	d.h2Raw = raw
	return openGRPCStream(raw, h2cc, true, l.httpHost(), l.ServiceName, l.GrpcMode)
}

func (d *Dialer) resolveCachedHost(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	now := time.Now()
	d.dnsMu.RLock()
	if d.dnsIP != "" && now.Before(d.dnsExp) {
		ip := d.dnsIP
		d.dnsMu.RUnlock()
		return ip
	}
	d.dnsMu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	addrs, err := net.DefaultResolver.LookupHost(ctx, host)
	cancel()
	if err == nil && len(addrs) > 0 {
		d.dnsMu.Lock()
		d.dnsIP = addrs[0]
		d.dnsExp = now.Add(60 * time.Second)
		d.dnsMu.Unlock()
		return addrs[0]
	}
	return host
}

func (d *Dialer) formatAddr(override string) string {
	l := d.Link
	if override == "" {
		return net.JoinHostPort(d.resolveCachedHost(l.Host), strconv.Itoa(l.Port))
	}
	if h, p, err := net.SplitHostPort(override); err == nil && h != "" && p != "" {
		return net.JoinHostPort(d.resolveCachedHost(h), p)
	}
	return net.JoinHostPort(d.resolveCachedHost(override), strconv.Itoa(l.Port))
}

func (d *Dialer) serverAddr() string {
	return d.formatAddr(d.CleanAddr)
}

// uTLSClient builds a uTLS client connection mimicking the requested browser, with the ALPN
// extension rewritten to alpn. Falls back to a plain preset if the spec cannot be edited.
func (d *Dialer) uTLSClient(under net.Conn, cfg *utls.Config, alpn []string, fp string) (*utls.UConn, error) {
	id := selectFingerprint(fp)
	spec, err := utls.UTLSIdToSpec(id)
	if err != nil {
		return utls.UClient(under, cfg, id), nil
	}
	for _, ext := range spec.Extensions {
		if a, ok := ext.(*utls.ALPNExtension); ok && len(alpn) > 0 {
			a.AlpnProtocols = alpn
		}
	}
	uc := utls.UClient(under, cfg, utls.HelloCustom)
	if err := uc.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	return uc, nil
}

func selectFingerprint(fp string) utls.ClientHelloID {
	switch fp {
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "android":
		return utls.HelloChrome_Auto
	case "edge":
		return utls.HelloEdge_Auto
	case "random", "randomized":
		return utls.HelloRandomized
	default:
		return utls.HelloChrome_Auto
	}
}

// transport returns a ready byte stream to the server (TCP -> TLS/REALITY -> ws/httpupgrade/grpc), before any VLESS bytes.
func (d *Dialer) transport(ctx context.Context) (net.Conn, error) {
	conn, _, err := d.transportWithEarly(ctx, nil)
	return conn, err
}

func (d *Dialer) transportWithEarly(ctx context.Context, early []byte) (net.Conn, bool, error) {
	d.init()
	if d.Link.Network == "grpc" {
		c, err := d.dialGRPCShared(ctx)
		if err != nil && d.Link.Security == "tls" && !d.Fragment && !d.autoFrag.Load() {
			d.autoFrag.Store(true)
			c, err = d.dialGRPCShared(ctx)
		}
		return c, false, err
	}
	if c := d.popWarm(); c != nil {
		go d.refillWarm()
		return c, false, nil
	}
	if d.warmCh != nil {
		go d.refillWarm()
	}
	c, consumed, err := d.dialTransportDirectEarly(ctx, early)
	if err != nil && d.Link.Security == "tls" && !d.Fragment && !d.autoFrag.Load() {
		d.autoFrag.Store(true)
		c, consumed, err = d.dialTransportDirectEarly(ctx, early)
	}
	return c, consumed, err
}

func (d *Dialer) dialTransportDirect(ctx context.Context) (net.Conn, error) {
	c, _, err := d.dialTransportDirectEarly(ctx, nil)
	return c, err
}

func (d *Dialer) dialTransportDirectEarly(ctx context.Context, early []byte) (net.Conn, bool, error) {
	c, err := d.dialBaseConn(ctx)
	if err != nil {
		return nil, false, err
	}
	l := d.Link
	switch l.Network {
	case "ws":
		wc, consumed, err := dialWSEarly(c, l.httpHost(), l.Path, early)
		if err != nil {
			_ = c.Close()
			return nil, false, err
		}
		return wc, consumed, nil
	case "httpupgrade":
		hc, err := dialHTTPUpgrade(c, l.httpHost(), l.Path)
		if err != nil {
			_ = c.Close()
			return nil, false, err
		}
		return hc, false, nil
	case "grpc":
		gc, err := dialGRPC(c, l.httpHost(), l.ServiceName, l.GrpcMode)
		if err != nil {
			_ = c.Close()
			return nil, false, err
		}
		return gc, false, nil
	case "xhttp":
		xc, err := dialXHTTP(c, d.dialBaseConn, l.httpHost(), l.Path)
		if err != nil {
			_ = c.Close()
			return nil, false, err
		}
		return xc, false, nil
	}
	return c, false, nil
}

func (d *Dialer) dialTCPHedged(ctx context.Context) (net.Conn, error) {
	primary := d.serverAddr()
	if len(d.BackupCleanAddrs) == 0 {
		return d.dialer.DialContext(ctx, "tcp", primary)
	}
	backup := d.formatAddr(d.BackupCleanAddrs[0])
	type res struct {
		c   net.Conn
		err error
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan res, 2)
	go func() {
		c, err := d.dialer.DialContext(rctx, "tcp", primary)
		ch <- res{c, err}
	}()
	startedBackup := false
	timer := time.NewTimer(350 * time.Millisecond)
	defer timer.Stop()

	var firstErr error
	select {
	case r := <-ch:
		if r.err == nil {
			return r.c, nil
		}
		firstErr = r.err
		startedBackup = true
		go func() {
			c, err := d.dialer.DialContext(rctx, "tcp", backup)
			ch <- res{c, err}
		}()
	case <-timer.C:
		startedBackup = true
		go func() {
			c, err := d.dialer.DialContext(rctx, "tcp", backup)
			ch <- res{c, err}
		}()
	case <-rctx.Done():
		return nil, rctx.Err()
	}

	if startedBackup {
		for i := 0; i < 2; i++ {
			select {
			case r := <-ch:
				if r.err == nil {
					return r.c, nil
				}
				if firstErr == nil {
					firstErr = r.err
				}
			case <-rctx.Done():
				return nil, rctx.Err()
			}
		}
	}
	return nil, firstErr
}

func (d *Dialer) dialBaseConn(ctx context.Context) (net.Conn, error) {
	d.init()
	l := d.Link
	raw, err := d.dialTCPHedged(ctx)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	conn := raw

	switch l.Security {
	case "tls":
		var under net.Conn = raw
		if d.Fragment || d.autoFrag.Load() {
			under = &fragConn{Conn: raw}
		}
		alpn := l.ALPN
		if l.Network == "ws" || l.Network == "httpupgrade" {
			alpn = []string{"http/1.1"} // we speak HTTP/1.1 upgrade only
		} else if l.Network == "grpc" {
			alpn = []string{"h2"}
		}
		ucfg := &utls.Config{
			ServerName:                     l.serverName(),
			InsecureSkipVerify:             l.Insecure,
			NextProtos:                     alpn,
			MinVersion:                     utls.VersionTLS12,
			EncryptedClientHelloConfigList: l.ECHConfig,
		}
		// Browser-like ClientHello (uTLS) instead of Go's recognisable crypto/tls one;
		// the ALPN list is forced to what we really speak (http/1.1 for ws, h2 for grpc).
		tconn, err := d.uTLSClient(under, ucfg, alpn, l.Fingerprint)
		if err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("tls: %w", err)
		}
		hctx, cancel := context.WithTimeout(ctx, d.DialTimeout)
		err = tconn.HandshakeContext(hctx)
		cancel()
		if err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("tls: %w", err)
		}
		conn = tconn

	case "reality":
		// REALITY already mimics a whitelisted SNI; fragmenting it adds latency and risks handshake timeouts on mobile networks.
		rconn, err := xrayreality.Client(raw, xrayreality.ClientConfig{
			PublicKey:        l.PublicKey,
			ShortID:          l.ShortID,
			ServerName:       l.serverName(),
			Fingerprint:      selectFingerprint(l.Fingerprint),
			HandshakeTimeout: d.DialTimeout,
		})
		if err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("reality: %w", err)
		}
		conn = rconn
	}

	return conn, nil
}

// requestHeader builds the VLESS request header (with optional xtls-rprx-vision addons for TCP).
func (d *Dialer) requestHeader(cmd byte, host string, port uint16) ([]byte, error) {
	useVision := cmd == cmdTCP && d.Link.Flow == "xtls-rprx-vision"
	h := make([]byte, 0, 1+16+1+20+1+2+1+1+len(host))
	h = append(h, 0)
	h = append(h, d.Link.UUID[:]...)
	if useVision {
		// Protobuf Addons { string Flow = 1; } -> tag 0x0A, len 0x10, "xtls-rprx-vision"
		const flowStr = "xtls-rprx-vision"
		h = append(h, byte(2+len(flowStr)), 0x0A, byte(len(flowStr)))
		h = append(h, flowStr...)
	} else {
		h = append(h, 0)
	}
	h = append(h, cmd)
	h = binary.BigEndian.AppendUint16(h, port)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			h = append(h, 1)
			h = append(h, v4...)
		} else {
			h = append(h, 3)
			h = append(h, ip.To16()...)
		}
		return h, nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, errors.New("bad destination host")
	}
	h = append(h, 2, byte(len(host)))
	h = append(h, host...)
	return h, nil
}

// respConn strips the 2+N byte VLESS response header before the first payload byte.
type respConn struct {
	net.Conn
	got bool
}

func (c *respConn) readHeader() error {
	var h [2]byte
	if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
		return err
	}
	if h[0] != 0 {
		return fmt.Errorf("vless: bad response version %d", h[0])
	}
	if h[1] > 0 {
		if _, err := io.CopyN(io.Discard, c.Conn, int64(h[1])); err != nil {
			return err
		}
	}
	c.got = true
	return nil
}

func (c *respConn) Read(p []byte) (int, error) {
	if !c.got {
		if err := c.readHeader(); err != nil {
			return 0, err
		}
	}
	return c.Conn.Read(p)
}

// DialTCP opens a TCP stream to host:port through the server. first (optional) is sent together with the header.
func (d *Dialer) DialTCP(ctx context.Context, host string, port uint16, first []byte) (net.Conn, error) {
	hdr, err := d.requestHeader(cmdTCP, host, port)
	if err != nil {
		return nil, err
	}
	useVision := d.Link.Flow == "xtls-rprx-vision"
	var early []byte
	if !useVision && d.Link.Network == "ws" && parseEarlyDataLimit(d.Link.Path) > 0 {
		early = make([]byte, len(hdr)+len(first))
		copy(early, hdr)
		copy(early[len(hdr):], first)
	}
	c, consumed, err := d.transportWithEarly(ctx, early)
	if err != nil {
		return nil, err
	}
	if consumed {
		return &respConn{Conn: c}, nil
	}
	if useVision {
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Write(hdr); err != nil {
			_ = c.Close()
			return nil, err
		}
		_ = c.SetWriteDeadline(time.Time{})
		vc := newVisionConn(c, d.Link.UUID)
		if len(first) > 0 {
			if _, err := vc.Write(first); err != nil {
				_ = c.Close()
				return nil, err
			}
		}
		return vc, nil
	}

	if len(first) > 0 {
		hdr = append(hdr, first...)
	}
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(hdr); err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetWriteDeadline(time.Time{})
	return &respConn{Conn: c}, nil
}

// PacketConn carries UDP datagrams over one VLESS (cmd=2) stream: every datagram is [len16][payload].
type PacketConn struct {
	conn net.Conn
	got  bool
	wmu  sync.Mutex
	last atomic.Int64
}

// DialUDP opens a UDP flow to host:port. first is the first datagram (sent with the header).
func (d *Dialer) DialUDP(ctx context.Context, host string, port uint16, first []byte) (*PacketConn, error) {
	hdr, err := d.requestHeader(cmdUDP, host, port)
	if err != nil {
		return nil, err
	}
	c, err := d.transport(ctx)
	if err != nil {
		return nil, err
	}
	if len(first) > 0xFFFF {
		first = first[:0xFFFF]
	}
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(first)))
	hdr = append(hdr, first...)
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(hdr); err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetWriteDeadline(time.Time{})
	pc := &PacketConn{conn: c}
	pc.last.Store(time.Now().UnixNano())
	return pc, nil
}

var udpBufPool = sync.Pool{New: func() any { b := make([]byte, 2+0xFFFF); return &b }}

func (p *PacketConn) WritePacket(b []byte) error {
	if len(b) > 0xFFFF {
		return errors.New("udp datagram too large")
	}
	// pooled: Conn.Write is synchronous, the buffer is free again as soon as it returns
	bp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bp)
	buf := (*bp)[:2+len(b)]
	binary.BigEndian.PutUint16(buf, uint16(len(b)))
	copy(buf[2:], b)
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := p.conn.Write(buf)
	p.last.Store(time.Now().UnixNano())
	return err
}

// ReadPacket blocks until one datagram arrives.
// ReadPacketInto reads one UDP datagram into dst (reusing dst if large enough) to avoid per-packet allocations.
func (p *PacketConn) ReadPacketInto(dst []byte) ([]byte, error) {
	if !p.got {
		rc := &respConn{Conn: p.conn}
		if err := rc.readHeader(); err != nil {
			return nil, err
		}
		p.got = true
	}
	var l [2]byte
	if _, err := io.ReadFull(p.conn, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	var buf []byte
	if cap(dst) >= n {
		buf = dst[:n]
	} else {
		buf = make([]byte, n)
	}
	if _, err := io.ReadFull(p.conn, buf); err != nil {
		return nil, err
	}
	p.last.Store(time.Now().UnixNano())
	return buf, nil
}

func (p *PacketConn) ReadPacket() ([]byte, error) {
	if !p.got {
		rc := &respConn{Conn: p.conn}
		if err := rc.readHeader(); err != nil {
			return nil, err
		}
		p.got = true
	}
	var l [2]byte
	if _, err := io.ReadFull(p.conn, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	buf := make([]byte, n)
	if _, err := io.ReadFull(p.conn, buf); err != nil {
		return nil, err
	}
	p.last.Store(time.Now().UnixNano())
	return buf, nil
}

func (p *PacketConn) LastActive() time.Time { return time.Unix(0, p.last.Load()) }
func (p *PacketConn) Close() error          { return p.conn.Close() }

// --------------------------------------------------------------------------------------------

// fragConn splits the first TLS ClientHello write into small random pieces with tiny pauses.
type fragConn struct {
	net.Conn
	done atomic.Bool
}

func (c *fragConn) Write(p []byte) (int, error) {
	if c.done.Load() || len(p) <= 24 {
		return c.Conn.Write(p)
	}
	c.done.Store(true)
	written := 0
	for written < len(p) {
		var b [1]byte
		_, _ = rand.Read(b[:])
		chunk := 24 + int(b[0]%24)
		if written+chunk > len(p) {
			chunk = len(p) - written
		}
		n, err := c.Conn.Write(p[written : written+chunk])
		written += n
		if err != nil {
			return written, err
		}
		if written < len(p) {
			time.Sleep(time.Duration(1+int(b[0]%3)) * time.Millisecond)
		}
	}
	return written, nil
}
