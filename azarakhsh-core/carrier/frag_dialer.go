package carrier

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// fragConn splits the very first TLS ClientHello write into small random chunks
// with tiny pauses to bypass stateless SNI DPI inspection.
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

var (
	androidCAsOnce sync.Once
	androidCAPool  *x509.CertPool
)

// getAndroidRootCAs loads system CA certs from Android directories when built with GOOS=linux.
func getAndroidRootCAs() *x509.CertPool {
	androidCAsOnce.Do(func() {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		loaded := 0
		for _, dir := range []string{"/system/etc/security/cacerts", "/apex/com.android.conscrypt/cacerts"} {
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, entry := range entries {
				if entry.IsDir() {
					continue
				}
				data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
				if err != nil || len(data) == 0 {
					continue
				}
				if pool.AppendCertsFromPEM(data) {
					loaded++
					continue
				}
				if cert, perr := x509.ParseCertificate(data); perr == nil {
					pool.AddCert(cert)
					loaded++
				}
			}
		}
		if loaded > 0 {
			androidCAPool = pool
		} else {
			androidCAPool = pool
		}
	})
	return androidCAPool
}

func dialUTLSChrome(ctx context.Context, raw net.Conn, serverName string, alpn []string) (*utls.UConn, error) {
	ucfg := &utls.Config{
		ServerName: serverName,
		NextProtos: alpn,
		MinVersion: utls.VersionTLS12,
		RootCAs:    getAndroidRootCAs(),
	}
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	var uc *utls.UConn
	if err != nil {
		uc = utls.UClient(raw, ucfg, utls.HelloChrome_Auto)
	} else {
		for _, ext := range spec.Extensions {
			if a, ok := ext.(*utls.ALPNExtension); ok {
				a.AlpnProtocols = alpn
			}
		}
		uc = utls.UClient(raw, ucfg, utls.HelloCustom)
		if applyErr := uc.ApplyPreset(&spec); applyErr != nil {
			uc = utls.UClient(raw, ucfg, utls.HelloChrome_Auto)
		}
	}
	if err := uc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return uc, nil
}

// utlsRoundTripper multiplexes HTTPS requests over HTTP/2 using a Chrome uTLS
// fingerprint when the server negotiates h2, and falls back to HTTP/1.1 cleanly.
type utlsRoundTripper struct {
	dialTCP func(ctx context.Context, network, addr string) (net.Conn, string, error)
	h1      *http.Transport
	h2      *http2.Transport

	mu     sync.Mutex
	h2Pool map[string]*http2.ClientConn
}

func (rt *utlsRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return rt.h1.RoundTrip(req)
	}
	addr := req.URL.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}

	rt.mu.Lock()
	cc := rt.h2Pool[addr]
	if cc != nil && !cc.CanTakeNewRequest() {
		delete(rt.h2Pool, addr)
		cc = nil
	}
	rt.mu.Unlock()

	if cc != nil {
		return cc.RoundTrip(req)
	}

	ctx, cancel := context.WithTimeout(req.Context(), 10*time.Second)
	raw, serverName, err := rt.dialTCP(ctx, "tcp", addr)
	if err != nil {
		cancel()
		return nil, err
	}
	uc, err := dialUTLSChrome(ctx, raw, serverName, []string{"h2", "http/1.1"})
	cancel()
	if err != nil {
		return nil, err
	}

	if uc.ConnectionState().NegotiatedProtocol == "h2" {
		newCC, herr := rt.h2.NewClientConn(uc)
		if herr == nil {
			rt.mu.Lock()
			rt.h2Pool[addr] = newCC
			rt.mu.Unlock()
			return newCC.RoundTrip(req)
		}
	}

	// Fallback to HTTP/1.1 on a single-use transport wrapper over this already-handshaked UConn.
	tr1 := &http.Transport{
		DisableCompression:    true,
		ResponseHeaderTimeout: rt.h1.ResponseHeaderTimeout,
		DialTLSContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return uc, nil
		},
	}
	return tr1.RoundTrip(req)
}

// androidSafeResolver prevents Go on Android (where /etc/resolv.conf is missing)
// from falling back to [::1]:53 and failing with "connection refused".
var androidSafeResolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Timeout: 2 * time.Second}
		if conn, err := d.DialContext(ctx, "udp4", "8.8.8.8:53"); err == nil {
			return conn, nil
		}
		return d.DialContext(ctx, "udp4", "1.1.1.1:53")
	},
}

// Emergency Google Anycast IPs used if both CleanIP is unset AND public DNS (8.8.8.8 / 1.1.1.1)
// are blocked during an internet blackout. TLS still verifies script.google.com's real cert.
var emergencyGoogleIPs = []string{
	"142.250.185.174",
	"172.217.16.174",
	"142.250.74.142",
	"216.58.212.174",
}

func init() {
	if _, err := os.Stat("/etc/resolv.conf"); err != nil {
		net.DefaultResolver = androidSafeResolver
	}
}

// NewStealthHTTPClient builds an HTTP client that optionally pins a Clean IP,
// sets a custom SNI, mimics a Chrome TLS fingerprint via uTLS with HTTP/2 multiplexing,
// and optionally fragments the TLS ClientHello.
func NewStealthHTTPClient(cleanIP, sni string, tlsFragment bool, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 20 * time.Second,
		Resolver:  net.DefaultResolver,
	}
	dialTCP := func(ctx context.Context, network, addr string) (net.Conn, string, error) {
		origHost, port, err := net.SplitHostPort(addr)
		if err != nil {
			origHost = addr
			port = "443"
		}
		target := addr
		if cleanIP != "" {
			if port == "" {
				port = "443"
			}
			target = net.JoinHostPort(cleanIP, port)
		}
		conn, err := dialer.DialContext(ctx, network, target)
		if err != nil && cleanIP == "" {
			lh := strings.ToLower(origHost)
			if lh == "script.google.com" || strings.HasSuffix(lh, ".googleusercontent.com") {
				for _, gip := range emergencyGoogleIPs {
					if c2, e2 := dialer.DialContext(ctx, network, net.JoinHostPort(gip, port)); e2 == nil {
						conn = c2
						err = nil
						break
					}
				}
			}
		}
		if err != nil {
			return nil, "", err
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		serverName := sni
		if serverName == "" {
			serverName = origHost
		}
		if tlsFragment {
			return &fragConn{Conn: conn}, serverName, nil
		}
		return conn, serverName, nil
	}
	h1 := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: getAndroidRootCAs()},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		DisableCompression:    true,
		ReadBufferSize:        64 << 10,
		WriteBufferSize:       64 << 10,
		ResponseHeaderTimeout: timeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, _, err := dialTCP(ctx, network, addr)
			return conn, err
		},
	}
	h2 := &http2.Transport{
		DisableCompression: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			raw, serverName, err := dialTCP(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return dialUTLSChrome(ctx, raw, serverName, []string{"h2", "http/1.1"})
		},
	}
	return &http.Client{
		Transport: &utlsRoundTripper{
			dialTCP: dialTCP,
			h1:      h1,
			h2:      h2,
			h2Pool:  make(map[string]*http2.ClientConn),
		},
	}
}
