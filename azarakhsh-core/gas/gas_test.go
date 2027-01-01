package gas

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func TestEncryptDecryptStreamHmacRoundTrip(t *testing.T) {
	secret := "st_test_secret_123"
	plain := []byte(`{"action":"relay","url":"https://example.com/"}`)

	pkt, err := EncryptStreamHmac(plain, secret)
	if err != nil {
		t.Fatalf("EncryptStreamHmac: %v", err)
	}
	if len(pkt) != 48+len(plain) {
		t.Fatalf("unexpected packet len: %d", len(pkt))
	}

	got, err := DecryptStreamHmac(pkt, secret)
	if err != nil {
		t.Fatalf("DecryptStreamHmac: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("mismatch: got %q want %q", got, plain)
	}

	// Tamper check
	pkt[48] ^= 0xFF
	if _, err := DecryptStreamHmac(pkt, secret); err == nil {
		t.Fatal("expected hmac mismatch on tampered packet")
	}
}

func TestGasSocks5MitmRelay(t *testing.T) {
	secret := "st_gas_secret_abc"
	mockGas := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet { // warm-up ping
			_, _ = w.Write([]byte("ok"))
			return
		}
		var outer gasOuterEnvelope
		if err := json.NewDecoder(r.Body).Decode(&outer); err != nil {
			t.Fatalf("decode outer: %v", err)
		}
		raw, err := base64.StdEncoding.DecodeString(outer.Data)
		if err != nil {
			t.Fatalf("b64: %v", err)
		}
		plain, err := DecryptStreamHmac(raw, secret)
		if err != nil {
			t.Fatalf("decrypt: %v", err)
		}
		if outer.Comp == "gzip" {
			plain, err = decompressGzip(plain)
			if err != nil {
				t.Fatalf("gunzip: %v", err)
			}
		}
		var req gasRequestEnvelope
		if err := json.Unmarshal(plain, &req); err != nil {
			t.Fatalf("unmarshal inner: %v", err)
		}
		if req.URL != "https://example.com/hello" {
			t.Fatalf("unexpected target URL: %s", req.URL)
		}

		respInner, _ := json.Marshal(gasResponseEnvelope{
			Status:  200,
			Headers: map[string]string{"Content-Type": "text/plain"},
			BodyB64: base64.StdEncoding.EncodeToString([]byte("hello-from-gas-go")),
		})
		encResp, _ := EncryptStreamHmac(respInner, secret)
		ok := true
		_ = json.NewEncoder(w).Encode(gasResponseEnvelope{
			Ok:   &ok,
			Enc:  true,
			Comp: "none",
			Data: base64.StdEncoding.EncodeToString(encResp),
		})
	}))
	defer mockGas.Close()

	caDER, keyPKCS8, err := GenerateEphemeralCA()
	if err != nil {
		t.Fatalf("GenerateEphemeralCA: %v", err)
	}
	ca, err := ParseCA(caDER, keyPKCS8)
	if err != nil {
		t.Fatalf("ParseCA: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	pool := NewRelayPool([]NodeConfig{{Name: "test", URL: mockGas.URL, Secret: secret}}, false)
	srv := NewSocksServer("127.0.0.1:0", pool, ca)
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	// Connect through SOCKS5 CONNECT example.com:443
	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[1] != 0x00 {
		t.Fatalf("socks greet failed: %v", err)
	}

	host := "example.com"
	req := make([]byte, 4+1+len(host)+2)
	req[0], req[1], req[2], req[3], req[4] = 0x05, 0x01, 0x00, 0x03, byte(len(host))
	copy(req[5:], host)
	binary.BigEndian.PutUint16(req[5+len(host):], 443)
	_, _ = conn.Write(req)

	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("socks connect failed: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: host,
		RootCAs:    roots,
		NextProtos: []string{"http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("tls handshake: %v", err)
	}

	_, _ = tlsConn.Write([]byte("GET /hello HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"))
	respRaw, err := io.ReadAll(tlsConn)
	if err != nil {
		t.Fatalf("read http response: %v", err)
	}
	if !bytes.Contains(respRaw, []byte("hello-from-gas-go")) {
		t.Fatalf("unexpected response: %s", string(respRaw))
	}
}


func TestCacheAndRequestCoalescing(t *testing.T) {
	var hits atomic.Int32
	secret := "st_cache_secret"
	mockGas := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet { // warm-up ping
			_, _ = w.Write([]byte("ok"))
			return
		}
		hits.Add(1)
		time.Sleep(40 * time.Millisecond)
		respInner, _ := json.Marshal(gasResponseEnvelope{
			Status:  200,
			Headers: map[string]string{"Content-Type": "application/javascript"},
			BodyB64: base64.StdEncoding.EncodeToString([]byte("console.log(1)")),
		})
		encResp, _ := EncryptStreamHmac(respInner, secret)
		ok := true
		_ = json.NewEncoder(w).Encode(gasResponseEnvelope{
			Ok:   &ok,
			Enc:  true,
			Comp: "none",
			Data: base64.StdEncoding.EncodeToString(encResp),
		})
	}))
	defer mockGas.Close()

	pool := NewRelayPool([]NodeConfig{{Name: "c", URL: mockGas.URL, Secret: secret}}, false)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, _, body, err := pool.Do(context.Background(), "https://cdn.example.com/app.js", http.MethodGet, nil, nil)
			if err != nil || st != 200 || string(body) != "console.log(1)" {
				t.Errorf("unexpected result: st=%d err=%v body=%q", st, err, body)
			}
		}()
	}
	wg.Wait()

	if got := hits.Load(); got != 1 {
		t.Fatalf("expected 1 upstream GAS hit due to coalescing, got %d", got)
	}

	// Second call should hit LRU cache with 0 additional upstream requests
	st, _, body, err := pool.Do(context.Background(), "https://cdn.example.com/app.js", http.MethodGet, nil, nil)
	if err != nil || st != 200 || string(body) != "console.log(1)" {
		t.Fatalf("cache hit failed: st=%d err=%v", st, err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected cache hit with 1 total upstream hit, got %d", got)
	}
	stats := pool.SnapshotStats()
	if stats.Coalesced != 3 || stats.CacheHits != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestCacheTTLAndCacheable(t *testing.T) {
	ttlCases := []struct {
		name    string
		status  int
		headers map[string]string
		url     string
		want    time.Duration
	}{
		{"json_not_cached", 200, nil, "https://x/data.json", 0},
		{"js_php_not_cached", 200, nil, "https://x/a.js.php", 0},
		{"js_host_not_cached", 200, nil, "https://api.js.example.com/v1/users", 0},
		{"js_query_cached", 200, nil, "https://x/a.js?v=1", 5 * time.Minute},
		{"css_cached", 200, nil, "https://x/app.CSS", 5 * time.Minute},
		{"no_store_not_cached", 200, map[string]string{"Cache-Control": "no-store"}, "https://x/a.js", 0},
		{"vary_star_not_cached", 200, map[string]string{"Vary": "*"}, "https://x/a.js", 0},
		{"non_200_not_cached", 404, nil, "https://x/a.js", 0},
	}
	for _, tc := range ttlCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cacheTTL(tc.status, tc.headers, tc.url); got != tc.want {
				t.Fatalf("cacheTTL(%s) = %v, want %v", tc.url, got, tc.want)
			}
		})
	}

	if !isCacheableRequest(http.MethodGet, nil, nil) {
		t.Fatal("GET without auth/cookie/body should be cacheable")
	}
	if isCacheableRequest(http.MethodPost, nil, nil) {
		t.Fatal("POST must not be cacheable")
	}
	if isCacheableRequest(http.MethodGet, map[string]string{"Authorization": "Bearer x"}, nil) {
		t.Fatal("GET with Authorization must not be cacheable")
	}
	if isCacheableRequest(http.MethodGet, map[string]string{"Cookie": "a=b"}, nil) {
		t.Fatal("GET with Cookie must not be cacheable")
	}
}

func TestGasSocks5RejectsUnsupportedPort(t *testing.T) {
	pool := NewRelayPool([]NodeConfig{{Name: "n", URL: "http://127.0.0.1:1", Secret: "s"}}, false)
	srv := NewSocksServer("127.0.0.1:0", pool, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[1] != 0x00 {
		t.Fatalf("greet failed: %v", err)
	}

	host := "xmpp.example.com"
	req := make([]byte, 4+1+len(host)+2)
	req[0], req[1], req[2], req[3], req[4] = 0x05, 0x01, 0x00, 0x03, byte(len(host))
	copy(req[5:], host)
	binary.BigEndian.PutUint16(req[5+len(host):], 5222)
	_, _ = conn.Write(req)

	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if rep[1] != 0x02 {
		t.Fatalf("expected SOCKS5 reply 0x02 (not allowed), got 0x%02x", rep[1])
	}
}

func TestGasSocks5HTTP2AndNoGoroutineLeak(t *testing.T) {
	secret := "st_gas_h2_secret"
	mockGas := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		respInner, _ := json.Marshal(gasResponseEnvelope{
			Status:  200,
			Headers: map[string]string{"Content-Type": "text/plain"},
			BodyB64: base64.StdEncoding.EncodeToString([]byte("ok-h2")),
		})
		encResp, _ := EncryptStreamHmac(respInner, secret)
		ok := true
		_ = json.NewEncoder(w).Encode(gasResponseEnvelope{
			Ok:   &ok,
			Enc:  true,
			Comp: "none",
			Data: base64.StdEncoding.EncodeToString(encResp),
		})
	}))
	defer mockGas.Close()

	caDER, keyPKCS8, err := GenerateEphemeralCA()
	if err != nil {
		t.Fatalf("GenerateEphemeralCA: %v", err)
	}
	ca, err := ParseCA(caDER, keyPKCS8)
	if err != nil {
		t.Fatalf("ParseCA: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	pool := NewRelayPool([]NodeConfig{{Name: "test", URL: mockGas.URL, Secret: secret}}, false)
	srv := NewSocksServer("127.0.0.1:0", pool, ca)
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	dialSocks := func(port uint16) net.Conn {
		conn, err := net.Dial("tcp", srv.Addr())
		if err != nil {
			t.Fatalf("dial socks: %v", err)
		}
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
		var greet [2]byte
		if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[1] != 0x00 {
			t.Fatalf("greet: %v", err)
		}
		host := "example.com"
		req := make([]byte, 4+1+len(host)+2)
		req[0], req[1], req[2], req[3], req[4] = 0x05, 0x01, 0x00, 0x03, byte(len(host))
		copy(req[5:], host)
		binary.BigEndian.PutUint16(req[5+len(host):], port)
		_, _ = conn.Write(req)
		var rep [10]byte
		if _, err := io.ReadFull(conn, rep[:]); err != nil || rep[1] != 0x00 {
			t.Fatalf("connect: %v rep=%d", err, rep[1])
		}
		return conn
	}

	// Verify HTTP/2 MITM path
	c := dialSocks(443)
	tlsConn := tls.Client(c, &tls.Config{
		ServerName: "example.com",
		RootCAs:    roots,
		NextProtos: []string{"h2"},
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("h2 handshake: %v", err)
	}
	if proto := tlsConn.ConnectionState().NegotiatedProtocol; proto != "h2" {
		t.Fatalf("expected h2 negotiated protocol, got %q", proto)
	}
	tr := &http2.Transport{}
	cc, err := tr.NewClientConn(tlsConn)
	if err != nil {
		t.Fatalf("NewClientConn: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/h2", nil)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("h2 RoundTrip: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	cc.Close()
	if string(body) != "ok-h2" {
		t.Fatalf("unexpected h2 body: %q", body)
	}

	// Warm up, then run 200 sequential HTTP/1.1 requests and check goroutine count returns to baseline.
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseline := runtime.NumGoroutine()

	for i := 0; i < 200; i++ {
		hc := dialSocks(80)
		_, _ = hc.Write([]byte("GET /ping HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"))
		_, _ = io.ReadAll(hc)
		_ = hc.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseline+4 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("goroutine leak: baseline=%d after=%d", baseline, runtime.NumGoroutine())
}

func TestHeaderMapAcceptsRepeatedHeaderArrays(t *testing.T) {
	var env gasResponseEnvelope
	raw := `{"status":200,"headers":{"Content-Type":"text/html","Set-Cookie":["a=1","b=2"]}}`
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("unmarshal with array header: %v", err)
	}
	if env.Headers["Content-Type"] != "text/html" || env.Headers["Set-Cookie"] != "a=1\nb=2" {
		t.Fatalf("unexpected headers: %#v", env.Headers)
	}
}

// Real Apps Script answers light:true requests with enc:false (plain base64 data). Before the fix the
// Go relay ignored data in that case and returned an empty 200, so every page in the in-app browser was blank.
func TestRelayPoolDecodesLightEncFalseResponse(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner := `{"ok":true,"status":200,"headers":{"Content-Type":"text/html","Set-Cookie":["a=1","b=2"]},"bodyEnc":"none","bodyB64":"` +
			base64.StdEncoding.EncodeToString([]byte("light-ok")) + `"}`
		ok := true
		_ = json.NewEncoder(w).Encode(gasResponseEnvelope{
			Ok:   &ok,
			Enc:  false,
			Comp: "none",
			Data: base64.StdEncoding.EncodeToString([]byte(inner)),
		})
	}))
	defer mock.Close()

	pool := NewRelayPool([]NodeConfig{{Name: "t", URL: mock.URL, Secret: "st_test_secret_123"}}, false)
	st, hdrs, body, err := pool.Do(context.Background(), "https://example.com/x", "POST", map[string]string{}, []byte("x"))
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if st != 200 || string(body) != "light-ok" {
		t.Fatalf("got status=%d body=%q", st, string(body))
	}
	if hdrs["Content-Type"] != "text/html" || hdrs["Set-Cookie"] != "a=1\nb=2" {
		t.Fatalf("unexpected headers: %#v", hdrs)
	}
}

func TestClassifyTelegramAndWS(t *testing.T) {
	for u, want := range map[string]bool{
		"https://venus.web.telegram.org/apiw1":       true,
		"https://venus-1.web.telegram.org/apiw1?x=1": true,
		"https://web.telegram.org/k/":                false,
		"https://example.com/api":                    false,
	} {
		if got := isTelegramWebRPC(u); got != want {
			t.Errorf("%s: got %v want %v", u, got, want)
		}
	}
	r, _ := http.NewRequest("GET", "http://x/", nil)
	r.Header.Set("Upgrade", "WebSocket")
	if !isWebSocketUpgrade(r) {
		t.Error("ws upgrade not detected")
	}
}


func gasMock(t *testing.T, secret string, h func(inner map[string]any) any) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("ok"))
			return
		}
		var outer gasOuterEnvelope
		_ = json.NewDecoder(r.Body).Decode(&outer)
		raw, _ := base64.StdEncoding.DecodeString(outer.Data)
		var plain []byte
		var err error
		if encStr, ok := outer.Enc.(string); ok && encStr == "mac" {
			if len(raw) < 48 {
				t.Errorf("mac packet too short: %d", len(raw))
				return
			}
			plain = raw[48:]
		} else {
			plain, err = DecryptStreamHmac(raw, secret)
			if err != nil {
				t.Errorf("decrypt: %v", err)
				return
			}
		}
		if outer.Comp == "gzip" {
			plain, _ = decompressGzip(plain)
		}
		var inner map[string]any
		_ = json.Unmarshal(plain, &inner)
		out, _ := json.Marshal(h(inner))
		_ = json.NewEncoder(w).Encode(gasResponseEnvelope{Enc: false, Comp: "none", Data: base64.StdEncoding.EncodeToString(out)})
	}))
}

func TestBatchingMergesConcurrentSmallGets(t *testing.T) {
	secret := "st_batch"
	var calls, batchCalls atomic.Int32
	srv := gasMock(t, secret, func(in map[string]any) any {
		calls.Add(1)
		if in["action"] == "batch" {
			batchCalls.Add(1)
			items := in["items"].([]any)
			outs := make([]gasResponseEnvelope, len(items))
			for i, it := range items {
				u := it.(map[string]any)["url"].(string)
				outs[i] = gasResponseEnvelope{Status: 200, BodyB64: base64.StdEncoding.EncodeToString([]byte("B:" + u))}
			}
			return map[string]any{"ok": true, "items": outs}
		}
		time.Sleep(150 * time.Millisecond) // the first request is slow, the rest pile up behind it
		return gasResponseEnvelope{Status: 200, BodyB64: base64.StdEncoding.EncodeToString([]byte("S:" + in["url"].(string)))}
	})
	defer srv.Close()
	pool := NewRelayPool([]NodeConfig{{Name: "n", URL: srv.URL, Secret: secret}}, false)
	defer pool.Close()

	var wg sync.WaitGroup
	got := make([]string, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i > 0 {
				time.Sleep(20 * time.Millisecond)
			}
			u := "https://example.com/a" + string(rune('0'+i)) + ".json"
			_, _, b, err := pool.Do(context.Background(), u, "GET", map[string]string{"Cookie": "x"}, nil)
			if err != nil {
				t.Errorf("req %d: %v", i, err)
				return
			}
			got[i] = string(b)
		}(i)
	}
	wg.Wait()
	for i, g := range got {
		u := "https://example.com/a" + string(rune('0'+i)) + ".json"
		if g != "S:"+u && g != "B:"+u {
			t.Fatalf("req %d got %q", i, g)
		}
	}
	if batchCalls.Load() == 0 || calls.Load() >= 6 {
		t.Fatalf("expected batching: calls=%d batchCalls=%d", calls.Load(), batchCalls.Load())
	}
}

func TestOldScriptWithoutBatchFallsBackAndDisablesBatching(t *testing.T) {
	secret := "st_oldscript"
	srv := gasMock(t, secret, func(in map[string]any) any {
		if in["action"] == "batch" {
			return map[string]any{"ok": false, "error": "missing_url"}
		}
		time.Sleep(80 * time.Millisecond)
		return gasResponseEnvelope{Status: 200, BodyB64: base64.StdEncoding.EncodeToString([]byte("single"))}
	})
	defer srv.Close()
	pool := NewRelayPool([]NodeConfig{{Name: "n", URL: srv.URL, Secret: secret}}, false)
	defer pool.Close()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			time.Sleep(time.Duration(i) * 15 * time.Millisecond)
			_, _, b, err := pool.Do(context.Background(), "https://example.com/x"+string(rune('0'+i))+".json", "GET", nil, nil)
			if err != nil || string(b) != "single" {
				t.Errorf("req %d: %v %q", i, err, b)
			}
		}(i)
	}
	wg.Wait()
	if time.Now().UnixNano() >= pool.batchOffUntil.Load() {
		t.Fatal("batching should be switched off after missing_url")
	}
}

func TestOrderPrefersFastNodeAndBenchesFailing(t *testing.T) {
	pool := NewRelayPool([]NodeConfig{{URL: "http://a"}, {URL: "http://b"}, {URL: "http://c"}}, false)
	defer pool.Close()
	pool.st[0].observe(3000)
	pool.st[1].observe(900)
	pool.st[2].observe(1500)
	if o := pool.order(); o[0] != 1 || o[2] != 0 {
		t.Fatalf("unexpected order %v", o)
	}
	pool.st[1].fail(true) // quota -> benched
	if o := pool.order(); o[len(o)-1] != 1 {
		t.Fatalf("benched node must be last: %v", o)
	}
}

func TestHedgeAnswersFromSecondNodeWhenFirstIsSlow(t *testing.T) {
	secret := "st_hedge"
	slow := gasMock(t, secret, func(in map[string]any) any {
		time.Sleep(6 * time.Second)
		return gasResponseEnvelope{Status: 200, BodyB64: base64.StdEncoding.EncodeToString([]byte("slow"))}
	})
	defer slow.Close()
	fast := gasMock(t, secret, func(in map[string]any) any {
		return gasResponseEnvelope{Status: 200, BodyB64: base64.StdEncoding.EncodeToString([]byte("fast"))}
	})
	defer fast.Close()
	pool := NewRelayPool([]NodeConfig{{URL: slow.URL, Secret: secret}, {URL: fast.URL, Secret: secret}}, false)
	defer pool.Close()
	pool.st[0].observe(500) // looks best, then stalls
	pool.st[1].observe(1500)
	t0 := time.Now()
	_, _, b, err := pool.Do(context.Background(), "https://example.com/p.json", "GET", nil, nil)
	if err != nil || string(b) != "fast" {
		t.Fatalf("got %q err=%v", b, err)
	}
	if d := time.Since(t0); d > 4*time.Second {
		t.Fatalf("hedge too slow: %v", d)
	}
	if pool.SnapshotStats().Hedges != 1 {
		t.Fatalf("hedges=%d", pool.SnapshotStats().Hedges)
	}
}

func TestFailoverToNextNodeAndTelegramRPCNeverHedged(t *testing.T) {
	secret := "st_fo"
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 500) }))
	defer bad.Close()
	good := gasMock(t, secret, func(in map[string]any) any {
		return gasResponseEnvelope{Status: 200, BodyB64: base64.StdEncoding.EncodeToString([]byte("ok"))}
	})
	defer good.Close()
	pool := NewRelayPool([]NodeConfig{{URL: bad.URL, Secret: secret}, {URL: good.URL, Secret: secret}}, false)
	defer pool.Close()
	pool.st[0].observe(100)
	st, _, b, err := pool.Do(context.Background(), "https://venus.web.telegram.org/apiw1", "POST", map[string]string{"Content-Type": "application/octet-stream"}, []byte{1, 2, 3})
	if err != nil || st != 200 || string(b) != "ok" {
		t.Fatalf("st=%d b=%q err=%v", st, b, err)
	}
	if pool.SnapshotStats().Hedges != 0 {
		t.Fatal("POST must not hedge")
	}
}

func TestClassifyTelegramIpFallbackAndGemini(t *testing.T) {
	for u, want := range map[string]bool{
		"http://149.154.167.51/api":            true,
		"http://91.108.56.130/api?foo=1":       true,
		"http://1.2.3.4/api":                   false,
		"https://venus.web.telegram.org/apiw1": true,
	} {
		if got := isTelegramWebRPC(u); got != want {
			t.Errorf("isTelegramWebRPC(%s) = %v, want %v", u, got, want)
		}
	}
	for u, want := range map[string]bool{
		"https://gemini.google.com/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate": true,
		"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent":       true,
		"https://www.youtube.com/youtubei/v1/player":                                                     true,
		"https://www.youtube.com/s/desktop/app.js":                                                       false,
	} {
		if got := isGeminiOrHeavyAPI(u, http.MethodPost); got != want {
			t.Errorf("isGeminiOrHeavyAPI(%s, POST) = %v, want %v", u, got, want)
		}
	}
}

func TestMacFastPathAndFallbackOnOldScript(t *testing.T) {
	secret := "st_mac_test"
	var seenMac, seenEnc atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var outer gasOuterEnvelope
		if err := json.NewDecoder(r.Body).Decode(&outer); err != nil {
			t.Errorf("decode outer: %v", err)
			return
		}
		if s, ok := outer.Enc.(string); ok && s == "mac" {
			seenMac.Add(1)
			okFalse := false
			_ = json.NewEncoder(w).Encode(gasResponseEnvelope{Ok: &okFalse, Error: "invalid_auth_or_encryption"})
			return
		}
		seenEnc.Add(1)
		raw, _ := base64.StdEncoding.DecodeString(outer.Data)
		plain, err := DecryptStreamHmac(raw, secret)
		if err != nil {
			t.Errorf("decrypt fallback: %v", err)
			return
		}
		var req gasRequestEnvelope
		if err := json.Unmarshal(plain, &req); err != nil {
			t.Errorf("unmarshal inner: %v", err)
			return
		}
		if !req.NoGz || req.GzBody || req.FollowRedirects {
			t.Errorf("unexpected tg flags: nogz=%v gzBody=%v follow=%v", req.NoGz, req.GzBody, req.FollowRedirects)
		}
		inner := `{"ok":true,"status":200,"bodyB64":"` + base64.StdEncoding.EncodeToString([]byte("tg-ok")) + `"}`
		ok := true
		_ = json.NewEncoder(w).Encode(gasResponseEnvelope{Ok: &ok, Enc: false, Comp: "none", Data: base64.StdEncoding.EncodeToString([]byte(inner))})
	}))
	defer srv.Close()

	pool := NewRelayPool([]NodeConfig{{Name: "tg", URL: srv.URL, Secret: secret}}, false)
	defer pool.Close()

	st, _, body, err := pool.Do(context.Background(), "https://venus.web.telegram.org/apiw1", http.MethodPost, map[string]string{"Content-Type": "application/octet-stream"}, []byte{1, 2, 3, 4})
	if err != nil || st != 200 || string(body) != "tg-ok" {
		t.Fatalf("first call failed: st=%d body=%q err=%v", st, body, err)
	}
	if seenMac.Load() != 1 || seenEnc.Load() != 1 {
		t.Fatalf("expected 1 mac + 1 fallback enc, got mac=%d enc=%d", seenMac.Load(), seenEnc.Load())
	}
	// Second call should remember mac is unsupported and go straight to enc:true
	st, _, body, err = pool.Do(context.Background(), "https://venus.web.telegram.org/apiw1", http.MethodPost, map[string]string{"Content-Type": "application/octet-stream"}, []byte{5, 6, 7, 8})
	if err != nil || st != 200 || string(body) != "tg-ok" {
		t.Fatalf("second call failed: st=%d body=%q err=%v", st, body, err)
	}
	if seenMac.Load() != 1 || seenEnc.Load() != 2 {
		t.Fatalf("expected mac disabled on 2nd call, got mac=%d enc=%d", seenMac.Load(), seenEnc.Load())
	}
}

func TestBoundedCertCache(t *testing.T) {
	caDER, keyPKCS8, err := GenerateEphemeralCA()
	if err != nil {
		t.Fatalf("GenerateEphemeralCA: %v", err)
	}
	ca, err := ParseCA(caDER, keyPKCS8)
	if err != nil {
		t.Fatalf("ParseCA: %v", err)
	}
	for i := 0; i < maxCachedCerts+5; i++ {
		host := "h" + string(rune('a'+(i%26))) + "-" + string(rune('0'+(i/26)%10)) + string(rune('0'+(i/260)%10)) + ".example.com"
		if _, err := ca.CertForHost(host); err != nil {
			t.Fatalf("CertForHost(%s): %v", host, err)
		}
	}
	ca.mu.Lock()
	n := len(ca.cache)
	ca.mu.Unlock()
	if n > maxCachedCerts {
		t.Fatalf("cert cache exceeded cap: %d > %d", n, maxCachedCerts)
	}
}
