package wg

import (
	"bytes"
	"context"
	"log"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func captureLog(t *testing.T) *lockedBuf {
	t.Helper()
	lb := &lockedBuf{}
	old := log.Writer()
	log.SetOutput(lb)
	t.Cleanup(func() { log.SetOutput(old) })
	return lb
}

func TestTelemetryNilSafe(t *testing.T) {
	var tm *telemetry
	tm.txWG(100, wgPacket(4, 32))
	tm.rxOK(100, wgPacket(4, 32))
	tm.rxBad(10)
	tm.rxJunkFrame(10)
	tm.txJunkFrame(10)
	tm.sendErr(nil)
	tm.roam()
	tm.decoy(2)
}

func TestTelemetryHandshakeRetryAndResp(t *testing.T) {
	lb := captureLog(t)
	tm := newTelemetry("frame")
	tm.txWG(300, wgPacket(1, 148)) // init
	tm.txWG(310, wgPacket(1, 148)) // no response in between -> retry
	tm.rxOK(250, wgPacket(2, 92))  // response
	tm.txWG(200, wgPacket(4, 32))  // keepalive
	tm.txWG(900, wgPacket(4, 800)) // data
	tm.rxBad(77)
	if tm.txInit.Load() != 2 || tm.hsRetry.Load() != 1 || tm.rxResp.Load() != 1 || tm.txKA.Load() != 1 || tm.rxFail.Load() != 1 {
		t.Fatalf("counters wrong: %s", tm.statLine("", false))
	}
	out := lb.String()
	for _, want := range []string{"azx-wg-ev hs-retry n=1", "azx-wg-ev first-rx", "azx-wg-ev hs-resp rtt="} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	line := tm.statLine("rx_bytes=500\ntx_bytes=700\nlast_handshake_time_sec=1\n", false)
	for _, want := range []string{"mode=frame", "hsi=2", "hsr=1", "hsretry=1", "afail=1", "afw=77", "wgrx=500", "wgtx=700", "txh=", "rxh="} {
		if !strings.Contains(line, want) {
			t.Fatalf("stat line lacks %q: %s", want, line)
		}
	}
}

func TestParseIpc(t *testing.T) {
	rx, tx, hs := parseIpc("public_key=aa\nrx_bytes=10\ntx_bytes=20\nlast_handshake_time_sec=99\npublic_key=bb\nrx_bytes=1\ntx_bytes=2\nlast_handshake_time_sec=100\n")
	if rx != 11 || tx != 22 || hs != 100 {
		t.Fatalf("got %d %d %d", rx, tx, hs)
	}
}

func TestHistBucket(t *testing.T) {
	for n, want := range map[int]int{0: 0, 99: 0, 100: 1, 399: 2, 400: 3, 999: 4, 1299: 5, 1300: 6, 1400: 6} {
		if got := histBucket(n); got != want {
			t.Fatalf("histBucket(%d)=%d want %d", n, got, want)
		}
	}
}

func TestReporterStallAndResume(t *testing.T) {
	lb := captureLog(t)
	tm := newTelemetry("decoy")
	tm.rxOK(500, wgPacket(4, 400)) // we did receive once
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { tm.runReporter(ctx, 20*time.Millisecond, nil); close(done) }()
	// keep sending real data, receive nothing -> stall
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		for i := 0; i < 6; i++ {
			tm.txWG(600, wgPacket(4, 500))
		}
		time.Sleep(10 * time.Millisecond)
		if strings.Contains(lb.String(), "azx-wg-ev rx-stall") {
			break
		}
	}
	if !strings.Contains(lb.String(), "azx-wg-ev rx-stall") {
		t.Fatalf("no stall event:\n%s", lb.String())
	}
	tm.rxOK(500, wgPacket(4, 400))
	time.Sleep(60 * time.Millisecond)
	cancel()
	<-done
	out := lb.String()
	if !strings.Contains(out, "azx-wg-ev rx-resume") {
		t.Fatalf("no resume event:\n%s", out)
	}
	if !strings.Contains(out, "final=1") {
		t.Fatalf("no final summary line:\n%s", out)
	}
}

func TestReporterIdleIsNotAStall(t *testing.T) {
	lb := captureLog(t)
	tm := newTelemetry("frame")
	tm.rxOK(500, wgPacket(4, 400))
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	tm.runReporter(ctx, 20*time.Millisecond, nil)
	if strings.Contains(lb.String(), "rx-stall") {
		t.Fatalf("idle tunnel reported as stalled:\n%s", lb.String())
	}
}
