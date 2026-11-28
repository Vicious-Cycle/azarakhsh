package wg

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Telemetry (v103). Everything here exists to answer one question from an
// exported log: HOW does the path (operator / DPI) hurt this tunnel, so the
// obfuscation can be improved against the real behaviour instead of guesses.
//
// Two line families go to stdout (the app routes them to the "WG" log tab):
//
//	azx-wg-stat k=v k=v ...   periodic counters (cumulative; the last line is the summary)
//	azx-wg-ev   <kind> k=v .. one-off events (first rx, handshake rtt / retry, rx stall,
//	                          rx resume, auth failures, send errors, roam, no rx ever)
//
// All methods are nil-safe so the bind works unchanged when telemetry is off.

const histBuckets = 7 // <100 <200 <400 <700 <1000 <1300 >=1300 bytes

func histBucket(n int) int {
	switch {
	case n < 100:
		return 0
	case n < 200:
		return 1
	case n < 400:
		return 2
	case n < 700:
		return 3
	case n < 1000:
		return 4
	case n < 1300:
		return 5
	}
	return 6
}

type telemetry struct {
	mode  string
	start time.Time

	txPkts, txWire, txPay, txJunk, txJunkWire, txInit, txKA, txErr  atomic.Uint64
	rxPkts, rxWire, rxPay, rxJunk, rxResp, rxKA, rxFail, rxFailWire atomic.Uint64
	roams, hsRetry, decoys                                          atomic.Uint64
	txH, rxH                                                        [histBuckets]atomic.Uint64

	lastInitNs, firstTxNs, firstRxNs, lastRxNs atomic.Int64
	respSinceInit                              atomic.Bool
}

func newTelemetry(mode string) *telemetry {
	return &telemetry{mode: mode, start: time.Now()}
}

func nowNs() int64 { return time.Now().UnixNano() }

func ev(kind, format string, args ...any) {
	log.Printf("azx-wg-ev %s %s", kind, fmt.Sprintf(format, args...))
}

// txWG records one WireGuard packet leaving (wire = bytes on the wire).
func (t *telemetry) txWG(wire int, p []byte) {
	if t == nil {
		return
	}
	now := nowNs()
	t.txPkts.Add(1)
	t.txWire.Add(uint64(wire))
	t.txPay.Add(uint64(len(p)))
	t.txH[histBucket(wire)].Add(1)
	t.firstTxNs.CompareAndSwap(0, now)
	switch wgMsgType(p) {
	case 1:
		t.txInit.Add(1)
		prev := t.lastInitNs.Swap(now)
		if prev != 0 && !t.respSinceInit.Load() {
			n := t.hsRetry.Add(1)
			ev("hs-retry", "n=%d since_prev=%dms", n, (now-prev)/1e6)
		}
		t.respSinceInit.Store(false)
	case 4:
		if len(p) == 32 {
			t.txKA.Add(1)
		}
	}
}

func (t *telemetry) txJunkFrame(wire int) {
	if t == nil {
		return
	}
	t.txJunk.Add(1)
	t.txJunkWire.Add(uint64(wire))
	t.txH[histBucket(wire)].Add(1)
}

func (t *telemetry) decoy(n int) {
	if t != nil {
		t.decoys.Add(uint64(n))
	}
}

func (t *telemetry) roam() {
	if t == nil {
		return
	}
	n := t.roams.Add(1)
	last := t.lastRxNs.Load()
	age := -1.0
	if last != 0 {
		age = float64(nowNs()-last) / 1e9
	}
	ev("roam", "n=%d rx_age=%.1fs", n, age)
}

func (t *telemetry) sendErr(err error) {
	if t == nil || err == nil {
		return
	}
	n := t.txErr.Add(1)
	if n <= 3 || n&(n-1) == 0 { // 1,2,3,4,8,16,... : never floods the log
		ev("send-err", "n=%d err=%q", n, err.Error())
	}
}

// rxOK records one authenticated WireGuard packet that arrived.
func (t *telemetry) rxOK(wire int, p []byte) {
	if t == nil {
		return
	}
	now := nowNs()
	t.rxPkts.Add(1)
	t.rxWire.Add(uint64(wire))
	t.rxPay.Add(uint64(len(p)))
	t.rxH[histBucket(wire)].Add(1)
	t.lastRxNs.Store(now)
	if t.firstRxNs.CompareAndSwap(0, now) {
		if ft := t.firstTxNs.Load(); ft != 0 {
			ev("first-rx", "after=%dms_from_first_tx", (now-ft)/1e6)
		}
	}
	switch wgMsgType(p) {
	case 2:
		if len(p) == 92 {
			t.rxResp.Add(1)
			t.respSinceInit.Store(true)
			if li := t.lastInitNs.Load(); li != 0 {
				ev("hs-resp", "rtt=%dms inits=%d retries=%d", (now-li)/1e6, t.txInit.Load(), t.hsRetry.Load())
			}
		}
	case 4:
		if len(p) == 32 {
			t.rxKA.Add(1)
		}
	}
}

func (t *telemetry) rxJunkFrame(wire int) {
	if t == nil {
		return
	}
	t.rxJunk.Add(1)
	t.rxH[histBucket(wire)].Add(1)
}

// rxBad: a datagram that failed authentication (wrong key / epoch / shim
// version, or a packet injected or corrupted on the path).
func (t *telemetry) rxBad(wire int) {
	if t == nil {
		return
	}
	t.rxFail.Add(1)
	t.rxFailWire.Add(uint64(wire))
}

func histString(h *[histBuckets]atomic.Uint64) string {
	parts := make([]string, histBuckets)
	for i := range h {
		parts[i] = strconv.FormatUint(h[i].Load(), 10)
	}
	return strings.Join(parts, "/")
}

// parseIpc pulls the totals out of a wireguard-go UAPI dump.
func parseIpc(s string) (rx, tx uint64, lastHS int64) {
	for _, ln := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(ln), "=")
		if !ok {
			continue
		}
		switch k {
		case "rx_bytes":
			n, _ := strconv.ParseUint(v, 10, 64)
			rx += n
		case "tx_bytes":
			n, _ := strconv.ParseUint(v, 10, 64)
			tx += n
		case "last_handshake_time_sec":
			n, _ := strconv.ParseInt(v, 10, 64)
			if n > lastHS {
				lastHS = n
			}
		}
	}
	return
}

func (t *telemetry) statLine(ipc string, final bool) string {
	now := time.Now()
	rxAge := -1.0
	if l := t.lastRxNs.Load(); l != 0 {
		rxAge = float64(now.UnixNano()-l) / 1e9
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "t=%d mode=%s", int(now.Sub(t.start).Seconds()), t.mode)
	fmt.Fprintf(&sb, " txp=%d txw=%d txpay=%d rxp=%d rxw=%d rxpay=%d",
		t.txPkts.Load(), t.txWire.Load(), t.txPay.Load(), t.rxPkts.Load(), t.rxWire.Load(), t.rxPay.Load())
	fmt.Fprintf(&sb, " jtx=%d jtxw=%d jrx=%d afail=%d afw=%d", t.txJunk.Load(), t.txJunkWire.Load(), t.rxJunk.Load(), t.rxFail.Load(), t.rxFailWire.Load())
	fmt.Fprintf(&sb, " hsi=%d hsr=%d hsretry=%d kati=%d karx=%d serr=%d roam=%d decoy=%d",
		t.txInit.Load(), t.rxResp.Load(), t.hsRetry.Load(), t.txKA.Load(), t.rxKA.Load(), t.txErr.Load(), t.roams.Load(), t.decoys.Load())
	fmt.Fprintf(&sb, " rxage=%.1f", rxAge)
	if ipc != "" {
		rx, tx, hs := parseIpc(ipc)
		age := int64(-1)
		if hs > 0 {
			age = now.Unix() - hs
		}
		fmt.Fprintf(&sb, " wgrx=%d wgtx=%d hsage=%d", rx, tx, age)
	}
	fmt.Fprintf(&sb, " txh=%s rxh=%s", histString(&t.txH), histString(&t.rxH))
	if final {
		sb.WriteString(" final=1")
	}
	return sb.String()
}

// runReporter prints a stat line every `every`, derives events from the
// counters and prints a last line when ctx ends (a killed process cannot, so
// every periodic line is cumulative and the last one stands in for it).
func (t *telemetry) runReporter(ctx context.Context, every time.Duration, ipcGet func() string) {
	if t == nil || every <= 0 {
		return
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	var prevRx, prevTxData, prevFail uint64
	stallTicks := 0
	stalled := false
	var stallStart time.Time
	noRxReported := false
	get := func() string {
		if ipcGet == nil {
			return ""
		}
		return ipcGet()
	}
	for {
		select {
		case <-ctx.Done():
			log.Printf("azx-wg-stat %s", t.statLine(get(), true))
			return
		case <-tick.C:
		}
		rx := t.rxPkts.Load()
		txData := t.txPkts.Load() - t.txKA.Load() - t.txInit.Load()
		fail := t.rxFail.Load()
		dRx, dTx, dFail := rx-prevRx, txData-prevTxData, fail-prevFail
		prevRx, prevTxData, prevFail = rx, txData, fail

		if dFail > 0 {
			ev("authfail", "n=%d total=%d wire_total=%dB (wrong key/clock/shim version, or packets injected/corrupted on the path)",
				dFail, fail, t.rxFailWire.Load())
		}
		if rx == 0 && !noRxReported && time.Since(t.start) >= 15*time.Second {
			noRxReported = true
			ev("no-rx-ever", "t=%ds inits=%d txp=%d afail=%d serr=%d", int(time.Since(t.start).Seconds()), t.txInit.Load(), t.txPkts.Load(), fail, t.txErr.Load())
		}
		// Stall = we keep sending real traffic (keepalives/handshakes excluded) and nothing comes back.
		if rx > 0 && dRx == 0 && dTx >= 5 {
			stallTicks++
			if stallTicks >= 2 && !stalled {
				stalled = true
				stallStart = time.Now().Add(-time.Duration(stallTicks) * every)
				ev("rx-stall", "after=%ds rx_total=%dB tx_total=%dB last_rx_ago=%.1fs txh=%s",
					int(stallStart.Sub(t.start).Seconds()), t.rxWire.Load(), t.txWire.Load(),
					float64(nowNs()-t.lastRxNs.Load())/1e9, histString(&t.txH))
			}
		} else if dRx > 0 {
			if stalled {
				ev("rx-resume", "stalled_for=%.1fs", time.Since(stallStart).Seconds())
			}
			stalled = false
			stallTicks = 0
		}
		log.Printf("azx-wg-stat %s", t.statLine(get(), false))
	}
}
