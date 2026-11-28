package wg

import (
	"context"
	"strings"
	"time"
)

// Handshake / stall watchdog (v105).
//
// Field logs (IR-TCI cellular) show a bimodal path: a handshake is either
// answered within ~150 ms of the FIRST init or never at all, and retrying on
// the SAME UDP 5-tuple every 5 s (wireguard-go's own timer) never helps (60 s,
// 12 identical inits, 0 bytes back). The same server answers instantly from a
// fresh source port a moment later. Established flows also die silently
// (server stops answering, our rekey init gets no reply) and a new source port
// brings them back.
//
// So the watchdog, whenever the handshake does not complete quickly or an
// established flow goes one-way:
//   - opens a fresh UDP source port (Rebind),
//   - re-creates the peer so a NEW handshake initiation leaves immediately
//     (wireguard-go would wait for its 5 s timer),
//   - alternates decoys on/off between attempts (the init that works through
//     the filter is not known in advance).
//
// This file only needs the standard library, so the decision logic is unit
// tested without the WireGuard module.

const (
	wdTick        = 1000 * time.Millisecond
	wdStallWindow = 10 * time.Second // rx silent this long ...
	wdStallMinTx  = 3000             // ... while we pushed at least this many bytes (keepalives/inits excluded by size)
	wdStallGap    = 15 * time.Second // min distance between two stall kicks
	wdLateEvery   = 8 * time.Second  // cadence after the fast schedule is used up

	// Smart speed-degradation detection: triggers soft UDP rebind when throughput
	// collapses after a healthy baseline or when heavy TX gets near-zero RX.
	wdSpeedWindow  = 12 * time.Second
	wdHeavyWindow  = 20 * time.Second
	wdSpeedMinPeak = 16 * 1024 // 16 KB/s prior healthy RX baseline
	wdSpeedLowBps  = 2 * 1024  // < 2 KB/s while TX active = degraded
	wdSpeedGoodBps = 8 * 1024  // >= 8 KB/s = recovered
	wdSpeedMinTx   = 6 * 1024  // >= 6 KB TX in 12s window
	wdSpeedGap     = 20 * time.Second
	wdHeavyTxBytes = 100 * 1024 // 100 KB TX in 20s with < 2 KB RX
	wdHeavyRxFloor = 2 * 1024
)

// Delay from the start of a connect attempt to each next kick. A healthy
// handshake answers in 130-700 ms, so the first kick at 1.5 s rarely cuts a
// live one.
var wdSchedule = []time.Duration{
	1500 * time.Millisecond,
	3500 * time.Millisecond,
	6000 * time.Millisecond,
	9500 * time.Millisecond,
	14000 * time.Millisecond,
	20000 * time.Millisecond,
}

// wdSample is one reading of the WireGuard device counters (UAPI dump).
type wdSample struct {
	at      time.Time
	rxBytes uint64
	txBytes uint64
	lastHS  int64 // unix seconds of the last completed handshake, 0 = none
}

type wdDecision struct {
	Kick    bool
	Reason  string // "no-handshake" | "rx-stall"
	Attempt int    // kicks since the last success
	Plain   bool   // send the next init WITHOUT decoys
	Restore bool   // handshake just completed after kicks: put the configured obfuscation back
	Kicks   int    // with Restore: how many kicks it took
}

type watchdog struct {
	origObfs  bool // decoys configured
	canToggle bool // false in frame mode (decoys do not exist there)

	attemptStart   time.Time
	kicksInStep    int // kicks in the current connect attempt (indexes wdSchedule)
	attempt        int // kicks since the last success (drives the decoy toggle)
	lastKick       time.Time
	established    bool
	softPending    bool   // true after a rebind-only kick (peer not recreated; lastHS stays non-zero)
	softKickRx     uint64 // rxBytes when soft kick fired
	softKickLastHS int64  // lastHS when soft kick fired
	peakRxBps      float64
	hist           []wdSample
}

func newWatchdog(start time.Time, origObfs, canToggle bool) *watchdog {
	return &watchdog{origObfs: origObfs, canToggle: canToggle, attemptStart: start}
}

func (w *watchdog) plainFor(attempt int) bool {
	if !w.canToggle {
		return false
	}
	if !w.origObfs {
		return true
	}
	return attempt%2 == 1 // odd attempts: no decoys, even: decoys again
}

func (w *watchdog) nextOffset() time.Duration {
	if w.kicksInStep < len(wdSchedule) {
		return wdSchedule[w.kicksInStep]
	}
	return wdSchedule[len(wdSchedule)-1] + time.Duration(w.kicksInStep-len(wdSchedule)+1)*wdLateEvery
}

func (w *watchdog) kick(s wdSample, reason string) wdDecision {
	w.attempt++
	w.kicksInStep++
	w.lastKick = s.at
	w.established = false
	w.hist = w.hist[:0] // counters restart on recreate, or baseline resets on soft rebind
	isSoft := (reason == "rx-stall" || reason == "low-speed") && w.attempt == 1
	w.softPending = isSoft
	if isSoft {
		w.softKickRx = s.rxBytes
		w.softKickLastHS = s.lastHS
	} else {
		w.softKickRx = 0
		w.softKickLastHS = 0
	}
	if reason == "rx-stall" || reason == "low-speed" {
		// a stalled or degraded flow starts a fresh fast schedule and resets baseline
		w.attemptStart = s.at
		w.kicksInStep = 0
		w.peakRxBps = 0
	}
	return wdDecision{Kick: true, Reason: reason, Attempt: w.attempt, Plain: w.plainFor(w.attempt)}
}

// step consumes one counter sample and says what to do.
func (w *watchdog) step(s wdSample) wdDecision {
	if s.lastHS == 0 {
		// ---- connecting: no completed handshake on this peer yet
		w.established = false
		w.softPending = false
		if s.at.Sub(w.attemptStart) >= w.nextOffset() {
			return w.kick(s, "no-handshake")
		}
		return wdDecision{}
	}

	if w.softPending {
		// Soft recovery kept the peer (rebind only), so s.lastHS remains non-zero.
		// Only treat recovery as successful if new RX bytes arrive or a newer handshake completes;
		// if counters went backwards, the peer was recreated externally.
		if s.rxBytes > w.softKickRx || s.lastHS > w.softKickLastHS || s.rxBytes < w.softKickRx {
			w.softPending = false
		} else {
			if s.at.Sub(w.attemptStart) >= w.nextOffset() {
				return w.kick(s, "no-handshake")
			}
			return wdDecision{}
		}
	}

	// ---- a handshake is complete
	var d wdDecision
	if !w.established {
		w.established = true
		w.hist = w.hist[:0]
		if w.attempt > 0 {
			d = wdDecision{Restore: true, Kicks: w.attempt}
		}
		w.attempt = 0
		w.kicksInStep = 0
	}

	// counters went backwards = peer was re-created behind our back: restart history
	if n := len(w.hist); n > 0 && (s.rxBytes < w.hist[n-1].rxBytes || s.txBytes < w.hist[n-1].txBytes) {
		w.hist = w.hist[:0]
	}
	w.hist = append(w.hist, s)
	// keep up to wdHeavyWindow (+ one older sample as left edge)
	cut := 0
	for i, h := range w.hist {
		if s.at.Sub(h.at) >= wdHeavyWindow {
			cut = i
		}
	}
	if cut > 0 {
		w.hist = append(w.hist[:0], w.hist[cut:]...)
	}

	sampleAt := func(win time.Duration) (wdSample, bool) {
		var chosen wdSample
		found := false
		for _, h := range w.hist {
			if s.at.Sub(h.at) >= win-wdTick {
				chosen = h
				found = true
			}
		}
		return chosen, found
	}

	// 1. Complete RX stall check over wdStallWindow (10s)
	if old10, ok := sampleAt(wdStallWindow); ok {
		dRx10 := s.rxBytes - old10.rxBytes
		dTx10 := s.txBytes - old10.txBytes
		if dRx10 == 0 && dTx10 >= wdStallMinTx && (w.lastKick.IsZero() || s.at.Sub(w.lastKick) >= wdStallGap) {
			return w.kick(s, "rx-stall")
		}
	}

	// 2. Smart speed-degradation check over wdSpeedWindow (12s)
	if old12, ok := sampleAt(wdSpeedWindow); ok {
		span := s.at.Sub(old12.at).Seconds()
		if span > 0 {
			dRx12 := s.rxBytes - old12.rxBytes
			dTx12 := s.txBytes - old12.txBytes
			rxBps := float64(dRx12) / span
			if rxBps > w.peakRxBps {
				w.peakRxBps = rxBps
			}
			if rxBps >= wdSpeedGoodBps {
				w.attempt = 0
			}
			collapsed := w.peakRxBps >= wdSpeedMinPeak &&
				dTx12 >= wdSpeedMinTx &&
				rxBps < wdSpeedLowBps &&
				rxBps < w.peakRxBps/10
			if collapsed && (w.lastKick.IsZero() || s.at.Sub(w.lastKick) >= wdSpeedGap) {
				return w.kick(s, "low-speed")
			}
		}
	}

	// 3. Sustained heavy TX with near-zero RX over wdHeavyWindow (20s)
	if old20, ok := sampleAt(wdHeavyWindow); ok {
		dRx20 := s.rxBytes - old20.rxBytes
		dTx20 := s.txBytes - old20.txBytes
		if dTx20 >= wdHeavyTxBytes && dRx20 < wdHeavyRxFloor &&
			(w.lastKick.IsZero() || s.at.Sub(w.lastKick) >= wdSpeedGap) {
			return w.kick(s, "low-speed")
		}
	}

	return d
}

// splitIPC takes the UAPI string of Config.IPCString and returns the peer
// section (without private_key) and the UAPI text that removes that peer.
func splitIPC(ipc string) (peer, remove string, ok bool) {
	var b strings.Builder
	pub := ""
	for _, ln := range strings.Split(ipc, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "private_key=") {
			continue
		}
		if strings.HasPrefix(ln, "public_key=") && pub == "" {
			pub = strings.TrimPrefix(ln, "public_key=")
		}
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	if pub == "" {
		return "", "", false
	}
	return b.String(), "public_key=" + pub + "\nremove=true\n", true
}

// runWatchdog polls the device counters and applies the watchdog's decisions.
// get returns a UAPI dump; rebind/recreate/setPlain act on the tunnel.
func runWatchdog(ctx context.Context, get func() string, rebind func() error, recreate func() error,
	setPlain func(bool), origObfs, canToggle bool, tick time.Duration) {
	if tick <= 0 {
		tick = wdTick
	}
	start := time.Now()
	w := newWatchdog(start, origObfs, canToggle)
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rx, tx, hs := parseIpc(get())
		now := time.Now()
		d := w.step(wdSample{at: now, rxBytes: rx, txBytes: tx, lastHS: hs})
		if d.Restore {
			if canToggle {
				setPlain(!origObfs)
			}
			ev("wd-ok", "kicks=%d t=%.1fs", d.Kicks, now.Sub(start).Seconds())
		}
		if !d.Kick {
			continue
		}
		if canToggle {
			setPlain(d.Plain)
		}
		ev("wd-kick", "n=%d reason=%s plain=%v t=%.1fs", d.Attempt, d.Reason, d.Plain && canToggle, now.Sub(start).Seconds())
		if err := rebind(); err != nil {
			ev("wd-err", "step=rebind err=%q", err.Error())
		}
		// Soft recovery on first rx-stall or low-speed: keep active Noise session and only rebind UDP port.
		if (d.Reason != "rx-stall" && d.Reason != "low-speed") || d.Attempt > 1 {
			if err := recreate(); err != nil {
				ev("wd-err", "step=recreate err=%q", err.Error())
			}
		}
	}
}
