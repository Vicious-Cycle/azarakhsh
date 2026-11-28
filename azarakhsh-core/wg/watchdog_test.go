package wg

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

func smp(base time.Time, ms int, rx, tx uint64, hs int64) wdSample {
	return wdSample{at: base.Add(time.Duration(ms) * time.Millisecond), rxBytes: rx, txBytes: tx, lastHS: hs}
}

// Never answered: kicks follow the schedule, decoys alternate off/on, and it
// keeps going at the late cadence.
func TestWatchdogNoHandshakeSchedule(t *testing.T) {
	b := time.Unix(1000, 0)
	w := newWatchdog(b, true, true)
	var kicks []int
	var plains []bool
	for ms := 0; ms <= 40000; ms += 500 {
		d := w.step(smp(b, ms, 0, 0, 0))
		if d.Kick {
			kicks = append(kicks, ms)
			plains = append(plains, d.Plain)
			if d.Reason != "no-handshake" {
				t.Fatalf("reason %q", d.Reason)
			}
		}
	}
	want := []int{1500, 3500, 6000, 9500, 14000, 20000, 28000, 36000}
	if len(kicks) != len(want) {
		t.Fatalf("kicks %v want %v", kicks, want)
	}
	for i := range want {
		if kicks[i] != want[i] {
			t.Fatalf("kicks %v want %v", kicks, want)
		}
		if plains[i] != (i%2 == 0) {
			t.Fatalf("plain[%d]=%v", i, plains[i])
		}
	}
}

// A normal handshake (answered in 130 ms, even 700 ms) never triggers a kick.
func TestWatchdogHealthyHandshakeNoKick(t *testing.T) {
	b := time.Unix(1000, 0)
	w := newWatchdog(b, true, true)
	for ms := 0; ms < 60000; ms += 500 {
		hs := int64(0)
		if ms >= 700 {
			hs = 1000
		}
		rx := uint64(ms) * 10
		tx := uint64(ms) * 5
		if d := w.step(smp(b, ms, rx, tx, hs)); d.Kick {
			t.Fatalf("unexpected kick at %dms: %+v", ms, d)
		}
	}
}

// Handshake only completes after two kicks: Restore reports it once and
// the configured obfuscation comes back.
func TestWatchdogRestoreAfterKicks(t *testing.T) {
	b := time.Unix(1000, 0)
	w := newWatchdog(b, true, true)
	restores := 0
	for ms := 0; ms <= 10000; ms += 500 {
		hs := int64(0)
		if ms >= 4000 {
			hs = 1004
		}
		d := w.step(smp(b, ms, uint64(ms), uint64(ms), hs))
		if d.Restore {
			restores++
			if d.Kicks != 2 {
				t.Fatalf("kicks %d", d.Kicks)
			}
		}
	}
	if restores != 1 {
		t.Fatalf("restores %d", restores)
	}
}

// Established flow, we keep sending, nothing returns for 10 s: one stall kick.
func TestWatchdogStall(t *testing.T) {
	b := time.Unix(1000, 0)
	w := newWatchdog(b, true, true)
	var kicks []int
	var rx, tx uint64
	for ms := 0; ms <= 40000; ms += 500 {
		tx += 2000
		if ms < 20000 {
			rx += 3000
		}
		d := w.step(smp(b, ms, rx, tx, 999))
		if d.Kick {
			kicks = append(kicks, ms)
			if d.Reason != "rx-stall" {
				t.Fatalf("reason %q", d.Reason)
			}
			// peer re-created: counters restart, handshake not done yet
			rx, tx = 0, 0
			for ms2 := ms + 500; ms2 <= ms+1000; ms2 += 500 {
				w.step(smp(b, ms2, 0, 0, 0))
			}
			break
		}
	}
	if len(kicks) != 1 || kicks[0] < 28000 || kicks[0] > 31000 {
		t.Fatalf("stall kicks %v", kicks)
	}
}

// An idle tunnel (keepalives only) is not a stall.
func TestWatchdogIdleNoStall(t *testing.T) {
	b := time.Unix(1000, 0)
	w := newWatchdog(b, true, true)
	var tx uint64
	for ms := 0; ms <= 300000; ms += 500 {
		if ms%25000 == 0 {
			tx += 32
		}
		if d := w.step(smp(b, ms, 100, 100+tx, 999)); d.Kick {
			t.Fatalf("idle kick at %d", ms)
		}
	}
}

// Slow but alive (rx trickles in) is not a stall.
func TestWatchdogTrickleNoStall(t *testing.T) {
	b := time.Unix(1000, 0)
	w := newWatchdog(b, true, true)
	var rx, tx uint64
	for ms := 0; ms <= 120000; ms += 500 {
		tx += 2000
		if ms%5000 == 0 {
			rx += 60
		}
		if d := w.step(smp(b, ms, rx, tx, 999)); d.Kick {
			t.Fatalf("kick at %d", ms)
		}
	}
}

func TestWatchdogFrameModeNeverPlain(t *testing.T) {
	b := time.Unix(1000, 0)
	w := newWatchdog(b, true, false)
	for ms := 0; ms <= 8000; ms += 500 {
		if d := w.step(smp(b, ms, 0, 0, 0)); d.Kick && d.Plain {
			t.Fatal("frame mode must not toggle decoys")
		}
	}
	w2 := newWatchdog(b, false, true)
	for ms := 0; ms <= 8000; ms += 500 {
		if d := w2.step(smp(b, ms, 0, 0, 0)); d.Kick && !d.Plain {
			t.Fatal("plain-configured tunnel must stay plain")
		}
	}
}

func TestSplitIPC(t *testing.T) {
	ipc := "private_key=aa\npublic_key=bb\npreshared_key=cc\nendpoint=1.2.3.4:5\npersistent_keepalive_interval=25\nallowed_ip=0.0.0.0/0\n"
	peer, rm, ok := splitIPC(ipc)
	if !ok || strings.Contains(peer, "private_key") || !strings.HasPrefix(peer, "public_key=bb\n") ||
		!strings.Contains(peer, "endpoint=1.2.3.4:5\n") || rm != "public_key=bb\nremove=true\n" {
		t.Fatalf("bad split: %q | %q", peer, rm)
	}
	if _, _, ok := splitIPC("private_key=aa\n"); ok {
		t.Fatal("no peer must fail")
	}
}

// End to end with fakes: handshake never completes until the 2nd kick.
func TestRunWatchdogLoop(t *testing.T) {
	var mu sync.Mutex
	rebinds, recreates := 0, 0
	var plainCalls []bool
	hs := "0"
	get := func() string {
		mu.Lock()
		defer mu.Unlock()
		return "rx_bytes=1\ntx_bytes=1\nlast_handshake_time_sec=" + hs + "\n"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		runWatchdog(ctx, get,
			func() error { mu.Lock(); rebinds++; mu.Unlock(); return nil },
			func() error {
				mu.Lock()
				recreates++
				if recreates == 2 {
					hs = "1700000000"
				}
				mu.Unlock()
				return nil
			},
			func(p bool) { mu.Lock(); plainCalls = append(plainCalls, p); mu.Unlock() },
			true, true, 20*time.Millisecond)
		close(done)
	}()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if rebinds != 2 || recreates != 2 {
		t.Fatalf("rebinds=%d recreates=%d", rebinds, recreates)
	}
	// kick1 -> plain, kick2 -> decoys, restore -> configured (decoys on = plain false)
	if len(plainCalls) != 3 || plainCalls[0] != true || plainCalls[1] != false || plainCalls[2] != false {
		t.Fatalf("plain calls %v", plainCalls)
	}
}

func TestWatchdogLowSpeedCollapse(t *testing.T) {
	b := time.Unix(1000, 0)
	w := newWatchdog(b, true, true)
	var rx, tx uint64
	var reasons []string
	// 15s healthy download (~40 KB/s)
	for ms := 0; ms <= 15000; ms += 500 {
		rx += 20000
		tx += 2000
		if d := w.step(smp(b, ms, rx, tx, 999)); d.Kick {
			t.Fatalf("unexpected kick during healthy phase at %dms: %+v", ms, d)
		}
	}
	// Speed collapses to 400 B/s while TX continues at 2 KB/s
	for ms := 15500; ms <= 35000; ms += 500 {
		rx += 200
		tx += 1000
		if d := w.step(smp(b, ms, rx, tx, 999)); d.Kick {
			reasons = append(reasons, d.Reason)
			break
		}
	}
	if len(reasons) != 1 || reasons[0] != "low-speed" {
		t.Fatalf("expected low-speed kick, got %v", reasons)
	}
}

func TestWatchdogHeavyTxNearZeroRx(t *testing.T) {
	b := time.Unix(1000, 0)
	w := newWatchdog(b, true, true)
	var rx, tx uint64
	var reasons []string
	for ms := 0; ms <= 25000; ms += 500 {
		tx += 3000 // 6 KB/s -> 120 KB in 20s
		if ms%5000 == 0 {
			rx += 100 // 20 B/s -> 400 B in 20s
		}
		if d := w.step(smp(b, ms, rx, tx, 999)); d.Kick {
			reasons = append(reasons, d.Reason)
			break
		}
	}
	if len(reasons) != 1 || reasons[0] != "low-speed" {
		t.Fatalf("expected low-speed kick, got %v", reasons)
	}
}

// Soft recovery (rx-stall attempt 1, peer not recreated so lastHS stays non-zero):
// must NOT falsely emit Restore while RX stays frozen, and must escalate to attempt 2.
func TestWatchdogSoftRecoveryNoFalseRestore(t *testing.T) {
	b := time.Unix(1000, 0)
	w := newWatchdog(b, true, true)
	var rx, tx uint64
	kickedAt := -1
	for ms := 0; ms <= 35000; ms += 500 {
		tx += 2000
		if ms < 20000 {
			rx += 3000
		}
		d := w.step(smp(b, ms, rx, tx, 999))
		if d.Restore {
			t.Fatalf("unexpected Restore before recovery at %dms: %+v", ms, d)
		}
		if d.Kick {
			if kickedAt == -1 {
				if d.Attempt != 1 || d.Reason != "rx-stall" {
					t.Fatalf("expected first kick rx-stall attempt=1, got %+v", d)
				}
				kickedAt = ms
			} else {
				if d.Attempt != 2 {
					t.Fatalf("expected escalation to attempt=2, got %+v", d)
				}
				if ms-kickedAt < 1500 {
					t.Fatalf("escalated too early: %dms", ms-kickedAt)
				}
				return
			}
		}
	}
	t.Fatal("expected escalation to attempt=2 after soft recovery stall")
}

// Soft recovery succeeds when new RX bytes arrive even if lastHS is unchanged.
func TestWatchdogSoftRecoveryRestoresOnRx(t *testing.T) {
	b := time.Unix(1000, 0)
	w := newWatchdog(b, true, true)
	var rx, tx uint64
	kicked := false
	for ms := 0; ms <= 35000; ms += 500 {
		tx += 2000
		if ms < 20000 {
			rx += 3000
		} else if kicked {
			rx += 500
		}
		d := w.step(smp(b, ms, rx, tx, 999))
		if d.Kick {
			kicked = true
		} else if d.Restore {
			if d.Kicks != 1 {
				t.Fatalf("expected Kicks=1, got %d", d.Kicks)
			}
			return
		}
	}
	t.Fatal("expected Restore after RX resumed")
}
