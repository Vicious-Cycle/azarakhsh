package router

import (
	"testing"
	"time"
)

func TestExponentialCooldownAfterThreeFailures(t *testing.T) {
	e := New()
	url := "https://worker1.example.workers.dev"

	if d := e.NoteFailure(url); d != 0 {
		t.Fatalf("1st failure should not cooldown, got %v", d)
	}
	if d := e.NoteFailure(url); d != 0 {
		t.Fatalf("2nd failure should not cooldown, got %v", d)
	}
	if d := e.NoteFailure(url); d != 60*time.Second {
		t.Fatalf("3rd failure should trigger 60s cooldown, got %v", d)
	}

	// Next 3 failures -> 120s
	e.NoteFailure(url)
	e.NoteFailure(url)
	if d := e.NoteFailure(url); d != 120*time.Second {
		t.Fatalf("6th failure should trigger 120s cooldown, got %v", d)
	}

	e.NoteSuccess(url, 80)
	snap := e.Snapshot()
	if snap.Nodes[url].CoolingSec != 0 || snap.Nodes[url].EwmaMs != 80 {
		t.Fatalf("NoteSuccess should clear cooldown and record EWMA, got %+v", snap.Nodes[url])
	}
}

func TestAdaptiveLatencyOrderingAndCooldownTail(t *testing.T) {
	e := New()
	e.UpdatePool([]Endpoint{
		{URL: "n1", Name: "N1", Type: "VLESS", IsHealthy: true, LastLatencyMs: 200, Weight: 1},
		{URL: "n2", Name: "N2", Type: "VLESS", IsHealthy: true, LastLatencyMs: 50, Weight: 1},
	}, ModeAdaptiveLatency)

	cands := e.SelectCandidates("VLESS")
	if len(cands) != 2 || cands[0].URL != "n2" {
		t.Fatalf("expected n2 first by latency, got %+v", cands)
	}

	// Cool down n2 -> n1 must move first
	e.Bench("n2", 30*time.Second)
	cands = e.SelectCandidates("VLESS")
	if cands[0].URL != "n1" {
		t.Fatalf("expected cooled-down n2 at tail, got %+v", cands)
	}
}
