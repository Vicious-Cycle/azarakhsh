package vless

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBuildXrayConfigJSON_XHTTPRealityAndSanitizeHost(t *testing.T) {
	link := "vless://11111111-2222-4333-8444-555555555555@198.51.100.10:443?encryption=none&type=xhttp&security=reality&sni=example.com&fp=chrome&pbk=AAA+BBB+CCCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01020304&spx=/POST&host=example.com/?badquery&path=/api&mode=stream-one#TestXHTTP"
	raw, summary, err := BuildXrayConfigJSON(link, "127.0.0.1:10810", "", false)
	if err != nil {
		t.Fatalf("BuildXrayConfigJSON failed: %v", err)
	}
	if summary.Network != "xhttp" || summary.Security != "reality" {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	s := string(raw)
	if strings.Contains(s, "badquery") {
		t.Fatalf("malformed host query was not sanitized: %s", s)
	}
	if !strings.Contains(s, `"stream-one"`) {
		t.Fatalf("expected xhttp mode stream-one in config: %s", s)
	}
	if !strings.Contains(s, `"AAA+BBB+CCC`) {
		t.Fatalf("expected literal '+' in reality pbk to be preserved: %s", s)
	}
}

func TestBuildXrayConfigJSON_CleanIPAndFragment(t *testing.T) {
	link := "vless://11111111-2222-4333-8444-555555555555@worker.example.com:443?encryption=none&security=tls&sni=worker.example.com&fp=chrome&type=ws&host=worker.example.com&path=/ws#CF"
	raw, summary, err := BuildXrayConfigJSON(link, "127.0.0.1:10810", "104.16.12.34:8443", true)
	if err != nil {
		t.Fatalf("BuildXrayConfigJSON failed: %v", err)
	}
	if summary.Host != "104.16.12.34" || summary.Port != 8443 {
		t.Fatalf("expected clean IP override, got %+v", summary)
	}
	s := string(raw)
	if !strings.Contains(s, `"finalmask"`) || !strings.Contains(s, `"packets":"tlshello"`) {
		t.Fatalf("expected fragment outbound wiring in config: %s", s)
	}
	if !strings.Contains(s, `"length":"50-100"`) || !strings.Contains(s, `"maxSplit":"10"`) {
		t.Fatalf("expected v2rayNG fragment defaults in config: %s", s)
	}
	if !strings.Contains(s, `"happyEyeballs"`) {
		t.Fatalf("expected v2rayNG happyEyeballs on direct outbound: %s", s)
	}
}

func TestBuildXrayConfigJSON_MuxMatchesV2rayNG(t *testing.T) {
	vlessVision := "vless://11111111-2222-4333-8444-555555555555@example.com:443?encryption=none&security=tls&sni=example.com&type=tcp&flow=xtls-rprx-vision#Vision"
	raw, _, err := BuildXrayConfigJSONWithOpts(vlessVision, "127.0.0.1:10810", "", false, true, false)
	if err != nil {
		t.Fatalf("BuildXrayConfigJSONWithOpts failed: %v", err)
	}
	if !strings.Contains(string(raw), `"concurrency":-1`) {
		t.Fatalf("expected mux concurrency -1 for VLESS with flow: %s", string(raw))
	}

	trojan := "trojan://secret@example.com:443?security=tls&sni=example.com&type=tcp#Trojan"
	rawTrojan, _, err := BuildXrayConfigJSONWithOpts(trojan, "127.0.0.1:10810", "", false, true, false)
	if err != nil {
		t.Fatalf("BuildXrayConfigJSONWithOpts trojan failed: %v", err)
	}
	if strings.Contains(string(rawTrojan), `"mux"`) {
		t.Fatalf("expected mux disabled for trojan: %s", string(rawTrojan))
	}
}
