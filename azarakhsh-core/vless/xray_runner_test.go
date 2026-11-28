package vless

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBuildXrayConfigJSON_XHTTPRealityAndSanitizeHost(t *testing.T) {
	link := "vless://11111111-2222-4333-8444-555555555555@198.51.100.10:443?encryption=none&type=xhttp&security=reality&sni=example.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01020304&spx=/POST&host=example.com/?badquery&path=/api&mode=stream-one#TestXHTTP"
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
}
