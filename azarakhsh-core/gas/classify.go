package gas

import (
	"net/http"
	"net/url"
	"path"
	"strings"
)

// isWebSocketUpgrade reports an HTTP/1.1 WebSocket handshake.
func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

// isTelegramWebRPC is true for Telegram Web's MTProto-over-HTTP calls (web.telegram.org/apiw1 and DC "/api").
// They are binary POSTs that may long-poll for ~25 s: never cached, never batched.
func isTelegramWebRPC(targetURL string) bool {
	l := strings.ToLower(targetURL)
	if !strings.Contains(l, ".telegram.org/") {
		return false
	}
	p := strings.SplitN(l, "?", 2)[0]
	return strings.Contains(p, "/apiw") || strings.HasSuffix(p, "/api")
}

// relayRequest is one HTTP request on its way to Apps Script.
type relayRequest struct {
	URL     string
	Method  string
	Headers map[string]string
	Body    []byte
}

func isIdempotentMethod(rq relayRequest) bool {
	m := strings.ToUpper(rq.Method)
	return (m == "GET" || m == "HEAD" || m == "OPTIONS" || m == "") && len(rq.Body) == 0
}

var mediaExts = map[string]bool{
	".mp4": true, ".webm": true, ".m4s": true, ".m4a": true, ".mp3": true, ".ogg": true, ".opus": true,
	".mkv": true, ".mov": true, ".ts": true, ".zip": true, ".apk": true, ".iso": true, ".bin": true,
	".pdf": true, ".gz": true, ".tar": true, ".7z": true, ".rar": true, ".exe": true,
}

// looksLikeMedia keeps big / ranged downloads out of batches and hedges: fetchAll returns only when its slowest
// member is done, so one video chunk would hold every small file of the batch hostage, and hedging a large
// download would double the quota cost.
func looksLikeMedia(rq relayRequest) bool {
	if headerValueCI(rq.Headers, "Range") != "" {
		return true
	}
	if a := strings.ToLower(headerValueCI(rq.Headers, "Accept")); strings.HasPrefix(a, "video/") || strings.HasPrefix(a, "audio/") {
		return true
	}
	u, err := url.Parse(rq.URL)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if strings.HasSuffix(h, "googlevideo.com") || strings.Contains(strings.ToLower(u.Path), "videoplayback") {
		return true
	}
	return mediaExts[strings.ToLower(path.Ext(u.Path))]
}
