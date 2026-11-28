package gas

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

type cachedResponse struct {
	status    int
	headers   map[string]string
	body      []byte
	expiresAt time.Time
	size      int
}

type cacheItem struct {
	key string
	val cachedResponse
}

// ResponseCache is a bounded in-memory LRU cache for static GET responses relayed over GAS.
type ResponseCache struct {
	mu       sync.Mutex
	maxBytes int
	curBytes int
	ll       *list.List
	items    map[string]*list.Element
}

func NewResponseCache(maxBytes int) *ResponseCache {
	if maxBytes <= 0 {
		maxBytes = 16 * 1024 * 1024 // 16 MiB default for Android GOMEMLIMIT=48MiB
	}
	return &ResponseCache{
		maxBytes: maxBytes,
		ll:       list.New(),
		items:    make(map[string]*list.Element, 64),
	}
}

func (c *ResponseCache) Get(key string) (int, map[string]string, []byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return 0, nil, nil, false
	}
	item := el.Value.(*cacheItem)
	if time.Now().After(item.val.expiresAt) {
		c.removeElement(el)
		return 0, nil, nil, false
	}
	c.ll.MoveToFront(el)
	return item.val.status, item.val.headers, item.val.body, true
}

func (c *ResponseCache) Put(key string, status int, headers map[string]string, body []byte, ttl time.Duration) {
	if ttl <= 0 || len(body) > 2*1024*1024 {
		return
	}
	size := len(body) + 512
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.removeElement(el)
	}
	hdrCopy := make(map[string]string, len(headers))
	for k, v := range headers {
		hdrCopy[k] = v
	}
	bodyCopy := make([]byte, len(body))
	copy(bodyCopy, body)

	el := c.ll.PushFront(&cacheItem{
		key: key,
		val: cachedResponse{
			status:    status,
			headers:   hdrCopy,
			body:      bodyCopy,
			expiresAt: time.Now().Add(ttl),
			size:      size,
		},
	})
	c.items[key] = el
	c.curBytes += size
	for c.curBytes > c.maxBytes && c.ll.Len() > 0 {
		c.removeElement(c.ll.Back())
	}
}

func (c *ResponseCache) removeElement(el *list.Element) {
	c.ll.Remove(el)
	item := el.Value.(*cacheItem)
	delete(c.items, item.key)
	c.curBytes -= item.val.size
}

func headerValueCI(headers map[string]string, name string) string {
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func cacheKey(targetURL string, headers map[string]string) string {
	accept := headerValueCI(headers, "Accept")
	acceptEnc := headerValueCI(headers, "Accept-Encoding")
	ua := headerValueCI(headers, "User-Agent")
	if accept == "" && acceptEnc == "" && ua == "" {
		return targetURL
	}
	h := sha256.Sum256([]byte(accept + "\x00" + acceptEnc + "\x00" + ua))
	return targetURL + "|v=" + hex.EncodeToString(h[:8])
}

func isCacheableRequest(method string, headers map[string]string, body []byte) bool {
	if !strings.EqualFold(method, http.MethodGet) || len(body) > 0 {
		return false
	}
	for k := range headers {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "cookie" || lk == "range" {
			return false
		}
	}
	return true
}

func cacheTTL(status int, headers map[string]string, targetURL string) time.Duration {
	if status != http.StatusOK {
		return 0
	}
	for k, v := range headers {
		if strings.EqualFold(k, "cache-control") {
			lv := strings.ToLower(v)
			if strings.Contains(lv, "no-store") || strings.Contains(lv, "private") || strings.Contains(lv, "no-cache") {
				return 0
			}
		}
		if strings.EqualFold(k, "set-cookie") {
			return 0
		}
		if strings.EqualFold(k, "vary") && strings.Contains(v, "*") {
			return 0
		}
	}
	u, err := url.Parse(targetURL)
	if err != nil {
		return 0
	}
	switch strings.ToLower(path.Ext(u.Path)) {
	case ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".webp", ".avif", ".gif", ".svg", ".woff", ".woff2", ".ico", ".wasm":
		// The site's own max-age wins (capped at 1 h: a GAS round trip costs far more than a revalidation we skip).
		if n := maxAgeSeconds(headers); n > 0 {
			d := time.Duration(n) * time.Second
			if d > time.Hour {
				d = time.Hour
			}
			return d
		}
		return 5 * time.Minute
	}
	return 0
}

func maxAgeSeconds(headers map[string]string) int {
	lv := strings.ToLower(headerValueCI(headers, "Cache-Control"))
	i := strings.Index(lv, "max-age=")
	if i < 0 {
		return 0
	}
	n := 0
	for _, c := range lv[i+len("max-age="):] {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
		if n > 1<<24 {
			break
		}
	}
	return n
}
