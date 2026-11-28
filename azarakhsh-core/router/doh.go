package router

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

const maxDohCacheEntries = 512

type dohCacheEntry struct {
	expiresAt time.Time
	wire      []byte
}

type dohResolver struct {
	mu        sync.RWMutex
	cache     map[string]dohCacheEntry
	client    *http.Client
	endpoints []string
}

func newDohResolver(socksAddr string) *dohResolver {
	tr := &http.Transport{
		MaxIdleConns:        8,
		IdleConnTimeout:     45 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	if socksAddr != "" {
		if dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct); err == nil {
			if cd, ok := dialer.(proxy.ContextDialer); ok {
				tr.DialContext = cd.DialContext
			}
		}
	}
	return &dohResolver{
		cache: make(map[string]dohCacheEntry, 64),
		client: &http.Client{
			Transport: tr,
			Timeout:   6 * time.Second,
		},
		endpoints: []string{
			"https://1.1.1.1/dns-query",
			"https://8.8.8.8/dns-query",
		},
	}
}

// Resolve queries DoH with a bounded 30-minute cache keyed on the DNS question section.
func (d *dohResolver) Resolve(query []byte) ([]byte, bool) {
	if len(query) < 12 {
		return nil, false
	}
	key := base64.RawStdEncoding.EncodeToString(query[12:])

	now := time.Now()
	d.mu.RLock()
	if ent, ok := d.cache[key]; ok && ent.expiresAt.After(now) {
		resp := append([]byte(nil), ent.wire...)
		d.mu.RUnlock()
		resp[0] = query[0]
		resp[1] = query[1]
		return resp, true
	}
	d.mu.RUnlock()

	for _, ep := range d.endpoints {
		req, err := http.NewRequest(http.MethodPost, ep, bytes.NewReader(query))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		res, err := d.client.Do(req)
		if err != nil {
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(res.Body, 4096))
		_ = res.Body.Close()
		if readErr != nil || res.StatusCode != http.StatusOK || len(body) < 12 {
			continue
		}

		d.mu.Lock()
		if len(d.cache) >= maxDohCacheEntries {
			for k, v := range d.cache {
				if !v.expiresAt.After(now) {
					delete(d.cache, k)
				}
			}
			if len(d.cache) >= maxDohCacheEntries {
				clear(d.cache)
			}
		}
		d.cache[key] = dohCacheEntry{
			expiresAt: time.Now().Add(30 * time.Minute),
			wire:      append([]byte(nil), body...),
		}
		d.mu.Unlock()
		return body, true
	}
	return nil, false
}

func (e *Engine) handleDOH(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	query, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil || len(query) < 12 {
		http.Error(w, "invalid dns query", http.StatusBadRequest)
		return
	}
	resp, ok := e.doh.Resolve(query)
	if !ok {
		http.Error(w, "doh failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(resp)
}
