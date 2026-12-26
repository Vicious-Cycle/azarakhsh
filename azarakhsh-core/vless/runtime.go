package vless

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// FragmentConfig holds optional TLS fragmentation parameters for the lightweight VLESS dialer.
type FragmentConfig struct {
	Enabled  bool
	Packets  string
	Length   string
	Interval string
	MaxSplit string
}

// PingTask is a single JSON-line probe request for RunPingBatch*.
type PingTask struct {
	ID    int64  `json:"id"`
	URL   string `json:"url"`
	Clean string `json:"clean,omitempty"`
}

// PingResult is a single JSON-line probe response from RunPingBatch*.
type PingResult struct {
	ID  int64  `json:"id"`
	Ms  int    `json:"ms"`
	Err string `json:"err,omitempty"`
}

// InstallAndroidResolver configures net.DefaultResolver for Android (no /etc/resolv.conf).
// It rotates over the device's real DNS servers from AZX_DNS, then public fallback resolvers.
func InstallAndroidResolver() {
	var servers []string
	seen := make(map[string]bool)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(strings.Trim(s, "[]"), "53")
		}
		if !seen[s] {
			seen[s] = true
			servers = append(servers, s)
		}
	}
	for _, s := range strings.Split(os.Getenv("AZX_DNS"), ",") {
		add(s)
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"} {
		add(s)
	}
	var counter uint32
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			var last error
			for i := 0; i < len(servers); i++ {
				idx := int(atomic.AddUint32(&counter, 1)) % len(servers)
				c, err := d.DialContext(ctx, network, servers[idx])
				if err == nil {
					return c, nil
				}
				last = err
			}
			return nil, last
		},
	}
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	s := strings.TrimSpace(err.Error())
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

func measureDelayLite(rawLink, cleanAddr, testURL string, timeout time.Duration, frag FragmentConfig) (int, string) {
	link, err := ParseLink(strings.TrimSpace(rawLink))
	if err != nil {
		return -1, shortErr(err)
	}
	if strings.TrimSpace(testURL) == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	dialer := &Dialer{
		Link:        link,
		CleanAddr:   strings.TrimSpace(cleanAddr),
		Fragment:    frag.Enabled,
		DialTimeout: timeout,
	}

	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			p, err := strconv.Atoi(portStr)
			if err != nil || p <= 0 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q", portStr)
			}
			return dialer.DialTCP(ctx, host, uint16(p), nil)
		},
		DisableKeepAlives:     false,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          2,
		MaxIdleConnsPerHost:   2,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	candidates := []string{testURL}
	if u, err := url.Parse(testURL); err == nil && u.Scheme == "https" {
		alt := *u
		alt.Scheme = "http"
		candidates = append(candidates, alt.String())
	}

	var lastErr string
	for _, u := range candidates {
		req, rerr := http.NewRequest(http.MethodGet, u, nil)
		if rerr != nil {
			lastErr = shortErr(rerr)
			continue
		}
		req.Header.Set("Cache-Control", "no-cache")
		start := time.Now()
		resp, derr := client.Do(req)
		if derr != nil {
			lastErr = shortErr(derr)
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent && (resp.StatusCode < 200 || resp.StatusCode >= 400) {
			lastErr = fmt.Sprintf("http %d", resp.StatusCode)
			continue
		}
		ms := int(time.Since(start).Milliseconds())
		if ms < 1 {
			ms = 1
		}
		return ms, ""
	}
	return -1, lastErr
}

// RunPingBatch reads JSON-line PingTasks from r and streams JSON-line PingResults to w.
func RunPingBatch(r io.Reader, w io.Writer, testURL string, concurrency int) {
	RunPingBatchWithFragment(r, w, testURL, concurrency, FragmentConfig{})
}

// RunPingBatchWithFragment runs concurrent delay probes using the lightweight pure-Go VLESS dialer (no xray-core).
func RunPingBatchWithFragment(r io.Reader, w io.Writer, testURL string, concurrency int, frag FragmentConfig) {
	if concurrency <= 0 {
		concurrency = 8
	}
	InstallAndroidResolver()
	var tasks []PingTask
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 32*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var t PingTask
		if err := json.Unmarshal([]byte(line), &t); err == nil && t.URL != "" {
			tasks = append(tasks, t)
		}
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var wmu sync.Mutex
	for _, t := range tasks {
		wg.Add(1)
		go func(task PingTask) {
			defer wg.Done()
			sem <- struct{}{}
			ms, why := measureDelayLite(task.URL, task.Clean, testURL, 5*time.Second, frag)
			<-sem
			out, _ := json.Marshal(PingResult{ID: task.ID, Ms: ms, Err: why})
			wmu.Lock()
			_, _ = w.Write(append(out, '\n'))
			wmu.Unlock()
		}(t)
	}
	wg.Wait()
}
