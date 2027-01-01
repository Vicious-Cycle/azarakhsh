package gas

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type tgTransportMode int

const (
	tgModeAbridged tgTransportMode = iota
	tgModeIntermediate
	tgModePadded
)

type tgRelayMethod int

const (
	tgMethodApiw1 tgRelayMethod = iota
	tgMethodApiHttpFull
)

type tgDcEndpoint struct {
	webHost  string
	ip       string
	mainHost string
}

var tgDcMap = map[int]tgDcEndpoint{
	1: {webHost: "pluto.web.telegram.org", ip: "149.154.175.53"},
	2: {webHost: "venus.web.telegram.org", ip: "149.154.167.51"},
	3: {webHost: "aurora.web.telegram.org", ip: "149.154.175.100"},
	4: {webHost: "vesta.web.telegram.org", ip: "149.154.167.91"},
	5: {webHost: "flora.web.telegram.org", ip: "91.108.56.130"},
}

type tgBridgeState struct {
	mu               sync.Mutex
	preferredMethod  map[string]tgRelayMethod
	apiHttpCooldown  map[int]time.Time
	apiHttpStreak    map[int]int
	deadEdge404Count map[string]int
	deadEdgeCooldown map[string]time.Time
	host404Cooldown  map[string]time.Time

	inFlight        atomic.Int32
	mediaInFlight   atomic.Int32
	activeLongPolls atomic.Int32
}

func newTgBridgeState() *tgBridgeState {
	return &tgBridgeState{
		preferredMethod:  make(map[string]tgRelayMethod),
		apiHttpCooldown:  make(map[int]time.Time),
		apiHttpStreak:    make(map[int]int),
		deadEdge404Count: make(map[string]int),
		deadEdgeCooldown: make(map[string]time.Time),
		host404Cooldown:  make(map[string]time.Time),
	}
}

// acquireSlot enforces Send-First prioritization and strict media throttling:
// on a single Apps Script deployment (nodeCount==1), media is capped to 1 concurrent request and total
// concurrency stays at 4 so outbound text messages always get a slot instead of starving behind media/long-polls.
func (st *tgBridgeState) acquireSlot(ctx context.Context, nodeCount int, isFastPacket, isMedia bool) bool {
	if nodeCount < 1 {
		nodeCount = 1
	}
	var baseLimit int
	var mediaLimit int32
	var reserve int32
	if nodeCount == 1 {
		baseLimit = 6
		mediaLimit = 1
		reserve = 1
	} else {
		baseLimit = nodeMaxInflight * nodeCount
		if baseLimit > 36 {
			baseLimit = 36
		}
		mediaLimit = int32(nodeCount)
		if mediaLimit > 6 {
			mediaLimit = 6
		}
		reserve = 3
	}

	for {
		if isMedia && st.mediaInFlight.Load() >= mediaLimit {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(20 * time.Millisecond):
				continue
			}
		}
		limit := int32(baseLimit)
		if isFastPacket {
			lp := st.activeLongPolls.Load()
			if nodeCount == 1 && lp > 1 {
				lp = 1
			} else if lp > 2 {
				lp = 2
			}
			limit += lp
		} else {
			limit -= reserve
			if limit < 1 {
				limit = 1
			}
		}
		cur := st.inFlight.Load()
		if cur < limit && st.inFlight.CompareAndSwap(cur, cur+1) {
			if isMedia {
				st.mediaInFlight.Add(1)
			}
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (st *tgBridgeState) releaseSlot(isMedia bool) {
	if isMedia {
		for {
			cur := st.mediaInFlight.Load()
			if cur <= 0 || st.mediaInFlight.CompareAndSwap(cur, cur-1) {
				break
			}
		}
	}
	for {
		cur := st.inFlight.Load()
		if cur <= 0 {
			return
		}
		if st.inFlight.CompareAndSwap(cur, cur-1) {
			return
		}
	}
}

func isTelegramTarget(host string, _ int) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if strings.HasSuffix(h, ".telegram.org") || h == "telegram.org" || strings.HasSuffix(h, ".t.me") {
		return true
	}
	if isTelegramDCIp(h) {
		return true
	}
	if strings.HasPrefix(h, "2001:b28:f23") || strings.HasPrefix(h, "2001:67c:4e8:") {
		return true
	}
	return false
}

func inferDcFromHost(host string) int {
	h := strings.ToLower(strings.TrimSpace(host))
	switch {
	case strings.HasPrefix(h, "pluto") || strings.HasPrefix(h, "149.154.175.5") || strings.Contains(h, "f001:"):
		return 1
	case strings.HasPrefix(h, "venus") || strings.HasPrefix(h, "149.154.167.5") || strings.HasPrefix(h, "149.154.167.4") || strings.Contains(h, "f002:"):
		return 2
	case strings.HasPrefix(h, "aurora") || strings.HasPrefix(h, "149.154.175.10") || strings.Contains(h, "f003:"):
		return 3
	case strings.HasPrefix(h, "vesta") || strings.HasPrefix(h, "149.154.167.9") || strings.HasPrefix(h, "149.154.167.15") || strings.Contains(h, "f004:"):
		return 4
	case strings.HasPrefix(h, "flora") || strings.HasPrefix(h, "91.108.56.") || strings.Contains(h, "f005:"):
		return 5
	default:
		return 2
	}
}

type tgInitInfo struct {
	mode     tgTransportMode
	dcID     int
	isMedia  bool
	rxStream cipher.Stream
	txStream cipher.Stream
}

func parseObfuscated2Init(init64 []byte, targetHost string) (*tgInitInfo, bool) {
	if len(init64) < 64 {
		return nil, false
	}
	rxBlock, err := aes.NewCipher(init64[8:40])
	if err != nil {
		return nil, false
	}
	rxStream := cipher.NewCTR(rxBlock, init64[40:56])

	rev := make([]byte, 48)
	for i := 0; i < 48; i++ {
		rev[i] = init64[55-i]
	}
	txBlock, err := aes.NewCipher(rev[0:32])
	if err != nil {
		return nil, false
	}
	txStream := cipher.NewCTR(txBlock, rev[32:48])

	dec := make([]byte, 64)
	rxStream.XORKeyStream(dec, init64[:64])

	var mode tgTransportMode
	switch {
	case dec[56] == 0xef && dec[57] == 0xef && dec[58] == 0xef && dec[59] == 0xef:
		mode = tgModeAbridged
	case dec[56] == 0xee && dec[57] == 0xee && dec[58] == 0xee && dec[59] == 0xee:
		mode = tgModeIntermediate
	case dec[56] == 0xdd && dec[57] == 0xdd && dec[58] == 0xdd && dec[59] == 0xdd:
		mode = tgModePadded
	default:
		return nil, false
	}

	rawDc := int(int16(binary.LittleEndian.Uint16(dec[60:62])))
	absDc := rawDc
	if absDc < 0 {
		absDc = -absDc
	}
	if absDc > 10000 {
		absDc -= 10000
	}
	dcID := absDc
	if dcID < 1 || dcID > 5 {
		dcID = inferDcFromHost(targetHost)
	}
	isMedia := rawDc < 0 || strings.HasSuffix(targetHost, "::b") || strings.Contains(targetHost, "::b:")
	return &tgInitInfo{
		mode:     mode,
		dcID:     dcID,
		isMedia:  isMedia,
		rxStream: rxStream,
		txStream: txStream,
	}, true
}

type cipherReader struct {
	r      io.Reader
	stream cipher.Stream
	buf    []byte
}

func (cr *cipherReader) Read(p []byte) (int, error) {
	if len(cr.buf) < len(p) {
		cr.buf = make([]byte, len(p))
	}
	n, err := cr.r.Read(cr.buf[:len(p)])
	if n > 0 {
		cr.stream.XORKeyStream(p[:n], cr.buf[:n])
	}
	return n, err
}

func readMTProtoPacket(r io.Reader, mode tgTransportMode) ([]byte, error) {
	switch mode {
	case tgModeAbridged:
		var first [1]byte
		if _, err := io.ReadFull(r, first[:]); err != nil {
			return nil, err
		}
		clean := int(first[0] & 0x7F)
		lenWords := clean
		if clean == 0x7F {
			var b [3]byte
			if _, err := io.ReadFull(r, b[:]); err != nil {
				return nil, err
			}
			lenWords = int(b[0]) | (int(b[1]) << 8) | (int(b[2]) << 16)
		}
		byteLen := lenWords * 4
		if byteLen <= 0 || byteLen > 16*1024*1024 {
			return nil, errors.New("invalid abridged length")
		}
		pkt := make([]byte, byteLen)
		if _, err := io.ReadFull(r, pkt); err != nil {
			return nil, err
		}
		return pkt, nil
	case tgModeIntermediate, tgModePadded:
		var lb [4]byte
		if _, err := io.ReadFull(r, lb[:]); err != nil {
			return nil, err
		}
		rawLen := int(binary.LittleEndian.Uint32(lb[:]) & 0x7FFFFFFF)
		if rawLen <= 0 || rawLen > 16*1024*1024 {
			return nil, errors.New("invalid intermediate length")
		}
		pkt := make([]byte, rawLen)
		if _, err := io.ReadFull(r, pkt); err != nil {
			return nil, err
		}
		return pkt, nil
	default:
		return nil, errors.New("unknown mode")
	}
}

func stripPaddedIntermediate(raw []byte) []byte {
	if len(raw) < 20 {
		return raw
	}
	authKeyID := binary.LittleEndian.Uint64(raw[0:8])
	if authKeyID == 0 {
		msgLen := int(binary.LittleEndian.Uint32(raw[16:20]))
		exact := 20 + msgLen
		if msgLen >= 0 && exact <= len(raw) {
			return raw[:exact]
		}
		return raw
	}
	if len(raw) < 24 {
		return raw
	}
	encLen := ((len(raw) - 24) / 16) * 16
	return raw[:24+encLen]
}

func frameMTProtoPacket(payload []byte, mode tgTransportMode) []byte {
	switch mode {
	case tgModeAbridged:
		words := len(payload) / 4
		if words < 127 {
			out := make([]byte, 1+len(payload))
			out[0] = byte(words)
			copy(out[1:], payload)
			return out
		}
		out := make([]byte, 4+len(payload))
		out[0] = 0x7F
		out[1] = byte(words)
		out[2] = byte(words >> 8)
		out[3] = byte(words >> 16)
		copy(out[4:], payload)
		return out
	default:
		out := make([]byte, 4+len(payload))
		binary.LittleEndian.PutUint32(out[:4], uint32(len(payload)))
		copy(out[4:], payload)
		return out
	}
}

func encodeFullPacket(payload []byte, seqNo int32) []byte {
	totalLen := len(payload) + 12
	buf := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(totalLen))
	binary.LittleEndian.PutUint32(buf[4:8], uint32(seqNo))
	copy(buf[8:totalLen-4], payload)
	crc := crc32.ChecksumIEEE(buf[:totalLen-4])
	binary.LittleEndian.PutUint32(buf[totalLen-4:], crc)
	return buf
}

func decodeFullPackets(data []byte) ([][]byte, bool) {
	if len(data) == 4 {
		return nil, false
	}
	var out [][]byte
	offset := 0
	for offset+12 <= len(data) {
		pLen := int(binary.LittleEndian.Uint32(data[offset : offset+4]))
		if pLen < 12 || offset+pLen > len(data) {
			if len(out) == 0 {
				return nil, false
			}
			return out, true
		}
		expCRC := binary.LittleEndian.Uint32(data[offset+pLen-4 : offset+pLen])
		actCRC := crc32.ChecksumIEEE(data[offset : offset+pLen-4])
		if expCRC != actCRC {
			if len(out) == 0 {
				return nil, false
			}
			return out, true
		}
		out = append(out, data[offset+8:offset+pLen-4])
		offset += pLen
	}
	return out, true
}

func (s *SocksServer) handleTelegramObfuscated(conn net.Conn, targetHost string, targetPort int, info *tgInitInfo) {
	baseEp, ok := tgDcMap[info.dcID]
	if !ok {
		baseEp = tgDcMap[2]
	}
	ep := baseEp
	if info.isMedia {
		ep.webHost = strings.Replace(baseEp.webHost, ".web.", "-1.web.", 1)
		ep.mainHost = baseEp.webHost
	}

	now := time.Now()
	s.tg.mu.Lock()
	skip := now.Before(s.tg.deadEdgeCooldown[targetHost]) || now.Before(s.tg.host404Cooldown[ep.webHost])
	s.tg.mu.Unlock()
	if skip {
		return
	}

	log.Printf("azarakhsh-gas tg-bridge: DC%d (%s:%d -> %s)", info.dcID, targetHost, targetPort, ep.webHost)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cr := &cipherReader{r: conn, stream: info.rxStream}
	var writeMu sync.Mutex
	var seqNo atomic.Int32
	var transientFails atomic.Int32
	var wg sync.WaitGroup

	sessionPermits := 4
	if len(s.pool.nodes) <= 1 && info.isMedia {
		sessionPermits = 2
	} else if len(s.pool.nodes) >= 2 && !info.isMedia {
		sessionPermits = 6
	}
	sem := make(chan struct{}, sessionPermits)

	deliver := func(replies [][]byte) {
		for _, rep := range replies {
			if len(rep) == 0 {
				continue
			}
			framed := frameMTProtoPacket(rep, info.mode)
			enc := make([]byte, len(framed))
			writeMu.Lock()
			info.txStream.XORKeyStream(enc, framed)
			_, err := conn.Write(enc)
			writeMu.Unlock()
			if err != nil {
				cancel()
				_ = conn.Close()
				return
			}
		}
	}

	for {
		rawPayload, err := readMTProtoPacket(cr, info.mode)
		if err != nil {
			break
		}
		payload := rawPayload
		if info.mode == tgModePadded {
			payload = stripPaddedIntermediate(rawPayload)
		}
		if len(payload) == 0 {
			continue
		}

		pktSeq := seqNo.Add(1) - 1
		isFast := !info.isMedia && len(payload) <= 2048

		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		if !s.tg.acquireSlot(ctx, len(s.pool.nodes), isFast, info.isMedia) {
			<-sem
			return
		}

		wg.Add(1)
		go func(pkt []byte, seq int32) {
			defer wg.Done()
			defer func() {
				s.tg.releaseSlot(info.isMedia)
				<-sem
			}()

			var markedLP atomic.Bool
			var lpTimer *time.Timer
			if !info.isMedia {
				lpTimer = time.AfterFunc(4*time.Second, func() {
					if markedLP.CompareAndSwap(false, true) {
						s.tg.activeLongPolls.Add(1)
					}
				})
			}
			defer func() {
				if lpTimer != nil {
					lpTimer.Stop()
				}
				if markedLP.Load() {
					for {
						cur := s.tg.activeLongPolls.Load()
						if cur <= 0 || s.tg.activeLongPolls.CompareAndSwap(cur, cur-1) {
							break
						}
					}
				}
			}()

			replies, was404 := s.relayTgDualMethod(ctx, info.dcID, ep, pkt, seq)
			if replies == nil && !was404 && ctx.Err() == nil {
				backoff := 150 * time.Millisecond
				if len(s.pool.nodes) <= 1 {
					backoff = 250 * time.Millisecond
				}
				select {
				case <-time.After(backoff):
				case <-ctx.Done():
					return
				}
				replies, was404 = s.relayTgDualMethod(ctx, info.dcID, ep, pkt, seq)
			}

			if replies == nil {
				if was404 {
					s.tg.mu.Lock()
					s.tg.deadEdge404Count[targetHost]++
					hits := s.tg.deadEdge404Count[targetHost]
					if seq == 0 || info.isMedia || targetPort == 5222 || hits >= 2 {
						s.tg.deadEdgeCooldown[targetHost] = time.Now().Add(180 * time.Second)
						delete(s.tg.deadEdge404Count, targetHost)
					}
					s.tg.host404Cooldown[ep.webHost] = time.Now().Add(30 * time.Second)
					s.tg.mu.Unlock()
					cancel()
					_ = conn.Close()
					return
				}
				failLimit := int32(3)
				if len(s.pool.nodes) <= 1 {
					failLimit = 6
				}
				if transientFails.Add(1) >= failLimit {
					cancel()
					_ = conn.Close()
				}
				return
			}

			transientFails.Store(0)
			if seq == 0 {
				s.tg.mu.Lock()
				delete(s.tg.deadEdge404Count, targetHost)
				s.tg.mu.Unlock()
			}
			deliver(replies)
		}(payload, pktSeq)
	}
	wg.Wait()
}

func (s *SocksServer) relayTgDualMethod(ctx context.Context, dcID int, ep tgDcEndpoint, payload []byte, seqNo int32) ([][]byte, bool) {
	s.tg.mu.Lock()
	pref, hasPref := s.tg.preferredMethod[ep.webHost]
	s.tg.mu.Unlock()
	if !hasPref {
		pref = tgMethodApiw1
	}
	order := []tgRelayMethod{tgMethodApiw1, tgMethodApiHttpFull}
	if pref == tgMethodApiHttpFull {
		order = []tgRelayMethod{tgMethodApiHttpFull, tgMethodApiw1}
	}

	headers := map[string]string{
		"Content-Type": "application/octet-stream",
		"Accept":       "*/*",
	}

	all404 := true
	tried := 0

	for _, m := range order {
		switch m {
		case tgMethodApiw1:
			tried++
			st, _, body, err := s.pool.Do(ctx, "https://"+ep.webHost+"/apiw1", "POST", headers, payload)
			if (err != nil || st == 404) && ep.mainHost != "" && st == 404 {
				st, _, body, err = s.pool.Do(ctx, "https://"+ep.mainHost+"/apiw1", "POST", headers, payload)
			}
			if err == nil && st >= 200 && st < 300 {
				s.tg.mu.Lock()
				s.tg.preferredMethod[ep.webHost] = tgMethodApiw1
				s.tg.mu.Unlock()
				if len(body) == 0 {
					return [][]byte{}, false
				}
				return [][]byte{body}, false
			}
			is404 := err == nil && st == 404
			if err != nil || st < 200 || st >= 300 {
				log.Printf("azarakhsh-gas tg-bridge apiw1 fail: DC%d host=%s st=%d err=%v", dcID, ep.webHost, st, err)
			}
			if !is404 {
				all404 = false
				if hasPref && pref == tgMethodApiw1 {
					return nil, false
				}
			}
		case tgMethodApiHttpFull:
			s.tg.mu.Lock()
			inCooldown := time.Now().Before(s.tg.apiHttpCooldown[dcID])
			s.tg.mu.Unlock()
			if inCooldown {
				continue
			}
			tried++
			fullBody := encodeFullPacket(payload, seqNo)
			st, _, body, err := s.pool.Do(ctx, "http://"+ep.ip+"/api", "POST", headers, fullBody)
			if err == nil && st >= 200 && st < 300 {
				s.tg.mu.Lock()
				s.tg.preferredMethod[ep.webHost] = tgMethodApiHttpFull
				delete(s.tg.apiHttpStreak, dcID)
				delete(s.tg.apiHttpCooldown, dcID)
				s.tg.mu.Unlock()
				if len(body) == 0 {
					return [][]byte{}, false
				}
				pkts, ok := decodeFullPackets(body)
				if ok {
					return pkts, false
				}
				all404 = false
				continue
			}
			if err != nil || st < 200 || st >= 300 {
				log.Printf("azarakhsh-gas tg-bridge api fail: DC%d ip=%s st=%d err=%v", dcID, ep.ip, st, err)
			}
			if err == nil && st == 404 {
				s.tg.mu.Lock()
				streak := s.tg.apiHttpStreak[dcID] + 1
				s.tg.apiHttpStreak[dcID] = streak
				cd := 5 * time.Minute
				if streak == 2 {
					cd = 15 * time.Minute
				} else if streak >= 3 {
					cd = 60 * time.Minute
				}
				s.tg.apiHttpCooldown[dcID] = time.Now().Add(cd)
				s.tg.mu.Unlock()
				continue
			}
			all404 = false
		}
	}
	return nil, tried > 0 && all404
}

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

func newPrefixConn(c net.Conn, prefix []byte) net.Conn {
	return &prefixConn{
		Conn: c,
		r:    io.MultiReader(bytes.NewReader(prefix), c),
	}
}
