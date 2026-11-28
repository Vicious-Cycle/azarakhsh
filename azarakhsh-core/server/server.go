package server

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	mrand "math/rand/v2"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"azarakhsh-core/proto"
)

const (
	maxSessions          = 512
	maxStreamsPerSession = 256
	maxSeenStreams       = 100000
	downRingSize         = 32 // recent down frames re-sent after a downlink reconnect
	streamInQueue        = 64
	deliverTimeout       = 15 * time.Second
)

// srvStream is one proxied TCP connection. Frames reach it strictly in order
// (proto.Reorder) through the `in` queue, so DATA that arrives before the
// target dial finished is no longer lost.
type srvStream struct {
	id    uint32
	ordMu sync.Mutex // guards ro and in-order delivery into `in`
	ro    *proto.Reorder
	in    chan *proto.Frame
	done  chan struct{}
	once  sync.Once
	cmu   sync.Mutex // guards conn
	conn  net.Conn
}

func newSrvStream(id uint32) *srvStream {
	return &srvStream{
		id:   id,
		ro:   proto.NewReorder(1, 512),
		in:   make(chan *proto.Frame, streamInQueue),
		done: make(chan struct{}),
	}
}

func (st *srvStream) close() {
	st.once.Do(func() {
		close(st.done)
		st.cmu.Lock()
		c := st.conn
		st.cmu.Unlock()
		if c != nil {
			_ = c.Close()
		}
	})
}

type sessionBox struct {
	idHex   string
	idBytes [16]byte
	dead    chan struct{} // closed by the reaper

	lastSeen atomic.Int64

	mu      sync.Mutex
	streams map[uint32]*srvStream
	seen    map[uint32]struct{} // every stream id ever opened: stops SYN replay
	ring    [downRingSize]*proto.Frame
	ringPos int
	dlCancel context.CancelFunc
	dlDone   chan struct{}

	downCh chan *proto.Frame
}

func (sb *sessionBox) touch() { sb.lastSeen.Store(time.Now().UnixNano()) }

func (sb *sessionBox) pushRing(f *proto.Frame) {
	sb.mu.Lock()
	sb.ring[sb.ringPos%downRingSize] = f
	sb.ringPos++
	sb.mu.Unlock()
}

func (sb *sessionBox) ringSnapshot() []*proto.Frame {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	n := sb.ringPos
	if n > downRingSize {
		n = downRingSize
	}
	out := make([]*proto.Frame, 0, n)
	for i := sb.ringPos - n; i < sb.ringPos; i++ {
		out = append(out, sb.ring[i%downRingSize])
	}
	return out
}

var srvReadPool = sync.Pool{New: func() any { b := make([]byte, proto.MaxChunkSize); return &b }}

type Server struct {
	keys *proto.Keys
	// AllowPrivate lets clients reach loopback / private / link-local addresses
	// through the tunnel. Keep it false on a public server (SSRF protection).
	AllowPrivate bool

	mu       sync.Mutex
	sessions map[string]*sessionBox
}

func New(secret string) (*Server, error) {
	keys, err := proto.DeriveKeys(secret)
	if err != nil {
		return nil, err
	}
	s := &Server{
		keys:     keys,
		sessions: make(map[string]*sessionBox),
	}
	go s.reaperLoop()
	return s, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/u", s.handleUplink)
	mux.HandleFunc("/d", s.handleDownlink)
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	return mux
}

func (s *Server) authOK(sidHex, token string) bool {
	return len(sidHex) == 32 && s.keys.CheckSessionToken(sidHex, token)
}

func (s *Server) getOrCreateSession(sidHex string) *sessionBox {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sb, ok := s.sessions[sidHex]; ok {
		sb.touch()
		return sb
	}
	if len(s.sessions) >= maxSessions {
		return nil
	}
	raw, err := hex.DecodeString(sidHex)
	if err != nil || len(raw) != 16 {
		return nil
	}
	sb := &sessionBox{
		idHex:   sidHex,
		dead:    make(chan struct{}),
		streams: make(map[uint32]*srvStream),
		seen:    make(map[uint32]struct{}),
		downCh:  make(chan *proto.Frame, 1024),
	}
	copy(sb.idBytes[:], raw)
	sb.touch()
	s.sessions[sidHex] = sb
	return sb
}

func (s *Server) handleUplink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	sidHex := q.Get("s")
	if !s.authOK(sidHex, q.Get("t")) {
		http.NotFound(w, r)
		return
	}
	sb := s.getOrCreateSession(sidHex)
	if sb == nil {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	defer r.Body.Close()

	for {
		f, err := proto.ReadEncryptedFrame(r.Body, s.keys.AEAD)
		if err != nil {
			break
		}
		if f.SessionID != sb.idBytes {
			continue // frame belongs to a different session
		}
		sb.touch()
		s.processFrame(sb, f)
	}
	w.WriteHeader(http.StatusNoContent)
}

func nextPing() time.Duration {
	return 12*time.Second + time.Duration(mrand.IntN(8000))*time.Millisecond
}

func (s *Server) writeDown(w http.ResponseWriter, fl http.Flusher, f *proto.Frame, pad int) error {
	if err := proto.WriteEncryptedFrame(w, s.keys.AEAD, f, pad); err != nil {
		return err
	}
	if fl != nil {
		fl.Flush()
	}
	return nil
}

// maxDownBatch frames are written between flushes. It stays below
// downRingSize so every frame of a failed batch is still in the resend ring.
const maxDownBatch = 16

// writeDownBatch writes `first` plus whatever is already queued, then flushes
// once, instead of one Flush (one TCP/TLS write) per frame.
func (s *Server) writeDownBatch(w http.ResponseWriter, fl http.Flusher, sb *sessionBox, first *proto.Frame) error {
	f := first
	for i := 0; ; i++ {
		sb.pushRing(f) // before writing: a failed write must stay recoverable
		if err := proto.WriteEncryptedFrame(w, s.keys.AEAD, f, 16); err != nil {
			return err
		}
		if i+1 >= maxDownBatch {
			break
		}
		select {
		case f = <-sb.downCh:
			continue
		default:
		}
		break
	}
	if fl != nil {
		fl.Flush()
	}
	return nil
}

func (s *Server) handleDownlink(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sidHex := q.Get("s")
	if !s.authOK(sidHex, q.Get("t")) {
		http.NotFound(w, r)
		return
	}
	sb := s.getOrCreateSession(sidHex)
	if sb == nil {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}

	// A new downlink replaces the previous one, so two handlers never compete
	// for the same frames.
	ctx, cancel := context.WithCancel(r.Context())
	myDone := make(chan struct{})
	sb.mu.Lock()
	prevCancel, prevDone := sb.dlCancel, sb.dlDone
	sb.dlCancel, sb.dlDone = cancel, myDone
	sb.mu.Unlock()
	if prevCancel != nil {
		prevCancel()
		select {
		case <-prevDone:
		case <-time.After(2 * time.Second):
		}
	}
	defer close(myDone)
	defer cancel()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush() // send headers right away
	}

	// Re-send recent frames: the previous connection may have died with data
	// in flight. The client drops duplicates by sequence number.
	for _, f := range sb.ringSnapshot() {
		if err := s.writeDown(w, flusher, f, 16); err != nil {
			return
		}
	}

	timer := time.NewTimer(nextPing())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sb.dead:
			return
		case f := <-sb.downCh:
			if err := s.writeDownBatch(w, flusher, sb, f); err != nil {
				return
			}
		case <-timer.C:
			sb.touch()
			if err := s.writeDown(w, flusher, &proto.Frame{Flags: proto.FlagPING}, 8); err != nil {
				return
			}
			timer.Reset(nextPing())
		}
	}
}

func (s *Server) processFrame(sb *sessionBox, f *proto.Frame) {
	if f.StreamID == 0 {
		return
	}
	if f.Flags&proto.FlagSYN != 0 {
		s.openStream(sb, f)
		return
	}
	if f.Flags&(proto.FlagDATA|proto.FlagFIN) == 0 {
		return
	}
	sb.mu.Lock()
	st := sb.streams[f.StreamID]
	sb.mu.Unlock()
	if st == nil {
		return
	}

	st.ordMu.Lock()
	defer st.ordMu.Unlock()
	ready, err := st.ro.Push(f)
	if err != nil {
		st.close()
		return
	}
	for _, rf := range ready {
		select {
		case st.in <- rf:
		case <-st.done:
			return
		case <-time.After(deliverTimeout):
			st.close()
			return
		}
	}
}

func (s *Server) openStream(sb *sessionBox, f *proto.Frame) {
	target := string(f.Payload)
	sb.mu.Lock()
	if _, dup := sb.seen[f.StreamID]; dup {
		sb.mu.Unlock()
		return // replayed or duplicate SYN
	}
	if len(sb.seen) >= maxSeenStreams || len(sb.streams) >= maxStreamsPerSession {
		sb.seen[f.StreamID] = struct{}{}
		sb.mu.Unlock()
		s.enqueueDown(sb, &proto.Frame{Flags: proto.FlagFIN, StreamID: f.StreamID, Seq: 1}, nil)
		return
	}
	sb.seen[f.StreamID] = struct{}{}
	st := newSrvStream(f.StreamID)
	sb.streams[f.StreamID] = st
	sb.mu.Unlock()
	go s.runStream(sb, st, target)
}

func (s *Server) runStream(sb *sessionBox, st *srvStream, target string) {
	var downSeq uint32
	sendFIN := func() {
		downSeq++
		s.enqueueDown(sb, &proto.Frame{Flags: proto.FlagFIN, StreamID: st.id, Seq: downSeq}, nil)
	}
	defer func() {
		st.close()
		sb.mu.Lock()
		delete(sb.streams, st.id)
		sb.mu.Unlock()
	}()

	conn, err := s.dialTarget(target)
	if err != nil {
		sendFIN()
		return
	}
	st.cmu.Lock()
	st.conn = conn
	st.cmu.Unlock()
	select {
	case <-st.done: // closed while dialing
		_ = conn.Close()
		return
	default:
	}

	go s.streamWriter(st, conn)

	bp := srvReadPool.Get().(*[]byte)
	defer srvReadPool.Put(bp)
	buf := *bp
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			p := make([]byte, n)
			copy(p, buf[:n])
			downSeq++
			// Blocks while the client is slow: that is the backpressure
			// (the target's TCP window fills up). Nothing is dropped.
			s.enqueueDown(sb, &proto.Frame{
				Flags:    proto.FlagDATA,
				StreamID: st.id,
				Seq:      downSeq,
				Payload:  p,
			}, st.done)
		}
		if err != nil {
			break
		}
	}
	sendFIN()
}

func (s *Server) streamWriter(st *srvStream, conn net.Conn) {
	for {
		select {
		case <-st.done:
			return
		case f := <-st.in:
			if len(f.Payload) > 0 {
				_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
				if _, err := conn.Write(f.Payload); err != nil {
					st.close()
					return
				}
			}
			if f.Flags&proto.FlagFIN != 0 {
				st.close()
				return
			}
		}
	}
}

// enqueueDown blocks until the frame is queued, the stream is closed (abort)
// or the session is reaped.
func (s *Server) enqueueDown(sb *sessionBox, f *proto.Frame, abort <-chan struct{}) bool {
	f.SessionID = sb.idBytes
	select {
	case sb.downCh <- f:
		return true
	case <-abort:
		return false
	case <-sb.dead:
		return false
	}
}

func (s *Server) dialTarget(target string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("azarakhsh: bad port")
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) > 4 {
		ips = ips[:4]
	}
	d := net.Dialer{Timeout: 8 * time.Second}
	lastErr := errors.New("azarakhsh: no usable address")
	for _, ip := range ips {
		// Resolve once, check, and dial the IP itself (no DNS rebinding).
		if !s.AllowPrivate && isBlockedIP(ip) {
			lastErr = errors.New("azarakhsh: blocked address")
			continue
		}
		c, err := d.Dial("tcp", net.JoinHostPort(ip.String(), portStr))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func isBlockedIP(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 0 || ip4[0] >= 240 {
			return true
		}
		if ip4[0] == 100 && ip4[1]&0xC0 == 64 { // 100.64.0.0/10 CGNAT
			return true
		}
	}
	return false
}

func (s *Server) reaperLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		cutoff := time.Now().Add(-3 * time.Minute).UnixNano()
		var dead []*sessionBox
		s.mu.Lock()
		for k, sb := range s.sessions {
			if sb.lastSeen.Load() < cutoff {
				dead = append(dead, sb)
				delete(s.sessions, k)
			}
		}
		s.mu.Unlock()
		for _, sb := range dead {
			close(sb.dead)
			sb.mu.Lock()
			list := make([]*srvStream, 0, len(sb.streams))
			for _, st := range sb.streams {
				list = append(list, st)
			}
			sb.mu.Unlock()
			for _, st := range list {
				st.close()
			}
		}
	}
}

func ListenAndServe(addr, secret, certFile, keyFile string, allowPrivate bool) error {
	srv, err := New(secret)
	if err != nil {
		return err
	}
	srv.AllowPrivate = allowPrivate
	hs := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if certFile != "" && keyFile != "" {
		return hs.ListenAndServeTLS(certFile, keyFile)
	}
	return hs.ListenAndServe()
}
