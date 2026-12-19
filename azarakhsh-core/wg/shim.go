package wg

import (
	"context"
	"errors"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// The wg-shim runs on the server next to the real WireGuard server. It
// listens on a public UDP port (e.g. 443), authenticates and unwraps the
// frames sent by the client (see obfs_frame.go), hands the plain WireGuard
// packet to the real server, and wraps the replies the same way.
//
// Frames that fail authentication are dropped without any answer, so an
// active prober sees a silent UDP port. Every client source address gets its
// own upstream socket, so the client's UDP port roaming (-wg-roam) keeps
// working: WireGuard simply sees the new source port.
const (
	shimMaxSessions = 2048
	shimIdle        = 90 * time.Second
	shimPumpBufSize = 4096
)

type shimSession struct {
	up   *net.UDPConn
	last atomic.Int64 // unix nanoseconds of the last packet in either direction
}

type shim struct {
	pc       net.PacketConn
	upstream *net.UDPAddr
	codec    *frameCodec
	verbose  bool

	mu   sync.RWMutex
	sess map[string]*shimSession
}

// RunShim blocks until ctx is cancelled.
func RunShim(ctx context.Context, listenAddr, upstreamAddr, secret string, verbose bool) error {
	s, err := newShim(listenAddr, upstreamAddr, secret, verbose)
	if err != nil {
		return err
	}
	log.Printf("azx-wg-shim listening on %s -> %s", s.pc.LocalAddr(), s.upstream)
	return s.serve(ctx)
}

func newShim(listenAddr, upstreamAddr, secret string, verbose bool) (*shim, error) {
	codec, err := newFrameCodec(secret)
	if err != nil {
		return nil, err
	}
	up, err := net.ResolveUDPAddr("udp", upstreamAddr)
	if err != nil {
		return nil, err
	}
	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	if uc, ok := pc.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(udpSockBuf)
		_ = uc.SetWriteBuffer(udpSockBuf)
	}
	return &shim{pc: pc, upstream: up, codec: codec, verbose: verbose, sess: make(map[string]*shimSession)}, nil
}

func (s *shim) serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.pc.Close()
	}()
	go s.janitor(ctx)
	defer s.closeAll()

	buf := make([]byte, 65535)
	for {
		n, from, err := s.pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		payload, junk, oerr := s.codec.open(buf[:n])
		if oerr != nil || junk || len(payload) == 0 {
			continue // not ours / junk: silence
		}
		sess := s.session(from)
		if sess == nil {
			continue
		}
		sess.last.Store(time.Now().UnixNano())
		_, _ = sess.up.Write(payload)
	}
}

func (s *shim) session(from net.Addr) *shimSession {
	key := from.String()
	s.mu.RLock()
	ss, ok := s.sess[key]
	s.mu.RUnlock()
	if ok {
		return ss
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ss, ok := s.sess[key]; ok {
		return ss
	}
	if len(s.sess) >= shimMaxSessions {
		return nil
	}
	up, err := net.DialUDP("udp", nil, s.upstream)
	if err != nil {
		return nil
	}
	ss = &shimSession{up: up}
	ss.last.Store(time.Now().UnixNano())
	s.sess[key] = ss
	if s.verbose {
		log.Printf("azx-wg-shim new client %s", key)
	}
	go s.pump(key, ss, from)
	return ss
}

// pump copies the WireGuard server's replies back to the client, wrapped.
func (s *shim) pump(key string, ss *shimSession, client net.Addr) {
	defer s.drop(key, ss)
	buf := make([]byte, shimPumpBufSize)
	for {
		n, err := ss.up.Read(buf)
		if err != nil {
			return
		}
		ss.last.Store(time.Now().UnixNano())
		p := buf[:n]
		if isHandshakeResp(p) {
			for _, jf := range s.codec.junkFrames(1 + fastInt(2)) {
				_, _ = s.pc.WriteTo(jf, client)
				time.Sleep(time.Duration(1+fastInt(4)) * time.Millisecond)
			}
		}
		_, _ = s.pc.WriteTo(s.codec.wrap(p), client)
		if jf := s.codec.maybeJunk(); jf != nil {
			_, _ = s.pc.WriteTo(jf, client)
		}
	}
}

func (s *shim) drop(key string, ss *shimSession) {
	s.mu.Lock()
	if s.sess[key] == ss {
		delete(s.sess, key)
	}
	s.mu.Unlock()
	_ = ss.up.Close()
}

func (s *shim) janitor(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cutoff := time.Now().Add(-shimIdle).UnixNano()
			var stale []*shimSession
			s.mu.Lock()
			for k, ss := range s.sess {
				if ss.last.Load() < cutoff {
					delete(s.sess, k)
					stale = append(stale, ss)
				}
			}
			s.mu.Unlock()
			for _, ss := range stale {
				_ = ss.up.Close() // pump exits on the read error
			}
		}
	}
}

func (s *shim) closeAll() {
	s.mu.Lock()
	all := make([]*shimSession, 0, len(s.sess))
	for k, ss := range s.sess {
		all = append(all, ss)
		delete(s.sess, k)
	}
	s.mu.Unlock()
	for _, ss := range all {
		_ = ss.up.Close()
	}
}
