package wg

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	// UDP socket buffers: the kernel default (~200KB) drops packets in bursts.
	udpSockBuf = 8 << 20
	// Packets per recvmmsg/sendmmsg. wireguard-go allocates one 64KB buffer
	// per slot per receive routine, so keep this small for phone RAM.
	obfsBatch = 32
)

// listenUDP opens a udp4 socket with large buffers and its batch wrapper.
func listenUDP(addr string) (net.PacketConn, *ipv4.PacketConn, error) {
	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return nil, nil, err
	}
	if uc, ok := pc.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(udpSockBuf)
		_ = uc.SetWriteBuffer(udpSockBuf)
	}
	return pc, ipv4.NewPacketConn(pc), nil
}

type wgEndpoint struct {
	ap netip.AddrPort
	ua *net.UDPAddr
}

func (e *wgEndpoint) ClearSrc()           {}
func (e *wgEndpoint) SrcToString() string { return "" }
func (e *wgEndpoint) DstToString() string { return e.ap.String() }
func (e *wgEndpoint) DstToBytes() []byte {
	b, _ := e.ap.MarshalBinary()
	return b
}
func (e *wgEndpoint) DstIP() netip.Addr { return e.ap.Addr() }
func (e *wgEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

// ObfsBind implements conn.Bind with Azarakhsh-native protocol mimicry
// (a short coherent QUIC / STUN / DTLS decoy burst before each handshake)
// and zero-drop UDP port roaming.
type ObfsBind struct {
	mu          sync.Mutex
	pc          net.PacketConn
	pc4         *ipv4.PacketConn
	gen         uint64
	closed      bool
	obfsEnabled bool
	// codec != nil: frame mode (every datagram AEAD-wrapped + padded + junk,
	// needs the matching wg-shim on the server). nil: legacy decoy mode that
	// works with a stock WireGuard server.
	codec *frameCodec
	// AmneziaWG parameters (Jc/Jmin/Jmax, S1/S2, H1..H4) when configured in .conf.
	awg AWGParams
	// Multi-endpoint failover list (if BackupEndpoint is configured).
	backups   []*net.UDPAddr
	backupIdx atomic.Uint32
	// Smart decoy rotation + sticky memory of the decoy kind that succeeded.
	decoyCursor   atomic.Uint32
	lastDecoyKind atomic.Int32
	lastGoodDecoy atomic.Int32
	// v103: diagnostics counters (nil = off). All telemetry methods are nil-safe.
	tm *telemetry
	// Fast recovery when cellular data drops/changes ("network is unreachable" send-err burst).
	consecSendErr   atomic.Uint32
	lastErrRebindNs atomic.Int64
}

type sendBatch struct {
	msgs  []ipv4.Message
	slots [][]byte
}

var sendBatchPool = sync.Pool{New: func() any {
	return &sendBatch{
		msgs:  make([]ipv4.Message, 0, obfsBatch),
		slots: make([][]byte, obfsBatch),
	}
}}

func NewObfsBind(obfsEnabled bool) *ObfsBind {
	b := &ObfsBind{obfsEnabled: obfsEnabled}
	b.lastDecoyKind.Store(-1)
	b.lastGoodDecoy.Store(-1)
	return b
}

func (b *ObfsBind) awgWrap(p []byte) []byte {
	if !b.awg.Enabled() || len(p) < 4 {
		return p
	}
	msgType := binary.LittleEndian.Uint32(p[:4])
	var pad int
	var newType uint32
	switch msgType {
	case 1:
		pad = b.awg.S1
		newType = b.awg.H1
	case 2:
		pad = b.awg.S2
		newType = b.awg.H2
	case 3:
		newType = b.awg.H3
	case 4:
		newType = b.awg.H4
	default:
		return p
	}
	if pad == 0 && newType == 0 {
		return p
	}
	out := make([]byte, pad+len(p))
	if pad > 0 {
		_, _ = rand.Read(out[:pad])
	}
	copy(out[pad:], p)
	if newType != 0 {
		binary.LittleEndian.PutUint32(out[pad:pad+4], newType)
	}
	return out
}

func (b *ObfsBind) awgUnwrap(p []byte) []byte {
	if !b.awg.Enabled() || len(p) < 4 {
		return p
	}
	tryStrip := func(pad int, h uint32, orig uint32) ([]byte, bool) {
		if len(p) < pad+4 {
			return nil, false
		}
		val := binary.LittleEndian.Uint32(p[pad : pad+4])
		want := orig
		if h != 0 {
			want = h
		}
		if val == want {
			binary.LittleEndian.PutUint32(p[pad:pad+4], orig)
			return p[pad:], true
		}
		return nil, false
	}
	if out, ok := tryStrip(b.awg.S1, b.awg.H1, 1); ok {
		return out
	}
	if out, ok := tryStrip(b.awg.S2, b.awg.H2, 2); ok {
		return out
	}
	if out, ok := tryStrip(0, b.awg.H3, 3); ok {
		return out
	}
	if out, ok := tryStrip(0, b.awg.H4, 4); ok {
		return out
	}
	return p
}

func (b *ObfsBind) Open(uport uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pc != nil {
		b.pc.Close()
		b.pc = nil
		b.pc4 = nil
	}
	b.closed = false
	pc, pc4, err := listenUDP(fmt.Sprintf("0.0.0.0:%d", uport))
	if err != nil && uport != 0 {
		pc, pc4, err = listenUDP("0.0.0.0:0")
	}
	if err != nil {
		return nil, 0, err
	}
	b.pc = pc
	b.pc4 = pc4
	b.gen++
	actualPort := uint16(pc.LocalAddr().(*net.UDPAddr).Port)

	var msgs []ipv4.Message
	recv := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		if len(msgs) != len(packets) {
			msgs = make([]ipv4.Message, len(packets))
			for i := range msgs {
				msgs[i].Buffers = make([][]byte, 1)
			}
		}
		for {
			b.mu.Lock()
			curPc4 := b.pc4
			curGen := b.gen
			isClosed := b.closed
			b.mu.Unlock()

			if isClosed || curPc4 == nil {
				return 0, net.ErrClosed
			}
			for i := range msgs {
				msgs[i].Buffers[0] = packets[i]
				msgs[i].Addr = nil
				msgs[i].N = 0
			}
			n, rerr := curPc4.ReadBatch(msgs, 0)
			if rerr != nil {
				b.mu.Lock()
				stillClosed := b.closed
				newGen := b.gen
				b.mu.Unlock()
				if stillClosed {
					return 0, net.ErrClosed
				}
				if newGen != curGen {
					// Socket rotated by Rebind(): continue reading seamlessly from the new socket
					continue
				}
				return 0, rerr
			}
			j := 0
			for i := 0; i < n; i++ {
				ua, ok := msgs[i].Addr.(*net.UDPAddr)
				if !ok {
					continue
				}
				ip4 := ua.IP.To4()
				if ip4 == nil {
					continue
				}
				data := packets[i][:msgs[i].N]
				if b.codec != nil {
					// Frame mode: authenticate + decrypt in place; junk frames and
					// anything that fails authentication are dropped silently.
					wire := len(data)
					pl, junk, oerr := b.codec.open(data)
					if oerr != nil {
						b.tm.rxBad(wire)
						continue
					}
					if junk || len(pl) == 0 {
						b.tm.rxJunkFrame(wire)
						continue
					}
					b.tm.rxOK(wire, pl)
					data = pl
				} else {
					data = b.awgUnwrap(data)
					if k := b.lastDecoyKind.Load(); k >= 0 {
						b.lastGoodDecoy.Store(k)
					}
					b.tm.rxOK(len(data), data)
				}
				if b.codec != nil || i != j {
					copy(packets[j], data)
				}
				sizes[j] = len(data)
				eps[j] = &wgEndpoint{ap: netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip4)), uint16(ua.Port)), ua: ua}
				j++
			}
			if j == 0 {
				continue
			}
			return j, nil
		}
	}
	return []conn.ReceiveFunc{recv}, actualPort, nil
}

// Rebind opens a fresh UDP4 socket on a new random source port without tearing down the WireGuard device.
func (b *ObfsBind) Rebind() error {
	newPc, newPc4, err := listenUDP("0.0.0.0:0")
	if err != nil {
		return err
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		newPc.Close()
		return net.ErrClosed
	}
	oldPc := b.pc
	b.pc = newPc
	b.pc4 = newPc4
	b.gen++
	b.mu.Unlock()
	if oldPc != nil {
		oldPc.Close()
	}
	b.tm.roam()
	return nil
}

// SetObfs switches the decoy bursts on/off at runtime (the handshake watchdog
// alternates them between attempts). No effect in frame mode.
// SetBackupEndpoints resolves optional backup endpoints for seamless failover.
func (b *ObfsBind) SetBackupEndpoints(eps []string) {
	var list []*net.UDPAddr
	for _, ep := range eps {
		if ua, err := net.ResolveUDPAddr("udp4", ep); err == nil {
			list = append(list, ua)
		}
	}
	b.mu.Lock()
	b.backups = list
	b.mu.Unlock()
}

// RotateEndpoint advances to the next backup endpoint (if multiple are configured).
func (b *ObfsBind) RotateEndpoint() {
	b.backupIdx.Add(1)
}

func (b *ObfsBind) activeDest(fallback *net.UDPAddr) *net.UDPAddr {
	b.mu.Lock()
	list := b.backups
	b.mu.Unlock()
	if len(list) <= 1 {
		return fallback
	}
	idx := int(b.backupIdx.Load()) % len(list)
	return list[idx]
}

func (b *ObfsBind) SetObfs(on bool) {
	b.mu.Lock()
	b.obfsEnabled = on
	b.mu.Unlock()
}

func (b *ObfsBind) Close() error {
	b.mu.Lock()
	b.closed = true
	pc := b.pc
	b.pc = nil
	b.pc4 = nil
	b.mu.Unlock()
	if pc != nil {
		return pc.Close()
	}
	return nil
}

func (b *ObfsBind) SetMark(mark uint32) error { return nil }

func (b *ObfsBind) noteSendResult(err error) {
	if err == nil {
		b.consecSendErr.Store(0)
		return
	}
	b.tm.sendErr(err)
	if b.consecSendErr.Add(1) >= 3 {
		now := time.Now().UnixNano()
		prev := b.lastErrRebindNs.Load()
		if now-prev >= int64(3*time.Second) && b.lastErrRebindNs.CompareAndSwap(prev, now) {
			b.consecSendErr.Store(0)
			go func() {
				_ = b.Rebind()
			}()
		}
	}
}

func (b *ObfsBind) sendInitJunkOrDecoys(pc net.PacketConn, dst *net.UDPAddr, pkt []byte, obfs bool) {
	if !isDecoyTarget(pkt) {
		return
	}
	if b.awg.Enabled() && b.awg.Jc > 0 {
		for j := 0; j < b.awg.Jc; j++ {
			jn := b.awg.Jmin
			if b.awg.Jmax > b.awg.Jmin {
				jn += fastInt(b.awg.Jmax - b.awg.Jmin + 1)
			}
			if jn > 0 {
				jp := make([]byte, jn)
				_, _ = rand.Read(jp)
				_, _ = pc.WriteTo(jp, dst)
			}
		}
		return
	}
	if obfs {
		b.maybeSendDecoys(pc, dst, pkt)
	}
}

func (b *ObfsBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	pc := b.pc
	pc4 := b.pc4
	obfs := b.obfsEnabled
	b.mu.Unlock()
	if pc == nil || pc4 == nil {
		return net.ErrClosed
	}
	we, ok := ep.(*wgEndpoint)
	if !ok {
		return errors.New("invalid endpoint")
	}
	if b.codec != nil {
		err := b.sendFramed(pc, pc4, we.ua, bufs)
		b.noteSendResult(err)
		return err
	}

	if len(bufs) == 1 {
		dst := b.activeDest(we.ua)
		b.sendInitJunkOrDecoys(pc, dst, bufs[0], obfs)
		wirePkt := b.awgWrap(bufs[0])
		_, err := pc.WriteTo(wirePkt, dst)
		if err == nil {
			b.tm.txWG(len(bufs[0]), bufs[0])
			if obfs && isDecoyTarget(bufs[0]) {
				dup := append([]byte(nil), wirePkt...)
				go func() {
					time.Sleep(8 * time.Millisecond)
					_, _ = pc.WriteTo(dup, dst)
				}()
			}
		}
		b.noteSendResult(err)
		return err
	}

	// Several packets: send them with one sendmmsg. Packets that need decoys
	// or AWG junk in front of them flush the pending batch first so the
	// on-wire order is unchanged.
	sb := sendBatchPool.Get().(*sendBatch)
	sb.msgs = sb.msgs[:0]
	if cap(sb.slots) < len(bufs) {
		sb.slots = make([][]byte, len(bufs))
	}
	msgs := sb.msgs
	slots := sb.slots[:len(bufs)]
	defer func() {
		clear(slots)
		sb.msgs = msgs[:0]
		sendBatchPool.Put(sb)
	}()
	flush := func() error {
		for len(msgs) > 0 {
			n, err := pc4.WriteBatch(msgs, 0)
			if err != nil {
				return err
			}
			if n <= 0 {
				return io.ErrShortWrite
			}
			msgs = msgs[n:]
		}
		return nil
	}
	for i, buf := range bufs {
		dst := b.activeDest(we.ua)
		if isDecoyTarget(buf) && (obfs || (b.awg.Enabled() && b.awg.Jc > 0)) {
			if err := flush(); err != nil {
				return err
			}
			b.sendInitJunkOrDecoys(pc, dst, buf, obfs)
		}
		wirePkt := b.awgWrap(buf)
		slots[i] = wirePkt
		b.tm.txWG(len(buf), buf)
		msgs = append(msgs, ipv4.Message{Buffers: slots[i : i+1], Addr: dst})
	}
	err := flush()
	b.noteSendResult(err)
	return err
}

// isDecoyTarget reports whether maybeSendDecoys may act on this packet:
// only a WireGuard handshake initiation (148 bytes, type 1). Keepalives and
// data packets never get decoys: a decoy in the middle of an established flow
// is a stronger anomaly than the flow itself.
func isDecoyTarget(p []byte) bool {
	return len(p) == 148 && p[0] == 1 && p[1] == 0 && p[2] == 0 && p[3] == 0
}

func (b *ObfsBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		ua, rerr := net.ResolveUDPAddr("udp4", s)
		if rerr != nil {
			return nil, rerr
		}
		ip4 := ua.IP.To4()
		if ip4 == nil {
			return nil, fmt.Errorf("non-ipv4 endpoint: %s", s)
		}
		ap = netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip4)), uint16(ua.Port))
		return &wgEndpoint{ap: ap, ua: ua}, nil
	}
	ua := net.UDPAddrFromAddrPort(ap)
	return &wgEndpoint{ap: ap, ua: ua}, nil
}

func (b *ObfsBind) BatchSize() int { return obfsBatch }

// maybeSendDecoys injects a few protocol-mimicking UDP packets in front of a
// WireGuard Handshake Initiation. All decoys of one handshake share ONE
// protocol (QUIC, STUN or DTLS): a flow that starts with QUIC + STUN + DTLS
// in a row looks like nothing real, and a DPI that classifies a flow from its
// first packets could block that 5-tuple for good (v100).
func (b *ObfsBind) maybeSendDecoys(pc net.PacketConn, dst *net.UDPAddr, wgPkt []byte) {
	if !isDecoyTarget(wgPkt) {
		return
	}
	kind := int(b.lastGoodDecoy.Load())
	if kind < 0 {
		kind = int((b.decoyCursor.Add(1) - 1) % 3)
	} else {
		// Clear sticky after reading so if this attempt stalls, next attempt rotates.
		b.lastGoodDecoy.Store(-1)
	}
	b.lastDecoyKind.Store(int32(kind))
	count := 1 + randInt(2) // 1 or 2 decoys
	for i := 0; i < count; i++ {
		_, _ = pc.WriteTo(buildDecoyPacket(kind), dst)
		time.Sleep(time.Duration(2+randInt(4)) * time.Millisecond)
	}
	b.tm.decoy(count)
}

func buildDecoyPacket(kind int) []byte {
	switch kind {
	case 0:
		// QUIC v1/v2 Initial-like packet. RFC 9000: a client Initial datagram is
		// padded to at least 1200 bytes, anything shorter is an obvious fake.
		total := 1200 + randInt(53)
		pkt := make([]byte, total)
		_, _ = rand.Read(pkt)
		pkt[0] = 0xC0 | (pkt[0] & 0x0F)
		if randInt(2) == 0 {
			binary.BigEndian.PutUint32(pkt[1:5], 0x00000001) // QUIC v1
		} else {
			binary.BigEndian.PutUint32(pkt[1:5], 0x6b3343cf) // QUIC v2
		}
		pkt[5] = 8 // DCID len
		if total > 64 {
			pkt[14] = 8     // SCID len
			pkt[23] = 0x00  // Token len = 0
			pkt[24] = 0x44  // Length (varint 2-byte)
			pkt[25] = 0x00
			pkt[30] = 0x06  // QUIC CRYPTO frame
			pkt[31] = 0x00  // offset 0
			pkt[32] = 0x41  // length
			pkt[34] = 0x01  // TLS ClientHello
			pkt[38] = 0x03  // TLS 1.2 legacy version 0x0303
			pkt[39] = 0x03
		}
		return pkt
	case 1:
		// STUN Binding Request-like packet (44..96 bytes, 4-byte aligned)
		attrLen := (6 + randInt(14)) * 4
		pkt := make([]byte, 20+attrLen)
		_, _ = rand.Read(pkt)
		binary.BigEndian.PutUint16(pkt[0:2], 0x0001) // Binding Request
		binary.BigEndian.PutUint16(pkt[2:4], uint16(attrLen))
		binary.BigEndian.PutUint32(pkt[4:8], 0x2112A442) // Magic Cookie
		return pkt
	default:
		// DTLS 1.2 Record-like packet (56..140 bytes)
		bodyLen := 43 + randInt(85)
		pkt := make([]byte, 13+bodyLen)
		_, _ = rand.Read(pkt)
		if randInt(2) == 0 {
			pkt[0] = 0x16 // Handshake
		} else {
			pkt[0] = 0x17 // Application Data
		}
		pkt[1] = 0xFE
		pkt[2] = 0xFD
		binary.BigEndian.PutUint16(pkt[3:5], 0)
		binary.BigEndian.PutUint16(pkt[11:13], uint16(bodyLen))
		return pkt
	}
}

func randInt(n int) int {
	return fastInt(n)
}
