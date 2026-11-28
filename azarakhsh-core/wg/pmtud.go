package wg

import (
	"net"
	"syscall"
	"time"
)

// DiscoverMTU probes the local route toward endpoint and returns a safe,
// high-throughput WireGuard MTU without exceeding frameMaxTotal (1400) or
// typical mobile/PPPoE path MTUs.
func DiscoverMTU(endpoint string, isFrame bool, fallback int) int {
	if fallback < 576 {
		fallback = 1300
	}
	ua, err := net.ResolveUDPAddr("udp4", endpoint)
	if err != nil {
		return fallback
	}
	c, err := net.DialUDP("udp4", nil, ua)
	if err != nil {
		return fallback
	}
	defer c.Close()

	_ = c.SetWriteDeadline(time.Now().Add(80 * time.Millisecond))
	raw, rerr := c.SyscallConn()
	if rerr == nil {
		_ = raw.Control(func(fd uintptr) {
			// IP_MTU_DISCOVER (10) = IP_PMTUDISC_DO (2) on Linux/Android
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, 10, 2)
		})
	}

	candidates := []int{1280, 1240}
	if isFrame {
		// Frame mode adds 32B WG + 31B AEAD frame overhead; 1240 stays safely under
		// mobile carrier / PPPoE / CGNAT MTUs so uploads never fragment or stall.
		candidates = []int{1240, 1200}
	}
	for _, mtu := range candidates {
		// Probe with the real outer UDP payload size (inner MTU + 32B WG + optional 31B frame).
		probeSize := mtu + 32
		if isFrame {
			probeSize += frameOverhead
		}
		if probeSize < 512 {
			probeSize = 512
		}
		buf := make([]byte, probeSize)
		if _, werr := c.Write(buf); werr == nil {
			return mtu
		}
	}
	return fallback
}
