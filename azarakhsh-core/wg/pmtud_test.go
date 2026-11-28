package wg

import (
	"net"
	"testing"
)

func TestDiscoverMTU(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	mtu := DiscoverMTU(pc.LocalAddr().String(), false, 1380)
	if mtu < 1200 || mtu > 1420 {
		t.Fatalf("unexpected discovered mtu: %d", mtu)
	}
	frameMTU := DiscoverMTU(pc.LocalAddr().String(), true, 1240)
	if frameMTU < 1200 || frameMTU > 1360 {
		t.Fatalf("unexpected discovered frame mtu: %d", frameMTU)
	}
}
