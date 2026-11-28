// ==============================================================================
// Azarakhsh DNS Tunnel Engine
// ==============================================================================
package handlers

import (
	"net"

	Enums "azarakhsh-core/dnstunnel/enums"
	VpnProto "azarakhsh-core/dnstunnel/vpnproto"
)

func init() {
	RegisterHandler(Enums.PACKET_SESSION_BUSY, handleSessionBusy)
	RegisterHandler(Enums.PACKET_ERROR_DROP, handleErrorDrop)
}

func handleSessionBusy(c ClientContext, packet VpnProto.Packet, addr *net.UDPAddr) error {
	return c.HandleSessionBusy()
}

func handleErrorDrop(c ClientContext, packet VpnProto.Packet, addr *net.UDPAddr) error {
	return c.HandleErrorDrop(packet)
}
