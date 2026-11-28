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
	RegisterHandler(Enums.PACKET_MTU_UP_RES, handleMTUResponse)
	RegisterHandler(Enums.PACKET_MTU_DOWN_RES, handleMTUResponse)
}

func handleMTUResponse(c ClientContext, packet VpnProto.Packet, addr *net.UDPAddr) error {
	return c.HandleMTUResponse(packet)
}
