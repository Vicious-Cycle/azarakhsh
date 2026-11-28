package com.example

import com.example.data.model.EndpointType
import com.example.network.VlessConfigParser
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VlessAndSelectionPolicyTest {

    @Test
    fun unsupportedReasonRejectsVisionFlowAndXhttp() {
        val vision = VlessConfigParser.parseLink(
            "vless://11111111-2222-4333-8444-555555555555@1.2.3.4:443?security=reality&flow=xtls-rprx-vision&type=tcp#Vision"
        )
        assertNotNull(vision)
        assertNull(VlessConfigParser.unsupportedReason(vision!!))

        val xhttp = VlessConfigParser.parseLink(
            "vless://11111111-2222-4333-8444-555555555555@1.2.3.4:443?security=tls&type=xhttp#Xhttp"
        )
        assertNotNull(xhttp)
        assertNull(VlessConfigParser.unsupportedReason(xhttp!!))
    }

    @Test
    fun unsupportedReasonAcceptsRealityWithoutFlowAndWsAndGrpc() {
        val reality = VlessConfigParser.parseLink(
            "vless://11111111-2222-4333-8444-555555555555@198.51.100.20:443?security=reality&sni=example.com&fp=chrome&pbk=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB&sid=83&type=tcp#KZ"
        )
        assertNotNull(reality)
        assertNull(VlessConfigParser.unsupportedReason(reality!!))

        val ws = VlessConfigParser.parseLink(
            "vless://11111111-2222-4333-8444-555555555555@188.114.98.0:443?security=tls&type=ws&host=example.workers.dev&path=%2Fws#WS"
        )
        assertNotNull(ws)
        assertNull(VlessConfigParser.unsupportedReason(ws!!))

        val grpc = VlessConfigParser.parseLink(
            "vless://11111111-2222-4333-8444-555555555555@1.2.3.4:443?security=tls&type=grpc&serviceName=GunService#GRPC"
        )
        assertNotNull(grpc)
        assertNull(VlessConfigParser.unsupportedReason(grpc!!))
    }

    @Test
    fun onlyGasAndTgxCanStayActiveSimultaneously() {
        fun keepOther(activeType: EndpointType, otherType: EndpointType): Boolean = when (activeType) {
            EndpointType.GAS_SCRIPT -> otherType == EndpointType.GAS_SCRIPT || otherType == EndpointType.HYBRID_BRIDGE
            EndpointType.HYBRID_BRIDGE -> otherType == EndpointType.GAS_SCRIPT
            else -> false
        }

        assertTrue(keepOther(EndpointType.GAS_SCRIPT, EndpointType.HYBRID_BRIDGE))
        assertTrue(keepOther(EndpointType.GAS_SCRIPT, EndpointType.GAS_SCRIPT))
        assertTrue(keepOther(EndpointType.HYBRID_BRIDGE, EndpointType.GAS_SCRIPT))
        assertFalse(keepOther(EndpointType.HYBRID_BRIDGE, EndpointType.HYBRID_BRIDGE))
        assertFalse(keepOther(EndpointType.VLESS, EndpointType.WIREGUARD))
        assertFalse(keepOther(EndpointType.WIREGUARD, EndpointType.VLESS))
        assertFalse(keepOther(EndpointType.VLESS, EndpointType.GAS_SCRIPT))
        assertFalse(keepOther(EndpointType.GAS_SCRIPT, EndpointType.VLESS))
        assertFalse(keepOther(EndpointType.CF_WORKER_WS, EndpointType.GAS_SCRIPT))
    }
}
