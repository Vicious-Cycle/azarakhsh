package com.example

import com.example.network.VlessUdpRelay
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class PureKotlinTunTest {

    @Test
    fun vlessUdpRelayBuildsValidIpv4UdpReplyWithoutJni() {
        val req = ByteArray(28)
        req[0] = 0x45.toByte()
        req[4] = 0x12
        req[5] = 0x34
        req[9] = 17.toByte()
        // src = 10.88.0.2, dst = 8.8.8.8
        req[12] = 10; req[13] = 88; req[14] = 0; req[15] = 2
        req[16] = 8; req[17] = 8; req[18] = 8; req[19] = 8
        // srcPort = 54321 (0xD431), dstPort = 53 (0x0035)
        req[20] = 0xD4.toByte(); req[21] = 0x31
        req[22] = 0x00; req[23] = 0x35

        val payload = byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte())
        val out = ByteArray(64)
        val totalLen = VlessUdpRelay.buildUdpReply(out, req, 20, payload)

        assertEquals(28 + payload.size, totalLen)
        // Swapped IPs: src = 8.8.8.8, dst = 10.88.0.2
        assertArrayEquals(byteArrayOf(8, 8, 8, 8), out.copyOfRange(12, 16))
        assertArrayEquals(byteArrayOf(10, 88, 0, 2), out.copyOfRange(16, 20))
        // Swapped ports: srcPort = 53, dstPort = 54321
        assertEquals(53, ((out[20].toInt() and 0xFF) shl 8) or (out[21].toInt() and 0xFF))
        assertEquals(54321, ((out[22].toInt() and 0xFF) shl 8) or (out[23].toInt() and 0xFF))
        // Payload intact
        assertArrayEquals(payload, out.copyOfRange(28, 28 + payload.size))
        // Verify IPv4 header checksum sums to 0xFFFF
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((out[i].toInt() and 0xFF) shl 8) or (out[i + 1].toInt() and 0xFF)
        }
        while ((sum ushr 16) != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        assertEquals(0xFFFF, sum)
    }
}
