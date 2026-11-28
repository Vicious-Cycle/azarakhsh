package com.example

import com.example.core.logging.LogCategory
import com.example.core.logging.LogLevel
import com.example.core.logging.TunnelLogger
import com.example.network.MtProtoHttpBridge
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MtProtoHttpBridgeTest {

    @Test
    fun fullPacketEncodeDecodeRoundtrip() {
        val payload1 = byteArrayOf(0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08)
        val payload2 = byteArrayOf(0x11, 0x22, 0x33, 0x44)
        val enc1 = MtProtoHttpBridge.encodeFullPacket(payload1, seqNo = 0)
        val enc2 = MtProtoHttpBridge.encodeFullPacket(payload2, seqNo = 1)

        val decoded = MtProtoHttpBridge.decodeFullPackets(enc1 + enc2)
        assertNotNull(decoded)
        assertEquals(2, decoded!!.size)
        assertArrayEquals(payload1, decoded[0])
        assertArrayEquals(payload2, decoded[1])
    }

    @Test
    fun fullPacketRejectsCorruptedCrc() {
        val payload = byteArrayOf(1, 2, 3, 4)
        val enc = MtProtoHttpBridge.encodeFullPacket(payload, seqNo = 0)
        enc[enc.size - 1] = (enc.last().toInt() xor 0xFF).toByte()
        assertNull(MtProtoHttpBridge.decodeFullPackets(enc))
    }

    @Test
    fun paddedIntermediateStripsTrailingPadding() {
        // Encrypted packet: 8-byte authKeyId (!=0) + 16-byte msgKey + 16-byte block + 5-byte padding = 45 bytes
        val pkt = ByteArray(45) { it.toByte() }
        pkt[0] = 0x42
        val stripped = MtProtoHttpBridge.stripPaddedIntermediatePadding(pkt)
        assertEquals(40, stripped.size)
        assertArrayEquals(pkt.copyOfRange(0, 40), stripped)
    }

    @Test
    fun tunnelLoggerDeduplicatesBurstSpam() {
        TunnelLogger.dedupEnabled = true
        TunnelLogger.clear()
        repeat(100) {
            TunnelLogger.w(LogCategory.VPN, "SOCKS5", "تست اسپم تکراری")
        }
        val entries = TunnelLogger.snapshot()
        assertEquals(1, entries.size)
        assertTrue(entries.first().level == LogLevel.WARN)
    }

    @Test
    fun abridgedLengthHandlesQuickAckBit() {
        // Short packet with quick-ack bit (0x80 | 0x05 = 0x85 -> 5 words = 20 bytes)
        assertEquals(20, MtProtoHttpBridge.decodeAbridgedLengthBytes(0x85) { null })
        // Long packet with quick-ack bit (0x80 | 0x7f = 0xff -> reads 3-byte LE length)
        val threeBytes = byteArrayOf(0x00, 0x01, 0x00) // 256 words = 1024 bytes
        assertEquals(1024, MtProtoHttpBridge.decodeAbridgedLengthBytes(0xFF) { threeBytes })
    }

    @Test
    fun hedgeDelayDefaultsWithoutEnoughSamples() {
        assertEquals(3000L, MtProtoHttpBridge.computeHedgeDelayMs(p90Ms = 1800L, samples = 5))
        assertEquals(3000L, MtProtoHttpBridge.computeHedgeDelayMs(p90Ms = 0L, samples = 500))
    }

    @Test
    fun hedgeDelayFollowsP90AndIsClamped() {
        // 1.3 x p90, never below 2.5s (GAS floor ~1.7s) and never above 6s
        assertEquals(3000L, MtProtoHttpBridge.computeHedgeDelayMs(p90Ms = 1700L, samples = 100))
        assertEquals(3900L, MtProtoHttpBridge.computeHedgeDelayMs(p90Ms = 3000L, samples = 100))
        assertEquals(6000L, MtProtoHttpBridge.computeHedgeDelayMs(p90Ms = 20000L, samples = 100))
    }

    @Test
    fun apiHttpCooldownBacksOffAndCaps() {
        assertEquals(300_000L, MtProtoHttpBridge.apiHttpCooldownMs(1))
        assertEquals(900_000L, MtProtoHttpBridge.apiHttpCooldownMs(2))
        assertEquals(3_600_000L, MtProtoHttpBridge.apiHttpCooldownMs(3))
        assertEquals(3_600_000L, MtProtoHttpBridge.apiHttpCooldownMs(50))
        assertEquals(300_000L, MtProtoHttpBridge.apiHttpCooldownMs(0))
    }

    @Test
    fun stateRoundtripAndStaleRejection() {
        val now = 1_000_000_000L
        MtProtoHttpBridge.importState("v1;$now\nm|venus.web.telegram.org|api-http\nc|2|${now + 600_000L}|2", now)
        val exported = MtProtoHttpBridge.exportState(now)
        assertTrue(exported.startsWith("v1;$now"))
        assertTrue(exported.contains("m|venus.web.telegram.org|api-http"))
        assertTrue(exported.contains("c|2|${now + 600_000L}|2"))
        // garbage / old snapshots are ignored without throwing
        MtProtoHttpBridge.importState("junk", now)
        MtProtoHttpBridge.importState("v1;1\nm|x|apiw1", now)
        assertTrue(!MtProtoHttpBridge.exportState(now).contains("m|x|apiw1"))
    }

    @Test
    fun telegramTargetIsHostBasedNotPortBased() {
        assertTrue(MtProtoHttpBridge.isTelegramTarget("149.154.167.51", 443))
        assertTrue(MtProtoHttpBridge.isTelegramTarget("185.76.151.5", 443))
        assertTrue(MtProtoHttpBridge.isTelegramTarget("venus.web.telegram.org", 443))
        assertTrue(!MtProtoHttpBridge.isTelegramTarget("142.250.1.1", 443))
        assertTrue(!MtProtoHttpBridge.isTelegramTarget("example.com", 80))
    }

    @Test
    fun decryptedStreamReadsAcrossRefills() {
        val key = ByteArray(32) { it.toByte() }
        val iv = ByteArray(16) { (it * 3).toByte() }
        fun ctr(mode: Int) = javax.crypto.Cipher.getInstance("AES/CTR/NoPadding").apply {
            init(mode, javax.crypto.spec.SecretKeySpec(key, "AES"), javax.crypto.spec.IvParameterSpec(iv))
        }
        val plain = ByteArray(50_000) { (it * 7).toByte() }
        val enc = ctr(javax.crypto.Cipher.ENCRYPT_MODE).doFinal(plain)
        // first 100 bytes arrive as "leftover", the rest through the InputStream (forces several 16 KB refills)
        val s = MtProtoHttpBridge.BufferedDecryptedStream(
            java.io.ByteArrayInputStream(enc, 100, enc.size - 100),
            ctr(javax.crypto.Cipher.DECRYPT_MODE),
            enc.copyOfRange(0, 100)
        )
        assertEquals(plain[0].toInt() and 0xFF, s.readByteOrNull())
        val rest = s.readExact(plain.size - 1)
        assertArrayEquals(plain.copyOfRange(1, plain.size), rest)
        assertNull(s.readExact(1))
    }
}
