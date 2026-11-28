package com.example

import com.example.core.net.DpiEvasion
import com.example.core.net.DpiEvasion.Mode
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import kotlin.random.Random
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DpiEvasionTest {
    private val host = "mytunnel-abc.example-subdomain.workers.dev"

    /** A real ClientHello record produced by the JVM's own TLS stack. */
    private fun clientHello(): ByteArray {
        val eng = SSLContext.getDefault().createSSLEngine(host, 443)
        eng.useClientMode = true
        eng.sslParameters = eng.sslParameters.also { it.serverNames = listOf(SNIHostName(host)) }
        val out = ByteBuffer.allocate(20000)
        eng.wrap(ByteBuffer.allocate(0), out)
        out.flip()
        return ByteArray(out.remaining()).also { out.get(it) }
    }

    /** Handshake payload carried by a stream of TLS records (also checks the framing is valid). */
    private fun payload(stream: ByteArray): ByteArray {
        val o = ByteArrayOutputStream()
        var p = 0
        while (p < stream.size) {
            assertEquals(0x16, stream[p].toInt())
            val len = ((stream[p + 3].toInt() and 255) shl 8) or (stream[p + 4].toInt() and 255)
            assertTrue("zero-length record", len > 0)
            o.write(stream, p + 5, len)
            p += 5 + len
        }
        assertEquals(stream.size, p)
        return o.toByteArray()
    }

    private fun contains(h: ByteArray, n: ByteArray): Boolean {
        outer@ for (i in 0..h.size - n.size) {
            for (j in n.indices) if (h[i + j] != n[j]) continue@outer
            return true
        }
        return false
    }

    @Test
    fun findsTheSni() {
        val hello = clientHello()
        val (start, len) = DpiEvasion.findSni(hello)!!
        assertEquals(host, String(hello, start, len))
    }

    @Test
    fun everyModeKeepsTheHandshakeIdenticalAndHidesTheSni() {
        val hello = clientHello()
        val orig = hello.copyOfRange(5, hello.size)
        val name = host.toByteArray()
        for (mode in Mode.entries) for (seed in 0 until 200) {
            val pieces = DpiEvasion.plan(hello, mode, Random(seed))
            val all = ByteArrayOutputStream().also { o -> pieces.forEach { o.write(it.bytes) } }.toByteArray()
            assertTrue(payload(all).contentEquals(orig))
            assertTrue(pieces.all { it.bytes.isNotEmpty() })
            assertEquals(0L, pieces.last().pauseAfterMs)
            if (mode == Mode.SNI || mode == Mode.REC || mode == Mode.COMBO) {
                assertFalse("$mode seed=$seed", pieces.any { contains(it.bytes, name) })
            }
            if (mode == Mode.REC || mode == Mode.COMBO) {
                val firstLen = ((all[3].toInt() and 255) shl 8) or (all[4].toInt() and 255)
                assertFalse(contains(all.copyOfRange(0, 5 + firstLen), name))
            }
        }
    }

    @Test
    fun shaperHandlesChunkedWritesTailAndPlainTraffic() {
        val hello = clientHello()
        val tail = byteArrayOf(1, 2, 3, 4)
        val data = hello + tail
        for (chunk in listOf(1, 3, 5, 7, 100, 10_000)) {
            val sh = DpiEvasion.Shaper(Mode.COMBO, Random(1))
            val out = ByteArrayOutputStream()
            var off = 0
            while (off < data.size) {
                val n = minOf(chunk, data.size - off)
                when (val r = sh.feed(data, off, n)) {
                    is DpiEvasion.Shaper.Result.Hold -> {}
                    is DpiEvasion.Shaper.Result.Raw -> out.write(r.bytes)
                    is DpiEvasion.Shaper.Result.Pieces -> { r.pieces.forEach { out.write(it.bytes) }; out.write(r.tail) }
                }
                off += n
            }
            val got = out.toByteArray()
            assertTrue(got.copyOfRange(got.size - 4, got.size).contentEquals(tail))
            assertTrue(payload(got.copyOfRange(0, got.size - 4)).contentEquals(hello.copyOfRange(5, hello.size)))
        }
        val http = "GET / HTTP/1.1\r\nHost: x\r\n\r\n".toByteArray()
        val r = DpiEvasion.Shaper(Mode.COMBO).feed(http, 0, http.size)
        assertTrue(r is DpiEvasion.Shaper.Result.Raw && r.bytes.contentEquals(http))
    }

    @Test
    fun specParsing() {
        assertEquals(DpiEvasion.Spec("a.b.com", "combo"), DpiEvasion.parseSpec("a.b.com|dpi=combo"))
        assertEquals(DpiEvasion.Spec("", "auto"), DpiEvasion.parseSpec("dpi=auto"))
        assertEquals(DpiEvasion.Spec("a.b.com", null), DpiEvasion.parseSpec("a.b.com"))
        assertEquals(DpiEvasion.Spec("a.b.com", null), DpiEvasion.parseSpec("a.b.com|dpi=zzz"))
        assertNull(DpiEvasion.parseSpec("").dpi)
        assertEquals("x.com|dpi=sni", DpiEvasion.buildSpec("x.com", "sni"))
        assertEquals("dpi=rec", DpiEvasion.buildSpec("", "rec"))
    }

    @Test
    fun autoStepsDownTheLadderAfterTwoFailuresAndStaysOnAGoodMode() {
        DpiEvasion.forgetAll()
        assertEquals(Mode.COMBO, DpiEvasion.autoMode("r"))
        DpiEvasion.report("r", Mode.COMBO, false)
        assertEquals(Mode.COMBO, DpiEvasion.autoMode("r"))
        DpiEvasion.report("r", Mode.COMBO, false)
        assertEquals(Mode.SNI, DpiEvasion.autoMode("r"))
        DpiEvasion.report("r", Mode.SNI, true)
        DpiEvasion.report("r", Mode.SNI, false)
        assertEquals(Mode.SNI, DpiEvasion.autoMode("r"))      // a success resets the failure streak
        DpiEvasion.report("r", Mode.COMBO, false)             // stale result for an older mode is ignored
        assertEquals(Mode.SNI, DpiEvasion.autoMode("r"))
    }
}
