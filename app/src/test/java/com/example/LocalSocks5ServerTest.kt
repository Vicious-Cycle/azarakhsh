package com.example

import com.example.data.model.BypassSettings
import com.example.data.model.TunnelProtocol
import com.example.network.LocalSocks5Server
import com.example.network.ParallelTunnelEngine
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors

class LocalSocks5ServerTest {

    private var server: LocalSocks5Server? = null

    @After
    fun tearDown() {
        server?.stop()
        server = null
    }

    private fun startEphemeral(settings: BypassSettings): Int {
        val engine = ParallelTunnelEngine()
        val srv = LocalSocks5Server(engine, mitmCa = null)
        srv.start(settings.copy(localSocksPort = 0))
        server = srv
        val deadline = System.currentTimeMillis() + 3_000L
        while (srv.boundPort <= 0 && System.currentTimeMillis() < deadline) {
            Thread.sleep(15L)
        }
        assertTrue("LocalSocks5Server did not bind in time", srv.boundPort > 0)
        return srv.boundPort
    }

    private fun readFully(input: InputStream, len: Int): ByteArray {
        val buf = ByteArray(len)
        var off = 0
        while (off < len) {
            val n = input.read(buf, off, len - off)
            assertTrue("Unexpected EOF at $off/$len", n >= 0)
            off += n
        }
        return buf
    }

    @Test
    fun parseSocks5UdpPacketIpv4AndRoundTrip() {
        val dnsQuery = byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01)
        val raw = byteArrayOf(
            0x00, 0x00, // RSV
            0x00,       // FRAG
            0x01,       // ATYP = IPv4
            1, 1, 1, 1, // 1.1.1.1
            0x00, 0x35  // port 53
        ) + dnsQuery

        val parsed = LocalSocks5Server.parseSocks5UdpPacket(raw)
        assertNotNull(parsed)
        assertEquals(0, parsed!!.frag)
        assertEquals("1.1.1.1", parsed.dstHost)
        assertEquals(53, parsed.dstPort)
        assertArrayEquals(dnsQuery, parsed.payload)

        val rebuilt = LocalSocks5Server.buildSocks5UdpPacket(parsed.rawHeader, parsed.payload)
        assertArrayEquals(raw, rebuilt)
    }

    @Test
    fun parseSocks5UdpPacketDomainAndInvalid() {
        val domain = "dns.google".toByteArray(Charsets.UTF_8)
        val payload = byteArrayOf(0x0A, 0x0B)
        val raw = byteArrayOf(0x00, 0x00, 0x00, 0x03, domain.size.toByte()) +
            domain + byteArrayOf(0x00, 0x35) + payload

        val parsed = LocalSocks5Server.parseSocks5UdpPacket(raw)
        assertNotNull(parsed)
        assertEquals("dns.google", parsed!!.dstHost)
        assertEquals(53, parsed.dstPort)
        assertArrayEquals(payload, parsed.payload)

        assertNull(LocalSocks5Server.parseSocks5UdpPacket(byteArrayOf(0, 0, 0)))
        assertNull(LocalSocks5Server.parseSocks5UdpPacket(byteArrayOf(0, 0, 0, 0x09, 1, 2, 3, 4, 0, 53)))
    }

    @Test
    fun connectDirectEchoRelaysBidirectionally() {
        val echoPool = Executors.newSingleThreadExecutor()
        val echoServer = ServerSocket(0)
        val echoFuture = echoPool.submit {
            echoServer.accept().use { sock ->
                val buf = ByteArray(64)
                val n = sock.getInputStream().read(buf)
                if (n > 0) {
                    sock.getOutputStream().write(buf, 0, n)
                    sock.getOutputStream().flush()
                }
            }
        }

        try {
            val socksPort = startEphemeral(BypassSettings(protocol = TunnelProtocol.PLAIN_DNS_ONLY))
            Socket().use { client ->
                client.soTimeout = 3_000
                client.connect(InetSocketAddress("127.0.0.1", socksPort), 2_000)
                val out = client.getOutputStream()
                val inp = client.getInputStream()

                // Greeting
                out.write(byteArrayOf(0x05, 0x01, 0x00))
                out.flush()
                assertArrayEquals(byteArrayOf(0x05, 0x00), readFully(inp, 2))

                // CONNECT 127.0.0.1:<echoServer.localPort>
                val p = echoServer.localPort
                out.write(
                    byteArrayOf(
                        0x05, 0x01, 0x00, 0x01,
                        127, 0, 0, 1,
                        ((p ushr 8) and 0xFF).toByte(),
                        (p and 0xFF).toByte()
                    )
                )
                out.flush()
                val reply = readFully(inp, 10)
                assertEquals(0x05, reply[0].toInt() and 0xFF)
                assertEquals(0x00, reply[1].toInt() and 0xFF)

                // Bidirectional payload check
                val msg = "azarakhsh-phase1-ok".toByteArray(Charsets.UTF_8)
                out.write(msg)
                out.flush()
                assertArrayEquals(msg, readFully(inp, msg.size))
            }
            echoFuture.get()
        } finally {
            runCatching { echoServer.close() }
            echoPool.shutdownNow()
        }
    }

    @Test
    fun filteredSubnetReturnsNotAllowedAndBindReturnsUnsupported() {
        val socksPort = startEphemeral(BypassSettings(protocol = TunnelProtocol.PLAIN_DNS_ONLY))

        // 1) Filtered 10.10.34.5 -> REP = 0x02
        Socket().use { client ->
            client.soTimeout = 3_000
            client.connect(InetSocketAddress("127.0.0.1", socksPort), 2_000)
            val out = client.getOutputStream()
            val inp = client.getInputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            assertArrayEquals(byteArrayOf(0x05, 0x00), readFully(inp, 2))

            out.write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 10, 10, 34, 5, 0x01, 0xBB.toByte()))
            out.flush()
            val reply = readFully(inp, 10)
            assertEquals(0x02, reply[1].toInt() and 0xFF)
        }

        // 2) Unsupported CMD = 0x02 (BIND) -> REP = 0x07
        Socket().use { client ->
            client.soTimeout = 3_000
            client.connect(InetSocketAddress("127.0.0.1", socksPort), 2_000)
            val out = client.getOutputStream()
            val inp = client.getInputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            assertArrayEquals(byteArrayOf(0x05, 0x00), readFully(inp, 2))

            out.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50))
            out.flush()
            val reply = readFully(inp, 10)
            assertEquals(0x07, reply[1].toInt() and 0xFF)
        }
    }

    @Test
    fun udpAssociateReturnsValidBoundPort() {
        val socksPort = startEphemeral(BypassSettings(protocol = TunnelProtocol.PLAIN_DNS_ONLY))
        Socket().use { client ->
            client.soTimeout = 3_000
            client.connect(InetSocketAddress("127.0.0.1", socksPort), 2_000)
            val out = client.getOutputStream()
            val inp = client.getInputStream()

            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            assertArrayEquals(byteArrayOf(0x05, 0x00), readFully(inp, 2))

            // CMD = 0x03 (UDP ASSOCIATE)
            out.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
            val reply = readFully(inp, 10)
            assertEquals(0x00, reply[1].toInt() and 0xFF)
            val udpPort = ((reply[8].toInt() and 0xFF) shl 8) or (reply[9].toInt() and 0xFF)
            assertTrue("Expected bound UDP port > 0, got $udpPort", udpPort > 0)
        }
    }
}
