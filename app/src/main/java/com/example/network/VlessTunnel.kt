package com.example.network

import com.example.core.logging.LogCategory
import com.example.core.logging.TunnelLogger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap

private fun activeTunnelSocksPort(): Int = when {
    VlessProcessManager.isRunning() -> VlessProcessManager.SOCKS_PORT
    WgProcessManager.isRunning() -> WgProcessManager.SOCKS_PORT
    else -> VlessProcessManager.SOCKS_PORT
}

private fun socksConnectTcp(destIp: ByteArray, destPort: Int, timeoutMs: Int): Socket {
    val s = Socket()
    s.soTimeout = timeoutMs
    s.tcpNoDelay = true
    s.connect(InetSocketAddress("127.0.0.1", activeTunnelSocksPort()), 3_000)
    val o = s.getOutputStream(); val i = s.getInputStream()
    o.write(byteArrayOf(5, 1, 0)); o.flush()
    val g = ByteArray(2)
    if (i.read(g) < 2 || g[1].toInt() != 0) { s.close(); error("socks greet") }
    o.write(byteArrayOf(5, 1, 0, 1, destIp[0], destIp[1], destIp[2], destIp[3], (destPort ushr 8).toByte(), destPort.toByte())); o.flush()
    val h = ByteArray(10)
    var n = 0
    while (n < 10) { val r = i.read(h, n, 10 - n); if (r < 0) break; n += r }
    if (n < 10 || h[1].toInt() != 0) { s.close(); error("socks connect") }
    return s
}

/** DNS goes through the VLESS tunnel too (DNS-over-TCP to 1.1.1.1 / 8.8.8.8 via Xray): no leak, no local poisoning. */
object VlessDns {
    private val servers = listOf(byteArrayOf(1, 1, 1, 1), byteArrayOf(8, 8, 8, 8))

    fun query(wire: ByteArray): ByteArray? {
        for (srv in servers) {
            val ans = runCatching {
                socksConnectTcp(srv, 53, 4_000).use { s ->
                    val o = s.getOutputStream(); val i = s.getInputStream()
                    o.write(byteArrayOf((wire.size ushr 8).toByte(), wire.size.toByte())); o.write(wire); o.flush()
                    val lb = ByteArray(2)
                    if (i.read(lb) < 2) return@use null
                    val len = ((lb[0].toInt() and 0xFF) shl 8) or (lb[1].toInt() and 0xFF)
                    val buf = ByteArray(len)
                    var n = 0
                    while (n < len) { val r = i.read(buf, n, len - n); if (r < 0) break; n += r }
                    if (n == len && len >= 12) buf else null
                }
            }.getOrNull()
            if (ans != null) return ans
        }
        return null
    }
}

/**
 * UDP through Xray (SOCKS5 UDP ASSOCIATE): games, calls, STUN, etc. travel inside the VLESS tunnel.
 * UDP/443 (QUIC) is NOT relayed on purpose: apps fall back to TCP instantly, which is far more reliable over VLESS.
 */
object VlessUdpRelay {
    private class Session(
        val ctl: Socket,
        val udp: DatagramSocket,
        val relay: InetSocketAddress,
        val reqCopy: ByteArray,
        val ihl: Int,
        val dstIp: ByteArray,
        val dstPort: Int
    ) {
        @Volatile var lastMs = System.currentTimeMillis()
        fun close() { runCatching { udp.close() }; runCatching { ctl.close() } }
    }

    private val sessions = ConcurrentHashMap<Long, Session>()
    private const val MAX_SESSIONS = 128
    private const val IDLE_MS = 60_000L

    fun shouldRelay(dstPort: Int): Boolean = (VlessProcessManager.isRunning() || WgProcessManager.isRunning()) && dstPort != 443

    fun handle(output: OutputStream, pkt: ByteArray, len: Int, ihl: Int, scope: CoroutineScope) {
        if (len < ihl + 8) return
        val srcPort = ((pkt[ihl].toInt() and 0xFF) shl 8) or (pkt[ihl + 1].toInt() and 0xFF)
        val dstPort = ((pkt[ihl + 2].toInt() and 0xFF) shl 8) or (pkt[ihl + 3].toInt() and 0xFF)
        val dstIp = pkt.copyOfRange(16, 20)
        val key = (srcPort.toLong() shl 48) or ((java.nio.ByteBuffer.wrap(dstIp).int.toLong() and 0xFFFFFFFFL) shl 16) or dstPort.toLong()
        val payload = pkt.copyOfRange(ihl + 8, len)

        var s = sessions[key]
        if (s == null) {
            sweep()
            s = runCatching { open(output, key, pkt.copyOf(len), ihl, dstIp, dstPort, scope) }.getOrNull() ?: return
        }
        s.lastMs = System.currentTimeMillis()
        runCatching {
            val hdr = byteArrayOf(0, 0, 0, 1, dstIp[0], dstIp[1], dstIp[2], dstIp[3], (dstPort ushr 8).toByte(), dstPort.toByte())
            val out = hdr + payload
            s.udp.send(DatagramPacket(out, out.size, s.relay))
        }.onFailure { s.close(); sessions.remove(key) }
    }

    private fun open(output: OutputStream, key: Long, req: ByteArray, ihl: Int, dstIp: ByteArray, dstPort: Int, scope: CoroutineScope): Session {
        val ctl = Socket()
        ctl.tcpNoDelay = true
        ctl.connect(InetSocketAddress("127.0.0.1", activeTunnelSocksPort()), 3_000)
        ctl.soTimeout = 4_000
        val o = ctl.getOutputStream(); val i = ctl.getInputStream()
        o.write(byteArrayOf(5, 1, 0)); o.flush()
        val g = ByteArray(2)
        if (i.read(g) < 2 || g[1].toInt() != 0) { ctl.close(); error("greet") }
        o.write(byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0)); o.flush()
        val h = ByteArray(10)
        var n = 0
        while (n < 10) { val r = i.read(h, n, 10 - n); if (r < 0) break; n += r }
        if (n < 10 || h[1].toInt() != 0) { ctl.close(); error("udp associate") }
        val bndPort = ((h[8].toInt() and 0xFF) shl 8) or (h[9].toInt() and 0xFF)
        ctl.soTimeout = 0
        val udp = DatagramSocket()
        udp.soTimeout = 15_000
        val sess = Session(ctl, udp, InetSocketAddress(InetAddress.getByName("127.0.0.1"), bndPort), req, ihl, dstIp, dstPort)
        if (sessions.size >= MAX_SESSIONS) sweep(force = true)
        sessions[key] = sess
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            val buf = ByteArray(65535)
            try {
                while (System.currentTimeMillis() - sess.lastMs < IDLE_MS && sessions[key] === sess) {
                    val dp = DatagramPacket(buf, buf.size)
                    try { udp.receive(dp) } catch (_: java.net.SocketTimeoutException) { continue }
                    if (dp.length < 10) continue
                    val skip = when (buf[3].toInt()) { 1 -> 10; 4 -> 22; 3 -> 7 + (buf[4].toInt() and 0xFF); else -> continue }
                    if (dp.length <= skip) continue
                    val data = buf.copyOfRange(skip, dp.length)
                    sess.lastMs = System.currentTimeMillis()
                    val out = ByteArray(28 + data.size)
                    val rl = buildUdpReply(out, sess.reqCopy, sess.ihl, data)
                    if (rl > 0) synchronized(output) { runCatching { output.write(out, 0, rl) } }
                }
            } catch (_: Exception) {
            } finally {
                sess.close(); sessions.remove(key, sess)
            }
        }
        return sess
    }

    private fun sweep(force: Boolean = false) {
        val now = System.currentTimeMillis()
        val it = sessions.entries.iterator()
        var removed = 0
        while (it.hasNext()) {
            val e = it.next()
            if (now - e.value.lastMs > IDLE_MS || (force && removed < 16)) { e.value.close(); it.remove(); removed++ }
        }
    }

    fun closeAll() {
        sessions.values.forEach { it.close() }
        sessions.clear()
        TunnelLogger.d(LogCategory.VPN, "XRAY-UDP", "نشست‌های UDP بسته شد")
    }

    internal fun buildUdpReply(
        out: ByteArray,
        reqPacket: ByteArray,
        reqIhl: Int,
        payload: ByteArray
    ): Int {
        val totalLen = 28 + payload.size
        if (totalLen > out.size) return -1
        java.util.Arrays.fill(out, 0, 28, 0)
        out[0] = 0x45.toByte()
        out[2] = ((totalLen ushr 8) and 0xFF).toByte()
        out[3] = (totalLen and 0xFF).toByte()
        out[4] = reqPacket[4]
        out[5] = reqPacket[5]
        out[6] = 0x40.toByte()
        out[8] = 64.toByte()
        out[9] = 17.toByte()
        System.arraycopy(reqPacket, 16, out, 12, 4)
        System.arraycopy(reqPacket, 12, out, 16, 4)
        out[20] = reqPacket[reqIhl + 2]
        out[21] = reqPacket[reqIhl + 3]
        out[22] = reqPacket[reqIhl]
        out[23] = reqPacket[reqIhl + 1]
        val udpLen = 8 + payload.size
        out[24] = ((udpLen ushr 8) and 0xFF).toByte()
        out[25] = (udpLen and 0xFF).toByte()
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, out, 28, payload.size)
        }
        var sum = 0L
        var i = 0
        while (i < 19) {
            sum += ((out[i].toInt() and 0xFF) shl 8) or (out[i + 1].toInt() and 0xFF)
            i += 2
        }
        while ((sum ushr 16) != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        val ipSum = (sum.inv() and 0xFFFF).toInt()
        out[10] = ((ipSum ushr 8) and 0xFF).toByte()
        out[11] = (ipSum and 0xFF).toByte()
        return totalLen
    }

}
