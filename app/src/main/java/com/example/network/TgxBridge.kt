package com.example.network

import com.example.core.logging.LogCategory
import com.example.core.logging.TunnelLogger
import com.example.core.logging.TunnelStats
import com.example.data.model.EndpointType
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.URLEncoder
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * TGX: raw TCP session tunnel  app -> Google Apps Script (HTTP) -> Cloudflare Worker -> Telegram DC / AI hosts.
 *
 * Unlike [MtProtoHttpBridge] this does NOT parse MTProto: the client's own TCP stream is piped byte for byte,
 * the Worker keeps one real TCP socket per session (Durable Object). Everything uses byte offsets + acks, so a
 * retried call (any GAS node) can never duplicate or lose data.
 *
 * Calls (all relayed through GAS, see tgx/worker-unified.js):
 *   POST /__tgx/o  open session (+ first upstream bytes)
 *   POST /__tgx/x  send upstream bytes at offset `uo` and fetch downstream bytes from offset `dn` (long-poll `w` ms)
 *   POST /__tgx/c  close
 *   POST /__tgx/b  binary multi-session batch of concurrent o/x/c operations (v15-unified-do-batch)
 * Reply body: flags(1) | upAck(8, BE) | dnStart(8, BE) | data
 */
object TgxBridge {

    const val FLAG_EOF = 1
    const val FLAG_ERR = 2
    const val FLAG_NOSESS = 4
    const val FLAG_GAP = 8
    private const val HDR = 17

    private const val UP_CHUNK = 256 * 1024
    private const val DN_MAX = 1024 * 1024  // unified v15 worker supports 1 MB replies
    private const val POLL_ACTIVE_MS = 22_000
    private const val POLL_IDLE_MS = 25_000
    private const val UP_COALESCE_MS = 380L           // Telegram: merge rapid MTProto ACKs/pings/requests into 1 GAS call
    private const val UP_COALESCE_GENERIC_MS = 35L    // Gemini/HTTPS: flush TLS Finished + HTTP/2 HEADERS immediately
    private const val UP_IMMEDIATE_BYTES = 24 * 1024  // flush immediately if >= 24 KB is queued
    private const val UP_PIGGYBACK_WAIT_MS = 750      // Telegram: wait up to 750ms after upload to piggyback reply
    private const val UP_PIGGYBACK_GENERIC_WAIT_MS = 1_500 // Gemini/HTTPS: wait up to 1.5s so HTTP/2 response rides same call
    private const val POLL_BURST_SMALL_MS = 600L      // Telegram: non-interruptible pace so ACKs don't trigger 1 call/sec
    private const val POLL_BURST_LARGE_MS = 250L      // Telegram: let worker coalesce big media chunks (250KB-1MB)
    private const val POLL_BURST_GENERIC_MS = 25L     // Gemini/HTTPS: stream multi-chunk responses with minimal delay
    private const val POLL_IDLE_GAP_MS = 3_500L       // pause between empty idle polls (wakes immediately on upload)
    private const val TG_SOFT_SESSION_CAP = 3         // reap extra idle background Telegram sockets (>3)
    private const val IDLE_REAP_MS = 30_000L
    private const val GENERIC_IDLE_REAP_MS = 25_000L
    private const val MAX_CONSECUTIVE_FAILS = 6
    private const val SLOTS_PER_NODE = 20
    private const val SLOTS_MAX = 150

    private const val BATCH_MAX_ITEMS = 8
    private const val BATCH_MAX_BODY_BYTES = 384 * 1024
    private const val BATCH_WINDOW_TG_MS = 140L
    private const val BATCH_WINDOW_GENERIC_MS = 30L
    private const val BATCH_UNSUPPORTED_TTL_MS = 5 * 60_000L

    private const val GENERIC_MAX_SESSIONS = 20
    private val inFlight = AtomicInteger(0)
    private val genericSessions = AtomicInteger(0)
    private val activeTgSessions = AtomicInteger(0)
    private val rnd = SecureRandom()
    private val batchScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    class Reply(val flags: Int, val upAck: Long, val dnStart: Long, val data: ByteArray)

    private sealed class BatchOp {
        abstract val sid: String
        abstract val bodySize: Int
        class Open(override val sid: String, val host: String, val port: Int, val body: ByteArray) : BatchOp() {
            override val bodySize: Int get() = body.size
        }
        class Exchange(override val sid: String, val uo: Long, val dn: Long, val waitMs: Int, val max: Int, val body: ByteArray) : BatchOp() {
            override val bodySize: Int get() = body.size
        }
        class Close(override val sid: String) : BatchOp() {
            override val bodySize: Int get() = 0
        }
    }

    private class BatchItem(
        val engine: ParallelTunnelEngine,
        val base: String,
        val secret: String,
        val op: BatchOp,
        val low: Boolean,
        val deferred: CompletableDeferred<Reply?>
    )

    private class BatchBucket(
        val queue: ConcurrentLinkedQueue<BatchItem> = ConcurrentLinkedQueue(),
        val running: AtomicBoolean = AtomicBoolean(false)
    )

    private val batchBuckets = ConcurrentHashMap<String, BatchBucket>()
    private val batchUnsupportedUntil = ConcurrentHashMap<String, Long>()

    /** Telegram DC hosts only (no generic port rule: the Worker refuses anything else anyway). */
    fun isTelegramHost(host: String): Boolean {
        val h = host.trim().lowercase()
        if (h.endsWith(".telegram.org") || h == "telegram.org" || h.endsWith(".t.me")) return true
        if (h.startsWith("149.154.") || h.startsWith("91.108.") || h.startsWith("95.161.") ||
            h.startsWith("91.105.192.") || h.startsWith("185.76.151.")) return true
        if (h.startsWith("2001:b28:f23") || h.startsWith("2001:67c:4e8:")) return true
        return false
    }

    private val cfV4 = listOf(
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
        "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
        "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "1.1.1.0/24", "1.0.0.0/24"
    ).map { c ->
        val (ip, bits) = c.split("/")
        val o = ip.split(".").map { it.toLong() }
        val base = (o[0] shl 24) or (o[1] shl 16) or (o[2] shl 8) or o[3]
        val mask = (0xFFFFFFFFL shl (32 - bits.toInt())) and 0xFFFFFFFFL
        (base and mask) to mask
    }

    private val ipv4Regex = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$")

    private val badHosts = ConcurrentHashMap<String, Long>()
    private const val BAD_HOST_TTL_MS = 10 * 60_000L

    /** Hosts whose Worker connect() failed recently (e.g. behind Cloudflare): skipped for 10 min instead of wasting a GAS round trip each time. */
    fun isBadHost(host: String): Boolean {
        val t = badHosts[host.lowercase()] ?: return false
        if (System.currentTimeMillis() - t > BAD_HOST_TTL_MS) { badHosts.remove(host.lowercase()); return false }
        return true
    }

    /**
     * "Full tunnel" (tgHybridAllTraffic) for non-Telegram traffic. Web ports 80/443 stay on the GAS/MITM path (one GAS call per
     * HTTP request; TGX would pay ~3 round trips of TLS handshake per connection = pages never load). Cloudflare addresses and
     * hosts that recently failed are skipped too.
     */
    fun shouldTunnelGeneric(host: String, port: Int): Boolean =
        port != 25 && port != 80 && port != 443 && !isCloudflareIp(host) && !isBadHost(host)

    /** Cloudflare's own addresses: a Worker's connect() cannot reach them ("proxy request failed"), so TGX must not try. */
    fun isCloudflareIp(host: String): Boolean {
        val h = host.trim().lowercase()
        if (h.startsWith("2606:4700:") || h.startsWith("2803:f800:") || h.startsWith("2405:b500:") || h.startsWith("2405:8100:")) return true
        val m = ipv4Regex.matchEntire(h) ?: return false
        val o = m.groupValues.drop(1).map { it.toLong() }
        if (o.any { it > 255 }) return false
        val v = (o[0] shl 24) or (o[1] shl 16) or (o[2] shl 8) or o[3]
        return cfV4.any { (base, mask) -> (v and mask) == base }
    }

    /** Worker URL + secret: checked CF_WORKER_WS server first, falling back to manual fields only if none is checked. */
    fun resolveWorker(settings: com.example.data.model.BypassSettings, engine: ParallelTunnelEngine): Pair<String, String>? {
        val node = engine.selectOrderedCandidates(com.example.data.model.EndpointType.HYBRID_BRIDGE)
            .firstOrNull { it.endpointType == com.example.data.model.EndpointType.HYBRID_BRIDGE }
            ?: engine.selectOrderedCandidates(com.example.data.model.EndpointType.CF_WORKER_WS)
                .firstOrNull { it.endpointType == com.example.data.model.EndpointType.CF_WORKER_WS }
        val url = node?.url?.takeIf { it.isNotBlank() } ?: settings.tgHybridWorkerUrl
        val secret = node?.secretKey?.takeIf { it.isNotBlank() } ?: settings.tgHybridWorkerSecret
        return if (url.isBlank() || secret.isBlank()) null else url to secret
    }

    fun normalizeBase(url: String): String {
        var u = url.trim().trimEnd('/')
        if (u.startsWith("wss://")) u = "https://" + u.removePrefix("wss://")
        if (u.startsWith("ws://")) u = "http://" + u.removePrefix("ws://")
        if (u.isNotEmpty() && !u.startsWith("http://") && !u.startsWith("https://")) u = "https://$u"
        return u
    }

    internal fun parseReply(body: ByteArray): Reply? {
        if (body.size < HDR) return null
        fun rd(o: Int): Long {
            var v = 0L
            for (i in 0 until 8) v = (v shl 8) or (body[o + i].toLong() and 0xFF)
            return v
        }
        return Reply(
            flags = body[0].toInt() and 0xFF,
            upAck = rd(1),
            dnStart = rd(9),
            data = if (body.size > HDR) body.copyOfRange(HDR, body.size) else ByteArray(0)
        )
    }

    /** Bytes of [data] (which starts at downstream offset [start]) that are new for a reader that already has [rx]. */
    internal fun newDownstream(rx: Long, start: Long, data: ByteArray): ByteArray {
        if (data.isEmpty() || start > rx) return ByteArray(0)
        val end = start + data.size
        if (end <= rx) return ByteArray(0)
        val skip = (rx - start).toInt()
        return if (skip == 0) data else data.copyOfRange(skip, data.size)
    }

    /** Upstream bytes not yet acknowledged by the Worker. Thread safe. */
    internal class UpBuffer {
        private var buf = ByteArray(0)
        private var head = 0              // index in buf of the first unacked byte
        private var acked = 0L            // stream offset of buf[head]
        private var total = 0L            // stream offset after the last byte

        @Synchronized fun append(b: ByteArray, len: Int = b.size) {
            if (len <= 0) return
            val live = (total - acked).toInt()
            if (head > 0 && (head >= buf.size / 2 || head + live + len > buf.size)) {
                System.arraycopy(buf, head, buf, 0, live)
                head = 0
            }
            if (head + live + len > buf.size) {
                buf = buf.copyOf(maxOf(buf.size * 2, head + live + len, 4096))
            }
            System.arraycopy(b, 0, buf, head + live, len)
            total += len
        }

        @Synchronized fun ackedOffset(): Long = acked
        @Synchronized fun hasPending(): Boolean = total > acked
        @Synchronized fun pendingBytes(): Long = (total - acked).coerceAtLeast(0L)

        /** Atomic (offset, bytes) snapshot so the offset always matches the bytes even if an ack lands meanwhile. */
        @Synchronized fun snapshot(max: Int): Pair<Long, ByteArray> {
            val n = minOf(max.toLong(), total - acked).toInt()
            return acked to buf.copyOfRange(head, head + n)
        }

        /** Move the acked offset forward to [upAck] (never backwards, never past what we appended). */
        @Synchronized fun ackTo(upAck: Long) {
            val target = minOf(upAck, total)
            if (target <= acked) return
            head += (target - acked).toInt()
            acked = target
        }
    }

    private fun slotLimit(engine: ParallelTunnelEngine): Int =
        (engine.selectOrderedCandidates(EndpointType.GAS_SCRIPT).size.coerceAtLeast(1) * SLOTS_PER_NODE).coerceAtMost(SLOTS_MAX)

    private fun newSid(): String {
        val b = ByteArray(12)
        rnd.nextBytes(b)
        return b.joinToString("") { "%02x".format(it) }
    }

    private fun writeU32(out: ByteArrayOutputStream, v: Int) {
        out.write((v ushr 24) and 0xFF)
        out.write((v ushr 16) and 0xFF)
        out.write((v ushr 8) and 0xFF)
        out.write(v and 0xFF)
    }

    private fun writeU64(out: ByteArrayOutputStream, v: Long) {
        for (shift in 56 downTo 0 step 8) {
            out.write(((v ushr shift) and 0xFFL).toInt())
        }
    }

    private fun readU32(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 24) or
            ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or
            (b[o + 3].toInt() and 0xFF)

    private fun encodeBatch(ops: List<BatchOp>): ByteArray {
        val out = ByteArrayOutputStream(256 + ops.sumOf { it.bodySize })
        out.write(0x54) // 'T'
        out.write(0x42) // 'B'
        out.write(ops.size and 0xFF)
        for (op in ops) {
            val sidBytes = op.sid.toByteArray(Charsets.UTF_8)
            when (op) {
                is BatchOp.Open -> {
                    val hostBytes = op.host.toByteArray(Charsets.UTF_8)
                    out.write(0)
                    out.write(sidBytes.size and 0xFF)
                    out.write(sidBytes)
                    out.write(hostBytes.size and 0xFF)
                    out.write(hostBytes)
                    out.write((op.port ushr 8) and 0xFF)
                    out.write(op.port and 0xFF)
                    writeU32(out, op.body.size)
                    if (op.body.isNotEmpty()) out.write(op.body)
                }
                is BatchOp.Exchange -> {
                    out.write(1)
                    out.write(sidBytes.size and 0xFF)
                    out.write(sidBytes)
                    writeU64(out, op.uo)
                    writeU64(out, op.dn)
                    writeU32(out, op.waitMs)
                    writeU32(out, op.max)
                    writeU32(out, op.body.size)
                    if (op.body.isNotEmpty()) out.write(op.body)
                }
                is BatchOp.Close -> {
                    out.write(2)
                    out.write(sidBytes.size and 0xFF)
                    out.write(sidBytes)
                }
            }
        }
        return out.toByteArray()
    }

    private fun decodeBatch(body: ByteArray, expectedCount: Int): List<Reply?>? {
        if (body.size < 3 || body[0] != 0x54.toByte() || body[1] != 0x42.toByte()) return null
        val count = body[2].toInt() and 0xFF
        if (count != expectedCount) return null
        val out = ArrayList<Reply?>(count)
        var p = 3
        for (i in 0 until count) {
            if (p + 4 > body.size) return null
            val len = readU32(body, p)
            p += 4
            if (len < 0 || p + len > body.size) return null
            val frame = body.copyOfRange(p, p + len)
            p += len
            out.add(parseReply(frame))
        }
        return out
    }

    private fun singlePathAndBody(op: BatchOp): Pair<String, ByteArray?> = when (op) {
        is BatchOp.Open -> "o?sid=${op.sid}&h=${URLEncoder.encode(op.host, "UTF-8")}&p=${op.port}" to op.body
        is BatchOp.Exchange -> "x?sid=${op.sid}&uo=${op.uo}&dn=${op.dn}&w=${op.waitMs}&m=${op.max}" to (if (op.body.isEmpty()) null else op.body)
        is BatchOp.Close -> "c?sid=${op.sid}" to null
    }

    private suspend fun callBatched(
        engine: ParallelTunnelEngine,
        base: String,
        secret: String,
        op: BatchOp,
        low: Boolean
    ): Reply? {
        val unsupportedAt = batchUnsupportedUntil[base]
        if (unsupportedAt != null) {
            if (System.currentTimeMillis() < unsupportedAt) {
                val (path, body) = singlePathAndBody(op)
                return call(engine, base, secret, path, body, low)
            }
            batchUnsupportedUntil.remove(base)
        }
        val bucket = batchBuckets.computeIfAbsent("$base|$secret") { BatchBucket() }
        val deferred = CompletableDeferred<Reply?>()
        bucket.queue.add(BatchItem(engine, base, secret, op, low, deferred))
        triggerBatchDrainer(bucket)
        return deferred.await()
    }

    private fun triggerBatchDrainer(bucket: BatchBucket) {
        if (!bucket.running.compareAndSet(false, true)) return
        batchScope.launch {
            try {
                while (true) {
                    val first = bucket.queue.poll() ?: break
                    val batch = ArrayList<BatchItem>(BATCH_MAX_ITEMS)
                    batch.add(first)
                    var bodyBytes = first.op.bodySize
                    // Keep Gemini/HTTPS ultra-responsive (30ms) while coalescing concurrent Telegram sessions (140ms)
                    val windowMs = if (first.low) BATCH_WINDOW_GENERIC_MS else BATCH_WINDOW_TG_MS
                    val deadline = System.currentTimeMillis() + windowMs
                    while (batch.size < BATCH_MAX_ITEMS && bodyBytes < BATCH_MAX_BODY_BYTES) {
                        val next = bucket.queue.peek()
                        if (next != null) {
                            if (bodyBytes + next.op.bodySize > BATCH_MAX_BODY_BYTES && batch.isNotEmpty()) break
                            bucket.queue.poll()
                            batch.add(next)
                            bodyBytes += next.op.bodySize
                        } else {
                            val rem = deadline - System.currentTimeMillis()
                            if (rem <= 0L) break
                            delay(minOf(10L, rem))
                        }
                    }

                    if (batch.size == 1) {
                        val single = batch[0]
                        batchScope.launch {
                            val (path, body) = singlePathAndBody(single.op)
                            val r = runCatching { call(single.engine, single.base, single.secret, path, body, single.low) }.getOrNull()
                            single.deferred.complete(r)
                        }
                    } else {
                        batchScope.launch { executeBatch(batch) }
                    }
                    if (bucket.queue.isEmpty()) break
                }
            } finally {
                bucket.running.set(false)
                if (bucket.queue.isNotEmpty()) triggerBatchDrainer(bucket)
            }
        }
    }

    private suspend fun executeBatch(batch: List<BatchItem>) {
        val first = batch[0]
        val engine = first.engine
        val base = first.base
        val secret = first.secret
        val anyHighPriority = batch.any { !it.low }
        if (engine.selectOrderedCandidates(EndpointType.GAS_SCRIPT).none { it.endpointType == EndpointType.GAS_SCRIPT }) {
            batch.forEach { it.deferred.complete(null) }
            return
        }
        while (inFlight.get() >= (if (!anyHighPriority) slotLimit(engine) * 2 / 3 else slotLimit(engine)).coerceAtLeast(1)) delay(50L)
        inFlight.incrementAndGet()
        val res = try {
            val payload = encodeBatch(batch.map { it.op })
            engine.relayHttpViaGasPool(
                targetUrl = "$base/__tgx/b",
                method = "POST",
                headers = mapOf("X-Tunnel-Auth" to secret, "Content-Type" to "application/octet-stream"),
                bodyBytes = payload,
                followRedirects = false
            )
        } catch (_: Exception) {
            null
        } finally {
            inFlight.decrementAndGet()
        }

        if (res != null && res.ok && res.statusCode == 200) {
            val replies = decodeBatch(res.bodyBytes, batch.size)
            if (replies != null) {
                TunnelStats.add("gas.saved", batch.size - 1)
                for (i in batch.indices) {
                    batch[i].deferred.complete(replies[i])
                }
                return
            }
        }

        // If the deployed Worker predates v15 (returns 400/404 for /__tgx/b), back off and replay individually
        if (res != null && (res.statusCode == 400 || res.statusCode == 404)) {
            batchUnsupportedUntil[base] = System.currentTimeMillis() + BATCH_UNSUPPORTED_TTL_MS
            TunnelLogger.i(LogCategory.GAS, "TGX-BATCH", "ورکر فعلی از batch پشتیبانی نمی‌کند — بازگشت خودکار به حالت تکی", "HTTP ${res.statusCode}")
            batch.forEach { item ->
                batchScope.launch {
                    val (path, body) = singlePathAndBody(item.op)
                    val r = runCatching { call(item.engine, item.base, item.secret, path, body, item.low) }.getOrNull()
                    item.deferred.complete(r)
                }
            }
            return
        }

        batch.forEach { it.deferred.complete(null) }
    }

    private suspend fun call(
        engine: ParallelTunnelEngine,
        base: String,
        secret: String,
        path: String,
        body: ByteArray?,
        low: Boolean = false
    ): Reply? {
        if (engine.selectOrderedCandidates(EndpointType.GAS_SCRIPT).none { it.endpointType == EndpointType.GAS_SCRIPT }) {
            TunnelLogger.w(LogCategory.GAS, "TGX-NO-GAS", "برای استفاده از TGX باید حداقل یک اسکریپت گوگل (GAS) فعال باشد")
            return null
        }
        // non-Telegram (generic) traffic may only use 2/3 of the slots so Telegram never starves
        while (inFlight.get() >= (if (low) slotLimit(engine) * 2 / 3 else slotLimit(engine)).coerceAtLeast(1)) delay(50L)
        inFlight.incrementAndGet()
        try {
            val res = engine.relayHttpViaGasPool(
                targetUrl = "$base/__tgx/$path",
                method = "POST",
                headers = mapOf("X-Tunnel-Auth" to secret, "Content-Type" to "application/octet-stream"),
                bodyBytes = body,
                followRedirects = false
            )
            if (!res.ok || res.statusCode != 200) {
                TunnelLogger.d(LogCategory.GAS, "TGX-ERR", "خطای TGX (${path.substringBefore('?')}): HTTP ${res.statusCode}", res.error)
                return null
            }
            return parseReply(res.bodyBytes)
        } finally {
            inFlight.decrementAndGet()
        }
    }

    /**
     * Pipes one SOCKS5 TCP stream through TGX. Returns false only if the session could not be opened (nothing was
     * written to the client yet) so the caller can fall back to another bridge; true once the stream was served.
     */
    suspend fun bridgeStream(
        engine: ParallelTunnelEngine,
        targetHost: String,
        targetPort: Int,
        initialBytes: ByteArray,
        clientIn: InputStream,
        clientOut: OutputStream,
        workerUrl: String,
        secret: String,
        generic: Boolean = false
    ): Boolean = withContext(Dispatchers.IO) {
        val base = normalizeBase(workerUrl)
        if (base.isEmpty() || secret.isBlank()) return@withContext false
        if (generic && (isCloudflareIp(targetHost) || isBadHost(targetHost))) {
            TunnelStats.inc("tgx.cfSkipped")
            return@withContext false
        }
        if (generic) {
            if (genericSessions.incrementAndGet() > GENERIC_MAX_SESSIONS) {
                genericSessions.decrementAndGet()
                TunnelStats.inc("tgx.genericRejected")
                return@withContext false
            }
        } else {
            activeTgSessions.incrementAndGet()
        }
        try {
        val low = generic
        val sid = newSid()

        var opened: Reply? = null
        for (attempt in 0 until 2) {
            val r = callBatched(engine, base, secret, BatchOp.Open(sid, targetHost, targetPort, initialBytes), low)
            if (r != null) { opened = r; break }
        }
        if (opened == null || (opened.flags and FLAG_ERR) != 0) {
            val why = opened?.data?.let { String(it, Charsets.UTF_8) } ?: "no reply"
            TunnelLogger.w(LogCategory.GAS, "TGX-OPEN", "باز کردن نشست TGX ناموفق بود", "$targetHost:$targetPort -> $why")
            TunnelStats.inc("tgx.openFail")
            if (generic && why.contains("connect_failed")) badHosts[targetHost.lowercase()] = System.currentTimeMillis()
            return@withContext false
        }
        TunnelStats.inc("tgx.sessions")
        TunnelStats.add("tgx.txBytes", initialBytes.size)
        TunnelLogger.i(LogCategory.GAS, "TGX-OPEN", "نشست TGX باز شد", "$targetHost:$targetPort sid=$sid upAck=${opened.upAck}")
        engine.recordTraffic(upBytes = initialBytes.size.toLong(), downBytes = 0L)

        val up = UpBuffer()
        up.append(initialBytes)
        up.ackTo(opened.upAck)

        val writeLock = Any()
        var rx = 0L
        val txTotal = AtomicLong(initialBytes.size.toLong())
        val endReason = AtomicReference("unknown")
        val finished = CompletableDeferred<Unit>()
        val fails = AtomicInteger(0)
        val wake = Channel<Unit>(Channel.CONFLATED)
        val clientEof = AtomicBoolean(false)
        val lastActivity = AtomicLong(System.currentTimeMillis())

        fun deliver(r: Reply): Boolean {
            // returns true when the session is over
            if (r.data.isNotEmpty()) {
                synchronized(writeLock) {
                    val fresh = newDownstream(rx, r.dnStart, r.data)
                    if (fresh.isNotEmpty()) {
                        clientOut.write(fresh)
                        clientOut.flush()
                        rx += fresh.size
                        TunnelStats.add("tgx.rxBytes", fresh.size)
                        engine.recordTraffic(upBytes = 0L, downBytes = fresh.size.toLong())
                        lastActivity.set(System.currentTimeMillis())
                    }
                }
            }
            return (r.flags and FLAG_EOF) != 0
        }

        suspend fun exchange(uo: Long, body: ByteArray, waitMs: Int): Reply? {
            val dn = synchronized(writeLock) { rx }
            // Active / short-wait exchanges (<= 2.5s) batch across sessions into 1 GAS call;
            // long-polls (>= 5s) stay individual so idle sockets never stall active sessions.
            return if (waitMs <= 2_500) {
                callBatched(engine, base, secret, BatchOp.Exchange(sid, uo, dn, waitMs, DN_MAX, body), low)
            } else {
                call(engine, base, secret, "x?sid=$sid&uo=$uo&dn=$dn&w=$waitMs&m=$DN_MAX", if (body.isEmpty()) null else body, low)
            }
        }

        // Deliver any initial ServerHello / MTProto handshake bytes piggybacked in the 'o' reply
        if (deliver(opened)) {
            endReason.set("open:EOF")
            finished.complete(Unit)
        }

        fun handle(r: Reply?, source: String): Boolean {
            if (r == null) {
                if (fails.incrementAndGet() >= MAX_CONSECUTIVE_FAILS) {
                    TunnelStats.inc("tgx.maxFails")
                    endReason.set("$source:maxFails")
                    finished.complete(Unit)
                }
                return false
            }
            fails.set(0)
            if ((r.flags and FLAG_GAP) != 0) {
                TunnelStats.inc("tgx.gap")
                TunnelLogger.w(LogCategory.GAS, "TGX-GAP", "عدم تطابق آفست آپلود TGX ($source)", "sid=$sid upAck=${r.upAck}")
            }
            up.ackTo(r.upAck)
            val over = deliver(r)
            val nosess = (r.flags and FLAG_NOSESS) != 0
            val err = (r.flags and FLAG_ERR) != 0
            if (nosess) {
                TunnelStats.inc("tgx.nosess")
                TunnelLogger.w(
                    LogCategory.GAS, "TGX-NOSESS",
                    "نشست TGX در ورکر پیدا نشد ($source)",
                    "sid=$sid host=$targetHost:$targetPort — برای پایداری کامل Durable Object (TGX/TgxSession) را در کلودفلر فعال کنید"
                )
            }
            if (err) {
                TunnelStats.inc("tgx.err")
                val msg = if (r.data.isNotEmpty()) String(r.data, Charsets.UTF_8) else "worker_err"
                TunnelLogger.w(LogCategory.GAS, "TGX-ERR", "خطای ورکر در نشست TGX ($source)", "sid=$sid $msg")
            }
            if (over) TunnelStats.inc("tgx.eof")
            if (nosess || err || over) {
                endReason.set(buildList {
                    if (nosess) add("NOSESS")
                    if (err) add("ERR")
                    if (over) add("EOF")
                }.joinToString("+").let { "$source:$it" })
                finished.complete(Unit)
                return true
            }
            return false
        }

        try {
            coroutineScope {
                // client -> buffer
                val readerJob = launch(Dispatchers.IO) {
                    val buf = ByteArray(16 * 1024)
                    try {
                        while (!finished.isCompleted) {
                            val n = clientIn.read(buf)
                            if (n <= 0) break
                            up.append(buf, n)
                            txTotal.addAndGet(n.toLong())
                            TunnelStats.add("tgx.txBytes", n)
                            engine.recordTraffic(upBytes = n.toLong(), downBytes = 0L)
                            lastActivity.set(System.currentTimeMillis())
                            wake.trySend(Unit)
                        }
                    } catch (_: Exception) {
                    }
                    clientEof.set(true)
                    wake.trySend(Unit)
                }
                // Single unified half-duplex pump per session:
                // Eliminates concurrent sender+poller duplicate calls (2x savings) and combines upload + download
                // in the same GAS call with smart coalescing, multi-session batching & burst pacing.
                val pumpJob = launch(Dispatchers.IO) {
                    try {
                        while (!finished.isCompleted) {
                            val silentMs = System.currentTimeMillis() - lastActivity.get()
                            if (!up.hasPending()) {
                                if (clientEof.get()) {
                                    endReason.set("clientEof")
                                    finished.complete(Unit)
                                    break
                                }
                                if (generic && silentMs > GENERIC_IDLE_REAP_MS) {
                                    endReason.set("genericIdleReap")
                                    finished.complete(Unit)
                                    break
                                }
                                if (!generic && silentMs > IDLE_REAP_MS && activeTgSessions.get() > TG_SOFT_SESSION_CAP) {
                                    endReason.set("tgIdleReap")
                                    finished.complete(Unit)
                                    break
                                }
                            }

                            val r: Reply? = if (up.hasPending()) {
                                // Coalesce rapid small frames (MTProto ACKs/pings/TLS records) into 1 GAS call
                                val coalesceMs = if (generic) UP_COALESCE_GENERIC_MS else UP_COALESCE_MS
                                val coalesceDeadline = System.currentTimeMillis() + coalesceMs
                                while (!finished.isCompleted && !clientEof.get() && up.pendingBytes() < UP_IMMEDIATE_BYTES) {
                                    val rem = coalesceDeadline - System.currentTimeMillis()
                                    if (rem <= 0L) break
                                    delay(minOf(20L, rem))
                                }
                                val (uo, chunk) = up.snapshot(UP_CHUNK)
                                val moreUpQueued = up.pendingBytes() > chunk.size
                                val piggyWait = if (generic) UP_PIGGYBACK_GENERIC_WAIT_MS else UP_PIGGYBACK_WAIT_MS
                                val waitMs = if (moreUpQueued) 0 else piggyWait
                                exchange(uo, chunk, waitMs)
                            } else {
                                val idle = silentMs > 25_000L
                                exchange(up.ackedOffset(), ByteArray(0), if (idle) POLL_IDLE_MS else POLL_ACTIVE_MS)
                            }

                            if (r == null) {
                                delay(350L * fails.get().coerceAtLeast(1))
                                handle(null, "pump")
                                continue
                            }

                            val gotBytes = r.data.size
                            val done = handle(r, "pump")
                            if (done || finished.isCompleted) break

                            // Separate pacing for Gemini/HTTPS (wake-interruptible fast streaming) vs Telegram
                            // (non-interruptible burst delay so instant MTProto ACKs don't trigger 1 GAS call/sec).
                            if (generic) {
                                if (!up.hasPending()) {
                                    val idleNow = System.currentTimeMillis() - lastActivity.get() > 25_000L
                                    val paceMs = when {
                                        gotBytes > 0 -> POLL_BURST_GENERIC_MS
                                        idleNow -> POLL_IDLE_GAP_MS
                                        else -> 0L
                                    }
                                    if (paceMs > 0L) withTimeoutOrNull(paceMs) { wake.receive() }
                                }
                            } else {
                                val idleNow = System.currentTimeMillis() - lastActivity.get() > 25_000L
                                when {
                                    gotBytes >= 64 * 1024 -> delay(POLL_BURST_LARGE_MS)
                                    gotBytes > 0 -> delay(POLL_BURST_SMALL_MS)
                                    idleNow && !up.hasPending() -> withTimeoutOrNull(POLL_IDLE_GAP_MS) { wake.receive() }
                                }
                            }
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        endReason.set("pumpEx:${e.javaClass.simpleName}")
                        finished.complete(Unit)
                    }
                }
                finished.await()
                readerJob.cancel(); pumpJob.cancel()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
        } finally {
            runCatching { clientIn.close() }
            // Skip extra close GAS call when worker already closed OR socket was a tiny short-lived probe
            // (Durable Object idle timer auto-cleans it without burning an extra GAS call).
            val reasonNow = endReason.get()
            val workerAlreadyClosed = reasonNow.contains("EOF") || reasonNow.contains("NOSESS") || reasonNow.contains("ERR")
            val tinySession = txTotal.get() < 4096L && rx < 4096L
            if (!engine.tunnelStopping && !workerAlreadyClosed && !tinySession) runCatching {
                withContext(kotlinx.coroutines.NonCancellable) {
                    kotlinx.coroutines.withTimeoutOrNull(5_000L) {
                        callBatched(engine, base, secret, BatchOp.Close(sid), low)
                    }
                }
            }
            TunnelLogger.d(LogCategory.GAS, "TGX-END", "نشست TGX بسته شد", "sid=$sid host=$targetHost:$targetPort reason=$reasonNow tx=${txTotal.get()} rx=$rx")
        }
        true
        } finally {
            if (generic) genericSessions.decrementAndGet() else activeTgSessions.decrementAndGet()
        }
    }
}
