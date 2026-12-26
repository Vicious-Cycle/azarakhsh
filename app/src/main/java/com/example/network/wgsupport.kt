package com.example.network

import android.content.Context
import com.example.core.logging.LogCategory
import com.example.core.logging.TunnelLogger
import com.example.core.logging.WgDiag
import com.example.core.logging.WgSession
import com.example.data.local.ServerEndpointEntity
import com.example.data.model.EndpointType
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

object WgConfigParser {

    private val legacyObfKeys = setOf(
        "i1", "i2", "i3", "i4", "i5",
        "headerprotectionkey", "contentpaddingaddition",
        "randomtrailers", "disablecookies"
    )

    fun looksLikeWireGuard(raw: String): Boolean {
        val t = raw.trim()
        return t.contains("[Interface]", ignoreCase = true) &&
            t.contains("[Peer]", ignoreCase = true) &&
            t.contains("PrivateKey", ignoreCase = true) &&
            t.contains("PublicKey", ignoreCase = true)
    }

    fun extractDns(raw: String): List<String> {
        val ipv4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
        for (line in raw.lines()) {
            val t = line.trim()
            if (t.startsWith("DNS", ignoreCase = true) && t.contains('=')) {
                return t.substringAfter('=')
                    .split(',')
                    .map { it.trim() }
                    .filter { it.isNotBlank() && ipv4.matches(it) }
            }
        }
        return emptyList()
    }

    fun extractEndpoint(raw: String): String {
        for (line in raw.lines()) {
            val t = line.trim()
            if (t.startsWith("Endpoint", ignoreCase = true) && t.contains('=')) {
                return t.substringAfter('=').trim()
            }
        }
        return ""
    }

    /**
     * Strips any legacy third-party obfuscation keys so the config stays clean standard WireGuard.
     * Custom Azarakhsh obfuscation is applied dynamically at the UDP socket layer via -wg-obfs.
     */
    fun normalizeConfig(raw: String): String {
        return raw.replace("\r\n", "\n").lines().filter { line ->
            val t = line.trim()
            if (!t.contains('=') || t.startsWith("#") || t.startsWith(";")) true
            else t.substringBefore('=').trim().lowercase() !in legacyObfKeys
        }.joinToString("\n").trim()
    }

    fun parse(raw: String, obfuscate: Boolean = true): ServerEndpointEntity? {
        if (!looksLikeWireGuard(raw)) return null
        val normalized = normalizeConfig(raw)
        val ep = extractEndpoint(normalized)
        val host = ep.substringBeforeLast(':').ifBlank { "WireGuard" }
        val firstComment = raw.lines().firstOrNull { it.trim().startsWith("#") }
            ?.trim()?.removePrefix("#")?.trim().orEmpty()
        val label = firstComment.ifBlank { "WG $host" }
        return ServerEndpointEntity(
            name = label,
            url = normalized,
            secretKey = if (obfuscate) "OBF=1" else "OBF=0",
            type = EndpointType.WIREGUARD.name,
            customSniHost = if (obfuscate) "AZX-WG" else "WG",
            weight = 1,
            isParallelActive = true
        )
    }
}

/** Outcome of one WireGuard ping (v102): ms > 0 = real latency through the tunnel; handshakeOk tells "no answer" from "answers but carries nothing". */
data class WgPingResult(val ms: Int, val handshakeOk: Boolean, val handshakeMs: Int, val note: String)

/**
 * Runs the integrated Azarakhsh WireGuard mode inside libazarakhsh.so (-mode wg)
 * as a child process, exposing a local SOCKS5 (TCP + UDP) on 127.0.0.1:SOCKS_PORT.
 * Because the app is in addDisallowedApplication, UDP sockets bypass the TUN automatically.
 */
object WgProcessManager {
    const val SOCKS_PORT = 10811
    const val TUN_MTU = 1240

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var process: Process? = null
    private var logJob: Job? = null
    private var cfgFile: File? = null
    private val running = AtomicBoolean(false)

    fun isRunning(): Boolean = running.get() && process?.isAlive == true

    @Volatile var wanted: Boolean = false
        private set
    private val restartTs = java.util.ArrayDeque<Long>()
    @Volatile private var lastEndpoint: ServerEndpointEntity? = null
    @Volatile private var lastRoamEnabled: Boolean = false

    fun findBinary(context: Context): File? {
        val bin = File(context.applicationInfo.nativeLibraryDir, "libazarakhsh.so")
        return if (bin.exists() && bin.canExecute()) bin else null
    }

    fun start(context: Context, endpoint: ServerEndpointEntity, roamEnabled: Boolean = false, isRestart: Boolean = false): Boolean {
        stop()
        if (!isRestart) synchronized(restartTs) { restartTs.clear() }
        val bin = findBinary(context)
        if (bin == null) {
            TunnelLogger.w(
                LogCategory.WG, "WG-NO-BIN", "باینری libazarakhsh.so در اپ پیدا نشد",
                "فایل libazarakhsh.so باید در jniLibs/arm64-v8a/libazarakhsh.so در بیلد گیت‌هاب ساخته شود."
            )
            return false
        }
        if (!WgConfigParser.looksLikeWireGuard(endpoint.url)) {
            TunnelLogger.e(LogCategory.WG, "WG-BAD-CONF", "کانفیگ وایرگارد نامعتبر است (${endpoint.name})")
            return false
        }
        val obfEnabled = effectiveObf(endpoint)
        val finalConf = WgConfigParser.normalizeConfig(endpoint.url)
        return runCatching {
            val cfg = File(context.noBackupFilesDir, "wg-config.conf")
            cfg.writeText(finalConf)
            cfgFile = cfg
            val cmd = mutableListOf(
                bin.absolutePath,
                "-mode", "wg",
                "-wg-conf", cfg.absolutePath,
                "-socks", "127.0.0.1:$SOCKS_PORT",
                "-wg-obfs=$obfEnabled",
                "-wg-stats", "10s",
                "-gc-percent", "40",
                "-mem-limit-mb", "48"
            )
            if (com.example.BuildConfig.DEBUG) {
                cmd.add("-wg-v")
            }
            if (roamEnabled) {
                cmd.add("-wg-roam")
                cmd.add("9s")
            }
            // TUN is handled in-process by hev-socks5-tunnel
            val pb = ProcessBuilder(cmd)
                .directory(context.noBackupFilesDir)
                .redirectErrorStream(true)
            val dnsServers = DirectNetwork.systemDnsServers(context)
            if (dnsServers.isNotEmpty()) pb.environment()["AZX_DNS"] = dnsServers.joinToString(",")
            val proc = pb.start()
            process = proc
            running.set(true)
            wanted = true
            lastEndpoint = endpoint
            lastRoamEnabled = roamEnabled
            val epLabel = WgConfigParser.extractEndpoint(finalConf)
            val hasKey = Regex("(?im)^\\s*ObfsKey\\s*=").containsMatchIn(finalConf)
            val modeLabel = if (!obfEnabled) "plain" else if (hasKey) "frame" else "decoy"
            val envLabel = WgDiag.env(context)
            val diagSession = WgDiag.beginSession(epLabel, "live", envLabel)
            TunnelLogger.i(
                LogCategory.WG, "WG-START",
                "هسته اختصاصی وایرگارد آذرخش روی 127.0.0.1:$SOCKS_PORT راه‌اندازی شد ($epLabel)",
                "obfuscation=$obfEnabled mode=$modeLabel net=$envLabel roam=$roamEnabled restart=$isRestart"
            )
            repeat(15) {
                val ok = runCatching { Socket().use { it.connect(InetSocketAddress("127.0.0.1", SOCKS_PORT), 100) } }.isSuccess
                if (ok || proc.isAlive != true) return@repeat
                Thread.sleep(100)
            }
            logJob = scope.launch {
                runCatching {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { br ->
                        var line: String?
                        while (br.readLine().also { line = it } != null && running.get()) {
                            val msg = line.orEmpty()
                            if (WgDiag.ingest(diagSession, msg)) continue
                            when {
                                msg.contains("ERROR", ignoreCase = true) || msg.contains("failed", ignoreCase = true) ->
                                    TunnelLogger.w(LogCategory.WG, "WG", msg)
                                msg.contains("roam", ignoreCase = true) || msg.contains("listening", ignoreCase = true) || msg.contains("handshake", ignoreCase = true) ->
                                    TunnelLogger.i(LogCategory.WG, "WG", msg)
                                else -> TunnelLogger.d(LogCategory.WG, "WG", msg)
                            }
                        }
                    }
                }
                if (process !== proc) return@launch
                running.set(false)
                val ep = lastEndpoint
                if (wanted && ep != null) {
                    val now = System.currentTimeMillis()
                    val ok = synchronized(restartTs) {
                        while (restartTs.isNotEmpty() && now - restartTs.first() > 60_000L) restartTs.removeFirst()
                        restartTs.addLast(now); restartTs.size <= 5
                    }
                    if (ok) {
                        TunnelLogger.w(LogCategory.WG, "WG-RESTART", "هسته وایرگارد متوقف شد؛ راه‌اندازی دوباره")
                        scope.launch { kotlinx.coroutines.delay(1_000); if (wanted) start(context, ep, roamEnabled = lastRoamEnabled, isRestart = true) }
                    } else {
                        wanted = false
                        TunnelLogger.e(LogCategory.WG, "WG-GIVEUP", "هسته وایرگارد مدام متوقف می‌شود")
                    }
                }
            }
            waitForPort()
            true
        }.onFailure { err ->
            TunnelLogger.e(LogCategory.WG, "WG-ERR", "خطا در اجرای هسته وایرگارد", err.localizedMessage)
            running.set(false)
        }.getOrDefault(false)
    }

    private fun waitForPort() {
        repeat(20) {
            val ok = runCatching {
                Socket().use { it.connect(InetSocketAddress("127.0.0.1", SOCKS_PORT), 100) }
            }.isSuccess
            if (ok || process?.isAlive != true) return
            Thread.sleep(100)
        }
    }

    /** Obfuscation as the user set it, minus configs where plain WireGuard is the only mode that ever answered. */
    fun effectiveObf(endpoint: ServerEndpointEntity): Boolean =
        endpoint.secretKey != "OBF=0" && !WgObfMemory.plainForced(endpoint)

    // v106 ping rebuild. Old design: ONE probe at a time, obf probe -> plain probe -> obf confirm, 6.5 s handshake
    // window each (a dead server cost ~40 s, a list of N servers N x that), single-shot (no retry on a new UDP port,
    // so flaky servers randomly failed), 5 latency samples with 4-5 s timeouts.
    // New design:
    //  - ONE probe per server, using the same core as the live tunnel INCLUDING the handshake watchdog
    //    (fresh UDP port + new init at 1.5 / 3.5 / 6 / 9.5 s), so the ping answers "would the tunnel come up",
    //    not "did the first packet get lucky";
    //  - hard budget: handshake <= 10 s, latency <= ~4 s; a dead server costs ~10 s, a good one ~1-2 s;
    //  - up to PING_SLOTS probes run in parallel; the same config is never probed twice at once
    //    (two clients with the same key flip the server's single endpoint per peer);
    //  - a successful result is reused for 10 s (several UI paths ping the same server); failures never are.

    private const val PING_SLOTS = 3
    private const val PING_CACHE_MS = 10_000L
    private val pingSlots = kotlinx.coroutines.sync.Semaphore(PING_SLOTS)
    private val pingLocks = java.util.concurrent.ConcurrentHashMap<String, kotlinx.coroutines.sync.Mutex>()
    private class CachedPing(val at: Long, val r: WgPingResult)
    private val pingCache = java.util.concurrent.ConcurrentHashMap<String, CachedPing>()

    /** Handshake budget of one probe. Covers the watchdog kicks at 1.5 / 3.5 / 6 / 9.5 s. */
    private const val HANDSHAKE_WAIT_MS = 10_000L

    /** Real WireGuard latency in ms. Returns -1 if the tunnel does not carry traffic. */
    suspend fun realDelay(endpoint: ServerEndpointEntity): Int = realDelayDetailed(endpoint).ms

    suspend fun realDelayDetailed(endpoint: ServerEndpointEntity): WgPingResult = kotlinx.coroutines.withContext(Dispatchers.IO) {
        val ctx = VlessProcessManager.appContext ?: return@withContext WgPingResult(-1, false, -1, "no app context")
        if (!WgConfigParser.looksLikeWireGuard(endpoint.url)) return@withContext WgPingResult(-1, false, -1, "bad config")
        val label = WgConfigParser.extractEndpoint(endpoint.url).ifBlank { endpoint.name }

        // This very config is the live tunnel: measure through it, never start a second client with the same key.
        val live = lastEndpoint
        if (isRunning() && live != null && live.url == endpoint.url) {
            val lat = measureLatency(SOCKS_PORT)
            val r = WgPingResult(lat.ms, true, -1, lat.note)
            logPing(label, "live", r)
            return@withContext r
        }

        val bin = findBinary(ctx) ?: return@withContext WgPingResult(-1, false, -1, "no core binary")
        val key = endpoint.url
        val lock = pingLocks.getOrPut(key) { kotlinx.coroutines.sync.Mutex() }
        lock.withLock {
            val c = pingCache[key]
            if (c != null && System.currentTimeMillis() - c.at < PING_CACHE_MS) return@withLock c.r
            pingSlots.withPermit {
                val r = probeOnce(ctx, bin, endpoint, label)
                if (r.ms > 0) pingCache[key] = CachedPing(System.currentTimeMillis(), r) else pingCache.remove(key)
                r
            }
        }
    }

    private fun logPing(label: String, mode: String, r: WgPingResult) {
        val hs = if (r.handshakeOk) "ok(${r.handshakeMs}ms)" else "none"
        val details = "mode=$mode handshake=$hs | ${r.note}"
        if (r.ms > 0) {
            TunnelLogger.i(LogCategory.WG, "WG-PING", "پینگ WG $label: ${r.ms}ms", details)
        } else {
            TunnelLogger.w(LogCategory.WG, "WG-PING", "پینگ WG $label ناموفق", details)
        }
    }

    /** One throw-away probe; the core's own counters (azx-wg-stat) are appended to the result note. */
    private fun probeOnce(ctx: Context, bin: File, endpoint: ServerEndpointEntity, label: String): WgPingResult {
        val obf = effectiveObf(endpoint)
        val sess = WgDiag.beginSession(label, if (obf) "ping-obf" else "ping-plain", "")
        val t0 = System.currentTimeMillis()
        val r = probeCore(ctx, bin, endpoint, obf, sess)
        WgDiag.recordPing(label, sess.kind, r.ms, r.handshakeOk, r.handshakeMs, sess)
        val out = r.copy(note = r.note + " | took=${System.currentTimeMillis() - t0}ms | " + WgDiag.briefSummary(sess))
        logPing(label, if (obf) "obf+watchdog" else "plain+watchdog", out)
        return out
    }

    private fun probeCore(ctx: Context, bin: File, endpoint: ServerEndpointEntity, obf: Boolean, sess: WgSession): WgPingResult {
        val port = runCatching { java.net.ServerSocket(0).use { it.localPort } }.getOrNull()
            ?: return WgPingResult(-1, false, -1, "no free local port")
        val finalConf = WgConfigParser.normalizeConfig(endpoint.url)
        val handshakeOk = AtomicBoolean(false)
        val lastInitNs = java.util.concurrent.atomic.AtomicLong(0L)
        val hsMs = java.util.concurrent.atomic.AtomicInteger(-1)
        val inits = java.util.concurrent.atomic.AtomicInteger(0)
        var tempCfg: File? = null
        var proc: Process? = null
        try {
            tempCfg = File.createTempFile("wg-ping-", ".conf", ctx.cacheDir)
            tempCfg.writeText(finalConf)
            val cmd = listOf(
                bin.absolutePath,
                "-mode", "wg",
                "-wg-conf", tempCfg.absolutePath,
                "-socks", "127.0.0.1:$port",
                "-wg-obfs=$obf",
                "-wg-v",
                "-wg-stats", "2s"
                // watchdog stays ON (default): the probe must behave like the real tunnel
            )
            val pb = ProcessBuilder(cmd).directory(ctx.cacheDir).redirectErrorStream(true)
            val dnsServers = DirectNetwork.systemDnsServers(ctx)
            if (dnsServers.isNotEmpty()) pb.environment()["AZX_DNS"] = dnsServers.joinToString(",")
            val p = pb.start()
            proc = p
            Thread {
                runCatching {
                    BufferedReader(InputStreamReader(p.inputStream)).use { br ->
                        var line: String?
                        while (br.readLine().also { line = it } != null) {
                            val l = line.orEmpty()
                            if (WgDiag.ingest(sess, l, log = false)) continue
                            if (l.contains("Sending handshake initiation")) {
                                lastInitNs.set(System.nanoTime())
                                inits.incrementAndGet()
                            } else if (l.contains("Received handshake response")) {
                                val t0 = lastInitNs.get()
                                if (t0 != 0L && hsMs.get() < 0) {
                                    hsMs.set(((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1))
                                }
                                handshakeOk.set(true)
                            }
                        }
                    }
                }
            }.apply { isDaemon = true }.start()

            // The handshake clock starts when the core is up: process start-up is not the server's fault.
            var up = false
            for (i in 0 until 30) {
                up = runCatching { Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 100) } }.isSuccess
                if (up) break
                if (!p.isAlive) return WgPingResult(-1, false, -1, "core exited at start")
                Thread.sleep(50)
            }
            if (!up) return WgPingResult(-1, false, -1, "core SOCKS port never came up")

            val t0 = System.currentTimeMillis()
            while (!handshakeOk.get() && System.currentTimeMillis() - t0 < HANDSHAKE_WAIT_MS) {
                if (!p.isAlive) return WgPingResult(-1, false, -1, "core exited while waiting for the handshake")
                Thread.sleep(25)
            }
            if (!handshakeOk.get()) {
                return WgPingResult(-1, false, -1, "no handshake answer in ${HANDSHAKE_WAIT_MS / 1000}s (obf=$obf, inits sent=${inits.get()})")
            }

            val lat = measureLatency(port)
            return WgPingResult(lat.ms, true, hsMs.get(), lat.note + " inits=${inits.get()}")
        } catch (e: Exception) {
            return WgPingResult(-1, handshakeOk.get(), hsMs.get(), "probe error: ${e.javaClass.simpleName} ${e.localizedMessage}")
        } finally {
            runCatching { proc?.destroyForcibly() }
            runCatching { tempCfg?.delete() }
        }
    }

    private class Lat(val ms: Int, val note: String)

    private fun ipStr(ip: ByteArray) = ip.joinToString(".") { (it.toInt() and 0xFF).toString() }

    /**
     * Latency through an UP tunnel. The four targets are raced in parallel; the first that answers
     * becomes the measuring target and the reported value is the median of 3 connects to it.
     * Fallback: DNS over TCP/53 (v100 method). All failing = the tunnel carries no traffic.
     */
    private fun measureLatency(socksPort: Int): Lat {
        val targets = listOf(
            byteArrayOf(1, 1, 1, 1),
            byteArrayOf(8, 8, 8, 8),
            byteArrayOf(9, 9, 9, 9),
            byteArrayOf(208.toByte(), 67, 222.toByte(), 222.toByte())
        )
        val errs = StringBuilder()
        var winner = -1
        var firstMs = -1
        val pool = java.util.concurrent.Executors.newFixedThreadPool(targets.size)
        try {
            val cs = java.util.concurrent.ExecutorCompletionService<Pair<Int, Int>>(pool)
            targets.forEachIndexed { idx, ip ->
                cs.submit(java.util.concurrent.Callable { Pair(idx, tcpConnectRtt(socksPort, ip, 443, 3_000)) })
            }
            for (n in targets.indices) {
                val (idx, ms) = runCatching { cs.take().get() }.getOrNull() ?: continue
                if (ms > 0) { winner = idx; firstMs = ms; break }
                errs.append(ipStr(targets[idx])).append(":443=").append(ms).append(' ')
            }
        } finally {
            pool.shutdownNow()
        }
        if (winner >= 0) {
            val samples = ArrayList<Int>(5)
            samples.add(firstMs)
            for (n in 0 until 2) {
                val ms = tcpConnectRtt(socksPort, targets[winner], 443, 2_500)
                if (ms > 0) samples.add(ms)
            }
            samples.sort()
            return Lat(samples[(samples.size - 1) / 2], "tcp443 ${ipStr(targets[winner])} n=${samples.size}")
        }
        for (dns in listOf(byteArrayOf(1, 1, 1, 1))) {
            val ms = runCatching { dnsRoundTrip(socksPort, dns, 3_000) }.getOrDefault(-1)
            if (ms > 0) return Lat(ms, "dns53 ${ipStr(dns)} (tcp443 failed: ${errs.toString().trim()})")
        }
        return Lat(-1, "handshake ok but no traffic: tcp443 [${errs.toString().trim()}] dns53 failed")
    }

    /**
     * One SOCKS5 CONNECT through the core. The time until the reply is one tunnel round trip.
     * > 0 = ms, -1 = no reply / IO error, -(100 + rep) = SOCKS error code rep (6 timeout, 5 refused, 3 unreachable).
     */
    private fun tcpConnectRtt(socksPort: Int, ip: ByteArray, port: Int, timeoutMs: Int): Int {
        val s = Socket()
        try {
            s.tcpNoDelay = true
            s.connect(InetSocketAddress("127.0.0.1", socksPort), 2_000)
            s.soTimeout = timeoutMs
            val o = s.getOutputStream()
            val i = s.getInputStream()
            o.write(byteArrayOf(5, 1, 0)); o.flush()
            val g = ByteArray(2)
            if (readFully(i, g) < 2 || g[1].toInt() != 0) return -1
            val t0 = System.nanoTime()
            o.write(byteArrayOf(5, 1, 0, 1, ip[0], ip[1], ip[2], ip[3], (port ushr 8).toByte(), port.toByte())); o.flush()
            val h = ByteArray(10)
            if (readFully(i, h) < 10) return -1
            val rep = h[1].toInt() and 0xFF
            if (rep != 0) return -(100 + rep)
            return ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1)
        } catch (_: Exception) {
            return -1
        } finally {
            runCatching { s.close() }
        }
    }

    private fun dnsRoundTrip(socksPort: Int, dns: ByteArray, firstReplyTimeoutMs: Int): Int {
        val s = Socket()
        try {
            s.tcpNoDelay = true
            s.connect(InetSocketAddress("127.0.0.1", socksPort), 2_000)
            s.soTimeout = firstReplyTimeoutMs
            val o = s.getOutputStream()
            val i = s.getInputStream()
            o.write(byteArrayOf(5, 1, 0)); o.flush()
            val g = ByteArray(2)
            if (readFully(i, g) < 2 || g[1].toInt() != 0) return -1
            o.write(byteArrayOf(5, 1, 0, 1, dns[0], dns[1], dns[2], dns[3], 0, 53)); o.flush()
            val h = ByteArray(10)
            if (readFully(i, h) < 10 || h[1].toInt() != 0) return -1
            val cold = dnsQueryOnce(o, i, 0x1001)
            if (cold < 0) return -1
            s.soTimeout = 4_000
            val samples = ArrayList<Int>(5)
            for (n in 0 until 2) {
                val ms = runCatching { dnsQueryOnce(o, i, 0x2000 + n) }.getOrDefault(-1)
                if (ms > 0) samples.add(ms)
            }
            if (samples.isEmpty()) return cold
            samples.sort()
            return samples[(samples.size - 1) / 2]
        } finally {
            runCatching { s.close() }
        }
    }

    private fun dnsQueryOnce(o: java.io.OutputStream, i: java.io.InputStream, id: Int): Int {
        val q = buildDnsQuery(id)
        val t0 = System.nanoTime()
        o.write(byteArrayOf((q.size ushr 8).toByte(), q.size.toByte()))
        o.write(q)
        o.flush()
        val lb = ByteArray(2)
        if (readFully(i, lb) < 2) return -1
        val len = ((lb[0].toInt() and 0xFF) shl 8) or (lb[1].toInt() and 0xFF)
        if (len < 12) return -1
        val buf = ByteArray(len)
        if (readFully(i, buf) < len) return -1
        val rid = ((buf[0].toInt() and 0xFF) shl 8) or (buf[1].toInt() and 0xFF)
        if (rid != id) return -1
        return ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)
    }

    private fun buildDnsQuery(id: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write(id ushr 8); out.write(id and 0xFF)
        out.write(0x01); out.write(0x00)             // RD
        out.write(0); out.write(1)                   // QDCOUNT = 1
        for (k in 0 until 6) out.write(0)            // AN/NS/AR = 0
        for (label in listOf("www", "gstatic", "com")) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0)
        out.write(0); out.write(1)                   // QTYPE A
        out.write(0); out.write(1)                   // QCLASS IN
        return out.toByteArray()
    }

    private fun readFully(i: java.io.InputStream, b: ByteArray): Int {
        var n = 0
        while (n < b.size) {
            val r = i.read(b, n, b.size - n)
            if (r < 0) break
            n += r
        }
        return n
    }

    fun stop() {
        wanted = false
        running.set(false)
        logJob?.cancel()
        logJob = null
        val proc = process
        process = null
        runCatching {
            if (proc != null) {
                proc.destroy()
                if (!proc.waitFor(500, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                    proc.destroyForcibly()
                    proc.waitFor(200, java.util.concurrent.TimeUnit.MILLISECONDS)
                }
            }
        }
        runCatching { cfgFile?.delete() }
        cfgFile = null
    }
}

/**
 * v100: remembers per config that obfuscation never got an answer while plain WireGuard did.
 * Set by the ping test (WgProcessManager.realDelay), read when the real tunnel starts.
 */
object WgObfMemory {
    private const val PREFS = "wg_obf_memory"

    private fun key(endpoint: ServerEndpointEntity): String {
        val d = java.security.MessageDigest.getInstance("SHA-256").digest(endpoint.url.toByteArray(Charsets.UTF_8))
        return "k_" + d.take(8).joinToString("") { "%02x".format(it) }
    }

    private fun prefs() = VlessProcessManager.appContext?.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun plainForced(endpoint: ServerEndpointEntity): Boolean =
        runCatching { prefs()?.getBoolean(key(endpoint), false) ?: false }.getOrDefault(false)

    fun set(endpoint: ServerEndpointEntity, plainForced: Boolean) {
        runCatching { prefs()?.edit()?.putBoolean(key(endpoint), plainForced)?.apply() }
    }
}