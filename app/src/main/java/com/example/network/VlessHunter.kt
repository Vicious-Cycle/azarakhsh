package com.example.network

import android.util.Base64
import com.example.core.logging.LogCategory
import com.example.core.logging.TunnelLogger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * Finds working VLESS configs: downloads subscription / list links, extracts vless:// links,
 * filters by a quick TCP connect, then measures REAL delay (an HTTPS 204 request through a temporary
 * throw-away core process, like v2rayN "real delay"). Uses libazarakhsh.so -mode vless (see VlessProcessManager).
 */
object VlessHunter {

    data class Result(val raw: String, val link: VlessLink, val tcpMs: Int, val delayMs: Int, val realIp: String = "", val countryCode: String = "")

    data class Report(
        val sourcesOk: Int,
        val sourcesFailed: Int,
        val found: Int,
        val usable: Int,
        val reachable: Int,
        val tested: Int,
        val ok: List<Result>
    )

    private const val MAX_BODY = 3_000_000L
    private const val MAX_USABLE = 400
    private const val MAX_REAL_TESTS = 24
    private const val PROBE_URL = "https://www.gstatic.com/generate_204"
    private const val FALLBACK_PROBE_URL = "https://cp.cloudflare.com/generate_204"
    private val linkRegex = Regex("""vless://[^\s"'<>\\]+""", RegexOption.IGNORE_CASE)
    private val supportedNet = setOf("tcp", "raw", "ws", "httpupgrade", "grpc", "xhttp", "splithttp")

    // ---------- fetching ----------

    private fun fetchText(client: OkHttpClient, url: String): String? = runCatching {
        val httpUrl = url.toHttpUrlOrNull() ?: return@runCatching null
        // same guard as the web learner: a chat message must not make the app probe the user's LAN
        if (!com.example.core.ai.LonaWebLearner.isSafeFetchUrl(httpUrl)) return@runCatching null
        val req = Request.Builder().url(httpUrl).header("User-Agent", "v2rayNG/1.9.0").build()
        client.newCall(req).execute().use { r ->
            if (!r.isSuccessful) null else r.peekBody(MAX_BODY).string()
        }
    }.getOrNull()

    /** The running main Xray (if any) is a second way out when the direct download is blocked. */
    private fun fetchViaVless(url: String): String? {
        if (!VlessProcessManager.isRunning()) return null
        val c = OkHttpClient.Builder()
            .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", VlessProcessManager.SOCKS_PORT)))
            .connectTimeout(10, TimeUnit.SECONDS).readTimeout(15, TimeUnit.SECONDS).build()
        return try { fetchText(c, url) } finally { c.dispatcher.executorService.shutdown() }
    }

    private fun hostIsPrivate(h: String): Boolean {
        val x = h.lowercase()
        if (x == "localhost" || x.endsWith(".local") || x.endsWith(".internal") || x.endsWith(".lan")) return true
        if (x.contains(':')) return x == "::1" || x.startsWith("fe80") || x.startsWith("fc") || x.startsWith("fd")
        val isV4 = Regex("""\d{1,3}(\.\d{1,3}){3}""").matches(x)
        return isV4 && !com.example.core.ai.LonaWebLearner.isPublicRoutableIp(x)
    }

    fun extractLinks(text: String): List<String> {
        fun scan(t: String) = linkRegex.findAll(t).map { it.value.trimEnd(',', ';', ')', '.', '`') }.toList()
        val direct = scan(text)
        if (direct.isNotEmpty()) return direct
        val compact = text.trim().replace(Regex("\\s+"), "")
        for (flags in intArrayOf(Base64.DEFAULT, Base64.URL_SAFE)) {
            val decoded = runCatching { String(Base64.decode(compact, flags), Charsets.UTF_8) }.getOrNull()
            if (decoded != null) {
                val found = scan(decoded)
                if (found.isNotEmpty()) return found
            }
        }
        return emptyList()
    }

    // ---------- probes ----------

    // liveness tests bypass our own tunnel: bound to the phone's real network (see DirectNetwork)
    private fun tcpConnectMs(host: String, port: Int): Int = DirectNetwork.tcpConnectMs(host, port)

    /** Starts a throw-away Xray for [raw] with a SOCKS port, runs [block] with an OkHttp client that goes through it, then kills it. */
    private suspend fun <T> withTempVless(raw: String, cleanIp: String = "", forceFrag: Boolean = false, block: suspend (OkHttpClient) -> T): T? = withContext(Dispatchers.IO) {
        val ctx = VlessProcessManager.appContext ?: return@withContext null
        val bin = VlessProcessManager.findBinary(ctx) ?: return@withContext null
        val link = VlessConfigParser.parseLink(raw) ?: return@withContext null
        if (VlessConfigParser.unsupportedReason(link) != null) return@withContext null
        val port = runCatching { ServerSocket(0).use { it.localPort } }.getOrNull() ?: return@withContext null
        var proc: Process? = null
        val http = OkHttpClient.Builder()
            .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port)))
            .connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(5, TimeUnit.SECONDS)
            .callTimeout(6, TimeUnit.SECONDS)
            .retryOnConnectionFailure(false)
            .followRedirects(false)
            .build()
        try {
            val probeArgs = VlessProcessManager.coreArgs(bin, raw.lines().first().trim(), port, cleanIp = cleanIp, fragment = forceFrag) + listOf("-api", "", "-mem-limit-mb", "32", "-gc-percent", "50")
            proc = ProcessBuilder(probeArgs)
                .directory(ctx.cacheDir).redirectErrorStream(true).start()
            val p = proc
            // drain output so the pipe never blocks Xray
            Thread { runCatching { val buf = ByteArray(4096); while (p.inputStream.read(buf) >= 0) { /* drain */ } } }.apply { isDaemon = true }.start()
            var up = false
            repeat(80) {
                if (!up) {
                    up = runCatching { Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 100) } }.isSuccess
                    if (!up) {
                        if (!p.isAlive) return@withContext null
                        Thread.sleep(25)
                    }
                }
            }
            if (!up) return@withContext null
            block(http)
        } catch (_: Exception) {
            null
        } finally {
            runCatching { proc?.destroyForcibly() }
            http.dispatcher.executorService.shutdown()
            http.connectionPool.evictAll()
        }
    }

    private fun singleHttpProbe(http: OkHttpClient, url: String): Int {
        val t0 = System.nanoTime()
        val ok = runCatching {
            http.newCall(Request.Builder().url(url).header("Cache-Control", "no-cache").build()).execute().use { it.code == 204 || it.code == 200 }
        }.getOrDefault(false)
        return if (ok) ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1) else -1
    }

    private fun probeOnce(http: OkHttpClient): Int {
        val ms = singleHttpProbe(http, PROBE_URL)
        if (ms > 0) return ms
        return singleHttpProbe(http, FALLBACK_PROBE_URL)
    }

    /**
     * Fast v2rayNG-style batch Real Delay:
     * 1) Parallel TCP pre-check (1.2s)
     * 2) Single `libazarakhsh.so -mode vless-ping` process running 16 concurrent Xray `core.Dial` probes
     *    directly against `https://www.gstatic.com/generate_204` (no SOCKS5 or per-config process overhead).
     */
    suspend fun realDelayBatch(
        items: List<Pair<Long, Pair<String, String>>>,
        enableFragment: Boolean = true,
        fragmentPackets: String = "auto",
        fragmentLength: String = "50-100",
        fragmentInterval: String = "10-20",
        fragmentMaxSplit: String = "10",
        onResult: suspend (id: Long, ms: Int) -> Unit
    ) = withContext(Dispatchers.IO) {
        if (items.isEmpty()) return@withContext
        val ctx = VlessProcessManager.appContext
        val bin = ctx?.let { VlessProcessManager.findBinary(it) }
        if (ctx == null || bin == null) {
            TunnelLogger.e(
                LogCategory.SYSTEM, "VLESS-PING",
                "realDelayBatch aborted: ctx=${ctx != null}, bin=${bin?.absolutePath}"
            )
            items.forEach { (id, _) -> onResult(id, -1) }
            return@withContext
        }

        // Phase 1: resolve the server domain on the real network and pick a reachable IP.
        // This is only a HINT for the core: a config is NEVER dropped here. If the domain cannot be resolved
        // (DNS blocked / poisoned) or no resolved IP accepts TCP (UDP-based XHTTP/h3, poisoned answer), the
        // config is still sent to the core with no IP override, so Xray resolves and dials it by itself,
        // exactly like v2rayNG does. Dropping those configs was why VLESS/Xray configs showed no ping.
        val tcpSem = Semaphore(24)
        val reachable = coroutineScope {
            items.map { (id, pair) ->
                async {
                    val (raw, clean) = pair
                    val link = VlessConfigParser.parseLink(raw)
                    if (link == null || VlessConfigParser.unsupportedReason(link) != null) {
                        id to null
                    } else {
                        val first = raw.lines().first().trim()
                        val customClean = clean.trim()
                        val dialHost = link.host.trim().trim('[', ']')
                        val effectiveClean = when {
                            customClean.isNotBlank() -> customClean
                            dialHost.isBlank() || isIpLiteral(dialHost) -> ""
                            else -> {
                                val ips = DirectNetwork.resolveAllIps(dialHost)
                                    .ifEmpty { DirectNetwork.dohResolve(dialHost) }
                                val candidates = ips.take(4)
                                val okIp = candidates.firstOrNull { ip ->
                                    tcpSem.withPermit { DirectNetwork.tcpConnectMs(ip, link.port, 3500) >= 0 }
                                }
                                // Even when no IP answered the quick TCP check (slow mobile network, UDP-based
                                // XHTTP/h3), still hand the core an IP we resolved: the ping process has no
                                // usable system DNS on Android, so letting it resolve the name itself was the
                                // main reason every domain config ended as an error here.
                                val pick = okIp ?: candidates.firstOrNull()
                                when {
                                    pick == null -> ""
                                    pick.contains(':') -> "[$pick]:${link.port}"
                                    else -> "$pick:${link.port}"
                                }
                            }
                        }
                        id to (first to effectiveClean)
                    }
                }
            }.awaitAll()
        }

        val ready = mutableListOf<Triple<Long, String, String>>()
        var droppedCount = 0
        for ((id, valid) in reachable) {
            if (valid == null) {
                droppedCount++
                onResult(id, -1)
            } else {
                ready += Triple(id, valid.first, valid.second)
            }
        }
        if (droppedCount > 0) {
            TunnelLogger.w(
                LogCategory.SYSTEM, "VLESS-PING",
                "realDelayBatch: $droppedCount/${items.size} کانفیگ نامعتبر یا پشتیبانی‌نشده بود"
            )
        }
        if (ready.isEmpty()) {
            TunnelLogger.w(LogCategory.SYSTEM, "VLESS-PING", "realDelayBatch: هیچ کانفیگ آماده‌ای برای تست نماند")
            return@withContext
        }

        var proc: Process? = null
        try {
            val pingArgs = buildList {
                add(bin.absolutePath); add("-mode"); add("vless-ping")
                add("-api"); add(""); add("-mem-limit-mb"); add("256"); add("-gc-percent"); add("50")
                if (enableFragment) {
                    add("-frag")
                    if (fragmentPackets.isNotBlank()) { add("-frag-packets"); add(fragmentPackets.trim()) }
                    if (fragmentLength.isNotBlank()) { add("-frag-length"); add(fragmentLength.trim()) }
                    if (fragmentInterval.isNotBlank()) { add("-frag-interval"); add(fragmentInterval.trim()) }
                    if (fragmentMaxSplit.isNotBlank()) { add("-frag-maxsplit"); add(fragmentMaxSplit.trim()) }
                }
            }
            val pb = ProcessBuilder(pingArgs).directory(ctx.cacheDir)
            // the phone's real DNS servers: Go on Android has no /etc/resolv.conf, so the core gets them from here
            val dnsServers = DirectNetwork.systemDnsServers(ctx)
            if (dnsServers.isNotEmpty()) pb.environment()["AZX_DNS"] = dnsServers.joinToString(",")
            val certDir = listOf("/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts")
                .firstOrNull { java.io.File(it).isDirectory }
            if (certDir != null) pb.environment()["SSL_CERT_DIR"] = certDir
            TunnelLogger.i(
                LogCategory.SYSTEM, "VLESS-PING",
                "شروع تست Real Delay برای ${ready.size} کانفیگ (frag=$enableFragment, dns=${dnsServers.joinToString(",")})"
            )
            val pingProc = pb.start()
            proc = pingProc
            val errTail = java.util.concurrent.ConcurrentLinkedQueue<String>()
            Thread {
                runCatching {
                    pingProc.errorStream.bufferedReader(Charsets.UTF_8).forEachLine { l ->
                        errTail.add(l.take(300)); while (errTail.size > 25) errTail.poll()
                    }
                }
            }.apply { isDaemon = true }.start()
            val hostById = ready.associate { (id, rawUrl, _) -> id to (VlessConfigParser.parseLink(rawUrl)?.host ?: "?") }
            val failures = mutableListOf<String>()
            val successes = mutableListOf<Pair<String, Int>>()

            pingProc.outputStream.bufferedWriter(Charsets.UTF_8).use { bw ->
                for ((id, rawUrl, clean) in ready) {
                    val obj = org.json.JSONObject().apply {
                        put("id", id)
                        put("url", rawUrl)
                        if (clean.isNotBlank()) put("clean", clean)
                    }
                    bw.write(obj.toString())
                    bw.newLine()
                }
                bw.flush()
            }

            val seenIds = HashSet<Long>(ready.size)
            pingProc.inputStream.bufferedReader(Charsets.UTF_8).use { br ->
                var line: String?
                while (br.readLine().also { line = it } != null) {
                    val obj = runCatching { org.json.JSONObject(line!!) }.getOrNull() ?: continue
                    val id = obj.optLong("id", Long.MIN_VALUE)
                    if (id == Long.MIN_VALUE) continue
                    val ms = obj.optInt("ms", -1)
                    seenIds.add(id)
                    if (ms > 0) successes += (hostById[id] ?: id.toString()) to ms
                    if (ms <= 0 && failures.size < 8) failures += "${hostById[id] ?: id}: ${obj.optString("err").ifBlank { "no answer" }}"
                    onResult(id, ms)
                }
            }
            val exitCode = runCatching { pingProc.waitFor() }.getOrDefault(-999)
            for ((id, _, _) in ready) {
                if (id !in seenIds) onResult(id, -1)
            }
            if (failures.isNotEmpty() || seenIds.size < ready.size || exitCode != 0) {
                TunnelLogger.w(
                    LogCategory.SYSTEM, "VLESS-PING",
                    "real delay: ${seenIds.size}/${ready.size} پاسخ (exit=$exitCode)، نمونه خطاها: ${failures.take(3).joinToString(" | ")}",
                    (failures + errTail.toList().takeLast(15)).joinToString("\n")
                )
            } else {
                val topRoutes = successes.sortedBy { it.second }.take(3).joinToString(" | ") { "${it.first}:${it.second}ms" }
                TunnelLogger.i(
                    LogCategory.SYSTEM, "VLESS-PING",
                    "real delay: ${successes.size}/${ready.size} مسیر موفق (exit=$exitCode)",
                    if (topRoutes.isNotEmpty()) "بهترین مسیرها: $topRoutes" else null
                )
            }
        } catch (e: Exception) {
            TunnelLogger.e(
                LogCategory.SYSTEM, "VLESS-PING",
                "realDelayBatch exception: ${e.javaClass.simpleName}: ${e.message}",
                e.stackTraceToString()
            )
            for ((id, _, _) in ready) onResult(id, -1)
        } finally {
            runCatching { proc?.destroyForcibly() }
        }
    }

    private fun isIpLiteral(h: String): Boolean =
        h.contains(':') || Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(h)

    /**
     * Real delay in ms through Xray `core.Dial` (matching v2rayNG MeasureOutboundDelay),
     * or -1 when the config does not work.
     */
    suspend fun realDelay(raw: String, cleanIp: String = ""): Int {
        var result = -1
        realDelayBatch(listOf(0L to (raw to cleanIp))) { _, ms -> result = ms }
        return result
    }

    /**
     * Real end-to-end traffic test (bypasses VPN):
     * 1) DirectNetwork TCP connect
     * 2) HTTPS 204 probe through throw-away Xray
     * 3) Real ~200KB data download to prove actual traffic flows (returns latencyMs to speedKBps, or -1 to 0).
     */
    suspend fun realTrafficTest(raw: String): Pair<Int, Int> {
        val link = VlessConfigParser.parseLink(raw) ?: return -1 to 0
        if (DirectNetwork.tcpConnectMs(link.host, link.port, 3000) < 0) return -1 to 0
        return withTempVless(raw) { http ->
            val ms = probeOnce(http)
            if (ms <= 0) return@withTempVless -1 to 0
            val kbps = runCatching {
                val t0 = System.nanoTime()
                val bytes = http.newCall(
                    Request.Builder().url("https://speed.cloudflare.com/__down?bytes=200000").build()
                ).execute().use { r ->
                    if (!r.isSuccessful) 0L else {
                        val src = r.body!!.source()
                        var n = 0L
                        val buf = ByteArray(16384)
                        while (true) {
                            val k = src.read(buf)
                            if (k < 0) break
                            n += k
                            if (n >= 200_000L) break
                        }
                        n
                    }
                }
                if (bytes < 16_384L) return@runCatching -1
                val sec = ((System.nanoTime() - t0) / 1e9).coerceAtLeast(0.05)
                ((bytes / 1024.0) / sec).toInt().coerceAtLeast(1)
            }.getOrDefault(-1)
            if (kbps <= 0) -1 to 0 else ms to kbps
        } ?: (-1 to 0)
    }

    /** Real delay through the MAIN running Xray (the one the VPN uses), or -1. */
    fun realDelayViaMain(): Int {
        if (!VlessProcessManager.isRunning()) return -1
        val c = OkHttpClient.Builder()
            .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", VlessProcessManager.SOCKS_PORT)))
            .connectTimeout(6, TimeUnit.SECONDS).readTimeout(8, TimeUnit.SECONDS).callTimeout(10, TimeUnit.SECONDS)
            .retryOnConnectionFailure(false).build()
        return try { probeOnce(c) } finally { c.dispatcher.executorService.shutdown(); c.connectionPool.evictAll() }
    }

    data class Quality(val probes: Int, val okProbes: Int, val medianMs: Int, val speedKBps: Int) {
        fun passes(): Boolean = okProbes >= (probes * 4 + 4) / 5 && medianMs in 1..3000 && speedKBps >= 100
        fun summary(): String = "$okProbes/$probes پاسخ، میانه ${medianMs}ms، سرعت ${speedKBps}KB/s"
    }

    /** "Stay a bit and watch": several spaced probes + a ~1 MB download through ONE temporary Xray. */
    suspend fun quality(raw: String, probes: Int = 5, gapMs: Long = 3_000L): Quality? = withTempVless(raw) { http ->
        val delays = ArrayList<Int>()
        repeat(probes) { i ->
            delays.add(probeOnce(http))
            if (i < probes - 1) kotlinx.coroutines.delay(gapMs)
        }
        val good = delays.filter { it > 0 }.sorted()
        val median = if (good.isEmpty()) -1 else good[good.size / 2]
        var kbps = 0
        if (good.isNotEmpty()) {
            kbps = runCatching {
                val t0 = System.nanoTime()
                val bytes = http.newCall(Request.Builder().url("https://speed.cloudflare.com/__down?bytes=1000000").build()).execute().use { r ->
                    if (!r.isSuccessful) 0L else {
                        val src = r.body!!.source(); var n = 0L; val buf = ByteArray(16384)
                        while (true) { val k = src.read(buf); if (k < 0) break; n += k; if (n >= 1_000_000L) break }
                        n
                    }
                }
                val sec = ((System.nanoTime() - t0) / 1e9).coerceAtLeast(0.05)
                ((bytes / 1024.0) / sec).toInt()
            }.getOrDefault(0)
        }
        Quality(probes, good.size, median, kbps)
    }

    // ---------- the hunt ----------

    suspend fun hunt(
        sourceUrls: List<String>,
        directLinks: List<String>,
        relayFetch: suspend (String) -> String? = { null },
        skip: (VlessLink) -> Boolean = { false },
        maxRealTests: Int = MAX_REAL_TESTS,
        perHostCap: Int = 2,
        parallel: Int = 4,
        allowTunnelFetch: Boolean = true,
        countryFilter: String? = null,
        onProgress: (String) -> Unit
    ): Report = coroutineScope {
        // list download: direct on the real network first; main Xray / Google relay stay available as fallbacks
        val client = DirectNetwork.bind(OkHttpClient.Builder())
            .connectTimeout(6, TimeUnit.SECONDS).readTimeout(8, TimeUnit.SECONDS).callTimeout(12, TimeUnit.SECONDS).followRedirects(true).build()

        withContext(Dispatchers.IO) { DirectNetwork.leakCheck() }?.let {
            TunnelLogger.w(LogCategory.SYSTEM, "VLESS-BYPASS", it, "تست‌های وصل بودن باید از شبکهٔ واقعی گوشی برن، نه تونل.")
        }
        var okSrc = 0
        var badSrc = 0
        val raws = LinkedHashSet<String>()
        directLinks.forEach { raws.add(it) }
        sourceUrls.forEachIndexed { i, u ->
            onProgress("دانلود لینک ${i + 1} از ${sourceUrls.size}…")
            val text = withContext(Dispatchers.IO) { fetchText(client, u) ?: if (allowTunnelFetch) fetchViaVless(u) else null }
                ?: if (allowTunnelFetch) u.toHttpUrlOrNull()?.takeIf { com.example.core.ai.LonaWebLearner.isSafeFetchUrl(it) }?.let { relayFetch(u) } else null
            val links = text?.let { extractLinks(it) }.orEmpty()
            if (links.isEmpty()) badSrc++ else okSrc++
            raws.addAll(links)
        }
        client.dispatcher.executorService.shutdown()

        // parse + filter + dedupe
        val seen = HashSet<String>()
        val usable = raws.mapNotNull { raw ->
            val l = VlessConfigParser.parseLink(raw) ?: return@mapNotNull null
            val net = l.p("type").ifBlank { "tcp" }.lowercase()
                        if (net !in supportedNet) return@mapNotNull null
            if (hostIsPrivate(l.host)) return@mapNotNull null
            if (skip(l)) return@mapNotNull null
            if (VlessConfigParser.unsupportedReason(l) != null) return@mapNotNull null
            val key = "${l.uuid}@${l.host}:${l.port}/${l.p("path")}/${l.p("sni")}"
            if (!seen.add(key)) return@mapNotNull null
            raw to l
        }.take(MAX_USABLE)

        if (usable.isEmpty()) {
            return@coroutineScope Report(okSrc, badSrc, raws.size, 0, 0, 0, emptyList())
        }

        // phase 1: quick TCP filter
        onProgress("تست اتصال TCP روی ${usable.size} کانفیگ…")
        val tcpSem = Semaphore(40)
        val tcp = usable.map { (raw, l) ->
            async(Dispatchers.IO) { tcpSem.withPermit { Triple(raw, l, tcpConnectMs(l.host, l.port)) } }
        }.awaitAll()
        val reachable = tcp.filter { it.third >= 0 }.sortedBy { it.third }
        val targetCc = countryFilter?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
        val geoMap = HashMap<String, VlessGeoResolver.GeoInfo>()
        val countryMatched = if (targetCc != null && reachable.isNotEmpty()) {
            onProgress("بررسی کشور آی‌پی واقعی (${reachable.size} سرور برای $targetCc)…")
            val geoSem = Semaphore(12)
            val resolvedList = reachable.map { item ->
                async(Dispatchers.IO) {
                    geoSem.withPermit { item to VlessGeoResolver.lookupGeo(item.second.host) }
                }
            }.awaitAll()
            resolvedList.mapNotNull { (item, geo) ->
                if (geo != null) geoMap[item.second.host] = geo
                if (geo != null && geo.countryCode.equals(targetCc, ignoreCase = true)) item else null
            }
        } else {
            reachable
        }

        // keep at most 2 configs per host:port so one box does not eat all the real tests
        val perHost = HashMap<String, Int>()
        val picked = countryMatched.filter { (_, l, _) ->
            val k = "${l.host}:${l.port}"
            val n = (perHost[k] ?: 0) + 1
            perHost[k] = n
            n <= perHostCap
        }.take(maxRealTests)

        // phase 2: real delay through Xray, 4 at a time
        val sem = Semaphore(parallel)
        var done = 0
        val results = picked.map { (raw, l, tcpMs) ->
            async(Dispatchers.IO) {
                val d = sem.withPermit { realDelay(raw) }
                val geo = if (d > 0) (geoMap[l.host] ?: VlessGeoResolver.lookupGeo(l.host)) else geoMap[l.host]
                synchronized(this@VlessHunter) { done++; onProgress("تست real delay: $done از ${picked.size}") }
                Result(raw, l, tcpMs, d, realIp = geo?.ip.orEmpty(), countryCode = geo?.countryCode.orEmpty())
            }
        }.awaitAll()

        val ok = results.filter { it.delayMs > 0 }.sortedBy { it.delayMs }
        TunnelLogger.i(
            LogCategory.SYSTEM, "VLESS-HUNT",
            "شکار VLESS: ${raws.size} پیدا، ${usable.size} قابل‌استفاده، ${reachable.size} TCP باز، ${ok.size} سالم"
        )
        Report(okSrc, badSrc, raws.size, usable.size, reachable.size, picked.size, ok)
    }
}
