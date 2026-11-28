package com.example.network

import android.content.Context
import android.net.Uri
import android.util.Base64
import com.example.core.logging.LogCategory
import com.example.core.logging.TunnelLogger
import com.example.data.local.ServerEndpointEntity
import com.example.data.model.BypassSettings
import com.example.data.model.EndpointType
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.TimeUnit
import java.io.InputStreamReader
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Universal parser for DNSTT configs from ScriptTunnel and other Android/desktop DNSTT apps:
 *  - dnstt://base64_json  or  dnstt://ns.domain.com?pubkey=...&doh=...&name=...
 *  - dns://base64_json    or  dns://ns.domain.com?pubkey=...&udp=...
 *  - Raw JSON: {"domain":"...","pubkey":"...","doh":"...","dot":"...","udp":"...","name":"..."}
 *  - CLI / key-value text: "-doh https://dns.google/dns-query -pubkey <hex> ns.example.com"
 */
object DnsttConfigParser {

    fun looksLikeDnstt(raw: String): Boolean {
        val t = raw.trim()
        val lower = t.lowercase()
        return lower.startsWith("azxdns://") ||
            lower.startsWith("dnstt://") ||
            lower.startsWith("dns://") ||
            (t.startsWith("{") && (lower.contains("pubkey") || lower.contains("publickey") || lower.contains("public_key"))) ||
            (lower.contains("-pubkey") || (lower.contains("pubkey") && (lower.contains("doh") || lower.contains("dot") || lower.contains("udp") || lower.contains("domain") || lower.contains("ns"))))
    }

    fun parse(raw: String): ServerEndpointEntity? {
        val trimmed = raw.trim()
        if (trimmed.isBlank()) return null

        // 0. Azarakhsh native DNS tunnel URI: azxdns://domain1,domain2?key=...&enc=1&resolvers=1.1.1.1,8.8.8.8&compress=0&name=...
        if (trimmed.startsWith("azxdns://", ignoreCase = true)) {
            val payload = trimmed.substringAfter("://")
            if (!payload.contains("?") && !payload.contains(".")) {
                val decoded = runCatching {
                    String(Base64.decode(payload, Base64.URL_SAFE or Base64.DEFAULT), Charsets.UTF_8)
                }.getOrNull()
                if (decoded != null && decoded.trimStart().startsWith("{")) {
                    parseJson(decoded)?.let { return it }
                }
            }
            val uri = runCatching { Uri.parse(trimmed) }.getOrNull()
            if (uri != null) {
                val host = uri.host.orEmpty().trim()
                val domains = firstNonBlank(uri.getQueryParameter("domains"), host)
                val key = firstNonBlank(
                    uri.getQueryParameter("key"),
                    uri.getQueryParameter("secret"),
                    uri.getQueryParameter("pubkey")
                )
                val enc = firstNonBlank(uri.getQueryParameter("enc"), "1")
                val resolvers = uri.getQueryParameter("resolvers").orEmpty().trim()
                val compress = firstNonBlank(uri.getQueryParameter("compress"), "0")
                val name = firstNonBlank(uri.getQueryParameter("name"), uri.fragment, domains)
                if (domains.isNotBlank()) {
                    val meta = buildString {
                        append("azxdns://enc=").append(enc)
                        append("&compress=").append(compress)
                        if (resolvers.isNotBlank()) append("&resolvers=").append(resolvers)
                    }
                    return ServerEndpointEntity(
                        name = name.ifBlank { "AZX-DNS $domains" },
                        url = domains,
                        secretKey = key,
                        type = EndpointType.DNSTT.name,
                        customSniHost = meta,
                        weight = 2,
                        isParallelActive = true
                    )
                }
            }
        }

        // 1. URI forms: dnstt://... or dns://...
        if (trimmed.startsWith("dnstt://", ignoreCase = true) || trimmed.startsWith("dns://", ignoreCase = true)) {
            val payload = trimmed.substringAfter("://")
            // 1a. Try Base64 JSON first (e.g. dnstt://eyJkb21haW4iOi... )
            if (!payload.contains("?") && !payload.contains(".")) {
                val decoded = runCatching {
                    String(Base64.decode(payload, Base64.URL_SAFE or Base64.DEFAULT), Charsets.UTF_8)
                }.getOrNull()
                if (decoded != null && decoded.trimStart().startsWith("{")) {
                    parseJson(decoded)?.let { return it }
                }
            }
            // 1b. Query URI: dnstt://ns.domain.com?pubkey=...&doh=...&name=...
            val uri = runCatching { Uri.parse(trimmed) }.getOrNull()
            if (uri != null) {
                val host = uri.host.orEmpty().trim()
                val pubkey = firstNonBlank(
                    uri.getQueryParameter("pubkey"),
                    uri.getQueryParameter("publicKey"),
                    uri.getQueryParameter("public_key"),
                    uri.getQueryParameter("key")
                )
                val transport = firstNonBlank(
                    uri.getQueryParameter("doh")?.let { ensureScheme(it, "https://") },
                    uri.getQueryParameter("dot")?.let { ensureDot(it) },
                    uri.getQueryParameter("udp")?.let { ensureUdp(it) },
                    uri.getQueryParameter("resolver"),
                    uri.getQueryParameter("addr")
                ).ifBlank { "https://dns.google/dns-query" }
                val name = firstNonBlank(uri.getQueryParameter("name"), uri.fragment, host)
                if (host.isNotBlank() && pubkey.isNotBlank()) {
                    return ServerEndpointEntity(
                        name = name.ifBlank { "DNSTT $host" },
                        url = host,
                        secretKey = pubkey,
                        type = EndpointType.DNSTT.name,
                        customSniHost = transport,
                        weight = 1,
                        isParallelActive = true
                    )
                }
            }
        }

        // 2. JSON object
        if (trimmed.startsWith("{")) {
            parseJson(trimmed)?.let { return it }
        }

        // 3. CLI flags or multiline key=value / key:value
        return parseCliOrKeyValue(trimmed)
    }

    private fun parseJson(jsonText: String): ServerEndpointEntity? = runCatching {
        val obj = JSONObject(jsonText)
        val domain = firstNonBlank(
            obj.optString("domain"),
            obj.optString("ns"),
            obj.optString("nameserver"),
            obj.optString("url"),
            obj.optString("host")
        )
        val pubkey = firstNonBlank(
            obj.optString("pubkey"),
            obj.optString("publicKey"),
            obj.optString("public_key"),
            obj.optString("key")
        )
        val transport = firstNonBlank(
            obj.optString("doh").takeIf { it.isNotBlank() }?.let { ensureScheme(it, "https://") },
            obj.optString("dot").takeIf { it.isNotBlank() }?.let { ensureDot(it) },
            obj.optString("udp").takeIf { it.isNotBlank() }?.let { ensureUdp(it) },
            obj.optString("resolver"),
            obj.optString("transport"),
            obj.optString("sni")
        ).ifBlank { "https://dns.google/dns-query" }
        val name = firstNonBlank(obj.optString("name"), obj.optString("remarks"), domain)
        if (domain.isBlank() || pubkey.isBlank()) return@runCatching null
        ServerEndpointEntity(
            name = name.ifBlank { "DNSTT $domain" },
            url = domain,
            secretKey = pubkey,
            type = EndpointType.DNSTT.name,
            customSniHost = transport,
            weight = 1,
            isParallelActive = true
        )
    }.getOrNull()

    private fun parseCliOrKeyValue(text: String): ServerEndpointEntity? {
        var domain = ""
        var pubkey = ""
        var transport = ""
        var name = ""

        val tokens = text.split(Regex("\\s+")).filter { it.isNotBlank() }
        var i = 0
        while (i < tokens.size) {
            val tok = tokens[i]
            when {
                tok == "-doh" && i + 1 < tokens.size -> { transport = ensureScheme(tokens[++i], "https://") }
                tok == "-dot" && i + 1 < tokens.size -> { transport = ensureDot(tokens[++i]) }
                tok == "-udp" && i + 1 < tokens.size -> { transport = ensureUdp(tokens[++i]) }
                (tok == "-pubkey" || tok == "--pubkey") && i + 1 < tokens.size -> { pubkey = tokens[++i] }
                tok.contains("=") || tok.contains(":") && !tok.startsWith("http") -> {
                    val sep = if (tok.contains("=")) '=' else ':'
                    val k = tok.substringBefore(sep).trim().lowercase()
                    val v = tok.substringAfter(sep).trim()
                    when (k) {
                        "domain", "ns", "nameserver" -> domain = v
                        "pubkey", "publickey", "public_key", "key" -> pubkey = v
                        "doh" -> transport = ensureScheme(v, "https://")
                        "dot" -> transport = ensureDot(v)
                        "udp" -> transport = ensureUdp(v)
                        "resolver", "transport" -> transport = v
                        "name", "remarks" -> name = v
                    }
                }
                !tok.startsWith("-") && tok.contains(".") && !tok.contains("://") && domain.isBlank() -> {
                    if (!tok.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+(:\\d+)?$"))) {
                        domain = tok
                    }
                }
            }
            i++
        }
        if (domain.isBlank() || pubkey.isBlank()) return null
        return ServerEndpointEntity(
            name = name.ifBlank { "DNSTT $domain" },
            url = domain,
            secretKey = pubkey,
            type = EndpointType.DNSTT.name,
            customSniHost = transport.ifBlank { "https://dns.google/dns-query" },
            weight = 1,
            isParallelActive = true
        )
    }

    private fun firstNonBlank(vararg values: String?): String =
        values.firstOrNull { !it.isNullOrBlank() }?.trim().orEmpty()

    private fun ensureScheme(v: String, scheme: String): String {
        val t = v.trim()
        return if (t.startsWith("http://") || t.startsWith("https://")) t else "$scheme$t"
    }

    private fun ensureDot(v: String): String {
        val t = v.trim()
        return if (t.startsWith("dot://")) t else "dot://$t"
    }

    private fun ensureUdp(v: String): String {
        val t = v.trim()
        return if (t.startsWith("udp://")) t else "udp://$t"
    }
}

/**
 * Manages the native dnstt-client binary (libdnstt.so in jniLibs or filesDir/dnstt-client)
 * listening on 127.0.0.1:10809 when DNSTT_TUNNEL is active.
 */
object DnsttProcessManager {
    const val SOCKS_PORT = 10809
    private const val READY_TIMEOUT_MS = 12_000L

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var process: Process? = null
    private var logJob: Job? = null
    private val running = AtomicBoolean(false)

    fun isRunning(): Boolean = running.get() && process?.isAlive == true

    fun findAzxCoreBinary(context: Context): File? {
        val nativeBin = File(context.applicationInfo.nativeLibraryDir, "libazarakhsh.so")
        if (nativeBin.exists() && nativeBin.canExecute()) return nativeBin
        return null
    }

    fun isAvailable(context: Context): Boolean =
        findAzxCoreBinary(context) != null || findBinary(context) != null

    fun findBinary(context: Context): File? {
        val nativeBin = File(context.applicationInfo.nativeLibraryDir, "libdnstt.so")
        if (nativeBin.exists() && nativeBin.canExecute()) return nativeBin
        val localBin = File(context.filesDir, "dnstt-client")
        if (localBin.exists()) {
            runCatching { localBin.setExecutable(true) }
            if (localBin.canExecute()) return localBin
        }
        return null
    }

    @Volatile private var pool: List<ServerEndpointEntity> = emptyList()
    @Volatile private var poolIndex = 0
    @Volatile private var appContext: Context? = null
    @Volatile private var activeSettings: BypassSettings? = null
    private var monitorJob: Job? = null

    /** True while a pool is being kept alive (even if the process is momentarily down) => traffic must fail closed. */
    fun isSupervised(): Boolean = monitorJob?.isActive == true

    fun start(context: Context, endpoint: ServerEndpointEntity): Boolean = startPool(context, listOf(endpoint))

    /**
     * Starts the first reachable endpoint of [endpoints] and keeps it alive: if the process dies or never
     * becomes ready, the monitor rotates to the next endpoint with exponential back-off.
     */
    fun startPool(context: Context, endpoints: List<ServerEndpointEntity>, settings: BypassSettings? = null): Boolean {
        stop()
        if (endpoints.isEmpty()) return false
        val needsLegacy = endpoints.any { !it.customSniHost.trim().startsWith("azxdns://") }
        if ((needsLegacy && findBinary(context) == null) && findAzxCoreBinary(context) == null) {
            spawn(context, endpoints.first()) // logs DNSTT-NO-BIN
            return false
        }
        activeSettings = settings
        pool = endpoints
        poolIndex = 0
        appContext = context.applicationContext
        val ok = startNext()
        monitorJob = scope.launch { monitorLoop() }
        return ok
    }

    private fun startNext(): Boolean {
        val ctx = appContext ?: return false
        val list = pool
        if (list.isEmpty()) return false
        for (i in list.indices) {
            val idx = (poolIndex + i) % list.size
            if (spawn(ctx, list[idx])) {
                poolIndex = idx
                return true
            }
        }
        return false
    }

    private suspend fun monitorLoop() {
        var backoff = 2_000L
        while (kotlinx.coroutines.currentCoroutineContext().isActive) {
            kotlinx.coroutines.delay(3_000L)
            if (isRunning()) { backoff = 2_000L; continue }
            val list = pool
            if (list.isEmpty()) continue
            TunnelLogger.w(LogCategory.VPN, "DNSTT-RESTART", "پروسه DNSTT متوقف شده؛ راه‌اندازی مجدد با سرور بعدی")
            if (list.size > 1) poolIndex = (poolIndex + 1) % list.size
            val ok = kotlinx.coroutines.withContext(Dispatchers.IO) { startNext() }
            if (ok) {
                backoff = 2_000L
            } else {
                kotlinx.coroutines.delay(backoff)
                backoff = (backoff * 2).coerceAtMost(30_000L)
            }
        }
    }

    private val dohClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", SOCKS_PORT)))
            .connectTimeout(25, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .callTimeout(40, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            .build()
    }

    /** DNS-over-HTTPS carried inside the DNSTT tunnel (hostname resolved on the server side: no leak, no poisoning). */
    fun dohQuery(wire: ByteArray): ByteArray? {
        if (!isRunning() || wire.size < 12) return null
        for (url in listOf("https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query")) {
            val ans = runCatching {
                val req = Request.Builder().url(url)
                    .header("Accept", "application/dns-message")
                    .post(wire.toRequestBody("application/dns-message".toMediaType()))
                    .build()
                dohClient.newCall(req).execute().use { r ->
                    if (r.isSuccessful) r.body?.bytes()?.takeIf { it.size >= 12 } else null
                }
            }.getOrNull()
            if (ans != null) return ans
        }
        return null
    }

    private fun spawn(context: Context, endpoint: ServerEndpointEntity): Boolean {
        stopProcess()
        val transport = endpoint.customSniHost.trim().ifBlank { "https://dns.google/dns-query" }
        val isAzxDns = transport.startsWith("azxdns://")
        // dnstt is embedded in the Azarakhsh core: `libazarakhsh.so dnstt <args>` (libdnstt.so is only a legacy fallback)
        val core = findAzxCoreBinary(context)
        val bin = if (isAzxDns) core else (core ?: findBinary(context))
        val dnsttViaCore = !isAzxDns && bin != null && bin == core
        if (bin == null) {
            val missingName = "libazarakhsh.so"
            TunnelLogger.w(
                LogCategory.VPN,
                "DNSTT-NO-BIN",
                "باینری $missingName در اپ پیدا نشد",
                "برای فعال‌شدن موتور DNS، فایل کامپایل‌شده $missingName را در مسیر app/src/main/jniLibs/arm64-v8a/ قرار دهید."
            )
            return false
        }

        val args = mutableListOf(bin.absolutePath)
        if (dnsttViaCore) args.add("dnstt")
        if (isAzxDns) {
            val meta = Uri.parse("http://azx/?" + transport.removePrefix("azxdns://"))
            val cfg = activeSettings
            val enc = meta.getQueryParameter("enc")?.ifBlank { null } ?: (cfg?.dnsttEncryptionMethod?.toString() ?: "1")
            val compress = meta.getQueryParameter("compress")?.ifBlank { null } ?: (cfg?.dnsttCompressionType?.toString() ?: "0")
            val resolvers = meta.getQueryParameter("resolvers").orEmpty().trim().ifBlank { cfg?.dnsttCustomResolvers.orEmpty().trim() }
            val adaptive = cfg?.dnsttAdaptiveMobile ?: true
            val preScan = cfg?.dnsttPreScanEnabled ?: true
            val maxRes = cfg?.dnsttMaxActiveResolvers ?: 10
            args.addAll(listOf(
                "-mode", "dnstunnel",
                "-socks", "127.0.0.1:$SOCKS_PORT",
                "-api", "",
                "-dns-domains", endpoint.url.trim(),
                "-dns-key", endpoint.secretKey.trim(),
                "-dns-enc", enc,
                "-dns-compress", compress,
                "-dns-max-resolvers", maxRes.toString(),
                "-dns-adaptive=$adaptive",
                "-dns-scan=$preScan"
            ))
            if (resolvers.isNotBlank()) {
                args.add("-dns-resolvers")
                args.add(resolvers)
            }
        } else {
            when {
                transport.startsWith("dot://") -> {
                    args.add("-dot")
                    args.add(transport.removePrefix("dot://"))
                }
                transport.startsWith("udp://") -> {
                    args.add("-udp")
                    args.add(transport.removePrefix("udp://"))
                }
                else -> {
                    args.add("-doh")
                    args.add(if (transport.startsWith("http")) transport else "https://$transport")
                }
            }
            args.add("-pubkey")
            args.add(endpoint.secretKey.trim())
            args.add(endpoint.url.trim())
            args.add("127.0.0.1:$SOCKS_PORT")
        }

        return runCatching {
            val pb = ProcessBuilder(args).redirectErrorStream(true)
            val proc = pb.start()
            process = proc
            running.set(true)
            logJob = scope.launch {
                runCatching {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { br ->
                        var line: String?
                        while (br.readLine().also { line = it } != null) {
                            TunnelLogger.d(LogCategory.VPN, "DNSTT", line.orEmpty())
                        }
                    }
                }
                if (process === proc) running.set(false)
            }
            // Wait until the local listener accepts connections (or the process dies / times out).
            val deadline = System.currentTimeMillis() + (if (isAzxDns) 35_000L else READY_TIMEOUT_MS)
            var ready = false
            while (System.currentTimeMillis() < deadline) {
                if (!proc.isAlive) break
                ready = runCatching {
                    java.net.Socket().use { it.connect(java.net.InetSocketAddress("127.0.0.1", SOCKS_PORT), 300) }
                    true
                }.getOrDefault(false)
                if (ready) break
                Thread.sleep(200)
            }
            if (!ready) {
                val exit = if (proc.isAlive) "timeout" else "exit=${runCatching { proc.exitValue() }.getOrNull()}"
                TunnelLogger.e(
                    LogCategory.VPN, "DNSTT-ERR",
                    "موتور DNSTT آماده نشد ($exit)",
                    "دامنه/کلید/Resolver را بررسی کنید. Transport=$transport"
                )
                stopProcess()
                return@runCatching false
            }
            TunnelLogger.i(
                LogCategory.VPN,
                "DNSTT-START",
                "موتور DNSTT روی 127.0.0.1:$SOCKS_PORT آماده است (${endpoint.url})",
                "Transport=$transport — upstream سمت سرور باید SOCKS5 باشد"
            )
            true
        }.onFailure { err ->
            TunnelLogger.e(LogCategory.VPN, "DNSTT-ERR", "خطا در اجرای DNSTT", err.localizedMessage)
            running.set(false)
        }.getOrDefault(false)
    }

    fun stop() {
        monitorJob?.cancel()
        monitorJob = null
        pool = emptyList()
        stopProcess()
    }

    private fun stopProcess() {
        running.set(false)
        logJob?.cancel()
        logJob = null
        runCatching { process?.destroy() }
        process = null
    }
}
