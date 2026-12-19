package com.example.network

import android.content.Context
import com.example.core.logging.LogCategory
import com.example.core.logging.TunnelLogger
import com.example.data.local.ServerEndpointEntity
import com.example.data.model.EndpointType
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

/** Parsed vless:// share link. The built-in Go core runs TCP / WS / HTTPUpgrade with TLS, REALITY, or none and xtls-rprx-vision flow. */
data class VlessLink(
    val uuid: String,
    val host: String,
    val port: Int,
    val name: String,
    val params: Map<String, String>
) {
    fun p(key: String): String = params[key].orEmpty()
}

object VlessConfigParser {

    private val uuidRegex = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

    /** Why the built-in core cannot run this link (null = supported). */
    fun unsupportedReason(l: VlessLink): String? {
        val scheme = l.p("__scheme").ifBlank { "vless" }.lowercase()
        if (scheme in setOf("trojan", "vmess", "ss", "hy2", "hysteria2", "socks", "socks5", "http", "https")) return null
        val sec = l.p("security").ifBlank { "none" }.lowercase()
        if (sec !in setOf("none", "tls", "reality")) return "security=$sec پشتیبانی نمی‌شود"
        val flow = l.p("flow").lowercase()
        if (flow.isNotBlank() && flow !in setOf("none", "xtls-rprx-vision", "xtls-rprx-vision-udp443")) {
            return "flow=$flow در هسته داخلی پشتیبانی نمی‌شود"
        }
        val net = l.p("type").ifBlank { "tcp" }.lowercase()
        if (net !in setOf("tcp", "raw", "ws", "httpupgrade", "grpc", "xhttp", "splithttp")) return "type=$net پشتیبانی نمی‌شود (فقط tcp / ws / httpupgrade / grpc / xhttp)"
        return null
    }

    fun looksLikeVless(raw: String): Boolean = raw.trim().startsWith("vless://", ignoreCase = true)

    fun looksLikeXrayUri(raw: String): Boolean {
        val t = raw.trim().lowercase()
        return t.startsWith("vless://") || t.startsWith("trojan://") || t.startsWith("vmess://") ||
            t.startsWith("ss://") || t.startsWith("hy2://") || t.startsWith("hysteria2://") || t.startsWith("socks://") || t.startsWith("socks5://") || t.startsWith("http://") || t.startsWith("https://")
    }

    /**
     * Derives the exact same deterministic UUIDv4 from [secret] as `getVlessUuidBytes` in worker-unified.js.
     * If [secret] is already a valid UUID, returns it normalized lowercase.
     */
    fun deriveUuidFromSecret(secret: String): String {
        val trimmed = secret.trim()
        if (uuidRegex.matches(trimmed)) return trimmed.lowercase()
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(("azarakhsh-vless:$trimmed").toByteArray(Charsets.UTF_8))
        val b = digest.copyOf(16)
        b[6] = ((b[6].toInt() and 0x0F) or 0x40).toByte()
        b[8] = ((b[8].toInt() and 0x3F) or 0x80).toByte()
        val hex = b.joinToString("") { "%02x".format(it) }
        return "${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20, 32)}"
    }

    /**
     * Converts a Cloudflare Worker endpoint URL + secret into a standard VLESS link (XHTTP or WS)
     * that the built-in Go core (`libazarakhsh.so -mode vless`) can run directly with optional Clean IP binding.
     */
    fun workerToVlessLink(
        workerUrl: String,
        secretKey: String,
        transport: String = "ws",
        cleanIp: String = "",
        mode: String = "auto",
        proxyIp: String = "",
        fp: String = "chrome",
        name: String = ""
    ): String {
        val workerHost = workerUrl.trim()
            .removePrefix("https://").removePrefix("http://")
            .removePrefix("wss://").removePrefix("ws://")
            .substringBefore('/').substringBefore(':')
        val uuid = deriveUuidFromSecret(secretKey)
        val (cleanHost, cleanPort) = if (cleanIp.isNotBlank()) CleanIpScanner.parseEndpoint(cleanIp, 443) else "" to 443
        val targetAddr = cleanHost.ifBlank { workerHost }
        val rawPath = if (proxyIp.isNotBlank()) "/ws?ed=2560&proxyip=$proxyIp" else "/ws?ed=2560"
        val encPath = URLEncoder.encode(rawPath, "UTF-8")
        val encHost = URLEncoder.encode(workerHost, "UTF-8")
        val label = URLEncoder.encode(name.ifBlank { "CF-WS-$targetAddr" }, "UTF-8")
        return "vless://$uuid@$targetAddr:$cleanPort?encryption=none&security=tls&sni=$encHost&fp=$fp&type=ws&host=$encHost&path=$encPath#$label"
    }

    private fun decodeB64(input: String): String {
        val norm = input.trim().replace('-', '+').replace('_', '/')
        val padded = norm + "=".repeat((4 - norm.length % 4) % 4)
        return String(android.util.Base64.decode(padded, android.util.Base64.DEFAULT), Charsets.UTF_8)
    }

    fun parseLink(raw: String): VlessLink? = runCatching {
        val line = raw.trim().lines().first().trim()
        val lower = line.lowercase()
        if (lower.startsWith("vmess://")) {
            val payload = line.substring(8).substringBefore('#')
            val obj = JSONObject(decodeB64(payload))
            val host = obj.optString("add").trim()
            val port = obj.optString("port").toIntOrNull() ?: obj.optInt("port", 443)
            val id = obj.optString("id").trim()
            val ps = obj.optString("ps").trim()
            if (host.isBlank() || port !in 1..65535 || id.isBlank()) return null
            val params = mutableMapOf(
                "__scheme" to "vmess",
                "type" to obj.optString("net", "tcp").ifBlank { "tcp" },
                "security" to obj.optString("tls", "none").ifBlank { "none" },
                "sni" to obj.optString("sni"),
                "host" to obj.optString("host"),
                "path" to obj.optString("path"),
                "fp" to obj.optString("fp")
            )
            return VlessLink(id, host, port, ps, params)
        }
        if (lower.startsWith("ss://")) {
            var s = line.substring(5)
            val name = s.substringAfter('#', "").let { runCatching { URLDecoder.decode(it.replace("+", "%2B"), "UTF-8") }.getOrDefault(it) }
            s = s.substringBefore('#').substringBefore('?')
            val decoded = if (s.contains('@')) s else decodeB64(s)
            val cred = decoded.substringBeforeLast('@')
            val hostPort = decoded.substringAfterLast('@')
            val host = if (hostPort.startsWith("[")) hostPort.substringAfter('[').substringBefore(']') else hostPort.substringBeforeLast(':')
            val port = if (hostPort.startsWith("[")) hostPort.substringAfter("]:", "443").toInt() else hostPort.substringAfterLast(':', "443").toIntOrNull() ?: 443
            if (host.isBlank() || port !in 1..65535) return null
            return VlessLink(cred, host, port, name, mapOf("__scheme" to "ss", "type" to "tcp", "security" to "none"))
        }
        val scheme = when {
            lower.startsWith("vless://") -> "vless"
            lower.startsWith("trojan://") -> "trojan"
            lower.startsWith("hy2://") -> "hy2"
            lower.startsWith("hysteria2://") -> "hysteria2"
            lower.startsWith("socks5://") -> "socks5"
            lower.startsWith("socks://") -> "socks"
            lower.startsWith("https://") -> "https"
            lower.startsWith("http://") -> "http"
            else -> return null
        }
        var s = line.substringAfter("://")
        val name = s.substringAfter('#', "").let { runCatching { URLDecoder.decode(it.replace("+", "%2B"), "UTF-8") }.getOrDefault(it) }
        s = s.substringBefore('#')
        val query = s.substringAfter('?', "")
        s = s.substringBefore('?')
        val uuid = s.substringBeforeLast('@', "").let { runCatching { URLDecoder.decode(it.replace("+", "%2B"), "UTF-8") }.getOrDefault(it) }
        val hostPort = s.substringAfterLast('@')
        val host: String
        val port: Int
        if (hostPort.startsWith("[")) {
            host = hostPort.substringAfter('[').substringBefore(']')
            port = hostPort.substringAfter("]:", "443").toInt()
        } else {
            host = hostPort.substringBeforeLast(':')
            port = hostPort.substringAfterLast(':', "443").toIntOrNull() ?: 443
        }
        if ((scheme == "vless" && uuid.isBlank()) || host.isBlank() || port !in 1..65535) return null
        val params = query.split('&').filter { it.contains('=') }.associate {
            val k = it.substringBefore('=')
            val rawVal = it.substringAfter('=').replace("+", "%2B")
            val v = URLDecoder.decode(rawVal, "UTF-8")
            k to v
        }.toMutableMap()
        params["__scheme"] = scheme
        if (scheme == "hy2" || scheme == "hysteria2") {
            params.putIfAbsent("type", "hysteria")
            params.putIfAbsent("security", "tls")
        }
        VlessLink(uuid.ifBlank { "hy2" }, host, port, name, params)
    }.getOrNull()

    fun parse(raw: String): ServerEndpointEntity? {
        val link = parseLink(raw) ?: return null
        return ServerEndpointEntity(
            name = link.name.ifBlank { "VLESS ${link.host}" },
            url = raw.trim().lines().first().trim(),
            secretKey = "",
            type = EndpointType.VLESS.name,
            customSniHost = link.p("sni"),
            weight = 1,
            isParallelActive = true
        )
    }
}

/**
 * Generates 20 diverse VLESS configurations across multiple transports (XHTTP, WS, HTTPUpgrade, gRPC, TCP+TLS),
 * TLS ports (443, 8443, 2053, 2083, 2087, 2096), and uTLS fingerprints using 20 distinct Cloudflare Clean IPs.
 */
object CloudflareVlessPresets {

    val defaultCleanIps: List<String> = listOf(
        "104.16.12.34", "104.16.132.229", "104.16.248.11", "104.17.3.14", "104.17.148.22",
        "104.18.21.45", "104.18.187.91", "104.19.45.88", "104.19.120.17", "104.20.15.62",
        "104.21.14.72", "104.21.88.104", "104.22.64.11", "104.22.192.55", "104.24.18.90",
        "104.24.160.31", "104.25.44.19", "104.26.10.228", "104.26.133.74", "104.27.145.63",
        "172.64.32.15", "172.64.155.12", "172.64.229.81", "172.65.90.44", "172.66.43.8",
        "172.66.128.77", "172.67.18.190", "172.67.135.25", "172.67.188.41", "172.67.214.66",
        "162.158.14.33", "162.158.102.71", "162.159.135.42", "162.159.192.18", "162.159.200.5",
        "188.114.96.3", "188.114.97.7", "188.114.98.120", "188.114.99.210", "141.101.64.18",
        "141.101.90.96", "141.101.115.44", "198.41.128.52", "198.41.192.88", "198.41.209.140",
        "108.162.192.195", "108.162.198.41", "108.162.216.12", "103.21.244.14", "103.21.245.88",
        "103.22.200.25", "103.22.201.91", "103.31.4.37", "103.31.5.114", "190.93.240.19",
        "190.93.244.82", "190.93.248.105", "197.234.240.33", "197.234.241.77", "197.234.242.128"
    )

    private data class Profile(
        val type: String,
        val mode: String,
        val port: Int,
        val security: String,
        val fp: String,
        val path: String,
        val alpn: String
    )

    private val profiles: List<Profile> = listOf(
        // --- XHTTP + TLS (ports 443, 8443, 2053, 2083, 2087, 2096) ---

        // --- XHTTP without TLS (ports 80, 8080, 8880, 2052, 2082, 2086, 2095) ---

        // --- WebSocket + TLS (ed=2560, ed=2048, plain) ---
        Profile("ws", "", 443, "tls", "chrome", "/ws?ed=2560", "http/1.1"),
        Profile("ws", "", 443, "tls", "firefox", "/ws?ed=2048", "http/1.1"),
        Profile("ws", "", 443, "tls", "safari", "/ws", "http/1.1"),
        Profile("ws", "", 8443, "tls", "ios", "/ws?ed=2560", "http/1.1"),
        Profile("ws", "", 8443, "tls", "edge", "/ws?ed=2048", "http/1.1"),
        Profile("ws", "", 2053, "tls", "random", "/ws?ed=2560", "http/1.1"),
        Profile("ws", "", 2083, "tls", "chrome", "/ws?ed=2560", "http/1.1"),
        Profile("ws", "", 2087, "tls", "android", "/ws?ed=2048", "http/1.1"),
        Profile("ws", "", 2096, "tls", "chrome", "/ws?ed=2560", "http/1.1"),
        Profile("ws", "", 443, "tls", "random", "/ws?ed=2560", "h2,http/1.1"),

        // --- WebSocket without TLS (ports 80, 8080, 8880, 2052, 2082, 2086, 2095) ---
        Profile("ws", "", 80, "none", "chrome", "/ws?ed=2560", ""),
        Profile("ws", "", 80, "none", "firefox", "/ws?ed=2048", ""),
        Profile("ws", "", 8080, "none", "safari", "/ws?ed=2560", ""),
        Profile("ws", "", 8880, "none", "ios", "/ws?ed=2048", ""),
        Profile("ws", "", 2052, "none", "edge", "/ws?ed=2560", ""),
        Profile("ws", "", 2082, "none", "random", "/ws?ed=2560", ""),
        Profile("ws", "", 2086, "none", "chrome", "/ws?ed=2048", ""),
        Profile("ws", "", 2095, "none", "android", "/ws?ed=2560", ""),

        // --- HTTPUpgrade + TLS & non-TLS ---
        Profile("httpupgrade", "", 443, "tls", "chrome", "/ws", "http/1.1"),
        Profile("httpupgrade", "", 8443, "tls", "firefox", "/ws", "http/1.1"),
        Profile("httpupgrade", "", 2053, "tls", "safari", "/ws", "http/1.1"),
        Profile("httpupgrade", "", 2083, "tls", "ios", "/ws", "http/1.1"),
        Profile("httpupgrade", "", 80, "none", "chrome", "/ws", ""),
        Profile("httpupgrade", "", 8080, "none", "random", "/ws", ""),
        Profile("httpupgrade", "", 8880, "none", "edge", "/ws", ""),

        // --- gRPC + TLS (gun & multi) ---

        // --- TCP + TLS & non-TLS ---
        Profile("tcp", "", 443, "tls", "chrome", "", "h2,http/1.1"),
        Profile("tcp", "", 8443, "tls", "firefox", "", "http/1.1"),
        Profile("tcp", "", 2053, "tls", "safari", "", "h2,http/1.1"),
        Profile("tcp", "", 2083, "tls", "ios", "", "h2"),
        Profile("tcp", "", 2087, "tls", "edge", "", "http/1.1"),
        Profile("tcp", "", 2096, "tls", "random", "", "h2,http/1.1"),
        Profile("tcp", "", 80, "none", "chrome", "", ""),
        Profile("tcp", "", 8080, "none", "firefox", "", ""),
        Profile("tcp", "", 8880, "none", "safari", "", ""),
        Profile("tcp", "", 2052, "none", "ios", "", ""),
        Profile("tcp", "", 2095, "none", "random", "", "")
    )

    fun generateConfigs(
        workerHostOrUrl: String,
        secretOrUuid: String,
        customCleanIps: List<String> = emptyList()
    ): List<String> {
        val host = workerHostOrUrl.trim()
            .removePrefix("https://").removePrefix("http://")
            .removePrefix("wss://").removePrefix("ws://")
            .substringBefore('/').substringBefore(':')
        val uuid = VlessConfigParser.deriveUuidFromSecret(secretOrUuid)
        val ips = (customCleanIps.map { CleanIpScanner.parseEndpoint(it).first }.filter { it.isNotBlank() } + defaultCleanIps)
            .distinct()
            .take(60)
        val encHost = URLEncoder.encode(host, "UTF-8")

        return profiles.mapIndexed { idx, p ->
            val ip = ips[idx % ips.size]
            val secTag = if (p.security == "tls") "TLS" else "NoTLS"
            val label = URLEncoder.encode(
                "Azarakhsh-${idx + 1}-${p.type.uppercase()}-$secTag-$ip:${p.port}",
                "UTF-8"
            )
            val secQuery = if (p.security == "tls") {
                val alpnPart = if (p.alpn.isNotBlank()) "&alpn=${URLEncoder.encode(p.alpn, "UTF-8")}" else ""
                "security=tls&sni=$encHost&fp=${p.fp}$alpnPart"
            } else {
                "security=none"
            }
            val transportQuery = when (p.type) {
                "ws" -> "&type=ws&host=$encHost&path=${URLEncoder.encode(p.path, "UTF-8")}"
                "httpupgrade" -> "&type=httpupgrade&host=$encHost&path=${URLEncoder.encode(p.path, "UTF-8")}"
                else -> "&type=tcp"
            }
            "vless://$uuid@$ip:${p.port}?encryption=none&$secQuery$transportQuery#$label"
        }
    }

    fun generate20Configs(
        workerHostOrUrl: String,
        secretOrUuid: String,
        customCleanIps: List<String> = emptyList()
    ): List<String> = generateConfigs(workerHostOrUrl, secretOrUuid, customCleanIps)
}

/**
 * Runs the built-in Go core (libazarakhsh.so, `-mode vless`) as a child process: local SOCKS5 on 127.0.0.1:SOCKS_PORT
 * (TCP CONNECT + UDP ASSOCIATE) -> one VLESS server (tcp / ws / httpupgrade, tls / reality / none, xtls-rprx-vision).
 * The app itself is excluded from the VPN (addDisallowedApplication), so the core's own sockets bypass the TUN.
 */
object VlessProcessManager {
    const val SOCKS_PORT = 10810

    /** set once from AppContainer; lets background code (probes, health pings) find the core binary */
    @Volatile var appContext: Context? = null

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var process: Process? = null
    private var logJob: Job? = null
    private val running = AtomicBoolean(false)

    fun isRunning(): Boolean = running.get() && process?.isAlive == true

    /** true from a successful launch until stop(): while wanted but not running (restart window) traffic is held, never sent direct */
    @Volatile var wanted: Boolean = false
        private set
    private val restartTs = java.util.ArrayDeque<Long>()
    @Volatile private var lastEndpoint: ServerEndpointEntity? = null
    @Volatile private var lastCleanIp: String = ""
    @Volatile private var lastFragment: Boolean = false
    @Volatile private var lastTransport: String = "ws"
    @Volatile private var lastProxyIp: String = ""

    fun findBinary(context: Context): File? {
        val bin = File(context.applicationInfo.nativeLibraryDir, "libazarakhsh.so")
        return if (bin.exists() && bin.canExecute()) bin else null
    }

    /** argv for one VLESS core instance (also used by VlessHunter for throw-away probes). */
    fun coreArgs(bin: File, rawLink: String, socksPort: Int, cleanIp: String = "", fragment: Boolean = false): List<String> =
        buildList {
            add(bin.absolutePath); add("-mode"); add("vless")
            add("-vless"); add(rawLink)
            add("-socks"); add("127.0.0.1:$socksPort")
            if (cleanIp.isNotBlank()) { add("-clean-ip"); add(cleanIp) }
            if (fragment) add("-frag")
        }

    @Volatile private var lastPool: List<Pair<ServerEndpointEntity, String>> = emptyList()
    @Volatile private var lastMux: Boolean = false
    @Volatile private var lastFakeDns: Boolean = false
    @Volatile private var lastFragPackets: String = "auto"
    @Volatile private var lastFragLength: String = "50-100"
    @Volatile private var lastFragInterval: String = "10-20"
    @Volatile private var lastFragMaxSplit: String = "10"
    @Volatile private var lastMuxConc: Int = 8
    @Volatile private var lastMuxXudp: Int = 16
    @Volatile private var lastMuxUdp443: String = "reject"
    @Volatile private var lastXrayLogLevel: String = "warning"

    fun start(
        context: Context,
        endpoint: ServerEndpointEntity,
        cleanIpOverride: String = "",
        enableFragment: Boolean = false,
        transportOverride: String = "ws",
        proxyIp: String = "",
        enableTun: Boolean = true,
        isRestart: Boolean = false,
        pool: List<Pair<ServerEndpointEntity, String>> = emptyList(),
        enableMux: Boolean = false,
        enableFakeDns: Boolean = false,
        fragmentPackets: String = "auto",
        fragmentLength: String = "50-100",
        fragmentInterval: String = "10-20",
        fragmentMaxSplit: String = "10",
        muxConcurrency: Int = 8,
        muxXudpConcurrency: Int = 16,
        muxProxyUdp443: String = "reject",
        xrayLogLevel: String = "warning"
    ): Boolean {
        stop()
        if (!isRestart) synchronized(restartTs) { restartTs.clear() }
        val bin = findBinary(context)
        if (bin == null) {
            TunnelLogger.w(LogCategory.VPN, "VLESS-NO-BIN", "باینری libazarakhsh.so در اپ پیدا نشد")
            return false
        }
        val effectiveRawUrl = if (endpoint.endpointType == EndpointType.CF_WORKER_WS) {
            VlessConfigParser.workerToVlessLink(
                workerUrl = endpoint.url, secretKey = endpoint.secretKey, transport = transportOverride,
                cleanIp = cleanIpOverride, proxyIp = proxyIp, name = endpoint.name
            )
        } else endpoint.url
        val link = VlessConfigParser.parseLink(effectiveRawUrl)
        if (link == null) {
            TunnelLogger.e(LogCategory.VPN, "VLESS-BAD-LINK", "لینک vless:// نامعتبر است (${endpoint.name})")
            return false
        }
        VlessConfigParser.unsupportedReason(link)?.let {
            TunnelLogger.e(LogCategory.VPN, "VLESS-UNSUPPORTED", "این کانفیگ روی هسته پشتیبانی نمی‌شود (${endpoint.name})", it)
            return false
        }
        return runCatching {
            val extraArgs = mutableListOf("-gc-percent", "50", "-mem-limit-mb", "64")
            if (enableFragment) {
                if (fragmentPackets.isNotBlank()) { extraArgs.add("-frag-packets"); extraArgs.add(fragmentPackets.trim()) }
                if (fragmentLength.isNotBlank()) { extraArgs.add("-frag-length"); extraArgs.add(fragmentLength.trim()) }
                if (fragmentInterval.isNotBlank()) { extraArgs.add("-frag-interval"); extraArgs.add(fragmentInterval.trim()) }
                if (fragmentMaxSplit.isNotBlank()) { extraArgs.add("-frag-maxsplit"); extraArgs.add(fragmentMaxSplit.trim()) }
            }
            if (enableMux) {
                extraArgs.add("-mux")
                extraArgs.add("-mux-concurrency"); extraArgs.add(muxConcurrency.coerceIn(1, 64).toString())
                extraArgs.add("-mux-xudp"); extraArgs.add(muxXudpConcurrency.coerceIn(1, 64).toString())
                if (muxProxyUdp443.isNotBlank()) { extraArgs.add("-mux-udp443"); extraArgs.add(muxProxyUdp443.trim()) }
            }
            if (enableFakeDns) extraArgs.add("-fakedns")
            if (xrayLogLevel.isNotBlank()) { extraArgs.add("-xray-log"); extraArgs.add(xrayLogLevel.trim()) }
            if (pool.size >= 2) {
                val arr = JSONArray()
                for ((ep, cIp) in pool) {
                    val u = ep.url.lines().first().trim()
                    arr.put(JSONObject().apply {
                        put("url", u)
                        if (cIp.isNotBlank()) put("clean", cIp)
                    })
                }
                val poolFile = File(context.noBackupFilesDir, "vless_pool.json")
                poolFile.writeText(arr.toString())
                extraArgs.add("-vless-pool")
                extraArgs.add(poolFile.absolutePath)
            }
            val vlessArgs = coreArgs(bin, effectiveRawUrl.lines().first().trim(), SOCKS_PORT, cleanIpOverride, enableFragment) + extraArgs
            val pb = ProcessBuilder(vlessArgs)
                .directory(context.noBackupFilesDir)
                .redirectErrorStream(true)
            // Android has no /etc/resolv.conf; pass real network DNS & system CA store to Xray/Go.
            val dnsServers = DirectNetwork.systemDnsServers(context)
            if (dnsServers.isNotEmpty()) pb.environment()["AZX_DNS"] = dnsServers.joinToString(",")
            val certDir = listOf("/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts")
                .firstOrNull { File(it).isDirectory }
            if (certDir != null) pb.environment()["SSL_CERT_DIR"] = certDir
            val proc = pb.start()
            process = proc
            running.set(true)
            wanted = true
            lastEndpoint = endpoint
            lastCleanIp = cleanIpOverride
            lastFragment = enableFragment
            lastTransport = transportOverride
            lastProxyIp = proxyIp
            lastPool = pool
            lastMux = enableMux
            lastFakeDns = enableFakeDns
            lastFragPackets = fragmentPackets
            lastFragLength = fragmentLength
            lastFragInterval = fragmentInterval
            lastFragMaxSplit = fragmentMaxSplit
            lastMuxConc = muxConcurrency
            lastMuxXudp = muxXudpConcurrency
            lastMuxUdp443 = muxProxyUdp443
            lastXrayLogLevel = xrayLogLevel
            val shownAddr = cleanIpOverride.ifBlank { "${link.host}:${link.port}" }
            TunnelLogger.i(
                LogCategory.VPN, "VLESS-START",
                "هسته VLESS روی 127.0.0.1:$SOCKS_PORT راه‌اندازی شد ($shownAddr)",
                "security=${link.p("security").ifBlank { "none" }}, type=${link.p("type").ifBlank { "tcp" }}, frag=$enableFragment"
            )
            logJob = scope.launch {
                runCatching {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { br ->
                        var line: String?
                        while (br.readLine().also { line = it } != null && running.get()) {
                            val msg = line.orEmpty().trim()
                            if (msg.isEmpty()) continue
                            val lower = msg.lowercase()
                            when {
                                lower.contains("failed") || lower.contains("error") || lower.contains("rejected") ||
                                    lower.contains("eof") || lower.contains("timeout") || lower.contains("connection reset") ->
                                    TunnelLogger.e(LogCategory.VPN, "XRAY", msg)
                                lower.contains("warn") || lower.contains("retry") ->
                                    TunnelLogger.w(LogCategory.VPN, "XRAY", msg)
                                lower.contains("ready:") || lower.contains("accepted") || lower.contains("detour") ->
                                    TunnelLogger.i(LogCategory.VPN, "XRAY", msg)
                                else ->
                                    TunnelLogger.d(LogCategory.VPN, "XRAY", msg)
                            }
                        }
                    }
                }
                // a newer start() (hot swap / restart) already replaced this process: do not touch its flags
                if (process !== proc) return@launch
                running.set(false)
                // watchdog: core died while the tunnel is up -> relaunch (max 5 times per minute)
                val ep = lastEndpoint
                if (wanted && ep != null) {
                    val now = System.currentTimeMillis()
                    val ok = synchronized(restartTs) {
                        while (restartTs.isNotEmpty() && now - restartTs.first() > 60_000L) restartTs.removeFirst()
                        restartTs.addLast(now); restartTs.size <= 5
                    }
                    if (ok) {
                        TunnelLogger.w(LogCategory.VPN, "VLESS-RESTART", "هسته VLESS متوقف شد؛ راه‌اندازی دوباره")
                        scope.launch {
                            kotlinx.coroutines.delay(1_000)
                            if (wanted) start(
                                context, ep, lastCleanIp, lastFragment, lastTransport, lastProxyIp,
                                isRestart = true, pool = lastPool, enableMux = lastMux, enableFakeDns = lastFakeDns,
                                fragmentPackets = lastFragPackets, fragmentLength = lastFragLength,
                                fragmentInterval = lastFragInterval, fragmentMaxSplit = lastFragMaxSplit,
                                muxConcurrency = lastMuxConc, muxXudpConcurrency = lastMuxXudp,
                                muxProxyUdp443 = lastMuxUdp443, xrayLogLevel = lastXrayLogLevel
                            )
                        }
                    } else {
                        wanted = false
                        TunnelLogger.e(LogCategory.VPN, "VLESS-GIVEUP", "هسته VLESS مدام می‌افته؛ دیگه راه‌اندازی نمی‌شه")
                    }
                }
            }
            val ready = waitForPort(proc)
            if (!ready) {
                if (process === proc) {
                    wanted = false
                    running.set(false)
                    logJob?.cancel()
                    logJob = null
                    terminateProcess(proc)
                    process = null
                }
                TunnelLogger.e(LogCategory.VPN, "VLESS-TIMEOUT", "هسته VLESS روی پورت 127.0.0.1:$SOCKS_PORT آماده نشد")
                return false
            }
            true
        }.onFailure { err ->
            TunnelLogger.e(LogCategory.VPN, "VLESS-ERR", "خطا در اجرای هسته VLESS", err.localizedMessage)
            running.set(false)
        }.getOrDefault(false)
    }

    /** Hot-swaps the active instance onto a newly selected Clean IP without tearing down the VPN. */
    fun hotSwapCleanIp(context: Context?, newCleanIp: String): Boolean {
        val ctx = context ?: appContext ?: return false
        val ep = lastEndpoint ?: return false
        if (!wanted && !isRunning()) return false
        return start(
            ctx, ep, newCleanIp, lastFragment, lastTransport, lastProxyIp,
            isRestart = false, pool = lastPool, enableMux = lastMux, enableFakeDns = lastFakeDns,
            fragmentPackets = lastFragPackets, fragmentLength = lastFragLength,
            fragmentInterval = lastFragInterval, fragmentMaxSplit = lastFragMaxSplit,
            muxConcurrency = lastMuxConc, muxXudpConcurrency = lastMuxXudp,
            muxProxyUdp443 = lastMuxUdp443, xrayLogLevel = lastXrayLogLevel
        )
    }

    /** Wait up to ~3 s for Xray's local SOCKS5 port to open. Returns true only when alive & listening. */
    private fun waitForPort(proc: Process): Boolean {
        repeat(30) {
            if (process !== proc || !wanted) return false
            if (!proc.isAlive) return false
            val ok = runCatching { Socket().use { it.connect(InetSocketAddress("127.0.0.1", SOCKS_PORT), 120) } }.isSuccess
            if (ok) return true
            Thread.sleep(100)
        }
        return false
    }

    private fun terminateProcess(proc: Process?) {
        if (proc == null) return
        runCatching { proc.destroy() }
        val exited = runCatching {
            proc.waitFor(400, java.util.concurrent.TimeUnit.MILLISECONDS)
        }.getOrDefault(false)
        if (!exited) {
            runCatching { proc.destroyForcibly() }
        }
    }

    fun stop() {
        wanted = false
        running.set(false)
        logJob?.cancel()
        logJob = null
        val old = process
        process = null
        terminateProcess(old)
    }
}
