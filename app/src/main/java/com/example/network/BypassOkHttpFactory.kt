package com.example.network

import com.example.core.logging.LogCategory
import com.example.core.logging.TunnelLogger
import com.example.core.net.DpiEvasion
import com.example.data.model.BypassSettings
import okhttp3.ConnectionPool
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import java.io.FilterOutputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.DatagramSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory

object BypassOkHttpFactory {

    private const val BROWSER_USER_AGENT =
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"

    @Volatile
    var socketProtector: ((Socket) -> Boolean)? = null

    @Volatile
    var datagramProtector: ((DatagramSocket) -> Boolean)? = null

    private val sharedCookieJar = InMemoryCookieJar()
    private val loggedDnsBindings = ConcurrentHashMap.newKeySet<String>()
    private val badCleanIps = ConcurrentHashMap.newKeySet<String>().apply {
        addAll(listOf("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"))
    }
    private val loggedGoogleFallbacks = ConcurrentHashMap.newKeySet<String>()

    private fun isGoogleHost(hostname: String): Boolean {
        val h = hostname.lowercase()
        return h == "google.com" || h.endsWith(".google.com") ||
            h.endsWith(".googleapis.com") || h.endsWith(".gstatic.com") ||
            h.endsWith(".googleusercontent.com")
    }

    private val builtinGoogleCleanIps = listOf(
        "142.250.184.174",
        "142.250.185.78",
        "172.217.16.174",
        "142.251.36.46",
        "216.58.212.142"
    )

    private fun resolveGoogleCleanIp(hostname: String, preferredIp: String = ""): List<InetAddress> {
        val candidates = buildList {
            if (preferredIp.isNotBlank() && preferredIp !in badCleanIps) add(preferredIp)
            val scanned = CleanIpScanner.quickDiscoverGoogleIpBlocking()
            if (!scanned.isNullOrBlank() && scanned !in badCleanIps) add(scanned)
            builtinGoogleCleanIps.filter { it !in badCleanIps }.forEach { add(it) }
        }.distinct()
        for (ip in candidates) {
            val addr = runCatching { InetAddress.getByName(ip) }.getOrNull() ?: continue
            if (loggedDnsBindings.size > 256) loggedDnsBindings.clear()
            if (loggedDnsBindings.add("$hostname->$ip")) {
                TunnelLogger.i(
                    LogCategory.TLS_IP,
                    "DNS-BIND",
                    "اتصال مستقیم با آی‌پی تمیز: $hostname -> $ip",
                    "CleanIP=$ip, host=$hostname"
                )
            }
            return listOf(InetAddress.getByAddress(hostname, addr.address))
        }
        return emptyList()
    }

    private fun systemLookupWithGoogleFallback(hostname: String): List<InetAddress> {
        if (isGoogleHost(hostname)) {
            val clean = resolveGoogleCleanIp(hostname)
            if (clean.isNotEmpty()) return clean
        }
        val sys = runCatching { Dns.SYSTEM.lookup(hostname) }.getOrNull()
            ?.filterNot {
                val h = it.hostAddress.orEmpty()
                h.startsWith("10.10.34.")
            }
        if (!sys.isNullOrEmpty()) return sys
        return Dns.SYSTEM.lookup(hostname)
    }

    /** Drop every pooled connection (used when the link to Google died and kept-alive sockets are blackholed). */
    fun resetPools() {
        val clients = clientCache.values.toList()
        clientCache.clear()
        clients.forEach { c -> runCatching { c.connectionPool.evictAll() } }
    }

    /** Release idle pooled sockets when the OS reports low memory / backgrounding. */
    fun trimIdleConnections() {
        clientCache.values.forEach { c -> runCatching { c.connectionPool.evictAll() } }
        if (loggedDnsBindings.size > 128) loggedDnsBindings.clear()
        if (loggedGoogleFallbacks.size > 128) loggedGoogleFallbacks.clear()
        sharedCookieJar.pruneExpired()
    }

    /** IPv4 first: many cellular networks resolve AAAA for Google but have no IPv6 route (362 failed connects in one log). */
    private fun ipv4First(list: List<InetAddress>): List<InetAddress> =
        list.sortedBy { it is java.net.Inet6Address }

    fun markBadCleanIp(ip: String) {
        val trimmed = ip.substringBefore(':').trim()
        if (trimmed.isNotBlank()) {
            badCleanIps.add(trimmed)
            CleanIpScanner.invalidateAutoGoogleIp(trimmed)
        }
    }

    fun clearBadCleanIp(ip: String) {
        val trimmed = ip.substringBefore(':').trim()
        if (trimmed.isNotBlank()) {
            badCleanIps.remove(trimmed)
            CleanIpScanner.clearBadIp(trimmed)
        }
    }

    private data class ClientKey(
        val settings: BypassSettings,
        val cleanIp: String,
        val connectMs: Long,
        val readMs: Long,
        val disableCleanIp: Boolean,
        val protector: Int,
        val dpiMode: DpiEvasion.Mode?
    )

    private val clientCache = ConcurrentHashMap<ClientKey, OkHttpClient>()

    /**
     * reuse = true returns a shared client so its connection pool (HTTP/2 to script.google.com) survives
     * between calls; before, every relay opened a fresh TCP+TLS connection. The VPN socket protector is
     * part of the key, so a restarted VPN session never reuses connections from the old one.
     */
    fun createClient(
        settings: BypassSettings,
        overrideCleanIp: String = "",
        connectTimeoutMs: Long = 8_000L,
        readTimeoutMs: Long = 20_000L,
        disableCleanIp: Boolean = false,
        reuse: Boolean = false,
        // null = legacy behaviour (global tlsFragmentation switch); otherwise this ClientHello shaping mode wins
        dpiMode: DpiEvasion.Mode? = null
    ): OkHttpClient {
        if (!reuse) return buildClient(settings, overrideCleanIp, connectTimeoutMs, readTimeoutMs, disableCleanIp, dpiMode)
        val key = ClientKey(
            settings, overrideCleanIp, connectTimeoutMs, readTimeoutMs, disableCleanIp,
            System.identityHashCode(socketProtector), dpiMode
        )
        clientCache[key]?.let { return it }
        if (clientCache.size >= 6) {
            val evicted = clientCache.values.toList()
            clientCache.clear()
            evicted.forEach { c -> runCatching { c.connectionPool.evictAll() } }
        }
        return clientCache.getOrPut(key) {
            buildClient(settings, overrideCleanIp, connectTimeoutMs, readTimeoutMs, disableCleanIp, dpiMode)
        }
    }

    private fun buildClient(
        settings: BypassSettings,
        overrideCleanIp: String,
        connectTimeoutMs: Long,
        readTimeoutMs: Long,
        disableCleanIp: Boolean,
        dpiMode: DpiEvasion.Mode?
    ): OkHttpClient {
        val builder = OkHttpClient.Builder()
            .protocols(listOf(okhttp3.Protocol.HTTP_2, okhttp3.Protocol.HTTP_1_1))
            .connectTimeout(connectTimeoutMs, TimeUnit.MILLISECONDS)
            .readTimeout(readTimeoutMs, TimeUnit.MILLISECONDS)
            .writeTimeout(15_000L, TimeUnit.MILLISECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .retryOnConnectionFailure(true)
            .connectionPool(ConnectionPool(8, 2, TimeUnit.MINUTES))
            .cookieJar(sharedCookieJar)
            .addInterceptor(browserHeaderInterceptor())

        if (settings.adaptiveKeepAlive) {
            builder.pingInterval(20, TimeUnit.SECONDS)
        }

        val customDns = createBypassDns(settings, if (disableCleanIp) "" else overrideCleanIp, disableCleanIp)
        builder.dns(customDns)

        val shapeMode = dpiMode ?: if (settings.tlsFragmentation) DpiEvasion.Mode.TCP else DpiEvasion.Mode.OFF
        builder.socketFactory(BypassSocketFactory(shapeMode))

        return builder.build()
    }

    private fun browserHeaderInterceptor(): Interceptor = Interceptor { chain ->
        val original = chain.request()
        val reqBuilder = original.newBuilder()
        if (original.header("User-Agent") == null) {
            reqBuilder.header("User-Agent", BROWSER_USER_AGENT)
        }
        if (original.header("Accept") == null) {
            reqBuilder.header("Accept", "application/json, text/plain, */*")
        }
        chain.proceed(reqBuilder.build())
    }

    private fun createBypassDns(
        settings: BypassSettings,
        overrideCleanIp: String,
        disableCleanIp: Boolean
    ): Dns {
        return object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                if (disableCleanIp) {
                    return ipv4First(systemLookupWithGoogleFallback(hostname))
                }

                val rawCleanIp = when {
                    overrideCleanIp.isNotBlank() -> overrideCleanIp.trim()
                    isGoogleHost(hostname) -> settings.activeCleanGoogleIp.trim()
                    !settings.cleanIpBinding -> ""
                    else -> settings.activeCleanCfIp.trim()
                }
                val cleanIp = rawCleanIp.substringBefore(':').trim()

                if (isGoogleHost(hostname)) {
                    val clean = resolveGoogleCleanIp(hostname, cleanIp)
                    if (clean.isNotEmpty()) return clean
                } else if (cleanIp.isNotBlank() && cleanIp !in badCleanIps) {
                    val parsed = runCatching { InetAddress.getByName(cleanIp) }.getOrNull()
                    if (parsed != null) {
                        if (loggedDnsBindings.size > 256) loggedDnsBindings.clear()
                        if (loggedDnsBindings.add("$hostname->$cleanIp")) {
                            TunnelLogger.i(
                                LogCategory.TLS_IP,
                                "DNS-BIND",
                                "نگاشت $hostname -> $cleanIp",
                                "CleanIP=$cleanIp, host=$hostname"
                            )
                        }
                        return listOf(parsed)
                    }
                }
                return ipv4First(systemLookupWithGoogleFallback(hostname))
            }
        }
    }

    private class InMemoryCookieJar : CookieJar {
        private val maxHosts = 128
        private val store = ConcurrentHashMap<String, List<Cookie>>()

        fun pruneExpired() {
            val now = System.currentTimeMillis()
            val it = store.entries.iterator()
            while (it.hasNext()) {
                val e = it.next()
                val valid = e.value.filter { c -> c.expiresAt > now }
                if (valid.isEmpty()) it.remove() else if (valid.size != e.value.size) e.setValue(valid)
            }
            if (store.size > maxHosts) {
                store.clear()
            }
        }

        override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
            if (cookies.isEmpty()) return
            if (store.size >= maxHosts && !store.containsKey(url.host)) {
                pruneExpired()
            }
            val existing = store[url.host].orEmpty().toMutableList()
            cookies.forEach { incoming ->
                existing.removeAll { it.name == incoming.name }
                existing.add(incoming)
            }
            store[url.host] = existing
        }

        override fun loadForRequest(url: HttpUrl): List<Cookie> {
            val now = System.currentTimeMillis()
            return store[url.host].orEmpty().filter { it.expiresAt > now }
        }
    }

    private class BypassSocketFactory(
        private val mode: DpiEvasion.Mode
    ) : SocketFactory() {

        override fun createSocket(): Socket {
            return ProtectedFragmentSocket(mode)
        }

        override fun createSocket(host: String?, port: Int): Socket {
            return ProtectedFragmentSocket(mode).apply {
                connect(InetSocketAddress(host, port))
            }
        }

        override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket {
            return ProtectedFragmentSocket(mode).apply {
                bind(InetSocketAddress(localHost, localPort))
                connect(InetSocketAddress(host, port))
            }
        }

        override fun createSocket(host: InetAddress?, port: Int): Socket {
            return ProtectedFragmentSocket(mode).apply {
                connect(InetSocketAddress(host, port))
            }
        }

        override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket {
            return ProtectedFragmentSocket(mode).apply {
                bind(InetSocketAddress(localAddress, localPort))
                connect(InetSocketAddress(address, port))
            }
        }
    }

    /**
     * TCP socket whose FIRST TLS record (the ClientHello) is reshaped by [DpiEvasion] so a DPI box cannot read
     * the SNI from one segment / one record. Everything after that first record is written untouched.
     */
    private class ProtectedFragmentSocket(
        private val mode: DpiEvasion.Mode
    ) : Socket() {

        // one shaper per socket: OkHttp / Conscrypt may call getOutputStream() more than once
        private val shaper = DpiEvasion.Shaper(mode)

        override fun connect(endpoint: java.net.SocketAddress?, timeout: Int) {
            socketProtector?.invoke(this)
            super.connect(endpoint, timeout)
            runCatching { tcpNoDelay = true }
        }

        override fun getOutputStream(): OutputStream {
            val raw = super.getOutputStream()
            if (mode == DpiEvasion.Mode.OFF) return raw
            return object : FilterOutputStream(raw) {
                override fun write(b: Int) {
                    write(byteArrayOf(b.toByte()), 0, 1)
                }

                override fun write(b: ByteArray) {
                    write(b, 0, b.size)
                }

                override fun write(b: ByteArray, off: Int, len: Int) {
                    if (shaper.finished) {
                        out.write(b, off, len)
                        return
                    }
                    when (val r = shaper.feed(b, off, len)) {
                        is DpiEvasion.Shaper.Result.Hold -> Unit
                        is DpiEvasion.Shaper.Result.Raw -> {
                            out.write(r.bytes)
                            out.flush()
                        }
                        is DpiEvasion.Shaper.Result.Pieces -> {
                            for (piece in r.pieces) {
                                out.write(piece.bytes)
                                out.flush()
                                if (piece.pauseAfterMs > 0) runCatching { Thread.sleep(piece.pauseAfterMs) }
                            }
                            if (r.tail.isNotEmpty()) {
                                out.write(r.tail)
                                out.flush()
                            }
                        }
                    }
                }
            }
        }
    }
}
