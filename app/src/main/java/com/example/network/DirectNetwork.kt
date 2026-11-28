package com.example.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * Makes the "is this config alive" tests bypass our own VPN tunnel.
 *
 * Layers (all must hold for a test to be real):
 *  1. The app is excluded from the VPN (addDisallowedApplication in ScriptVpnService), so every socket of the app AND of its
 *     child processes (the throw-away Xray used by VlessHunter.realDelay / quality) already leaves through the phone's own network.
 *  2. Our own probes (TCP connect, list download) additionally bind to the phone's real network (Wi-Fi / mobile, never the VPN)
 *     and resolve DNS on it, so a tunnel DNS can neither poison nor shortcut them.
 *  3. [leakCheck] proves it at run time when the main Xray is up: direct public IP must differ from the Xray exit IP.
 *
 * Downloading / searching config lists is NOT restricted by this (it may still use the main Xray or the Google relay);
 * only the liveness tests use this object.
 */
object DirectNetwork {

    private fun cm(ctx: Context): ConnectivityManager? = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

    /** The phone's real internet network (not a VPN), preferring a validated one. Null when it cannot be determined. */
    @Suppress("DEPRECATION")
    fun underlying(ctx: Context? = VlessProcessManager.appContext): Network? {
        val c = ctx?.let { cm(it) } ?: return null
        return runCatching {
            c.allNetworks
                .mapNotNull { n -> c.getNetworkCapabilities(n)?.let { n to it } }
                .filter { (_, cap) ->
                    cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                        cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                        !cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                }
                .sortedByDescending { (_, cap) -> if (cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 1 else 0 }
                .firstOrNull()?.first
        }.getOrNull()
    }

    @Suppress("DEPRECATION")
    fun isVpnActive(ctx: Context? = VlessProcessManager.appContext): Boolean {
        val c = ctx?.let { cm(it) } ?: return false
        return runCatching {
            c.allNetworks.any { n -> c.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
        }.getOrDefault(false)
    }

    fun hasInternet(ctx: Context? = VlessProcessManager.appContext): Boolean {
        val c = ctx?.let { cm(it) } ?: return false
        return underlying(ctx) != null || runCatching {
            @Suppress("DEPRECATION")
            c.allNetworks.any { n ->
                val cap = c.getNetworkCapabilities(n) ?: return@any false
                cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                    !cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            }
        }.getOrDefault(false)
    }

    fun resolveHostIp(host: String): String? = runCatching {
        val h = host.trim().trim('[', ']')
        if (h.isBlank()) return@runCatching null
        resolve(underlying(), h).hostAddress
    }.getOrNull()

    /** Every address the real network's resolver returns (IPv4 first), or empty when DNS fails. */
    fun resolveAllIps(host: String): List<String> = runCatching {
        val h = host.trim().trim('[', ']')
        if (h.isBlank()) return@runCatching emptyList<String>()
        val net = underlying()
        val all = if (net != null) {
            runCatching { net.getAllByName(h) }.getOrElse { InetAddress.getAllByName(h) }
        } else {
            InetAddress.getAllByName(h)
        }
        all.sortedBy { it is Inet6Address }.mapNotNull { it.hostAddress }.distinct()
    }.getOrDefault(emptyList())

    /** IPv4 DNS servers of the phone's real network (never the VPN), for the throw-away ping core. */
    fun systemDnsServers(ctx: Context? = VlessProcessManager.appContext): List<String> = runCatching {
        val c = ctx?.let { cm(it) } ?: return@runCatching emptyList<String>()
        val n = underlying(ctx) ?: return@runCatching emptyList<String>()
        c.getLinkProperties(n)?.dnsServers.orEmpty()
            .filterIsInstance<java.net.Inet4Address>()
            .mapNotNull { it.hostAddress }
            .filter { !it.startsWith("127.") && !it.startsWith("0.") }
            .distinct()
    }.getOrDefault(emptyList())

    /** DNS-over-HTTPS fallback (IP-literal endpoints, over the real network) for when the system resolver fails. */
    fun dohResolve(host: String): List<String> {
        val h = host.trim().trim('[', ']')
        if (h.isBlank()) return emptyList()
        val client = bind(OkHttpClient.Builder())
            .connectTimeout(3, TimeUnit.SECONDS).readTimeout(3, TimeUnit.SECONDS).callTimeout(5, TimeUnit.SECONDS).build()
        try {
            for (ep in listOf("https://1.1.1.1/dns-query", "https://8.8.8.8/resolve")) {
                val out = runCatching {
                    val req = Request.Builder().url("$ep?name=$h&type=A").header("Accept", "application/dns-json").build()
                    client.newCall(req).execute().use { r ->
                        if (!r.isSuccessful) return@use emptyList<String>()
                        val arr = org.json.JSONObject(r.body?.string().orEmpty()).optJSONArray("Answer")
                            ?: return@use emptyList<String>()
                        (0 until arr.length()).map { arr.getJSONObject(it) }
                            .filter { it.optInt("type") == 1 }
                            .map { it.optString("data") }
                            .filter { it.isNotBlank() }
                    }
                }.getOrDefault(emptyList())
                if (out.isNotEmpty()) return out
            }
        } finally {
            client.dispatcher.executorService.shutdown()
            client.connectionPool.evictAll()
        }
        return emptyList()
    }

    private fun resolve(net: Network?, host: String): InetAddress {
        val all = if (net != null) {
            runCatching { net.getAllByName(host) }.getOrElse { InetAddress.getAllByName(host) }
        } else {
            InetAddress.getAllByName(host)
        }
        return all.sortedBy { it is Inet6Address }.first()
    }

    /** TCP connect time in ms over the real network, or -1. */
    fun tcpConnectMs(host: String, port: Int, timeoutMs: Int = 3000): Int = runCatching {
        val net = underlying()
        val t0 = System.nanoTime()
        val addr = resolve(net, host)
        val s: Socket = net?.socketFactory?.createSocket() ?: Socket()
        s.use { it.connect(InetSocketAddress(addr, port), timeoutMs) }
        ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)
    }.getOrDefault(-1)

    /** Binds an OkHttp builder to the real network (sockets + DNS) and forbids any proxy. */
    fun bind(b: OkHttpClient.Builder): OkHttpClient.Builder {
        val net = underlying() ?: return b.proxy(Proxy.NO_PROXY)
        return b.proxy(Proxy.NO_PROXY)
            .socketFactory(net.socketFactory)
            .dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> =
                    runCatching { net.getAllByName(hostname).toList() }.getOrElse { Dns.SYSTEM.lookup(hostname) }
            })
    }

    private fun publicIp(client: OkHttpClient): String? = runCatching {
        client.newCall(Request.Builder().url("https://api.ipify.org").build()).execute().use { r ->
            if (r.isSuccessful) r.body?.string()?.trim()?.takeIf { it.length in 7..45 } else null
        }
    }.getOrNull()

    /**
     * Best-effort proof that tests really bypass the tunnel. Only meaningful while the main Xray runs:
     * public IP seen directly vs. through Xray must differ. Returns a warning text when they are equal, otherwise null.
     * (A blocked IP service or Xray off gives null: unknown is not a warning.)
     */
    fun leakCheck(): String? {
        if (!VlessProcessManager.isRunning()) return null
        val direct = bind(OkHttpClient.Builder()).connectTimeout(5, TimeUnit.SECONDS).readTimeout(6, TimeUnit.SECONDS).build()
        val viaXray = OkHttpClient.Builder()
            .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", VlessProcessManager.SOCKS_PORT)))
            .connectTimeout(5, TimeUnit.SECONDS).readTimeout(6, TimeUnit.SECONDS).build()
        return try {
            val a = publicIp(direct) ?: return null
            val b = publicIp(viaXray) ?: return null
            if (a == b) "هشدار: IP مستقیم گوشی با IP خروجی Xray یکی است ($a)؛ تست‌ها ممکنه از تونل رد بشن." else null
        } finally {
            direct.dispatcher.executorService.shutdown(); direct.connectionPool.evictAll()
            viaXray.dispatcher.executorService.shutdown(); viaXray.connectionPool.evictAll()
        }
    }
}
