package com.example.network

import android.content.Context
import com.example.core.logging.LogCategory
import com.example.core.logging.TunnelLogger
import hev.htproxy.TProxyService
import java.io.File

/**
 * Phase 1 wrapper for hev-socks5-tunnel (libhev-socks5-tunnel.so via JNI).
 * Generates the YAML configuration and manages TProxyService lifecycle.
 */
object HevTunManager {

    data class Stats(
        val txPackets: Long = 0L,
        val txBytes: Long = 0L,
        val rxPackets: Long = 0L,
        val rxBytes: Long = 0L
    )

    private const val CONFIG_FILE = "hev_tun.yml"

    fun isAvailable(): Boolean = runCatching {
        TProxyService.TProxyIsRunning()
        true
    }.getOrElse { false }

    fun isRunning(): Boolean = runCatching {
        TProxyService.TProxyIsRunning()
    }.getOrDefault(false)

    fun writeConfig(
        context: Context,
        socksPort: Int,
        mtu: Int = 1500,
        socksAddress: String = "127.0.0.1",
        udpInTcp: Boolean = false,
        mapDnsAddress: String = "",
        mapDnsPort: Int = 53
    ): File {
        val safeMtu = mtu.coerceIn(1200, 9000)
        val udpMode = if (udpInTcp) "tcp" else "udp"
        val sb = StringBuilder()
        sb.appendLine("tunnel:")
        sb.appendLine("  mtu: $safeMtu")
        sb.appendLine("socks5:")
        sb.appendLine("  port: $socksPort")
        sb.appendLine("  address: $socksAddress")
        sb.appendLine("  udp: '$udpMode'")
        if (mapDnsAddress.isNotBlank()) {
            sb.appendLine("mapdns:")
            sb.appendLine("  address: $mapDnsAddress")
            sb.appendLine("  port: $mapDnsPort")
            sb.appendLine("  network: 100.64.0.0")
            sb.appendLine("  netmask: 255.192.0.0")
            sb.appendLine("  cache-size: 10000")
        }
        sb.appendLine("misc:")
        sb.appendLine("  task-stack-size: 81920")
        sb.appendLine("  tcp-read-write-timeout: 300000")
        sb.appendLine("  udp-read-write-timeout: 60000")
        sb.appendLine("  log-level: warn")

        val file = File(context.filesDir, CONFIG_FILE)
        file.writeText(sb.toString(), Charsets.UTF_8)
        return file
    }

    fun start(
        context: Context,
        tunFd: Int,
        socksPort: Int,
        mtu: Int = 1500,
        udpInTcp: Boolean = false,
        mapDnsAddress: String = ""
    ): Boolean {
        if (tunFd < 0) return false
        return runCatching {
            if (isRunning()) {
                TProxyService.TProxyStopService()
            }
            val cfg = writeConfig(
                context = context,
                socksPort = socksPort,
                mtu = mtu,
                udpInTcp = udpInTcp,
                mapDnsAddress = mapDnsAddress
            )
            val ok = TProxyService.TProxyStartService(cfg.absolutePath, tunFd)
            if (ok) {
                TunnelLogger.i(LogCategory.VPN, "HEV-TUN", "موتور hev-socks5-tunnel فعال شد (MTU=$mtu, SOCKS=127.0.0.1:$socksPort)")
            } else {
                TunnelLogger.e(LogCategory.VPN, "HEV-TUN", "شروع hev-socks5-tunnel ناموفق بود")
            }
            ok
        }.getOrElse { err ->
            TunnelLogger.e(LogCategory.VPN, "HEV-TUN", "خطا در اجرای hev-socks5-tunnel", err.localizedMessage)
            false
        }
    }

    fun stop(): Boolean = runCatching {
        if (isRunning()) TProxyService.TProxyStopService() else true
    }.getOrDefault(false)

    fun stats(): Stats = runCatching {
        val raw = TProxyService.TProxyGetStats()
        if (raw.size >= 4) Stats(raw[0], raw[1], raw[2], raw[3]) else Stats()
    }.getOrDefault(Stats())
}
