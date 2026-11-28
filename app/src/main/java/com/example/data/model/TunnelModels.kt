package com.example.data.model

enum class EndpointType(val labelFa: String, val badge: String) {
    AZARAKHSH("پروتکل آذرخش (Go)", "AZX"),
    GAS_SCRIPT("اسکریپت گوگل", "GAS"),
    CF_WORKER_WS("وب‌سوکت کلودفلر", "CF-WS"),
    DNSTT("تونل DNS (dnstt)", "DNSTT"),
    VLESS("VLESS (REALITY / WS / gRPC)", "VLESS"),
    WIREGUARD("وایرگارد (اختصاصی آذرخش)", "WG"),
    HYBRID_BRIDGE("ورکر TGX", "TGX")
}

enum class TunnelProtocol(val titleFa: String, val subtitleFa: String) {
    AZARAKHSH_NATIVE("پروتکل آذرخش (هسته Go)", "تونل Split-HTTP مقاوم در برابر قطع TCP با نشست پایدار"),
    GAS_PARALLEL("تونل موازی گوگل", "ارسال هم‌زمان روی چند اسکریپت بدون نیاز به VPS"),
    CF_WEBSOCKET("وب‌سوکت کلودفلر", "پشتیبانی کامل از تمام پروتکل‌ها و SOCKS5"),
    HYBRID_SMART("ترکیبی هوشمند", "کنترل و DoH با گوگل + استریم TCP با وب‌سوکت"),
    DNSTT_TUNNEL("تونل DNS (dnstt)", "عبور ترافیک از روی DNS (DoH / DoT / UDP)"),
    PLAIN_DNS_ONLY("DNS امن (بدون سرور)", "دورزدن سانسور DNS با DoH/CleanDNS + فرگمنت TLS"),
    SOCKS5_LOCAL("پروکسی محلی SOCKS5", "پورت اختصاصی 127.0.0.1 برای اتصال ابزارهای جانبی")
}

enum class LoadBalanceMode(val titleFa: String, val descFa: String) {
    ADAPTIVE_LATENCY("موازی هوشمند (کمترین پینگ)", "توزیع پویا بر اساس پینگ لحظه‌ای و سلامت سرور"),
    PARALLEL_ROUND_ROBIN("چرخشی موازی", "تقسیم مساوی درخواست‌ها بین همه اسکریپت‌های فعال"),
    FAILOVER("پشتیبان خودکار", "استفاده از بهترین سرور و سوئیچ آنی در صورت اختلال")
}

enum class CompressionLevel(val titleFa: String) {
    OFF("غیرفعال"),
    FAST_DEFLATE("فشرده‌سازی سریع (Deflate)"),
    ULTRA_GZIP("فشرده‌سازی پیشرفته (GZIP)")
}

enum class SyncStatus(val titleFa: String) {
    SYNCED("همگام‌سازی شده"),
    PENDING_SYNC("در صف همگام‌سازی"),
    OFFLINE_DRAFT("ذخیره آفلاین")
}

enum class TunnelConnectionState(val titleFa: String) {
    DISCONNECTED("قطع است"),
    CONNECTING("در حال برقراری تونل..."),
    CONNECTED("متصل و رمزنگاری شده"),
    RECONNECTING("در حال بازیابی پایدار اتصال..."),
    ERROR("خطا در اتصال")
}

enum class IpProvider(val titleFa: String) {
    GOOGLE("گوگل (Apps Script)"),
    CLOUDFLARE("کلودفلر (Worker WS)")
}

data class BypassSettings(
    val protocol: TunnelProtocol = TunnelProtocol.HYBRID_SMART,
    val loadBalanceMode: LoadBalanceMode = LoadBalanceMode.ADAPTIVE_LATENCY,
    val compressionLevel: CompressionLevel = CompressionLevel.ULTRA_GZIP,
    val tlsFragmentation: Boolean = false,
    val mitmHttp2Enabled: Boolean = true,
    val mtProtoHttpBridgeEnabled: Boolean = false,
    val tgHybridEnabled: Boolean = false,
    val tgHybridWorkerUrl: String = "",
    val tgHybridWorkerSecret: String = "",
    val tgHybridAllTraffic: Boolean = false,
    val cfWsSmartEnabled: Boolean = true,
    val logDedupEnabled: Boolean = false,
    val thermalGuardEnabled: Boolean = true,
    val cleanIpBinding: Boolean = true,
    val payloadEncryption: Boolean = true,
    val randomPadding: Boolean = true,
    val adaptiveKeepAlive: Boolean = true,
    val dohEnabled: Boolean = true,
    val dohUrl: String = "https://dns.google/dns-query",
    val dohExtra: String = "",
    val localSocksPort: Int = 10808,
    val vpnModeEnabled: Boolean = true,
    val activeCleanGoogleIp: String = "",
    val activeCleanCfIp: String = "",
    val proxyIpCountry: String = "AUTO",
    val proxyIpCustom: String = "",
    val wgPortRoamEnabled: Boolean = false,
    val xrayMuxEnabled: Boolean = false,
    val xrayFakeDnsEnabled: Boolean = false,
    val xrayAutoSwitchEnabled: Boolean = false,
    val subAutoUpdateEnabled: Boolean = true,
    val subUpdateIntervalHours: Int = 6,
    val subUpdateOnStart: Boolean = false,
    val fragmentPackets: String = "auto",
    val fragmentLength: String = "50-100",
    val fragmentInterval: String = "10-20",
    val fragmentMaxSplit: String = "10",
    val xrayMuxConcurrency: Int = 8,
    val xrayMuxXudpConcurrency: Int = 16,
    val xrayMuxProxyUdp443: String = "reject",
    val dnsttAdaptiveMobile: Boolean = true,
    val dnsttPreScanEnabled: Boolean = true,
    val dnsttEncryptionMethod: Int = 1,
    val dnsttCompressionType: Int = 0,
    val dnsttMaxActiveResolvers: Int = 10,
    val dnsttCustomResolvers: String = "",
    val perAppProxyEnabled: Boolean = false,
    val perAppBypassMode: Boolean = true,
    val perAppPackages: Set<String> = emptySet(),
    val darkTheme: Boolean = true
)

data class SpeedSample(
    val timestampMs: Long,
    val downloadKbps: Float,
    val uploadKbps: Float,
    val stabilityPercent: Float
)

data class TunnelTelemetry(
    val connectionState: TunnelConnectionState = TunnelConnectionState.DISCONNECTED,
    val downloadKbps: Float = 0f,
    val uploadKbps: Float = 0f,
    val totalDownloadBytes: Long = 0L,
    val totalUploadBytes: Long = 0L,
    val rawBytesProcessed: Long = 0L,
    val compressedBytesSent: Long = 0L,
    val stabilityScore: Float = 100f,
    val currentLatencyMs: Int = 0,
    val jitterMs: Int = 0,
    val packetLossPercent: Float = 0f,
    val activeEndpointCount: Int = 0,
    val activeEndpointLabel: String = "—",
    val activeSocksAddress: String = "127.0.0.1:10808",
    val connectedSinceMs: Long = 0L,
    val activeTcpStreams: Int = 0,
    val speedHistory: List<SpeedSample> = emptyList(),
    val gasRequests: Int = 0,
    val gasUrlFetches: Int = 0,
    val gasSavedRequests: Int = 0,
    val cfRequests: Int = 0,
    val cfWarmReuses: Int = 0,
    val batteryTempC: Float = 0f,
    val batteryCharging: Boolean = false,
    val thermalThrottled: Boolean = false,
    val lastErrorMessage: String? = null
) {
    val compressionSavingsPercent: Int
        get() = if (rawBytesProcessed <= 0L) 0
        else (((rawBytesProcessed - compressedBytesSent).coerceAtLeast(0L) * 100) / rawBytesProcessed).toInt()
}

data class NetworkSyncStatus(
    val isOnline: Boolean = true,
    val isSyncing: Boolean = false,
    val pendingTaskCount: Int = 0,
    val lastSyncTimeMs: Long = 0L,
    val lastSyncSummary: String = "آماده همگام‌سازی"
)

data class ProxyIpCountry(val code: String, val flag: String, val nameFa: String, val hosts: List<String>)

object ProxyIpCatalog {
    private fun cm(code: String) = "ProxyIP.$code.CMLiussss.net"

    val countries: List<ProxyIpCountry> = listOf(
        ProxyIpCountry("US", "🇺🇸", "آمریکا", listOf(cm("US"))),
        ProxyIpCountry("DE", "🇩🇪", "آلمان", listOf(cm("DE"))),
        ProxyIpCountry("NL", "🇳🇱", "هلند", listOf(cm("NL"))),
        ProxyIpCountry("GB", "🇬🇧", "انگلیس", listOf(cm("GB"))),
        ProxyIpCountry("FI", "🇫🇮", "فنلاند", listOf(cm("FI"))),
        ProxyIpCountry("SE", "🇸🇪", "سوئد", listOf(cm("SE"))),
        ProxyIpCountry("SG", "🇸🇬", "سنگاپور", listOf(cm("SG"))),
        ProxyIpCountry("JP", "🇯🇵", "ژاپن", listOf(cm("JP"))),
        ProxyIpCountry("KR", "🇰🇷", "کره جنوبی", listOf(cm("KR")))
    )

    /** Comma separated list sent to the worker; empty = let the worker use its built-in list. */
    fun resolve(settings: BypassSettings): String {
        val custom = settings.proxyIpCustom.split(',', '\n', ' ').map { it.trim() }.filter { it.isNotEmpty() }
        val byCountry = countries.firstOrNull { it.code == settings.proxyIpCountry }?.hosts.orEmpty()
        return (custom + byCountry).distinct().joinToString(",")
    }
}

data class CfTokenEntry(
    val token: String,
    val label: String = "",
    val accountId: String = "",
    val subdomain: String = "",
    val savedAtMs: Long = System.currentTimeMillis()
)
