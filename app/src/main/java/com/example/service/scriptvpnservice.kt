package com.example.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.example.MainActivity
import com.example.R
import com.example.core.AppContainer
import com.example.core.logging.LogCategory
import com.example.core.logging.TunnelLogger
import com.example.data.local.ConnectionReportEntity
import com.example.data.model.TunnelConnectionState
import com.example.network.BypassOkHttpFactory
import com.example.network.LocalSocks5Server
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import com.example.core.logging.TunnelStats

class ScriptVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null
    private var notificationJob: Job? = null
    private var healthJob: Job? = null
    private var latencyJob: Job? = null
    private var settingsJob: Job? = null
    private var startJob: Job? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private val running = AtomicBoolean(false)
    private val sessionEpoch = AtomicLong(0L)
    private var socksServer: LocalSocks5Server? = null
    @Volatile private var latestSettings = com.example.data.model.BypassSettings()

    private var sessionStartMs: Long = 0L

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            stopTunnel()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_MARK) {
            recordUserMark()
            return START_STICKY
        }

        createNotificationChannel()
        startForeground(NOTIFICATION_ID, buildNotification("در حال برقراری تونل امن..."))
        acquireWakeLock()
        startTunnel()
        return START_STICKY
    }

    private fun acquireWakeLock() {
        runCatching {
            val current = wakeLock
            if (current != null && current.isHeld) return
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "azarakhsh:vpn_keepalive").apply {
                setReferenceCounted(false)
                acquire()
            }
        }
    }

    private fun releaseWakeLock() {
        runCatching {
            val current = wakeLock
            wakeLock = null
            if (current != null && current.isHeld) {
                current.release()
            }
        }
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Keep the VPN tunnel alive when the user swipes the app away from Recents.
        if (running.get()) {
            acquireWakeLock()
            runCatching {
                startForeground(NOTIFICATION_ID, buildNotification("تونل در پس‌زمینه فعال است"))
            }
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onRevoke() {
        TunnelLogger.w(LogCategory.VPN, "VPN-REVOKE", "مجوز VPN توسط سیستم لغو شد؛ سرویس متوقف می‌شود")
        stopTunnel()
        super.onRevoke()
    }

    @Suppress("DEPRECATION")
    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (level >= TRIM_MEMORY_RUNNING_LOW || level == TRIM_MEMORY_UI_HIDDEN) {
            runCatching { BypassOkHttpFactory.trimIdleConnections() }
            runCatching { evictProbeClient() }
            val keep = if (level >= TRIM_MEMORY_RUNNING_CRITICAL) 80 else 200
            runCatching { TunnelLogger.trimForLowMemory(keep) }
        }
    }

    private fun startTunnel() {
        startJob?.cancel()
        startJob = null
        if (running.get()) {
            cleanupTunnelResources()
        }
        val container = AppContainer.get(applicationContext)
        val engine = container.tunnelEngine
        sessionStartMs = System.currentTimeMillis()
        com.example.core.logging.DiagFlags.init(applicationContext)
        com.example.network.MtProtoHttpBridge.initPersistence(applicationContext)
        com.example.network.CleanIpScanner.initPersistence(applicationContext)
        com.example.core.net.ConnectionLadder.reset()
        val myEpoch = sessionEpoch.incrementAndGet()
        running.set(true)
        engine.setConnectionState(TunnelConnectionState.CONNECTING)

        startJob = serviceScope.launch {
            val settings = container.settingsRepository.settingsFlow.first()
            if (!isActive || !running.get() || sessionEpoch.get() != myEpoch) return@launch
            latestSettings = settings
            settingsJob?.cancel()
            settingsJob = serviceScope.launch {
                container.settingsRepository.settingsFlow.collect { updated ->
                    val roamChanged = updated.wgPortRoamEnabled != latestSettings.wgPortRoamEnabled
                    latestSettings = updated
                    val allNow = container.tunnelRepository.getAllServersOnce()
                    engine.updatePoolAndSettings(allNow, updated)
                    socksServer?.updateSettings(updated)
                    if (roamChanged && com.example.network.WgProcessManager.isRunning()) {
                        allNow.firstOrNull { it.isParallelActive && it.endpointType == com.example.data.model.EndpointType.WIREGUARD }
                            ?.let { com.example.network.WgProcessManager.start(applicationContext, it, roamEnabled = updated.wgPortRoamEnabled) }
                    }
                }
            }
            val servers = container.tunnelRepository.getAllServersOnce()
            // If user unchecked their Cloudflare worker in Servers, never silently fall back to a stale manual URL for that same worker.
            val hasCheckedCf = servers.any {
                it.isParallelActive && (it.endpointType == com.example.data.model.EndpointType.CF_WORKER_WS || it.endpointType == com.example.data.model.EndpointType.HYBRID_BRIDGE)
            }
            val staleManualCf = !hasCheckedCf && settings.tgHybridWorkerUrl.isNotBlank() && servers.any {
                !it.isParallelActive &&
                    (it.endpointType == com.example.data.model.EndpointType.CF_WORKER_WS || it.endpointType == com.example.data.model.EndpointType.HYBRID_BRIDGE) &&
                    it.url.trim().trimEnd('/').equals(settings.tgHybridWorkerUrl.trim().trimEnd('/'), ignoreCase = true)
            }
            val effectiveStartSettings = if (staleManualCf) {
                val cleaned = settings.copy(
                    tgHybridEnabled = false,
                    tgHybridAllTraffic = false,
                    cfWsSmartEnabled = false,
                    tgHybridWorkerUrl = "",
                    tgHybridWorkerSecret = ""
                )
                latestSettings = cleaned
                serviceScope.launch {
                    container.settingsRepository.updateSettings { cfg ->
                        cfg.copy(
                            tgHybridEnabled = false,
                            tgHybridAllTraffic = false,
                            cfWsSmartEnabled = false,
                            tgHybridWorkerUrl = "",
                            tgHybridWorkerSecret = ""
                        )
                    }
                }
                cleaned
            } else {
                settings
            }
            val savedCleanIps = runCatching { container.tunnelRepository.cleanIpsFlow.first() }.getOrDefault(emptyList())
            com.example.network.CleanIpScanner.seedTopIps(
                com.example.data.model.IpProvider.CLOUDFLARE,
                savedCleanIps.filter { it.providerEnum == com.example.data.model.IpProvider.CLOUDFLARE }.map { it.ip }
            )
            com.example.network.CleanIpScanner.seedTopIps(
                com.example.data.model.IpProvider.GOOGLE,
                savedCleanIps.filter { it.providerEnum == com.example.data.model.IpProvider.GOOGLE }.map { it.ip }
            )
            engine.onCfCleanIpRotated = { rotated ->
                serviceScope.launch {
                    container.settingsRepository.updateSettings { cfg ->
                        cfg.copy(activeCleanCfIp = rotated, cleanIpBinding = true)
                    }
                }
            }
            engine.updatePoolAndSettings(servers, effectiveStartSettings)
            TunnelLogger.sessionContext = buildSessionContext(effectiveStartSettings, servers)

            BypassOkHttpFactory.socketProtector = { socket -> this@ScriptVpnService.protect(socket) }
            BypassOkHttpFactory.datagramProtector = { ds -> this@ScriptVpnService.protect(ds) }

            val hasGasNodes = servers.any {
                it.isParallelActive && it.endpointType == com.example.data.model.EndpointType.GAS_SCRIPT
            }
            val vlessActive = servers.firstOrNull {
                it.isParallelActive && it.endpointType == com.example.data.model.EndpointType.VLESS
            }
            val wgActive = servers.firstOrNull {
                it.isParallelActive && it.endpointType == com.example.data.model.EndpointType.WIREGUARD
            }
            val azActive = servers.any {
                it.isParallelActive && (
                    it.endpointType == com.example.data.model.EndpointType.AZARAKHSH ||
                        settings.protocol == com.example.data.model.TunnelProtocol.AZARAKHSH_NATIVE
                    )
            }
            val dnsttActive = servers.firstOrNull {
                it.isParallelActive && it.endpointType == com.example.data.model.EndpointType.DNSTT
            }

            val willUseNativeGoCore = settings.vpnModeEnabled &&
                settings.protocol != com.example.data.model.TunnelProtocol.PLAIN_DNS_ONLY &&
                (vlessActive != null || wgActive != null || azActive)

            // Skip starting Kotlin/JVM LocalSocks5Server when native Go core owns the TUN directly.
            if (!willUseNativeGoCore) {
                TunnelLogger.i(LogCategory.VPN, "SOCKS5", "راه‌اندازی پروکسی محلی 127.0.0.1:${settings.localSocksPort}")
                socksServer = LocalSocks5Server(engine, container.mitmCa).also { it.start(settings) }
            }

            // Only one native Go core owns azarakhsh_tun.sock / :10813 at a time (GAS + TGX share GoTunProcessManager).
            if (settings.protocol != com.example.data.model.TunnelProtocol.PLAIN_DNS_ONLY) {
                when {
                    vlessActive != null -> {
                        fun cleanIpFor(ep: com.example.data.local.ServerEndpointEntity): String {
                            val parsed = com.example.network.VlessConfigParser.parseLink(ep.url)
                            val scheme = parsed?.p("__scheme").orEmpty().lowercase()
                            val isRealityOrHy2 = parsed?.p("security").equals("reality", ignoreCase = true) ||
                                scheme == "hy2" || scheme == "hysteria2"
                            return ep.customCleanIp.ifBlank {
                                if (!isRealityOrHy2 && settings.cleanIpBinding) settings.activeCleanCfIp else ""
                            }
                        }
                        val vlessPool = if (settings.xrayAutoSwitchEnabled) {
                            servers
                                .filter { it.isParallelActive && it.endpointType == com.example.data.model.EndpointType.VLESS }
                                .map { it to cleanIpFor(it) }
                        } else emptyList()
                        val effectiveCleanIp = cleanIpFor(vlessActive)
                        val vlessStarted = com.example.network.VlessProcessManager.start(
                            context = applicationContext,
                            endpoint = vlessActive,
                            cleanIpOverride = effectiveCleanIp,
                            enableFragment = settings.tlsFragmentation,
                            proxyIp = com.example.data.model.ProxyIpCatalog.resolve(settings),
                            enableTun = settings.vpnModeEnabled,
                            pool = vlessPool,
                            enableMux = settings.xrayMuxEnabled,
                            enableFakeDns = settings.xrayFakeDnsEnabled,
                            fragmentPackets = settings.fragmentPackets,
                            fragmentLength = settings.fragmentLength,
                            fragmentInterval = settings.fragmentInterval,
                            fragmentMaxSplit = settings.fragmentMaxSplit,
                            muxConcurrency = settings.xrayMuxConcurrency,
                            muxXudpConcurrency = settings.xrayMuxXudpConcurrency,
                            muxProxyUdp443 = settings.xrayMuxProxyUdp443
                        )
                        if (!vlessStarted) {
                            TunnelLogger.e(LogCategory.VPN, "VLESS-FAIL", "راه‌اندازی هسته Xray/VLESS ناموفق بود")
                            engine.setConnectionState(TunnelConnectionState.ERROR, "راه‌اندازی هسته Xray ناموفق بود")
                            running.set(false)
                            cleanupTunnelResources()
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                            return@launch
                        }
                    }
                    wgActive != null -> com.example.network.WgProcessManager.start(
                        applicationContext,
                        wgActive,
                        roamEnabled = settings.wgPortRoamEnabled
                    )
                    azActive -> com.example.network.AzarakhshProcessManager.start(applicationContext, servers, settings)
                    settings.protocol == com.example.data.model.TunnelProtocol.DNSTT_TUNNEL || dnsttActive != null -> {
                        val dnsttPool = servers.filter {
                            it.isParallelActive && it.endpointType == com.example.data.model.EndpointType.DNSTT
                        }
                        if (dnsttPool.isNotEmpty()) {
                            com.example.network.DnsttProcessManager.startPool(applicationContext, dnsttPool, settings)
                        }
                    }
                }
            }

            val effectiveDoh = true
            val tunMtu = when {
                wgActive != null -> com.example.network.WgProcessManager.TUN_MTU
                vlessActive != null -> 1380
                else -> 1500
            }
            val tunDnsServers = when {
                !willUseNativeGoCore -> listOf(if (effectiveDoh) "10.88.0.1" else "8.8.8.8")
                wgActive != null -> com.example.network.WgConfigParser.extractDns(wgActive.url)
                    .ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
                else -> listOf(if (effectiveDoh) "1.1.1.1" else "8.8.8.8")
            }
            // Start Go GAS/tg-bridge engine in BOTH VPN mode and Proxy-Only mode (vpnModeEnabled == false)
            // so Telegram / browsers connecting to 127.0.0.1:10808 get full Go speed even with VPN OFF.
            if (!willUseNativeGoCore) {
                val gasNodesForProxy = servers.filter { it.isParallelActive && it.endpointType == com.example.data.model.EndpointType.GAS_SCRIPT }
                if (gasNodesForProxy.isNotEmpty()) {
                    val localPort = socksServer?.boundPort?.takeIf { it > 0 } ?: settings.localSocksPort
                    com.example.network.GoTunProcessManager.start(
                        context = applicationContext,
                        socksPort = localPort,
                        mtu = tunMtu,
                        gasNodes = gasNodesForProxy,
                        settings = settings
                    )
                }
            }

            if (settings.vpnModeEnabled) {
                val hasFullTunnelProtocol = wgActive != null || vlessActive != null || azActive || dnsttActive != null ||
                    servers.any { it.isParallelActive && (it.endpointType == com.example.data.model.EndpointType.CF_WORKER_WS || it.endpointType == com.example.data.model.EndpointType.HYBRID_BRIDGE) } ||
                    settings.tgHybridEnabled
                val gasOnlyTelegramMode = !hasFullTunnelProtocol &&
                    !(settings.perAppProxyEnabled && settings.perAppPackages.isNotEmpty()) &&
                    servers.any { it.isParallelActive && it.endpointType == com.example.data.model.EndpointType.GAS_SCRIPT }
                val established = establishTun(tunDnsServers, tunMtu, telegramOnly = gasOnlyTelegramMode, settings = settings)
                if (established == null) {
                    TunnelLogger.e(LogCategory.VPN, "TUN-ERR", "ایجاد رابط VPN ناموفق بود")
                    engine.setConnectionState(TunnelConnectionState.ERROR, "امکان ایجاد رابط VPN وجود نداشت")
                    running.set(false)
                    cleanupTunnelResources()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                    return@launch
                }
                TunnelLogger.i(
                    LogCategory.VPN,
                    "TUN-OK",
                    "رابط VPN برقرار شد (MTU=$tunMtu, DNS=${tunDnsServers.joinToString(",")}, DoH=$effectiveDoh)"
                )
                tunInterface = established
                val targetSocksPort = when {
                    vlessActive != null && com.example.network.VlessProcessManager.isRunning() ->
                        com.example.network.VlessProcessManager.SOCKS_PORT
                    wgActive != null && com.example.network.WgProcessManager.isRunning() ->
                        com.example.network.WgProcessManager.SOCKS_PORT
                    azActive && com.example.network.AzarakhshProcessManager.isRunning() ->
                        com.example.network.AzarakhshProcessManager.SOCKS_PORT
                    else -> {
                        socksServer?.boundPort?.takeIf { it > 0 } ?: settings.localSocksPort
                    }
                }
                val hevStarted = com.example.network.HevTunManager.start(
                    context = applicationContext,
                    tunFd = established.fd,
                    socksPort = targetSocksPort,
                    mtu = tunMtu
                )
                if (!hevStarted) {
                    TunnelLogger.e(LogCategory.VPN, "HEV-TUN-ERR", "راه‌اندازی موتور hev-socks5-tunnel ناموفق بود")
                    engine.setConnectionState(TunnelConnectionState.ERROR, "راه‌اندازی موتور TUN ناموفق بود")
                    running.set(false)
                    cleanupTunnelResources()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                    return@launch
                }
            }

            if (!isActive || !running.get() || sessionEpoch.get() != myEpoch) {
                cleanupTunnelResources()
                return@launch
            }
            engine.startTelemetrySession(TunnelConnectionState.CONNECTED)
            startNotificationUpdater()
            startHealthMonitor()
            startNetworkMonitor()
            startConnectionSupervisor()
            container.lonaAiEngine.onTunnelStarted(lastNetDesc.substringBefore(' ').ifBlank { "CELLULAR" })
        }
    }

    // ---- Connection supervisor: tests REAL end-to-end traffic and walks down the fallback ladder ----
    private var supervisorJob: Job? = null

    private fun hasUnderlyingInternet(): Boolean {
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return true
        return runCatching {
            cm.allNetworks.any { n ->
                val c = cm.getNetworkCapabilities(n) ?: return@any false
                c.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    c.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            }
        }.getOrDefault(true)
    }

    /**
     * One real download through the local SOCKS5 server (same GAS / CF-WS / DNSTT engines the TUN uses).
     * Certificates are NOT checked here on purpose: the MITM path re-signs HTTPS and this probe only measures
     * whether a full response arrives; nothing private is sent.
     */
    @Volatile private var cachedProbeClient: okhttp3.OkHttpClient? = null
    @Volatile private var cachedProbePort: Int = -1
    private val probeTrustAll by lazy {
        object : javax.net.ssl.X509TrustManager {
            override fun checkClientTrusted(chain: Array<java.security.cert.X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<java.security.cert.X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
        }
    }
    private val probeSslContext by lazy {
        javax.net.ssl.SSLContext.getInstance("TLS").apply { init(null, arrayOf(probeTrustAll), java.security.SecureRandom()) }
    }

    private fun evictProbeClient() {
        cachedProbeClient?.connectionPool?.evictAll()
        cachedProbeClient = null
        cachedProbePort = -1
    }

    private fun probeThroughLocalSocks(port: Int, extendedGasTimeout: Boolean = false, slowTunnel: Boolean = false): Boolean {
        val base = cachedProbeClient?.takeIf { cachedProbePort == port } ?: okhttp3.OkHttpClient.Builder()
            .proxy(java.net.Proxy(java.net.Proxy.Type.SOCKS, java.net.InetSocketAddress("127.0.0.1", port)))
            .sslSocketFactory(probeSslContext.socketFactory, probeTrustAll)
            .hostnameVerifier { _, _ -> true }
            .retryOnConnectionFailure(false)
            .followRedirects(false)
            .build()
            .also {
                cachedProbeClient?.connectionPool?.evictAll()
                cachedProbeClient = it
                cachedProbePort = port
            }
        val client = base.newBuilder()
            .connectTimeout(if (slowTunnel) 30 else if (extendedGasTimeout) 12 else 9, java.util.concurrent.TimeUnit.SECONDS)
            .readTimeout(if (slowTunnel) 35 else if (extendedGasTimeout) 20 else 10, java.util.concurrent.TimeUnit.SECONDS)
            .callTimeout(if (slowTunnel) 50 else if (extendedGasTimeout) 28 else 15, java.util.concurrent.TimeUnit.SECONDS)
            .build()
        val targets = listOf("https://www.google.com/generate_204", "https://cp.cloudflare.com/generate_204")
        for (u in targets) {
            val ok = runCatching {
                client.newCall(okhttp3.Request.Builder().url(u).header("Cache-Control", "no-cache").build()).execute().use { r ->
                    (r.code == 204) || (r.code in 200..399)
                }
            }.getOrDefault(false)
            if (ok) return true
        }
        return false
    }

    /** GOOGLE_ONLY carries HTTPS through the MITM/GAS path, which the local SOCKS port cannot do: probe the relay itself. */
    private suspend fun probeViaGas(container: AppContainer): Boolean = runCatching {
        val r = withTimeoutOrNull(14_000L) {
            container.tunnelEngine.relayHttpViaGasPool("http://www.gstatic.com/generate_204", followRedirects = false)
        }
        r != null && r.ok && (r.statusCode == 204 || r.statusCode in 200..399)
    }.getOrDefault(false)

    /** SECURE_DNS = direct protected socket (+TLS fragmentation). This app is excluded from the VPN, so a plain client IS that path. */
    private fun probeDirect(settings: com.example.data.model.BypassSettings): Boolean {
        val client = BypassOkHttpFactory.createClient(settings, connectTimeoutMs = 8_000L, readTimeoutMs = 9_000L)
            .newBuilder().callTimeout(13, java.util.concurrent.TimeUnit.SECONDS).followRedirects(false).build()
        return listOf("https://www.gstatic.com/generate_204", "https://www.google.com/generate_204").any { u ->
            runCatching {
                client.newCall(okhttp3.Request.Builder().url(u).header("Cache-Control", "no-cache").build()).execute().use { it.code == 204 }
            }.getOrDefault(false)
        }
    }

    private fun startConnectionSupervisor() {
        supervisorJob?.cancel()
        val container = AppContainer.get(applicationContext)
        supervisorJob = serviceScope.launch {
            val ladder = com.example.core.net.ConnectionLadder
            ladder.onStepChanged = { step ->
                serviceScope.launch {
                    runCatching {
                        BypassOkHttpFactory.resetPools()
                        val eff = ladder.apply(latestSettings)
                        socksServer?.updateSettings(eff)
                        if (step == com.example.core.net.ConnectionLadder.Step.DNSTT && !com.example.network.DnsttProcessManager.isSupervised()) {
                            val all = container.tunnelRepository.getAllServersOnce()
                                .filter { it.endpointType == com.example.data.model.EndpointType.DNSTT }
                            val pool = all.filter { it.isParallelActive }.ifEmpty { all }
                            if (pool.isNotEmpty()) com.example.network.DnsttProcessManager.startPool(applicationContext, pool, latestSettings)
                        }
                    }
                }
            }
            delay(7_000L)
            var failStreak = 0
            var wrapped = 0
            var lastAbort = com.example.core.logging.TunnelStats.get("stall.abort")
            var lastZero = com.example.core.logging.TunnelStats.get("conn.zeroRx")
            var lastDownB = container.tunnelEngine.telemetry.value.totalDownloadBytes
            while (isActive && running.get()) {
                if (!ladder.autoEnabled || !hasUnderlyingInternet()) { delay(5_000L); continue }
                val allNow = container.tunnelRepository.getAllServersOnce()
                val activeVless = allNow
                    .filter { it.isParallelActive && it.endpointType == com.example.data.model.EndpointType.VLESS }
                val activeWg = allNow
                    .filter { it.isParallelActive && it.endpointType == com.example.data.model.EndpointType.WIREGUARD }
                val vlessMode = activeVless.isNotEmpty() &&
                    (com.example.network.VlessProcessManager.isRunning() || com.example.network.VlessProcessManager.wanted)
                val wgMode = !vlessMode && activeWg.isNotEmpty() &&
                    (com.example.network.WgProcessManager.isRunning() || com.example.network.WgProcessManager.wanted)
                val port = when {
                    vlessMode -> com.example.network.VlessProcessManager.SOCKS_PORT
                    wgMode -> com.example.network.WgProcessManager.SOCKS_PORT
                    else -> latestSettings.localSocksPort
                }
                val step = ladder.step
                val gasPrimary = !vlessMode && !wgMode &&
                    allNow.any { it.isParallelActive && it.endpointType == com.example.data.model.EndpointType.GAS_SCRIPT } &&
                    (latestSettings.tgHybridEnabled || allNow.none { it.isParallelActive && it.endpointType == com.example.data.model.EndpointType.CF_WORKER_WS })
                // DNS tunnels are slow (hundreds of ms per round trip): give the probe far more time before blaming the method.
                val dnsttMode = !vlessMode && !wgMode && !gasPrimary &&
                    com.example.network.DnsttProcessManager.isSupervised()
                var ok = withContext(Dispatchers.IO) {
                    when {
                        vlessMode -> probeThroughLocalSocks(com.example.network.VlessProcessManager.SOCKS_PORT)
                        wgMode -> probeThroughLocalSocks(com.example.network.WgProcessManager.SOCKS_PORT)
                        step == com.example.core.net.ConnectionLadder.Step.GOOGLE_ONLY -> probeViaGas(container)
                        step == com.example.core.net.ConnectionLadder.Step.SECURE_DNS -> probeDirect(ladder.apply(latestSettings))
                        else -> probeThroughLocalSocks(port, extendedGasTimeout = gasPrimary, slowTunnel = dnsttMode) ||
                            (gasPrimary && probeViaGas(container))
                    }
                }
                // Real traffic can be dead while google/wikipedia still pass (Telegram/Play stalls, zero replies, no bytes down).
                val abortNow = com.example.core.logging.TunnelStats.get("stall.abort")
                val zeroNow = com.example.core.logging.TunnelStats.get("conn.zeroRx")
                val downNow = container.tunnelEngine.telemetry.value.totalDownloadBytes
                val trafficBad = (abortNow - lastAbort) + (zeroNow - lastZero) >= 3 && (downNow - lastDownB) < 32_768L
                lastAbort = abortNow; lastZero = zeroNow; lastDownB = downNow
                if (ok && trafficBad) {
                    TunnelLogger.w(LogCategory.VPN, "SUPERVISOR", "تست ساده پاس شد ولی ترافیک واقعی گیر کرده (stall/بدون‌پاسخ زیاد)؛ شکست حساب می‌شود")
                    ok = false
                }
                val forced = ladder.consumeAdvanceRequest()
                if (forced) {
                    TunnelLogger.w(LogCategory.VPN, "SUPERVISOR", "درخواست جابه‌جایی از AI: ${ladder.advanceReason}")
                    ok = false
                    failStreak = 1 // together with the ++ below: act immediately
                }
                if (ok) {
                    ladder.lastGoodStep = ladder.step
                    if (failStreak > 0 || ladder.step != com.example.core.net.ConnectionLadder.Step.CONFIGURED) {
                        TunnelLogger.i(LogCategory.VPN, "SUPERVISOR", "تست واقعی اتصال موفق شد روی «${ladder.step.titleFa}»")
                    }
                    TunnelStats.inc("probe.ok")
                    failStreak = 0
                    wrapped = 0
                    delay(60_000L)
                    continue
                }
                failStreak++
                TunnelStats.inc("probe.fail")
                TunnelLogger.w(LogCategory.VPN, "SUPERVISOR", "تست واقعی اتصال ناموفق ($failStreak/2) روی «${ladder.step.titleFa}»")
                if (vlessMode) {
                    if (failStreak >= 2) {
                        failStreak = 0
                        TunnelLogger.w(LogCategory.VPN, "SUPERVISOR", "VLESS فعال پاسخ نداد (حالت دستی فعال است)")
                    }
                    delay(10_000L)
                    continue
                }
                if (failStreak < 2) { delay(6_000L); continue }
                failStreak = 0

                val servers = container.tunnelRepository.getAllServersOnce().filter { it.isParallelActive }
                val distinct = ladder.distinctSteps(
                    base = latestSettings,
                    hasGas = servers.any { it.endpointType == com.example.data.model.EndpointType.GAS_SCRIPT },
                    hasCfWorker = servers.any { it.endpointType == com.example.data.model.EndpointType.CF_WORKER_WS },
                    hasDnstt = servers.any { it.endpointType == com.example.data.model.EndpointType.DNSTT } &&
                        com.example.network.DnsttProcessManager.isAvailable(applicationContext),
                    hasAzarakhsh = servers.any { it.endpointType == com.example.data.model.EndpointType.AZARAKHSH }
                )
                val idx = distinct.indexOf(ladder.step).let { if (it < 0) 0 else it }
                val next = distinct.getOrNull(idx + 1)
                if (next != null) {
                    TunnelLogger.w(
                        LogCategory.VPN, "LADDER",
                        "«${ladder.step.titleFa}» جواب نداد؛ می‌رم سراغ «${next.titleFa}»"
                    )
                    ladder.setStep(next, "تست واقعی روی «${ladder.step.titleFa}» ناموفق بود")
                    delay(4_000L)
                } else {
                    wrapped++
                    TunnelLogger.e(
                        LogCategory.VPN, "LADDER",
                        "همه روش‌ها جواب ندادن (دور $wrapped)؛ ۲۰ ثانیه صبر می‌کنم و از اول امتحان می‌کنم. شبکه یا اینترنت پایه رو چک کن."
                    )
                    delay(20_000L)
                    val restart = if (ladder.lastGoodStep in distinct) ladder.lastGoodStep else com.example.core.net.ConnectionLadder.Step.CONFIGURED
                    ladder.setStep(restart, "شروع دوباره بعد از شکست همه روش‌ها")
                }
            }
        }
    }

    private fun findInstalledTelegramPackages(): List<String> {
        val known = setOf(
            "org.telegram.messenger",
            "org.telegram.messenger.web",
            "org.telegram.plus",
            "org.thunderdog.challegram",
            "tw.nekomimi.nekogram",
            "nekox.messenger",
            "com.radolyn.ayugram",
            "ir.ilmili.telegraph",
            "com.iMe.android",
            "org.aka.messenger",
            "ir.persianfox.messenger"
        )
        val keywords = listOf("telegram", "challegram", "telegraph", "nekogram", "ayugram", "mobogram")
        val pm = packageManager
        val installed = runCatching { pm.getInstalledApplications(0) }.getOrDefault(emptyList())
        val matched = LinkedHashSet<String>()
        for (app in installed) {
            val pkg = app.packageName ?: continue
            if (pkg == packageName) continue
            val lower = pkg.lowercase()
            if (pkg in known || keywords.any { lower.contains(it) }) {
                matched.add(pkg)
            }
        }
        if (matched.isEmpty()) {
            for (pkg in known) {
                if (runCatching { pm.getApplicationInfo(pkg, 0) }.isSuccess) {
                    matched.add(pkg)
                }
            }
        }
        return matched.toList()
    }

    private fun establishTun(
        dnsServers: List<String>,
        mtu: Int = 1500,
        telegramOnly: Boolean = false,
        settings: com.example.data.model.BypassSettings = com.example.data.model.BypassSettings()
    ): ParcelFileDescriptor? {
        return runCatching {
            val builder = Builder()
                .setSession(getString(R.string.app_name))
                .setMtu(mtu)
                .addAddress("10.88.0.2", 24)
                .addRoute("0.0.0.0", 0)
            dnsServers.ifEmpty { listOf("1.1.1.1") }.forEach { dns ->
                runCatching { builder.addDnsServer(dns) }
            }

            val tgPackages = if (telegramOnly) findInstalledTelegramPackages() else emptyList()
            if (tgPackages.isNotEmpty()) {
                var added = 0
                tgPackages.forEach { pkg ->
                    if (runCatching { builder.addAllowedApplication(pkg); true }.getOrDefault(false)) {
                        added++
                    }
                }
                if (added > 0) {
                    // Self package is intentionally omitted so GAS relay never loops;
                    // In-App Browser connects directly to 127.0.0.1:localSocksPort as an exception.
                    TunnelLogger.i(LogCategory.VPN, "TUN-TG-ONLY", "حالت خودکار فقط تلگرام فعال شد ($added کلاینت) + استثنا مرورگر داخلی")
                } else {
                    builder.addDisallowedApplication(packageName)
                    NOISY_SYSTEM_PACKAGES.forEach { pkg -> runCatching { builder.addDisallowedApplication(pkg) } }
                }
            } else if (settings.perAppProxyEnabled && settings.perAppPackages.isNotEmpty()) {
                if (settings.perAppBypassMode) {
                    // Bypass mode: all apps go through VPN except selected ones + self + noisy system apps
                    builder.addDisallowedApplication(packageName)
                    NOISY_SYSTEM_PACKAGES.forEach { pkg ->
                        runCatching { builder.addDisallowedApplication(pkg) }
                    }
                    var bypassed = 0
                    settings.perAppPackages.forEach { pkg ->
                        if (pkg != packageName && runCatching { builder.addDisallowedApplication(pkg); true }.getOrDefault(false)) {
                            bypassed++
                        }
                    }
                    TunnelLogger.i(LogCategory.VPN, "PER-APP-BYPASS", "دور زدن VPN برای $bypassed برنامه انتخاب‌شده فعال شد")
                } else {
                    // Proxy-only mode: ONLY selected apps go through VPN (never include self)
                    var allowed = 0
                    settings.perAppPackages.forEach { pkg ->
                        if (pkg != packageName && runCatching { builder.addAllowedApplication(pkg); true }.getOrDefault(false)) {
                            allowed++
                        }
                    }
                    if (allowed > 0) {
                        TunnelLogger.i(LogCategory.VPN, "PER-APP-ONLY", "VPN فقط برای $allowed برنامه انتخاب‌شده فعال شد")
                    } else {
                        builder.addDisallowedApplication(packageName)
                    }
                }
            } else {
                builder.addDisallowedApplication(packageName)

                // Background system chatter (analytics, ads, cloud sync) has no reason to use the tunnel.
                // Not installed -> ignored. Delete a line to put that app back inside the tunnel.
                NOISY_SYSTEM_PACKAGES.forEach { pkg ->
                    runCatching { builder.addDisallowedApplication(pkg) }
                }
            }

            builder.establish()
        }.getOrNull()
    }

    // ---- Underlying network monitor: logs wifi/cellular switches, loss and signal bucket changes ----
    private var netCallback: android.net.ConnectivityManager.NetworkCallback? = null
    @Volatile private var lastNetDesc = "?"

    private fun describeNet(caps: android.net.NetworkCapabilities?): String {
        if (caps == null) return "?"
        val transport = when {
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> "WIFI"
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> "CELLULAR"
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> "ETHERNET"
            else -> "OTHER"
        }
        val validated = if (caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED)) "validated" else "NOT-validated"
        var signal = ""
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val dbm = caps.signalStrength
            if (dbm != Int.MIN_VALUE) {
                val wifi = transport == "WIFI"
                val bucket = when {
                    dbm >= (if (wifi) -60 else -95) -> "good"
                    dbm >= (if (wifi) -75 else -110) -> "mid"
                    else -> "WEAK"
                }
                signal = " signal=$bucket"
            }
        }
        return "$transport $validated$signal"
    }

    private fun startNetworkMonitor() {
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return
        stopNetworkMonitor()
        val req = android.net.NetworkRequest.Builder()
            .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: android.net.Network) {
                TunnelStats.inc("net.change")
                TunnelLogger.w(LogCategory.SYSTEM, "NET", "شبکه زیرین وصل شد: ${describeNet(cm.getNetworkCapabilities(network))}")
            }
            override fun onLost(network: android.net.Network) {
                TunnelStats.inc("net.change")
                TunnelLogger.w(LogCategory.SYSTEM, "NET", "شبکه زیرین قطع شد")
            }
            override fun onCapabilitiesChanged(network: android.net.Network, caps: android.net.NetworkCapabilities) {
                val d = describeNet(caps)
                if (d != lastNetDesc) {
                    val prev = lastNetDesc
                    lastNetDesc = d
                    if (prev != "?") {
                        TunnelStats.inc("net.change")
                        TunnelLogger.i(LogCategory.SYSTEM, "NET", "تغییر وضعیت شبکه: $prev -> $d")
                        AppContainer.get(applicationContext).lonaAiEngine.onNetworkTypeChanged(d.substringBefore(' '))
                    }
                }
            }
        }
        runCatching { cm.registerNetworkCallback(req, cb); netCallback = cb }
    }

    private fun stopNetworkMonitor() {
        val cb = netCallback ?: return
        netCallback = null
        runCatching { getSystemService(android.net.ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
    }

    /** Notification button: drops a marker line into the log so the exact moment of a glitch can be found. */
    private fun recordUserMark() {
        val t = AppContainer.get(applicationContext).tunnelEngine.telemetry.value
        val n = TunnelStats.inc("user.mark")
        val b = recordBattery()
        TunnelLogger.w(
            LogCategory.SYSTEM, "USER-MARK",
            "علامت دستی #$n: کاربر مشکل/قطعی رو ثبت کرد | streams=${t.activeTcpStreams} | stalls=${TunnelStats.get("stall.total")} abort=${TunnelStats.get("stall.abort")} | " +
                "ws.fail=${TunnelStats.get("ws.fail")} noreply=${TunnelStats.get("conn.zeroRx")} | net=$lastNetDesc changes=${TunnelStats.get("net.change")}" +
                (if (b != null) " | bat=${"%.1f".format(b.tempC)}C" else "")
        )
        android.os.Handler(android.os.Looper.getMainLooper()).post {
            android.widget.Toast.makeText(applicationContext, "علامت ثبت شد ✓", android.widget.Toast.LENGTH_SHORT).show()
        }
    }

    private fun buildSessionContext(
        settings: com.example.data.model.BypassSettings,
        servers: List<com.example.data.local.ServerEndpointEntity>
    ): String {
        val sb = StringBuilder()
        sb.appendLine("Build  : v68-diag-flags | Device=${Build.MANUFACTURER} ${Build.MODEL} | Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
        val activeCf = servers.firstOrNull { it.endpointType == com.example.data.model.EndpointType.CF_WORKER_WS && it.isParallelActive }
        val tgxTarget = if (settings.tgHybridEnabled) {
            if (activeCf != null && activeCf.url.isNotBlank() && activeCf.secretKey.isNotBlank()) "checked:${activeCf.name}(${activeCf.url})"
            else if (settings.tgHybridWorkerUrl.isNotBlank()) "manual:${settings.tgHybridWorkerUrl}"
            else "none"
        } else "off"
        sb.appendLine("Mode   : protocol=${settings.protocol.name} lb=${settings.loadBalanceMode.name} vpn=${settings.vpnModeEnabled} doh=${settings.dohEnabled} compression=${settings.compressionLevel.name} cfWsSmart=${settings.cfWsSmartEnabled} tgHybrid=${settings.tgHybridEnabled} tgAll=${settings.tgHybridAllTraffic}")
        sb.appendLine("Tuning : tlsFragmentation=${settings.tlsFragmentation} http2=${settings.mitmHttp2Enabled} thermalGuard=${settings.thermalGuardEnabled} cleanIpBinding=${settings.cleanIpBinding} keepAlive=${settings.adaptiveKeepAlive} proxyIp=${settings.proxyIpCountry}${if (settings.proxyIpCustom.isNotBlank()) "+custom" else ""} tgxWorker=$tgxTarget")
        sb.append("Servers: " + servers.joinToString(" | ") { "${it.name}[${it.endpointType.badge}]${if (it.isParallelActive) "*" else ""}" })
        return sb.toString()
    }

    private data class BatterySample(val tempC: Float, val level: Int, val charging: Boolean)

    private fun readBattery(): BatterySample? {
        val i = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)) ?: return null
        val t = i.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Int.MIN_VALUE)
        if (t == Int.MIN_VALUE) return null
        val lvl = i.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val scale = i.getIntExtra(BatteryManager.EXTRA_SCALE, 100).coerceAtLeast(1)
        val plugged = i.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) != 0
        return BatterySample(t / 10f, if (lvl < 0) -1 else lvl * 100 / scale, plugged)
    }

    private fun readSystemThermalStatus(): Int? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        return runCatching {
            (getSystemService(Context.POWER_SERVICE) as? PowerManager)?.currentThermalStatus
        }.getOrNull()
    }

    private fun recordBattery(): BatterySample? {
        val b = readBattery() ?: return null
        TunnelStats.gauge("bat.temp", b.tempC.toDouble())
        TunnelStats.gauge("bat.level", b.level.toDouble())
        return b
    }

    /**
     * One compact line every 15s: connection rate, pool churn, throughput and battery temperature.
     * Reading the PULSE lines in order shows exactly WHEN the load (and the heat) started.
     */
    /**
     * Live ping for the dashboard. The VLESS and WireGuard cores never go through the engine's own request
     * path, so nothing recorded a round-trip for them and the ping tile stayed on "—". Every few seconds we
     * time a tiny HTTP 204 through the running core's local SOCKS port (kept-alive, so it is ~1 RTT).
     */
    private fun startLatencyProbe() {
        val engine = AppContainer.get(applicationContext).tunnelEngine
        latencyJob?.cancel()
        latencyJob = serviceScope.launch {
            var client: okhttp3.OkHttpClient? = null
            var clientPort = -1
            delay(3_000L)
            while (isActive && running.get()) {
                val vless = com.example.network.VlessProcessManager.isRunning()
                val wg = !vless && com.example.network.WgProcessManager.isRunning()
                val port = when {
                    vless -> com.example.network.VlessProcessManager.SOCKS_PORT
                    wg -> com.example.network.WgProcessManager.SOCKS_PORT
                    else -> -1
                }
                if (port > 0) {
                    if (client == null || clientPort != port) {
                        client?.connectionPool?.evictAll()
                        client = okhttp3.OkHttpClient.Builder()
                            .proxy(java.net.Proxy(java.net.Proxy.Type.SOCKS, java.net.InetSocketAddress("127.0.0.1", port)))
                            .connectTimeout(6, java.util.concurrent.TimeUnit.SECONDS)
                            .readTimeout(6, java.util.concurrent.TimeUnit.SECONDS)
                            .callTimeout(8, java.util.concurrent.TimeUnit.SECONDS)
                            .retryOnConnectionFailure(true)
                            .followRedirects(false)
                            .build()
                        clientPort = port
                    }
                    val c = client!!
                    val ms = withContext(Dispatchers.IO) {
                        var best = -1
                        for (u in listOf("http://www.gstatic.com/generate_204", "http://cp.cloudflare.com/generate_204")) {
                            val t0 = System.nanoTime()
                            val ok = runCatching {
                                c.newCall(okhttp3.Request.Builder().url(u).header("Cache-Control", "no-cache").build())
                                    .execute().use { r -> r.code == 204 || r.code in 200..399 }
                            }.getOrDefault(false)
                            if (ok) { best = ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1); break }
                        }
                        best
                    }
                    if (ms > 0) engine.reportExternalLatency(ms)
                } else {
                    client?.connectionPool?.evictAll()
                    client = null
                    clientPort = -1
                }
                delay(if (port > 0) 20_000L else 5_000L)
            }
            client?.connectionPool?.evictAll()
        }
    }

    private fun startHealthMonitor() {
        startLatencyProbe()
        val engine = AppContainer.get(applicationContext).tunnelEngine
        healthJob?.cancel()
        healthJob = serviceScope.launch {
            val keys = listOf(
                "conn.total", "conn.zeroRx", "conn.fallback", "ws.opened", "ws.fail", "stall.total", "stall.idle", "ws.close.timeout",
                "pool.warm", "pool.cold", "pool.discard", "bypass.direct", "udp.icmp"
            )
            var prev = keys.associateWith { TunnelStats.get(it) }
            var prevDown = engine.telemetry.value.totalDownloadBytes
            var prevUp = engine.telemetry.value.totalUploadBytes
            var prevHevTx = 0L
            var prevHevRx = 0L
            recordBattery()?.let { engine.updateThermalReading(it.tempC, it.charging) }
            readSystemThermalStatus()?.let { engine.updateSystemThermalStatus(it) }
            val periodS = 15
            while (isActive) {
                repeat(15) { tickIdx ->
                    delay(1000L)
                    if (socksServer == null && com.example.network.HevTunManager.isRunning()) {
                        val st = com.example.network.HevTunManager.stats()
                        val dUp = (st.txBytes - prevHevTx).coerceAtLeast(0L)
                        val dDown = (st.rxBytes - prevHevRx).coerceAtLeast(0L)
                        prevHevTx = st.txBytes
                        prevHevRx = st.rxBytes
                        if (dUp > 0L || dDown > 0L) engine.recordTraffic(upBytes = dUp, downBytes = dDown)
                    }
                    if (tickIdx % 5 == 0) {
                        readBattery()?.let { engine.updateThermalReading(it.tempC, it.charging) }
                        readSystemThermalStatus()?.let { engine.updateSystemThermalStatus(it) }
                    }
                }
                val cur = keys.associateWith { TunnelStats.get(it) }
                val p0 = prev   // snapshot: "prev = cur" below must not zero the deltas used by the log line
                fun d(k: String) = ((cur[k] ?: 0) - (p0[k] ?: 0)).coerceAtLeast(0)
                val t = engine.telemetry.value
                val downKb = ((t.totalDownloadBytes - prevDown).coerceAtLeast(0L) / 1024f / periodS)
                val upKb = ((t.totalUploadBytes - prevUp).coerceAtLeast(0L) / 1024f / periodS)
                prev = cur; prevDown = t.totalDownloadBytes; prevUp = t.totalUploadBytes

                val b = recordBattery()
                val connPerMin = d("conn.total") * 60.0 / periodS
                TunnelStats.gauge("conn.perMin", connPerMin)
                TunnelStats.gauge("streams", t.activeTcpStreams.toDouble())

                val warmPhone = b != null && b.tempC >= 42f
                // HOT only means "tunnel is hot" if the tunnel actually carried load in this window
                val busy = (downKb + upKb) > 50f || d("conn.total") > 10
                val hot = warmPhone && busy
                if (warmPhone) TunnelStats.inc(if (busy) "pulse.hotBusy" else "pulse.hotIdle")
                val churn = d("ws.opened") > d("conn.total") * 2 + 3
                val bad = d("conn.zeroRx") > 0 || d("ws.fail") > 0 || d("conn.fallback") > 0 || d("stall.total") > 0
                val level = if (hot || churn || bad) com.example.core.logging.LogLevel.WARN else com.example.core.logging.LogLevel.INFO
                val flags = buildList {
                    if (hot) add("HOT") else if (warmPhone) add("PHONE-WARM(idle-tunnel)")
                    if (churn) add("POOL-CHURN")
                    if (d("conn.zeroRx") > 0) add("NO-REPLY")
                    if (d("ws.fail") > 0) add("WS-FAIL")
                    if (d("stall.total") > 0) add("REAL-STALL")
                    if (d("ws.close.timeout") > 0) add("CLOSE-NOACK")
                    if (d("conn.fallback") > 0) add("FALLBACK")
                }.joinToString(",").let { if (it.isEmpty()) "" else "  <<< $it" }
                val bat = if (b == null) "bat=?" else "bat=${"%.1f".format(b.tempC)}C ${b.level}%${if (b.charging) " charging" else ""}"
                TunnelLogger.log(
                    level, LogCategory.SYSTEM, "PULSE",
                    "${periodS}s | conn +${d("conn.total")} (${"%.0f".format(connPerMin)}/min) noreply=${d("conn.zeroRx")} fail=${d("ws.fail")} fb=${d("conn.fallback")} | " +
                        "stall(real) +${d("stall.total")} idle +${d("stall.idle")} close-noack +${d("ws.close.timeout")} | " +
                        "ws-opened +${d("ws.opened")} discarded +${d("pool.discard")} warm/cold +${d("pool.warm")}/${d("pool.cold")} | " +
                        "domestic-direct +${d("bypass.direct")} icmp +${d("udp.icmp")} | streams=${t.activeTcpStreams} | " +
                        "down=${"%.0f".format(downKb)}KB/s up=${"%.0f".format(upKb)}KB/s | $bat$flags"
                )
            }
        }
    }

    private fun startNotificationUpdater() {
        val engine = AppContainer.get(applicationContext).tunnelEngine
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        notificationJob?.cancel()
        notificationJob = serviceScope.launch {
            var lastNotifyMs = 0L
            var lastText = ""
            engine.telemetry.collect { t ->
                // Rebuilding + posting the notification every second keeps the CPU/radio awake.
                val nowMs = System.currentTimeMillis()
                if (nowMs - lastNotifyMs < 5_000L) return@collect
                val text = "پایداری ${t.stabilityScore.toInt()}% • ↓ ${"%.1f".format(t.downloadKbps)} KB/s • ↑ ${"%.1f".format(t.uploadKbps)} KB/s"
                if (text == lastText) return@collect
                lastNotifyMs = nowMs
                lastText = text
                nm.notify(NOTIFICATION_ID, buildNotification(text))
            }
        }
    }

    private fun stopTunnel() {
        val stopEpoch = sessionEpoch.incrementAndGet()
        runCatching { AppContainer.get(applicationContext).lonaAiEngine.onTunnelStopped() }
        val container = AppContainer.get(applicationContext)
        val engine = container.tunnelEngine

        healthJob?.cancel()
        healthJob = null
        latencyJob?.cancel()
        latencyJob = null
        supervisorJob?.cancel()
        supervisorJob = null
        com.example.core.net.ConnectionLadder.onStepChanged = null
        com.example.core.net.ConnectionLadder.reset()
        settingsJob?.cancel()
        settingsJob = null
        startJob?.cancel()
        startJob = null
        notificationJob?.cancel()
        notificationJob = null
        stopNetworkMonitor()

        // Always reset UI state & stop foreground immediately even if `running` was already false,
        // so the Connect/Disconnect button can never get stuck on CONNECTED/CONNECTING.
        if (!running.compareAndSet(true, false)) {
            engine.cancelAllInFlight()
            engine.stopTelemetrySession()
            releaseWakeLock()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        val t = engine.telemetry.value
        val started = sessionStartMs
        sessionStartMs = 0L

        // Update UI state immediately before potentially blocking native/process cleanup.
        engine.cancelAllInFlight()
        engine.stopTelemetrySession()
        stopForeground(STOP_FOREGROUND_REMOVE)

        // Run native/process teardown off the main thread to avoid UI freezes/ANR.
        val cleanupThread = Thread({
            if (started > 0L) {
                runCatching {
                    kotlinx.coroutines.runBlocking {
                        val settings = container.settingsRepository.settingsFlow.first()
                        latestSettings = settings
                        val isOnline = container.networkSyncManager.syncStatus.value.isOnline
                        val savedBytes = (t.rawBytesProcessed - t.compressedBytesSent).coerceAtLeast(0L)
                        container.tunnelRepository.recordConnectionReport(
                            ConnectionReportEntity(
                                startedAtMs = started,
                                endedAtMs = System.currentTimeMillis(),
                                protocolName = settings.protocol.titleFa,
                                endpointSummary = t.activeEndpointLabel,
                                avgLatencyMs = t.currentLatencyMs,
                                jitterMs = t.jitterMs,
                                stabilityScore = t.stabilityScore,
                                packetLossPercent = t.packetLossPercent,
                                downloadBytes = t.totalDownloadBytes,
                                uploadBytes = t.totalUploadBytes,
                                compressionSavedBytes = savedBytes,
                                notes = "تعداد سرورهای موازی: ${t.activeEndpointCount}"
                            ),
                            isOnline = isOnline
                        )
                    }
                }
            }
            if (sessionEpoch.get() == stopEpoch) {
                runCatching { cleanupTunnelResources() }
                runCatching { stopSelf() }
            }
        }, "vpn-stop-cleanup")
        cleanupThread.isDaemon = true
        cleanupThread.start()
    }

    private fun cleanupTunnelResources() {
        val engine = AppContainer.get(applicationContext).tunnelEngine
        notificationJob?.cancel()
        notificationJob = null
        engine.cancelAllInFlight() // sets tunnelStopping BEFORE connections are closed -> they are not counted as stalls
        com.example.network.HevTunManager.stop()
        com.example.network.DnsttProcessManager.stop()
        com.example.network.VlessUdpRelay.closeAll()
        com.example.network.VlessProcessManager.stop()
        com.example.network.WgProcessManager.stop()
        com.example.network.AzarakhshProcessManager.stop()
        com.example.network.GoTunProcessManager.stop()
        socksServer?.stop()
        socksServer = null
        engine.cancelAllInFlight()
        BypassOkHttpFactory.socketProtector = null
        BypassOkHttpFactory.datagramProtector = null
        runCatching { tunInterface?.close() }
        tunInterface = null
        evictProbeClient()
        releaseWakeLock()
    }

    override fun onDestroy() {
        stopTunnel()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val ch = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.vpn_channel_desc)
            }
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(contentText: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val disconnectIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ScriptVpnService::class.java).apply { action = ACTION_DISCONNECT },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val markIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, ScriptVpnService::class.java).apply { action = ACTION_MARK },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher_round)
            .setContentTitle(getString(R.string.vpn_notification_title))
            .setContentText(contentText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.vpn_action_disconnect), disconnectIntent)
            .addAction(0, getString(R.string.vpn_action_mark), markIntent)
            .build()
    }

    companion object {
        const val CHANNEL_ID = "script_tunnel_vpn_channel"
        const val NOTIFICATION_ID = 4102
        const val ACTION_CONNECT = "com.example.action.CONNECT"
        const val ACTION_DISCONNECT = "com.example.action.DISCONNECT"
        const val ACTION_MARK = "com.example.action.MARK"
        private val NOISY_SYSTEM_PACKAGES = listOf(
            "com.miui.analytics",
            "com.miui.msa.global",
            "com.miui.systemAdSolution",
            "com.xiaomi.xmsf",
            "com.miui.cloudservice",
            "com.xiaomi.mipicks"
        )
    }
}