package com.example.ui.viewmodel

import android.app.Application
import android.content.Intent
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.core.AppContainer
import com.example.core.logging.LogCategory
import com.example.core.logging.TunnelLogEntry
import com.example.core.logging.TunnelLogger
import com.example.core.crypto.TunnelCrypto
import com.example.core.scripts.ScriptTemplates
import com.example.data.local.CleanIpEntity
import com.example.data.local.ConnectionReportEntity
import com.example.data.local.PendingSyncTaskEntity
import com.example.data.local.ServerEndpointEntity
import com.example.data.local.SubscriptionEntity
import com.example.data.model.BypassSettings
import com.example.data.model.CompressionLevel
import com.example.data.model.EndpointType
import com.example.data.model.IpProvider
import com.example.data.model.LoadBalanceMode
import com.example.data.model.NetworkSyncStatus
import com.example.data.model.TunnelConnectionState
import com.example.data.model.TunnelProtocol
import com.example.data.model.TunnelTelemetry
import com.example.network.AppUsageItem
import com.example.network.CleanIpScanner
import com.example.network.DataUsageMonitor
import com.example.network.ScanProgress
import com.example.network.WgUsageSnapshot
import com.example.service.ScriptVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.launch

data class UiBannerMessage(
    val text: String,
    val isError: Boolean = false
)

data class CfDeployUiState(
    val isDeploying: Boolean = false,
    val statusText: String = "",
    val deployedUrl: String = "",
    val isError: Boolean = false
)

class MainViewModel(application: Application) : AndroidViewModel(application) {

    @Volatile var isUiActive: Boolean = true
    private val container = AppContainer.get(application)
    private val repository = container.tunnelRepository
    private val settingsRepo = container.settingsRepository
    private val engine = container.tunnelEngine
    private val syncManager = container.networkSyncManager
    private val mitmCa by lazy { container.mitmCa } // key generation happens off the main thread

    val settings: StateFlow<BypassSettings> = settingsRepo.settingsFlow
        .stateIn(
            viewModelScope,
            SharingStarted.WhileSubscribed(5000),
            BypassSettings(darkTheme = settingsRepo.readDarkThemeCached())
        )

    val generatedSecret: StateFlow<String> = settingsRepo.generatedSecretFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), "st_key_9f4a2c8e1d7b6035a4f9e2c1")

    val servers: StateFlow<List<ServerEndpointEntity>> = repository.serversFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val subscriptions: StateFlow<List<SubscriptionEntity>> = repository.subscriptionsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private val _updatingSubscriptionId = MutableStateFlow<Long?>(null)
    val updatingSubscriptionId: StateFlow<Long?> = _updatingSubscriptionId.asStateFlow()

    val cleanIps: StateFlow<List<CleanIpEntity>> = repository.cleanIpsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val reports: StateFlow<List<ConnectionReportEntity>> = repository.reportsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val pendingSyncTasks: StateFlow<List<PendingSyncTaskEntity>> = repository.pendingSyncTasksFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val telemetry: StateFlow<TunnelTelemetry> = engine.telemetry
    val lonaAiState: StateFlow<com.example.core.ai.LonaAiUiState> = container.lonaAiEngine.uiState
    val savedCfTokens: StateFlow<List<com.example.data.model.CfTokenEntry>> = settingsRepo.cfApiTokensFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    fun saveCfApiToken(token: String) {
        viewModelScope.launch { settingsRepo.saveCfApiToken(token) }
    }

    fun deleteCfApiToken(token: String) {
        viewModelScope.launch { settingsRepo.removeCfApiToken(token) }
    }

    fun toggleLonaAi(enabled: Boolean) {
        container.lonaAiEngine.setEnabled(enabled)
    }

    fun askLona(prompt: String) {
        container.lonaAiEngine.askLona(prompt)
    }

    fun triggerLonaOptimizeNow() {
        container.lonaAiEngine.triggerCloudflareInspectionAndHeal()
        container.lonaAiEngine.triggerNonRepeatingBackgroundScan(promoteIfBetter = true)
    }
    val logs: StateFlow<List<TunnelLogEntry>> = TunnelLogger.logs
    val isLogsPaused: StateFlow<Boolean> = TunnelLogger.isPaused
    val syncStatus: StateFlow<NetworkSyncStatus> = syncManager.syncStatus

    private val _scanProgress = MutableStateFlow(ScanProgress())
    val scanProgress: StateFlow<ScanProgress> = _scanProgress.asStateFlow()

    private val _isTestingPool = MutableStateFlow(false)
    private val _dnsTestResults = MutableStateFlow<List<CleanIpScanner.DnsResolverStatus>>(emptyList())
    val dnsTestResults: StateFlow<List<CleanIpScanner.DnsResolverStatus>> = _dnsTestResults.asStateFlow()
    private val _isTestingDns = MutableStateFlow(false)
    val isTestingDns: StateFlow<Boolean> = _isTestingDns.asStateFlow()
    val isTestingPool: StateFlow<Boolean> = _isTestingPool.asStateFlow()

    private val _isProbing = MutableStateFlow(false)
    val isProbing: StateFlow<Boolean> = _isProbing.asStateFlow()

    private val _cfDeployState = MutableStateFlow(CfDeployUiState())
    val cfDeployState: StateFlow<CfDeployUiState> = _cfDeployState.asStateFlow()

    private val _banner = MutableStateFlow<UiBannerMessage?>(null)
    val banner: StateFlow<UiBannerMessage?> = _banner.asStateFlow()

    private val _isMitmCaInstalled = MutableStateFlow(false)
    val isMitmCaInstalled: StateFlow<Boolean> = _isMitmCaInstalled.asStateFlow()

    private val _wgUsage = MutableStateFlow(WgUsageSnapshot())
    val wgUsage: StateFlow<WgUsageSnapshot> = _wgUsage.asStateFlow()

    private val _todayTunnelBytes = MutableStateFlow(0L)
    val todayTunnelBytes: StateFlow<Long> = _todayTunnelBytes.asStateFlow()

    private val _todayObfsBytes = MutableStateFlow(0L)
    val todayObfsBytes: StateFlow<Long> = _todayObfsBytes.asStateFlow()

    private val _appUsageList = MutableStateFlow<List<AppUsageItem>>(emptyList())
    val appUsageList: StateFlow<List<AppUsageItem>> = _appUsageList.asStateFlow()

    private val _hasUsagePermission = MutableStateFlow(false)
    val hasUsagePermission: StateFlow<Boolean> = _hasUsagePermission.asStateFlow()

    private var scanJob: Job? = null
    private var keepAliveProbeJob: Job? = null

    fun refreshDataUsageStats() {
        viewModelScope.launch(Dispatchers.IO) {
            val ctx = getApplication<Application>()
            val (tTotal, tObfs) = DataUsageMonitor.readTodayTotals(ctx)
            _todayTunnelBytes.value = tTotal
            _todayObfsBytes.value = tObfs
            val perm = DataUsageMonitor.hasUsageStatsPermission(ctx)
            _hasUsagePermission.value = perm
            if (perm) {
                val cfg = settings.value
                val bypassed = if (cfg.perAppProxyEnabled && cfg.perAppBypassMode) cfg.perAppPackages else emptySet()
                _appUsageList.value = DataUsageMonitor.queryTodayAppUsage(ctx, bypassed, limit = 15)
            } else {
                _appUsageList.value = emptyList()
            }
        }
    }

    fun toggleBypassAppFromDashboard(packageName: String) {
        viewModelScope.launch {
            var nowBypassed = false
            settingsRepo.updateSettings { cfg ->
                val cur = cfg.perAppPackages.toMutableSet()
                if (cfg.perAppProxyEnabled && cfg.perAppBypassMode && packageName in cur) {
                    cur.remove(packageName)
                    nowBypassed = false
                    cfg.copy(perAppPackages = cur)
                } else {
                    cur.add(packageName)
                    nowBypassed = true
                    cfg.copy(perAppProxyEnabled = true, perAppBypassMode = true, perAppPackages = cur)
                }
            }
            refreshDataUsageStats()
            showMessage(
                if (nowBypassed) "برنامه به لیست دور زدن VPN اضافه شد (برای اعمال، یک بار قطع و وصل کنید)"
                else "برنامه دوباره وارد تونل VPN شد (برای اعمال، یک بار قطع و وصل کنید)"
            )
        }
    }

    init {
        refreshMitmCaStatus()
        refreshDataUsageStats()
        viewModelScope.launch(Dispatchers.IO) {
            val ctx = getApplication<Application>()
            var lastWire = 0L
            var lastObfs = 0L
            var lastFallbackTotal = 0L
            while (isActive) {
                if (!isUiActive) {
                    delay(5_000L)
                    continue
                }
                if (telemetry.value.connectionState == TunnelConnectionState.CONNECTED) {
                    val snap = DataUsageMonitor.fetchWgUsage(10813)
                    if (snap != null && snap.running) {
                        _wgUsage.value = snap
                        val curWire = snap.totalWireBytes
                        val curObfs = snap.obfsOverheadBytes
                        val dWire = if (curWire >= lastWire) curWire - lastWire else curWire
                        val dObfs = if (curObfs >= lastObfs) curObfs - lastObfs else curObfs
                        lastWire = curWire
                        lastObfs = curObfs
                        if (dWire > 0L || dObfs > 0L) {
                            val (tTotal, tObfs) = DataUsageMonitor.addTodayDelta(ctx, dWire, dObfs)
                            _todayTunnelBytes.value = tTotal
                            _todayObfsBytes.value = tObfs
                        }
                    } else {
                        val t = telemetry.value
                        val curTotal = t.totalDownloadBytes + t.totalUploadBytes
                        val dTotal = if (curTotal >= lastFallbackTotal) curTotal - lastFallbackTotal else curTotal
                        lastFallbackTotal = curTotal
                        if (dTotal > 0L) {
                            val (tTotal, tObfs) = DataUsageMonitor.addTodayDelta(ctx, dTotal, 0L)
                            _todayTunnelBytes.value = tTotal
                            _todayObfsBytes.value = tObfs
                        }
                    }
                    delay(2_500L)
                } else {
                    if (_wgUsage.value.running) {
                        _wgUsage.value = WgUsageSnapshot()
                    }
                    lastWire = 0L
                    lastObfs = 0L
                    lastFallbackTotal = 0L
                    delay(5_000L)
                }
            }
        }
        viewModelScope.launch {
            combine(servers, settings) { list, cfg -> list to cfg }
                .collect { (list, cfg) ->
                    engine.updatePoolAndSettings(list, cfg)
                }
        }
        viewModelScope.launch(Dispatchers.IO) {
            repository.getAllServersOnce()
                .filter { it.endpointType == EndpointType.VLESS && it.name.startsWith("Azarakhsh-") }
                .forEach { repository.deleteServer(it.id) }
        }

    }

    fun refreshMitmCaStatus() {
        viewModelScope.launch(Dispatchers.IO) {
            _isMitmCaInstalled.value = runCatching { mitmCa.isCaInstalled() }.getOrDefault(false)
        }
    }

    fun createCaInstallIntent(): Intent = mitmCa.createInstallIntent()

    fun createCaInstallCandidates(): List<Intent> = mitmCa.createDirectCaInstallIntents()

    fun exportCaForManualInstall(onResult: (Boolean) -> Unit) {
        viewModelScope.launch(Dispatchers.IO) {
            val ok = mitmCa.exportCaToDownloads()
            kotlinx.coroutines.withContext(Dispatchers.Main) { onResult(ok) }
        }
    }

    fun clearBanner() {
        _banner.value = null
    }

    fun toggleLogsPause() {
        TunnelLogger.togglePause()
    }

    fun clearLogs() {
        TunnelLogger.clear()
        showMessage("لاگ‌ها پاک شدند")
    }

    fun showMessage(text: String, isError: Boolean = false) {
        _banner.value = UiBannerMessage(text, isError)
    }

    fun startVpnTunnel() {
        val activeServers = servers.value.filter { it.isParallelActive }
        if (activeServers.isEmpty()) {
            showMessage("ابتدا حداقل یک سرور (VLESS، ورکر کلودفلر یا اسکریپت گوگل) اضافه و فعال کنید.", isError = true)
            return
        }
        val ctx = getApplication<Application>()
        val intent = Intent(ctx, ScriptVpnService::class.java).apply {
            action = ScriptVpnService.ACTION_CONNECT
        }
        ContextCompat.startForegroundService(ctx, intent)
        startAdaptiveProbeLoop()
    }

    fun stopVpnTunnel() {
        keepAliveProbeJob?.cancel()
        keepAliveProbeJob = null
        val ctx = getApplication<Application>()
        val intent = Intent(ctx, ScriptVpnService::class.java).apply {
            action = ScriptVpnService.ACTION_DISCONNECT
        }
        val sent = runCatching {
            ctx.startService(intent)
            true
        }.getOrDefault(false)
        if (!sent) {
            // Service may already be stopped/killed or restricted from startService: reset UI & stop native cores directly.
            engine.cancelAllInFlight()
            engine.stopTelemetrySession()
            viewModelScope.launch(Dispatchers.IO) {
                runCatching { com.example.network.HevTunManager.stop() }
                runCatching { com.example.network.DnsttProcessManager.stop() }
                runCatching { com.example.network.VlessUdpRelay.closeAll() }
                runCatching { com.example.network.VlessProcessManager.stop() }
                runCatching { com.example.network.WgProcessManager.stop() }
                runCatching { com.example.network.AzarakhshProcessManager.stop() }
                runCatching { com.example.network.GoTunProcessManager.stop() }
            }
        }
    }

    private fun startAdaptiveProbeLoop() {
        keepAliveProbeJob?.cancel()
        keepAliveProbeJob = viewModelScope.launch(Dispatchers.IO) {
            delay(1500L)
            while (isActive && telemetry.value.connectionState == TunnelConnectionState.CONNECTED) {
                // WireGuard already has its own Go watchdog + service latency probe; skip redundant 12s 6-socket probing.
                if (com.example.network.WgProcessManager.isRunning()) {
                    delay(30_000L)
                    continue
                }
                val cfg = settings.value
                val activeNodes = servers.value.filter { it.isParallelActive }
                // Avoid hammering Google Apps Script deployments every 15s (each ping takes ~3s and steals
                // concurrency from Telegram/Gemini on single-node pools).
                val onlyGasActive = activeNodes.isNotEmpty() && activeNodes.all { it.endpointType == EndpointType.GAS_SCRIPT }
                if (onlyGasActive) {
                    delay(120_000L)
                    continue
                }
                if (activeNodes.isNotEmpty() && cfg.adaptiveKeepAlive) {
                    val candidate = engine.selectOrderedCandidates().firstOrNull()
                    if (candidate != null) {
                        val ping = if (
                            candidate.endpointType == EndpointType.VLESS &&
                            com.example.network.VlessProcessManager.isRunning()
                        ) {
                            val ms = com.example.network.VlessHunter.realDelayViaMain()
                            com.example.network.PingResult(candidate.id, ms > 0, ms, if (ms > 0) "real delay ${ms}ms" else "VLESS: پاسخ واقعی دریافت نشد")
                        } else {
                            engine.pingEndpoint(candidate, cfg)
                        }
                        repository.updateServerHealth(candidate.id, ping.latencyMs, ping.isHealthy)
                        if (!ping.isHealthy && activeNodes.size > 1) {
                            engine.setConnectionState(TunnelConnectionState.RECONNECTING)
                            val backup = activeNodes.firstOrNull { it.id != candidate.id }
                            if (backup != null) {
                                val backupPing = engine.pingEndpoint(backup, cfg)
                                repository.updateServerHealth(backup.id, backupPing.latencyMs, backupPing.isHealthy)
                            }
                            engine.setConnectionState(TunnelConnectionState.CONNECTED)
                        }
                    }
                }
                delay(12_000L)
            }
        }
    }

    fun runLiveSpeedAndDohProbe() {
        if (_isProbing.value) return
        viewModelScope.launch(Dispatchers.IO) {
            val active = servers.value.filter { it.isParallelActive }
            if (active.isEmpty()) {
                showMessage("سرور فعالی برای تست وجود ندارد.", isError = true)
                return@launch
            }
            _isProbing.value = true
            try {
                val dnsSample = byteArrayOf(
                    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x06, 'g'.code.toByte(), 'o'.code.toByte(), 'o'.code.toByte(), 'g'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
                    0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(), 0x00,
                    0x00, 0x01, 0x00, 0x01
                )
                val dnsAnswer = engine.resolveDohPacket(dnsSample)
                val gasNodes = active.filter { it.endpointType == EndpointType.GAS_SCRIPT }
                if (gasNodes.isNotEmpty()) {
                    val res = engine.relayHttpViaGasPool("https://www.gstatic.com/generate_204", "GET")
                    if (res.ok) {
                        showMessage("تست زنده موفق بود (DoH: ${if (dnsAnswer != null) "فعال" else "پشتیبان"})")
                    } else {
                        showMessage("پاسخ رله گوگل: ${res.error ?: res.statusCode}", isError = true)
                    }
                } else {
                    val cfg = settings.value
                    var healthy = 0
                    var bestMs = Int.MAX_VALUE
                    active.forEach { node ->
                        val ping = engine.pingEndpoint(node, cfg)
                        repository.updateServerHealth(node.id, ping.latencyMs, ping.isHealthy)
                        if (ping.isHealthy) {
                            healthy++
                            if (ping.latencyMs in 1 until bestMs) bestMs = ping.latencyMs
                        }
                    }
                    val msLabel = if (bestMs < Int.MAX_VALUE) "${bestMs}ms" else "—"
                    showMessage(
                        if (healthy > 0) "تست زنده موفق: $healthy/${active.size} سرور سالم ($msLabel) • DoH: ${if (dnsAnswer != null) "فعال" else "ناموفق"}"
                        else "سرورها پاسخ ندادند • DoH: ${if (dnsAnswer != null) "فعال" else "ناموفق"}",
                        isError = healthy == 0
                    )
                }
            } finally {
                _isProbing.value = false
            }
        }
    }

    fun updateProtocol(protocol: TunnelProtocol) {
        viewModelScope.launch {
            settingsRepo.updateSettings {
                when (protocol) {
                    TunnelProtocol.GAS_PARALLEL -> it.copy(protocol = protocol, cfWsSmartEnabled = false)
                    TunnelProtocol.DNSTT_TUNNEL, TunnelProtocol.PLAIN_DNS_ONLY ->
                        it.copy(protocol = protocol, cfWsSmartEnabled = false, tgHybridEnabled = false)
                    TunnelProtocol.CF_WEBSOCKET ->
                        it.copy(protocol = protocol, cfWsSmartEnabled = true, tgHybridEnabled = false)
                    TunnelProtocol.AZARAKHSH_NATIVE ->
                        it.copy(protocol = protocol, cfWsSmartEnabled = false, tgHybridEnabled = false)
                    TunnelProtocol.HYBRID_SMART, TunnelProtocol.SOCKS5_LOCAL ->
                        it.copy(protocol = protocol, cfWsSmartEnabled = if (it.tgHybridEnabled) false else true)
                }
            }
        }
    }

    fun updateLoadBalanceMode(mode: LoadBalanceMode) {
        viewModelScope.launch {
            settingsRepo.updateSettings { it.copy(loadBalanceMode = mode) }
        }
    }

    fun updateCompression(level: CompressionLevel) {
        viewModelScope.launch {
            settingsRepo.updateSettings { it.copy(compressionLevel = level) }
        }
    }

    fun toggleTlsFragmentation(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(tlsFragmentation = enabled) } }
    }

    fun toggleMitmHttp2(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(mitmHttp2Enabled = enabled) } }
    }

    fun toggleMtProtoHttpBridge(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(mtProtoHttpBridgeEnabled = enabled) } }
    }

    /** Cloudflare worker modes are mutually exclusive: smart (WebSocket) XOR TGX XOR none (Google relay only). */
    fun toggleTgHybrid(enabled: Boolean) {
        viewModelScope.launch {
            settingsRepo.updateSettings {
                if (enabled) {
                    val nextProto = if (it.protocol == TunnelProtocol.HYBRID_SMART || it.protocol == TunnelProtocol.SOCKS5_LOCAL) it.protocol else TunnelProtocol.HYBRID_SMART
                    it.copy(
                        protocol = nextProto,
                        tgHybridEnabled = true,
                        cfWsSmartEnabled = false
                    )
                } else {
                    it.copy(
                        tgHybridEnabled = false,
                        tgHybridAllTraffic = false,
                        cfWsSmartEnabled = false
                    )
                }
            }
        }
    }

    fun toggleWgPortRoam(enabled: Boolean) {
        viewModelScope.launch {
            settingsRepo.updateSettings { it.copy(wgPortRoamEnabled = enabled) }
        }
    }

    fun toggleCfWsSmart(enabled: Boolean) {
        viewModelScope.launch {
            settingsRepo.updateSettings {
                if (enabled) {
                    val nextProto = if (it.protocol == TunnelProtocol.CF_WEBSOCKET || it.protocol == TunnelProtocol.HYBRID_SMART || it.protocol == TunnelProtocol.SOCKS5_LOCAL) it.protocol else TunnelProtocol.HYBRID_SMART
                    it.copy(protocol = nextProto, cfWsSmartEnabled = true, tgHybridEnabled = false)
                } else {
                    it.copy(cfWsSmartEnabled = false)
                }
            }
        }
    }

    fun toggleTgHybridAllTraffic(enabled: Boolean) {
        viewModelScope.launch {
            settingsRepo.updateSettings {
                if (enabled) {
                    val nextProto = if (it.protocol == TunnelProtocol.HYBRID_SMART || it.protocol == TunnelProtocol.SOCKS5_LOCAL) it.protocol else TunnelProtocol.HYBRID_SMART
                    it.copy(
                        protocol = nextProto,
                        tgHybridEnabled = true,
                        tgHybridAllTraffic = true,
                        cfWsSmartEnabled = false
                    )
                } else {
                    it.copy(tgHybridAllTraffic = false)
                }
            }
        }
    }

    fun updateTgHybridWorkerUrl(url: String) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(tgHybridWorkerUrl = url.trim()) } }
    }

    fun updateTgHybridWorkerSecret(secret: String) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(tgHybridWorkerSecret = secret.trim()) } }
    }

    fun toggleLogDedup(enabled: Boolean) {
        com.example.core.logging.TunnelLogger.dedupEnabled = enabled
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(logDedupEnabled = enabled) } }
    }

    fun toggleThermalGuard(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(thermalGuardEnabled = enabled) } }
    }

    fun toggleCleanIpBinding(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(cleanIpBinding = enabled) } }
    }

    fun togglePayloadEncryption(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(payloadEncryption = enabled) } }
    }

    fun toggleRandomPadding(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(randomPadding = enabled) } }
    }

    fun toggleAdaptiveKeepAlive(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(adaptiveKeepAlive = enabled) } }
    }

    fun toggleXrayMux(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(xrayMuxEnabled = enabled) } }
    }

    fun toggleXrayFakeDns(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(xrayFakeDnsEnabled = enabled) } }
    }

    fun toggleXrayAutoSwitch(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(xrayAutoSwitchEnabled = enabled) } }
    }

    fun updateDohExtra(raw: String) {
        viewModelScope.launch {
            settingsRepo.updateSettings { it.copy(dohExtra = raw) }
            showMessage("لیست DNS رایگان ذخیره شد؛ برای اعمال، اتصال را قطع و وصل کنید")
        }
    }

    fun toggleDoh(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(dohEnabled = enabled) } }
    }

    fun setProxyIp(country: String, custom: String) {
        viewModelScope.launch {
            settingsRepo.updateSettings { it.copy(proxyIpCountry = country, proxyIpCustom = custom.trim()) }
            showMessage("ProxyIP ذخیره شد")
        }
    }

    fun toggleVpnMode(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(vpnModeEnabled = enabled) } }
    }

    fun toggleDarkTheme() {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(darkTheme = !it.darkTheme) } }
    }

    fun addOrUpdateServer(
        existingId: Long = 0L,
        name: String,
        url: String,
        secretKey: String,
        type: EndpointType,
        customSni: String,
        customCleanIp: String,
        weight: Int
    ) {
        if (name.isBlank() || url.isBlank()) {
            showMessage("نام و آدرس اسکریپت یا ورکر الزامی است.", isError = true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val isOnline = syncStatus.value.isOnline
            val entity = ServerEndpointEntity(
                id = existingId,
                name = name.trim(),
                url = url.trim(),
                secretKey = secretKey.trim().ifBlank { generatedSecret.value },
                type = type.name,
                customSniHost = customSni.trim(),
                customCleanIp = customCleanIp.trim(),
                isParallelActive = true,
                weight = weight.coerceIn(1, 10)
            )
            val cleanIpLabel = entity.customCleanIp.ifBlank { "auto" }
            TunnelLogger.i(LogCategory.SYSTEM, "SERVER-SAVE", "ذخیره سرور «${entity.name}» (${entity.endpointType.badge})", "URL=${entity.url}, CleanIP=$cleanIpLabel")
            if (type == EndpointType.CF_WORKER_WS && settings.value.protocol == TunnelProtocol.GAS_PARALLEL) {
                settingsRepo.updateSettings { it.copy(protocol = TunnelProtocol.HYBRID_SMART) }
            }
            val savedId = repository.addOrUpdateServer(entity, isOnline)
            if (isOnline) {
                val ping = runCatching { engine.pingEndpoint(entity.copy(id = savedId), settings.value) }.getOrElse { com.example.network.PingResult(savedId, false, -1, it.message ?: "خطای تست") }
                repository.updateServerHealth(savedId, ping.latencyMs, ping.isHealthy)
                showMessage(if (ping.isHealthy) "سرور ذخیره و متصل شد (${ping.latencyMs}ms)" else "سرور ذخیره شد: ${ping.message}", isError = !ping.isHealthy)
            } else {
                showMessage("حالت آفلاین: سرور ذخیره و در صف همگام‌سازی خودکار قرار گرفت")
            }
        }
    }

    fun exportAllBundle(): String {
        val s = servers.value
        val cfg = settings.value
        return ScriptTemplates.encodeBundleUri(s, cfg.activeCleanGoogleIp, cfg.activeCleanCfIp)
    }

    private var tgTestRunning = false

    /** Experiment: can GAS reach Telegram DCs over plain HTTP (MTProto-over-HTTP)? Results go to the log. */
    fun testTelegramHttp() {
        if (tgTestRunning) return
        tgTestRunning = true
        viewModelScope.launch(Dispatchers.IO) {
            val log = com.example.core.logging.TunnelLogger
            val cat = com.example.core.logging.LogCategory.GAS
            showMessage("تست تلگرام شروع شد؛ نتیجه در بخش لاگ")
            val probes = listOf(
                Triple("GET", "https://api.telegram.org/", "مرجع: دامنه تلگرام"),
                Triple("POST", "https://venus.web.telegram.org/apiw1", "DC2 POST /apiw1 (MTProto-over-HTTPS)"),
                Triple("POST", "https://pluto.web.telegram.org/apiw1", "DC1 POST /apiw1 (MTProto-over-HTTPS)"),
                Triple("GET", "http://149.154.167.51/", "DC2 GET /"),
                Triple("POST", "http://149.154.167.51/api", "DC2 POST /api (MTProto-over-HTTP)"),
                Triple("POST", "http://149.154.175.53/api", "DC1 POST /api"),
                Triple("POST", "http://149.154.167.91/api", "DC4 POST /api")
            )
            var okCount = 0
            for ((method, url, label) in probes) {
                val t0 = System.currentTimeMillis()
                try {
                    val body = if (method == "POST") ByteArray(40) else null
                    val hdrs = if (method == "POST") mapOf("Content-Type" to "application/octet-stream") else emptyMap()
                    val r = engine.relayHttpViaGasPool(url, method, hdrs, body)
                    val ms = System.currentTimeMillis() - t0
                    val head = r.bodyBytes.take(24).joinToString("") { "%02x".format(it) }
                    val msg = "TGTEST $label -> status=${r.statusCode} ok=${r.ok} bytes=${r.bodyBytes.size} ${ms}ms"
                    if (r.ok && r.statusCode in 100..599) { okCount++; log.i(cat, "TGTEST", msg, "hex=$head err=${r.error}") }
                    else log.w(cat, "TGTEST", msg, "err=${r.error}")
                } catch (e: Exception) {
                    log.w(cat, "TGTEST", "TGTEST $label -> exception ${e.javaClass.simpleName}", e.message)
                }
            }
            tgTestRunning = false
            showMessage("تست تلگرام تمام شد: $okCount از ${probes.size} پاسخ گرفت (جزئیات در لاگ، فیلتر TGTEST)")
        }
    }

    fun testDnsResolvers() {
        if (_isTestingDns.value) return
        viewModelScope.launch(Dispatchers.IO) {
            _isTestingDns.value = true
            _dnsTestResults.value = CleanIpScanner.testDnsResolvers()
            _isTestingDns.value = false
            val okCount = _dnsTestResults.value.count { it.ok }
            showMessage("تست DNS تکمیل شد: $okCount از ${_dnsTestResults.value.size} ریکرسور سالم است")
        }
    }

    fun importShareConfig(raw: String) {
        val trimmed = raw.trim()
        val bundle = ScriptTemplates.decodeBundleUri(trimmed)
        if (bundle != null) {
            viewModelScope.launch(Dispatchers.IO) {
                val isOnline = syncStatus.value.isOnline
                bundle.servers.forEach { ep -> repository.addOrUpdateServer(ep, isOnline) }
                if (bundle.cleanGoogleIp.isNotBlank() || bundle.cleanCfIp.isNotBlank()) {
                    settingsRepo.updateSettings { cfg ->
                        cfg.copy(
                            activeCleanGoogleIp = bundle.cleanGoogleIp.ifBlank { cfg.activeCleanGoogleIp },
                            activeCleanCfIp = bundle.cleanCfIp.ifBlank { cfg.activeCleanCfIp }
                        )
                    }
                }
                showMessage("پروفایل کامل (${bundle.servers.size} سرور) با موفقیت وارد شد")
            }
            return
        }

        // Extract all supported configs from arbitrary multi-line text / Telegram channel dumps
        val uriRegex = Regex("""(?i)(vless|azarakhsh|scriptvpn|dnstt|dns|trojan|vmess|ss)://[^\s<>"']+""")
        val matchedUris = uriRegex.findAll(trimmed).map { it.value.trim() }.toList()

        if (matchedUris.size > 1 || (matchedUris.size == 1 && trimmed.lines().size > 1)) {
            viewModelScope.launch(Dispatchers.IO) {
                val isOnline = syncStatus.value.isOnline
                val existingUrls = repository.getAllServersOnce().map { it.url.trim() }.toHashSet()
                var added = 0
                var skipped = 0
                for (uri in matchedUris) {
                    val lower = uri.lowercase()
                    if (lower.startsWith("trojan://") || lower.startsWith("vmess://") || lower.startsWith("ss://")) {
                        skipped++
                        continue
                    }
                    if (lower.startsWith("vless://")) {
                        val parsed = com.example.network.VlessConfigParser.parseLink(uri)
                        if (parsed == null || com.example.network.VlessConfigParser.unsupportedReason(parsed) != null) {
                            skipped++
                            continue
                        }
                    }
                    val decoded = ScriptTemplates.decodeShareUri(uri)
                    if (decoded == null) {
                        skipped++
                        continue
                    }
                    if (existingUrls.add(decoded.url.trim())) {
                        repository.addOrUpdateServer(decoded, isOnline)
                        added++
                    }
                }
                if (added > 0) {
                    val skipMsg = if (skipped > 0) " ($skipped کانفیگ پشتیبانی‌نشده رد شد)" else ""
                    showMessage("$added کانفیگ پشتیبانی‌شده اضافه شد$skipMsg")
                } else {
                    showMessage("هیچ کانفیگ پشتیبانی‌شده‌ای پیدا نشد ($skipped مورد پشتیبانی‌نشده رد شد)", isError = true)
                }
            }
            return
        }

        val decoded = ScriptTemplates.decodeShareUri(trimmed)
        if (decoded == null) {
            showMessage("فرمت کانفیگ پشتیبانی نمی‌شود یا معتبر نیست.", isError = true)
            return
        }
        if (decoded.endpointType == EndpointType.VLESS) {
            val parsed = com.example.network.VlessConfigParser.parseLink(decoded.url)
            val reason = parsed?.let { com.example.network.VlessConfigParser.unsupportedReason(it) }
            if (parsed == null || reason != null) {
                showMessage("این کانفیگ پشتیبانی نمی‌شود: ${reason ?: "فرمت نامعتبر"}", isError = true)
                return
            }
        }
        viewModelScope.launch(Dispatchers.IO) {
            val isOnline = syncStatus.value.isOnline
            val savedId = repository.addOrUpdateServer(decoded, isOnline)
            if (isOnline) {
                val ping = runCatching { engine.pingEndpoint(decoded.copy(id = savedId), settings.value) }.getOrElse { com.example.network.PingResult(savedId, false, -1, it.message ?: "خطای تست") }
                repository.updateServerHealth(savedId, ping.latencyMs, ping.isHealthy)
            }
            showMessage("سرور «${decoded.name}» با موفقیت وارد شد")
        }
    }

    fun toggleServerParallel(endpoint: ServerEndpointEntity) {
        viewModelScope.launch(Dispatchers.IO) {
            val enabling = !endpoint.isParallelActive
            repository.toggleServerParallelActive(endpoint)
            val isCfType = endpoint.endpointType == EndpointType.CF_WORKER_WS || endpoint.endpointType == EndpointType.HYBRID_BRIDGE
            if (enabling && (endpoint.endpointType == EndpointType.VLESS || endpoint.endpointType == EndpointType.WIREGUARD)) {
                settingsRepo.updateSettings { cfg ->
                    cfg.copy(cfWsSmartEnabled = false, tgHybridEnabled = false, tgHybridAllTraffic = false)
                }
            } else if (enabling && isCfType) {
                settingsRepo.updateSettings { cfg ->
                    val nextProto = if (cfg.protocol == TunnelProtocol.GAS_PARALLEL) TunnelProtocol.HYBRID_SMART else cfg.protocol
                    cfg.copy(protocol = nextProto)
                }
            } else if (!enabling && isCfType) {
                val stillHasCf = repository.getAllServersOnce().any {
                    it.isParallelActive && (it.endpointType == EndpointType.CF_WORKER_WS || it.endpointType == EndpointType.HYBRID_BRIDGE)
                }
                if (!stillHasCf) {
                    settingsRepo.updateSettings { cfg ->
                        val nextProto = if (cfg.protocol == TunnelProtocol.CF_WEBSOCKET) TunnelProtocol.HYBRID_SMART else cfg.protocol
                        cfg.copy(
                            protocol = nextProto,
                            cfWsSmartEnabled = false,
                            tgHybridEnabled = false,
                            tgHybridAllTraffic = false,
                            tgHybridWorkerUrl = "",
                            tgHybridWorkerSecret = ""
                        )
                    }
                }
            }
        }
    }

    fun deleteServer(id: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            repository.deleteServer(id)
            showMessage("سرور حذف شد")
        }
    }

    fun pingSingleServer(endpoint: ServerEndpointEntity) {
        viewModelScope.launch(Dispatchers.IO) {
            if (!syncStatus.value.isOnline) {
                showMessage("اتصال اینترنت برقرار نیست؛ تست به صف همگام‌سازی اضافه شد.", isError = true)
                return@launch
            }
            val ping = engine.pingEndpoint(endpoint, settings.value)
            repository.updateServerHealth(endpoint.id, ping.latencyMs, ping.isHealthy)
            showMessage("${endpoint.name}: ${ping.message}", isError = !ping.isHealthy)
        }
    }

    /**
     * v106: pings many servers in parallel (4 at a time; WireGuard probes are additionally capped
     * inside WgProcessManager). One dead server no longer holds up the whole list. Returns the healthy count.
     */
    private suspend fun pingMany(list: List<ServerEndpointEntity>, cfg: BypassSettings): Int {
        val gate = kotlinx.coroutines.sync.Semaphore(8)
        val healthy = java.util.concurrent.atomic.AtomicInteger(0)
        kotlinx.coroutines.coroutineScope {
            list.map { node ->
                async(Dispatchers.IO) {
                    gate.withPermit {
                        val ping = runCatching { engine.pingEndpoint(node, cfg) }
                            .getOrElse { com.example.network.PingResult(node.id, false, -1, it.message ?: "خطای تست") }
                        repository.updateServerHealth(node.id, ping.latencyMs, ping.isHealthy)
                        if (ping.isHealthy) healthy.incrementAndGet()
                    }
                }
            }.awaitAll()
        }
        return healthy.get()
    }

    fun testAllServers() {
        if (_isTestingPool.value) return
        val list = servers.value
        if (list.isEmpty()) {
            showMessage("هیچ سروری برای تست وجود ندارد.", isError = true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            _isTestingPool.value = true
            try {
                val cfg = settings.value
                val healthy = pingMany(list, cfg)
                showMessage("تست موازی تکمیل شد: $healthy از ${list.size} سرور در دسترس است")
            } finally {
                _isTestingPool.value = false
            }
        }
    }

    /** Tests only the servers of one type (e.g. WireGuard) one by one; the list then re-sorts by ping. */
    fun testServersOfType(type: EndpointType) {
        if (_isTestingPool.value) return
        val list = servers.value.filter { it.endpointType == type }
        if (list.isEmpty()) {
            showMessage("هیچ کانفیگ ${type.labelFa} برای تست وجود ندارد", isError = true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            _isTestingPool.value = true
            try {
                val cfg = settings.value
                val healthy = pingMany(list, cfg)
                showMessage("تست ${type.labelFa} تمام شد: $healthy از ${list.size} سالم؛ بر اساس پینگ مرتب شد")
            } finally {
                _isTestingPool.value = false
            }
        }
    }

    fun startCleanIpScan(provider: IpProvider, customPrefix: String = "", sampleCount: Int = 240) {
        scanJob?.cancel()
        val safeCount = sampleCount.coerceIn(10, 5000)
        scanJob = viewModelScope.launch(Dispatchers.IO) {
            val activeWorkerHost = if (provider == IpProvider.CLOUDFLARE) {
                servers.value.firstOrNull { it.endpointType == EndpointType.CF_WORKER_WS && it.isParallelActive }
                    ?.url?.let { runCatching { java.net.URI(it).host }.getOrNull() }.orEmpty()
            } else ""
            val results = CleanIpScanner.scanCleanIps(
                provider = provider,
                customPrefix = customPrefix,
                sampleCount = safeCount,
                // IPs that were good last time are re-tested first (the in-memory list is lost on restart)
                seedIps = cleanIps.value.filter { it.providerEnum == provider }.map { it.ip },
                workerHost = activeWorkerHost
            ) { progress ->
                _scanProgress.value = progress
            }
            if (results.isNotEmpty()) {
                val top = results.first()
                val marked = results.mapIndexed { idx, item -> item.copy(isSelected = idx == 0) }
                repository.saveCleanIps(provider, marked)
                applyCleanIp(top.ip, provider)
                showMessage("${results.size} آی‌پی تمیز یافت شد • سریع‌ترین: ${top.ip} (${top.latencyMs}ms)")
            } else {
                showMessage("آی‌پی تمیز در این رنج یافت نشد. رنج دستی یا فیلترشکن پایه را بررسی کنید.", isError = true)
            }
        }
    }

    fun stopCleanIpScan() {
        scanJob?.cancel()
        _scanProgress.value = _scanProgress.value.copy(isScanning = false)
    }

    fun applyCleanIp(ip: String, provider: IpProvider) {
        viewModelScope.launch(Dispatchers.IO) {
            TunnelLogger.i(LogCategory.TLS_IP, "CLEAN-IP", "اعمال آی‌پی تمیز $ip برای ${provider.titleFa}")
            engine.applyActiveCleanIp(provider, ip)
            repository.selectCleanIp(ip, provider)
            settingsRepo.updateSettings { cfg ->
                when (provider) {
                    IpProvider.GOOGLE -> cfg.copy(activeCleanGoogleIp = ip, cleanIpBinding = true)
                    IpProvider.CLOUDFLARE -> cfg.copy(activeCleanCfIp = ip, cleanIpBinding = true)
                }
            }
            showMessage("آی‌پی تمیز $ip روی تونل اعمال شد")
        }
    }

    fun regenerateSecretKey() {
        viewModelScope.launch {
            settingsRepo.saveGeneratedSecret(TunnelCrypto.generateStrongSecret())
            showMessage("کلید امنیتی جدید ۲۵۶ بیتی تولید شد")
        }
    }

    fun triggerManualSync() {
        syncManager.triggerSync("همگام‌سازی دستی")
    }

    fun deployAntiDpiXrayWorker(apiToken: String, scriptName: String, customDomain: String = "") {
        if (_cfDeployState.value.isDeploying) return
        val secret = generatedSecret.value
        val uuid = com.example.network.VlessConfigParser.deriveUuidFromSecret(secret)
        val trojanPass = secret.ifBlank { uuid }.take(24)
        val adminPass = "admin1234"
        val wsPath = "/assets/v2/stream"

        viewModelScope.launch(Dispatchers.IO) {
            _cfDeployState.value = CfDeployUiState(isDeploying = true, statusText = "شروع دیپلوی ورکر ضد DPI (Trojan/VLESS + لاگ زنده)...")
            val res = com.example.network.CloudflareAutoDeployer.deployAntiDpiWorker(
                engine = engine,
                apiToken = apiToken,
                rawScriptName = scriptName,
                uuid = uuid,
                trojanPass = trojanPass,
                adminPass = adminPass,
                wsPath = wsPath,
                customDomain = customDomain,
                onProgress = { step ->
                    _cfDeployState.value = CfDeployUiState(isDeploying = true, statusText = step)
                }
            )
            if (res.ok) {
                settingsRepo.saveCfApiToken(
                    token = apiToken,
                    label = res.scriptName,
                    accountId = res.accountId,
                    subdomain = res.subdomain
                )
                val workerHost = res.workerUrl.removePrefix("https://").removePrefix("http://").substringBefore("/")
                val cleanIp = cleanIps.value.firstOrNull { it.provider == IpProvider.CLOUDFLARE.name }?.ip ?: workerHost
                val pathEnc = java.net.URLEncoder.encode(wsPath, "UTF-8")
                val passEnc = java.net.URLEncoder.encode(trojanPass, "UTF-8")

                val generatedLinks = listOf(
                    "${res.scriptName}-Trojan-WS" to "trojan://$passEnc@$cleanIp:443?security=tls&sni=$workerHost&alpn=http%2F1.1&fp=chrome&type=ws&host=$workerHost&path=$pathEnc#${res.scriptName}-Trojan-WS",
                    "${res.scriptName}-VLESS-WS" to "vless://$uuid@$cleanIp:443?encryption=none&security=tls&sni=$workerHost&alpn=http%2F1.1&fp=chrome&type=ws&host=$workerHost&path=$pathEnc#${res.scriptName}-VLESS-WS",
                    "${res.scriptName}-Trojan-XHTTP" to "trojan://$passEnc@$cleanIp:443?security=tls&sni=$workerHost&alpn=h2&fp=chrome&type=xhttp&host=$workerHost&path=$pathEnc&mode=stream-one#${res.scriptName}-Trojan-XHTTP",
                    "${res.scriptName}-VLESS-XHTTP" to "vless://$uuid@$cleanIp:443?encryption=none&security=tls&sni=$workerHost&alpn=h2&fp=chrome&type=xhttp&host=$workerHost&path=$pathEnc&mode=stream-one#${res.scriptName}-VLESS-XHTTP"
                )
                generatedLinks.forEachIndexed { idx, (label, rawUrl) ->
                    val entity = ServerEndpointEntity(
                        name = label,
                        url = rawUrl,
                        secretKey = "",
                        type = EndpointType.VLESS.name,
                        customSniHost = workerHost,
                        customCleanIp = cleanIp,
                        weight = 1,
                        isParallelActive = idx == 0
                    )
                    repository.addOrUpdateServer(entity, isOnline = false)
                }
                TunnelLogger.i(
                    LogCategory.CF_WS, "CF-ANTIDPI",
                    "ورکر ضد DPI دیپلوی شد: ${res.workerUrl}/admin (رمز: $adminPass)",
                    "لینک اشتراک: ${res.workerUrl}/sub?token=$uuid"
                )
                _cfDeployState.value = CfDeployUiState(
                    isDeploying = false,
                    statusText = "${res.message} • ۴ کانفیگ Trojan/VLESS اضافه شد (پنل: ${res.workerUrl}/admin)",
                    deployedUrl = res.workerUrl,
                    isError = false
                )
                showMessage("ورکر ضد DPI و ۴ کانفیگ Trojan/VLESS با موفقیت اضافه شدند")
            } else {
                _cfDeployState.value = CfDeployUiState(
                    isDeploying = false,
                    statusText = res.message,
                    isError = true
                )
                showMessage(res.message, isError = true)
            }
        }
    }

    fun deployCloudflareWorker(apiToken: String, scriptName: String, isTgx: Boolean = true) {
        if (_cfDeployState.value.isDeploying) return
        val secret = generatedSecret.value
        viewModelScope.launch(Dispatchers.IO) {
            _cfDeployState.value = CfDeployUiState(isDeploying = true, statusText = "شروع ساخت خودکار ورکر یکپارچه کلودفلر (Durable Object)...")
            val res = com.example.network.CloudflareAutoDeployer.deployWorker(
                engine = engine,
                apiToken = apiToken,
                rawScriptName = scriptName,
                secretKey = secret,
                isTgx = true,
                onProgress = { step ->
                    _cfDeployState.value = CfDeployUiState(isDeploying = true, statusText = step)
                }
            )
            if (res.ok) {
                settingsRepo.saveCfApiToken(
                    token = apiToken,
                    label = res.scriptName,
                    accountId = res.accountId,
                    subdomain = res.subdomain
                )
                val targetType = if (isTgx) EndpointType.HYBRID_BRIDGE else EndpointType.CF_WORKER_WS
                val entity = ServerEndpointEntity(
                    name = res.scriptName,
                    url = res.workerUrl,
                    secretKey = secret,
                    type = targetType.name,
                    isParallelActive = true,
                    isHealthy = true,
                    lastLatencyMs = 0
                )
                val savedId = repository.addOrUpdateServer(entity, isOnline = true)
                repository.updateServerHealth(savedId, 1, true)
                settingsRepo.updateSettings { cfg ->
                    val nextProto = if (cfg.protocol == TunnelProtocol.GAS_PARALLEL) TunnelProtocol.HYBRID_SMART else cfg.protocol
                    cfg.copy(
                        protocol = nextProto,
                        tgHybridWorkerUrl = "",
                        tgHybridWorkerSecret = "",
                        tgHybridEnabled = true,
                        cfWsSmartEnabled = false
                    )
                }
                val modeBadge = if (res.tgxMode == "durable-object") "Durable Object فعال" else (res.tgxMode.ifBlank { "Memory" })
                _cfDeployState.value = CfDeployUiState(
                    isDeploying = false,
                    statusText = "${res.message}${if (res.viaGas) " (از طریق رله گوگل)" else ""} • $modeBadge • همراه اسکریپت‌های گوگل فعال شد",
                    deployedUrl = res.workerUrl,
                    isError = false
                )
                showMessage("ورکر یکپارچه (${res.scriptName}) با $modeBadge آماده و فعال شد")
            } else {
                _cfDeployState.value = CfDeployUiState(
                    isDeploying = false,
                    statusText = res.message,
                    isError = true
                )
                showMessage(res.message, isError = true)
            }
        }
    }

    fun clearReports() {
        viewModelScope.launch(Dispatchers.IO) {
            repository.clearReports()
            showMessage("تاریخچه گزارش‌ها پاک شد")
        }
    }

    fun generate20VlessFromWorker(quiet: Boolean = false) {
        viewModelScope.launch(Dispatchers.IO) {
            val all = repository.getAllServersOnce()
            val worker = all.firstOrNull { it.endpointType == EndpointType.CF_WORKER_WS && it.isParallelActive }
                ?: all.firstOrNull { it.endpointType == EndpointType.CF_WORKER_WS }
            if (worker == null) {
                if (!quiet) showMessage("ابتدا یک ورکر کلودفلر اضافه یا دیپلوی کنید", isError = true)
                return@launch
            }
            val scannedCf = cleanIps.value
                .filter { it.provider == IpProvider.CLOUDFLARE.name }
                .map { it.ip }
            val links = com.example.network.CloudflareVlessPresets.generate20Configs(
                workerHostOrUrl = worker.url,
                secretOrUuid = worker.secretKey.ifBlank { generatedSecret.value },
                customCleanIps = scannedCf
            )
            val alreadyActiveVless = all.any { it.endpointType == EndpointType.VLESS && it.isParallelActive }
            links.forEachIndexed { idx, raw ->
                val parsed = com.example.network.VlessConfigParser.parseLink(raw) ?: return@forEachIndexed
                val entity = ServerEndpointEntity(
                    name = parsed.name.ifBlank { "Azarakhsh-${idx + 1}" },
                    url = raw,
                    secretKey = "",
                    type = EndpointType.VLESS.name,
                    customSniHost = parsed.p("sni"),
                    customCleanIp = parsed.host,
                    weight = 1,
                    isParallelActive = !alreadyActiveVless && idx == 0
                )
                repository.addOrUpdateServer(entity, isOnline = false)
            }
            if (!quiet) {
                showMessage("۶۰ کانفیگ متنوع VLESS (TLS و بدون TLS روی انواع پورت‌ها و پروتکل‌ها) با آی‌پی تمیز اضافه شد")
            }
        }
    }

    fun testAllVlessRealDelay() {
        if (_isTestingPool.value) return
        viewModelScope.launch(Dispatchers.IO) {
            _isTestingPool.value = true
            try {
                val vlessList = repository.getAllServersOnce()
                    .filter { it.endpointType == EndpointType.VLESS }
                if (vlessList.isEmpty()) {
                    showMessage("هیچ کانفیگ VLESS برای تست وجود ندارد", isError = true)
                    return@launch
                }
                showMessage("در حال تست Real Delay برای ${vlessList.size} کانفیگ VLESS...")
                val okCount = java.util.concurrent.atomic.AtomicInteger(0)
                val failCount = java.util.concurrent.atomic.AtomicInteger(0)
                val items = vlessList.map { it.id to (it.url to it.customCleanIp.trim()) }
                val cfg = settings.value
                com.example.network.VlessHunter.realDelayBatch(
                    items = items,
                    enableFragment = cfg.tlsFragmentation,
                    fragmentPackets = cfg.fragmentPackets,
                    fragmentLength = cfg.fragmentLength,
                    fragmentInterval = cfg.fragmentInterval,
                    fragmentMaxSplit = cfg.fragmentMaxSplit
                ) { id, ms ->
                    if (ms > 0) {
                        okCount.incrementAndGet()
                        repository.updateServerHealth(id, ms, true)
                    } else {
                        failCount.incrementAndGet()
                        repository.updateServerHealth(id, -1, false)
                    }
                }
                showMessage("تست Real Delay تمام شد: ${okCount.get()} سالم، ${failCount.get()} ناموفق (-1)")
            } finally {
                _isTestingPool.value = false
            }
        }
    }

    fun generate26CustomCfConfigs() {
        viewModelScope.launch(Dispatchers.IO) {
            val all = repository.getAllServersOnce()
            val worker = all.firstOrNull { it.endpointType == EndpointType.CF_WORKER_WS && it.isParallelActive }
                ?: all.firstOrNull { it.endpointType == EndpointType.CF_WORKER_WS }
            if (worker == null) {
                showMessage("ابتدا یک ورکر کلودفلر اضافه یا دیپلوی کنید", isError = true)
                return@launch
            }
            val scannedCf = cleanIps.value
                .filter { it.provider == IpProvider.CLOUDFLARE.name }
                .map { it.ip }
            val configs = com.example.network.CloudflareAutoDeployer.generate26CustomConfigs(
                workerUrl = worker.url,
                secretKey = worker.secretKey.ifBlank { generatedSecret.value },
                customCleanIps = scannedCf
            )
            // drop the configs of an earlier generation (old weak TLS/NoTLS set or a previous run of this one)
            // so repeated taps do not pile up duplicates; hand-made servers never match "CF-<n>-(TLS|NoTLS)-..."
            val generatedName = Regex("^CF-\\d+-(NoTLS|TLS)-.+")
            all.filter { it.endpointType == EndpointType.CF_WORKER_WS && generatedName.matches(it.name) }
                .forEach { old -> repository.deleteServer(old.id) }
            configs.forEach { entity ->
                repository.addOrUpdateServer(entity, isOnline = false)
            }
            showMessage("۲۶ کانفیگ ضد-DPI کلودفلر (همه TLS؛ تکه‌تکه‌سازی ClientHello، شکستن رکورد TLS، SNI جایگزین و حالت خودکار روی ۶ پورت و ۲۶ آی‌پی تمیز) اضافه شد")
        }
    }

    init {
        viewModelScope.launch(Dispatchers.IO) {
            delay(4_000L)
            val initCfg = settings.value
            if (initCfg.subAutoUpdateEnabled && initCfg.subUpdateOnStart) {
                updateDueSubscriptions(forceAll = true)
            }
            while (isActive) {
                delay(15 * 60_000L)
                val cfg = settings.value
                if (cfg.subAutoUpdateEnabled) {
                    updateDueSubscriptions(forceAll = false)
                }
            }
        }
    }

    fun setSubscriptionAutoUpdate(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(subAutoUpdateEnabled = enabled) } }
    }

    fun updateFragmentConfig(packets: String, length: String, interval: String, maxSplit: String) {
        viewModelScope.launch {
            settingsRepo.updateSettings {
                it.copy(
                    fragmentPackets = packets.trim().ifBlank { "auto" },
                    fragmentLength = length.trim().ifBlank { "50-100" },
                    fragmentInterval = interval.trim().ifBlank { "10-20" },
                    fragmentMaxSplit = maxSplit.trim().ifBlank { "10" }
                )
            }
            showMessage("تنظیمات فرگمنت ذخیره شد")
        }
    }

    fun updateMuxConfig(concurrency: Int, xudpConcurrency: Int, proxyUdp443: String) {
        viewModelScope.launch {
            settingsRepo.updateSettings {
                it.copy(
                    xrayMuxConcurrency = concurrency.coerceIn(1, 64),
                    xrayMuxXudpConcurrency = xudpConcurrency.coerceIn(1, 64),
                    xrayMuxProxyUdp443 = proxyUdp443.ifBlank { "reject" }
                )
            }
            showMessage("تنظیمات Mux / XUDP ذخیره شد")
        }
    }

    fun updateDnsttConfig(
        adaptiveMobile: Boolean,
        preScan: Boolean,
        encMethod: Int,
        compressType: Int,
        maxResolvers: Int,
        customResolvers: String
    ) {
        viewModelScope.launch {
            settingsRepo.updateSettings {
                it.copy(
                    dnsttAdaptiveMobile = adaptiveMobile,
                    dnsttPreScanEnabled = preScan,
                    dnsttEncryptionMethod = encMethod.coerceIn(0, 5),
                    dnsttCompressionType = compressType.coerceIn(0, 3),
                    dnsttMaxActiveResolvers = maxResolvers.coerceIn(1, 20),
                    dnsttCustomResolvers = customResolvers.trim()
                )
            }
            showMessage("تنظیمات تونل DNS (DNSTT) ذخیره شد")
        }
    }

    fun togglePerAppProxy(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(perAppProxyEnabled = enabled) } }
    }

    fun setPerAppBypassMode(bypassSelected: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(perAppBypassMode = bypassSelected) } }
    }

    fun togglePerAppPackage(packageName: String) {
        viewModelScope.launch {
            settingsRepo.updateSettings { cfg ->
                val next = cfg.perAppPackages.toMutableSet()
                if (!next.add(packageName)) next.remove(packageName)
                cfg.copy(perAppPackages = next)
            }
        }
    }

    fun clearPerAppPackages() {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(perAppPackages = emptySet()) } }
    }

    fun deleteInvalidVlessServers() {
        viewModelScope.launch(Dispatchers.IO) {
            val invalid = repository.getAllServersOnce()
                .filter { it.endpointType == EndpointType.VLESS && it.lastLatencyMs < 0 }
            if (invalid.isEmpty()) {
                showMessage("کانفیگ خراب (ناموفق) در دسته VLESS وجود ندارد")
                return@launch
            }
            invalid.forEach { repository.deleteServer(it.id) }
            showMessage("${invalid.size} کانفیگ خراب از دسته VLESS حذف شد")
        }
    }

    fun testAndCleanVlessServers() {
        if (_isTestingPool.value) return
        viewModelScope.launch(Dispatchers.IO) {
            _isTestingPool.value = true
            try {
                val vlessList = repository.getAllServersOnce()
                    .filter { it.endpointType == EndpointType.VLESS }
                if (vlessList.isEmpty()) {
                    showMessage("هیچ کانفیگ VLESS برای تست وجود ندارد", isError = true)
                    return@launch
                }
                showMessage("در حال تست Real Delay و پاکسازی ${vlessList.size} کانفیگ...")
                val cfg = settings.value
                val okCount = java.util.concurrent.atomic.AtomicInteger(0)
                val removedCount = java.util.concurrent.atomic.AtomicInteger(0)
                val items = vlessList.map { it.id to (it.url to it.customCleanIp.trim()) }
                com.example.network.VlessHunter.realDelayBatch(
                    items = items,
                    enableFragment = cfg.tlsFragmentation,
                    fragmentPackets = cfg.fragmentPackets,
                    fragmentLength = cfg.fragmentLength,
                    fragmentInterval = cfg.fragmentInterval,
                    fragmentMaxSplit = cfg.fragmentMaxSplit
                ) { id, ms ->
                    if (ms > 0) {
                        okCount.incrementAndGet()
                        repository.updateServerHealth(id, ms, true)
                    } else {
                        removedCount.incrementAndGet()
                        repository.deleteServer(id)
                    }
                }
                showMessage("پاکسازی انجام شد: ${okCount.get()} سالم ماند، ${removedCount.get()} خراب حذف شد")
            } finally {
                _isTestingPool.value = false
            }
        }
    }

    fun setSubscriptionIntervalHours(hours: Int) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(subUpdateIntervalHours = hours.coerceIn(1, 168)) } }
    }

    fun setSubscriptionUpdateOnStart(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateSettings { it.copy(subUpdateOnStart = enabled) } }
    }

    fun addSubscription(name: String, url: String, autoUpdate: Boolean = true) {
        viewModelScope.launch(Dispatchers.IO) {
            val cleanUrl = url.trim()
            if (cleanUrl.isBlank()) {
                showMessage("لینک ساب‌اسکریپشن نمی‌تواند خالی باشد", isError = true)
                return@launch
            }
            val subId = repository.addOrUpdateSubscription(
                SubscriptionEntity(
                    name = name.trim().ifBlank { "ساب‌اسکریپشن" },
                    url = cleanUrl,
                    autoUpdateEnabled = autoUpdate
                )
            )
            refreshSubscriptionInternal(subId, silent = false)
        }
    }

    fun editSubscription(sub: SubscriptionEntity) {
        viewModelScope.launch(Dispatchers.IO) {
            val old = repository.getSubscriptionById(sub.id)
            repository.addOrUpdateSubscription(sub)
            if (old == null || old.url != sub.url) {
                refreshSubscriptionInternal(sub.id, silent = false)
            } else {
                showMessage("ساب‌اسکریپشن «${sub.name}» ذخیره شد")
            }
        }
    }

    fun deleteSubscription(subId: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            val sub = repository.getSubscriptionById(subId)
            repository.deleteSubscription(subId)
            showMessage("ساب‌اسکریپشن «${sub?.name ?: ""}» و کانفیگ‌هایش حذف شد")
        }
    }

    fun updateSubscription(subId: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            if (subId == 0L) {
                val all = repository.getAllSubscriptionsOnce()
                if (all.isEmpty()) {
                    showMessage("ساب‌اسکریپشنی برای آپدیت وجود ندارد")
                    return@launch
                }
                _updatingSubscriptionId.value = 0L
                var updatedCount = 0
                try {
                    for (sub in all) {
                        if (refreshSubscriptionInternal(sub.id, silent = true)) updatedCount++
                    }
                    showMessage("آپدیت ساب‌اسکریپشن‌ها انجام شد ($updatedCount مورد موفق)")
                } finally {
                    _updatingSubscriptionId.value = null
                }
            } else {
                refreshSubscriptionInternal(subId, silent = false)
            }
        }
    }

    fun testSubscriptionServers(subId: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            if (_isTestingPool.value) return@launch
            val list = repository.getAllServersOnce().filter { it.subscriptionId == subId }
            if (list.isEmpty()) {
                showMessage("کانفیگی در این ساب‌اسکریپشن نیست")
                return@launch
            }
            _isTestingPool.value = true
            try {
                val cfg = settings.value
                val vlessNodes = list.filter { it.endpointType == EndpointType.VLESS }
                val otherNodes = list.filter { it.endpointType != EndpointType.VLESS }
                val okCount = java.util.concurrent.atomic.AtomicInteger(0)
                if (vlessNodes.isNotEmpty()) {
                    val items = vlessNodes.map { it.id to (it.url to it.customCleanIp.trim()) }
                    com.example.network.VlessHunter.realDelayBatch(
                        items = items,
                        enableFragment = cfg.tlsFragmentation,
                        fragmentPackets = cfg.fragmentPackets,
                        fragmentLength = cfg.fragmentLength,
                        fragmentInterval = cfg.fragmentInterval,
                        fragmentMaxSplit = cfg.fragmentMaxSplit
                    ) { id, ms ->
                        if (ms > 0) {
                            okCount.incrementAndGet()
                            repository.updateServerHealth(id, ms, true)
                        } else {
                            repository.updateServerHealth(id, -1, false)
                        }
                    }
                }
                if (otherNodes.isNotEmpty()) {
                    okCount.addAndGet(pingMany(otherNodes, cfg))
                }
                showMessage("تست ساب‌اسکریپشن تمام شد: ${okCount.get()} از ${list.size} سالم")
            } finally {
                _isTestingPool.value = false
            }
        }
    }

    private suspend fun updateDueSubscriptions(forceAll: Boolean) {
        val cfg = settings.value
        val intervalMs = cfg.subUpdateIntervalHours.coerceIn(1, 168) * 3_600_000L
        val now = System.currentTimeMillis()
        val due = repository.getAllSubscriptionsOnce().filter { sub ->
            sub.autoUpdateEnabled && (forceAll || (now - sub.lastUpdatedMs >= intervalMs))
        }
        for (sub in due) {
            refreshSubscriptionInternal(sub.id, silent = true)
        }
    }

    private suspend fun refreshSubscriptionInternal(subId: Long, silent: Boolean): Boolean {
        val sub = repository.getSubscriptionById(subId) ?: return false
        if (_updatingSubscriptionId.value == null) _updatingSubscriptionId.value = subId
        return try {
            val res = com.example.network.SubscriptionManager.fetchAndParse(sub.url, subId)
            val now = System.currentTimeMillis()
            if (res.error != null) {
                repository.addOrUpdateSubscription(sub.copy(lastError = res.error))
                if (!silent) showMessage("خطا در آپدیت «${sub.name}»: ${res.error}", isError = true)
                false
            } else {
                repository.replaceSubscriptionServers(subId, res.servers)
                val finalName = if (sub.name == "ساب‌اسکریپشن" && res.suggestedTitle.isNotBlank()) {
                    res.suggestedTitle
                } else sub.name
                repository.addOrUpdateSubscription(
                    sub.copy(
                        name = finalName,
                        lastUpdatedMs = now,
                        serverCount = res.servers.size,
                        uploadBytes = res.userInfo.uploadBytes,
                        downloadBytes = res.userInfo.downloadBytes,
                        totalBytes = res.userInfo.totalBytes,
                        expireEpochSec = res.userInfo.expireEpochSec,
                        lastError = ""
                    )
                )
                if (!silent) showMessage("ساب‌اسکریپشن «$finalName» آپدیت شد (${res.servers.size} کانفیگ)")
                true
            }
        } finally {
            if (_updatingSubscriptionId.value == subId) _updatingSubscriptionId.value = null
        }
    }

}
