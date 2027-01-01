package com.example

import android.Manifest
import com.example.core.AppController
import androidx.compose.runtime.DisposableEffect
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import kotlinx.coroutines.launch
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.viewmodel.compose.viewModel
import com.example.data.model.TunnelConnectionState
import com.example.ui.components.AppIcons
import com.example.ui.components.AzBarItem
import com.example.ui.components.AzarakhshLogo
import com.example.ui.components.AzarakhshBottomBar
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.ReportsScreen
import com.example.ui.screens.ScriptsGuideScreen
import com.example.ui.screens.ServersScreen
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import com.example.ui.theme.IosMotion
import com.example.ui.theme.ScriptTunnelTheme
import com.example.ui.viewmodel.MainViewModel

private enum class AppTab(
    val route: String,
    val label: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
) {
    CONNECT("dashboard", "اتصال", AppIcons.ShieldFilled, AppIcons.ShieldOutlined),
    SERVERS("servers", "سرورها", AppIcons.Hub, AppIcons.Hub),
    GUIDE("settings", "تنظیمات", AppIcons.Tune, AppIcons.Tune)
}

class MainActivity : ComponentActivity() {
    private val incomingConfig = mutableStateOf<String?>(null)
    private var lonaRestoredOnce = false

    override fun onCreate(savedInstanceState: Bundle?) {
        val initialDark = com.example.data.preferences.SettingsRepository.readDarkThemeCached(this)
        window.setBackgroundDrawable(ColorDrawable(if (initialDark) 0xFF13151A.toInt() else 0xFFEDEAE2.toInt()))
        super.onCreate(savedInstanceState)
        runCatching {
            val style = if (initialDark) {
                SystemBarStyle.dark(Color.TRANSPARENT)
            } else {
                SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT)
            }
            enableEdgeToEdge(statusBarStyle = style, navigationBarStyle = style)
        }
        if (savedInstanceState == null) runCatching { handleIncoming(intent) }
        setContent {
            ScriptTunnelApp(
                incomingConfig = incomingConfig.value,
                onIncomingConsumed = { incomingConfig.value = null }
            )
        }
    }

    override fun onResume() {
        super.onResume()
        // pull Lona's memory back once per process using lifecycle-aware scope
        if (!lonaRestoredOnce) {
            lonaRestoredOnce = true
            lifecycleScope.launch(kotlinx.coroutines.Dispatchers.IO) {
                runCatching { com.example.core.AppContainer.get(this@MainActivity).lonaAiEngine.restoreFromPhoneIfFresh() }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncoming(intent)
    }

    /** azarakhsh:// links (VIEW) or shared text (SEND) -> auto import */
    private fun handleIncoming(intent: Intent?) {
        if (intent == null) return
        val raw = when (intent.action) {
            Intent.ACTION_VIEW -> intent.dataString
            Intent.ACTION_SEND -> intent.getStringExtra(Intent.EXTRA_TEXT)
            else -> null
        }?.trim()
        if (!raw.isNullOrEmpty()) incomingConfig.value = raw
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScriptTunnelApp(
    vm: MainViewModel = viewModel(),
    incomingConfig: String? = null,
    onIncomingConsumed: () -> Unit = {}
) {
    val context = LocalContext.current
    val settings by vm.settings.collectAsStateWithLifecycle()
    val banner by vm.banner.collectAsStateWithLifecycle()

    var currentTab by rememberSaveable { mutableStateOf(AppTab.CONNECT) }
    var showReportsInGuide by rememberSaveable { mutableStateOf(false) }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(incomingConfig) {
        val raw = incomingConfig
        if (!raw.isNullOrBlank()) {
            vm.importShareConfig(raw)
            currentTab = AppTab.SERVERS
            onIncomingConsumed()
        }
    }

    val caInstallLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) {
        vm.refreshMitmCaStatus()
    }

    val lifecycleOwner = androidx.lifecycle.compose.LocalLifecycleOwner.current
    androidx.compose.runtime.DisposableEffect(lifecycleOwner) {
        val observer = androidx.lifecycle.LifecycleEventObserver { _, event ->
            when (event) {
                androidx.lifecycle.Lifecycle.Event.ON_START -> vm.isUiActive = true
                androidx.lifecycle.Lifecycle.Event.ON_STOP -> vm.isUiActive = false
                androidx.lifecycle.Lifecycle.Event.ON_RESUME -> {
                    vm.isUiActive = true
                    com.example.core.mitm.MitmCa.cancelCaGuideNotification(context)
                    vm.refreshMitmCaStatus()
                    vm.refreshDataUsageStats()
                }
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    // VPN system consent launcher
    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            vm.startVpnTunnel()
        } else {
            vm.showMessage("مجوز VPN توسط سیستم تایید نشد.", isError = true)
        }
    }

    // Notification runtime permission launcher (Android 13+)
    val notifPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { _ ->
        val prepareIntent = if (settings.vpnModeEnabled) VpnService.prepare(context) else null
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            vm.startVpnTunnel()
        }
    }

    fun maybePromptBatteryOptimization() {
        val prefs = context.getSharedPreferences("vpn_bg_prefs", android.content.Context.MODE_PRIVATE)
        val pm = context.getSystemService(PowerManager::class.java)
        if (pm != null && !pm.isIgnoringBatteryOptimizations(context.packageName) && !prefs.getBoolean("battery_prompt_shown", false)) {
            prefs.edit().putBoolean("battery_prompt_shown", true).apply()
            runCatching {
                val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                    data = Uri.parse("package:${context.packageName}")
                }
                context.startActivity(intent)
            }
        }
        val maker = Build.MANUFACTURER.orEmpty().lowercase()
        val isXiaomi = maker.contains("xiaomi") || maker.contains("redmi") || maker.contains("poco")
        if (isXiaomi && !prefs.getBoolean("miui_bg_tip_shown", false)) {
            prefs.edit().putBoolean("miui_bg_tip_shown", true).apply()
            vm.showMessage("شیائومی/MIUI: برای بسته نشدن در پس‌زمینه، Autostart، Battery: No restrictions و قفل در Recent Apps را فعال کنید.")
        }
    }

    fun requestStartTunnel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }

        val prepareIntent = if (settings.vpnModeEnabled) VpnService.prepare(context) else null
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            vm.startVpnTunnel()
            maybePromptBatteryOptimization()
        }
    }

    fun requestStartOrStopTunnel() {
        val state = vm.telemetry.value.connectionState
        if (state == TunnelConnectionState.CONNECTED ||
            state == TunnelConnectionState.CONNECTING ||
            state == TunnelConnectionState.RECONNECTING
        ) {
            vm.stopVpnTunnel()
            return
        }
        requestStartTunnel()
    }


    // Lona (chat) presses the same buttons the user presses
    DisposableEffect(Unit) {
        val main = android.os.Handler(android.os.Looper.getMainLooper())
        AppController.connectHandler = { main.post { requestStartTunnel() } }
        AppController.disconnectHandler = { main.post { vm.stopVpnTunnel() } }
        AppController.navigateHandler = { id ->
            val target = when (id) {
                "connect" -> AppTab.CONNECT
                "servers" -> AppTab.SERVERS
                "reports" -> { showReportsInGuide = true; AppTab.GUIDE }
                "guide" -> AppTab.GUIDE
                else -> null
            }
            if (target != null) main.post { currentTab = target }
            target != null
        }
        AppController.themeToggleHandler = { main.post { vm.toggleDarkTheme() } }
        AppController.logsPauseHandler = { main.post { vm.toggleLogsPause() } }
        AppController.logsClearHandler = { main.post { vm.clearLogs() } }
        onDispose {
            AppController.connectHandler = null
            AppController.disconnectHandler = null
            AppController.navigateHandler = null
            AppController.themeToggleHandler = null
            AppController.logsPauseHandler = null
            AppController.logsClearHandler = null
        }
    }

    LaunchedEffect(banner) {
        val msg = banner
        if (msg != null) {
            snackbarHostState.showSnackbar(msg.text)
            vm.clearBanner()
        }
    }

    BackHandler(enabled = showReportsInGuide || currentTab != AppTab.CONNECT) {
        if (showReportsInGuide) showReportsInGuide = false else currentTab = AppTab.CONNECT
    }

    val activity = context as? ComponentActivity
    LaunchedEffect(settings.darkTheme) {
        if (activity != null) {
            runCatching {
                activity.window.setBackgroundDrawable(
                    ColorDrawable(if (settings.darkTheme) 0xFF13151A.toInt() else 0xFFEDEAE2.toInt())
                )
                val style = if (settings.darkTheme) {
                    SystemBarStyle.dark(Color.TRANSPARENT)
                } else {
                    SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT)
                }
                activity.enableEdgeToEdge(statusBarStyle = style, navigationBarStyle = style)
            }
        }
    }

    ScriptTunnelTheme(darkTheme = settings.darkTheme) {
        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val useNavRail = maxWidth >= 600.dp

            Scaffold(
                modifier = Modifier.fillMaxSize(),
                contentWindowInsets = WindowInsets.safeDrawing,
                snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
                topBar = {
                    androidx.compose.runtime.CompositionLocalProvider(
                        androidx.compose.ui.platform.LocalLayoutDirection provides androidx.compose.ui.unit.LayoutDirection.Ltr
                    ) {
                        CenterAlignedTopAppBar(
                            colors = TopAppBarDefaults.centerAlignedTopAppBarColors(
                                containerColor = MaterialTheme.colorScheme.background
                            ),
                            title = { AzarakhshLogo() }
                        )
                    }
                },
                bottomBar = {
                    if (!useNavRail) {
                        AzarakhshBottomBar(
                            items = AppTab.entries.map {
                                AzBarItem(
                                    label = it.label,
                                    selectedIcon = it.selectedIcon,
                                    unselectedIcon = it.unselectedIcon,
                                    testTag = "nav_tab_${it.route}"
                                )
                            },
                            selectedIndex = currentTab.ordinal,
                            onSelect = { currentTab = AppTab.entries[it] }
                        )
                    }
                }
            ) { innerPadding ->
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                ) {
                    if (useNavRail) {
                        NavigationRail(
                            modifier = Modifier.fillMaxHeight(),
                            containerColor = MaterialTheme.colorScheme.surface
                        ) {
                            AppTab.entries.forEach { tab ->
                                val selected = currentTab == tab
                                NavigationRailItem(
                                    selected = selected,
                                    onClick = { currentTab = tab },
                                    icon = {
                                        Icon(
                                            imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                            contentDescription = tab.label
                                        )
                                    },
                                    label = { Text(tab.label) },
                                    modifier = Modifier.testTag("nav_rail_${tab.route}")
                                )
                            }
                        }
                    }

                    Box(
                        modifier = Modifier.fillMaxSize(),
                        contentAlignment = Alignment.TopCenter
                    ) {
                        val contentModifier = Modifier.widthIn(max = 760.dp)
                        AnimatedContent(
                            targetState = currentTab,
                            transitionSpec = {
                                val forward = targetState.ordinal >= initialState.ordinal
                                (slideInHorizontally(
                                    animationSpec = IosMotion.silkySpring()
                                ) { w -> if (forward) w / 6 else -w / 6 } +
                                    fadeIn(tween(220, easing = IosMotion.EaseOut)))
                                    .togetherWith(
                                        slideOutHorizontally(
                                            animationSpec = IosMotion.silkySpring()
                                        ) { w -> if (forward) -w / 8 else w / 8 } +
                                            fadeOut(tween(150, easing = IosMotion.EaseOut))
                                    )
                            },
                            label = "iosTabTransition"
                        ) { tab ->
                        when (tab) {
                            AppTab.CONNECT -> {
                                val telemetry by vm.telemetry.collectAsStateWithLifecycle()
                                val wgUsage by vm.wgUsage.collectAsStateWithLifecycle()
                                val todayTunnelBytes by vm.todayTunnelBytes.collectAsStateWithLifecycle()
                                val todayObfsBytes by vm.todayObfsBytes.collectAsStateWithLifecycle()
                                val appUsageList by vm.appUsageList.collectAsStateWithLifecycle()
                                val hasUsagePermission by vm.hasUsagePermission.collectAsStateWithLifecycle()
                                DashboardScreen(
                                    telemetry = telemetry,
                                    settings = settings,
                                    wgUsage = wgUsage,
                                    todayTunnelBytes = todayTunnelBytes,
                                    todayObfsBytes = todayObfsBytes,
                                    appUsageList = appUsageList,
                                    hasUsagePermission = hasUsagePermission,
                                    onPowerClick = { requestStartOrStopTunnel() },
                                    onRefreshUsage = vm::refreshDataUsageStats,
                                    onToggleBypassApp = vm::toggleBypassAppFromDashboard,
                                    onToggleTlsFrag = vm::toggleTlsFragmentation,
                                    onToggleTgHybrid = vm::toggleTgHybrid,
                                    onToggleTgHybridAllTraffic = vm::toggleTgHybridAllTraffic,
                                    onToggleCleanIp = vm::toggleCleanIpBinding,
                                    onToggleVpnMode = vm::toggleVpnMode,
                                    isCaInstalled = vm.isMitmCaInstalled.collectAsStateWithLifecycle().value,
                                    onInstallCa = {
                                        val launched = runCatching {
                                            context.startActivity(vm.createCaInstallIntent())
                                            true
                                        }.getOrDefault(false) || vm.createCaInstallCandidates().any { cand ->
                                            runCatching { context.startActivity(cand); true }.getOrDefault(false)
                                        }
                                        if (launched) {
                                            vm.showMessage("صفحه نصب گواهی CA باز شد؛ پس از نصب به اپ برگردید.")
                                        } else {
                                            vm.showMessage("از تنظیمات گوشی ← امنیت ← نصب گواهی CA اقدام کنید.", isError = true)
                                        }
                                    },
                                    onNavigateToServers = { currentTab = AppTab.SERVERS },
                                    onNavigateToSettings = { currentTab = AppTab.GUIDE },
                                    onShowMessage = { vm.showMessage(it) },
                                    modifier = contentModifier
                                )
                            }

                            AppTab.SERVERS -> {
                                val servers by vm.servers.collectAsStateWithLifecycle()
                                val subscriptions by vm.subscriptions.collectAsStateWithLifecycle()
                                val updatingSubscriptionId by vm.updatingSubscriptionId.collectAsStateWithLifecycle()
                                val cleanIps by vm.cleanIps.collectAsStateWithLifecycle()
                                val secretKey by vm.generatedSecret.collectAsStateWithLifecycle()
                                val scanProgress by vm.scanProgress.collectAsStateWithLifecycle()
                                val isTestingPool by vm.isTestingPool.collectAsStateWithLifecycle()
                                val dnsResults by vm.dnsTestResults.collectAsStateWithLifecycle()
                                val isTestingDns by vm.isTestingDns.collectAsStateWithLifecycle()
                                ServersScreen(
                                    servers = servers,
                                    subscriptions = subscriptions,
                                    updatingSubscriptionId = updatingSubscriptionId,
                                    onAddSubscription = vm::addSubscription,
                                    onUpdateSubscription = vm::updateSubscription,
                                    onEditSubscription = vm::editSubscription,
                                    onDeleteSubscription = vm::deleteSubscription,
                                    onTestSubscription = vm::testSubscriptionServers,
                                    cleanIps = cleanIps,
                                    settings = settings,
                                    defaultSecret = secretKey,
                                    scanProgress = scanProgress,
                                    isTestingPool = isTestingPool,
                                    onLoadBalanceChange = vm::updateLoadBalanceMode,
                                    onAddOrUpdateServer = vm::addOrUpdateServer,
                                    onImportConfig = vm::importShareConfig,
                                    onGenerate20Vless = { vm.generate26CustomCfConfigs() },
                                    onTestVlessRealDelay = vm::testAllVlessRealDelay,
                                    onDeleteInvalidVless = vm::deleteInvalidVlessServers,
                                    onTestAndCleanVless = vm::testAndCleanVlessServers,
                                    onToggleParallel = vm::toggleServerParallel,
                                    onPingServer = vm::pingSingleServer,
                                    onTestAllServers = vm::testAllServers,
                                    onTestGroup = vm::testServersOfType,
                                    onDeleteServer = vm::deleteServer,
                                    dnsResults = dnsResults,
                                    isTestingDns = isTestingDns,
                                    onTestDnsResolvers = vm::testDnsResolvers,
                                    onExportBundle = vm::exportAllBundle,
                                    onTestTelegramHttp = vm::testTelegramHttp,
                                    onStartCleanIpScan = vm::startCleanIpScan,
                                    onStopCleanIpScan = vm::stopCleanIpScan,
                                    onApplyCleanIp = vm::applyCleanIp,
                                    onSetProxyIp = vm::setProxyIp,
                                    onShowMessage = { vm.showMessage(it) },
                                    modifier = contentModifier
                                )
                            }

                            AppTab.GUIDE -> if (showReportsInGuide) {
                                val reports by vm.reports.collectAsStateWithLifecycle()
                                val logs by vm.logs.collectAsStateWithLifecycle()
                                val isLogsPaused by vm.isLogsPaused.collectAsStateWithLifecycle()
                                Column(modifier = contentModifier.fillMaxSize()) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(horizontal = 14.dp, vertical = 6.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Text(
                                            text = "لاگ‌گیری و تشخیص خطا",
                                            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold)
                                        )
                                        androidx.compose.material3.OutlinedButton(
                                            onClick = { showReportsInGuide = false },
                                            contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 12.dp, vertical = 4.dp)
                                        ) {
                                            Text("بازگشت به تنظیمات", style = MaterialTheme.typography.labelSmall)
                                        }
                                    }
                                    ReportsScreen(
                                        reports = reports,
                                        logs = logs,
                                        isLogsPaused = isLogsPaused,
                                        onTogglePause = vm::toggleLogsPause,
                                        onClearLogs = vm::clearLogs,
                                        onClearReports = vm::clearReports,
                                        onShowMessage = { vm.showMessage(it) },
                                        modifier = Modifier.fillMaxSize()
                                    )
                                }
                            } else {
                                val secretKey by vm.generatedSecret.collectAsStateWithLifecycle()
                                val cfDeployState by vm.cfDeployState.collectAsStateWithLifecycle()
                                val savedCfTokens by vm.savedCfTokens.collectAsStateWithLifecycle()
                                val cleanIps by vm.cleanIps.collectAsStateWithLifecycle()
                                val scanProgress by vm.scanProgress.collectAsStateWithLifecycle()
                                val dnsResults by vm.dnsTestResults.collectAsStateWithLifecycle()
                                val isTestingDns by vm.isTestingDns.collectAsStateWithLifecycle()
                                val logs by vm.logs.collectAsStateWithLifecycle()
                                ScriptsGuideScreen(
                                    secretKey = secretKey,
                                    onRegenerateSecret = vm::regenerateSecretKey,
                                    cfDeployState = cfDeployState,
                                    savedCfTokens = savedCfTokens,
                                    onSaveCfToken = vm::saveCfApiToken,
                                    onDeleteCfToken = vm::deleteCfApiToken,
                                    onDeployCloudflareWorker = vm::deployCloudflareWorker,
                                    onDeployAntiDpiWorker = vm::deployAntiDpiXrayWorker,
                                    darkTheme = settings.darkTheme,
                                    onToggleDarkTheme = vm::toggleDarkTheme,
                                    cleanIps = cleanIps,
                                    settings = settings,
                                    scanProgress = scanProgress,
                                    dnsResults = dnsResults,
                                    isTestingDns = isTestingDns,
                                    onTestDnsResolvers = vm::testDnsResolvers,
                                    onStartCleanIpScan = vm::startCleanIpScan,
                                    onStopCleanIpScan = vm::stopCleanIpScan,
                                    onApplyCleanIp = vm::applyCleanIp,
                                    onSetProxyIp = vm::setProxyIp,
                                    onToggleKeepAlive = vm::toggleAdaptiveKeepAlive,
                                    onToggleWgPortRoam = vm::toggleWgPortRoam,
                                    onToggleTlsFrag = vm::toggleTlsFragmentation,
                                    onUpdateFragmentConfig = vm::updateFragmentConfig,
                                    onToggleXrayMux = vm::toggleXrayMux,
                                    onUpdateMuxConfig = vm::updateMuxConfig,
                                    onUpdateDnsttConfig = vm::updateDnsttConfig,
                                    onToggleXrayFakeDns = vm::toggleXrayFakeDns,
                                    onToggleXrayAutoSwitch = vm::toggleXrayAutoSwitch,
                                    onToggleSubAutoUpdate = vm::setSubscriptionAutoUpdate,
                                    onSetSubIntervalHours = vm::setSubscriptionIntervalHours,
                                    onToggleSubUpdateOnStart = vm::setSubscriptionUpdateOnStart,
                                    onTogglePerAppProxy = vm::togglePerAppProxy,
                                    onSetPerAppBypassMode = vm::setPerAppBypassMode,
                                    onTogglePerAppPackage = vm::togglePerAppPackage,
                                    onClearPerAppPackages = vm::clearPerAppPackages,
                                    onOpenReports = { showReportsInGuide = true },
                                    logsCount = logs.size,
                                    onShowMessage = { vm.showMessage(it) },
                                    modifier = contentModifier
                                )
                            }
                        }
                        }
                    }
                }
            }
        }
    }
}
