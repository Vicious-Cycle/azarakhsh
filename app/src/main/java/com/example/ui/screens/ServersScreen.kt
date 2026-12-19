package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.example.core.scripts.ScriptTemplates
import com.example.data.local.CleanIpEntity
import com.example.data.local.ServerEndpointEntity
import com.example.data.local.SubscriptionEntity
import com.example.data.model.BypassSettings
import com.example.data.model.EndpointType
import com.example.data.model.IpProvider
import com.example.data.model.LoadBalanceMode
import com.example.data.model.ProxyIpCatalog
import com.example.data.model.SyncStatus
import com.example.network.ScanProgress
import com.example.network.VlessGeoResolver
import kotlinx.coroutines.delay
import com.example.network.VlessConfigParser
import com.example.ui.components.AppIcons
import android.content.Context
import androidx.compose.foundation.gestures.detectDragGesturesAfterLongPress
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.zIndex
import com.example.ui.theme.AzarakhshSuccess
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.CyanSecondary
import com.example.ui.theme.EmeraldPrimary
import com.example.ui.theme.JetBrainsMonoFontFamily
import androidx.compose.animation.animateContentSize
import com.example.ui.theme.IosExpandVisibility
import com.example.ui.theme.IosMotion
import com.example.ui.theme.RoseError
import java.net.URLEncoder
import java.util.UUID


private fun endpointAccentColor(type: EndpointType): androidx.compose.ui.graphics.Color = when (type) {
    EndpointType.CF_WORKER_WS -> androidx.compose.ui.graphics.Color(0xFF0EA5E9)
    EndpointType.HYBRID_BRIDGE -> androidx.compose.ui.graphics.Color(0xFF8B5CF6)
    EndpointType.GAS_SCRIPT -> androidx.compose.ui.graphics.Color(0xFF16A34A)
    EndpointType.WIREGUARD -> androidx.compose.ui.graphics.Color(0xFFD97706)
    EndpointType.VLESS -> androidx.compose.ui.graphics.Color(0xFF10B981)
    EndpointType.DNSTT -> androidx.compose.ui.graphics.Color(0xFF4F46E5)
    EndpointType.AZARAKHSH -> androidx.compose.ui.graphics.Color(0xFF0D9488)
}

@Composable
fun ServersScreen(
    servers: List<ServerEndpointEntity>,
    subscriptions: List<SubscriptionEntity> = emptyList(),
    updatingSubscriptionId: Long? = null,
    onAddSubscription: (String, String, Boolean) -> Unit = { _, _, _ -> },
    onUpdateSubscription: (Long) -> Unit = {},
    onEditSubscription: (SubscriptionEntity) -> Unit = {},
    onDeleteSubscription: (Long) -> Unit = {},
    onTestSubscription: (Long) -> Unit = {},
    cleanIps: List<CleanIpEntity>,
    settings: BypassSettings,
    defaultSecret: String,
    scanProgress: ScanProgress,
    isTestingPool: Boolean,
    dnsResults: List<com.example.network.CleanIpScanner.DnsResolverStatus> = emptyList(),
    isTestingDns: Boolean = false,
    onTestDnsResolvers: () -> Unit = {},
    onLoadBalanceChange: (LoadBalanceMode) -> Unit,
    onAddOrUpdateServer: (Long, String, String, String, EndpointType, String, String, Int) -> Unit,
    onImportConfig: (String) -> Unit,
    onGenerate20Vless: () -> Unit = {},
    onTestVlessRealDelay: () -> Unit = {},
    onDeleteInvalidVless: () -> Unit = {},
    onTestAndCleanVless: () -> Unit = {},
    onToggleParallel: (ServerEndpointEntity) -> Unit,
    onPingServer: (ServerEndpointEntity) -> Unit,
    onTestAllServers: () -> Unit,
    onTestGroup: (EndpointType) -> Unit = {},
    onDeleteServer: (Long) -> Unit,
    onStartCleanIpScan: (IpProvider, String, Int) -> Unit,
    onStopCleanIpScan: () -> Unit,
    onApplyCleanIp: (String, IpProvider) -> Unit,
    onSetProxyIp: (String, String) -> Unit,
    onExportBundle: () -> String,
    onTestTelegramHttp: () -> Unit = {},
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    var selectedTab by remember { mutableIntStateOf(0) }
    var editingServer by remember { mutableStateOf<ServerEndpointEntity?>(null) }
    var editingVlessServer by remember { mutableStateOf<ServerEndpointEntity?>(null) }
    var showNewVlessEditor by remember { mutableStateOf(false) }
    var presetAddType by remember { mutableStateOf<EndpointType?>(null) }
    var deletingServer by remember { mutableStateOf<ServerEndpointEntity?>(null) }
    var showAddMenu by remember { mutableStateOf(false) }
    var showAddDialog by remember { mutableStateOf(false) }
    var showImportDialog by remember { mutableStateOf(false) }
    var showSubscriptionDialog by remember { mutableStateOf(false) }
    var editingSubscription by remember { mutableStateOf<SubscriptionEntity?>(null) }
    var deletingSubscription by remember { mutableStateOf<SubscriptionEntity?>(null) }
    val clipboard = LocalClipboardManager.current

    Column(modifier = modifier.fillMaxSize()) {
        if (true) {
            ServersPoolContent(
                servers = servers,
                subscriptions = subscriptions,
                updatingSubscriptionId = updatingSubscriptionId,
                onUpdateSubscription = onUpdateSubscription,
                onEditSubscription = { sub ->
                    editingSubscription = sub
                    showSubscriptionDialog = true
                },
                onDeleteSubscription = { sub -> deletingSubscription = sub },
                onTestSubscription = onTestSubscription,
                settings = settings,
                isTestingPool = isTestingPool,
                onLoadBalanceChange = onLoadBalanceChange,
                onAddClick = { showAddMenu = true },
                onImportClick = { showImportDialog = true },
                onTestAllClick = onTestAllServers,
                onTestGroup = onTestGroup,
                onEditServer = { srv ->
                    if (srv.endpointType == EndpointType.VLESS) {
                        editingVlessServer = srv
                        showNewVlessEditor = true
                    } else {
                        editingServer = srv
                        presetAddType = srv.endpointType
                        showAddDialog = true
                    }
                },
                onToggleParallel = onToggleParallel,
                onPingServer = onPingServer,
                onDeleteClick = { deletingServer = it },
                onSetProxyIp = onSetProxyIp,
                onExportBundle = onExportBundle,
                onTestVlessRealDelay = onTestVlessRealDelay,
                onDeleteInvalidVless = onDeleteInvalidVless,
                onTestAndCleanVless = onTestAndCleanVless,
                onShowMessage = onShowMessage
            )
        }
    }

    if (showAddMenu) {
        AddConfigTypeMenuDialog(
            onDismiss = { showAddMenu = false },
            onImportClipboard = {
                showAddMenu = false
                val clip = clipboard.getText()?.text.orEmpty().trim()
                if (clip.isNotEmpty()) {
                    onImportConfig(clip)
                } else {
                    showImportDialog = true
                }
            },
            onGenerate20Vless = {
                showAddMenu = false
                onGenerate20Vless()
            },
            onAddVlessManual = {
                showAddMenu = false
                editingVlessServer = null
                showNewVlessEditor = true
            },
            onAddByType = { t ->
                showAddMenu = false
                editingServer = null
                presetAddType = t
                showAddDialog = true
            },
            onOpenImportBox = {
                showAddMenu = false
                showImportDialog = true
            },
            onAddSubscription = {
                showAddMenu = false
                editingSubscription = null
                showSubscriptionDialog = true
            }
        )
    }

    if (showSubscriptionDialog) {
        SubscriptionEditorDialog(
            initial = editingSubscription,
            onDismiss = {
                showSubscriptionDialog = false
                editingSubscription = null
            },
            onSave = { name, url, autoUpdate ->
                val cur = editingSubscription
                if (cur == null) {
                    onAddSubscription(name, url, autoUpdate)
                } else {
                    onEditSubscription(cur.copy(name = name, url = url, autoUpdateEnabled = autoUpdate))
                }
                showSubscriptionDialog = false
                editingSubscription = null
            }
        )
    }

    deletingSubscription?.let { sub ->
        AlertDialog(
            onDismissRequest = { deletingSubscription = null },
            title = { Text("حذف ساب‌اسکریپشن") },
            text = { Text("ساب‌اسکریپشن «${sub.name}» و همه ${sub.serverCount} کانفیگ آن حذف شود؟") },
            confirmButton = {
                TextButton(onClick = {
                    onDeleteSubscription(sub.id)
                    deletingSubscription = null
                }) { Text("حذف", color = RoseError) }
            },
            dismissButton = {
                TextButton(onClick = { deletingSubscription = null }) { Text("انصراف") }
            }
        )
    }

    if (showNewVlessEditor) {
        VlessEditorDialog(
            initial = editingVlessServer,
            onDismiss = {
                showNewVlessEditor = false
                editingVlessServer = null
            },
            onCopyLink = { link ->
                clipboard.setText(AnnotatedString(link))
                onShowMessage("لینک vless:// کپی شد")
            },
            onSave = { id, name, url, sni, cleanIp, weight ->
                onAddOrUpdateServer(id, name, url, "", EndpointType.VLESS, sni, cleanIp, weight)
                showNewVlessEditor = false
                editingVlessServer = null
            }
        )
    }

    if (showAddDialog) {
        AddEditServerDialog(
            initial = editingServer,
            presetType = presetAddType,
            defaultSecret = defaultSecret,
            onDismiss = { showAddDialog = false },
            onSave = { id, name, url, secret, type, sni, cleanIp, weight ->
                onAddOrUpdateServer(id, name, url, secret, type, sni, cleanIp, weight)
                showAddDialog = false
            }
        )
    }

    deletingServer?.let { target ->
        AlertDialog(
            onDismissRequest = { deletingServer = null },
            title = { Text("حذف سرور") },
            text = { Text("سرور «${target.name}» حذف شود؟") },
            confirmButton = {
                Button(onClick = {
                    onDeleteServer(target.id)
                    deletingServer = null
                }) { Text("حذف") }
            },
            dismissButton = {
                TextButton(onClick = { deletingServer = null }) { Text("لغو") }
            }
        )
    }

    if (showImportDialog) {
        ImportConfigDialog(
            onDismiss = { showImportDialog = false },
            onImport = { raw ->
                onImportConfig(raw)
                showImportDialog = false
            }
        )
    }
}

@Composable
private fun ServersPoolContent(
    servers: List<ServerEndpointEntity>,
    subscriptions: List<SubscriptionEntity> = emptyList(),
    updatingSubscriptionId: Long? = null,
    onUpdateSubscription: (Long) -> Unit = {},
    onEditSubscription: (SubscriptionEntity) -> Unit = {},
    onDeleteSubscription: (SubscriptionEntity) -> Unit = {},
    onTestSubscription: (Long) -> Unit = {},
    settings: BypassSettings,
    isTestingPool: Boolean,
    onLoadBalanceChange: (LoadBalanceMode) -> Unit,
    onAddClick: () -> Unit,
    onImportClick: () -> Unit,
    onTestAllClick: () -> Unit,
    onTestGroup: (EndpointType) -> Unit,
    onEditServer: (ServerEndpointEntity) -> Unit,
    onToggleParallel: (ServerEndpointEntity) -> Unit,
    onPingServer: (ServerEndpointEntity) -> Unit,
    onDeleteClick: (ServerEndpointEntity) -> Unit,
    onSetProxyIp: (String, String) -> Unit,
    onExportBundle: () -> String,
    onTestVlessRealDelay: () -> Unit,
    onDeleteInvalidVless: () -> Unit = {},
    onTestAndCleanVless: () -> Unit = {},
    onShowMessage: (String) -> Unit
) {
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("azarakhsh_server_ui", Context.MODE_PRIVATE) }
    val pinnedIds = remember {
        mutableStateListOf<Long>().apply {
            val raw = prefs.getString("pinned_ids", "").orEmpty()
            addAll(raw.split(',').mapNotNull { it.trim().toLongOrNull() })
        }
    }
    val customOrderIds = remember {
        mutableStateListOf<Long>().apply {
            val raw = prefs.getString("order_ids", "").orEmpty()
            addAll(raw.split(',').mapNotNull { it.trim().toLongOrNull() })
        }
    }
    fun savePins() { prefs.edit().putString("pinned_ids", pinnedIds.joinToString(",")).apply() }
    fun saveOrder() { prefs.edit().putString("order_ids", customOrderIds.joinToString(",")).apply() }
    var wasTestingPool by remember { mutableStateOf(false) }
    LaunchedEffect(isTestingPool) {
        if (wasTestingPool && !isTestingPool) {
            customOrderIds.clear()
            saveOrder()
        }
        wasTestingPool = isTestingPool
    }

    // A pinned section is the only one shown when the screen opens ("همه" shows everything).
    var pinnedCategory by remember {
        mutableStateOf(
            prefs.getString("pinned_category", "").orEmpty()
                .let { name -> EndpointType.entries.firstOrNull { it.name == name } }
        )
    }
    fun savePinnedCategory() { prefs.edit().putString("pinned_category", pinnedCategory?.name.orEmpty()).apply() }
    // Country flags for WireGuard configs: looked up from the endpoint IP only AFTER a ping test has
    // finished (never while a pool test runs), so it cannot influence the measured ping. Cached in prefs.
    fun wgHost(server: ServerEndpointEntity): String =
        com.example.network.WgConfigParser.extractEndpoint(server.url)
            .substringBeforeLast(':').removePrefix("[").removeSuffix("]").trim()
    val geoByHost = remember {
        androidx.compose.runtime.mutableStateMapOf<String, String>().apply {
            prefs.all.forEach { (k, v) ->
                if (k.startsWith("geo_") && v is String && v.isNotBlank()) put(k.removePrefix("geo_"), v)
            }
        }
    }
    val failedGeoHosts = remember { mutableSetOf<String>() }
    val wgPendingHosts = servers
        .filter { it.endpointType == EndpointType.WIREGUARD && it.lastCheckedMs > 0L }
        .map { wgHost(it) }
        .filter { it.isNotBlank() && it !in geoByHost && it !in failedGeoHosts }
        .distinct()
    LaunchedEffect(isTestingPool, wgPendingHosts) {
        if (isTestingPool) return@LaunchedEffect
        for (host in wgPendingHosts) {
            val cc = VlessGeoResolver.lookupGeo(host)?.countryCode.orEmpty()
            if (cc.isNotBlank()) {
                geoByHost[host] = cc
                prefs.edit().putString("geo_$host", cc).apply()
            } else {
                failedGeoHosts.add(host)
            }
            delay(150)
        }
    }

    var categoryFilter by remember {
        mutableStateOf(pinnedCategory?.takeIf { pc -> servers.any { it.endpointType == pc } })
    }
    var selectedSubscriptionId by remember { mutableStateOf<Long?>(null) }
    LaunchedEffect(subscriptions) {
        if (selectedSubscriptionId != null && subscriptions.none { it.id == selectedSubscriptionId }) {
            selectedSubscriptionId = null
        }
    }
    var showCompactSettings by remember { mutableStateOf(false) }
    val collapsedGroups = remember { androidx.compose.runtime.mutableStateMapOf<EndpointType, Boolean>() }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        // Compact single-row toolbar: Add Config + Ping active category/all
        item {
            Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Button(
                    onClick = onAddClick,
                    shape = RoundedCornerShape(12.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                    modifier = Modifier
                        .height(38.dp)
                        .testTag("add_server_button")
                ) {
                    Icon(AppIcons.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("افزودن کانفیگ", fontWeight = FontWeight.Bold, maxLines = 1, style = MaterialTheme.typography.labelLarge)
                }

                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    if (subscriptions.isNotEmpty()) {
                        val isUpdatingThis = updatingSubscriptionId != null &&
                            (selectedSubscriptionId == null || updatingSubscriptionId == 0L || updatingSubscriptionId == selectedSubscriptionId)
                        OutlinedButton(
                            onClick = { onUpdateSubscription(selectedSubscriptionId ?: 0L) },
                            enabled = updatingSubscriptionId == null,
                            shape = RoundedCornerShape(12.dp),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                            modifier = Modifier.height(38.dp)
                        ) {
                            Icon(AppIcons.Sync, contentDescription = null, modifier = Modifier.size(15.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(
                                text = if (isUpdatingThis) "آپدیت..." else "آپدیت",
                                maxLines = 1,
                                style = MaterialTheme.typography.labelMedium
                            )
                        }
                    }

                    OutlinedButton(
                        onClick = {
                            val subId = selectedSubscriptionId
                            if (subId != null) {
                                onTestSubscription(subId)
                            } else {
                                when (val f = categoryFilter) {
                                    EndpointType.VLESS -> onTestVlessRealDelay()
                                    null -> onTestAllClick()
                                    else -> onTestGroup(f)
                                }
                            }
                        },
                        enabled = !isTestingPool && servers.isNotEmpty(),
                        shape = RoundedCornerShape(12.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                        modifier = Modifier
                            .height(38.dp)
                            .testTag("test_all_servers_button")
                    ) {
                        Icon(AppIcons.Bolt, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = when {
                                isTestingPool -> "در حال تست..."
                                selectedSubscriptionId != null -> "تست"
                                categoryFilter == EndpointType.VLESS -> "تست Real Delay"
                                else -> "تست پینگ"
                            },
                            maxLines = 1,
                            style = MaterialTheme.typography.labelMedium
                        )
                    }
                }
            }

                val vlessTotal = servers.count { it.endpointType == EndpointType.VLESS }
                val invalidCount = servers.count { it.endpointType == EndpointType.VLESS && it.lastLatencyMs < 0 }
                IosExpandVisibility(visible = categoryFilter == EndpointType.VLESS && selectedSubscriptionId == null && vlessTotal > 0) {
                    Column {
                        Spacer(modifier = Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = onTestAndCleanVless,
                                enabled = !isTestingPool,
                                shape = RoundedCornerShape(12.dp),
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .height(36.dp)
                            ) {
                                Icon(AppIcons.Bolt, contentDescription = null, modifier = Modifier.size(15.dp))
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(
                                    text = "تست و حذف خودکار خراب‌ها",
                                    maxLines = 1,
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                            if (invalidCount > 0) {
                                OutlinedButton(
                                    onClick = onDeleteInvalidVless,
                                    enabled = !isTestingPool,
                                    shape = RoundedCornerShape(12.dp),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                                    modifier = Modifier.height(36.dp)
                                ) {
                                    Icon(AppIcons.Delete, contentDescription = null, modifier = Modifier.size(15.dp), tint = RoseError)
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text(
                                        text = "حذف $invalidCount خراب",
                                        maxLines = 1,
                                        color = RoseError,
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        if (isTestingPool || updatingSubscriptionId != null) {
            item { LinearProgressIndicator(modifier = Modifier.fillMaxWidth()) }
        }

        if (servers.isEmpty()) {
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = MaterialTheme.shapes.large,
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
                ) {
                    Column(
                        modifier = Modifier.padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(AppIcons.ShieldOutlined, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(36.dp))
                        Text("هنوز کانفیگی اضافه نشده است", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "دکمه «افزودن کانفیگ» در بالا را بزنید تا از کلیپ‌بورد وارد کنید یا ۶۰ کانفیگ VLESS بسازید.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        } else {
            val categories = listOf(EndpointType.CF_WORKER_WS, EndpointType.HYBRID_BRIDGE, EndpointType.VLESS, EndpointType.GAS_SCRIPT, EndpointType.DNSTT, EndpointType.WIREGUARD)
            item {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        FilterChip(
                            selected = categoryFilter == null && selectedSubscriptionId == null,
                            onClick = {
                                categoryFilter = null
                                selectedSubscriptionId = null
                            },
                            shape = RoundedCornerShape(10.dp),
                            colors = androidx.compose.material3.FilterChipDefaults.filterChipColors(
                                containerColor = MaterialTheme.colorScheme.surface,
                                selectedContainerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                                selectedLabelColor = MaterialTheme.colorScheme.primary
                            ),
                            border = androidx.compose.material3.FilterChipDefaults.filterChipBorder(
                                enabled = true,
                                selected = categoryFilter == null && selectedSubscriptionId == null,
                                borderColor = MaterialTheme.colorScheme.outlineVariant,
                                selectedBorderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.6f)
                            ),
                            label = {
                                Text(
                                    "همه (${servers.size})",
                                    style = MaterialTheme.typography.labelSmall.copy(
                                        fontWeight = if (categoryFilter == null && selectedSubscriptionId == null) FontWeight.Bold else FontWeight.Medium
                                    )
                                )
                            }
                        )
                        subscriptions.forEach { sub ->
                            val subCnt = servers.count { it.subscriptionId == sub.id }
                            val subSelected = selectedSubscriptionId == sub.id
                            val subAccent = androidx.compose.ui.graphics.Color(0xFF0891B2)
                            FilterChip(
                                selected = subSelected,
                                onClick = {
                                    categoryFilter = null
                                    selectedSubscriptionId = if (subSelected) null else sub.id
                                },
                                shape = RoundedCornerShape(10.dp),
                                colors = androidx.compose.material3.FilterChipDefaults.filterChipColors(
                                    containerColor = MaterialTheme.colorScheme.surface,
                                    selectedContainerColor = subAccent.copy(alpha = 0.16f),
                                    selectedLabelColor = subAccent,
                                    selectedLeadingIconColor = subAccent
                                ),
                                border = androidx.compose.material3.FilterChipDefaults.filterChipBorder(
                                    enabled = true,
                                    selected = subSelected,
                                    borderColor = MaterialTheme.colorScheme.outlineVariant,
                                    selectedBorderColor = subAccent.copy(alpha = 0.65f)
                                ),
                                label = {
                                    Text(
                                        "${sub.name} ($subCnt)",
                                        style = MaterialTheme.typography.labelSmall.copy(
                                            fontWeight = if (subSelected) FontWeight.Bold else FontWeight.Medium
                                        ),
                                        color = if (subSelected) subAccent else MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            )
                        }
                        categories.forEach { cat ->
                            val cnt = servers.count { it.endpointType == cat }
                            if (cnt > 0 || categoryFilter == cat) {
                                val chipAccent = endpointAccentColor(cat)
                                val isSelected = categoryFilter == cat && selectedSubscriptionId == null
                                FilterChip(
                                    selected = isSelected,
                                    onClick = {
                                        selectedSubscriptionId = null
                                        categoryFilter = if (categoryFilter == cat) null else cat
                                    },
                                    shape = RoundedCornerShape(10.dp),
                                    colors = androidx.compose.material3.FilterChipDefaults.filterChipColors(
                                        containerColor = MaterialTheme.colorScheme.surface,
                                        selectedContainerColor = chipAccent.copy(alpha = 0.16f),
                                        selectedLabelColor = chipAccent,
                                        selectedLeadingIconColor = chipAccent
                                    ),
                                    border = androidx.compose.material3.FilterChipDefaults.filterChipBorder(
                                        enabled = true,
                                        selected = isSelected,
                                        borderColor = MaterialTheme.colorScheme.outlineVariant,
                                        selectedBorderColor = chipAccent.copy(alpha = 0.65f)
                                    ),
                                    label = {
                                        Text(
                                            "${cat.badge} ($cnt)",
                                            style = MaterialTheme.typography.labelSmall.copy(
                                                fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium
                                            ),
                                            color = if (isSelected) chipAccent else MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                )
                            }
                        }
                    }
                }
            }

            val activeSub = selectedSubscriptionId?.let { sid -> subscriptions.firstOrNull { it.id == sid } }
            if (activeSub != null) {
                item(key = "sub_banner_${activeSub.id}") {
                    SubscriptionInfoBanner(
                        sub = activeSub,
                        isUpdating = updatingSubscriptionId == activeSub.id || updatingSubscriptionId == 0L,
                        onUpdate = { onUpdateSubscription(activeSub.id) },
                        onEdit = { onEditSubscription(activeSub) },
                        onDelete = { onDeleteSubscription(activeSub) }
                    )
                }
            }

            val visibleServers = when {
                selectedSubscriptionId != null -> servers.filter { it.subscriptionId == selectedSubscriptionId }
                categoryFilter != null -> servers.filter { it.endpointType == categoryFilter }
                else -> servers
            }
                .sortedWith(
                    compareBy<ServerEndpointEntity>(
                        { if (it.id in pinnedIds) 0 else 1 },
                        {
                            val idx = customOrderIds.indexOf(it.id)
                            if (idx >= 0) idx else Int.MAX_VALUE
                        },
                        {
                            when {
                                it.isHealthy && it.lastLatencyMs > 0 -> 0
                                it.lastLatencyMs == 0 -> 1
                                else -> 2
                            }
                        },
                        { if (it.lastLatencyMs > 0) it.lastLatencyMs else Int.MAX_VALUE }
                    )
                )
            run {
                if (visibleServers.isNotEmpty()) {
                    run {
                        items(visibleServers, key = { it.id }) { server ->
                            val isPinned = server.id in pinnedIds
                            V2RayStyleServerCard(
                                modifier = Modifier.animateItem(),
                                server = server,
                                isPinned = isPinned,
                                flagEmoji = if (server.endpointType == EndpointType.WIREGUARD) {
                                    geoByHost[wgHost(server)]?.let { VlessGeoResolver.flag(it) }.orEmpty()
                                } else "",
                                onTogglePin = {
                                    if (isPinned) pinnedIds.remove(server.id) else pinnedIds.add(0, server.id)
                                    savePins()
                                },
                                onMoveStep = { step ->
                                    val curIds = visibleServers.map { it.id }.toMutableList()
                                    val curIdx = curIds.indexOf(server.id)
                                    val targetIdx = (curIdx + step).coerceIn(0, curIds.lastIndex)
                                    if (curIdx >= 0 && curIdx != targetIdx) {
                                        val moved = curIds.removeAt(curIdx)
                                        curIds.add(targetIdx, moved)
                                        customOrderIds.removeAll(curIds.toSet())
                                        customOrderIds.addAll(curIds)
                                        saveOrder()
                                    }
                                },
                                onToggleParallel = { onToggleParallel(server) },
                                onPing = { onPingServer(server) },
                                onShare = {
                                    val shareStr = if (server.endpointType == EndpointType.VLESS) server.url else ScriptTemplates.encodeShareUri(server)
                                    clipboard.setText(AnnotatedString(shareStr))
                                    onShowMessage(if (server.endpointType == EndpointType.VLESS) "لینک vless:// کپی شد" else "لینک اشتراک کپی شد")
                                },
                                onEdit = { onEditServer(server) },
                                onDelete = { onDeleteClick(server) }
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun CompactServerToggle(
    checked: Boolean,
    accentColor: androidx.compose.ui.graphics.Color,
    onToggle: () -> Unit
) {
    val trackColor by animateColorAsState(
        targetValue = if (checked) AzarakhshSuccess else MaterialTheme.colorScheme.surfaceVariant,
        label = "toggleTrack"
    )
    val borderColor by animateColorAsState(
        targetValue = if (checked) AzarakhshSuccess else MaterialTheme.colorScheme.outline,
        label = "toggleBorder"
    )
    val thumbOffset by animateDpAsState(
        targetValue = if (checked) 20.dp else 3.dp,
        label = "toggleThumb"
    )
    Box(
        modifier = Modifier
            .width(42.dp)
            .height(24.dp)
            .clip(CircleShape)
            .background(trackColor)
            .border(1.dp, borderColor, CircleShape)
            .clickable(onClick = onToggle),
        contentAlignment = Alignment.CenterStart
    ) {
        Box(
            modifier = Modifier
                .offset(x = thumbOffset)
                .size(18.dp)
                .clip(CircleShape)
                .background(
                    if (checked) androidx.compose.ui.graphics.Color.White
                    else MaterialTheme.colorScheme.onSurfaceVariant
                )
        )
    }
}

@Composable
private fun V2RayStyleServerCard(
    modifier: Modifier = Modifier,
    server: ServerEndpointEntity,
    isPinned: Boolean,
    flagEmoji: String = "",
    onTogglePin: () -> Unit,
    onMoveStep: (Int) -> Unit,
    onToggleParallel: () -> Unit,
    onPing: () -> Unit,
    onShare: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    var dragOffsetY by remember { mutableFloatStateOf(0f) }
    var isDragging by remember { mutableStateOf(false) }
    var itemHeightPx by remember { mutableFloatStateOf(180f) }
    val currentOnMoveStep by rememberUpdatedState(onMoveStep)
    val haptic = LocalHapticFeedback.current
    val badgeColor = endpointAccentColor(server.endpointType)
    val parsedVless = remember(server.url, server.endpointType) {
        if (server.endpointType == EndpointType.VLESS) VlessConfigParser.parseLink(server.url) else null
    }
    val typeTag = remember(server, parsedVless) {
        if (parsedVless != null) {
            val scheme = parsedVless.p("__scheme").ifBlank { "vless" }.uppercase()
            val net = parsedVless.p("type").ifBlank { "tcp" }.uppercase()
            val sec = parsedVless.p("security").ifBlank { "none" }.uppercase()
            val hasVision = parsedVless.p("flow").contains("vision", ignoreCase = true)
            when {
                scheme == "HY2" || scheme == "HYSTERIA2" -> "HY2"
                scheme != "VLESS" -> "$scheme/$net/$sec"
                sec == "REALITY" && hasVision -> "REALITY+Vision"
                sec == "REALITY" -> "REALITY"
                hasVision -> "$net/$sec+Vision"
                else -> "$net/$sec"
            }
        } else if (server.endpointType == EndpointType.WIREGUARD && server.customSniHost.isNotBlank()) {
            server.customSniHost
        } else {
            server.endpointType.badge
        }
    }
    val subtitleText = remember(server, parsedVless) {
        when {
            parsedVless != null -> {
                val addr = server.customCleanIp.ifBlank { parsedVless.host }
                "$addr:${parsedVless.port}"
            }
            server.endpointType == EndpointType.WIREGUARD -> com.example.network.WgConfigParser.extractEndpoint(server.url)
            else -> server.url.removePrefix("https://").removePrefix("http://")
        }
    }
    val pingText = when {
        server.lastLatencyMs > 0 && server.isHealthy -> "${server.lastLatencyMs}ms"
        server.lastLatencyMs < 0 || (!server.isHealthy && server.lastLatencyMs != 0) -> "خطا"
        else -> "تست"
    }
    val pingColor = when {
        server.lastLatencyMs < 0 || (!server.isHealthy && server.lastLatencyMs != 0) -> RoseError
        server.lastLatencyMs in 1..600 && server.isHealthy -> AzarakhshSuccess
        server.lastLatencyMs in 601..1500 && server.isHealthy -> AmberWarning
        server.lastLatencyMs > 1500 && server.isHealthy -> RoseError
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .onSizeChanged { if (it.height > 0) itemHeightPx = it.height.toFloat() }
            .zIndex(if (isDragging) 10f else 0f)
            .graphicsLayer {
                translationY = dragOffsetY
                scaleX = if (isDragging) 1.025f else 1f
                scaleY = if (isDragging) 1.025f else 1f
            }
            .pointerInput(server.id) {
                detectDragGesturesAfterLongPress(
                    onDragStart = {
                        isDragging = true
                        dragOffsetY = 0f
                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                    },
                    onDragEnd = {
                        isDragging = false
                        dragOffsetY = 0f
                    },
                    onDragCancel = {
                        isDragging = false
                        dragOffsetY = 0f
                    },
                    onDrag = { change, dragAmount ->
                        change.consume()
                        dragOffsetY += dragAmount.y
                        val threshold = (itemHeightPx * 0.65f).coerceAtLeast(72f)
                        if (dragOffsetY >= threshold) {
                            currentOnMoveStep(1)
                            dragOffsetY -= itemHeightPx
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        } else if (dragOffsetY <= -threshold) {
                            currentOnMoveStep(-1)
                            dragOffsetY += itemHeightPx
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        }
                    }
                )
            }
            .clickable { onToggleParallel() },
        shadowElevation = if (isDragging) 8.dp else 0.dp,
        shape = RoundedCornerShape(14.dp),
        color = if (server.isParallelActive) badgeColor.copy(alpha = 0.08f) else MaterialTheme.colorScheme.surface,
        border = BorderStroke(
            width = if (server.isParallelActive) 1.dp else 0.6.dp,
            color = if (server.isParallelActive) badgeColor.copy(alpha = 0.5f) else MaterialTheme.colorScheme.outlineVariant
        )
    ) {
        Row(modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min)) {
            Box(
                modifier = Modifier
                    .width(3.5.dp)
                    .fillMaxHeight()
                    .background(if (server.isParallelActive) badgeColor else MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))
            )
            Column(
                modifier = Modifier
                    .weight(1f)
                    .padding(horizontal = 10.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(7.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    CompactServerToggle(
                        checked = server.isParallelActive,
                        accentColor = badgeColor,
                        onToggle = onToggleParallel
                    )
                    if (flagEmoji.isNotEmpty()) {
                        Text(text = flagEmoji, style = MaterialTheme.typography.bodyMedium, maxLines = 1)
                    }
                    Text(
                        text = server.name,
                        style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Surface(
                        onClick = onPing,
                        shape = RoundedCornerShape(7.dp),
                        color = pingColor.copy(alpha = 0.12f),
                        border = BorderStroke(1.dp, pingColor.copy(alpha = 0.35f))
                    ) {
                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            Text(
                                text = pingText,
                                style = MaterialTheme.typography.labelSmall.copy(
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontWeight = FontWeight.Bold
                                ),
                                color = pingColor,
                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                                maxLines = 1
                            )
                        }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Surface(
                        shape = RoundedCornerShape(5.dp),
                        color = badgeColor.copy(alpha = 0.14f)
                    ) {
                        Text(
                            text = typeTag,
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontFamily = JetBrainsMonoFontFamily,
                                fontWeight = FontWeight.Bold
                            ),
                            color = badgeColor,
                            modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                            maxLines = 1
                        )
                    }
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                        Text(
                            text = subtitleText,
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.8f),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(2.dp), verticalAlignment = Alignment.CenterVertically) {
                        var menuExpanded by remember { mutableStateOf(false) }
                        if (isPinned) {
                            IconButton(onClick = onTogglePin, modifier = Modifier.size(28.dp)) {
                                Icon(
                                    AppIcons.PushPin,
                                    contentDescription = "پین",
                                    tint = AzarakhshSuccess,
                                    modifier = Modifier.size(15.dp)
                                )
                            }
                        }
                        Box {
                            val dotColor = MaterialTheme.colorScheme.onSurfaceVariant
                            IconButton(onClick = { menuExpanded = true }, modifier = Modifier.size(28.dp)) {
                                androidx.compose.foundation.Canvas(modifier = Modifier.size(16.dp)) {
                                    val r = 1.6.dp.toPx()
                                    val cx = size.width / 2f
                                    drawCircle(dotColor, radius = r, center = androidx.compose.ui.geometry.Offset(cx, size.height * 0.22f))
                                    drawCircle(dotColor, radius = r, center = androidx.compose.ui.geometry.Offset(cx, size.height * 0.50f))
                                    drawCircle(dotColor, radius = r, center = androidx.compose.ui.geometry.Offset(cx, size.height * 0.78f))
                                }
                            }
                            DropdownMenu(
                                expanded = menuExpanded,
                                onDismissRequest = { menuExpanded = false }
                            ) {
                                DropdownMenuItem(
                                    text = { Text("تست پینگ") },
                                    leadingIcon = { Icon(AppIcons.Speed, contentDescription = null, modifier = Modifier.size(18.dp)) },
                                    onClick = { menuExpanded = false; onPing() }
                                )
                                DropdownMenuItem(
                                    text = { Text(if (isPinned) "برداشتن پین" else "پین کردن") },
                                    leadingIcon = {
                                        Icon(
                                            AppIcons.PushPin,
                                            contentDescription = null,
                                            tint = if (isPinned) AzarakhshSuccess else MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier.size(18.dp)
                                        )
                                    },
                                    onClick = { menuExpanded = false; onTogglePin() }
                                )
                                DropdownMenuItem(
                                    text = { Text("ویرایش") },
                                    leadingIcon = { Icon(AppIcons.Edit, contentDescription = null, modifier = Modifier.size(18.dp)) },
                                    onClick = { menuExpanded = false; onEdit() }
                                )
                                DropdownMenuItem(
                                    text = { Text("کپی لینک") },
                                    leadingIcon = { Icon(AppIcons.Share, contentDescription = null, modifier = Modifier.size(18.dp)) },
                                    onClick = { menuExpanded = false; onShare() }
                                )
                                DropdownMenuItem(
                                    text = { Text("حذف", color = RoseError) },
                                    leadingIcon = { Icon(AppIcons.Delete, contentDescription = null, tint = RoseError, modifier = Modifier.size(18.dp)) },
                                    onClick = { menuExpanded = false; onDelete() }
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
internal fun CleanIpScannerContent(
    cleanIps: List<CleanIpEntity>,
    settings: BypassSettings,
    scanProgress: ScanProgress,
    dnsResults: List<com.example.network.CleanIpScanner.DnsResolverStatus>,
    isTestingDns: Boolean,
    onTestDnsResolvers: () -> Unit,
    onStartScan: (IpProvider, String, Int) -> Unit,
    onStopScan: () -> Unit,
    onApplyCleanIp: (String, IpProvider) -> Unit
) {
    var selectedProvider by remember { mutableStateOf(IpProvider.GOOGLE) }
    var customPrefix by remember { mutableStateOf("") }
    var selectedRanges by remember(selectedProvider) { mutableStateOf<Set<String>>(emptySet()) }
    var scanCountText by remember { mutableStateOf("240") }

    val filteredIps = remember(cleanIps, selectedProvider) {
        cleanIps.filter { it.providerEnum == selectedProvider }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(
                        text = "استخراج خودکار آی‌پی تمیز",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(
                        text = "برنامه به صورت هم‌زمان رنج‌های رسمی گوگل و کلودفلر را با هندشیک واقعی TLS SNI اسکن کرده و سریع‌ترین آی‌پی بدون فیلتر را جایگزین می‌کند.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        IpProvider.entries.forEach { prov ->
                            FilterChip(
                                selected = selectedProvider == prov,
                                onClick = { selectedProvider = prov },
                                label = { Text(prov.titleFa) }
                            )
                        }
                    }

                    val providerRanges = remember(selectedProvider) {
                        com.example.network.CleanIpScanner.defaultRangesFor(selectedProvider)
                    }
                    Text(
                        text = "انتخاب رنج‌های ${selectedProvider.titleFa} (خالی = همه رنج‌های رسمی):",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        FilterChip(
                            selected = selectedRanges.isEmpty(),
                            onClick = { selectedRanges = emptySet() },
                            label = { Text("همه (${providerRanges.size} رنج)") }
                        )
                        providerRanges.forEach { cidr ->
                            val isSel = cidr in selectedRanges
                            FilterChip(
                                selected = isSel,
                                onClick = {
                                    selectedRanges = if (isSel) selectedRanges - cidr else selectedRanges + cidr
                                },
                                label = {
                                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                        Text(cidr, style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily))
                                    }
                                }
                            )
                        }
                    }

                    OutlinedTextField(
                        value = customPrefix,
                        onValueChange = { customPrefix = it },
                        label = {
                            Text(
                                if (selectedProvider == IpProvider.GOOGLE)
                                    "رنج یا CIDR دلخواه گوگل (مثلاً 142.250.0.0/15, 172.217.0.0/16)"
                                else
                                    "رنج یا CIDR دلخواه کلودفلر (مثلاً 104.16.0.0/13, 172.64.0.0/13)"
                            )
                        },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    Text(
                        text = "تعداد آی‌پی برای اسکن:",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        listOf(100, 240, 500, 1000, 2000).forEach { preset ->
                            FilterChip(
                                selected = scanCountText.toIntOrNull() == preset,
                                onClick = { scanCountText = preset.toString() },
                                label = { Text("$preset") }
                            )
                        }
                        OutlinedTextField(
                            value = scanCountText,
                            onValueChange = { v -> scanCountText = v.filter { it.isDigit() }.take(4) },
                            label = { Text("دلخواه") },
                            singleLine = true,
                            modifier = Modifier.width(96.dp)
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = {
                                if (scanProgress.isScanning) onStopScan()
                                else {
                                    val combinedRanges = (selectedRanges.toList() + customPrefix.split(',', ';', '\n').map { it.trim() }.filter { it.isNotBlank() })
                                        .distinct()
                                        .joinToString(",")
                                    val count = scanCountText.toIntOrNull()?.coerceIn(10, 5000) ?: 240
                                    onStartScan(selectedProvider, combinedRanges, count)
                                }
                            },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("scan_clean_ip_button")
                        ) {
                            Icon(AppIcons.Radar, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(if (scanProgress.isScanning) "توقف اسکن" else "شروع استخراج آی‌پی تمیز")
                        }
                    }

                    if (scanProgress.isScanning) {
                        val frac = if (scanProgress.totalCount > 0) {
                            scanProgress.scannedCount.toFloat() / scanProgress.totalCount.toFloat()
                        } else 0f
                        LinearProgressIndicator(progress = { frac }, modifier = Modifier.fillMaxWidth())
                        Text(
                            text = "بررسی ${scanProgress.scannedCount} از ${scanProgress.totalCount} آی‌پی • یافت‌شده سالم: ${scanProgress.foundCount}",
                            style = MaterialTheme.typography.labelSmall,
                            color = CyanSecondary
                        )
                    }

                    val activeIp = if (selectedProvider == IpProvider.GOOGLE) settings.activeCleanGoogleIp else settings.activeCleanCfIp
                    if (activeIp.isNotBlank()) {
                        Surface(
                            shape = MaterialTheme.shapes.small,
                            color = MaterialTheme.colorScheme.primaryContainer
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 8.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "آی‌پی فعال فعلی:",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                    Text(
                                        text = activeIp,
                                        style = MaterialTheme.typography.labelLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "تست ریکرسورهای DNS (DoH / UDP)",
                            style = MaterialTheme.typography.titleSmall
                        )
                        OutlinedButton(
                            onClick = onTestDnsResolvers,
                            enabled = !isTestingDns,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp)
                        ) {
                            Text(if (isTestingDns) "در حال تست..." else "تست سلامت DNS")
                        }
                    }
                    if (dnsResults.isNotEmpty()) {
                        dnsResults.forEach { d ->
                            val stColor = when {
                                d.ok -> EmeraldPrimary
                                d.poisoned -> AmberWarning
                                else -> RoseError
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(d.name, style = MaterialTheme.typography.bodySmall)
                                Text(
                                    text = when {
                                        d.ok -> "سالم (${d.latencyMs}ms)"
                                        d.poisoned -> "مسموم (10.10.34.x)"
                                        else -> "قطع"
                                    },
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                    color = stColor
                                )
                            }
                        }
                    }
                }
            }
        }

        items(filteredIps, key = { it.ip }) { item ->
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onApplyCleanIp(item.ip, selectedProvider) },
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(
                    1.dp,
                    if (item.isSelected) EmeraldPrimary else MaterialTheme.colorScheme.outline
                )
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Icon(
                            imageVector = AppIcons.CheckCircle,
                            contentDescription = null,
                            tint = if (item.isSelected) EmeraldPrimary else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(20.dp)
                        )
                        Column {
                            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                Text(
                                    text = item.ip,
                                    style = MaterialTheme.typography.titleMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                            Text(
                                text = "نوسان ${item.jitterMs} ms • TLS SNI تاییدشده",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = "${item.latencyMs} ms",
                            style = MaterialTheme.typography.labelLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = if (item.latencyMs < 220) AzarakhshSuccess else AmberWarning
                        )
                        if (!item.isSelected) {
                            TextButton(onClick = { onApplyCleanIp(item.ip, selectedProvider) }) {
                                Text("اعمال")
                            }
                        }
                    }
                }
            }
        }
    }
}



@Composable
private fun AddConfigTypeMenuDialog(
    onDismiss: () -> Unit,
    onImportClipboard: () -> Unit,
    onGenerate20Vless: () -> Unit,
    onAddVlessManual: () -> Unit,
    onAddByType: (EndpointType) -> Unit,
    onOpenImportBox: () -> Unit,
    onAddSubscription: () -> Unit = {}
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth(0.92f)
                .heightIn(max = 580.dp),
            shape = RoundedCornerShape(18.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant),
            tonalElevation = 6.dp
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        "افزودن کانفیگ",
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold)
                    )
                    TextButton(onClick = onDismiss, contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)) {
                        Text("بستن")
                    }
                }

                Column(
                    modifier = Modifier
                        .weight(1f, fill = false)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text("دسترسی سریع", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        MenuGridTile(
                            modifier = Modifier.weight(1f),
                            title = "از کلیپ‌بورد",
                            subtitle = "vless / sub / azx",
                            accent = EmeraldPrimary,
                            onClick = onImportClipboard
                        )
                        MenuGridTile(
                            modifier = Modifier.weight(1f),
                            title = "چسباندن متن",
                            subtitle = "لینک یا لیست",
                            accent = MaterialTheme.colorScheme.primary,
                            onClick = onOpenImportBox
                        )
                    }
                    MenuGridTile(
                        modifier = Modifier.fillMaxWidth(),
                        title = "افزودن ساب‌اسکریپشن (لینک اشتراک)",
                        subtitle = "ساخت دسته‌بندی مجزا + آپدیت خودکار",
                        accent = androidx.compose.ui.graphics.Color(0xFF0891B2),
                        onClick = onAddSubscription
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        MenuGridTile(
                            modifier = Modifier.weight(1f),
                            title = "افزودن دستی VLESS",
                            subtitle = "XHTTP / REALITY / Vision / WS",
                            accent = EmeraldPrimary,
                            onClick = onAddVlessManual
                        )
                        MenuGridTile(
                            modifier = Modifier.weight(1f),
                            title = "۲۶ کانفیگ کلودفلر",
                            subtitle = "استک با آی‌پی تمیز",
                            accent = CyanSecondary,
                            onClick = onGenerate20Vless
                        )
                    }

                    HorizontalDivider(modifier = Modifier.padding(vertical = 2.dp))
                    Text("سایر پروتکل‌ها", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        MenuGridTile(
                            modifier = Modifier.weight(1f),
                            title = "اسکریپت گوگل (GAS)",
                            subtitle = "رله اضطراری",
                            accent = EmeraldPrimary,
                            onClick = { onAddByType(EndpointType.GAS_SCRIPT) }
                        )
                        MenuGridTile(
                            modifier = Modifier.weight(1f),
                            title = "ورکر TGX",
                            subtitle = "تلگرام هیبریدی",
                            accent = EmeraldPrimary,
                            onClick = { onAddByType(EndpointType.HYBRID_BRIDGE) }
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        MenuGridTile(
                            modifier = Modifier.weight(1f),
                            title = "ورکر کلودفلر (CF-WS)",
                            subtitle = "workers.dev",
                            accent = CyanSecondary,
                            onClick = { onAddByType(EndpointType.CF_WORKER_WS) }
                        )
                        MenuGridTile(
                            modifier = Modifier.weight(1f),
                            title = "وایرگارد (WG)",
                            subtitle = "فایل .conf آذرخش",
                            accent = EmeraldPrimary,
                            onClick = { onAddByType(EndpointType.WIREGUARD) }
                        )
                    }
                    MenuGridTile(
                        modifier = Modifier.fillMaxWidth(),
                        title = "تونل DNS (DNSTT)",
                        subtitle = "عبور از محدودیت‌ها روی بستر DNS",
                        accent = AmberWarning,
                        onClick = { onAddByType(EndpointType.DNSTT) }
                    )
                }
            }
        }
    }
}

@Composable
private fun MenuGridTile(
    modifier: Modifier = Modifier,
    title: String,
    subtitle: String,
    accent: androidx.compose.ui.graphics.Color,
    onClick: () -> Unit
) {
    Surface(
        modifier = modifier.clickable(onClick = onClick),
        shape = RoundedCornerShape(11.dp),
        color = accent.copy(alpha = 0.08f),
        border = BorderStroke(1.dp, accent.copy(alpha = 0.28f))
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 9.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                title,
                style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                subtitle,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

/**
 * Jitter-free, compact VLESS Editor Dialog with pinned header/footer and stable IME handling.
 */
@Composable
private fun VlessEditorDialog(
    initial: ServerEndpointEntity?,
    onDismiss: () -> Unit,
    onCopyLink: (String) -> Unit,
    onSave: (id: Long, name: String, url: String, sni: String, cleanIp: String, weight: Int) -> Unit
) {
    val parsed = remember(initial?.url) { initial?.let { VlessConfigParser.parseLink(it.url) } }

    var remark by remember { mutableStateOf(initial?.name?.ifBlank { parsed?.name ?: "" } ?: (parsed?.name ?: "VLESS-Config")) }
    var address by remember { mutableStateOf(parsed?.host ?: "") }
    var portText by remember { mutableStateOf((parsed?.port ?: 443).toString()) }
    var uuid by remember { mutableStateOf(parsed?.uuid ?: UUID.randomUUID().toString()) }
    val unsupportedNote = remember(parsed) { parsed?.let { VlessConfigParser.unsupportedReason(it) } }
    var network by remember {
        mutableStateOf(
            when (val t = parsed?.p("type")?.lowercase().orEmpty()) {
                "raw" -> "tcp"
                "splithttp" -> "xhttp"
                "tcp", "ws", "httpupgrade", "grpc", "xhttp" -> t
                else -> "ws"
            }
        )
    }
    var hostHdr by remember { mutableStateOf(parsed?.p("host") ?: "") }
    var path by remember { mutableStateOf(parsed?.p("path")?.ifBlank { "/ws" } ?: "/ws") }
    var xhttpMode by remember { mutableStateOf(parsed?.p("mode")?.ifBlank { "auto" } ?: "auto") }
    var xhttpExtra by remember { mutableStateOf(parsed?.p("extra") ?: "") }
    var flow by remember {
        mutableStateOf(
            when (val f = parsed?.p("flow")?.lowercase().orEmpty()) {
                "xtls-rprx-vision", "xtls-rprx-vision-udp443" -> "xtls-rprx-vision"
                "", "none" -> ""
                else -> f
            }
        )
    }
    var encryption by remember { mutableStateOf(parsed?.p("encryption")?.ifBlank { "none" } ?: "none") }
    var serviceName by remember { mutableStateOf(parsed?.p("serviceName")?.ifBlank { "GunService" } ?: "GunService") }
    var security by remember {
        mutableStateOf(
            when (parsed?.p("security")?.lowercase()) {
                null, "" -> if (parsed == null) "tls" else "none"
                "none" -> "none"
                "reality" -> "reality"
                else -> "tls"
            }
        )
    }
    var sni by remember { mutableStateOf(parsed?.p("sni")?.ifBlank { initial?.customSniHost ?: "" } ?: (initial?.customSniHost ?: "")) }
    var fp by remember { mutableStateOf(parsed?.p("fp")?.ifBlank { "chrome" } ?: "chrome") }
    var pbk by remember { mutableStateOf(parsed?.p("pbk") ?: "") }
    var sid by remember { mutableStateOf(parsed?.p("sid") ?: "") }
    var spx by remember { mutableStateOf(parsed?.p("spx") ?: "") }
    var pqv by remember { mutableStateOf(parsed?.p("pqv") ?: "") }
    var alpn by remember { mutableStateOf(parsed?.p("alpn")?.ifBlank { "http/1.1" } ?: "http/1.1") }
    var allowInsecure by remember { mutableStateOf(parsed?.p("allowInsecure") == "1" || parsed?.p("insecure") == "1") }
    var cleanIp by remember { mutableStateOf(initial?.customCleanIp ?: "") }
    var weightText by remember { mutableStateOf((initial?.weight ?: 1).toString()) }

    fun buildVlessUri(): String {
        fun enc(v: String) = URLEncoder.encode(v, "UTF-8")
        val port = portText.toIntOrNull()?.takeIf { it in 1..65535 } ?: 443
        val cleanAddr = address.trim().ifBlank { cleanIp.trim() }.ifBlank { "104.16.12.34" }
        val params = mutableListOf<String>()
        params += "encryption=${enc(encryption.trim().ifBlank { "none" })}"
        params += "security=${enc(security)}"
        params += "type=${enc(network)}"
        if (network == "tcp" && (security == "tls" || security == "reality") && flow.isNotBlank()) {
            params += "flow=${enc(flow.trim())}"
        }
        if (security == "tls") {
            if (sni.isNotBlank()) params += "sni=${enc(sni.trim())}"
            if (fp.isNotBlank()) params += "fp=${enc(fp.trim())}"
            if (alpn.isNotBlank()) params += "alpn=${enc(alpn.trim())}"
            if (allowInsecure) params += "allowInsecure=1"
        } else if (security == "reality") {
            if (sni.isNotBlank()) params += "sni=${enc(sni.trim())}"
            params += "fp=${enc(fp.trim().ifBlank { "chrome" })}"
            if (pbk.isNotBlank()) params += "pbk=${enc(pbk.trim())}"
            if (sid.isNotBlank()) params += "sid=${enc(sid.trim())}"
            if (spx.isNotBlank()) params += "spx=${enc(spx.trim())}"
            if (pqv.isNotBlank()) params += "pqv=${enc(pqv.trim())}"
        }
        if (network == "ws" || network == "httpupgrade" || network == "xhttp") {
            if (hostHdr.isNotBlank()) params += "host=${enc(hostHdr.trim())}"
            val defaultPath = if (network == "xhttp") "/" else "/ws"
            params += "path=${enc(path.trim().ifBlank { defaultPath })}"
            if (network == "xhttp") {
                params += "mode=${enc(xhttpMode.trim().ifBlank { "auto" })}"
                if (xhttpExtra.isNotBlank()) params += "extra=${enc(xhttpExtra.trim())}"
            }
        } else if (network == "grpc") {
            params += "serviceName=${enc(serviceName.trim().ifBlank { "GunService" })}"
            params += "mode=gun"
        }
        val formattedAddr = if (cleanAddr.contains(':') && !cleanAddr.startsWith("[")) "[$cleanAddr]" else cleanAddr
        return "vless://${uuid.trim()}@$formattedAddr:$port?${params.joinToString("&")}#${enc(remark.ifBlank { "VLESS" })}"
    }

    val uuidValid = remember(uuid) {
        Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$").matches(uuid.trim())
    }
    val portValid = portText.toIntOrNull()?.let { it in 1..65535 } == true
    val canSave = uuidValid && portValid && (address.isNotBlank() || cleanIp.isNotBlank())

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth(0.94f)
                .imePadding()
                .heightIn(max = 580.dp),
            shape = RoundedCornerShape(18.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant),
            tonalElevation = 6.dp
        ) {
            Column(modifier = Modifier.padding(14.dp)) {
                // Pinned Header
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        if (initial == null) "افزودن VLESS" else "ویرایش VLESS",
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold)
                    )
                    Surface(
                        onClick = { onCopyLink(buildVlessUri()) },
                        shape = RoundedCornerShape(8.dp),
                        color = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f))
                    ) {
                        Text(
                            "کپی لینک",
                            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                        )
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                // Stable Scrollable Body (does not jitter header/footer when keyboard opens)
                Column(
                    modifier = Modifier
                        .weight(1f, fill = false)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (unsupportedNote != null) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = AmberWarning.copy(alpha = 0.12f),
                            border = BorderStroke(1.dp, AmberWarning.copy(alpha = 0.35f))
                        ) {
                            Text(
                                "توجه: $unsupportedNote",
                                style = MaterialTheme.typography.labelSmall,
                                color = AmberWarning,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                            )
                        }
                    }

                    OutlinedTextField(
                        value = remark,
                        onValueChange = { remark = it },
                        label = { Text("نام کانفیگ") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = address,
                            onValueChange = { address = it },
                            label = { Text("آدرس / IP") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = portText,
                            onValueChange = { portText = it.filter { c -> c.isDigit() } },
                            label = { Text("پورت") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            singleLine = true,
                            modifier = Modifier.width(84.dp)
                        )
                    }
                    OutlinedTextField(
                        value = uuid,
                        onValueChange = { uuid = it },
                        label = { Text("UUID") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = encryption,
                        onValueChange = { encryption = it },
                        label = { Text("Encryption (پیش‌فرض: none)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    Text("ترنسپورت و امنیت", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        listOf("ws", "xhttp", "tcp", "httpupgrade", "grpc").forEach { net ->
                            FilterChip(
                                selected = network == net,
                                onClick = {
                                    if (net == "xhttp" && path == "/ws") path = "/"
                                    else if ((net == "ws" || net == "httpupgrade") && path == "/") path = "/ws"
                                    network = net
                                },
                                label = { Text(net.uppercase(), style = MaterialTheme.typography.labelSmall) }
                            )
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("tls", "reality", "none").forEach { sec ->
                            FilterChip(
                                selected = security == sec,
                                onClick = { security = sec },
                                label = { Text(sec.uppercase(), style = MaterialTheme.typography.labelSmall) }
                            )
                        }
                    }

                    if (network == "tcp" && (security == "tls" || security == "reality")) {
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            listOf("" to "بدون Flow", "xtls-rprx-vision" to "Vision").forEach { (valFlow, labelFlow) ->
                                FilterChip(
                                    selected = flow == valFlow,
                                    onClick = { flow = valFlow },
                                    label = { Text(labelFlow, style = MaterialTheme.typography.labelSmall) }
                                )
                            }
                        }
                    }

                    if (network == "ws" || network == "httpupgrade" || network == "xhttp") {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = hostHdr,
                                onValueChange = { hostHdr = it },
                                label = { Text("Host") },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                            OutlinedTextField(
                                value = path,
                                onValueChange = { path = it },
                                label = { Text("Path") },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                        }
                        if (network == "xhttp") {
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf("auto", "packet-up", "stream-up", "stream-one").forEach { m ->
                                    FilterChip(
                                        selected = xhttpMode == m,
                                        onClick = { xhttpMode = m },
                                        label = { Text(m, style = MaterialTheme.typography.labelSmall) }
                                    )
                                }
                            }
                            OutlinedTextField(
                                value = xhttpExtra,
                                onValueChange = { xhttpExtra = it },
                                label = { Text("XHTTP Extra (JSON اختیاری)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                    } else if (network == "grpc") {
                        OutlinedTextField(
                            value = serviceName,
                            onValueChange = { serviceName = it },
                            label = { Text("Service Name") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    if (security == "tls") {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = sni,
                                onValueChange = { sni = it },
                                label = { Text("SNI") },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                            OutlinedTextField(
                                value = alpn,
                                onValueChange = { alpn = it },
                                label = { Text("ALPN") },
                                singleLine = true,
                                modifier = Modifier.weight(0.7f)
                            )
                            OutlinedTextField(
                                value = fp,
                                onValueChange = { fp = it },
                                label = { Text("FP") },
                                singleLine = true,
                                modifier = Modifier.weight(0.6f)
                            )
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked = allowInsecure, onCheckedChange = { allowInsecure = it })
                            Text("Allow Insecure", style = MaterialTheme.typography.bodySmall)
                        }
                    } else if (security == "reality") {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = sni,
                                onValueChange = { sni = it },
                                label = { Text("SNI (هدف)") },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                            OutlinedTextField(
                                value = fp,
                                onValueChange = { fp = it },
                                label = { Text("Fingerprint") },
                                singleLine = true,
                                modifier = Modifier.weight(0.8f)
                            )
                        }
                        OutlinedTextField(
                            value = pbk,
                            onValueChange = { pbk = it },
                            label = { Text("Public Key (pbk)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = sid,
                                onValueChange = { sid = it },
                                label = { Text("Short ID") },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                            OutlinedTextField(
                                value = spx,
                                onValueChange = { spx = it },
                                label = { Text("SpiderX") },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                        }
                        OutlinedTextField(
                            value = pqv,
                            onValueChange = { pqv = it },
                            label = { Text("MLDSA65 Verify / pqv (اختیاری)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = cleanIp,
                            onValueChange = { cleanIp = it },
                            label = { Text("آی‌پی تمیز (اختیاری)") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = weightText,
                            onValueChange = { weightText = it.filter { c -> c.isDigit() } },
                            label = { Text("وزن") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            singleLine = true,
                            modifier = Modifier.width(72.dp)
                        )
                    }

                    if (!uuidValid) {
                        Text("UUID معتبر نیست", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
                    }
                    if (!portValid) {
                        Text("پورت باید بین ۱ تا ۶۵۵۳۵ باشد", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                // Pinned Footer
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(onClick = onDismiss) { Text("انصراف") }
                    Spacer(modifier = Modifier.width(6.dp))
                    Button(
                        enabled = canSave,
                        onClick = {
                            val uri = buildVlessUri()
                            onSave(
                                initial?.id ?: 0L,
                                remark.ifBlank { "VLESS" },
                                uri,
                                sni.trim(),
                                cleanIp.trim(),
                                weightText.toIntOrNull() ?: 1
                            )
                        }
                    ) { Text("ذخیره") }
                }
            }
        }
    }
}

@Composable
private fun AddEditServerDialog(
    initial: ServerEndpointEntity?,
    presetType: EndpointType? = null,
    defaultSecret: String,
    onDismiss: () -> Unit,
    onSave: (Long, String, String, String, EndpointType, String, String, Int) -> Unit
) {
    var name by remember { mutableStateOf(initial?.name ?: "") }
    var url by remember { mutableStateOf(initial?.url ?: "") }
    var secret by remember { mutableStateOf(initial?.secretKey ?: defaultSecret) }
    val type = initial?.endpointType ?: presetType ?: EndpointType.GAS_SCRIPT
    var sni by remember { mutableStateOf(initial?.customSniHost ?: "") }
    var cleanIp by remember { mutableStateOf(initial?.customCleanIp ?: "") }
    var weightText by remember { mutableStateOf((initial?.weight ?: 1).toString()) }
    var wgObfuscate by remember { mutableStateOf(initial?.secretKey != "OBF=0") }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth(0.94f)
                .imePadding()
                .heightIn(max = 560.dp),
            shape = RoundedCornerShape(18.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant),
            tonalElevation = 6.dp
        ) {
            Column(modifier = Modifier.padding(14.dp)) {
                // Pinned Header
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (initial == null) "افزودن ${type.labelFa}" else "ویرایش ${type.labelFa}",
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = MaterialTheme.colorScheme.primaryContainer
                    ) {
                        Text(
                            text = type.badge,
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontFamily = JetBrainsMonoFontFamily,
                                fontWeight = FontWeight.Bold
                            ),
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                        )
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                // Stable Scrollable Body (pinned header & footer never jitter on keyboard open)
                Column(
                    modifier = Modifier
                        .weight(1f, fill = false)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text("نام دلخواه") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    if (type == EndpointType.WIREGUARD) {
                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            OutlinedTextField(
                                value = url,
                                onValueChange = { url = it },
                                label = { Text("WireGuard (.conf)") },
                                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                singleLine = false,
                                minLines = 3,
                                maxLines = 5,
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.weight(1f).clickable { wgObfuscate = !wgObfuscate }
                            ) {
                                Checkbox(checked = wgObfuscate, onCheckedChange = { wgObfuscate = it })
                                Text("مبهم‌سازی ضد DPI آذرخش", style = MaterialTheme.typography.bodySmall)
                            }
                            OutlinedTextField(
                                value = weightText,
                                onValueChange = { weightText = it.filter { c -> c.isDigit() } },
                                label = { Text("وزن") },
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                singleLine = true,
                                modifier = Modifier.width(72.dp)
                            )
                        }
                    } else {
                        OutlinedTextField(
                            value = url,
                            onValueChange = { url = it },
                            label = {
                                Text(
                                    when (type) {
                                        EndpointType.GAS_SCRIPT -> "لینک Web App گوگل (.../exec)"
                                        EndpointType.CF_WORKER_WS -> "آدرس ورکر کلودفلر (https://...workers.dev)"
                                        EndpointType.HYBRID_BRIDGE -> "آدرس ورکر TGX (https://...workers.dev)"
                                        EndpointType.DNSTT -> "دامنه NS (مثلاً t.example.com)"
                                        else -> "آدرس سرور"
                                    }
                                )
                            },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = secret,
                            onValueChange = { secret = it },
                            label = { Text(if (type == EndpointType.DNSTT) "Public Key (Hex)" else "کلید امنیتی (TUNNEL_SECRET)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = cleanIp,
                                onValueChange = { cleanIp = it },
                                label = { Text("آی‌پی تمیز (اختیاری)") },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                            OutlinedTextField(
                                value = weightText,
                                onValueChange = { weightText = it.filter { c -> c.isDigit() } },
                                label = { Text("وزن") },
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                singleLine = true,
                                modifier = Modifier.width(72.dp)
                            )
                        }
                        if (type != EndpointType.GAS_SCRIPT) {
                            OutlinedTextField(
                                value = sni,
                                onValueChange = { sni = it },
                                label = { Text(if (type == EndpointType.DNSTT) "DoH / DoT / UDP" else "SNI جعلی (اختیاری)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                // Pinned Footer
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(onClick = onDismiss) { Text("انصراف") }
                    Spacer(modifier = Modifier.width(6.dp))
                    Button(
                        onClick = {
                            val finalUrl = if (type == EndpointType.WIREGUARD) com.example.network.WgConfigParser.normalizeConfig(url) else url
                            val finalName = if (type == EndpointType.WIREGUARD && name.isBlank()) {
                                "WG " + com.example.network.WgConfigParser.extractEndpoint(finalUrl).substringBeforeLast(":").ifBlank { "Server" }
                            } else name
                            val finalSecret = if (type == EndpointType.WIREGUARD) (if (wgObfuscate) "OBF=1" else "OBF=0") else secret
                            val finalSni = if (type == EndpointType.WIREGUARD) (if (wgObfuscate) "AZX-WG" else "WG") else sni
                            onSave(
                                initial?.id ?: 0L,
                                finalName,
                                finalUrl,
                                finalSecret,
                                type,
                                finalSni,
                                if (type == EndpointType.WIREGUARD) "" else cleanIp,
                                weightText.toIntOrNull() ?: 1
                            )
                        }
                    ) { Text("ذخیره") }
                }
            }
        }
    }
}

@Composable
private fun ImportConfigDialog(
    onDismiss: () -> Unit,
    onImport: (String) -> Unit
) {
    var raw by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("وارد کردن کانفیگ اشتراک") },
        text = {
            OutlinedTextField(
                value = raw,
                onValueChange = { raw = it },
                label = { Text("azarakhsh:// ، vless:// ، dnstt:// ، کانفیگ WireGuard (.conf) یا JSON") },
                minLines = 3,
                maxLines = 5,
                modifier = Modifier.fillMaxWidth()
            )
        },
        confirmButton = {
            Button(onClick = { onImport(raw) }) { Text("افزودن") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("لغو") }
        }
    )
}

@Composable
internal fun ProxyIpCard(
    settings: BypassSettings,
    onSave: (String, String) -> Unit
) {
    var country by remember(settings.proxyIpCountry) { mutableStateOf(settings.proxyIpCountry) }
    var custom by remember(settings.proxyIpCustom) { mutableStateOf(settings.proxyIpCustom) }
    var expanded by remember { mutableStateOf(false) }
    val dirty = country != settings.proxyIpCountry || custom.trim() != settings.proxyIpCustom
    val activeLabel = ProxyIpCatalog.resolve(settings).ifBlank { "لیست پیش‌فرض ورکر" }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, if (expanded) CyanSecondary.copy(alpha = 0.45f) else MaterialTheme.colorScheme.outline)
    ) {
        Column {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { expanded = !expanded }
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text("ProxyIP ورکر کلودفلر", style = MaterialTheme.typography.titleMedium)
                    if (!expanded) {
                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            Text(
                                text = activeLabel,
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = CyanSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
                if (dirty && !expanded) {
                    Text("ذخیره‌نشده", style = MaterialTheme.typography.labelSmall, color = AmberWarning)
                }
                Icon(
                    imageVector = if (expanded) AppIcons.ExpandLess else AppIcons.ExpandMore,
                    contentDescription = if (expanded) "بستن" else "باز کردن",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        "برای مقصدهایی که پشت کلودفلر هستن، ورکر از این ProxyIP استفاده می‌کنه. کشور دلخواه رو انتخاب کن یا آی‌پی/دامنه خودت رو بنویس.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        FilterChip(
                            selected = country == "AUTO",
                            onClick = { country = "AUTO" },
                            label = { Text("خودکار") }
                        )
                        ProxyIpCatalog.countries.forEach { c ->
                            FilterChip(
                                selected = country == c.code,
                                onClick = { country = c.code },
                                label = { Text(c.flag + " " + c.nameFa) }
                            )
                        }
                    }
                    OutlinedTextField(
                        value = custom,
                        onValueChange = { custom = it },
                        label = { Text("ProxyIP دلخواه (اختیاری)") },
                        supportingText = { Text("با کاما جدا کن، مثلاً 1.2.3.4:443") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text(
                        text = "فعال: " + ProxyIpCatalog.resolve(settings.copy(proxyIpCountry = country, proxyIpCustom = custom)).ifBlank { "لیست پیش‌فرض ورکر" },
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = CyanSecondary
                    )
                    Button(
                        onClick = { onSave(country, custom) },
                        enabled = dirty,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("ذخیره ProxyIP") }
                }
            }
        }
    }
}


@Composable
private fun SubscriptionInfoBanner(
    sub: SubscriptionEntity,
    isUpdating: Boolean,
    onUpdate: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    val accent = androidx.compose.ui.graphics.Color(0xFF0891B2)
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surface,
        tonalElevation = 2.dp,
        shadowElevation = 2.dp,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.22f))
    ) {
        Column(
            modifier = Modifier
                .background(
                    androidx.compose.ui.graphics.Brush.horizontalGradient(
                        listOf(accent.copy(alpha = 0.08f), androidx.compose.ui.graphics.Color.Transparent)
                    )
                )
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(8.dp)
                                .clip(CircleShape)
                                .background(accent)
                        )
                        Text(
                            sub.name,
                            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = accent.copy(alpha = 0.12f)
                        ) {
                            Text(
                                "${sub.serverCount} کانفیگ",
                                style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                                color = accent,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                            )
                        }
                    }
                    val updatedLabel = if (sub.lastUpdatedMs <= 0L) {
                        "هنوز آپدیت نشده"
                    } else {
                        val diffMin = ((System.currentTimeMillis() - sub.lastUpdatedMs) / 60_000L).coerceAtLeast(0L)
                        when {
                            diffMin < 1L -> "هم‌اکنون آپدیت شده"
                            diffMin < 60L -> "$diffMin دقیقه پیش"
                            diffMin < 1440L -> "${diffMin / 60L} ساعت پیش"
                            else -> "${diffMin / 1440L} روز پیش"
                        }
                    }
                    Text(
                        updatedLabel + if (sub.autoUpdateEnabled) " • آپدیت خودکار" else "",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalAlignment = Alignment.CenterVertically) {
                    Surface(
                        shape = CircleShape,
                        color = accent.copy(alpha = 0.10f)
                    ) {
                        IconButton(onClick = onUpdate, enabled = !isUpdating, modifier = Modifier.size(32.dp)) {
                            Icon(AppIcons.Sync, contentDescription = "آپدیت", tint = accent, modifier = Modifier.size(17.dp))
                        }
                    }
                    Surface(
                        shape = CircleShape,
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f)
                    ) {
                        IconButton(onClick = onEdit, modifier = Modifier.size(32.dp)) {
                            Icon(AppIcons.Edit, contentDescription = "ویرایش", tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(16.dp))
                        }
                    }
                    Surface(
                        shape = CircleShape,
                        color = RoseError.copy(alpha = 0.10f)
                    ) {
                        IconButton(onClick = onDelete, modifier = Modifier.size(32.dp)) {
                            Icon(AppIcons.Delete, contentDescription = "حذف", tint = RoseError, modifier = Modifier.size(16.dp))
                        }
                    }
                }
            }
            if (sub.totalBytes > 0L || sub.expireEpochSec > 0L) {
                val usedBytes = (sub.uploadBytes.coerceAtLeast(0L) + sub.downloadBytes.coerceAtLeast(0L))
                val ratio = if (sub.totalBytes > 0L) (usedBytes.toFloat() / sub.totalBytes.toFloat()).coerceIn(0f, 1f) else 0f
                val pct = (ratio * 100f).toInt().coerceIn(0, 100)
                val barColor = when {
                    ratio >= 0.95f -> RoseError
                    ratio >= 0.80f -> AmberWarning
                    else -> accent
                }
                val (expiryDateStr, daysLeftLabel, expiryColor) = if (sub.expireEpochSec > 0L) {
                    val sdf = java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US)
                    val dateStr = sdf.format(java.util.Date(sub.expireEpochSec * 1000L))
                    val daysLeft = ((sub.expireEpochSec * 1000L - System.currentTimeMillis()) / 86_400_000L)
                    when {
                        daysLeft < 0 -> Triple(dateStr, "منقضی شده", RoseError)
                        daysLeft == 0L -> Triple(dateStr, "امروز", AmberWarning)
                        daysLeft <= 3L -> Triple(dateStr, "$daysLeft روز مانده", AmberWarning)
                        else -> Triple(dateStr, "$daysLeft روز مانده", MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                } else Triple("", "", MaterialTheme.colorScheme.onSurfaceVariant)

                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            if (sub.totalBytes > 0L) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                        Text(
                                            text = "${formatSubBytes(usedBytes)} / ${formatSubBytes(sub.totalBytes)}",
                                            style = MaterialTheme.typography.labelMedium.copy(
                                                fontFamily = JetBrainsMonoFontFamily,
                                                fontWeight = FontWeight.Bold
                                            ),
                                            color = barColor
                                        )
                                    }
                                    Surface(
                                        shape = RoundedCornerShape(6.dp),
                                        color = barColor.copy(alpha = 0.14f)
                                    ) {
                                        Text(
                                            text = "$pct%",
                                            style = MaterialTheme.typography.labelSmall.copy(
                                                fontFamily = JetBrainsMonoFontFamily,
                                                fontWeight = FontWeight.SemiBold
                                            ),
                                            color = barColor,
                                            modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                                        )
                                    }
                                }
                            } else {
                                Spacer(modifier = Modifier.width(1.dp))
                            }
                            if (expiryDateStr.isNotEmpty()) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                                ) {
                                    Text(
                                        text = daysLeftLabel,
                                        style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                                        color = expiryColor
                                    )
                                    Text(
                                        text = "• $expiryDateStr",
                                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                        if (sub.totalBytes > 0L) {
                            LinearProgressIndicator(
                                progress = { ratio },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(6.dp)
                                    .clip(RoundedCornerShape(3.dp)),
                                color = barColor,
                                trackColor = MaterialTheme.colorScheme.surfaceVariant
                            )
                        }
                    }
                }
            }
            if (sub.lastError.isNotBlank()) {
                Text(
                    "خطای آخرین آپدیت: ${sub.lastError}",
                    style = MaterialTheme.typography.labelSmall,
                    color = RoseError
                )
            }
        }
    }
}

@Composable
private fun SubscriptionEditorDialog(
    initial: SubscriptionEntity?,
    onDismiss: () -> Unit,
    onSave: (name: String, url: String, autoUpdate: Boolean) -> Unit
) {
    var name by remember { mutableStateOf(initial?.name ?: "") }
    var url by remember { mutableStateOf(initial?.url ?: "") }
    var autoUpdate by remember { mutableStateOf(initial?.autoUpdateEnabled ?: true) }
    val valid = url.trim().startsWith("http://", ignoreCase = true) || url.trim().startsWith("https://", ignoreCase = true)

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier.fillMaxWidth(0.92f),
            shape = RoundedCornerShape(18.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant),
            tonalElevation = 6.dp
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    if (initial == null) "افزودن ساب‌اسکریپشن" else "ویرایش ساب‌اسکریپشن",
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold)
                )
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("نام پروفایل / دسته‌بندی (اختیاری)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it },
                    label = { Text("لینک ساب‌اسکریپشن (https://...)") },
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = autoUpdate, onCheckedChange = { autoUpdate = it })
                    Text("آپدیت خودکار دوره‌ای", style = MaterialTheme.typography.bodySmall)
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(onClick = onDismiss) { Text("انصراف") }
                    Spacer(modifier = Modifier.width(8.dp))
                    Button(
                        onClick = { onSave(name.trim().ifBlank { "ساب‌اسکریپشن" }, url.trim(), autoUpdate) },
                        enabled = valid
                    ) {
                        Text(if (initial == null) "افزودن و دریافت" else "ذخیره")
                    }
                }
            }
        }
    }
}

private fun formatSubBytes(bytes: Long): String {
    val b = bytes.coerceAtLeast(0L).toDouble()
    return when {
        b >= 1_073_741_824.0 -> String.format(java.util.Locale.US, "%.2f GB", b / 1_073_741_824.0)
        b >= 1_048_576.0 -> String.format(java.util.Locale.US, "%.1f MB", b / 1_048_576.0)
        b >= 1_024.0 -> String.format(java.util.Locale.US, "%.1f KB", b / 1_024.0)
        else -> "${bytes.coerceAtLeast(0L)} B"
    }
}
