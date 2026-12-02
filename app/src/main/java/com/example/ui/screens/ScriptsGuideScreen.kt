package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.core.scripts.ScriptTemplates
import androidx.compose.ui.text.style.TextOverflow
import com.example.ui.components.AppIcons
import com.example.ui.components.PerAppProxyDialog
import com.example.ui.theme.CyanSecondary
import com.example.ui.theme.EmeraldPrimary
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import com.example.ui.theme.IosExpandVisibility
import com.example.ui.theme.IosMotion
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.iosPressScale
import com.example.ui.viewmodel.CfDeployUiState

@Composable
fun ScriptsGuideScreen(
    secretKey: String,
    onRegenerateSecret: () -> Unit,
    cfDeployState: CfDeployUiState = CfDeployUiState(),
    savedCfTokens: List<com.example.data.model.CfTokenEntry> = emptyList(),
    onSaveCfToken: (String) -> Unit = {},
    onDeleteCfToken: (String) -> Unit = {},
    onDeployCloudflareWorker: (apiToken: String, scriptName: String, isTgx: Boolean) -> Unit = { _, _, _ -> },
    onDeployAntiDpiWorker: (apiToken: String, scriptName: String, customDomain: String) -> Unit = { _, _, _ -> },
    darkTheme: Boolean = true,
    onToggleDarkTheme: () -> Unit = {},
    cleanIps: List<com.example.data.local.CleanIpEntity> = emptyList(),
    settings: com.example.data.model.BypassSettings = com.example.data.model.BypassSettings(),
    scanProgress: com.example.network.ScanProgress = com.example.network.ScanProgress(),
    dnsResults: List<com.example.network.CleanIpScanner.DnsResolverStatus> = emptyList(),
    isTestingDns: Boolean = false,
    onTestDnsResolvers: () -> Unit = {},
    onStartCleanIpScan: (com.example.data.model.IpProvider, String, Int) -> Unit = { _, _, _ -> },
    onStopCleanIpScan: () -> Unit = {},
    onApplyCleanIp: (String, com.example.data.model.IpProvider) -> Unit = { _, _ -> },
    onSetProxyIp: (String, String) -> Unit = { _, _ -> },
    onToggleKeepAlive: (Boolean) -> Unit = {},
    onToggleWgPortRoam: (Boolean) -> Unit = {},
    onToggleTlsFrag: (Boolean) -> Unit = {},
    onUpdateFragmentConfig: (String, String, String, String) -> Unit = { _, _, _, _ -> },
    onToggleXrayMux: (Boolean) -> Unit = {},
    onUpdateMuxConfig: (Int, Int, String) -> Unit = { _, _, _ -> },
    onUpdateDnsttConfig: (Boolean, Boolean, Int, Int, Int, String) -> Unit = { _, _, _, _, _, _ -> },
    onToggleXrayFakeDns: (Boolean) -> Unit = {},
    onToggleXrayAutoSwitch: (Boolean) -> Unit = {},
    onToggleSubAutoUpdate: (Boolean) -> Unit = {},
    onSetSubIntervalHours: (Int) -> Unit = {},
    onToggleSubUpdateOnStart: (Boolean) -> Unit = {},
    onTogglePerAppProxy: (Boolean) -> Unit = {},
    onSetPerAppBypassMode: (Boolean) -> Unit = {},
    onTogglePerAppPackage: (String) -> Unit = {},
    onClearPerAppPackages: () -> Unit = {},
    onOpenReports: () -> Unit = {},
    logsCount: Int = 0,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val clipboard = LocalClipboardManager.current
    val uriHandler = LocalUriHandler.current
    var sectionTab by remember { mutableIntStateOf(0) } // 0 = تنظیمات، 1 = اسکریپت و دیپلوی، 2 = راهنما
    var cfApiToken by remember(savedCfTokens.firstOrNull()?.token) {
        mutableStateOf(savedCfTokens.firstOrNull()?.token.orEmpty())
    }
    var cfWorkerName by remember { mutableStateOf("edge-cache") }
    var tgxWorkerName by remember { mutableStateOf("tgx-edge") }
    var selectedScriptType by remember { mutableIntStateOf(0) } // 0 = GAS, 1 = CF-WS, 2 = TGX
    var enableEncryption by remember { mutableStateOf(true) }
    var enableGzip by remember { mutableStateOf(true) }
    var showScanner by remember { mutableStateOf(false) }
    var showPerAppDialog by remember { mutableStateOf(false) }
    var showFragAdvanced by remember { mutableStateOf(false) }
    var showMuxAdvanced by remember { mutableStateOf(false) }
    var expandXraySection by remember { mutableStateOf(false) }
    var expandWgSection by remember { mutableStateOf(false) }
    var expandDnsttSection by remember { mutableStateOf(false) }
    var dnsttAdaptiveInput by remember(settings.dnsttAdaptiveMobile) { mutableStateOf(settings.dnsttAdaptiveMobile) }
    var dnsttPreScanInput by remember(settings.dnsttPreScanEnabled) { mutableStateOf(settings.dnsttPreScanEnabled) }
    var dnsttEncInput by remember(settings.dnsttEncryptionMethod) { mutableIntStateOf(settings.dnsttEncryptionMethod) }
    var dnsttCompressInput by remember(settings.dnsttCompressionType) { mutableIntStateOf(settings.dnsttCompressionType) }
    var dnsttMaxResInput by remember(settings.dnsttMaxActiveResolvers) { mutableStateOf(settings.dnsttMaxActiveResolvers.toString()) }
    var dnsttResolversInput by remember(settings.dnsttCustomResolvers) { mutableStateOf(settings.dnsttCustomResolvers) }
    var expandNetworkSection by remember { mutableStateOf(false) }
    var fragPacketsInput by remember(settings.fragmentPackets) { mutableStateOf(settings.fragmentPackets) }
    var fragLengthInput by remember(settings.fragmentLength) { mutableStateOf(settings.fragmentLength) }
    var fragIntervalInput by remember(settings.fragmentInterval) { mutableStateOf(settings.fragmentInterval) }
    var fragMaxSplitInput by remember(settings.fragmentMaxSplit) { mutableStateOf(settings.fragmentMaxSplit) }
    var muxConcInput by remember(settings.xrayMuxConcurrency) { mutableStateOf(settings.xrayMuxConcurrency.toString()) }
    var muxXudpInput by remember(settings.xrayMuxXudpConcurrency) { mutableStateOf(settings.xrayMuxXudpConcurrency.toString()) }
    var muxUdp443Input by remember(settings.xrayMuxProxyUdp443) { mutableStateOf(settings.xrayMuxProxyUdp443) }

    val codeText = remember(selectedScriptType, secretKey, enableEncryption, enableGzip) {
        when (selectedScriptType) {
            0 -> ScriptTemplates.generateGoogleAppsScript(secretKey, enableEncryption, enableGzip)
            1 -> ScriptTemplates.generateCloudflareWorkerScript(secretKey)
            else -> ScriptTemplates.generateTgxWorkerScript(secretKey)
        }
    }

    val guideSteps = remember {
        listOf(
            "گام ۱: ساخت پروژه جدید در Google Apps Script" to
                "به نشانی script.google.com بروید و New Project را بزنید. هیچ نیازی به خرید سرور مجازی (VPS) نیست و کل اجرا روی زیرساخت گوگل انجام می‌شود.",
            "گام ۲: کپی کد تولیدشده با کلید اختصاصی" to
                "کد «اسکریپت گوگل (Code.gs)» را از تب «اسکریپت و دیپلوی» با کلید امنیتی یکتای خود کپی کرده و جایگزین محتوای پیش‌فرض Code.gs کنید.",
            "گام ۳: انتشار (Deploy) به صورت Web App" to
                "از منوی بالا Deploy > New deployment > Web app را انتخاب کنید. گزینه Execute as را روی Me و Who has access را روی Anyone بگذارید و لینک خروجی (/exec) را کپی کنید.",
            "گام ۴: مصرف موازی چند اسکریپت" to
                "می‌توانید با چند اکانت یا چند پروژه مختلف، ۳ تا ۵ اسکریپت گوگل بسازید و همه را در بخش «سرورها» اضافه کنید تا سرعت و پایداری چندبرابر شود.",
            "گام ۵ (پیشرفته): ورکر کلودفلر مخصوص روشن کردن سایفون" to
                "برای ترافیک غیر وب (تلگرام، SSH، SOCKS5 کامل) کد «ورکر کلودفلر (worker.js)» را در پنل رایگان Cloudflare Workers قرار دهید تا استریم دوطرفه TCP-over-WebSocket فعال شود.",
            "گام ۶ (قطعی کامل): تونل TGX روی همان ورکر" to
                "ورکر کلودفلر بالا هر دو کار را انجام می‌دهد (وب‌سوکت و TGX)؛ فقط یک ورکر بسازید. این نسخه هر مقصدی را برای TGX مجاز می‌کند تا «تونل کامل TCP» کار کند، پس کلید را محرمانه نگه دارید. برای پایداری بیشتر می‌توانید Durable Object با نام binding برابر TGX و کلاس TgxSession اضافه کنید (اختیاری).",
            "گام ۷: استخراج آی‌پی تمیز و اتصال" to
                "در تب تنظیمات از «اسکنر آی‌پی تمیز» استفاده کنید تا آی‌پی‌های بدون فیلتر خودکار پیدا شوند؛ سپس به صفحه اصلی برگردید و با یک دکمه متصل شوید."
        )
    }

    Column(modifier = modifier.fillMaxSize()) {
        // Top clean 3-tab switcher
        SingleChoiceSegmentedButtonRow(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp)
        ) {
            SegmentedButton(
                selected = sectionTab == 0,
                onClick = { sectionTab = 0 },
                shape = SegmentedButtonDefaults.itemShape(index = 0, count = 3)
            ) {
                Text("تنظیمات", maxLines = 1, style = MaterialTheme.typography.labelMedium)
            }
            SegmentedButton(
                selected = sectionTab == 1,
                onClick = { sectionTab = 1 },
                shape = SegmentedButtonDefaults.itemShape(index = 1, count = 3)
            ) {
                Text("اسکریپت", maxLines = 1, style = MaterialTheme.typography.labelMedium)
            }
            SegmentedButton(
                selected = sectionTab == 2,
                onClick = { sectionTab = 2 },
                shape = SegmentedButtonDefaults.itemShape(index = 2, count = 3)
            ) {
                Text("راهنما", maxLines = 1, style = MaterialTheme.typography.labelMedium)
            }
        }

        AnimatedContent(
            targetState = sectionTab,
            transitionSpec = {
                val forward = targetState >= initialState
                (slideInHorizontally(IosMotion.silkySpring()) { w -> if (forward) w / 5 else -w / 5 } +
                    fadeIn(tween(220, easing = IosMotion.EaseOut)))
                    .togetherWith(
                        slideOutHorizontally(IosMotion.silkySpring()) { w -> if (forward) -w / 7 else w / 7 } +
                            fadeOut(tween(150, easing = IosMotion.EaseOut))
                    )
            },
            label = "settingsSubTab"
        ) { activeSubTab ->
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 2.dp, bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            when (activeSubTab) {
                // TAB 0: Clean categorized Settings (General + Protocol Accordions)
                0 -> {
                    item {
                        SectionHeader(title = "تنظیمات عمومی")
                    }
                    item {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = MaterialTheme.shapes.large,
                            color = MaterialTheme.colorScheme.surface,
                            border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
                        ) {
                            Column(modifier = Modifier.fillMaxWidth()) {
                                // Theme toggle
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .iosPressScale(pressedScale = 0.985f, haptic = true) { onToggleDarkTheme() }
                                        .padding(horizontal = 14.dp, vertical = 10.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                                    ) {
                                        Surface(
                                            shape = RoundedCornerShape(10.dp),
                                            color = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                                            modifier = Modifier.size(34.dp)
                                        ) {
                                            Box(contentAlignment = Alignment.Center) {
                                                Icon(
                                                    imageVector = if (darkTheme) AppIcons.DarkMode else AppIcons.LightMode,
                                                    contentDescription = null,
                                                    tint = MaterialTheme.colorScheme.primary,
                                                    modifier = Modifier.size(18.dp)
                                                )
                                            }
                                        }
                                        Column {
                                            Text(
                                                "تم برنامه",
                                                style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold)
                                            )
                                            Text(
                                                if (darkTheme) "حالت تیره مونوکروم فعال است" else "حالت روشن فعال است",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                    }
                                    Switch(
                                        checked = darkTheme,
                                        onCheckedChange = null,
                                        modifier = Modifier.testTag("theme_toggle_button")
                                    )
                                }

                                HorizontalDivider(modifier = Modifier.padding(horizontal = 14.dp), color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

                                // Keep-Alive
                                SettingsSwitchRow(
                                    icon = AppIcons.Bolt,
                                    title = "اتصال دائمی (Keep-Alive)",
                                    subtitle = "پایش دوره‌ای و سوئیچ خودکار به سرور سالم",
                                    checked = settings.adaptiveKeepAlive,
                                    onCheckedChange = onToggleKeepAlive
                                )

                                HorizontalDivider(modifier = Modifier.padding(horizontal = 14.dp), color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

                                // Logs & Diagnostics
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .iosPressScale(pressedScale = 0.985f, haptic = true, onClick = onOpenReports)
                                        .padding(horizontal = 14.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Row(
                                        modifier = Modifier.weight(1f),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                                    ) {
                                        Surface(
                                            shape = RoundedCornerShape(10.dp),
                                            color = CyanSecondary.copy(alpha = 0.12f),
                                            modifier = Modifier.size(34.dp)
                                        ) {
                                            Box(contentAlignment = Alignment.Center) {
                                                Icon(
                                                    imageVector = AppIcons.Terminal,
                                                    contentDescription = null,
                                                    tint = CyanSecondary,
                                                    modifier = Modifier.size(18.dp)
                                                )
                                            }
                                        }
                                        Column {
                                            Text(
                                                text = "لاگ‌گیری و تشخیص خطا",
                                                style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold)
                                            )
                                            Text(
                                                text = "مشاهده لاگ کامل و آمار ترافیک ($logsCount لاگ)",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                    }
                                    Surface(
                                        shape = RoundedCornerShape(8.dp),
                                        color = CyanSecondary.copy(alpha = 0.14f)
                                    ) {
                                        Text(
                                            text = "باز کردن",
                                            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                                            color = CyanSecondary,
                                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                                        )
                                    }
                                }
                            }
                        }
                    }

                    // Per-App Proxy Card
                    item {
                        Surface(
                            modifier = Modifier.fillMaxWidth().animateContentSize(IosMotion.sizeSpring()),
                            shape = MaterialTheme.shapes.large,
                            color = MaterialTheme.colorScheme.surface,
                            border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(bottom = if (settings.perAppProxyEnabled) 12.dp else 0.dp)
                            ) {
                                SettingsSwitchRow(
                                    icon = AppIcons.Hub,
                                    title = "تفکیک برنامه‌ها (Per-App Proxy)",
                                    subtitle = if (settings.perAppProxyEnabled) {
                                        val modeTxt = if (settings.perAppBypassMode) "دور زدن" else "فقط از تونل"
                                        "$modeTxt • ${settings.perAppPackages.size} برنامه"
                                    } else "همه برنامه‌ها از تونل عبور می‌کنند",
                                    checked = settings.perAppProxyEnabled,
                                    onCheckedChange = onTogglePerAppProxy
                                )
                                IosExpandVisibility(visible = settings.perAppProxyEnabled) {
                                    Column {
                                        HorizontalDivider(modifier = Modifier.padding(horizontal = 14.dp), color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = 14.dp, vertical = 10.dp),
                                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            FilterChip(
                                                selected = settings.perAppBypassMode,
                                                onClick = { onSetPerAppBypassMode(true) },
                                                label = { Text("دور زدن انتخاب‌شده‌ها", style = MaterialTheme.typography.labelSmall) },
                                                modifier = Modifier.weight(1f)
                                            )
                                            FilterChip(
                                                selected = !settings.perAppBypassMode,
                                                onClick = { onSetPerAppBypassMode(false) },
                                                label = { Text("فقط انتخاب‌شده‌ها", style = MaterialTheme.typography.labelSmall) },
                                                modifier = Modifier.weight(1f)
                                            )
                                        }
                                        OutlinedButton(
                                            onClick = { showPerAppDialog = true },
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = 14.dp)
                                        ) {
                                            Text("انتخاب برنامه‌ها (${settings.perAppPackages.size})")
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Subscription Card
                    item {
                        Surface(
                            modifier = Modifier.fillMaxWidth().animateContentSize(IosMotion.sizeSpring()),
                            shape = MaterialTheme.shapes.large,
                            color = MaterialTheme.colorScheme.surface,
                            border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
                        ) {
                            Column(modifier = Modifier.fillMaxWidth()) {
                                SettingsSwitchRow(
                                    icon = AppIcons.Sync,
                                    title = "آپدیت خودکار ساب‌اسکریپشن",
                                    subtitle = if (settings.subAutoUpdateEnabled) "هر ${settings.subUpdateIntervalHours} ساعت در پس‌زمینه" else "غیرفعال",
                                    checked = settings.subAutoUpdateEnabled,
                                    onCheckedChange = onToggleSubAutoUpdate
                                )
                                IosExpandVisibility(visible = settings.subAutoUpdateEnabled) {
                                    Column {
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = 14.dp, vertical = 6.dp),
                                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            listOf(1 to "۱ س", 6 to "۶ س", 12 to "۱۲ س", 24 to "۲۴ س").forEach { (hrs, lbl) ->
                                                FilterChip(
                                                    selected = settings.subUpdateIntervalHours == hrs,
                                                    onClick = { onSetSubIntervalHours(hrs) },
                                                    label = { Text(lbl, style = MaterialTheme.typography.labelSmall) },
                                                    modifier = Modifier.weight(1f)
                                                )
                                            }
                                        }
                                        HorizontalDivider(modifier = Modifier.padding(horizontal = 14.dp), color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                                        SettingsSwitchRow(
                                            icon = AppIcons.Bolt,
                                            title = "آپدیت هنگام باز شدن اپ",
                                            subtitle = "دریافت خودکار کانفیگ‌های جدید در شروع برنامه",
                                            checked = settings.subUpdateOnStart,
                                            onCheckedChange = onToggleSubUpdateOnStart
                                        )
                                    }
                                }
                            }
                        }
                    }

                    item {
                        SectionHeader(title = "تنظیمات اختصاصی هر وی‌پی‌ان")
                    }

                    // Accordion 0: DNSTT / Azarakhsh DNS Tunnel
                    item {
                        val encLabel = when (settings.dnsttEncryptionMethod) {
                            0 -> "بدون رمز"
                            1 -> "XOR"
                            2 -> "ChaCha20"
                            3 -> "AES-128"
                            4 -> "AES-192"
                            else -> "AES-256"
                        }
                        val compLabel = when (settings.dnsttCompressionType) {
                            1 -> "ZSTD"
                            2 -> "LZ4"
                            3 -> "ZLIB"
                            else -> "بدون فشرده‌سازی"
                        }
                        val dnsttSummary = buildList {
                            if (settings.dnsttAdaptiveMobile) add("بلک‌اوت موبایل")
                            if (settings.dnsttPreScanEnabled) add("اسکن خودکار")
                            add(encLabel)
                            add("حداکثر ${settings.dnsttMaxActiveResolvers} رزولور")
                        }.joinToString(" • ")

                        SettingsAccordionCard(
                            icon = AppIcons.Radar,
                            title = "تونل DNS (DNSTT / هسته آذرخش)",
                            subtitle = dnsttSummary,
                            expanded = expandDnsttSection,
                            onToggleExpand = { expandDnsttSection = !expandDnsttSection }
                        ) {
                            SettingsSwitchRow(
                                icon = AppIcons.Tune,
                                title = "پروفایل بلک‌اوت و موبایل (Adaptive)",
                                subtitle = "تکثیر متعادل بسته، کاهش مصرف باتری و جلوگیری از محدودیت اپراتور",
                                checked = dnsttAdaptiveInput,
                                onCheckedChange = {
                                    dnsttAdaptiveInput = it
                                    onUpdateDnsttConfig(
                                        it,
                                        dnsttPreScanInput,
                                        dnsttEncInput,
                                        dnsttCompressInput,
                                        dnsttMaxResInput.toIntOrNull() ?: settings.dnsttMaxActiveResolvers,
                                        dnsttResolversInput
                                    )
                                }
                            )
                            HorizontalDivider(modifier = Modifier.padding(horizontal = 14.dp), color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                            SettingsSwitchRow(
                                icon = AppIcons.Radar,
                                title = "اسکن خودکار رزولورهای زنده (ایران + عمومی)",
                                subtitle = "تست کوئری TXT تصادفی و حذف IPهای مسموم قبل از اتصال",
                                checked = dnsttPreScanInput,
                                onCheckedChange = {
                                    dnsttPreScanInput = it
                                    onUpdateDnsttConfig(
                                        dnsttAdaptiveInput,
                                        it,
                                        dnsttEncInput,
                                        dnsttCompressInput,
                                        dnsttMaxResInput.toIntOrNull() ?: settings.dnsttMaxActiveResolvers,
                                        dnsttResolversInput
                                    )
                                }
                            )
                            HorizontalDivider(modifier = Modifier.padding(horizontal = 14.dp), color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                            Column(
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    text = "الگوریتم رمزنگاری تانل",
                                    style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                                    listOf(1 to "XOR", 2 to "ChaCha20", 3 to "AES-128", 5 to "AES-256", 0 to "خاموش").forEach { (id, label) ->
                                        FilterChip(
                                            selected = dnsttEncInput == id,
                                            onClick = { dnsttEncInput = id },
                                            label = { Text(label, style = MaterialTheme.typography.labelSmall, maxLines = 1) }
                                        )
                                    }
                                }
                                Text(
                                    text = "فشرده‌سازی داده ($compLabel)",
                                    style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                                    listOf(0 to "خاموش", 1 to "ZSTD", 2 to "LZ4", 3 to "ZLIB").forEach { (id, label) ->
                                        FilterChip(
                                            selected = dnsttCompressInput == id,
                                            onClick = { dnsttCompressInput = id },
                                            label = { Text(label, style = MaterialTheme.typography.labelSmall, maxLines = 1) }
                                        )
                                    }
                                }
                                OutlinedTextField(
                                    value = dnsttMaxResInput,
                                    onValueChange = { dnsttMaxResInput = it.filter { ch -> ch.isDigit() } },
                                    label = { Text("حداکثر رزولور فعال همزمان (1..20)", style = MaterialTheme.typography.labelSmall) },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth()
                                )
                                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                    OutlinedTextField(
                                        value = dnsttResolversInput,
                                        onValueChange = { dnsttResolversInput = it },
                                        label = { Text("رزولورهای دلخواه (کاما جدا، اختیاری)", style = MaterialTheme.typography.labelSmall) },
                                        placeholder = { Text("178.22.122.100,10.202.10.202,1.1.1.1", style = MaterialTheme.typography.labelSmall) },
                                        singleLine = true,
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                }
                                Button(
                                    onClick = {
                                        onUpdateDnsttConfig(
                                            dnsttAdaptiveInput,
                                            dnsttPreScanInput,
                                            dnsttEncInput,
                                            dnsttCompressInput,
                                            dnsttMaxResInput.toIntOrNull() ?: settings.dnsttMaxActiveResolvers,
                                            dnsttResolversInput
                                        )
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("ذخیره تنظیمات DNSTT")
                                }
                            }
                        }
                    }

                    // Accordion 1: Xray / VLESS
                    item {
                        val xraySummary = buildList {
                            if (settings.tlsFragmentation) add("Fragment")
                            if (settings.xrayMuxEnabled) add("Mux")
                            if (settings.xrayFakeDnsEnabled) add("FakeDNS")
                            if (settings.xrayAutoSwitchEnabled) add("LeastPing")
                        }.ifEmpty { listOf("حالت استاندارد") }.joinToString(" • ")

                        SettingsAccordionCard(
                            icon = AppIcons.Bolt,
                            title = "هسته Xray / VLESS",
                            subtitle = xraySummary,
                            expanded = expandXraySection,
                            onToggleExpand = { expandXraySection = !expandXraySection }
                        ) {
                            SettingsSwitchRow(
                                icon = AppIcons.Tune,
                                title = "فرگمنت TLS / REALITY (finalmask)",
                                subtitle = "پکت=${settings.fragmentPackets} • طول=${settings.fragmentLength} • تاخیر=${settings.fragmentInterval}",
                                checked = settings.tlsFragmentation,
                                onCheckedChange = onToggleTlsFrag
                            )
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .iosPressScale(pressedScale = 0.985f) { showFragAdvanced = !showFragAdvanced }
                                    .padding(horizontal = 14.dp, vertical = 6.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = if (showFragAdvanced) "بستن تنظیمات دقیق فرگمنت" else "تنظیمات دقیق فرگمنت",
                                    style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                                    color = MaterialTheme.colorScheme.primary
                                )
                                Icon(
                                    imageVector = if (showFragAdvanced) AppIcons.ExpandLess else AppIcons.ExpandMore,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(16.dp)
                                )
                            }
                            IosExpandVisibility(visible = showFragAdvanced) {
                                Column(
                                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        OutlinedTextField(
                                            value = fragPacketsInput,
                                            onValueChange = { fragPacketsInput = it },
                                            label = { Text("Packets", style = MaterialTheme.typography.labelSmall) },
                                            singleLine = true,
                                            modifier = Modifier.weight(1f)
                                        )
                                        OutlinedTextField(
                                            value = fragLengthInput,
                                            onValueChange = { fragLengthInput = it },
                                            label = { Text("Length", style = MaterialTheme.typography.labelSmall) },
                                            singleLine = true,
                                            modifier = Modifier.weight(1f)
                                        )
                                    }
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        OutlinedTextField(
                                            value = fragIntervalInput,
                                            onValueChange = { fragIntervalInput = it },
                                            label = { Text("Interval (ms)", style = MaterialTheme.typography.labelSmall) },
                                            singleLine = true,
                                            modifier = Modifier.weight(1f)
                                        )
                                        OutlinedTextField(
                                            value = fragMaxSplitInput,
                                            onValueChange = { fragMaxSplitInput = it },
                                            label = { Text("MaxSplit", style = MaterialTheme.typography.labelSmall) },
                                            singleLine = true,
                                            modifier = Modifier.weight(1f)
                                        )
                                    }
                                    Button(
                                        onClick = { onUpdateFragmentConfig(fragPacketsInput, fragLengthInput, fragIntervalInput, fragMaxSplitInput) },
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text("ذخیره تنظیمات فرگمنت")
                                    }
                                }
                            }

                            HorizontalDivider(modifier = Modifier.padding(horizontal = 14.dp), color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

                            SettingsSwitchRow(
                                icon = AppIcons.Bolt,
                                title = "مالتی‌پلکس Xray (Mux + XUDP)",
                                subtitle = "Concurrency=${settings.xrayMuxConcurrency} • XUDP=${settings.xrayMuxXudpConcurrency} • UDP443=${settings.xrayMuxProxyUdp443}",
                                checked = settings.xrayMuxEnabled,
                                onCheckedChange = onToggleXrayMux
                            )
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .iosPressScale(pressedScale = 0.985f) { showMuxAdvanced = !showMuxAdvanced }
                                    .padding(horizontal = 14.dp, vertical = 6.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = if (showMuxAdvanced) "بستن تنظیمات دقیق Mux" else "تنظیمات دقیق Mux / XUDP",
                                    style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                                    color = MaterialTheme.colorScheme.primary
                                )
                                Icon(
                                    imageVector = if (showMuxAdvanced) AppIcons.ExpandLess else AppIcons.ExpandMore,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(16.dp)
                                )
                            }
                            IosExpandVisibility(visible = showMuxAdvanced) {
                                Column(
                                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        OutlinedTextField(
                                            value = muxConcInput,
                                            onValueChange = { muxConcInput = it.filter(Char::isDigit) },
                                            label = { Text("Concurrency", style = MaterialTheme.typography.labelSmall) },
                                            singleLine = true,
                                            modifier = Modifier.weight(1f)
                                        )
                                        OutlinedTextField(
                                            value = muxXudpInput,
                                            onValueChange = { muxXudpInput = it.filter(Char::isDigit) },
                                            label = { Text("XUDP Conc", style = MaterialTheme.typography.labelSmall) },
                                            singleLine = true,
                                            modifier = Modifier.weight(1f)
                                        )
                                    }
                                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf("reject", "allow", "skip").forEach { mode ->
                                            FilterChip(
                                                selected = muxUdp443Input == mode,
                                                onClick = { muxUdp443Input = mode },
                                                label = { Text("UDP443: $mode", style = MaterialTheme.typography.labelSmall) },
                                                modifier = Modifier.weight(1f)
                                            )
                                        }
                                    }
                                    Button(
                                        onClick = {
                                            onUpdateMuxConfig(
                                                muxConcInput.toIntOrNull() ?: 8,
                                                muxXudpInput.toIntOrNull() ?: 16,
                                                muxUdp443Input
                                            )
                                        },
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text("ذخیره تنظیمات Mux")
                                    }
                                }
                            }

                            HorizontalDivider(modifier = Modifier.padding(horizontal = 14.dp), color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

                            SettingsSwitchRow(
                                icon = AppIcons.Dns,
                                title = "DNS سریع Xray (FakeDNS)",
                                subtitle = "پاسخ فوری DNS و جلوگیری از معطلی دامنه‌ها",
                                checked = settings.xrayFakeDnsEnabled,
                                onCheckedChange = onToggleXrayFakeDns
                            )

                            HorizontalDivider(modifier = Modifier.padding(horizontal = 14.dp), color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

                            SettingsSwitchRow(
                                icon = AppIcons.Speed,
                                title = "سوئیچ خودکار Xray (LeastPing)",
                                subtitle = "جابجایی خودکار بین سرورهای فعال بر اساس کمترین پینگ",
                                checked = settings.xrayAutoSwitchEnabled,
                                onCheckedChange = onToggleXrayAutoSwitch
                            )
                        }
                    }

                    // Accordion 2: WireGuard
                    item {
                        SettingsAccordionCard(
                            icon = AppIcons.Speed,
                            title = "موتور WireGuard",
                            subtitle = if (settings.wgPortRoamEnabled) "چرخش خودکار پورت UDP فعال" else "حالت استاندارد",
                            expanded = expandWgSection,
                            onToggleExpand = { expandWgSection = !expandWgSection }
                        ) {
                            SettingsSwitchRow(
                                icon = AppIcons.Speed,
                                title = "چرخش خودکار پورت وایرگارد",
                                subtitle = "تغییر پورت UDP در پس‌زمینه برای حفظ سرعت و عبور از محدودیت",
                                checked = settings.wgPortRoamEnabled,
                                onCheckedChange = onToggleWgPortRoam
                            )
                        }
                    }

                    // Accordion 3: Cloudflare, Google Script & Network
                    item {
                        SettingsAccordionCard(
                            icon = AppIcons.Dns,
                            title = "کلودفلر، گوگل و شبکه",
                            subtitle = "ProxyIP: ${settings.proxyIpCountry} • اسکنر آی‌پی تمیز و DNS",
                            expanded = expandNetworkSection,
                            onToggleExpand = { expandNetworkSection = !expandNetworkSection }
                        ) {
                            Column(
                                modifier = Modifier.padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                ProxyIpCard(settings = settings, onSave = onSetProxyIp)

                                OutlinedButton(
                                    onClick = { showScanner = !showScanner },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Icon(AppIcons.Radar, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(if (showScanner) "بستن اسکنر آی‌پی تمیز" else "اسکنر آی‌پی تمیز و تست DNS")
                                }

                                IosExpandVisibility(visible = showScanner) {
                                    Box(modifier = Modifier.heightIn(max = 520.dp)) {
                                        CleanIpScannerContent(
                                            cleanIps = cleanIps,
                                            settings = settings,
                                            scanProgress = scanProgress,
                                            dnsResults = dnsResults,
                                            isTestingDns = isTestingDns,
                                            onTestDnsResolvers = onTestDnsResolvers,
                                            onStartScan = onStartCleanIpScan,
                                            onStopScan = onStopCleanIpScan,
                                            onApplyCleanIp = onApplyCleanIp
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                // TAB 1: Script Generator & Cloudflare Auto-Deploy
                1 -> {
                    item {
                        SectionHeader(title = "کلید امنیتی و نوع اسکریپت")
                    }
                    item {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = MaterialTheme.shapes.large,
                            color = MaterialTheme.colorScheme.surface,
                            border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
                        ) {
                            Column(
                                modifier = Modifier.padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Surface(
                                    shape = MaterialTheme.shapes.small,
                                    color = MaterialTheme.colorScheme.surfaceVariant
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(horizontal = 12.dp, vertical = 10.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                "کلید رمزنگاری یکتا (TUNNEL_SECRET)",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                                Text(
                                                    text = secretKey,
                                                    style = MaterialTheme.typography.labelLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                                                    color = CyanSecondary
                                                )
                                            }
                                        }
                                        OutlinedButton(onClick = onRegenerateSecret) {
                                            Icon(AppIcons.AutoFix, contentDescription = null, modifier = Modifier.size(16.dp))
                                            Spacer(modifier = Modifier.width(4.dp))
                                            Text("جدید")
                                        }
                                    }
                                }

                                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                                    SegmentedButton(
                                        selected = selectedScriptType == 0,
                                        onClick = { selectedScriptType = 0 },
                                        shape = SegmentedButtonDefaults.itemShape(index = 0, count = 3)
                                    ) {
                                        Text("گوگل (GAS)", maxLines = 1)
                                    }
                                    SegmentedButton(
                                        selected = selectedScriptType == 1,
                                        onClick = { selectedScriptType = 1 },
                                        shape = SegmentedButtonDefaults.itemShape(index = 1, count = 3)
                                    ) {
                                        Text("کلودفلر (CF-WS)", maxLines = 1)
                                    }
                                    SegmentedButton(
                                        selected = selectedScriptType == 2,
                                        onClick = { selectedScriptType = 2 },
                                        shape = SegmentedButtonDefaults.itemShape(index = 2, count = 3)
                                    ) {
                                        Text("ورکر TGX", maxLines = 1)
                                    }
                                }

                                if (selectedScriptType == 0) {
                                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f))
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text("رمزنگاری HMAC-SHA256 CTR در اسکریپت", style = MaterialTheme.typography.bodyMedium)
                                        Switch(checked = enableEncryption, onCheckedChange = { enableEncryption = it })
                                    }
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text("فشرده‌سازی پاسخ GZIP برای شبکه ضعیف", style = MaterialTheme.typography.bodyMedium)
                                        Switch(checked = enableGzip, onCheckedChange = { enableGzip = it })
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            clipboard.setText(AnnotatedString(codeText))
                                            onShowMessage("کد Code.gs کپی شد؛ در script.google.com پیست و Deploy > Web app > Anyone بزنید")
                                            runCatching { uriHandler.openUri("https://script.google.com/home/start") }
                                        },
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text("کپی کد و باز کردن script.google.com")
                                    }
                                }
                            }
                        }
                    }

                    if (selectedScriptType == 1 || selectedScriptType == 2) {
                        item {
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = MaterialTheme.shapes.large,
                                color = MaterialTheme.colorScheme.surface,
                                border = BorderStroke(1.dp, EmeraldPrimary.copy(alpha = 0.55f))
                            ) {
                                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(
                                            text = if (selectedScriptType == 2) "دیپلوی خودکار ورکر TGX (جداگانه)" else "دیپلوی خودکار ورکر کلودفلر (CF-WS)",
                                            style = MaterialTheme.typography.titleSmall,
                                            color = EmeraldPrimary,
                                            modifier = Modifier.weight(1f)
                                        )
                                        OutlinedButton(
                                            onClick = {
                                                runCatching {
                                                    uriHandler.openUri("https://dash.cloudflare.com/profile/api-tokens")
                                                }.onFailure {
                                                    onShowMessage("مرورگر باز نشد: dash.cloudflare.com/profile/api-tokens")
                                                }
                                            },
                                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                        ) {
                                            Text("ساخت توکن", style = MaterialTheme.typography.labelMedium)
                                        }
                                    }
                                    Text(
                                        text = "در صفحه توکن‌ها روی Create Token ← Use template (قالب Edit Cloudflare Workers) بزنید، توکن را کپی و اینجا وارد کنید تا ورکر همراه با Durable Object و کلید فعلی خودکار ساخته و به سرورها اضافه شود.",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    OutlinedTextField(
                                        value = if (selectedScriptType == 2) tgxWorkerName else cfWorkerName,
                                        onValueChange = { if (selectedScriptType == 2) tgxWorkerName = it else cfWorkerName = it },
                                        label = { Text(if (selectedScriptType == 2) "نام ورکر TGX (مثلاً tgx-edge)" else "نام ورکر کلودفلر (مثلاً edge-cache)") },
                                        singleLine = true,
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        OutlinedTextField(
                                            value = cfApiToken,
                                            onValueChange = { cfApiToken = it },
                                            label = { Text("Cloudflare API Token") },
                                            singleLine = true,
                                            modifier = Modifier.weight(1f)
                                        )
                                        OutlinedButton(
                                            onClick = {
                                                val clip = clipboard.getText()?.text?.trim().orEmpty()
                                                if (clip.isNotEmpty()) cfApiToken = clip
                                                else onShowMessage("کلیپ‌بورد خالی است")
                                            }
                                        ) {
                                            Text("Paste")
                                        }
                                    }
                                    if (savedCfTokens.isNotEmpty()) {
                                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                            Text(
                                                text = "توکن‌های ذخیره‌شده کلودفلر (${savedCfTokens.size}):",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = CyanSecondary
                                            )
                                            savedCfTokens.forEach { entry ->
                                                Row(
                                                    modifier = Modifier.fillMaxWidth(),
                                                    verticalAlignment = Alignment.CenterVertically,
                                                    horizontalArrangement = Arrangement.SpaceBetween
                                                ) {
                                                    FilterChip(
                                                        selected = cfApiToken == entry.token,
                                                        onClick = { cfApiToken = entry.token },
                                                        label = {
                                                            Text(
                                                                text = entry.label.ifBlank { "Cloudflare" } + " (…${entry.token.takeLast(5)})",
                                                                style = MaterialTheme.typography.labelSmall
                                                            )
                                                        }
                                                    )
                                                    Text(
                                                        text = "حذف",
                                                        style = MaterialTheme.typography.labelSmall,
                                                        color = MaterialTheme.colorScheme.error,
                                                        modifier = Modifier
                                                            .clickable { onDeleteCfToken(entry.token) }
                                                            .padding(horizontal = 6.dp, vertical = 4.dp)
                                                    )
                                                }
                                            }
                                        }
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            onSaveCfToken(cfApiToken)
                                            onShowMessage("توکن کلودفلر ذخیره شد")
                                        },
                                        enabled = cfApiToken.trim().length >= 12,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text("ذخیره توکن", style = MaterialTheme.typography.labelMedium)
                                    }
                                    Button(
                                        onClick = {
                                            onDeployCloudflareWorker(
                                                cfApiToken,
                                                if (selectedScriptType == 2) tgxWorkerName else cfWorkerName,
                                                selectedScriptType == 2
                                            )
                                        },
                                        enabled = !cfDeployState.isDeploying && cfApiToken.isNotBlank(),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        if (cfDeployState.isDeploying) {
                                            CircularProgressIndicator(
                                                modifier = Modifier.size(16.dp),
                                                strokeWidth = 2.dp,
                                                color = MaterialTheme.colorScheme.onPrimary
                                            )
                                            Spacer(modifier = Modifier.width(8.dp))
                                        }
                                        Text(
                                            if (cfDeployState.isDeploying) "در حال دیپلوی..."
                                            else if (selectedScriptType == 2) "آپلود خودکار ورکر TGX"
                                            else "آپلود خودکار ورکر کلودفلر (CF-WS)"
                                        )
                                    }
                                    var cfCustomDomain by remember { mutableStateOf("") }
                                    OutlinedTextField(
                                        value = cfCustomDomain,
                                        onValueChange = { cfCustomDomain = it },
                                        label = { Text("دامین یا ساب‌دامین اختصاصی (اختیاری - مثل edge.domain.com)") },
                                        singleLine = true,
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                    OutlinedButton(
                                        onClick = {
                                            onDeployAntiDpiWorker(cfApiToken, cfWorkerName, cfCustomDomain)
                                        },
                                        enabled = !cfDeployState.isDeploying && cfApiToken.isNotBlank(),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text("آپلود خودکار ورکر ضد DPI (Trojan/VLESS + لاگ)", style = MaterialTheme.typography.labelMedium)
                                    }
                                    if (cfDeployState.statusText.isNotBlank()) {
                                        Text(
                                            text = cfDeployState.statusText,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = if (cfDeployState.isError) MaterialTheme.colorScheme.error else EmeraldPrimary
                                        )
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
                            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = when (selectedScriptType) {
                                            0 -> "Code.gs • اسکریپت گوگل"
                                            1 -> "worker-cfws.js • ورکر عادی کلودفلر"
                                            else -> "worker-tgx.js • ورکر اختصاصی TGX"
                                        },
                                        style = MaterialTheme.typography.labelLarge,
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                    Button(
                                        onClick = {
                                            clipboard.setText(AnnotatedString(codeText))
                                            onShowMessage("کد کامل با کلید اختصاصی کپی شد")
                                        },
                                        modifier = Modifier.testTag("copy_script_button")
                                    ) {
                                        Icon(AppIcons.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text("کپی کد")
                                    }
                                }

                                Surface(
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = MaterialTheme.shapes.small,
                                    color = MaterialTheme.colorScheme.background
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .heightIn(max = 112.dp)
                                            .clipToBounds()
                                    ) {
                                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                            Text(
                                                text = codeText,
                                                maxLines = 6,
                                                style = MaterialTheme.typography.labelSmall.copy(
                                                    fontFamily = JetBrainsMonoFontFamily,
                                                    fontSize = 11.sp,
                                                    lineHeight = 16.sp
                                                ),
                                                color = MaterialTheme.colorScheme.onSurface,
                                                modifier = Modifier
                                                    .horizontalScroll(rememberScrollState())
                                                    .padding(12.dp)
                                            )
                                        }
                                        Box(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .height(52.dp)
                                                .align(Alignment.BottomCenter)
                                                .background(
                                                    Brush.verticalGradient(
                                                        colors = listOf(
                                                            Color.Transparent,
                                                            MaterialTheme.colorScheme.background.copy(alpha = 0.85f),
                                                            MaterialTheme.colorScheme.background
                                                        )
                                                    )
                                                )
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                // TAB 2: Step-by-Step Guide
                else -> {
                    item {
                        SectionHeader(title = "راهنمای راه‌اندازی (قدم به قدم)")
                    }
                    itemsIndexed(guideSteps) { index, (title, body) ->
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = MaterialTheme.shapes.medium,
                            color = MaterialTheme.colorScheme.surface,
                            border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
                        ) {
                            Row(
                                modifier = Modifier.padding(14.dp),
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                                verticalAlignment = Alignment.Top
                            ) {
                                Surface(
                                    modifier = Modifier.size(28.dp),
                                    shape = CircleShape,
                                    color = MaterialTheme.colorScheme.primaryContainer
                                ) {
                                    Column(
                                        horizontalAlignment = Alignment.CenterHorizontally,
                                        verticalArrangement = Arrangement.Center
                                    ) {
                                        Text(
                                            text = "${index + 1}",
                                            style = MaterialTheme.typography.labelLarge,
                                            fontWeight = FontWeight.Bold,
                                            color = MaterialTheme.colorScheme.primary
                                        )
                                    }
                                }
                                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Text(text = title, style = MaterialTheme.typography.titleMedium)
                                    Text(
                                        text = body,
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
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
    if (showPerAppDialog) {
        PerAppProxyDialog(
            selectedPackages = settings.perAppPackages,
            bypassMode = settings.perAppBypassMode,
            onBypassModeChange = onSetPerAppBypassMode,
            onTogglePackage = onTogglePerAppPackage,
            onClearAll = onClearPerAppPackages,
            onDismiss = { showPerAppDialog = false }
        )
    }
}

@Composable
private fun SettingsAccordionCard(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    subtitle: String,
    expanded: Boolean,
    onToggleExpand: () -> Unit,
    content: @Composable () -> Unit
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .animateContentSize(IosMotion.sizeSpring()),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(
            0.7.dp,
            if (expanded) MaterialTheme.colorScheme.primary.copy(alpha = 0.45f)
            else MaterialTheme.colorScheme.outlineVariant
        )
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .iosPressScale(pressedScale = 0.985f, haptic = true, onClick = onToggleExpand)
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = if (expanded) MaterialTheme.colorScheme.primary.copy(alpha = 0.14f) else MaterialTheme.colorScheme.surfaceVariant,
                        modifier = Modifier.size(36.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = icon,
                                contentDescription = null,
                                tint = if (expanded) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                    Column {
                        Text(
                            text = title,
                            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = subtitle,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                Icon(
                    imageVector = if (expanded) AppIcons.ExpandLess else AppIcons.ExpandMore,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp)
                )
            }
            IosExpandVisibility(visible = expanded) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                    content()
                }
            }
        }
    }
}

@Composable
private fun SettingsSwitchRow(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .iosPressScale(pressedScale = 0.985f, haptic = true) { onCheckedChange(!checked) }
            .padding(horizontal = 14.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(
            modifier = Modifier.weight(1f),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = if (checked) MaterialTheme.colorScheme.primary.copy(alpha = 0.12f) else MaterialTheme.colorScheme.surfaceVariant,
                modifier = Modifier.size(34.dp)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = if (checked) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
            Column {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        Spacer(modifier = Modifier.width(8.dp))
        Switch(checked = checked, onCheckedChange = null)
    }
}

@Composable
private fun SectionHeader(title: String) {
    Text(
        text = title,
        style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(horizontal = 4.dp, vertical = 2.dp)
    )
}
