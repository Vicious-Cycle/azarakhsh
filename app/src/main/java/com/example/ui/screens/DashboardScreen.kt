package com.example.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.example.data.model.BypassSettings
import com.example.data.model.TunnelConnectionState
import com.example.data.model.TunnelTelemetry
import com.example.network.AppUsageItem
import com.example.network.DataUsageMonitor
import com.example.network.DomainUsageItem
import com.example.network.WgUsageSnapshot
import com.example.ui.components.AppIcons
import com.example.ui.components.PowerConnectOrb
import com.example.ui.components.RealTimeSpeedChart
import com.example.ui.components.formatBytesHuman
import com.example.ui.components.formatSpeedKbps
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.AzarakhshSuccess
import com.example.ui.theme.CyanSecondary
import com.example.ui.theme.EmeraldPrimary
import com.example.ui.theme.IosExpandVisibility
import com.example.ui.theme.IosMotion
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RoseError
import com.example.ui.theme.iosPressScale
import kotlinx.coroutines.delay
import java.util.Locale

@Composable
fun DashboardScreen(
    telemetry: TunnelTelemetry,
    settings: BypassSettings,
    wgUsage: WgUsageSnapshot = WgUsageSnapshot(),
    todayTunnelBytes: Long = 0L,
    todayObfsBytes: Long = 0L,
    appUsageList: List<AppUsageItem> = emptyList(),
    hasUsagePermission: Boolean = false,
    onPowerClick: () -> Unit,
    onRefreshUsage: () -> Unit = {},
    onToggleBypassApp: (String) -> Unit = {},
    onToggleTlsFrag: (Boolean) -> Unit = {},
    onToggleTgHybrid: (Boolean) -> Unit = {},
    onToggleTgHybridAllTraffic: (Boolean) -> Unit = {},
    onToggleCleanIp: (Boolean) -> Unit = {},
    onToggleVpnMode: (Boolean) -> Unit = {},
    isCaInstalled: Boolean = false,
    onInstallCa: () -> Unit = {},
    onNavigateToServers: () -> Unit,
    onNavigateToSettings: () -> Unit = {},
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val isConnected = telemetry.connectionState == TunnelConnectionState.CONNECTED
    val isLight = MaterialTheme.colorScheme.background.luminance() > 0.5f
    val cardElevation = if (isLight) 1.5.dp else 0.dp

    // 0 = Live Domains (from Go core), 1 = Today's Apps (from Android NetworkStatsManager)
    var usageTab by rememberSaveable { mutableIntStateOf(0) }

    LaunchedEffect(usageTab) {
        if (usageTab == 1) onRefreshUsage()
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. Compact Hero Connect Orb + Status Pill + Timer
        item {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 2.dp, bottom = 2.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                PowerConnectOrb(
                    state = telemetry.connectionState,
                    onClick = onPowerClick
                )

                Spacer(modifier = Modifier.height(6.dp))

                val targetStatusColor = when (telemetry.connectionState) {
                    TunnelConnectionState.CONNECTED -> AzarakhshSuccess
                    TunnelConnectionState.CONNECTING,
                    TunnelConnectionState.RECONNECTING -> AmberWarning
                    TunnelConnectionState.ERROR -> RoseError
                    else -> MaterialTheme.colorScheme.onSurfaceVariant
                }
                val statusColor by animateColorAsState(
                    targetValue = targetStatusColor,
                    animationSpec = tween(280, easing = IosMotion.EaseOut),
                    label = "statusColor"
                )

                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = statusColor.copy(alpha = 0.12f),
                    border = BorderStroke(0.6.dp, statusColor.copy(alpha = 0.35f))
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 5.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(8.dp)
                                .background(statusColor, CircleShape)
                        )
                        Text(
                            text = telemetry.connectionState.titleFa,
                            style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                            color = statusColor,
                            textAlign = TextAlign.Center
                        )
                        if (isConnected && telemetry.connectedSinceMs > 0L) {
                            Text(
                                text = "•",
                                style = MaterialTheme.typography.labelMedium,
                                color = statusColor.copy(alpha = 0.7f)
                            )
                            ConnectionDurationText(connectedSinceMs = telemetry.connectedSinceMs)
                        }
                    }
                }
            }
        }

        // 2. Active Server Selector Card + Settings shortcut
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .animateContentSize(IosMotion.sizeSpring())
                        .iosPressScale(pressedScale = 0.975f, haptic = true, onClick = onNavigateToServers),
                    shape = MaterialTheme.shapes.large,
                    color = MaterialTheme.colorScheme.surface,
                    shadowElevation = cardElevation,
                    border = BorderStroke(
                        0.8.dp,
                        if (isConnected) AzarakhshSuccess.copy(alpha = 0.45f) else MaterialTheme.colorScheme.outlineVariant
                    )
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            modifier = Modifier.weight(1f),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = if (isConnected) AzarakhshSuccess.copy(alpha = 0.14f) else MaterialTheme.colorScheme.surfaceVariant,
                                modifier = Modifier.size(40.dp)
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(
                                        imageVector = AppIcons.Hub,
                                        contentDescription = null,
                                        tint = if (isConnected) AzarakhshSuccess else MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(19.dp)
                                    )
                                }
                            }
                            Spacer(modifier = Modifier.width(12.dp))
                            Column {
                                val modeTag = if (wgUsage.running && wgUsage.mode.isNotBlank()) " • ${wgUsage.mode.uppercase(Locale.US)}" else ""
                                Text(
                                    text = "سرور فعال • ${telemetry.activeEndpointCount}$modeTag",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = telemetry.activeEndpointLabel,
                                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                                    color = MaterialTheme.colorScheme.onSurface,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Surface(
                                modifier = Modifier.iosPressScale(pressedScale = 0.94f, haptic = true, onClick = onNavigateToSettings),
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant
                            ) {
                                Box(
                                    modifier = Modifier.padding(8.dp),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Icon(
                                        imageVector = AppIcons.Tune,
                                        contentDescription = "تنظیمات",
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(16.dp)
                                    )
                                }
                            }
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)
                            ) {
                                Text(
                                    text = "تغییر",
                                    style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                                    color = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                                )
                            }
                        }
                    }
                }

                // Local SOCKS5 pill only when VPN mode is OFF
                IosExpandVisibility(visible = !settings.vpnModeEnabled) {
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                clipboard.setText(AnnotatedString(telemetry.activeSocksAddress))
                                onShowMessage("آدرس SOCKS5 کپی شد")
                            },
                        shape = MaterialTheme.shapes.medium,
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f),
                        border = BorderStroke(0.5.dp, MaterialTheme.colorScheme.outlineVariant)
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column {
                                Text(
                                    text = "پروکسی محلی SOCKS5",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                    Text(
                                        text = telemetry.activeSocksAddress,
                                        style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                                        color = MaterialTheme.colorScheme.tertiary,
                                        maxLines = 1
                                    )
                                }
                            }
                            Icon(
                                imageVector = AppIcons.ContentCopy,
                                contentDescription = "کپی آدرس ساکس۵",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }
                }
            }
        }

        // 3. Real-Time Traffic Strip (Session RX, Session TX, Today Total, Ping)
        item {
            val shownDown = if (wgUsage.running && wgUsage.rxPay > 0L) wgUsage.rxPay else telemetry.totalDownloadBytes
            val shownUp = if (wgUsage.running && wgUsage.txPay > 0L) wgUsage.txPay else telemetry.totalUploadBytes
            val effectiveToday = maxOf(todayTunnelBytes, shownDown + shownUp)
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.surface,
                shadowElevation = cardElevation,
                border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 8.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TrafficStatMini("دریافت", formatBytesHuman(shownDown), valueColor = CyanSecondary, modifier = Modifier.weight(1f))
                    StatDivider()
                    TrafficStatMini("ارسال", formatBytesHuman(shownUp), valueColor = EmeraldPrimary, modifier = Modifier.weight(1f))
                    StatDivider()
                    TrafficStatMini("مصرف امروز", formatBytesHuman(effectiveToday), modifier = Modifier.weight(1f))
                    StatDivider()
                    val pingValue = if (telemetry.currentLatencyMs > 0) "${telemetry.currentLatencyMs}ms" else "—"
                    val pingColor = when {
                        telemetry.currentLatencyMs <= 0 -> MaterialTheme.colorScheme.onSurfaceVariant
                        telemetry.currentLatencyMs < 180 -> AzarakhshSuccess
                        telemetry.currentLatencyMs < 400 -> AmberWarning
                        else -> RoseError
                    }
                    TrafficStatMini("پینگ", pingValue, valueColor = pingColor, modifier = Modifier.weight(1f))
                }
            }
        }

        // 4. Quick Controls: Real Proxy Mode Toggle (VPN Off / SOCKS5 On) + Save CA to Downloads
        item {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                val proxyModeOn = !settings.vpnModeEnabled
                Surface(
                    modifier = Modifier
                        .weight(1f)
                        .iosPressScale(
                            pressedScale = 0.96f,
                            haptic = true,
                            onClick = {
                                val nextVpn = !settings.vpnModeEnabled
                                onToggleVpnMode(nextVpn)
                                if (nextVpn) {
                                    onShowMessage("حالت VPN فعال شد" + if (isConnected) " (برای اعمال دوباره وصل شوید)" else "")
                                } else {
                                    onShowMessage("حالت پروکسی (VPN خاموش • SOCKS5 127.0.0.1:10808) فعال شد" + if (isConnected) " (برای اعمال دوباره وصل شوید)" else "")
                                }
                            }
                        ),
                    shape = MaterialTheme.shapes.medium,
                    color = if (proxyModeOn) CyanSecondary.copy(alpha = 0.16f) else MaterialTheme.colorScheme.surface,
                    shadowElevation = cardElevation,
                    border = BorderStroke(
                        0.8.dp,
                        if (proxyModeOn) CyanSecondary else MaterialTheme.colorScheme.outlineVariant
                    )
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center
                    ) {
                        Text(
                            text = if (proxyModeOn) "حالت پروکسی (فعال)" else "حالت پروکسی (خاموش)",
                            style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
                            color = if (proxyModeOn) CyanSecondary else MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                Surface(
                    modifier = Modifier
                        .weight(1f)
                        .iosPressScale(
                            pressedScale = 0.96f,
                            haptic = true,
                            onClick = onInstallCa
                        ),
                    shape = MaterialTheme.shapes.medium,
                    color = if (isCaInstalled) AzarakhshSuccess.copy(alpha = 0.12f) else MaterialTheme.colorScheme.surface,
                    shadowElevation = cardElevation,
                    border = BorderStroke(
                        0.8.dp,
                        if (isCaInstalled) AzarakhshSuccess.copy(alpha = 0.5f) else AmberWarning.copy(alpha = 0.6f)
                    )
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center
                    ) {
                        Text(
                            text = if (isCaInstalled) "گواهی CA نصب است" else "ذخیره گواهی CA",
                            style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
                            color = if (isCaInstalled) AzarakhshSuccess else MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                val tgBridgeOn = settings.tgHybridEnabled
                Surface(
                    modifier = Modifier
                        .weight(1f)
                        .iosPressScale(
                            pressedScale = 0.96f,
                            haptic = true,
                            onClick = {
                                val next = !tgBridgeOn
                                onToggleTgHybrid(next)
                                onShowMessage(
                                    if (next) "پل ترکیبی TGX (حالت کم‌مصرف) روشن شد"
                                    else "پل ترکیبی TGX خاموش شد (فقط اسکریپت گوگل خالص)"
                                )
                            }
                        ),
                    shape = MaterialTheme.shapes.medium,
                    color = if (tgBridgeOn) EmeraldPrimary.copy(alpha = 0.14f) else MaterialTheme.colorScheme.surface,
                    shadowElevation = cardElevation,
                    border = BorderStroke(
                        0.8.dp,
                        if (tgBridgeOn) EmeraldPrimary else MaterialTheme.colorScheme.outlineVariant
                    )
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center
                    ) {
                        Text(
                            text = if (tgBridgeOn) "پل TGX (روشن • کم‌مصرف)" else "پل TGX (خاموش)",
                            style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
                            color = if (tgBridgeOn) EmeraldPrimary else MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                val tgAllOn = settings.tgHybridEnabled && settings.tgHybridAllTraffic
                Surface(
                    modifier = Modifier
                        .weight(1f)
                        .iosPressScale(
                            pressedScale = 0.96f,
                            haptic = true,
                            onClick = {
                                if (!settings.tgHybridEnabled) {
                                    onToggleTgHybrid(true)
                                    onToggleTgHybridAllTraffic(true)
                                    onShowMessage("پل TGX و عبور کل ترافیک روشن شد")
                                } else {
                                    val nextAll = !settings.tgHybridAllTraffic
                                    onToggleTgHybridAllTraffic(nextAll)
                                    onShowMessage(
                                        if (nextAll) "همه ترافیک روی پل TGX فعال شد"
                                        else "پل TGX فقط برای تلگرام و جمنای (کم‌مصرف‌تر)"
                                    )
                                }
                            }
                        ),
                    shape = MaterialTheme.shapes.medium,
                    color = if (tgAllOn) CyanSecondary.copy(alpha = 0.14f) else MaterialTheme.colorScheme.surface,
                    shadowElevation = cardElevation,
                    border = BorderStroke(
                        0.8.dp,
                        if (tgAllOn) CyanSecondary else MaterialTheme.colorScheme.outlineVariant
                    )
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center
                    ) {
                        Text(
                            text = if (tgAllOn) "کل ترافیک TGX (روشن)" else "کل ترافیک TGX (خاموش)",
                            style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
                            color = if (tgAllOn) CyanSecondary else MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
            Text(
                text = if (!settings.vpnModeEnabled)
                    "VPN خاموش است • فقط پروکسی 127.0.0.1:10808 روشن می‌شود"
                else
                    "ذخیره گواهی: فایل ScriptTunnel-CA.crt در پوشه Downloads ذخیره می‌شود (تنظیمات ← امنیت ← نصب گواهی CA)",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.fillMaxWidth(),
                textAlign = TextAlign.Center
            )
            }
        }

        item {
            val liveDownKbps = if (wgUsage.running && wgUsage.downBps > 0L) wgUsage.downBps / 1024f else telemetry.downloadKbps
            val liveUpKbps = if (wgUsage.running && wgUsage.upBps > 0L) wgUsage.upBps / 1024f else telemetry.uploadKbps
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                RealTimeSpeedChart(
                    samples = telemetry.speedHistory,
                    currentDownKbps = liveDownKbps,
                    currentUpKbps = liveUpKbps
                )

                // Exact Real Payload vs Obfuscation Overhead card (shown when WG telemetry has bytes)
                if (wgUsage.running && wgUsage.totalWireBytes > 0L) {
                    ObfuscationOverheadCard(
                        wgUsage = wgUsage,
                        todayObfsBytes = todayObfsBytes,
                        cardElevation = cardElevation
                    )
                }
            }
        }

        // 5. Real Data Consumption Monitor ("نتم کجا مصرف میشه؟") — Live Domains + Today's Apps
        item {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .animateContentSize(IosMotion.sizeSpring()),
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.surface,
                shadowElevation = cardElevation,
                border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Column(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    // Header + Refresh
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column {
                            Text(
                                text = "مانیتور واقعی مصرف اینترنت",
                                style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            val sub = if (usageTab == 0) {
                                if (wgUsage.running) "${wgUsage.activeConns} اتصال فعال • شمارش دقیق بایت‌به‌بایت"
                                else "پس از اتصال وایرگارد، مصرف دامنه‌ها زنده نمایش داده می‌شود"
                            } else {
                                "آمار کرنل اندروید از ساعت ۰۰:۰۰ امروز (موبایل + وای‌فای)"
                            }
                            Text(
                                text = sub,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        if (usageTab == 1 && hasUsagePermission) {
                            Surface(
                                modifier = Modifier.iosPressScale(pressedScale = 0.92f, haptic = true, onClick = onRefreshUsage),
                                shape = RoundedCornerShape(8.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant
                            ) {
                                Box(modifier = Modifier.padding(6.dp)) {
                                    Icon(
                                        imageVector = AppIcons.Sync,
                                        contentDescription = "بروزرسانی",
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(16.dp)
                                    )
                                }
                            }
                        }
                    }

                    // Segmented Tabs: Live Domains | Today's Apps
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f))
                            .padding(3.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        UsageTabChip(
                            title = "سایت‌ها و سرویس‌ها (زنده)",
                            selected = usageTab == 0,
                            onClick = { usageTab = 0 },
                            modifier = Modifier.weight(1f)
                        )
                        UsageTabChip(
                            title = "برنامه‌های گوشی (امروز)",
                            selected = usageTab == 1,
                            onClick = { usageTab = 1 },
                            modifier = Modifier.weight(1f)
                        )
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.45f))

                    if (usageTab == 0) {
                        val domains = wgUsage.domains
                        if (!isConnected) {
                            EmptyUsageState(
                                title = "تونل متصل نیست",
                                subtitle = "با اتصال به سرور وایرگارد، تمام سایت‌ها و سرویس‌هایی که نت مصرف می‌کنند لحظه‌ای اینجا ثبت می‌شوند."
                            )
                        } else if (domains.isEmpty()) {
                            EmptyUsageState(
                                title = "در انتظار ترافیک...",
                                subtitle = "هنوز دیتایی از تونل عبور نکرده یا پروتکل فعلی وایرگارد نیست."
                            )
                        } else {
                            val maxBytes = domains.maxOfOrNull { it.totalBytes }?.coerceAtLeast(1L) ?: 1L
                            val shown = domains.take(12)
                            shown.forEachIndexed { idx, item ->
                                DomainUsageRow(item = item, maxBytes = maxBytes)
                                if (idx < shown.lastIndex) {
                                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.25f))
                                }
                            }
                        }
                    } else {
                        if (!hasUsagePermission) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 8.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    text = "برای نمایش مصرف واقعی تک‌تک برنامه‌های گوشی، مجوز دسترسی به آمار مصرف (Usage Access) لازم است.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center
                                )
                                Surface(
                                    modifier = Modifier.iosPressScale(pressedScale = 0.95f, haptic = true) {
                                        DataUsageMonitor.openUsageAccessSettings(context)
                                    },
                                    shape = RoundedCornerShape(10.dp),
                                    color = MaterialTheme.colorScheme.primary
                                ) {
                                    Text(
                                        text = "فعال‌سازی مجوز آمار مصرف",
                                        style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                                        color = MaterialTheme.colorScheme.onPrimary,
                                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
                                    )
                                }
                            }
                        } else if (appUsageList.isEmpty()) {
                            EmptyUsageState(
                                title = "آماری برای امروز ثبت نشده",
                                subtitle = "اگر تازه مجوز را فعال کردید، روی دکمه بروزرسانی بالا بزنید."
                            )
                        } else {
                            val maxBytes = appUsageList.maxOfOrNull { it.totalBytes }?.coerceAtLeast(1L) ?: 1L
                            val myPkg = context.packageName
                            appUsageList.forEachIndexed { idx, app ->
                                AppUsageRow(
                                    item = app,
                                    maxBytes = maxBytes,
                                    isSelf = app.packageName == myPkg,
                                    onToggleBypass = { onToggleBypassApp(app.packageName) }
                                )
                                if (idx < appUsageList.lastIndex) {
                                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.25f))
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ObfuscationOverheadCard(
    wgUsage: WgUsageSnapshot,
    todayObfsBytes: Long,
    cardElevation: androidx.compose.ui.unit.Dp
) {
    val pct = wgUsage.obfsOverheadPct.coerceIn(0.0, 99.9)
    val payFraction = (1.0 - pct / 100.0).toFloat().coerceIn(0.05f, 1f)
    val overheadColor = when {
        pct <= 15.0 -> AzarakhshSuccess
        pct <= 28.0 -> AmberWarning
        else -> RoseError
    }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surface,
        shadowElevation = cardElevation,
        border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "سهم واقعی دیتا در برابر سربار ابسفکشن",
                    style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                    color = MaterialTheme.colorScheme.onSurface
                )
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = overheadColor.copy(alpha = 0.14f)
                ) {
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                        Text(
                            text = String.format(Locale.US, "+%.1f%%", pct),
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontFamily = JetBrainsMonoFontFamily,
                                fontWeight = FontWeight.Bold
                            ),
                            color = overheadColor,
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
                        )
                    }
                }
            }

            // Two-segment visual bar: Real payload (Cyan) vs Obfuscation overhead (Warning/Green)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(7.dp)
                    .clip(RoundedCornerShape(4.dp))
                    .background(overheadColor.copy(alpha = 0.75f))
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxHeight()
                        .fillMaxWidth(payFraction)
                        .background(CyanSecondary)
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "دیتای واقعی: ${formatBytesHuman(wgUsage.totalPayBytes)}",
                    style = MaterialTheme.typography.labelSmall,
                    color = CyanSecondary
                )
                Text(
                    text = "سربار این نشست: ${formatBytesHuman(wgUsage.obfsOverheadBytes)}",
                    style = MaterialTheme.typography.labelSmall,
                    color = overheadColor
                )
            }
            if (todayObfsBytes > wgUsage.obfsOverheadBytes && todayObfsBytes > 0L) {
                Text(
                    text = "کل سربار ابسفکشن امروز: ${formatBytesHuman(todayObfsBytes)} • پکت Junk: ${formatBytesHuman(wgUsage.junkWire)}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun UsageTabChip(
    title: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier.clickable(onClick = onClick),
        shape = RoundedCornerShape(9.dp),
        color = if (selected) MaterialTheme.colorScheme.surface else Color.Transparent,
        shadowElevation = if (selected) 1.dp else 0.dp
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelMedium.copy(
                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium
            ),
            color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 7.dp)
        )
    }
}

@Composable
private fun DomainUsageRow(item: DomainUsageItem, maxBytes: Long) {
    val ratio = (item.totalBytes.toFloat() / maxBytes.toFloat()).coerceIn(0.03f, 1f)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                if (item.active > 0L) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .background(AzarakhshSuccess, CircleShape)
                    )
                }
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Text(
                        text = item.host,
                        style = MaterialTheme.typography.bodySmall.copy(
                            fontFamily = JetBrainsMonoFontFamily,
                            fontWeight = FontWeight.SemiBold
                        ),
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Spacer(modifier = Modifier.width(8.dp))
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Text(
                    text = formatBytesHuman(item.totalBytes),
                    style = MaterialTheme.typography.labelMedium.copy(
                        fontFamily = JetBrainsMonoFontFamily,
                        fontWeight = FontWeight.Bold
                    ),
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }

        // Progress bar
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(4.dp)
                .clip(RoundedCornerShape(2.dp))
                .background(MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Box(
                modifier = Modifier
                    .fillMaxHeight()
                    .fillMaxWidth(ratio)
                    .background(if (item.active > 0L) CyanSecondary else MaterialTheme.colorScheme.primary.copy(alpha = 0.65f))
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Text(
                    text = "↓ ${formatBytesHuman(item.downBytes)}  ↑ ${formatBytesHuman(item.upBytes)}",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (item.totalBps >= 512L) {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Text(
                        text = formatSpeedKbps(item.totalBps / 1024f),
                        style = MaterialTheme.typography.labelSmall.copy(
                            fontFamily = JetBrainsMonoFontFamily,
                            fontWeight = FontWeight.SemiBold
                        ),
                        color = AzarakhshSuccess
                    )
                }
            }
        }
    }
}

@Composable
private fun AppUsageRow(
    item: AppUsageItem,
    maxBytes: Long,
    isSelf: Boolean,
    onToggleBypass: () -> Unit
) {
    val ratio = (item.totalBytes.toFloat() / maxBytes.toFloat()).coerceIn(0.03f, 1f)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = item.appName,
                    style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Text(
                        text = "↓ ${formatBytesHuman(item.rxBytes)}  ↑ ${formatBytesHuman(item.txBytes)}",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            Spacer(modifier = Modifier.width(8.dp))
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Text(
                        text = formatBytesHuman(item.totalBytes),
                        style = MaterialTheme.typography.labelMedium.copy(
                            fontFamily = JetBrainsMonoFontFamily,
                            fontWeight = FontWeight.Bold
                        ),
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
                if (!isSelf) {
                    Surface(
                        modifier = Modifier.iosPressScale(pressedScale = 0.94f, haptic = true, onClick = onToggleBypass),
                        shape = RoundedCornerShape(8.dp),
                        color = if (item.isBypassed) AmberWarning.copy(alpha = 0.16f) else MaterialTheme.colorScheme.surfaceVariant
                    ) {
                        Text(
                            text = if (item.isBypassed) "خارج تونل" else "دور زدن",
                            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                            color = if (item.isBypassed) AmberWarning else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                }
            }
        }
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(4.dp)
                .clip(RoundedCornerShape(2.dp))
                .background(MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Box(
                modifier = Modifier
                    .fillMaxHeight()
                    .fillMaxWidth(ratio)
                    .background(if (item.isBypassed) AmberWarning else EmeraldPrimary)
            )
        }
    }
}

@Composable
private fun EmptyUsageState(title: String, subtitle: String) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 12.dp, horizontal = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
            color = MaterialTheme.colorScheme.onSurface
        )
        Text(
            text = subtitle,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center
        )
    }
}

@Composable
private fun StatDivider() {
    Box(
        modifier = Modifier
            .width(0.7.dp)
            .height(26.dp)
            .background(MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f))
    )
}

@Composable
private fun TrafficStatMini(
    label: String,
    value: String,
    valueColor: Color = MaterialTheme.colorScheme.onSurface,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(modifier = Modifier.height(3.dp))
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            Text(
                text = value,
                style = MaterialTheme.typography.labelLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                fontWeight = FontWeight.Bold,
                color = valueColor,
                maxLines = 1
            )
        }
    }
}

private fun formatTimer(totalSeconds: Long): String {
    val h = totalSeconds / 3600
    val m = (totalSeconds % 3600) / 60
    val s = totalSeconds % 60
    return String.format("%02d:%02d:%02d", h, m, s)
}

@Composable
private fun ConnectionDurationText(connectedSinceMs: Long) {
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(connectedSinceMs) {
        while (true) {
            nowMs = System.currentTimeMillis()
            delay(1000L)
        }
    }
    val elapsedSec = ((nowMs - connectedSinceMs) / 1000L).coerceAtLeast(0L)
    if (elapsedSec > 0L) {
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            Text(
                text = formatTimer(elapsedSec),
                style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                color = AzarakhshSuccess
            )
        }
    }
}
