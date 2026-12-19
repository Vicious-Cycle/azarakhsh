package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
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
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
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
import com.example.ui.components.AppIcons
import com.example.ui.components.PowerConnectOrb
import com.example.ui.components.formatBytesHuman
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.AzarakhshSuccess
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.IosExpandVisibility
import com.example.ui.theme.IosMotion
import com.example.ui.theme.RoseError
import com.example.ui.theme.iosPressScale
import kotlinx.coroutines.delay

@Composable
fun DashboardScreen(
    telemetry: TunnelTelemetry,
    settings: BypassSettings,
    onPowerClick: () -> Unit,
    onToggleTlsFrag: (Boolean) -> Unit,
    onToggleTgHybrid: (Boolean) -> Unit = {},
    onToggleTgHybridAllTraffic: (Boolean) -> Unit = {},
    onToggleCleanIp: (Boolean) -> Unit,
    onToggleVpnMode: (Boolean) -> Unit,
    onNavigateToServers: () -> Unit,
    onNavigateToSettings: () -> Unit = {},
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val clipboard = LocalClipboardManager.current
    val isConnected = telemetry.connectionState == TunnelConnectionState.CONNECTED
    val isLight = MaterialTheme.colorScheme.background.luminance() > 0.5f
    val cardElevation = if (isLight) 1.5.dp else 0.dp

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. Modern Hero Orb + Status + Timer
        item {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 6.dp, bottom = 2.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                PowerConnectOrb(
                    state = telemetry.connectionState,
                    onClick = onPowerClick
                )

                Spacer(modifier = Modifier.height(8.dp))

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
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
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

        // 2. Active Server Selector Card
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
                            .padding(horizontal = 14.dp, vertical = 12.dp),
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
                                modifier = Modifier.size(42.dp)
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(
                                        imageVector = AppIcons.Hub,
                                        contentDescription = null,
                                        tint = if (isConnected) AzarakhshSuccess else MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                            }
                            Spacer(modifier = Modifier.width(12.dp))
                            Column {
                                Text(
                                    text = "سرور فعال • ${telemetry.activeEndpointCount}",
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

        // 3. Modern Compact Traffic & Latency Strip
        item {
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
                        .padding(horizontal = 8.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TrafficStatMini("دریافت", formatBytesHuman(telemetry.totalDownloadBytes), modifier = Modifier.weight(1f))
                    StatDivider()
                    TrafficStatMini("ارسال", formatBytesHuman(telemetry.totalUploadBytes), modifier = Modifier.weight(1f))
                    StatDivider()
                    val pingValue = if (telemetry.currentLatencyMs > 0) "${telemetry.currentLatencyMs}ms" else "—"
                    val pingColor = when {
                        telemetry.currentLatencyMs <= 0 -> MaterialTheme.colorScheme.onSurfaceVariant
                        telemetry.currentLatencyMs < 180 -> AzarakhshSuccess
                        telemetry.currentLatencyMs < 400 -> AmberWarning
                        else -> RoseError
                    }
                    TrafficStatMini("پینگ", pingValue, valueColor = pingColor, modifier = Modifier.weight(1f))
                    StatDivider()
                    val stab = telemetry.stabilityScore.toInt()
                    val stabColor = when {
                        !isConnected -> MaterialTheme.colorScheme.onSurfaceVariant
                        stab >= 80 -> AzarakhshSuccess
                        stab >= 50 -> AmberWarning
                        else -> RoseError
                    }
                    TrafficStatMini("پایداری", "$stab%", valueColor = stabColor, modifier = Modifier.weight(1f))
                }
            }
        }

        // 4. Clean Quick Controls (Only essential everyday toggles)
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.surface,
                shadowElevation = cardElevation,
                border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Column(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "کنترل سریع اتصال",
                            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Surface(
                            modifier = Modifier.iosPressScale(pressedScale = 0.94f, haptic = true, onClick = onNavigateToSettings),
                            shape = RoundedCornerShape(8.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Icon(
                                    imageVector = AppIcons.Tune,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(13.dp)
                                )
                                Text(
                                    text = "تنظیمات بیشتر",
                                    style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                                    color = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

                    QuickToggleRow(
                        icon = AppIcons.VpnKey,
                        title = "حالت VPN سراسری دستگاه",
                        subtitle = "در صورت خاموش بودن، فقط SOCKS5 اجرا می‌شود",
                        checked = settings.vpnModeEnabled,
                        onCheckedChange = { next ->
                            onToggleVpnMode(next)
                            if (isConnected) onShowMessage("برای اعمال حالت VPN، اتصال را قطع و وصل کنید")
                        }
                    )
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.35f))
                    QuickToggleRow(
                        icon = AppIcons.Tune,
                        title = "تکه‌تکه‌سازی TLS/REALITY (Fragment)",
                        subtitle = "عبور از فیلترینگ SNI روی اتصال‌های TLS و REALITY",
                        checked = settings.tlsFragmentation,
                        onCheckedChange = onToggleTlsFrag
                    )
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.35f))
                    QuickToggleRow(
                        icon = AppIcons.Dns,
                        title = "اتصال با آی‌پی تمیز",
                        subtitle = "استفاده از سریع‌ترین آی‌پی تمیز ثبت‌شده",
                        checked = settings.cleanIpBinding,
                        onCheckedChange = onToggleCleanIp
                    )
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.35f))
                    QuickToggleRow(
                        icon = AppIcons.Bolt,
                        title = "تلگرام هیبریدی (TGX + رله گوگل)",
                        subtitle = "استفاده خودکار از ورکر فعال TGX/CF همراه رله گوگل",
                        checked = settings.tgHybridEnabled,
                        onCheckedChange = { enabled ->
                            onToggleTgHybrid(enabled)
                            onToggleTgHybridAllTraffic(enabled)
                        }
                    )
                }
            }
        }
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

@Composable
private fun QuickToggleRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .iosPressScale(pressedScale = 0.985f, haptic = true) { onCheckedChange(!checked) }
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Row(
            modifier = Modifier.weight(1f),
            verticalAlignment = Alignment.CenterVertically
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
            Spacer(modifier = Modifier.width(10.dp))
            Column {
                Text(text = title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        Spacer(modifier = Modifier.width(8.dp))
        Switch(checked = checked, onCheckedChange = null)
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
