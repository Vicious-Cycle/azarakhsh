package com.example.ui.screens

import android.content.Intent
import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.runtime.collectAsState
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.verticalScroll
import com.example.core.logging.DiagFlag
import com.example.core.logging.DiagFlags
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.core.logging.LogCategory
import com.example.core.logging.LogLevel
import com.example.core.logging.TunnelLogEntry
import com.example.core.logging.TunnelLogger
import com.example.core.logging.WgDiag
import com.example.core.logging.WgSeverity
import com.example.ui.components.AppIcons
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.CyanSecondary
import com.example.ui.theme.EmeraldPrimary
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RoseError
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun LogsPanel(
    logs: List<TunnelLogEntry>,
    isPaused: Boolean,
    onTogglePause: () -> Unit,
    onClearLogs: () -> Unit,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current

    var showFilters by remember { mutableStateOf(false) }
    var searchQuery by remember { mutableStateOf("") }
    var selectedLevel by remember { mutableStateOf<LogLevel?>(null) }
    var selectedCategory by remember { mutableStateOf<LogCategory?>(null) }
    var expandedLogIds by remember { mutableStateOf<Set<Long>>(emptySet()) }

    val errorCount = remember(logs) { logs.count { it.level == LogLevel.ERROR } }
    val warnCount = remember(logs) { logs.count { it.level == LogLevel.WARN } }

    val filteredLogs = remember(logs, selectedLevel, selectedCategory, searchQuery) {
        val q = searchQuery.trim()
        logs.filter { entry ->
            (selectedLevel == null || entry.level == selectedLevel) &&
                (selectedCategory == null || entry.category == selectedCategory) &&
                (q.isEmpty() ||
                    entry.message.contains(q, ignoreCase = true) ||
                    entry.tag.contains(q, ignoreCase = true) ||
                    (entry.details?.contains(q, ignoreCase = true) == true))
        }
    }

    Column(modifier = modifier.fillMaxSize()) {
        // Compact 1-row toolbar
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 6.dp),
            shape = MaterialTheme.shapes.medium,
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
        ) {
            Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(5.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        LogStatBadge("${filteredLogs.size}/${logs.size}", CyanSecondary)
                        if (errorCount > 0) LogStatBadge("$errorCount خطا", RoseError)
                        if (warnCount > 0) LogStatBadge("$warnCount هشدار", AmberWarning)
                    }

                    Row(verticalAlignment = Alignment.CenterVertically) {
                        IconButton(
                            onClick = { showFilters = !showFilters },
                            modifier = Modifier.size(34.dp)
                        ) {
                            Icon(
                                AppIcons.Search,
                                contentDescription = "جستجو و فیلتر",
                                tint = if (showFilters || searchQuery.isNotEmpty() || selectedLevel != null || selectedCategory != null) {
                                    CyanSecondary
                                } else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                        IconButton(
                            onClick = {
                                val exported = TunnelLogger.exportAsText(filteredLogs)
                                clipboard.setText(AnnotatedString(exported))
                                onShowMessage("${filteredLogs.size} خط لاگ کپی شد")
                            },
                            enabled = filteredLogs.isNotEmpty(),
                            modifier = Modifier.size(34.dp)
                        ) {
                            Icon(AppIcons.ContentCopy, contentDescription = "کپی لاگ", modifier = Modifier.size(17.dp))
                        }
                        IconButton(
                            onClick = {
                                if (!com.example.core.logging.LogFileShare.share(context, filteredLogs)) {
                                    onShowMessage("ساخت یا ارسال فایل لاگ ناموفق بود")
                                }
                            },
                            enabled = filteredLogs.isNotEmpty(),
                            modifier = Modifier.size(34.dp)
                        ) {
                            Icon(AppIcons.Share, contentDescription = "اشتراک‌گذاری لاگ", modifier = Modifier.size(17.dp))
                        }
                        TextButton(
                            onClick = onTogglePause,
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                        ) {
                            Text(
                                text = if (isPaused) "ادامه" else "توقف",
                                style = MaterialTheme.typography.labelMedium
                            )
                        }
                        IconButton(
                            onClick = onClearLogs,
                            enabled = logs.isNotEmpty(),
                            modifier = Modifier
                                .size(34.dp)
                                .testTag("clear_logs_button")
                        ) {
                            Icon(AppIcons.Delete, contentDescription = "پاک کردن لاگ‌ها", tint = RoseError, modifier = Modifier.size(17.dp))
                        }
                    }
                }

                AnimatedVisibility(visible = showFilters) {
                    Column(
                        modifier = Modifier.padding(top = 6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        OutlinedTextField(
                            value = searchQuery,
                            onValueChange = { searchQuery = it },
                            placeholder = { Text("جستجو در پیام، تگ یا IP...", style = MaterialTheme.typography.bodySmall) },
                            leadingIcon = { Icon(AppIcons.Search, contentDescription = null, modifier = Modifier.size(16.dp)) },
                            trailingIcon = {
                                if (searchQuery.isNotEmpty()) {
                                    IconButton(onClick = { searchQuery = "" }) {
                                        Icon(AppIcons.Close, contentDescription = "پاک کردن جستجو", modifier = Modifier.size(16.dp))
                                    }
                                }
                            },
                            singleLine = true,
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("logs_search_field")
                        )

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            FilterChip(
                                selected = selectedLevel == null && selectedCategory == null,
                                onClick = {
                                    selectedLevel = null
                                    selectedCategory = null
                                },
                                label = { Text("همه", style = MaterialTheme.typography.labelSmall) }
                            )
                            LogLevel.entries.forEach { lvl ->
                                FilterChip(
                                    selected = selectedLevel == lvl,
                                    onClick = { selectedLevel = if (selectedLevel == lvl) null else lvl },
                                    label = { Text(lvl.titleFa, style = MaterialTheme.typography.labelSmall) }
                                )
                            }
                            LogCategory.entries.forEach { cat ->
                                FilterChip(
                                    selected = selectedCategory == cat,
                                    onClick = { selectedCategory = if (selectedCategory == cat) null else cat },
                                    label = { Text(cat.badge, style = MaterialTheme.typography.labelSmall) }
                                )
                            }
                        }
                    }
                }
            }
        }

        DiagFlagsPanel(onShowMessage = onShowMessage)
        WgDiagPanel(onShowMessage = onShowMessage)

        if (filteredLogs.isEmpty()) {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 8.dp),
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Column(
                    modifier = Modifier.padding(20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(AppIcons.Terminal, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(28.dp))
                    Text(
                        text = if (logs.isEmpty()) "هنوز لاگی ثبت نشده است" else "لاگی با این فیلتر پیدا نشد",
                        style = MaterialTheme.typography.titleSmall
                    )
                    Text(
                        text = "با تست سرور، اسکن آی‌پی یا اتصال تونل، لاگ‌ها این‌جا نمایش داده می‌شوند.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 4.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                items(filteredLogs, key = { it.id }) { entry ->
                    val isExpanded = entry.id in expandedLogIds
                    LogEntryCard(
                        entry = entry,
                        isExpanded = isExpanded,
                        onToggleExpand = {
                            expandedLogIds = if (isExpanded) expandedLogIds - entry.id else expandedLogIds + entry.id
                        },
                        onCopySingle = {
                            val text = TunnelLogger.exportAsText(listOf(entry))
                            clipboard.setText(AnnotatedString(text))
                            onShowMessage("لاگ کپی شد")
                        }
                    )
                }
            }
        }
    }
}

/**
 * Experiment switches for the Cloudflare-Worker path. Flip one, use the app for a minute, export the log:
 * the header shows "Diag now" and the log has DIAG-FLAG markers, so the effect of each switch can be compared.
 */
@Composable
internal fun DiagFlagsPanel(onShowMessage: (String) -> Unit) {
    val context = LocalContext.current
    androidx.compose.runtime.LaunchedEffect(Unit) { DiagFlags.init(context) }
    DiagFlags.version.collectAsState().value // subscribe: recompose when any switch changes
    var expanded by remember { mutableStateOf(false) }
    val changed = DiagFlag.entries.count { DiagFlags.on(it) != it.default }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 2.dp),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, if (changed > 0) AmberWarning.copy(alpha = 0.65f) else MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { expanded = !expanded },
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "🧪 آزمایش‌ها (روشن/خاموش برای پیدا کردن علت قطعی)",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold
                )
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (changed > 0) LogStatBadge("$changed تغییر", AmberWarning)
                    Text(if (expanded) "▲" else "▼", style = MaterialTheme.typography.labelMedium)
                }
            }
            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier
                        .padding(top = 6.dp)
                        .heightIn(max = 340.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        "هر کدام را عوض کن، یک دقیقه با برنامه‌ها کار کن، بعد لاگ را بفرست. وضعیت کلیدها بالای لاگ (Diag now) و داخل لاگ (DIAG-FLAG) ثبت می‌شود. روی اتصال‌های جدید فوری اعمال می‌شود، نیازی به قطع و وصل VPN نیست.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    DiagFlag.entries.forEach { f ->
                        val on = DiagFlags.on(f)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                Text(
                                    f.titleFa + if (on != f.default) "  ●" else "",
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.Medium
                                )
                                Text(
                                    f.descFa,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Switch(checked = on, onCheckedChange = { DiagFlags.set(context, f, it) })
                        }
                    }
                    TextButton(onClick = {
                        DiagFlags.resetAll(context)
                        onShowMessage("همه آزمایش‌ها به پیش‌فرض برگشت")
                    }) { Text("برگشت همه به پیش‌فرض") }
                }
            }
        }
    }
}

/**
 * WireGuard resistance diagnostics (v103). Shows the newest WireGuard session of the Go core with a
 * plain-language verdict (handshake never answered / auth failures / rx stalls and their pattern /
 * obfuscation overhead). "کپی گزارش WG" copies the full WG section, which is also part of every export.
 */
@Composable
internal fun WgDiagPanel(onShowMessage: (String) -> Unit) {
    val clipboard = LocalClipboardManager.current
    WgDiag.version.collectAsState().value // recompose on every new stat / event
    var expanded by remember { mutableStateOf(false) }
    val session = WgDiag.latestLive() ?: return
    val verdicts = WgDiag.verdicts(session)
    val bad = verdicts.count { it.severity == WgSeverity.BAD }
    val warn = verdicts.count { it.severity == WgSeverity.WARN }
    val accent = when {
        bad > 0 -> RoseError
        warn > 0 -> AmberWarning
        else -> EmeraldPrimary
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 2.dp),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.7f))
    ) {
        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { expanded = !expanded },
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "📡 وایرگارد: تشخیص مقاومت",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold
                )
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (bad > 0) LogStatBadge("$bad مشکل", RoseError)
                    if (warn > 0) LogStatBadge("$warn هشدار", AmberWarning)
                    if (bad == 0 && warn == 0 && session.last.isNotEmpty()) LogStatBadge("سالم", EmeraldPrimary)
                    Text(if (expanded) "▲" else "▼", style = MaterialTheme.typography.labelMedium)
                }
            }
            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier
                        .padding(top = 6.dp)
                        .heightIn(max = 340.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = (if (session.kind == "live") "تونل زنده" else "تست پینگ") +
                            " · ${session.label} · شبکه: ${session.env.ifBlank { "?" }}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (session.last.isNotEmpty()) {
                        Text(
                            text = WgDiag.brief(session.last),
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = JetBrainsMonoFontFamily
                        )
                    }
                    verdicts.forEach { v ->
                        val c = when (v.severity) {
                            WgSeverity.BAD -> RoseError
                            WgSeverity.WARN -> AmberWarning
                            WgSeverity.OK -> EmeraldPrimary
                            WgSeverity.INFO -> MaterialTheme.colorScheme.onSurfaceVariant
                        }
                        val icon = when (v.severity) {
                            WgSeverity.BAD -> "⛔"
                            WgSeverity.WARN -> "⚠️"
                            WgSeverity.OK -> "✅"
                            WgSeverity.INFO -> "ℹ️"
                        }
                        Text("$icon ${v.text}", style = MaterialTheme.typography.bodySmall, color = c)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        TextButton(onClick = {
                            val rep = WgDiag.report()
                            clipboard.setText(AnnotatedString(if (rep.isBlank()) "(no WireGuard data)" else rep))
                            onShowMessage("گزارش وایرگارد کپی شد")
                        }) { Text("کپی گزارش WG") }
                        TextButton(onClick = {
                            WgDiag.clear()
                            onShowMessage("آمار وایرگارد پاک شد")
                        }) { Text("پاک کردن آمار") }
                    }
                }
            }
        }
    }
}

@Composable
internal fun LogStatBadge(text: String, color: Color) {
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = color.copy(alpha = 0.15f)
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = color,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
        )
    }
}

@Composable
internal fun LogEntryCard(
    entry: TunnelLogEntry,
    isExpanded: Boolean,
    onToggleExpand: () -> Unit,
    onCopySingle: () -> Unit
) {
    val levelColor = when (entry.level) {
        LogLevel.ERROR -> RoseError
        LogLevel.WARN -> AmberWarning
        LogLevel.INFO -> EmeraldPrimary
        LogLevel.DEBUG -> CyanSecondary
    }
    val hasDetails = !entry.details.isNullOrBlank()

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .then(if (hasDetails) Modifier.clickable { onToggleExpand() } else Modifier),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(
            width = 1.dp,
            color = if (entry.level == LogLevel.ERROR) RoseError.copy(alpha = 0.45f) else MaterialTheme.colorScheme.outline
        )
    ) {
        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    Surface(
                        shape = RoundedCornerShape(4.dp),
                        color = levelColor.copy(alpha = 0.16f)
                    ) {
                        Text(
                            text = entry.level.shortLabel,
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontFamily = JetBrainsMonoFontFamily,
                                fontWeight = FontWeight.Bold
                            ),
                            color = levelColor,
                            modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                        )
                    }
                    Surface(
                        shape = RoundedCornerShape(4.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant
                    ) {
                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            Text(
                                text = "${entry.category.badge}/${entry.tag}",
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                            )
                        }
                    }
                }
                Spacer(modifier = Modifier.width(6.dp))
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                        Text(
                            text = formatLogTime(entry.timestampMs),
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    if (hasDetails) {
                        Icon(
                            imageVector = if (isExpanded) AppIcons.ExpandLess else AppIcons.ExpandMore,
                            contentDescription = null,
                            tint = CyanSecondary,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
            }

            Text(
                text = entry.message,
                style = MaterialTheme.typography.bodySmall,
                maxLines = if (isExpanded) Int.MAX_VALUE else 2,
                overflow = TextOverflow.Ellipsis
            )

            if (hasDetails) {
                AnimatedVisibility(visible = isExpanded) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = MaterialTheme.shapes.small,
                        color = MaterialTheme.colorScheme.surfaceVariant
                    ) {
                        Column(modifier = Modifier.padding(8.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.End
                            ) {
                                IconButton(
                                    onClick = onCopySingle,
                                    modifier = Modifier.size(24.dp)
                                ) {
                                    Icon(
                                        AppIcons.ContentCopy,
                                        contentDescription = "کپی جزئیات",
                                        modifier = Modifier.size(14.dp),
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                Text(
                                    text = entry.details.orEmpty(),
                                    style = MaterialTheme.typography.labelSmall.copy(
                                        fontFamily = JetBrainsMonoFontFamily,
                                        lineHeight = 15.sp
                                    ),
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

private fun formatLogTime(ms: Long): String {
    return SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(ms))
}
