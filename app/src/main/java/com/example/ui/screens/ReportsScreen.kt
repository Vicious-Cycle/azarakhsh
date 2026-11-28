package com.example.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import com.example.core.logging.LogLevel
import com.example.core.logging.TunnelLogEntry
import com.example.data.local.ConnectionReportEntity
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.RoseError

private enum class LogSection(val label: String) {
    ALL("همه لاگ‌ها"),
    PROBLEMS("خطا و هشدار")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ReportsScreen(
    reports: List<ConnectionReportEntity>,
    logs: List<TunnelLogEntry>,
    isLogsPaused: Boolean,
    onTogglePause: () -> Unit,
    onClearLogs: () -> Unit,
    onClearReports: () -> Unit,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    var section by rememberSaveable { mutableStateOf(LogSection.ALL) }
    val problemCount = remember(logs) { logs.count { it.level == LogLevel.WARN || it.level == LogLevel.ERROR } }
    val hasErrors = remember(logs) { logs.any { it.level == LogLevel.ERROR } }

    Column(modifier = modifier.fillMaxSize()) {
        PrimaryTabRow(
            selectedTabIndex = section.ordinal,
            containerColor = MaterialTheme.colorScheme.surface
        ) {
            LogSection.entries.forEach { sec ->
                val title = when (sec) {
                    LogSection.ALL -> if (logs.isNotEmpty()) "${sec.label} (${logs.size})" else sec.label
                    LogSection.PROBLEMS -> if (problemCount > 0) "${sec.label} ($problemCount)" else sec.label
                }
                Tab(
                    selected = section == sec,
                    onClick = { section = sec },
                    modifier = Modifier.testTag("log_section_${sec.name.lowercase()}"),
                    text = {
                        Text(
                            text = title,
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            color = if (sec == LogSection.PROBLEMS && problemCount > 0 && section != sec) {
                                if (hasErrors) RoseError else AmberWarning
                            } else Color.Unspecified
                        )
                    }
                )
            }
        }

        val displayedLogs = remember(logs, section) {
            if (section == LogSection.PROBLEMS) {
                logs.filter { it.level == LogLevel.WARN || it.level == LogLevel.ERROR }
            } else {
                logs
            }
        }

        LogsPanel(
            logs = displayedLogs,
            isPaused = isLogsPaused,
            onTogglePause = onTogglePause,
            onClearLogs = onClearLogs,
            onShowMessage = onShowMessage,
            modifier = Modifier.weight(1f)
        )
    }
}
