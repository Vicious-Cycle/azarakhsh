package com.example.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

/** Free public DoH resolvers (name -> URL). IP-based URLs work without DNS lookup. */
val FreeDohPresets: List<Pair<String, String>> = listOf(
    "Quad9" to "https://9.9.9.9/dns-query",
    "Cloudflare 1.0.0.1" to "https://1.0.0.1/dns-query",
    "OpenDNS" to "https://208.67.222.222/dns-query",
    "AdGuard" to "https://dns.adguard-dns.com/dns-query",
    "DNS.SB" to "https://doh.dns.sb/dns-query",
    "Mullvad" to "https://doh.mullvad.net/dns-query",
    "Quad9 (name)" to "https://dns.quad9.net/dns-query"
)

fun parseDohExtra(raw: String): List<String> =
    raw.split('\n', ',', ' ', ';')
        .map { it.trim() }
        .filter { it.startsWith("https://") && it.length > 12 }
        .distinct()

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DohResolversDialog(
    currentRaw: String,
    onDismiss: () -> Unit,
    onSave: (String) -> Unit
) {
    var selected by remember { mutableStateOf(parseDohExtra(currentRaw)) }
    var custom by remember { mutableStateOf("") }

    val presetUrls = FreeDohPresets.map { it.second }
    val customOnly = selected.filter { it !in presetUrls }

    fun toggle(url: String) {
        selected = if (url in selected) selected - url else (selected + url).take(8)
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("DNS رایگان بیشتر (DoH)") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "سرورهای انتخاب‌شده بعد از گوگل و کلودفلر به‌ترتیب امتحان می‌شن. هرکدوم زودتر جواب سالم داد استفاده می‌شه.",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    FreeDohPresets.forEach { (name, url) ->
                        FilterChip(
                            selected = url in selected,
                            onClick = { toggle(url) },
                            label = { Text(name, style = MaterialTheme.typography.labelMedium) }
                        )
                    }
                    customOnly.forEach { url ->
                        FilterChip(
                            selected = true,
                            onClick = { toggle(url) },
                            label = {
                                Text(
                                    url.removePrefix("https://").removeSuffix("/dns-query"),
                                    style = MaterialTheme.typography.labelMedium,
                                    maxLines = 1
                                )
                            }
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = custom,
                        onValueChange = { custom = it },
                        label = { Text("آدرس DoH دلخواه (https://...)") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedButton(
                        onClick = {
                            val u = custom.trim()
                            if (u.startsWith("https://") && u.length > 12) {
                                if (u !in selected) selected = (selected + u).take(8)
                                custom = ""
                            }
                        },
                        modifier = Modifier.padding(top = 6.dp)
                    ) { Text("افزودن") }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onSave(selected.joinToString("\n")) }) { Text("ذخیره") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("انصراف") }
        }
    )
}
