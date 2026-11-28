package com.example.core.ai

import android.content.Context
import com.example.core.AppController
import com.example.core.logging.LogCategory
import com.example.core.logging.TunnelLogger
import com.example.core.net.ConnectionLadder
import com.example.data.model.EndpointType
import com.example.data.model.IpProvider
import com.example.data.preferences.SettingsRepository
import com.example.data.repository.TunnelRepository
import com.example.network.AzarakhshProcessManager
import com.example.network.CleanIpScanner
import com.example.network.ParallelTunnelEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class LonaPhase(val titleFa: String) {
    IDLE("آماده"),
    MONITORING("پایش شبکه"),
    SCANNING("اسکن IP تمیز"),
    HEALING("بهینه‌سازی مسیر"),
    INSPECTING_CF("بررسی کلودفلر")
}

data class LonaChatMessage(
    val id: Long = System.nanoTime(),
    val isUser: Boolean,
    val text: String,
    val timestampMs: Long = System.currentTimeMillis(),
    val actionTaken: String? = null,
    val actions: List<String> = emptyList()
)

data class LonaAiUiState(
    val enabled: Boolean = true,
    val phase: LonaPhase = LonaPhase.IDLE,
    val isChatBusy: Boolean = false,
    val chatStatus: String = "",
    val aiLevelTitle: String = "نگهبان سبک شبکه (بدون ML)",
    val contextLabel: String = "آذرخش Go + Ladder",
    val activeEndpointSummary: String = "آماده اتصال",
    val activeProxyCountry: String = "AUTO",
    val confidencePercent: Int = 100,
    val xp: Int = 0,
    val neuralSteps: Int = 0,
    val genePoolSize: Int = 0,
    val savedSourcesCount: Int = 0,
    val cloudSynced: Boolean = false,
    val anomalyAlert: String? = null,
    val domainFilterWarning: String? = null,
    val huntFilterLabel: String? = null,
    val lastLesson: String = "",
    val thoughts: List<String> = listOf("پایش پیوسته پینگ و سلامت مسیرها فعال است."),
    val chatMessages: List<LonaChatMessage> = listOf(
        LonaChatMessage(
            isUser = false,
            text = "نگهبان هوشمند شبکه آذرخش فعال است (سبک و بدون مدل سنگین ML). می‌توانید وضعیت اینترنت، اسکن IP تمیز یا تغییر پروتکل را با دکمه‌های زیر کنترل کنید.",
            actions = listOf("وضعیت", "اسکن IP تمیز", "روش بعدی", "وصل شو")
        )
    )
)

/**
 * Lightweight deterministic Network Guardian replacing the heavy Lona ML engine.
 * Monitors Azarakhsh Go core, ConnectionLadder, and Clean IPs with zero ML/C++ overhead.
 */
class LonaAiEngine(
    private val context: Context,
    private val repository: TunnelRepository,
    private val settingsRepository: SettingsRepository,
    private val engine: ParallelTunnelEngine
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _uiState = MutableStateFlow(LonaAiUiState())
    val uiState: StateFlow<LonaAiUiState> = _uiState.asStateFlow()

    fun setEnabled(enabled: Boolean) {
        _uiState.update {
            it.copy(
                enabled = enabled,
                phase = if (enabled) LonaPhase.MONITORING else LonaPhase.IDLE
            )
        }
    }

    fun resumeVlessAutoPilot() = Unit

    fun restoreFromPhoneIfFresh() = Unit

    fun onTunnelStarted(networkType: String) {
        val ladderStep = ConnectionLadder.step.titleFa
        val azRunning = AzarakhshProcessManager.isRunning()
        val summary = if (azRunning) "هسته Go آذرخش ($networkType)" else "$ladderStep ($networkType)"
        _uiState.update {
            it.copy(
                phase = LonaPhase.MONITORING,
                contextLabel = networkType,
                activeEndpointSummary = summary,
                thoughts = listOf("مسیر فعال: $summary")
            )
        }
    }

    fun onNetworkTypeChanged(networkType: String) {
        TunnelLogger.i(LogCategory.VPN, "GUARDIAN", "تغییر شبکه به $networkType — بررسی پایداری نشست")
        _uiState.update {
            it.copy(
                contextLabel = networkType,
                thoughts = listOf("تغییر شبکه به $networkType؛ نشست آذرخش حفظ شد.")
            )
        }
    }

    fun onTunnelStopped() {
        _uiState.update {
            it.copy(
                phase = LonaPhase.IDLE,
                activeEndpointSummary = "قطع است"
            )
        }
    }

    fun triggerCloudflareInspectionAndHeal() {
        scope.launch {
            _uiState.update {
                it.copy(
                    phase = LonaPhase.SCANNING,
                    isChatBusy = true,
                    chatStatus = "در حال پیدا کردن بهترین IP تمیز کلودفلر..."
                )
            }
            val settings = settingsRepository.settingsFlow.first()
            val bestCf = CleanIpScanner.quickDiscoverCfEndpointBlocking()
            if (!bestCf.isNullOrBlank()) {
                settingsRepository.updateSettings { s -> s.copy(activeCleanCfIp = bestCf, cleanIpBinding = true) }
                _uiState.update {
                    it.copy(
                        phase = LonaPhase.MONITORING,
                        isChatBusy = false,
                        chatStatus = "",
                        lastLesson = "بهترین IP کلودفلر اعمال شد: $bestCf",
                        thoughts = listOf("IP تمیز فعال: $bestCf")
                    )
                }
            } else {
                _uiState.update {
                    it.copy(
                        phase = LonaPhase.MONITORING,
                        isChatBusy = false,
                        chatStatus = "",
                        lastLesson = "IP فعلی حفظ شد (${settings.activeCleanCfIp.ifBlank { "خودکار" }})"
                    )
                }
            }
        }
    }

    fun triggerNonRepeatingBackgroundScan(promoteIfBetter: Boolean = false) {
        if (promoteIfBetter) {
            triggerCloudflareInspectionAndHeal()
        }
    }

    fun askLona(prompt: String) {
        val q = prompt.trim()
        if (q.isEmpty()) return
        appendMessage(isUser = true, text = q)

        scope.launch {
            _uiState.update { it.copy(isChatBusy = true, chatStatus = "در حال بررسی شبکه...") }
            val (reply, actionNote, chips) = handleCommand(q)
            appendMessage(isUser = false, text = reply, actionTaken = actionNote, actions = chips)
            _uiState.update { it.copy(isChatBusy = false, chatStatus = "") }
        }
    }

    private suspend fun handleCommand(q: String): Triple<String, String?, List<String>> {
        val lower = q.lowercase()
        val settings = settingsRepository.settingsFlow.first()
        val servers = repository.getAllServersOnce()

        return when {
            lower.contains("وضعیت") || lower.contains("status") -> {
                val az = if (AzarakhshProcessManager.isRunning()) "فعال (پورت ${AzarakhshProcessManager.SOCKS_PORT})" else "خاموش"
                val step = ConnectionLadder.step.titleFa
                val activeCount = servers.count { it.isParallelActive }
                val text = "وضعیت شبکه:\n• هسته Go آذرخش: $az\n• پله نردبان: $step\n• سرورهای فعال: $activeCount\n• IP تمیز CF: ${settings.activeCleanCfIp.ifBlank { "تنظیم نشده" }}\n• IP تمیز Google: ${settings.activeCleanGoogleIp.ifBlank { "تنظیم نشده" }}"
                Triple(text, null, listOf("اسکن IP تمیز", "روش بعدی"))
            }
            lower.contains("اسکن") || lower.contains("بهینه") || lower.contains("scan") -> {
                triggerCloudflareInspectionAndHeal()
                Triple("اسکن سریع IP تمیز کلودفلر شروع شد و در صورت یافتن گزینه سریع‌تر، خودکار اعمال می‌شود.", "اسکن IP تمیز", listOf("وضعیت"))
            }
            lower.contains("بعدی") || lower.contains("next") || lower.contains("عوض") -> {
                ConnectionLadder.requestAdvance("درخواست کاربر از نگهبان شبکه")
                Triple("درخواست سوییچ به پله بعدی نردبان اتصال ثبت شد.", "سوییچ پروتکل", listOf("وضعیت"))
            }
            lower.contains("وصل") || lower.contains("connect") -> {
                AppController.connectHandler?.invoke()
                Triple("درخواست اتصال تونل ارسال شد.", "اتصال", listOf("وضعیت", "قطع کن"))
            }
            lower.contains("قطع") || lower.contains("disconnect") -> {
                AppController.disconnectHandler?.invoke()
                Triple("درخواست قطع تونل ارسال شد.", "قطع اتصال", listOf("وصل شو"))
            }
            lower.contains("لاگ") || lower.contains("log") -> {
                AppController.shareLogsHandler?.invoke()
                Triple("خروجی لاگ تشخیصی آماده اشتراک‌گذاری شد.", "ارسال لاگ", listOf("وضعیت"))
            }
            else -> {
                val azCount = servers.count { it.endpointType == EndpointType.AZARAKHSH }
                Triple(
                    "دستورهای پشتیبانی‌شده: «وضعیت»، «اسکن IP تمیز»، «روش بعدی»، «وصل شو»، «قطع کن»، «لاگ».\nنودهای آذرخش ثبت‌شده: $azCount",
                    null,
                    listOf("وضعیت", "اسکن IP تمیز", "روش بعدی", "وصل شو")
                )
            }
        }
    }

    private fun appendMessage(
        isUser: Boolean,
        text: String,
        actionTaken: String? = null,
        actions: List<String> = emptyList()
    ) {
        _uiState.update { state ->
            val updated = (state.chatMessages + LonaChatMessage(
                isUser = isUser,
                text = text,
                actionTaken = actionTaken,
                actions = actions
            )).takeLast(40)
            state.copy(chatMessages = updated)
        }
    }
}
