package com.example.core.net

import com.example.data.model.BypassSettings
import com.example.data.model.TunnelProtocol

/**
 * Automatic fallback ladder. The user's saved settings are NEVER changed: the ladder only overrides them in memory
 * while the tunnel runs. Step 0 = exactly what the user configured.
 */
object ConnectionLadder {
    enum class Step(val titleFa: String) {
        CONFIGURED("تنظیمات خودت"),
        AZARAKHSH("پروتکل آذرخش (هسته Go)"),
        GOOGLE_ONLY("فقط تونل گوگل (GAS)"),
        CF_ONLY("فقط وب‌سوکت کلودفلر"),
        DNSTT("تونل DNS"),
        SECURE_DNS("DNS امن + فرگمنت TLS")
    }

    @Volatile var step: Step = Step.CONFIGURED
        private set
    @Volatile var lastSwitchMs: Long = 0L
        private set
    @Volatile var lastReason: String = ""
        private set
    @Volatile var autoEnabled: Boolean = false
    /** The AI (or anything else) can ask the supervisor to leave the current step right now. */
    @Volatile var advanceRequested: Boolean = false
        private set
    @Volatile var advanceReason: String = ""
        private set
    /** Last step on which a real probe succeeded: after a full wrap we start there, not at step 0. */
    @Volatile var lastGoodStep: Step = Step.CONFIGURED

    fun requestAdvance(reason: String) {
        advanceReason = reason
        advanceRequested = true
    }

    fun consumeAdvanceRequest(): Boolean {
        val r = advanceRequested
        advanceRequested = false
        return r
    }
    /** Set by the supervisor so the service can reset pools / close stuck sessions after a switch. */
    @Volatile var onStepChanged: ((Step) -> Unit)? = null

    fun reset() {
        advanceRequested = false
        lastGoodStep = Step.CONFIGURED
        step = Step.CONFIGURED
        lastSwitchMs = 0L
        lastReason = ""
    }

    fun setStep(s: Step, reason: String) {
        if (s == step) return
        step = s
        lastSwitchMs = System.currentTimeMillis()
        lastReason = reason
        onStepChanged?.invoke(s)
    }

    /** Which steps make sense for what the user actually has configured. */
    fun availableSteps(
        hasGas: Boolean,
        hasCfWorker: Boolean,
        hasDnstt: Boolean,
        hasAzarakhsh: Boolean = false
    ): List<Step> = buildList {
        add(Step.CONFIGURED)
        if (hasAzarakhsh) add(Step.AZARAKHSH)
        if (hasGas) add(Step.GOOGLE_ONLY)
        if (hasCfWorker) add(Step.CF_ONLY)
        if (hasDnstt) add(Step.DNSTT)
        add(Step.SECURE_DNS)
    }

    fun settingsFor(step: Step, base: BypassSettings): BypassSettings = when (step) {
        Step.CONFIGURED -> base
        Step.AZARAKHSH -> base.copy(protocol = TunnelProtocol.AZARAKHSH_NATIVE, cfWsSmartEnabled = false, tgHybridEnabled = false)
        Step.GOOGLE_ONLY -> base.copy(protocol = TunnelProtocol.GAS_PARALLEL, cfWsSmartEnabled = false, tgHybridEnabled = false)
        Step.CF_ONLY -> base.copy(protocol = TunnelProtocol.CF_WEBSOCKET, cfWsSmartEnabled = true, tgHybridEnabled = false)
        Step.DNSTT -> base.copy(protocol = TunnelProtocol.DNSTT_TUNNEL, cfWsSmartEnabled = false, tgHybridEnabled = false)
        Step.SECURE_DNS -> base.copy(protocol = TunnelProtocol.PLAIN_DNS_ONLY, cfWsSmartEnabled = false, tgHybridEnabled = false)
    }

    fun apply(base: BypassSettings): BypassSettings = settingsFor(step, base)

    /** Same list as [availableSteps] but without steps that would behave exactly like an earlier one. */
    fun distinctSteps(
        base: BypassSettings,
        hasGas: Boolean,
        hasCfWorker: Boolean,
        hasDnstt: Boolean,
        hasAzarakhsh: Boolean = false
    ): List<Step> {
        val seen = HashSet<Triple<TunnelProtocol, Boolean, Boolean>>()
        return availableSteps(hasGas, hasCfWorker, hasDnstt, hasAzarakhsh).filter {
            val e = settingsFor(it, base)
            seen.add(Triple(e.protocol, e.cfWsSmartEnabled, e.tgHybridEnabled))
        }
    }
}
