package com.example.core.ai

/** Which relay the proxy should try first for a connection. NONE = normal routing. */
enum class LonaRouteHint { NONE, PREFER_TGX, PREFER_GAS_MITM }

/**
 * Route advisor used by the tunnel router. This lite build ships a neutral version:
 * it never overrides the normal routing (always NONE) and only counts outcomes.
 */
object LonaRouteAdvisor {
    private val ok = java.util.concurrent.ConcurrentHashMap<String, Int>()
    private val bad = java.util.concurrent.ConcurrentHashMap<String, Int>()

    fun preferredHintFor(appLabel: String?, sni: String?): LonaRouteHint = LonaRouteHint.NONE

    fun recordOutcome(appLabel: String?, sni: String?, route: String, success: Boolean) {
        val key = "${appLabel.orEmpty()}|${sni.orEmpty()}|$route"
        val map = if (success) ok else bad
        map.merge(key, 1) { a, b -> a + b }
    }
}
