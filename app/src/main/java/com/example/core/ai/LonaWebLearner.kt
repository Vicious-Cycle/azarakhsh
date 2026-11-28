package com.example.core.ai

import okhttp3.HttpUrl

/** URL / IP safety checks shared by the config hunter (the full web-learner is not part of this lite build). */
object LonaWebLearner {
    private val v4 = Regex("""\d{1,3}(\.\d{1,3}){3}""")

    /** true only for a dotted IPv4 that is a normal public address (no LAN, loopback, CGNAT, link-local, multicast...). */
    fun isPublicRoutableIp(ip: String): Boolean {
        val parts = ip.trim().split('.')
        if (parts.size != 4) return false
        val o = IntArray(4)
        for (i in 0 until 4) {
            val n = parts[i].toIntOrNull() ?: return false
            if (n !in 0..255) return false
            o[i] = n
        }
        val a = o[0]
        val b = o[1]
        return when {
            a == 0 || a == 10 || a == 127 -> false
            a == 100 && b in 64..127 -> false
            a == 169 && b == 254 -> false
            a == 172 && b in 16..31 -> false
            a == 192 && b == 168 -> false
            a == 192 && b == 0 && o[2] == 0 -> false
            a == 198 && (b == 18 || b == 19) -> false
            a >= 224 -> false
            else -> true
        }
    }

    /** A downloaded list must never make the app probe the user's own LAN / localhost. */
    fun isSafeFetchUrl(url: HttpUrl): Boolean {
        if (url.scheme != "http" && url.scheme != "https") return false
        val h = url.host.lowercase()
        if (h == "localhost" || h.endsWith(".localhost") || h.endsWith(".local") ||
            h.endsWith(".internal") || h.endsWith(".lan")
        ) return false
        if (h.contains(':')) {
            return !(h == "::1" || h == "::" || h.startsWith("fe80") || h.startsWith("fc") || h.startsWith("fd"))
        }
        return if (v4.matches(h)) isPublicRoutableIp(h) else true
    }
}
