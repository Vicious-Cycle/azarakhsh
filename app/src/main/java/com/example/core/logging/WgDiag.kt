package com.example.core.logging

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.telephony.TelephonyManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * WireGuard diagnostics (v103). The Go core prints two line families (see azarakhsh-core/wg/telemetry.go):
 *
 *   azx-wg-stat k=v ...   cumulative counters (the last line of a session is its summary)
 *   azx-wg-ev <kind> k=v  one-off events: first-rx, hs-resp, hs-retry, rx-stall, rx-resume, authfail,
 *                         no-rx-ever, send-err, roam
 *
 * They are parsed here, written to the "WG" log tab, kept per session, turned into plain-language
 * verdicts for the Logs screen and appended to every exported log, so one exported file shows HOW the
 * path (operator / DPI) hurts the tunnel and which obfuscation change would help.
 */
class WgEvent(val atMs: Long, val kind: String, val raw: String, val kv: Map<String, String>)

class WgSession(
    val id: Int,
    val label: String,
    /** "live" for the real tunnel, "ping-obf" / "ping-plain" for the throw-away test cores. */
    val kind: String,
    val startMs: Long,
    val env: String
) {
    @Volatile var last: Map<String, String> = emptyMap()
    @Volatile var lastAtMs: Long = 0L
    internal val events = ArrayList<WgEvent>()
}

enum class WgSeverity { OK, INFO, WARN, BAD }
class WgVerdict(val severity: WgSeverity, val text: String)

class WgPingRec(
    val atMs: Long, val label: String, val mode: String,
    val ms: Int, val handshakeOk: Boolean, val handshakeMs: Int
)

object WgDiag {
    private const val MAX_SESSIONS = 24
    private const val MAX_EVENTS = 60
    private const val MAX_PINGS = 60

    private val lock = Any()
    private val sessions = ArrayList<WgSession>()
    private val pings = ArrayList<WgPingRec>()
    private var nextId = 1

    private val _version = MutableStateFlow(0)
    val version: StateFlow<Int> = _version.asStateFlow()

    // ---------------------------------------------------------------- environment

    /** "wifi" / "cellular(operator)" of the REAL underlying network (the VPN itself is skipped). */
    fun env(context: Context): String = runCatching {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val names = ArrayList<String>()
        for (n in cm.allNetworks) {
            val c = cm.getNetworkCapabilities(n) ?: continue
            if (c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            when {
                c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> names.add("wifi")
                c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                    val op = runCatching {
                        (context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager).networkOperatorName
                    }.getOrNull().orEmpty()
                    names.add(if (op.isBlank()) "cellular" else "cellular($op)")
                }
                c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> names.add("ethernet")
                else -> names.add("other")
            }
        }
        if (names.isEmpty()) "unknown" else names.distinct().joinToString("+")
    }.getOrDefault("unknown")

    // ---------------------------------------------------------------- sessions

    fun beginSession(label: String, kind: String, env: String): WgSession {
        val s = synchronized(lock) {
            val x = WgSession(nextId++, label, kind, System.currentTimeMillis(), env)
            sessions.add(x)
            while (sessions.size > MAX_SESSIONS) sessions.removeAt(0)
            x
        }
        _version.value++
        return s
    }

    /**
     * Feeds one line of core output. Returns true when it was a diagnostics line (the caller then
     * skips its own logging). [log] = false keeps throw-away ping cores out of the visible log.
     */
    fun ingest(s: WgSession, line: String, log: Boolean = true): Boolean {
        val si = line.indexOf("azx-wg-stat ")
        if (si >= 0) {
            val kv = parseKv(line.substring(si + "azx-wg-stat ".length))
            s.last = kv
            s.lastAtMs = System.currentTimeMillis()
            _version.value++
            if (log) {
                val bad = kv.long("afail") > 0
                val msg = brief(kv)
                if (bad) TunnelLogger.w(LogCategory.WG, "WG-STAT", msg, line.substring(si))
                else TunnelLogger.d(LogCategory.WG, "WG-STAT", msg, line.substring(si))
            }
            return true
        }
        val ei = line.indexOf("azx-wg-ev ")
        if (ei >= 0) {
            val rest = line.substring(ei + "azx-wg-ev ".length).trim()
            val kind = rest.substringBefore(' ')
            val kv = parseKv(rest.substringAfter(' ', ""))
            synchronized(lock) {
                s.events.add(WgEvent(System.currentTimeMillis(), kind, rest, kv))
                while (s.events.size > MAX_EVENTS) s.events.removeAt(0)
            }
            _version.value++
            if (log) {
                val warn = kind in WARN_EVENTS
                val text = eventText(kind, kv)
                if (warn) TunnelLogger.w(LogCategory.WG, "WG-EV", text, rest)
                else TunnelLogger.i(LogCategory.WG, "WG-EV", text, rest)
            }
            return true
        }
        return false
    }

    fun recordPing(label: String, kind: String, ms: Int, handshakeOk: Boolean, handshakeMs: Int, session: WgSession?) {
        val mode = session?.last?.get("mode") ?: kind.removePrefix("ping-")
        synchronized(lock) {
            pings.add(WgPingRec(System.currentTimeMillis(), label, mode, ms, handshakeOk, handshakeMs))
            while (pings.size > MAX_PINGS) pings.removeAt(0)
        }
        _version.value++
    }

    fun latestLive(): WgSession? = synchronized(lock) {
        sessions.lastOrNull { it.kind == "live" } ?: sessions.lastOrNull()
    }

    fun clear() {
        synchronized(lock) { sessions.clear(); pings.clear() }
        _version.value++
    }

    // ---------------------------------------------------------------- text helpers

    private val WARN_EVENTS = setOf("hs-retry", "rx-stall", "no-rx-ever", "authfail", "send-err", "wd-kick", "wd-err")

    private fun parseKv(s: String): Map<String, String> {
        val m = LinkedHashMap<String, String>()
        for (tok in s.trim().split(' ')) {
            val i = tok.indexOf('=')
            if (i > 0) m[tok.substring(0, i)] = tok.substring(i + 1)
        }
        return m
    }

    private fun Map<String, String>.long(k: String): Long = this[k]?.toLongOrNull() ?: 0L
    private fun Map<String, String>.dbl(k: String): Double = this[k]?.toDoubleOrNull() ?: -1.0

    private fun kb(v: Long): String = when {
        v < 1024 -> "${v}B"
        v < 1024 * 1024 -> String.format(Locale.US, "%.1fKB", v / 1024.0)
        else -> String.format(Locale.US, "%.2fMB", v / 1048576.0)
    }

    /** One readable line from a stat map. */
    fun brief(k: Map<String, String>): String =
        "t=${k["t"]}s ${k["mode"]} | ↑${k.long("txp")}p ${kb(k.long("txw"))} ↓${k.long("rxp")}p ${kb(k.long("rxw"))} | " +
            "hs ${k.long("hsi")}/${k.long("hsr")} retry=${k.long("hsretry")} | junk ${k.long("jtx")}/${k.long("jrx")} | " +
            "authfail=${k.long("afail")} rx-age=${k["rxage"]}s"

    private fun eventText(kind: String, kv: Map<String, String>): String = when (kind) {
        "first-rx" -> "اولین پکت از سرور رسید (${kv["after"]})"
        "hs-resp" -> "جواب هندشیک رسید؛ RTT=${kv["rtt"]} (init=${kv["inits"]}, retry=${kv["retries"]})"
        "hs-retry" -> "هندشیک بی‌جواب ماند و دوباره فرستاده شد (#${kv["n"]}، ${kv["since_prev"]} بعد از قبلی)"
        "rx-stall" -> "قطع جریان برگشتی بعد از ${kv["after"]} (دریافت‌شده ${kv["rx_total"]}، ارسال‌شده ${kv["tx_total"]})"
        "rx-resume" -> "جریان برگشتی دوباره برقرار شد (${kv["stalled_for"]} قطع بود)"
        "no-rx-ever" -> "تا ${kv["t"]} هیچ پکتی از سرور نرسید (init=${kv["inits"]})"
        "authfail" -> "پکت نامعتبر رسید: n=${kv["n"]} کل=${kv["total"]}"
        "send-err" -> "خطای ارسال UDP #${kv["n"]}: ${kv["err"]}"
        "roam" -> "پورت مبدأ UDP عوض شد (#${kv["n"]}، آخرین دریافت ${kv["rx_age"]} پیش)"
        "wd-kick" -> "نگهبان هندشیک: پورت UDP جدید + هندشیک تازه (#${kv["n"]}، دلیل=${kv["reason"]}، بدون decoy=${kv["plain"]}، ${kv["t"]} از شروع)"
        "wd-ok" -> "هندشیک بعد از ${kv["kicks"]} بار تلاش دوباره جواب گرفت (${kv["t"]} از شروع)"
        "wd-err" -> "خطای نگهبان هندشیک (${kv["step"]}): ${kv["err"]}"
        "start" -> "هسته WG شروع شد: mode=${kv["mode"]} mtu=${kv["mtu"]} endpoint=${kv["endpoint"]}"
        else -> kind
    }

    // ---------------------------------------------------------------- verdicts

    private fun secs(v: String?): Double = v?.removeSuffix("s")?.toDoubleOrNull() ?: -1.0

    fun verdicts(s: WgSession): List<WgVerdict> {
        val out = ArrayList<WgVerdict>()
        val k = s.last
        val evs = synchronized(lock) { ArrayList(s.events) }
        if (k.isEmpty()) {
            out.add(WgVerdict(WgSeverity.INFO, "هنوز آماری از هسته نرسیده (هسته تازه شروع شده)."))
            return out
        }
        val t = k.long("t")
        val mode = k["mode"] ?: "?"
        val hsi = k.long("hsi"); val hsr = k.long("hsr"); val retry = k.long("hsretry")
        val afail = k.long("afail"); val rxp = k.long("rxp"); val txp = k.long("txp")
        val txw = k.long("txw"); val txpay = k.long("txpay"); val jtxw = k.long("jtxw")

        // 1) handshake never answered
        if (hsi >= 1 && hsr == 0L && t >= 8) {
            when {
                mode == "frame" && afail > 0 -> out.add(WgVerdict(WgSeverity.BAD,
                    "از سرور پکت رسید ولی احراز هویت نشد ($afail بار): ObfsKey اشتباه است، ساعت گوشی/سرور بیشتر از ۶ ساعت اختلاف دارد، یا wg-shim قدیمی (v101/v102) است."))
                mode == "frame" -> out.add(WgVerdict(WgSeverity.BAD,
                    "هندشیک رفت و هیچ پکتی برنگشت (init=$hsi). یا UDP/IP/پورت سرور بلاک است یا wg-shim بالا نیست. همین سرور را با حالت decoy/plain تست کن: اگر آنجا جواب داد مشکل کلید/شیم است، اگر نه مسیر UDP بسته است."))
                else -> out.add(WgVerdict(WgSeverity.BAD,
                    "هندشیک رفت و جوابی نیامد (init=$hsi، retry=$retry). UDP/IP/پورت بلاک یا بسیار ناپایدار است، یا سرور/کلید اشتباه است."))
            }
        } else if (hsr > 0) {
            val rtts = evs.filter { it.kind == "hs-resp" }.mapNotNull { it.kv["rtt"]?.removeSuffix("ms")?.toLongOrNull() }
            if (rtts.isNotEmpty()) {
                val worst = rtts.maxOrNull() ?: 0L
                if (worst > 1500) out.add(WgVerdict(WgSeverity.WARN, "RTT هندشیک بالا بود (${rtts.joinToString("/")} ms): throttle یا مسیر خیلی طولانی."))
                else out.add(WgVerdict(WgSeverity.OK, "هندشیک جواب گرفت (RTT ${rtts.joinToString("/")} ms)."))
            }
            if (retry > 0) out.add(WgVerdict(WgSeverity.WARN,
                "$retry بار هندشیک بی‌جواب ماند و دوباره فرستاده شد؛ بخشی از پکت‌ها در مسیر گم می‌شوند (loss/throttle روی پکت‌های هندشیک)."))
        }

        // 2) rx stalls: pattern in time / volume
        val stalls = evs.filter { it.kind == "rx-stall" }
        if (stalls.isNotEmpty()) {
            val after = stalls.mapNotNull { secs(it.kv["after"]).takeIf { v -> v >= 0 } }
            val bytes = stalls.mapNotNull { it.kv["rx_total"]?.removeSuffix("B")?.toLongOrNull() }
            var msg = "جریان برگشتی ${stalls.size} بار وسط کار قطع شد (در ثانیه‌های ${after.joinToString { it.toInt().toString() }}"
            if (bytes.isNotEmpty()) msg += "؛ حجم دریافتی تا آن لحظه ${bytes.joinToString { kb(it) }}"
            msg += ")."
            out.add(WgVerdict(WgSeverity.BAD, msg))
            if (after.size >= 2) {
                val avg = after.average()
                if (avg > 0 && ((after.maxOrNull() ?: 0.0) - (after.minOrNull() ?: 0.0)) <= avg * 0.25) {
                    out.add(WgVerdict(WgSeverity.WARN, "فاصلهٔ قطع‌ها تقریباً ثابت است (≈${avg.toInt()} ثانیه): احتمال timeout یا تایمر ثابت DPI/اپراتور روی جریان UDP."))
                }
            }
            if (bytes.size >= 2) {
                val avgB = bytes.average()
                if (avgB > 0 && ((bytes.maxOrNull() ?: 0L) - (bytes.minOrNull() ?: 0L)) <= avgB * 0.25) {
                    out.add(WgVerdict(WgSeverity.WARN, "قطع‌ها نزدیک یک حجم ثابت اتفاق افتاده (≈${kb(avgB.toLong())}): احتمال سقف حجمی روی جریان."))
                }
            }
            val resumes = evs.filter { it.kind == "rx-resume" }.size
            if (resumes < stalls.size) out.add(WgVerdict(WgSeverity.BAD, "آخرین قطع هنوز برنگشته؛ جریان کاملاً بریده شده (blackhole)."))
            else out.add(WgVerdict(WgSeverity.INFO, "بعد از هر قطع جریان برگشت: بیشتر شبیه throttle/نوسان است تا بلاک دائمی."))
        }

        // 3) invalid packets while it works
        if (afail > 0 && hsr > 0) out.add(WgVerdict(WgSeverity.WARN,
            "$afail پکت نامعتبر از مسیر رسید (حدود ${kb(k.long("afw"))}): تزریق/خرابی توسط دستگاه میانی، یا پکت اسکن/پروب."))

        // 4) socket errors
        val serr = k.long("serr")
        if (serr > 0) out.add(WgVerdict(WgSeverity.WARN, "$serr خطای ارسال سوکت UDP (جزئیات در رویدادهای send-err): شبکه قطع/تغییر کرده یا سیستم ارسال را رد می‌کند."))

        // 5) roaming
        val roam = k.long("roam")
        if (roam > 0) out.add(WgVerdict(WgSeverity.INFO, "پورت مبدأ $roam بار عوض شد (roam). اگر بعد از هر roam قطعی/retry دیده می‌شود، مسیر روی پورت مبدأ حساس است."))

        // 6) cost of the obfuscation
        if (mode == "frame" && txpay > 0 && txw > 0) {
            val over = (txw - txpay) * 100.0 / txpay
            val junkPct = if (txw > 0) jtxw * 100.0 / txw else 0.0
            out.add(WgVerdict(WgSeverity.INFO, String.format(Locale.US,
                "سربار مبهم‌سازی در ارسال: %.1f%% (junk %.1f%% از بایت‌های ارسالی).", over, junkPct)))
        }

        if (out.none { it.severity == WgSeverity.BAD || it.severity == WgSeverity.WARN } && hsr > 0 && rxp > 0 && txp > 0) {
            out.add(WgVerdict(WgSeverity.OK, "مشکلی دیده نشد: هندشیک اوکی، ${k.long("rxp")} پکت دریافتی، بدون قطع جریان."))
        }
        return out
    }

    /** Short summary for one ping probe (goes into the WG-PING log line). */
    fun briefSummary(s: WgSession): String {
        val k = s.last
        if (k.isEmpty()) return "core-stats: none"
        return "core-stats: mode=${k["mode"]} init=${k.long("hsi")} resp=${k.long("hsr")} retry=${k.long("hsretry")} " +
            "tx=${k.long("txp")}p rx=${k.long("rxp")}p junk=${k.long("jtx")}/${k.long("jrx")} authfail=${k.long("afail")} serr=${k.long("serr")}"
    }

    // ---------------------------------------------------------------- export

    fun report(): String {
        val (snap, pingSnap) = synchronized(lock) { Pair(ArrayList(sessions), ArrayList(pings)) }
        if (snap.isEmpty() && pingSnap.isEmpty()) return ""
        val fmt = SimpleDateFormat("HH:mm:ss", Locale.US)
        val sb = StringBuilder()
        sb.appendLine("=== WireGuard diagnostics (Go core azx-wg-stat / azx-wg-ev) ===")
        sb.appendLine("HOW TO READ: hs i/r = handshake inits sent / responses received | afail = datagrams that failed authentication |")
        sb.appendLine("  jtx/jrx = junk frames sent/received | txh/rxh = datagram size histogram (<100/<200/<400/<700/<1000/<1300/>=1300 B) |")
        sb.appendLine("  rx-stall = we kept sending data and nothing came back | no-rx-ever = server never answered at all")

        val live = snap.filter { it.kind == "live" }
        for (s in live.asReversed().take(6)) {
            sb.appendLine()
            sb.appendLine("#${s.id} LIVE ${s.label} | net=${s.env} | started ${fmt.format(Date(s.startMs))}")
            val k = s.last
            if (k.isEmpty()) {
                sb.appendLine("   (no stats received)")
            } else {
                sb.appendLine("   " + brief(k))
                sb.appendLine("   wire: tx=${kb(k.long("txw"))} (payload ${kb(k.long("txpay"))}) rx=${kb(k.long("rxw"))} (payload ${kb(k.long("rxpay"))}) | wg-level tx=${kb(k.long("wgtx"))} rx=${kb(k.long("wgrx"))} | last-handshake-age=${k["hsage"]}s")
                sb.appendLine("   txh=${k["txh"]} rxh=${k["rxh"]} | keepalives tx=${k.long("kati")} rx=${k.long("karx")} | send-errors=${k.long("serr")} roams=${k.long("roam")} decoy-bursts=${k.long("decoy")}")
            }
            val evs = synchronized(lock) { ArrayList(s.events) }
            if (evs.isNotEmpty()) {
                sb.appendLine("   events (last ${minOf(evs.size, 25)}):")
                for (e in evs.takeLast(25)) sb.appendLine("     [${fmt.format(Date(e.atMs))}] ${e.raw}")
            }
            for (v in verdicts(s)) sb.appendLine("   >> ${v.severity.name}: ${v.text}")
        }

        if (pingSnap.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine("PING PROBES by obfuscation mode (frame / decoy / plain), newest ${pingSnap.size}:")
            for ((mode, list) in pingSnap.groupBy { it.mode }) {
                val ok = list.count { it.ms > 0 }
                val hsOnly = list.count { it.ms <= 0 && it.handshakeOk }
                val dead = list.count { !it.handshakeOk }
                val hs = list.filter { it.handshakeMs > 0 }.map { it.handshakeMs }.sorted()
                val med = if (hs.isEmpty()) "-" else "${hs[(hs.size - 1) / 2]}ms"
                sb.appendLine("   $mode: ok=$ok handshake-but-no-traffic=$hsOnly no-handshake=$dead median-handshake=$med (n=${list.size})")
            }
        }
        sb.appendLine("====================================")
        return sb.toString()
    }
}
