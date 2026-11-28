package com.example.core.logging

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.ConcurrentHashMap

/**
 * Runtime experiment switches shown in the Logs tab. Each one turns a single behaviour of the
 * Cloudflare-Worker WebSocket path on/off WITHOUT a rebuild, so you can find which one fixes
 * "connects, then drops at once / is weak". Read per connection, so a change applies to new
 * connections right away (no VPN restart). Current state is printed in every exported log.
 */
enum class DiagFlag(val key: String, val titleFa: String, val descFa: String, val default: Boolean) {
    WARM_POOL("warm", "ساکت‌های گرم (Warm pool)", "از قبل چند WebSocket آماده نگه می‌دارد. خاموش = هر اتصال ساکت تازه می‌سازد (پایدارتر و بدون استال).", false),
    FAST_RETRY("retry", "تلاش دوباره سریع", "اگر ساکت گرم تا ۵ ثانیه CONNECTED نداد، همان لحظه روی ساکت تازه دوباره امتحان می‌کند (قبلاً ۱۴ ثانیه صبر می‌کرد).", true),
    HARD_CLOSE("hardclose", "بستن سریع ساکت‌ها", "بعد از پایان اتصال اگر ورکر close را تأیید نکرد، بعد از ۱.۵ ثانیه ساکت را قطع می‌کند. (قبلاً ۶۰ ثانیه می‌ماند و سمت ورکر باز می‌ماند.)", true),
    PIPELINE_FIRST("pipeline", "ارسال همزمان بسته اول", "اولین بسته (ClientHello) را همراه CONNECT می‌فرستد. خاموش = اول منتظر CONNECTED می‌ماند.", true),
    DN_ACK("ack", "کنترل جریان دانلود (ACK)", "به ورکر می‌گوید چقدر دریافت شده تا حافظه‌اش پر نشود. خاموش = ورکر بدون محدودیت می‌فرستد.", true),
    DIRECT_FALLBACK("directfb", "فال‌بک به مسیر مستقیم", "وقتی ورکر جواب نداد، مستقیم از اینترنت خودت وصل می‌شود. برای IPهای فیلتر (مثل تلگرام) ۷ ثانیه هدر می‌دهد؛ خاموش = بلافاصله خطا می‌دهد تا برنامه دوباره تلاش کند.", true),
    APP_KEEPALIVE("keepalive", "پینگ ۱۵ ثانیه‌ای روی هر اتصال", "هر ۱۵ ثانیه یک پیام کوچک روی WebSocket می‌فرستد تا NAT اپراتور اتصال بیکار را نبُرد.", false),
    FORCE_PROXYIP("forceproxy", "همه ترافیک از ProxyIP", "به جای خروج مستقیم از ورکر، همه چیز از ProxyIP می‌رود. اگر مقصد (مثل تلگرام) IPهای کلودفلر را کند می‌کند، این کمک می‌کند.", false),
    LOG_CONN_DBG("logconn", "لاگ اتصال‌های سالم (DBG)", "برای هر اتصال یک خط می‌نویسد. خاموش = لاگ سبک‌تر و فقط مشکل‌ها.", true),
    LOG_WORKER_DIAG("logdiag", "گرفتن وضعیت ورکر هنگام استال", "موقع گیر کردن از ورکر می‌پرسد چه می‌بیند (یک درخواست اضافه به ورکر).", true)
}

object DiagFlags {
    private val values = ConcurrentHashMap<DiagFlag, Boolean>()
    @Volatile private var prefsInit = false
    private val _version = MutableStateFlow(0)
    val version: StateFlow<Int> = _version.asStateFlow()

    fun on(f: DiagFlag): Boolean = values[f] ?: f.default

    /** Loads the saved switches once (safe to call many times). */
    fun init(context: Context) {
        if (prefsInit) return
        synchronized(this) {
            if (prefsInit) return
            val sp = context.applicationContext.getSharedPreferences("diag_flags", Context.MODE_PRIVATE)
            DiagFlag.entries.forEach { f -> if (sp.contains(f.key)) values[f] = sp.getBoolean(f.key, f.default) }
            prefsInit = true
            _version.value++
        }
    }

    fun set(context: Context, f: DiagFlag, v: Boolean) {
        values[f] = v
        runCatching {
            context.applicationContext.getSharedPreferences("diag_flags", Context.MODE_PRIVATE)
                .edit().putBoolean(f.key, v).apply()
        }
        _version.value++
        // a marker in the log so you can see WHEN each switch changed
        TunnelLogger.i(LogCategory.SYSTEM, "DIAG-FLAG", "${f.name} = ${if (v) "ON" else "OFF"}")
    }

    fun resetAll(context: Context) {
        val sp = context.applicationContext.getSharedPreferences("diag_flags", Context.MODE_PRIVATE)
        sp.edit().clear().apply()
        values.clear()
        _version.value++
        TunnelLogger.i(LogCategory.SYSTEM, "DIAG-FLAG", "همه آزمایش‌ها به حالت پیش‌فرض برگشت")
    }

    /** One line for the log header: only the switches that differ from their default are marked with *. */
    fun summary(): String = DiagFlag.entries.joinToString(" ") { f ->
        val v = on(f)
        "${f.key}=${if (v) "on" else "off"}${if (v != f.default) "*" else ""}"
    }
}
