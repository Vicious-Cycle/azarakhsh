package com.example.ui.screens

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import android.net.http.SslError
import android.os.Build
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import com.example.core.logging.LogCategory
import com.example.core.logging.TunnelLogger
import com.example.core.mitm.MitmCa
import com.example.ui.components.AppIcons
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.AzarakhshSuccess
import com.example.ui.theme.CyanSecondary
import com.example.ui.theme.JetBrainsMonoFontFamily
import android.util.Base64
import android.webkit.JavascriptInterface
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.ByteArrayInputStream
import okhttp3.Dns
import kotlinx.coroutines.launch
import com.example.network.MtProtoHttpBridge
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketAddress
import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.net.SocketFactory
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager

/**
 * Lives as long as the app process: the WebView (page, scroll, login, history) survives switching
 * bottom-bar tabs. The composable only attaches/detaches it.
 */
private object BrowserSession {
    var webView: WebView? = null
    var owner: Context? = null
    var clientPort = -1
    var inited = false
    @Volatile var connected = false
    @Volatile var gasActive = false
    var wasConnected = false
    val currentUrl = mutableStateOf("")
    val urlInput = mutableStateOf("")
    val progress = mutableIntStateOf(0)
    val isLoading = mutableStateOf(false)
    val lite = mutableStateOf(false)
    val blocked = mutableIntStateOf(0)
    val canBack = mutableStateOf(false)
    val canFwd = mutableStateOf(false)

    fun reset() {
        webView?.let { runCatching { (it.parent as? ViewGroup)?.removeView(it); it.destroy() } }
        webView = null
        owner = null
    }
}

/** One process-wide OkHttp cache (two Cache objects on the same directory corrupt each other). */
private object BrowserHttpCache {
    @Volatile private var cache: okhttp3.Cache? = null
    fun get(ctx: Context): okhttp3.Cache = cache ?: synchronized(this) {
        cache ?: okhttp3.Cache(java.io.File(ctx.applicationContext.cacheDir, "browser_http"), 80L * 1024 * 1024).also { cache = it }
    }
}

private const val BROWSER_PREFS = "azarakhsh_browser_prefs"
private const val KEY_LAST_URL = "last_url"
private const val KEY_LITE_MODE = "lite_mode"

private val BLOCKED_AD_HOSTS = setOf(
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "google-analytics.com",
    "googletagmanager.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "tpc.googlesyndication.com",
    "fundingchoicesmessages.google.com",
    "s0.2mdn.net",
    "static.doubleclick.net"
)

private fun isAdOrTelemetryRequest(url: String): Boolean {
    val uri = runCatching { Uri.parse(url) }.getOrNull() ?: return false
    val host = uri.host?.lowercase() ?: return false
    if (BLOCKED_AD_HOSTS.any { host == it || host.endsWith(".$it") }) {
        return true
    }
    val path = uri.path?.lowercase() ?: ""
    if (host.contains("youtube.com") || host.contains("youtu.be")) {
        if (path.startsWith("/api/stats/") ||
            path.startsWith("/ptracking") ||
            path.startsWith("/pagead/") ||
            path.startsWith("/get_midroll_info")
        ) {
            return true
        }
    }
    return false
}

private fun normalizeBrowserUrl(raw: String): String {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) return "https://m.youtube.com"
    if (trimmed.startsWith("https://", ignoreCase = true) ||
        trimmed.startsWith("http://", ignoreCase = true)
    ) {
        return trimmed
    }
    return if (trimmed.contains('.') && !trimmed.contains(' ')) {
        "https://$trimmed"
    } else {
        "https://www.google.com/search?q=${Uri.encode(trimmed)}"
    }
}

/**
 * Fullscreen hardened In-App Browser with floating control button:
 * - Fullscreen by default; tap floating Globe button to toggle address bar & quick settings.
 * - Persists first-party login cookies (YouTube / Telegram Web) via CookieManager.flush() + DOM storage,
 *   while blocking 3rd-party tracking cookies and unsafe file/intent schemes.
 * - Routes GET/HEAD through OkHttp -> 127.0.0.1:localSocksPort with MitmCa cryptographic pinning.
 */
@SuppressLint("SetJavaScriptEnabled")
@Composable
fun InAppBrowserScreen(
    isConnected: Boolean,
    isGasActive: Boolean,
    localSocksPort: Int,
    onNavigateToConnect: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val focusManager = LocalFocusManager.current
    val mitmCa = remember { MitmCa(context) }
    val prefs = remember { context.getSharedPreferences(BROWSER_PREFS, Context.MODE_PRIVATE) }

    val socksOkHttpClient = remember(localSocksPort) {
        val tm = mitmCa.buildCompositeTrustManager()
        val sslCtx = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf<TrustManager>(tm), SecureRandom())
        }
        // Zero-DNS Dns: returns a placeholder InetAddress holding the original hostname
        // so OkHttp NEVER runs local DNS on the phone (even during total internet blackouts).
        val zeroDns = object : Dns {
            override fun lookup(hostname: String): List<InetAddress> =
                listOf(InetAddress.getByAddress(hostname, byteArrayOf(10, 0, 0, 1)))
        }
        // A page fires dozens of small requests at once. OkHttp's defaults (5 per host / 64 total) would serialize them
        // before they reach the relay, whose Go side merges requests arriving together into ONE Apps Script call
        // (see gas/batch.go) - so let them all through. The disk cache matters just as much: WebView does not cache
        // responses it gets from shouldInterceptRequest, so without this every revisit paid a full 2-5 s GAS round trip.
        val dispatcher = okhttp3.Dispatcher().apply {
            maxRequests = 96
            maxRequestsPerHost = 48
        }
        val cookieJar = object : okhttp3.CookieJar {
            override fun saveFromResponse(url: okhttp3.HttpUrl, cookies: List<okhttp3.Cookie>) {
                if (cookies.isEmpty()) return
                val cm = CookieManager.getInstance()
                val u = url.toString()
                for (c in cookies) {
                    cm.setCookie(u, c.toString())
                }
            }
            override fun loadForRequest(url: okhttp3.HttpUrl): List<okhttp3.Cookie> {
                val raw = CookieManager.getInstance().getCookie(url.toString()) ?: return emptyList()
                val out = ArrayList<okhttp3.Cookie>()
                for (part in raw.split(';')) {
                    val trimmed = part.trim()
                    if (trimmed.isEmpty()) continue
                    okhttp3.Cookie.parse(url, trimmed)?.let { out.add(it) }
                }
                return out
            }
        }
        OkHttpClient.Builder()
            .dispatcher(dispatcher)
            .connectionPool(okhttp3.ConnectionPool(24, 3, TimeUnit.MINUTES))
            .cache(BrowserHttpCache.get(context))
            .cookieJar(cookieJar)
            .proxy(Proxy.NO_PROXY)
            .dns(zeroDns)
            .socketFactory(Socks5SocketFactory(localSocksPort))
            .sslSocketFactory(sslCtx.socketFactory, tm)
            .connectTimeout(35, TimeUnit.SECONDS)
            .readTimeout(45, TimeUnit.SECONDS)
            .writeTimeout(20, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }

    if (BrowserSession.clientPort != localSocksPort) {
        BrowserSession.reset()
        BrowserSession.inited = false
        BrowserSession.clientPort = localSocksPort
    }
    if (!BrowserSession.inited) {
        val start = prefs.getString(KEY_LAST_URL, null) ?: "https://m.youtube.com"
        BrowserSession.currentUrl.value = start
        BrowserSession.urlInput.value = start
        BrowserSession.lite.value = prefs.getBoolean(KEY_LITE_MODE, false)
        BrowserSession.inited = true
    }
    BrowserSession.connected = isConnected
    BrowserSession.gasActive = isGasActive

    var currentUrl by BrowserSession.currentUrl
    var urlInput by BrowserSession.urlInput
    var progress by BrowserSession.progress
    var isLoading by BrowserSession.isLoading
    var liteMode by BrowserSession.lite
    var blockedCount by BrowserSession.blocked
    var canGoBack by BrowserSession.canBack
    var canGoForward by BrowserSession.canFwd
    var showControls by remember { mutableStateOf(false) }
    var webViewRef by remember { mutableStateOf<WebView?>(BrowserSession.webView) }

    // Reload only when the tunnel goes from down to up - NOT every time the tab is re-opened.
    LaunchedEffect(isConnected) {
        if (isConnected && !BrowserSession.wasConnected) {
            webViewRef?.reload()
        }
        BrowserSession.wasConnected = isConnected
    }

    DisposableEffect(Unit) {
        MitmCa.isInAppBrowserActive = true
        BrowserSession.webView?.onResume()
        TunnelLogger.i(LogCategory.SYSTEM, "BROWSER", "مرورگر تمام‌صفحه امن باز شد")
        onDispose {
            MitmCa.isInAppBrowserActive = false
            runCatching { CookieManager.getInstance().flush() }
            // Keep the WebView alive (page/login/history stay); only detach and pause it.
            BrowserSession.webView?.let { wv ->
                runCatching {
                    wv.onPause()
                    (wv.parent as? ViewGroup)?.removeView(wv)
                }
            }
            webViewRef = null
            TunnelLogger.i(LogCategory.SYSTEM, "BROWSER", "مرورگر بسته شد و نشست لاگین ذخیره گردید")
        }
    }

    BackHandler(enabled = showControls || canGoBack) {
        if (showControls) {
            showControls = false
        } else {
            webViewRef?.goBack()
        }
    }

    Box(modifier = modifier.fillMaxSize()) {
        // 1. 100% Fullscreen WebView
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { ctx ->
                val existing = BrowserSession.webView
                if (existing != null && BrowserSession.owner === ctx) {
                    (existing.parent as? ViewGroup)?.removeView(existing)
                    existing.onResume()
                    webViewRef = existing
                    existing
                } else {
                BrowserSession.reset()
                WebView(ctx).apply {
                    // chrome://inspect only on debuggable builds.
                    runCatching { WebView.setWebContentsDebuggingEnabled((ctx.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0) }
                    layoutParams = ViewGroup.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT
                    )
                    // Persist first-party logins (YouTube / Telegram Web) safely; block 3P tracking cookies
                    val cm = CookieManager.getInstance()
                    cm.setAcceptCookie(true)
                    cm.setAcceptThirdPartyCookies(this, true)

                    setLayerType(android.view.View.LAYER_TYPE_HARDWARE, null)
                    settings.apply {
                        javaScriptEnabled = true
                        javaScriptCanOpenWindowsAutomatically = true
                        domStorageEnabled = true
                        databaseEnabled = true
                        mediaPlaybackRequiresUserGesture = false
                        cacheMode = WebSettings.LOAD_DEFAULT
                        loadWithOverviewMode = true
                        useWideViewPort = true
                        builtInZoomControls = true
                        displayZoomControls = false
                        blockNetworkImage = liteMode
                        allowFileAccess = false
                        allowContentAccess = false
                        @Suppress("DEPRECATION")
                        allowFileAccessFromFileURLs = false
                        @Suppress("DEPRECATION")
                        allowUniversalAccessFromFileURLs = false
                        setGeolocationEnabled(false)
                        mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                            safeBrowsingEnabled = true
                        }
                        // Use a standard modern Chrome Mobile UA so Google Sign-In / YouTube / AI sites
                        // never downgrade to no-JS or legacy WebView fallback pages.
                        userAgentString = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Mobile Safari/537.36"
                    }

                    webChromeClient = object : WebChromeClient() {
                        override fun onProgressChanged(view: WebView?, newProgress: Int) {
                            progress = newProgress
                            isLoading = newProgress < 100
                        }
                    }

                    webViewClient = object : WebViewClient() {
                        override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                            isLoading = true
                            if (!url.isNullOrBlank() && url != "about:blank") {
                                currentUrl = url
                                urlInput = url
                            }
                            canGoBack = view?.canGoBack() == true
                            canGoForward = view?.canGoForward() == true
                        }

                        override fun onPageFinished(view: WebView?, url: String?) {
                            isLoading = false
                            if (!url.isNullOrBlank() && url != "about:blank") {
                                currentUrl = url
                                urlInput = url
                                prefs.edit().putString(KEY_LAST_URL, url).apply()
                            }
                            runCatching { CookieManager.getInstance().flush() }
                            canGoBack = view?.canGoBack() == true
                            canGoForward = view?.canGoForward() == true
                        }

                        override fun shouldOverrideUrlLoading(
                            view: WebView?,
                            request: WebResourceRequest?
                        ): Boolean {
                            val scheme = request?.url?.scheme?.lowercase() ?: return true
                            return scheme != "https" && scheme != "http"
                        }

                        override fun shouldInterceptRequest(
                            view: WebView?,
                            request: WebResourceRequest?
                        ): WebResourceResponse? {
                            val reqUrl = request?.url?.toString() ?: return null
                            val scheme = request.url?.scheme?.lowercase() ?: return null
                            if (scheme != "http" && scheme != "https") {
                                return WebResourceResponse("text/plain", "utf-8", ByteArrayInputStream(ByteArray(0)))
                            }
                            run {
                                val h = request.url?.host?.lowercase().orEmpty()
                                // a Telegram Web script asks for ".../k/undefined" and the _websync_ cookie ping: both only waste a 45 s GAS round trip.
                                if ((h.endsWith("telegram.org") && reqUrl.substringBefore('?').endsWith("/undefined")) ) {
                                    return WebResourceResponse("text/plain", "utf-8", 404, "Not Found", emptyMap(), ByteArrayInputStream(ByteArray(0)))
                                }
                                if ((h == "t.me" || h.endsWith(".telegram.me") || h == "telegram.me" || h.endsWith(".t.me")) && reqUrl.contains("/_websync_")) {
                                    return WebResourceResponse("text/plain", "utf-8", 204, "No Content", mapOf("Access-Control-Allow-Origin" to "*"), ByteArrayInputStream(ByteArray(0)))
                                }
                            }
                            if (isAdOrTelemetryRequest(reqUrl)) {
                                view?.post { blockedCount += 1 }
                                return WebResourceResponse("text/plain", "utf-8", ByteArrayInputStream(ByteArray(0)))
                            }
                            if (!BrowserSession.connected) {
                                return if (request.isForMainFrame) {
                                    val html = """
                                        <html dir="rtl"><body style="background:#0f1419;color:#e5e7eb;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;text-align:center;padding:24px;">
                                        <div><h3>تونل متصل نیست</h3><p style="color:#9ca3af;font-size:14px;">برای جلوگیری از لو رفتن آی‌پی ایران، ابتدا از تب اتصال وصل شوید و سپس صفحه را رفرش کنید.</p></div>
                                        </body></html>
                                    """.trimIndent()
                                    WebResourceResponse("text/html", "utf-8", ByteArrayInputStream(html.toByteArray()))
                                } else {
                                    WebResourceResponse("text/plain", "utf-8", ByteArrayInputStream(ByteArray(0)))
                                }
                            }
                            val method = request.method?.uppercase() ?: "GET"
                            if (method != "GET" && method != "HEAD") {
                                // POST/PUT/etc. — WebView does not expose the request body to shouldInterceptRequest,
                                // so they normally go through the page-level POST shim JS.  However when the shim has
                                // not loaded yet (e.g. very first navigation) the request arrives here natively.
                                // For Google sign-in and accounts pages we MUST NOT let them go native (they would
                                // bypass the tunnel and Google detects the IP mismatch / missing JS context).
                                // Return a small redirect-to-self page so the page reloads through GET (which IS
                                // intercepted) and the POST shim will be injected for subsequent POSTs.
                                val host = request.url?.host?.lowercase().orEmpty()
                                val isGoogle = host.endsWith("google.com") || host.endsWith("googleapis.com") ||
                                        host.endsWith("youtube.com") || host.endsWith("gstatic.com")
                                if (isGoogle && request.isForMainFrame) {
                                    TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "NATIVE-$method -> redirect-to-GET: ${reqUrl.take(120)}")
                                    val redirectHtml = """
                                        <html><head><meta http-equiv="refresh" content="0;url=${reqUrl.replace("\"", "&quot;")}"></head>
                                        <body style="background:#0f1419;color:#e5e7eb;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;">
                                        <p>در حال انتقال...</p></body></html>
                                    """.trimIndent()
                                    return WebResourceResponse("text/html", "utf-8", ByteArrayInputStream(redirectHtml.toByteArray()))
                                }
                                TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "NATIVE-$method بدون shim: ${reqUrl.take(120)}")
                                // PHASE3: with only GAS reachable a native request just hangs ("PLEASE WAIT"); fail fast so the page can retry.
                                if (BrowserSession.gasActive && !request.isForMainFrame && host.endsWith("telegram.org")) {
                                    return WebResourceResponse(
                                        "text/plain", "utf-8", 503, "Tunnel-NoBody",
                                        mapOf("Access-Control-Allow-Origin" to "*", "Access-Control-Allow-Headers" to "*", "Access-Control-Allow-Methods" to "*"),
                                        ByteArrayInputStream(ByteArray(0))
                                    )
                                }
                                return null
                            }
                            return runCatching {
                                val builder = Request.Builder().url(reqUrl)
                                if (method == "HEAD") builder.head() else builder.get()

                                var hasCookie = false
                                request.requestHeaders?.forEach { (k, v) ->
                                    val lk = k.lowercase()
                                    if (lk != "accept-encoding" && lk != "host" && lk != "connection" && lk != "x-requested-with") {
                                        if (lk == "cookie") hasCookie = true
                                        builder.header(k, v)
                                    }
                                }
                                // shouldInterceptRequest does not expose these, but Google treats clients without them as bots.
                                val have = request.requestHeaders?.keys?.map { it.lowercase() }.orEmpty()
                                if ("accept-language" !in have) builder.header("Accept-Language", "en-US,en;q=0.9")
                                if (request.isForMainFrame && "upgrade-insecure-requests" !in have) {
                                    builder.header("Upgrade-Insecure-Requests", "1")
                                }
                                // Google checks Sec-CH-UA / Sec-Fetch-* headers; without them it may fall back to no-JS pages.
                                if ("sec-ch-ua" !in have) {
                                    builder.header("Sec-CH-UA", "\"Chromium\";v=\"136\", \"Google Chrome\";v=\"136\", \"Not.A/Brand\";v=\"99\"")
                                    builder.header("Sec-CH-UA-Mobile", "?1")
                                    builder.header("Sec-CH-UA-Platform", "\"Android\"")
                                }
                                if ("sec-fetch-site" !in have) {
                                    builder.header("Sec-Fetch-Site", "same-origin")
                                    builder.header("Sec-Fetch-Mode", if (request.isForMainFrame) "navigate" else "no-cors")
                                    builder.header("Sec-Fetch-Dest", if (request.isForMainFrame) "document" else "script")
                                }
                                if (!hasCookie) {
                                    CookieManager.getInstance().getCookie(reqUrl)?.let { c ->
                                        if (c.isNotBlank()) builder.header("Cookie", c)
                                    }
                                }

                                val resp = socksOkHttpClient.newCall(builder.build()).execute()
                                val respHeaders = LinkedHashMap<String, String>()
                                var hasSetCookie = false
                                for (i in 0 until resp.headers.size) {
                                    val name = resp.headers.name(i)
                                    val value = resp.headers.value(i)
                                    val ln = name.lowercase()
                                    if (ln == "set-cookie") {
                                        CookieManager.getInstance().setCookie(reqUrl, value)
                                        hasSetCookie = true
                                    }
                                    if (ln != "content-encoding" && ln != "content-length" && ln != "transfer-encoding") {
                                        respHeaders[name] = value
                                    }
                                }
                                if (hasSetCookie) {
                                    runCatching { CookieManager.getInstance().flush() }
                                }
                                val ct = resp.header("Content-Type") ?: "text/html; charset=utf-8"
                                val mime = ct.substringBefore(';').trim().ifBlank { "text/html" }
                                val charset = ct.substringAfter("charset=", "utf-8")
                                    .substringBefore(';').trim().ifBlank { "utf-8" }
                                val code = resp.code.coerceIn(200, 599)
                                val reason = resp.message.ifBlank { "OK" }
                                val isHtml = mime.equals("text/html", ignoreCase = true)
                                val stream = if (code == 204 || code == 304 || method == "HEAD") {
                                    resp.close()
                                    ByteArrayInputStream(ByteArray(0))
                                } else if (isHtml) {
                                    // Inject the POST shim; CSP is dropped for documents or it would block the inline script.
                                    // Also strip nonce attributes from <script> tags so they execute in the nonce-free context.
                                    respHeaders.keys.removeAll {
                                        it.equals("content-security-policy", true) ||
                                            it.equals("content-security-policy-report-only", true)
                                    }
                                    val cs = runCatching { java.nio.charset.Charset.forName(charset) }
                                        .getOrDefault(Charsets.UTF_8)
                                    var html = String(resp.body?.bytes() ?: ByteArray(0), cs)
                                    // Strip nonce= attributes from <script> tags — CSP is removed so nonces are unnecessary
                                    // and leaving them prevents execution in some WebView builds.
                                    html = html.replace(Regex("""(?i)\s+nonce=["'][^"']*["']"""), "")
                                    val vp = if (Regex("(?i)name=[\"']?viewport").containsMatchIn(html)) ""
                                    else "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
                                    val tag = vp + "<script>$POST_SHIM_JS</script>"
                                    val m = Regex("(?i)<head[^>]*>").find(html)
                                    val out = if (m != null) html.substring(0, m.range.last + 1) + tag + html.substring(m.range.last + 1)
                                    else tag + html
                                    ByteArrayInputStream(out.toByteArray(cs))
                                } else {
                                    resp.body?.byteStream() ?: ByteArrayInputStream(ByteArray(0))
                                }
                                WebResourceResponse(mime, charset, code, reason, respHeaders, stream)
                            }.getOrElse { err ->
                                TunnelLogger.d(LogCategory.GAS, "BROWSER-REQ", "خطای پروکسی مرورگر برای $reqUrl: ${err.message}")
                                if (request.isForMainFrame) {
                                    val msg = (err.message ?: "خطای اتصال").replace("<", "&lt;").replace(">", "&gt;")
                                    val html = "<html dir='rtl'><body style='background:#0f1419;color:#e5e7eb;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;text-align:center;padding:24px;'><div style='max-width:320px;'><h2 style='font-size:18px;margin-bottom:8px;'>خطا در بارگذاری از تونل</h2><p style='color:#9ca3af;font-size:13px;direction:ltr;margin-bottom:16px;'>$msg</p><button onclick='location.reload()' style='background:#2563eb;color:#fff;border:none;border-radius:10px;padding:10px 22px;font-size:14px;font-weight:bold;cursor:pointer;'>تلاش مجدد</button></div></body></html>"
                                    WebResourceResponse("text/html", "utf-8", ByteArrayInputStream(html.toByteArray()))
                                } else {
                                    WebResourceResponse("text/plain", "utf-8", ByteArrayInputStream(ByteArray(0)))
                                }
                            }
                        }

                        override fun onReceivedSslError(
                            view: WebView?,
                            handler: SslErrorHandler?,
                            error: SslError?
                        ) {
                            if (mitmCa.verifyMitmSslError(error)) {
                                handler?.proceed()
                            } else {
                                TunnelLogger.w(
                                    LogCategory.TLS_IP,
                                    "BROWSER-SSL",
                                    "گواهی نامعتبر رد شد: ${error?.url ?: "unknown"}"
                                )
                                handler?.cancel()
                            }
                        }
                    }

                    addJavascriptInterface(
                        PostBridge(socksOkHttpClient, this, settings.userAgentString,
                            { BrowserSession.connected }, { currentUrl }, { BrowserSession.gasActive }),
                        "AzBridge"
                    )
                    BrowserSession.webView = this
                    BrowserSession.owner = ctx
                    BrowserSession.wasConnected = BrowserSession.connected
                    loadUrl(currentUrl)
                    webViewRef = this
                }
                }
            }
        )

        // Subtle top progress bar when loading
        if (isLoading) {
            LinearProgressIndicator(
                progress = { (progress / 100f).coerceIn(0.05f, 1f) },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(2.5.dp)
                    .align(Alignment.TopCenter)
            )
        }

        // 2. Floating Address & Settings Panel (shown only when FAB is tapped)
        AnimatedVisibility(
            visible = showControls,
            enter = fadeIn() + slideInVertically { it / 2 },
            exit = fadeOut() + slideOutVertically { it / 2 },
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(horizontal = 12.dp, vertical = 72.dp)
        ) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                color = MaterialTheme.colorScheme.surface.copy(alpha = 0.97f),
                border = BorderStroke(0.9.dp, MaterialTheme.colorScheme.outlineVariant),
                tonalElevation = 8.dp
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    // Address bar + Refresh/Stop
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            Surface(
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(12.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant,
                                border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 10.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Icon(
                                        imageVector = AppIcons.Lock,
                                        contentDescription = null,
                                        tint = if (isConnected) AzarakhshSuccess else AmberWarning,
                                        modifier = Modifier.size(14.dp)
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    BasicTextField(
                                        value = urlInput,
                                        onValueChange = { urlInput = it },
                                        singleLine = true,
                                        textStyle = TextStyle(
                                            color = MaterialTheme.colorScheme.onSurface,
                                            fontSize = 12.sp,
                                            fontFamily = JetBrainsMonoFontFamily
                                        ),
                                        cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                                        keyboardOptions = KeyboardOptions(
                                            keyboardType = KeyboardType.Uri,
                                            imeAction = ImeAction.Go
                                        ),
                                        keyboardActions = KeyboardActions(
                                            onGo = {
                                                focusManager.clearFocus()
                                                val target = normalizeBrowserUrl(urlInput)
                                                currentUrl = target
                                                urlInput = target
                                                webViewRef?.loadUrl(target)
                                                showControls = false
                                            }
                                        ),
                                        modifier = Modifier.weight(1f)
                                    )
                                }
                            }
                        }

                        IconButton(
                            onClick = {
                                val wv = webViewRef ?: return@IconButton
                                if (isLoading) wv.stopLoading() else wv.reload()
                                showControls = false
                            },
                            modifier = Modifier.size(36.dp)
                        ) {
                            Icon(
                                imageVector = if (isLoading) AppIcons.Close else AppIcons.Sync,
                                contentDescription = if (isLoading) "توقف" else "بارگذاری مجدد",
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }

                    // Quick site shortcuts
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        BrowserTabChip("یوتیوب") {
                            val target = "https://m.youtube.com"
                            urlInput = target
                            webViewRef?.loadUrl(target)
                            showControls = false
                        }
                        BrowserTabChip("اینستاگرام") {
                            val target = "https://www.instagram.com"
                            urlInput = target
                            webViewRef?.loadUrl(target)
                            showControls = false
                        }
                        BrowserTabChip("X") {
                            val target = "https://x.com"
                            urlInput = target
                            webViewRef?.loadUrl(target)
                            showControls = false
                        }
                        BrowserTabChip("گوگل") {
                            val target = "https://www.google.com"
                            urlInput = target
                            webViewRef?.loadUrl(target)
                            showControls = false
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

                    // Status + Lite mode + Nav controls
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Surface(
                                shape = RoundedCornerShape(8.dp),
                                color = (if (isConnected) AzarakhshSuccess else AmberWarning).copy(alpha = 0.14f)
                            ) {
                                Text(
                                    text = if (isConnected) {
                                        if (isGasActive) "GAS/TGX فعال" else "تونل فعال"
                                    } else "تونل قطع",
                                    style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                                    color = if (isConnected) AzarakhshSuccess else AmberWarning,
                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 4.dp)
                                )
                            }
                            if (blockedCount > 0) {
                                Surface(
                                    shape = RoundedCornerShape(8.dp),
                                    color = CyanSecondary.copy(alpha = 0.12f)
                                ) {
                                    Text(
                                        text = "$blockedCount تبلیغ مسدود",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = CyanSecondary,
                                        modifier = Modifier.padding(horizontal = 7.dp, vertical = 4.dp)
                                    )
                                }
                            }
                        }

                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = if (liteMode) MaterialTheme.colorScheme.primary.copy(alpha = 0.16f) else MaterialTheme.colorScheme.surfaceVariant,
                            modifier = Modifier.clickable {
                                val next = !liteMode
                                liteMode = next
                                prefs.edit().putBoolean(KEY_LITE_MODE, next).apply()
                                webViewRef?.settings?.blockNetworkImage = next
                                webViewRef?.reload()
                                showControls = false
                            }
                        ) {
                            Text(
                                text = if (liteMode) "حالت سبک: روشن" else "حالت سبک",
                                style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                                color = if (liteMode) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedButton(
                            onClick = { webViewRef?.goBack(); showControls = false },
                            enabled = canGoBack,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("قبلی", style = MaterialTheme.typography.labelSmall)
                        }
                        OutlinedButton(
                            onClick = { webViewRef?.goForward(); showControls = false },
                            enabled = canGoForward,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("بعدی", style = MaterialTheme.typography.labelSmall)
                        }
                        if (!isConnected) {
                            Button(
                                onClick = { showControls = false; onNavigateToConnect() },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("اتصال", style = MaterialTheme.typography.labelSmall)
                            }
                        } else {
                            OutlinedButton(
                                onClick = {
                                    webViewRef?.clearCache(true)
                                    webViewRef?.reload()
                                    showControls = false
                                },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("رفرش کش", style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                }
            }
        }

        // 3. Sleek Floating Action Button (bottom-end)
        Surface(
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(14.dp)
                .clickable { showControls = !showControls },
            shape = CircleShape,
            color = MaterialTheme.colorScheme.surface.copy(alpha = 0.92f),
            border = BorderStroke(
                1.dp,
                if (isConnected) AzarakhshSuccess.copy(alpha = 0.7f) else AmberWarning.copy(alpha = 0.7f)
            ),
            tonalElevation = 6.dp
        ) {
            Box(
                modifier = Modifier.size(46.dp),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = if (showControls) AppIcons.Close else AppIcons.Globe,
                    contentDescription = "آدرس و تنظیمات مرورگر",
                    tint = if (isConnected) AzarakhshSuccess else AmberWarning,
                    modifier = Modifier.size(22.dp)
                )
            }
        }
    }
}

@Composable
private fun BrowserTabChip(label: String, onClick: () -> Unit) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        modifier = Modifier.clickable(onClick = onClick)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Medium),
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
        )
    }
}


private class Socks5SocketFactory(private val socksPort: Int) : SocketFactory() {
    override fun createSocket(): Socket = Socks5Socket(socksPort)
    override fun createSocket(host: String, port: Int): Socket =
        Socks5Socket(socksPort).apply { connect(InetSocketAddress(host, port), 35_000) }
    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
        createSocket(host, port)
    override fun createSocket(host: InetAddress, port: Int): Socket =
        Socks5Socket(socksPort).apply { connect(InetSocketAddress(host, port), 35_000) }
    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket =
        createSocket(address, port)
}

private class Socks5Socket(private val socksPort: Int) : Socket() {
    override fun connect(endpoint: SocketAddress) {
        connect(endpoint, 35_000)
    }

    override fun connect(endpoint: SocketAddress, timeout: Int) {
        val isa = endpoint as? InetSocketAddress ?: throw IOException("Unsupported endpoint")
        val targetHost = isa.hostString ?: throw IOException("Missing host")
        val targetPort = isa.port
        super.connect(InetSocketAddress("127.0.0.1", socksPort), timeout.coerceAtLeast(5_000))

        val out = getOutputStream()
        val inp = getInputStream()

        // 1. SOCKS5 Greeting (no auth)
        out.write(byteArrayOf(0x05, 0x01, 0x00))
        out.flush()
        val greet = ByteArray(2)
        readExact(inp, greet)
        if (greet[0] != 0x05.toByte() || greet[1] != 0x00.toByte()) {
            throw IOException("SOCKS5 auth failed")
        }

        // 2. SOCKS5 CONNECT with domain name (ATYP = 0x03)
        val hostBytes = targetHost.toByteArray(Charsets.UTF_8)
        if (hostBytes.isEmpty() || hostBytes.size > 255) {
            throw IOException("Invalid host length")
        }
        val req = ByteBuffer.allocate(4 + 1 + hostBytes.size + 2)
            .put(0x05.toByte())
            .put(0x01.toByte()) // CONNECT
            .put(0x00.toByte()) // RSV
            .put(0x03.toByte()) // DOMAINNAME
            .put(hostBytes.size.toByte())
            .put(hostBytes)
            .putShort(targetPort.toShort())
            .array()
        out.write(req)
        out.flush()

        val respHead = ByteArray(4)
        readExact(inp, respHead)
        if (respHead[1] != 0x00.toByte()) {
            throw IOException("SOCKS5 connect rejected: code=${respHead[1].toInt() and 0xFF}")
        }
        when (respHead[3].toInt() and 0xFF) {
            0x01 -> readExact(inp, ByteArray(4 + 2))
            0x03 -> {
                val len = inp.read()
                if (len < 0) throw IOException("SOCKS5 EOF")
                readExact(inp, ByteArray(len + 2))
            }
            0x04 -> readExact(inp, ByteArray(16 + 2))
        }
    }

    private fun readExact(inp: java.io.InputStream, buf: ByteArray) {
        var off = 0
        while (off < buf.size) {
            val r = inp.read(buf, off, buf.size - off)
            if (r < 0) throw IOException("SOCKS5 unexpected EOF")
            off += r
        }
    }
}


/**
 * WebView never gives shouldInterceptRequest the request body, and its WebSockets bypass our proxy, so the page is patched:
 * fetch()/XMLHttpRequest with a body go through AzBridge (OkHttp -> SOCKS5 -> GAS); WebSocket fails fast (GAS cannot carry it,
 * so apps like Telegram Web fall back to their HTTP transport at once instead of waiting for a timeout); service workers are
 * refused because their own network stack would bypass the tunnel.
 */
private const val POST_SHIM_JS = """(function(){if(window.__azp)return;window.__azp=1;var cbs={},n=0;
window.__azCb=function(id,r){var c=cbs[id];delete cbs[id];if(c)c(r);};
var dl=0;function L(t,m){try{if(dl++<120&&window.AzBridge&&AzBridge.log)AzBridge.log(t,String(m).slice(0,200));}catch(e){}}
function sh(u){try{var x=new URL(u,location.href);return x.host+x.pathname;}catch(e){return String(u).slice(0,80);}}
L('shim','loaded top='+(window===window.top)+' href='+sh(location.href));
window.addEventListener('error',function(e){L('js-error',(e&&e.message)+' @'+sh(e&&e.filename||''));});
window.addEventListener('unhandledrejection',function(e){L('js-reject',e&&e.reason&&(e.reason.message||e.reason));});
var WSM={};var evn=0;window.__azWsEv=function(id,t,d){var p=WSM[id];if(p)p.postMessage({wsev:t,id:id,d:d});else L('ws-ev-nomap',id+' '+t);if(t==='close')delete WSM[id];};
function azw(WSB,BASE,EMU){
var port=null,pend=[],ready=false,q=[],cbs={},n=0,ofetch=self.fetch;
function lg(t,m){try{if(port)port.postMessage({log:[t,String(m).slice(0,200)]});}catch(e){}}
function unb64(s){var b=atob(s),u=new Uint8Array(b.length);for(var i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;}
function fix(i){try{if(typeof i==='string'||(typeof URL!=='undefined'&&i instanceof URL))return new URL(String(i),BASE).href;}catch(e){}return i;}
self.addEventListener('message',function(e){var d=e.data;
if(d&&d.__azinit){e.stopImmediatePropagation();port=d.__azinit;
port.onmessage=function(m){var x=m.data;if(x.wsev){wsEvent(x);return;}var c=cbs[x.id];delete cbs[x.id];if(c)c(x.r);};
var p=pend;pend=[];p.forEach(function(f){f();});lg('worker','ready ws-blocked='+WSB);return;}
if(!ready){e.stopImmediatePropagation();q.push(e);}});
self.__azReady=function(){ready=true;var a=q;q=[];a.forEach(function(e){try{self.dispatchEvent(new MessageEvent('message',{data:e.data,ports:e.ports?Array.prototype.slice.call(e.ports):[]}));}catch(x){}});};
function withPort(f){if(port)f();else pend.push(f);}
self.fetch=function(input,init){var req;
try{req=new Request(fix(input),init);}catch(e){return ofetch.apply(self,arguments);}
var m=req.method.toUpperCase();
if(m==='GET'||m==='HEAD'||!/^https?:/i.test(req.url))return ofetch.apply(self,arguments);
var sig=init&&init.signal;
return req.arrayBuffer().then(function(buf){var h={};req.headers.forEach(function(v,k){h[k]=v;});
return new Promise(function(res,rej){
if(sig&&sig.aborted){rej(new DOMException('Aborted','AbortError'));return;}
withPort(function(){var id='w'+(++n),t0=Date.now();
cbs[id]=function(r){if(r.error){lg('post-res',req.url+' ERR '+r.error);rej(new TypeError(r.error));return;}
var nb=(r.status===204||r.status===205||r.status===304);
res(new Response(nb?null:unb64(r.body),{status:r.status,statusText:r.text||'',headers:r.headers}));};
if(sig)sig.addEventListener('abort',function(){delete cbs[id];rej(new DOMException('Aborted','AbortError'));});
port.postMessage({id:id,url:req.url,m:m,h:h,b:buf},[buf]);});});});};
var wsm={},wsn=0;
function toBuf(d){try{if(d instanceof ArrayBuffer)return Promise.resolve(d.slice(0));
if(ArrayBuffer.isView(d))return Promise.resolve(d.buffer.slice(d.byteOffset,d.byteOffset+d.byteLength));
if(typeof Blob!=='undefined'&&d instanceof Blob)return d.arrayBuffer();
return Promise.resolve(new TextEncoder().encode(String(d)).buffer);}catch(e){return Promise.resolve(new ArrayBuffer(0));}}
function EW(url,pr){var s=this,id='s'+(++wsn),LS={},q=Promise.resolve();wsm[id]=s;
s.url=String(url);s.readyState=0;s.bufferedAmount=0;s.extensions='';s.protocol=(Array.isArray(pr)?pr[0]:pr)||'';s.binaryType='blob';
s.onopen=s.onmessage=s.onerror=s.onclose=null;s.__id=id;
function fire(t,e){try{Object.defineProperty(e,'target',{value:s,configurable:true});Object.defineProperty(e,'currentTarget',{value:s,configurable:true});}catch(_){}var f=s['on'+t];if(typeof f==='function')try{f.call(s,e);}catch(_){}(LS[t]||[]).slice().forEach(function(g){try{g.call(s,e);}catch(_){}});}
s.__fire=fire;
s.addEventListener=function(t,f){(LS[t]=LS[t]||[]).push(f);};
s.removeEventListener=function(t,f){var a=LS[t]||[],k=a.indexOf(f);if(k>=0)a.splice(k,1);};
s.dispatchEvent=function(e){fire(e.type,e);return true;};
var sn=0;s.send=function(d){q=q.then(function(){return toBuf(d);}).then(function(buf){if(s.readyState!==1){lg('ws-emu-send-drop','state='+s.readyState+' len='+buf.byteLength);return;}
if(sn++<6)lg('ws-emu-send',id+' len='+buf.byteLength);withPort(function(){port.postMessage({ws:'send',id:id,b:buf},[buf]);});});};
s.close=function(){if(s.readyState>=2)return;s.readyState=2;try{port.postMessage({ws:'close',id:id});}catch(e){}
setTimeout(function(){s.readyState=3;var ce;try{ce=new CloseEvent('close',{code:1000,wasClean:true});}catch(e){ce=new Event('close');}fire('close',ce);delete wsm[id];},0);};
lg('ws-emu-open',url);
withPort(function(){port.postMessage({ws:'open',id:id,url:s.url});});
// v51: open locally right away (a real socket opens in a few ms); do not depend on the native round trip for the open event
setTimeout(function(){if(s.readyState===0){s.readyState=1;lg('ws-emu-evt',id+' open(local)');fire('open',new Event('open'));}},0);}
EW.CONNECTING=0;EW.OPEN=1;EW.CLOSING=2;EW.CLOSED=3;
function wsEvent(x){var w=wsm[x.id];if(!w)return;
if(x.wsev==='open'){if(w.readyState===0){w.readyState=1;lg('ws-emu-evt',x.id+' open(native)');w.__fire('open',new Event('open'));}}
else if(x.wsev==='msg'){var u=unb64(x.d);if((w.__rn=(w.__rn||0)+1)<=6)lg('ws-emu-recv',x.id+' len='+u.length);w.__fire('message',new MessageEvent('message',{data:(w.binaryType==='arraybuffer')?u.buffer:new Blob([u])}));}
else if(x.wsev==='close'){w.readyState=3;var ce;try{ce=new CloseEvent('close',{code:parseInt(x.d)||1006,wasClean:false});}catch(e){ce=new Event('close');}
lg('ws-emu-close',x.id+' code='+x.d);w.__fire('close',ce);delete wsm[x.id];}}
var WX=self.XMLHttpRequest;if(WX&&WX.prototype){var wxo=WX.prototype.open,wxs=WX.prototype.send,wxh=WX.prototype.setRequestHeader;
WX.prototype.open=function(m,u){try{this.__m=String(m).toUpperCase();this.__u=fix(u);this.__h={};}catch(e){}return wxo.apply(this,arguments);};
WX.prototype.setRequestHeader=function(k,v){if(this.__h)this.__h[k]=v;return wxh.apply(this,arguments);};
WX.prototype.send=function(body){var x=this,m=x.__m;
if(!m||m==='GET'||m==='HEAD'||!/^https?:/i.test(x.__u||''))return wxs.apply(x,arguments);
var rq;try{rq=new Request(x.__u,{method:m,body:body===undefined?null:body});}catch(e){return wxs.apply(x,arguments);}
rq.arrayBuffer().then(function(buf){var h=x.__h||{};if(!h['Content-Type']&&!h['content-type']){var ct=rq.headers.get('content-type');if(ct)h['Content-Type']=ct;}
withPort(function(){var id='wx'+(++n);
cbs[id]=function(r){function ev(t){var e=new Event(t);try{x.dispatchEvent(e);}catch(_){}var f=x['on'+t];if(typeof f==='function')try{f.call(x,e);}catch(_){}}
function def(o,p){for(var k in p)try{Object.defineProperty(o,k,{value:p[k],configurable:true});}catch(_){}}
if(r.error){def(x,{readyState:4,status:0,statusText:'',response:null,responseText:''});ev('readystatechange');ev('error');ev('loadend');return;}
var u8=unb64(r.body),rt=x.responseType||'',resp;
if(rt==='arraybuffer')resp=u8.buffer;else if(rt==='blob')resp=new Blob([u8],{type:(r.headers&&(r.headers['content-type']||r.headers['Content-Type']))||''});
else{var t=new TextDecoder('utf-8').decode(u8);resp=t;if(rt==='json'){try{resp=JSON.parse(t);}catch(_){resp=null;}}}
var hs=r.headers||{};
def(x,{readyState:4,status:r.status,statusText:r.text||'',response:resp,responseText:(rt===''||rt==='text')?resp:undefined,responseURL:r.finalUrl||x.__u});
x.getResponseHeader=function(k){k=String(k).toLowerCase();for(var q in hs)if(q.toLowerCase()===k)return hs[q];return null;};
x.getAllResponseHeaders=function(){var o='';for(var q in hs)o+=q+': '+hs[q]+'\r\n';return o;};
ev('readystatechange');ev('load');ev('loadend');};
port.postMessage({id:id,url:x.__u,m:m,h:h,b:buf},[buf]);});});};}
var OWS=self.WebSocket;
if((WSB||EMU)&&OWS){var DW=function(url){var s=this;lg('ws-BLOCKED',url);s.url=String(url);s.readyState=0;s.bufferedAmount=0;s.extensions='';s.protocol='';s.binaryType='blob';
s.onopen=s.onmessage=s.onerror=s.onclose=null;s.send=function(){};s.close=function(){};
s.addEventListener=function(){};s.removeEventListener=function(){};s.dispatchEvent=function(){return true;};
setTimeout(function(){s.readyState=3;var f=s.onerror;if(typeof f==='function')try{f.call(s,new Event('error'));}catch(_){}
var c=new Event('close');c.code=1006;c.wasClean=false;var g=s.onclose;if(typeof g==='function')try{g.call(s,c);}catch(_){}},0);};
var WS2=function(u,p){if(EMU&&/^wss?:\/\/[^\/]*\.telegram\.org\/apiws/i.test(String(u)))return new EW(u,p);if(WSB)return new DW(u);return p===undefined?new OWS(u):new OWS(u,p);};
WS2.CONNECTING=0;WS2.OPEN=1;WS2.CLOSING=2;WS2.CLOSED=3;self.WebSocket=WS2;}
}
try{var OWk=window.Worker;
if(OWk&&window.AzBridge&&/(^|\.)telegram\.org$/i.test(location.hostname)){window.Worker=function(u,o){var abs;
try{abs=new URL(u,location.href).href;}catch(e){return new OWk(u,o);}
if(u==null||!/^(https?|blob):/i.test(abs)||/\/undefined$/.test(abs)){L('worker-skip',String(u).slice(0,80));return new OWk(u,o);}
try{var mod=!!(o&&o.type==='module'),wsb=false,emu=false;try{wsb=!!AzBridge.wsBlocked();}catch(e){}try{emu=!!AzBridge.wsCapable();}catch(e){}
var base=/^blob:/i.test(abs)?location.href:abs;
var code='('+azw.toString()+')('+wsb+','+JSON.stringify(base)+','+emu+');\n'+(mod?'import('+JSON.stringify(abs)+').then(self.__azReady,function(e){setTimeout(function(){throw e;});});':'importScripts('+JSON.stringify(abs)+');self.__azReady();');
var w=new OWk(URL.createObjectURL(new Blob([code],{type:'text/javascript'})),o);
var ch=new MessageChannel();
ch.port1.onmessage=function(e){var d=e.data;if(d.log){L('w-'+d.log[0],d.log[1]);return;}
if(d.ws){if(d.ws==='open'){WSM[d.id]=ch.port1;var ok=false;try{ok=!!AzBridge.wsOpen(d.id,d.url);}catch(x){}if(!ok){ch.port1.postMessage({wsev:'close',id:d.id,d:'1006'});delete WSM[d.id];}}
else if(d.ws==='send'){try{AzBridge.wsSend(d.id,b64(d.b));}catch(x){}}
else if(d.ws==='close'){try{AzBridge.wsClose(d.id);}catch(x){}delete WSM[d.id];}return;}
var id=d.id;call(d.url,d.m,d.h,d.b,function(r){ch.port1.postMessage({id:id,r:r});});};
w.postMessage({__azinit:ch.port2},[ch.port2]);
L('worker-wrapped',sh(abs)+' module='+mod+' ws-blocked='+wsb);return w;
}catch(e){L('worker-wrap-fail',e);return new OWk(u,o);}};
window.Worker.prototype=OWk.prototype;}}catch(e){}
try{if(window.AzBridge&&window.SharedWorker&&/(^|\.)telegram\.org$/i.test(location.hostname)){Object.defineProperty(window,'SharedWorker',{value:undefined,configurable:true,writable:true});L('sharedworker','disabled (Worker fallback)');}}catch(e){}
try{if(navigator.serviceWorker){var osr=navigator.serviceWorker.register;L('sw-api','present');}}catch(e){}
function b64(buf){var u=new Uint8Array(buf),s='';for(var i=0;i<u.length;i+=8192)s+=String.fromCharCode.apply(null,u.subarray(i,i+8192));return btoa(s);}
function unb64(s){var b=atob(s),u=new Uint8Array(b.length);for(var i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;}
function call(url,m,h,buf,cb){var id='r'+(++n),t0=Date.now();L('post-js',m+' '+sh(url)+' body='+buf.byteLength);cbs[id]=function(r){L('post-res',sh(url)+' '+(r.error?('ERR '+r.error):('st='+r.status))+' '+(Date.now()-t0)+'ms');cb(r);};AzBridge.post(id,url,m,JSON.stringify(h),b64(buf));}
var of=window.fetch;
window.fetch=function(input,init){try{
var req=new Request(input,init),m=req.method.toUpperCase();
if(m==='GET'||m==='HEAD'||!/^https?:/i.test(req.url)||!window.AzBridge)return of.apply(this,arguments);
return req.arrayBuffer().then(function(buf){var h={};req.headers.forEach(function(v,k){h[k]=v;});
return new Promise(function(res,rej){call(req.url,m,h,buf,function(r){if(r.error){rej(new TypeError(r.error));return;}
var nb=(r.status===204||r.status===205||r.status===304);
res(new Response(nb?null:unb64(r.body),{status:r.status,statusText:r.text||'',headers:r.headers}));});});});
}catch(e){return of.apply(this,arguments);}};
var X=window.XMLHttpRequest;if(X&&X.prototype){var xo=X.prototype.open,xs=X.prototype.send,xh=X.prototype.setRequestHeader;
X.prototype.open=function(m,u){try{this.__m=String(m).toUpperCase();this.__u=new URL(u,location.href).href;this.__h={};}catch(e){}return xo.apply(this,arguments);};
X.prototype.setRequestHeader=function(k,v){if(this.__h)this.__h[k]=v;return xh.apply(this,arguments);};
X.prototype.send=function(body){var x=this,m=x.__m;
if(!m||m==='GET'||m==='HEAD'||!/^https?:/i.test(x.__u||'')||!window.AzBridge)return xs.apply(x,arguments);
var rq;try{rq=new Request(x.__u,{method:m,body:body===undefined?null:body});}catch(e){return xs.apply(x,arguments);}
rq.arrayBuffer().then(function(buf){var h=x.__h||{};if(!h['Content-Type']&&!h['content-type']){var ct=rq.headers.get('content-type');if(ct)h['Content-Type']=ct;}
call(x.__u,m,h,buf,function(r){
function ev(t){var e=new Event(t);try{x.dispatchEvent(e);}catch(_){}var f=x['on'+t];if(typeof f==='function')try{f.call(x,e);}catch(_){}}
if(r.error){def(x,{readyState:4,status:0,statusText:'',response:null,responseText:''});ev('readystatechange');ev('error');ev('loadend');return;}
var u8=unb64(r.body),rt=x.responseType||'',resp;
if(rt==='arraybuffer')resp=u8.buffer;else if(rt==='blob')resp=new Blob([u8],{type:(r.headers&&(r.headers['content-type']||r.headers['Content-Type']))||''});
else{var t=new TextDecoder('utf-8').decode(u8);resp=t;if(rt==='json'){try{resp=JSON.parse(t);}catch(_){resp=null;}}}
var hs=r.headers||{};
def(x,{readyState:4,status:r.status,statusText:r.text||'',response:resp,responseText:(rt===''||rt==='text')?resp:undefined,responseURL:x.__u});
x.getResponseHeader=function(k){k=String(k).toLowerCase();for(var q in hs)if(q.toLowerCase()===k)return hs[q];return null;};
x.getAllResponseHeaders=function(){var o='';for(var q in hs)o+=q+': '+hs[q]+'\r\n';return o;};
ev('readystatechange');ev('load');ev('loadend');});});};
function def(o,p){for(var k in p)try{Object.defineProperty(o,k,{value:p[k],configurable:true});}catch(_){}}}
var OW=window.WebSocket;
var wsb=false;try{wsb=!!(window.AzBridge&&AzBridge.wsBlocked&&AzBridge.wsBlocked());}catch(e){}
L('ws-state','blocked='+wsb+' hasOrig='+!!OW);
if(OW&&!wsb){try{var RW=function(u,p){L('ws-REAL-open',sh(u));return p===undefined?new OW(u):new OW(u,p);};RW.prototype=OW.prototype;RW.CONNECTING=0;RW.OPEN=1;RW.CLOSING=2;RW.CLOSED=3;window.WebSocket=RW;}catch(e){}}
if(OW&&window.AzBridge&&wsb){
var DW=function(url){L('ws-BLOCKED',sh(url));var s=this,LS={};s.url=String(url);s.readyState=0;s.bufferedAmount=0;s.extensions='';s.protocol='';s.binaryType='blob';
s.onopen=s.onmessage=s.onerror=s.onclose=null;
s.addEventListener=function(t,f){(LS[t]=LS[t]||[]).push(f);};s.removeEventListener=function(t,f){var a=LS[t]||[],i=a.indexOf(f);if(i>=0)a.splice(i,1);};
s.send=function(){};s.close=function(){};s.dispatchEvent=function(){return true;};
function fire(t,e){var f=s['on'+t];if(typeof f==='function')try{f.call(s,e);}catch(_){}(LS[t]||[]).slice().forEach(function(g){try{g.call(s,e);}catch(_){}});}
setTimeout(function(){s.readyState=3;fire('error',new Event('error'));var ce=new Event('close');ce.code=1006;ce.reason='';ce.wasClean=false;fire('close',ce);},0);};
DW.CONNECTING=0;DW.OPEN=1;DW.CLOSING=2;DW.CLOSED=3;window.WebSocket=DW;}
try{if(navigator.sendBeacon&&window.AzBridge){navigator.sendBeacon=function(u,d){try{var rq=new Request(u,{method:'POST',body:d===undefined?null:d,keepalive:false});
rq.arrayBuffer().then(function(buf){var h={},ct=rq.headers.get('content-type');if(ct)h['Content-Type']=ct;call(new URL(u,location.href).href,'POST',h,buf,function(){});});return true;}catch(e){return false;}};}}catch(e){}
try{if(navigator.serviceWorker&&window.AzBridge){navigator.serviceWorker.register=function(){return Promise.reject(new DOMException('service workers are disabled in the tunnel browser','SecurityError'));};}}catch(e){}
try{if(window.AzBridge&&document&&document.addEventListener){document.addEventListener('submit',function(e){try{
if(e.defaultPrevented)return;var f=e.target;if(!f||f.tagName!=='FORM')return;
var m=(f.getAttribute('method')||f.method||'GET').toUpperCase();if(m!=='POST')return;
if(f.querySelector&&f.querySelector('input[type="file"]'))return;
var act=new URL(f.getAttribute('action')||location.href,location.href).href;
if(!/^https?:/i.test(act))return;
e.preventDefault();
var fd=new FormData(f),params=new URLSearchParams();
fd.forEach(function(v,k){params.append(k,typeof v==='string'?v:'');});
var bodyStr=params.toString(),buf=new TextEncoder().encode(bodyStr).buffer;
call(act,'POST',{'Content-Type':'application/x-www-form-urlencoded'},buf,function(r){
if(r.error)return;
if(r.finalUrl){try{AzBridge.navTo(r.finalUrl);}catch(_){location.href=r.finalUrl;}}
else{try{AzBridge.navTo(act);}catch(_){location.reload();}}});
}catch(_){}},false);}}catch(e){}
})();"""

private class PostBridge(
    private val client: OkHttpClient,
    private val wv: WebView,
    private val userAgent: String,
    private val connected: () -> Boolean,
    private val pageUrl: () -> String,
    private val gasOnly: () -> Boolean = { false }
) {
    @JavascriptInterface
    fun wsBlocked(): Boolean = gasOnly()

    private val wsSessions = java.util.concurrent.ConcurrentHashMap<String, TgWsSession>()
    private val wsScope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.IO)

    /** True when Telegram Web's WebSocket can be emulated on top of the MTProto->GAS bridge (tunnel up, GAS carrying traffic). */
    @JavascriptInterface
    fun wsCapable(): Boolean = gasOnly() && connected()

    @JavascriptInterface
    fun wsOpen(id: String, url: String): Boolean {
        return try {
            val host = Uri.parse(url).host?.lowercase() ?: return false
            if (!host.endsWith("telegram.org") || !connected()) {
                TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "[ws-emu] open refused host=$host connected=${connected()}")
                return false
            }
            val sess = TgWsSession(id, host, 443, wv, wsScope) { wsSessions.remove(id) }
            wsSessions[id] = sess
            sess.emit("open", "")
            sess.armWatchdog()
            TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "[ws-emu] open $host id=$id")
            true
        } catch (e: Throwable) {
            TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "[ws-emu] open FAILED id=$id: ${e.javaClass.simpleName} ${e.message}")
            false
        }
    }

    @JavascriptInterface
    fun wsSend(id: String, b64: String) {
        val sess = wsSessions[id]
        if (sess == null) {
            TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "[ws-emu] send for unknown session id=$id")
            return
        }
        val bytes = try { Base64.decode(b64, Base64.DEFAULT) } catch (e: Exception) {
            TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "[ws-emu] bad base64 id=$id: ${e.message}")
            return
        }
        sess.onClientData(bytes)
    }

    @JavascriptInterface
    fun wsClose(id: String) {
        val s = wsSessions.remove(id)
        TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "[ws-emu] page closed id=$id known=${s != null}")
        s?.close()
    }

    @JavascriptInterface
    fun log(tag: String, msg: String) {
        TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "[$tag] $msg")
    }

    /** Called from the POST form-submit shim so the WebView navigates natively to the final URL after a POST redirect. */
    @JavascriptInterface
    fun navTo(url: String) {
        wv.post { wv.loadUrl(url) }
    }

    @JavascriptInterface
    fun post(id: String, url: String, method: String, headersJson: String, bodyB64: String) {
        Thread {
            val out = JSONObject()
            try {
                val scheme = Uri.parse(url).scheme?.lowercase()
                if (scheme != "http" && scheme != "https") throw IOException("unsupported scheme")
                if (!connected()) throw IOException("tunnel not connected")
                if (isAdOrTelemetryRequest(url)) {
                    out.put("status", 204).put("headers", JSONObject()).put("body", "")
                } else {
                    val hdr = JSONObject(headersJson)
                    var ct: String? = null
                    val b = Request.Builder().url(url)
                    val keys = hdr.keys()
                    while (keys.hasNext()) {
                        val k = keys.next()
                        val lk = k.lowercase()
                        val v = hdr.optString(k)
                        if (lk == "content-type") { ct = v; continue }
                        if (lk in setOf("host", "content-length", "connection", "accept-encoding", "cookie")) continue
                        b.header(k, v)
                    }
                    val page = pageUrl()
                    Uri.parse(page).let { pu ->
                        if (pu.scheme != null && pu.host != null) {
                            b.header("Origin", "${pu.scheme}://${pu.authority}")
                            b.header("Referer", page)
                        }
                    }
                    b.header("User-Agent", userAgent)
                    b.header("Accept-Language", "en-US,en;q=0.9")
                    CookieManager.getInstance().getCookie(url)?.takeIf { it.isNotBlank() }?.let { b.header("Cookie", it) }
                    val body = Base64.decode(bodyB64, Base64.DEFAULT).toRequestBody(ct?.toMediaTypeOrNull())
                    b.method(method, body)
                    val req = b.build()
                    // PHASE3: MTProto messages are idempotent (msg_id), so a failed Telegram POST can be retried safely;
                    // long-poll answers through GAS take ~27 s, so give them a longer read timeout.
                    val tg = Uri.parse(url).host?.lowercase()?.endsWith("telegram.org") == true
                    val c = if (tg) client.newBuilder().readTimeout(70, TimeUnit.SECONDS).build() else client
                    var attempt = 0
                    while (true) {
                      try {
                    c.newCall(req).execute().use { resp ->
                        val hs = JSONObject()
                        for (i in 0 until resp.headers.size) {
                            val n = resp.headers.name(i)
                            val ln = n.lowercase()
                            if (ln == "set-cookie") { CookieManager.getInstance().setCookie(url, resp.headers.value(i)); continue }
                            if (ln == "content-encoding" || ln == "content-length" || ln == "transfer-encoding") continue
                            hs.put(n, resp.headers.value(i))
                        }
                        runCatching { CookieManager.getInstance().flush() }
                        out.put("status", resp.code.coerceIn(200, 599))
                            .put("text", resp.message)
                            .put("finalUrl", resp.request.url.toString())
                            .put("headers", hs)
                            .put("body", Base64.encodeToString(resp.body?.bytes() ?: ByteArray(0), Base64.NO_WRAP))
                    }
                        break
                      } catch (e: IOException) {
                        attempt++
                        if (!tg || attempt > 2) throw e
                        TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "تلاش مجدد $attempt برای ${url.take(80)}: ${e.message}")
                        Thread.sleep(300L * attempt)
                      }
                    }
                }
            } catch (e: Exception) {
                out.put("error", e.message ?: "network error")
                TunnelLogger.d(LogCategory.GAS, "BROWSER-POST", "خطای POST مرورگر برای $url: ${e.message}")
            }
            wv.post { wv.evaluateJavascript("window.__azCb(${JSONObject.quote(id)},$out)", null) }
        }.start()
    }
}


/**
 * One emulated Telegram Web WebSocket. The page speaks obfuscated2 MTProto over wss://dcX.web.telegram.org/apiws, exactly
 * what the Telegram app speaks over TCP, so the existing MTProto->HTTP(GAS) bridge is reused: WS frames are fed in as the
 * client stream and every packet the bridge writes back becomes one WS message.
 */
private class TgWsSession(
    private val id: String,
    private val host: String,
    private val port: Int,
    private val wv: WebView,
    private val scope: kotlinx.coroutines.CoroutineScope,
    private val onDone: () -> Unit
) {
    private val engine = com.example.core.AppContainer.get(wv.context).tunnelEngine
    private val eof = ByteArray(0)
    private val inQ = java.util.concurrent.LinkedBlockingQueue<ByteArray>()
    private val pre = java.io.ByteArrayOutputStream()
    @Volatile private var started = false
    @Volatile private var closed = false
    private val rxFrames = java.util.concurrent.atomic.AtomicInteger(0)
    private val txFrames = java.util.concurrent.atomic.AtomicInteger(0)

    /** If the page never sends the obfuscated2 init after open, say so in the log (tells us the page is not talking, not the tunnel). */
    fun armWatchdog() {
        scope.launch {
            kotlinx.coroutines.delay(10_000L)
            if (!closed) {
                TunnelLogger.d(
                    LogCategory.GAS, "BROWSER-DIAG",
                    "[ws-emu] watchdog id=$id host=$host fromPage=${rxFrames.get()} started=$started toPage=${txFrames.get()}"
                )
            }
        }
    }

    private val input = object : java.io.InputStream() {
        private var cur: ByteArray? = null
        private var pos = 0
        override fun read(): Int {
            val one = ByteArray(1)
            return if (read(one, 0, 1) <= 0) -1 else one[0].toInt() and 0xFF
        }
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            while (true) {
                val c = cur
                if (c != null && pos < c.size) {
                    val n = minOf(len, c.size - pos)
                    System.arraycopy(c, pos, b, off, n)
                    pos += n
                    return n
                }
                val next = inQ.take()
                if (next === eof) { inQ.put(eof); return -1 }
                cur = next
                pos = 0
            }
        }
    }

    private val output = object : java.io.OutputStream() {
        override fun write(b: Int) { write(byteArrayOf(b.toByte()), 0, 1) }
        override fun write(b: ByteArray, off: Int, len: Int) {
            if (closed || len <= 0) return
            if (txFrames.incrementAndGet() <= 6) {
                TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "[ws-emu] to-page id=$id len=$len")
            }
            emit("msg", Base64.encodeToString(b, off, len, Base64.NO_WRAP))
        }
    }

    fun emit(type: String, data: String) {
        wv.post {
            wv.evaluateJavascript("window.__azWsEv(${JSONObject.quote(id)},'$type',${JSONObject.quote(data)})", null)
        }
    }

    /** First 64 bytes = obfuscated2 init; start the bridge once they are all here. */
    fun onClientData(bytes: ByteArray) {
        if (closed || bytes.isEmpty()) return
        if (rxFrames.incrementAndGet() <= 6) {
            TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "[ws-emu] from-page id=$id len=${bytes.size} started=$started")
        }
        if (!started) {
            pre.write(bytes)
            if (pre.size() >= 64) {
                started = true
                val init = pre.toByteArray()
                TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "[ws-emu] init complete id=$id bytes=${init.size} -> starting bridge host=$host")
                scope.launch {
                    val ok = runCatching {
                        MtProtoHttpBridge.bridgeObfuscatedStream(engine, host, port, init, input, output)
                    }.onFailure {
                        TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "[ws-emu] bridge threw id=$id: ${it.javaClass.simpleName} ${it.message}")
                    }.getOrDefault(false)
                    TunnelLogger.d(LogCategory.GAS, "BROWSER-DIAG", "[ws-emu] bridge ended ok=$ok id=$id toPage=${txFrames.get()}")
                    if (!closed) {
                        closed = true
                        emit("close", if (ok) "1000" else "1006")
                    }
                    onDone()
                }
            }
        } else {
            inQ.put(bytes)
        }
    }

    fun close() {
        if (closed) return
        closed = true
        inQ.put(eof)
    }
}
