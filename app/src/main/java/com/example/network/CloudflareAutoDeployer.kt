package com.example.network

import com.example.core.scripts.ScriptTemplates
import com.example.data.model.EndpointType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.util.UUID
import java.util.concurrent.TimeUnit

object CloudflareAutoDeployer {

    data class DeployResult(
        val ok: Boolean,
        val workerUrl: String = "",
        val scriptName: String = "",
        val accountId: String = "",
        val subdomain: String = "",
        val tgxMode: String = "",
        val viaGas: Boolean = false,
        val message: String = ""
    )

    data class CfInspectionReport(
        val tokenValid: Boolean,
        val accountId: String = "",
        val subdomain: String = "",
        val scripts: List<String> = emptyList(),
        val targetScriptName: String = "",
        val targetScriptExists: Boolean = false,
        val subdomainEnabled: Boolean = false,
        val dnsPoisoned: Boolean = false,
        val directPingOk: Boolean = false,
        val gasPingOk: Boolean = false,
        val domainFiltered: Boolean = false,
        val summaryFa: String = ""
    )

    private data class HttpResp(val ok: Boolean, val code: Int, val body: String, val viaGas: Boolean)

    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(35, TimeUnit.SECONDS)
            .writeTimeout(35, TimeUnit.SECONDS)
            .build()
    }

    private suspend fun request(
        engine: ParallelTunnelEngine,
        url: String,
        method: String,
        headers: Map<String, String>,
        bodyBytes: ByteArray? = null
    ): HttpResp {
        // Try direct first; if network is filtered/blocked and GAS nodes exist, fall back to GAS relay.
        // Transient Cloudflare API errors (429 / 5xx) are retried a few times instead of failing the deploy.
        var direct: HttpResp? = null
        for (attempt in 1..3) {
            direct = runCatching {
                val rb = Request.Builder().url(url)
                headers.forEach { (k, v) -> rb.header(k, v) }
                val ct = headers.entries.firstOrNull { it.key.equals("Content-Type", ignoreCase = true) }?.value
                    ?: "application/json"
                when (method.uppercase()) {
                    "GET" -> rb.get()
                    "POST" -> rb.post((bodyBytes ?: ByteArray(0)).toRequestBody(ct.toMediaType()))
                    "PUT" -> rb.put((bodyBytes ?: ByteArray(0)).toRequestBody(ct.toMediaType()))
                    else -> rb.method(method.uppercase(), bodyBytes?.toRequestBody(ct.toMediaType()))
                }
                client.newCall(rb.build()).execute().use { res ->
                    HttpResp(res.isSuccessful, res.code, res.body?.string().orEmpty(), viaGas = false)
                }
            }.getOrNull()
            val d = direct ?: break
            val transient = d.code == 429 || d.code in 500..504
            if (!transient || attempt == 3) break
            delay(1200L * attempt)
        }

        if (direct != null) return direct

        val hasGas = engine.selectOrderedCandidates(EndpointType.GAS_SCRIPT).isNotEmpty()
        if (!hasGas) {
            return HttpResp(false, 0, "خطای شبکه در اتصال مستقیم به api.cloudflare.com (اسکریپت گوگل هم برای رله فعال نیست)", false)
        }

        val gasRes = engine.relayHttpViaGasPool(
            targetUrl = url,
            method = method.uppercase(),
            headers = headers,
            bodyBytes = bodyBytes,
            followRedirects = true
        )
        return HttpResp(
            ok = gasRes.ok && gasRes.statusCode in 200..299,
            code = gasRes.statusCode,
            body = if (gasRes.bodyBytes.isNotEmpty()) String(gasRes.bodyBytes, Charsets.UTF_8) else gasRes.error.orEmpty(),
            viaGas = true
        )
    }

    private fun extractCfError(body: String, code: Int): String {
        val parsed = runCatching {
            val obj = JSONObject(body)
            val errs = obj.optJSONArray("errors")
            if (errs != null && errs.length() > 0) {
                (0 until errs.length()).joinToString(" | ") { i ->
                    val e = errs.optJSONObject(i)
                    val c = e?.optInt("code", 0) ?: 0
                    val m = e?.optString("message").orEmpty()
                    if (c > 0) "[$c] $m" else m
                }
            } else ""
        }.getOrNull().orEmpty()
        return parsed.ifBlank { "HTTP $code: ${body.take(180)}" }
    }

    private fun buildMultipartBody(boundary: String, metadataJson: String, scriptCode: String): ByteArray {
        val out = ByteArrayOutputStream()
        fun writeStr(s: String) = out.write(s.toByteArray(Charsets.UTF_8))

        writeStr("--$boundary\r\n")
        writeStr("Content-Disposition: form-data; name=\"metadata\"\r\n")
        writeStr("Content-Type: application/json\r\n\r\n")
        writeStr(metadataJson)
        writeStr("\r\n")

        writeStr("--$boundary\r\n")
        writeStr("Content-Disposition: form-data; name=\"worker.js\"; filename=\"worker.js\"\r\n")
        writeStr("Content-Type: application/javascript+module\r\n\r\n")
        writeStr(scriptCode)
        writeStr("\r\n--$boundary--\r\n")
        return out.toByteArray()
    }

    suspend fun deployAntiDpiWorker(
        engine: ParallelTunnelEngine,
        apiToken: String,
        rawScriptName: String,
        uuid: String,
        trojanPass: String,
        adminPass: String = "admin1234",
        wsPath: String = "/assets/v2/stream",
        customDomain: String = "",
        onProgress: (String) -> Unit = {}
    ): DeployResult = withContext(Dispatchers.IO) {
        val token = apiToken.trim()
        if (token.length < 16) {
            return@withContext DeployResult(false, message = "API Token معتبر نیست.")
        }
        val scriptName = rawScriptName.trim().lowercase()
            .replace(Regex("[^a-z0-9-]"), "-")
            .trim('-')
            .take(63)
            .ifBlank { "aria-edge" }

        val authHeaders = mapOf(
            "Authorization" to "Bearer $token",
            "Accept" to "application/json"
        )
        var usedGas = false

        onProgress("در حال دریافت Account ID کلودفلر...")
        val accResp = request(engine, "https://api.cloudflare.com/client/v4/accounts?per_page=5", "GET", authHeaders)
        usedGas = usedGas || accResp.viaGas
        if (!accResp.ok) {
            return@withContext DeployResult(
                false,
                viaGas = usedGas,
                message = "خطا در احراز هویت کلودفلر (${extractCfError(accResp.body, accResp.code)})."
            )
        }
        val accountId = runCatching {
            JSONObject(accResp.body).optJSONArray("result")?.optJSONObject(0)?.optString("id").orEmpty()
        }.getOrDefault("")
        if (accountId.isBlank()) {
            return@withContext DeployResult(false, viaGas = usedGas, message = "هیچ اکانتی روی این API Token پیدا نشد.")
        }

        onProgress("در حال دریافت ساب‌دامین workers.dev...")
        val subResp = request(
            engine,
            "https://api.cloudflare.com/client/v4/accounts/$accountId/workers/subdomain",
            "GET",
            authHeaders
        )
        usedGas = usedGas || subResp.viaGas
        val subdomain = runCatching {
            JSONObject(subResp.body).optJSONObject("result")?.optString("subdomain").orEmpty()
        }.getOrDefault("")
        if (!subResp.ok || subdomain.isBlank()) {
            return@withContext DeployResult(
                false,
                viaGas = usedGas,
                message = "ساب‌دامین workers.dev پیدا نشد (${extractCfError(subResp.body, subResp.code)})."
            )
        }

        onProgress("در حال آپلود ورکر اختصاصی ضد DPI و ضد 1101 «$scriptName»...")
        val scriptCode = ScriptTemplates.generateAntiDpiVlessTrojanWorkerScript(
            uuid = uuid,
            trojanPass = trojanPass,
            adminPass = adminPass,
            wsPath = wsPath
        )
        val metadataJson = JSONObject().apply {
            put("main_module", "worker.js")
            put("compatibility_date", "2025-01-01")
            put("compatibility_flags", JSONArray().apply { put("no_web_socket_compression") })
        }.toString()

        val boundary = "----AzarakhshAntiDpi${UUID.randomUUID().toString().replace("-", "")}"
        val body = buildMultipartBody(boundary, metadataJson, scriptCode)
        val upResp = request(
            engine = engine,
            url = "https://api.cloudflare.com/client/v4/accounts/$accountId/workers/scripts/$scriptName",
            method = "PUT",
            headers = authHeaders + ("Content-Type" to "multipart/form-data; boundary=$boundary"),
            bodyBytes = body
        )
        usedGas = usedGas || upResp.viaGas
        if (!upResp.ok) {
            return@withContext DeployResult(
                false,
                viaGas = usedGas,
                message = "خطا در آپلود ورکر ضد DPI: ${extractCfError(upResp.body, upResp.code)}"
            )
        }

        onProgress("در حال فعال‌سازی آدرس workers.dev...")
        val enResp = request(
            engine = engine,
            url = "https://api.cloudflare.com/client/v4/accounts/$accountId/workers/scripts/$scriptName/subdomain",
            method = "POST",
            headers = authHeaders + ("Content-Type" to "application/json"),
            bodyBytes = """{"enabled":true}""".toByteArray(Charsets.UTF_8)
        )
        usedGas = usedGas || enResp.viaGas

        var workerUrl = "https://$scriptName.$subdomain.workers.dev"
        var domainNote = ""
        val cleanDomain = customDomain.trim().lowercase()
            .removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":")
        if (cleanDomain.isNotBlank() && cleanDomain.contains(".")) {
            onProgress("در حال اتصال ساب‌دامین اختصاصی $cleanDomain...")
            val zonesResp = request(
                engine = engine,
                url = "https://api.cloudflare.com/client/v4/zones?account.id=$accountId&per_page=50",
                method = "GET",
                headers = authHeaders
            )
            usedGas = usedGas || zonesResp.viaGas
            val matchedZoneId = runCatching {
                val arr = JSONObject(zonesResp.body).optJSONArray("result") ?: return@runCatching ""
                var bestLen = -1
                var bestId = ""
                for (i in 0 until arr.length()) {
                    val z = arr.optJSONObject(i) ?: continue
                    val zName = z.optString("name").lowercase()
                    val zId = z.optString("id")
                    if (zName.isNotBlank() && zId.isNotBlank() &&
                        (cleanDomain == zName || cleanDomain.endsWith(".$zName")) &&
                        zName.length > bestLen
                    ) {
                        bestLen = zName.length
                        bestId = zId
                    }
                }
                bestId
            }.getOrDefault("")

            if (matchedZoneId.isNotBlank()) {
                val domPayload = JSONObject().apply {
                    put("environment", "production")
                    put("hostname", cleanDomain)
                    put("service", scriptName)
                    put("zone_id", matchedZoneId)
                }.toString()
                val bindResp = request(
                    engine = engine,
                    url = "https://api.cloudflare.com/client/v4/accounts/$accountId/workers/domains",
                    method = "PUT",
                    headers = authHeaders + ("Content-Type" to "application/json"),
                    bodyBytes = domPayload.toByteArray(Charsets.UTF_8)
                )
                usedGas = usedGas || bindResp.viaGas
                if (bindResp.ok) {
                    workerUrl = "https://$cleanDomain"
                    domainNote = " (متصل به $cleanDomain)"
                } else {
                    domainNote = " (خطای اتصال دامین: ${extractCfError(bindResp.body, bindResp.code)}؛ از workers.dev استفاده شد)"
                }
            } else {
                domainNote = " (زون دامین $cleanDomain در این اکانت پیدا نشد؛ از workers.dev استفاده شد)"
            }
        }

        onProgress("در حال تست /ping ورکر ضد DPI...")
        var pingOk = false
        for (attempt in 1..4) {
            delay(if (attempt == 1) 1500L else 2000L)
            val pingResp = request(engine, "$workerUrl/ping", "GET", emptyMap())
            if (pingResp.ok && pingResp.body.contains("\"ok\":true")) {
                pingOk = true
                break
            }
        }

        return@withContext DeployResult(
            ok = true,
            workerUrl = workerUrl,
            scriptName = scriptName,
            accountId = accountId,
            subdomain = subdomain,
            viaGas = usedGas,
            message = (if (pingOk) "ورکر ضد DPI با موفقیت دیپلوی و تایید شد" else "ورکر آپلود شد (ممکن است چند ثانیه طول بکشد فعال شود)") + domainNote
        )
    }

    suspend fun deployWorker(
        engine: ParallelTunnelEngine,
        apiToken: String,
        rawScriptName: String,
        secretKey: String,
        // Pinning the worker to one region (e.g. "aws:us-east-1") sends EVERY tunnel through that far-away datacenter
        // (slow, and it broke connections after v62). Leave empty = Cloudflare runs it at the nearest edge.
        placementRegion: String = "",
        isTgx: Boolean = true,
        customDomain: String = "",
        onProgress: (String) -> Unit = {}
    ): DeployResult = withContext(Dispatchers.IO) {
        val token = apiToken.trim()
        if (token.length < 16) {
            return@withContext DeployResult(false, message = "API Token معتبر نیست.")
        }
        val scriptName = rawScriptName.trim().lowercase()
            .replace(Regex("[^a-z0-9-]"), "-")
            .trim('-')
            .take(63)
            .ifBlank { "edge-cache" }

        val authHeaders = mapOf(
            "Authorization" to "Bearer $token",
            "Accept" to "application/json"
        )
        var usedGas = false

        onProgress("در حال دریافت Account ID کلودفلر...")
        val accResp = request(engine, "https://api.cloudflare.com/client/v4/accounts?per_page=5", "GET", authHeaders)
        usedGas = usedGas || accResp.viaGas
        if (!accResp.ok) {
            return@withContext DeployResult(
                false,
                viaGas = usedGas,
                message = "خطا در احراز هویت کلودفلر (${extractCfError(accResp.body, accResp.code)}). مطمئن شوید توکن دسترسی Edit Cloudflare Workers دارد."
            )
        }
        val accountId = runCatching {
            JSONObject(accResp.body).optJSONArray("result")?.optJSONObject(0)?.optString("id").orEmpty()
        }.getOrDefault("")
        if (accountId.isBlank()) {
            return@withContext DeployResult(false, viaGas = usedGas, message = "هیچ اکانتی روی این API Token پیدا نشد.")
        }

        onProgress("در حال دریافت ساب‌دامین workers.dev...")
        val subResp = request(
            engine,
            "https://api.cloudflare.com/client/v4/accounts/$accountId/workers/subdomain",
            "GET",
            authHeaders
        )
        usedGas = usedGas || subResp.viaGas
        val subdomain = runCatching {
            JSONObject(subResp.body).optJSONObject("result")?.optString("subdomain").orEmpty()
        }.getOrDefault("")
        if (!subResp.ok || subdomain.isBlank()) {
            return@withContext DeployResult(
                false,
                viaGas = usedGas,
                message = "ساب‌دامین workers.dev پیدا نشد (${extractCfError(subResp.body, subResp.code)}). یک بار در پنل کلودفلر بخش Workers نام ساب‌دامین خود را بسازید."
            )
        }

        onProgress("در حال آپلود ورکر یکپارچه کلودفلر «$scriptName» همراه با Durable Object...")
        val scriptCode = ScriptTemplates.generateCloudflareWorkerScript(secretKey, allowAnyHost = true)
        val wantDo = true

        fun metadata(withBinding: Boolean, withMigration: Boolean, withPlacement: Boolean): String = JSONObject().apply {
            put("main_module", "worker.js")
            put("compatibility_date", "2025-01-01")
            // tunnel payloads are TLS (incompressible): permessage-deflate only adds CPU and WS framing risk
            put("compatibility_flags", JSONArray().apply { put("no_web_socket_compression") })
            if (withPlacement) {
                put("placement", JSONObject().apply {
                    put("region", placementRegion.trim())
                })
            }
            if (withBinding) {
                put("bindings", JSONArray().apply {
                    put(JSONObject().apply {
                        put("type", "durable_object_namespace")
                        put("name", "TGX")
                        put("class_name", "TgxSession")
                    })
                })
                if (withMigration) {
                    put("migrations", JSONObject().apply {
                        put("tag", "v1")
                        put("new_sqlite_classes", JSONArray().apply { put("TgxSession") })
                    })
                }
            }
        }.toString()

        suspend fun upload(withBinding: Boolean, withMigration: Boolean, withPlacement: Boolean): HttpResp {
            val boundary = "----AzarakhshCF${UUID.randomUUID().toString().replace("-", "")}"
            val body = buildMultipartBody(boundary, metadata(withBinding, withMigration, withPlacement), scriptCode)
            return request(
                engine = engine,
                url = "https://api.cloudflare.com/client/v4/accounts/$accountId/workers/scripts/$scriptName",
                method = "PUT",
                headers = authHeaders + ("Content-Type" to "multipart/form-data; boundary=$boundary"),
                bodyBytes = body
            )
        }

        var usePlacement = placementRegion.isNotBlank()
        var upResp = upload(withBinding = wantDo, withMigration = wantDo, withPlacement = usePlacement)
        usedGas = usedGas || upResp.viaGas
        if (!upResp.ok && usePlacement && upResp.body.contains("placement", ignoreCase = true)) {
            onProgress("حساب کلودفلر Placement را نپذیرفت؛ در حال آپلود بدون Placement...")
            usePlacement = false
            upResp = upload(withBinding = wantDo, withMigration = wantDo, withPlacement = false)
            usedGas = usedGas || upResp.viaGas
        }
        if (wantDo && !upResp.ok && (upResp.body.contains("already", ignoreCase = true) ||
                upResp.body.contains("10064") ||
                upResp.body.contains("10075") ||
                upResp.body.contains("migration", ignoreCase = true))
        ) {
            onProgress("کلاس TgxSession از قبل ثبت بوده؛ در حال به‌روزرسانی ورکر...")
            upResp = upload(withBinding = true, withMigration = false, withPlacement = usePlacement)
            usedGas = usedGas || upResp.viaGas
        }
        if (wantDo && !upResp.ok && (upResp.body.contains("durable", ignoreCase = true) ||
                upResp.body.contains("sqlite", ignoreCase = true) ||
                upResp.body.contains("10097") ||
                upResp.body.contains("entitled", ignoreCase = true) ||
                upResp.body.contains("paid", ignoreCase = true))
        ) {
            onProgress("حساب رایگان بدون Durable Object؛ در حال آپلود در حالت Memory...")
            upResp = upload(withBinding = false, withMigration = false, withPlacement = usePlacement)
            usedGas = usedGas || upResp.viaGas
        }
        if (!upResp.ok) {
            return@withContext DeployResult(
                false,
                viaGas = usedGas,
                message = "خطا در آپلود ورکر: ${extractCfError(upResp.body, upResp.code)}"
            )
        }

        onProgress("در حال فعال‌سازی آدرس workers.dev...")
        val enResp = request(
            engine = engine,
            url = "https://api.cloudflare.com/client/v4/accounts/$accountId/workers/scripts/$scriptName/subdomain",
            method = "POST",
            headers = authHeaders + ("Content-Type" to "application/json"),
            bodyBytes = """{"enabled":true}""".toByteArray(Charsets.UTF_8)
        )
        usedGas = usedGas || enResp.viaGas

        var workerUrl = "https://$scriptName.$subdomain.workers.dev"
        var domainNote = ""
        val cleanDomain = customDomain.trim().lowercase()
            .removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":")
        if (cleanDomain.isNotBlank() && cleanDomain.contains(".")) {
            onProgress("در حال اتصال دامنه اختصاصی $cleanDomain...")
            val zonesResp = request(
                engine = engine,
                url = "https://api.cloudflare.com/client/v4/zones?account.id=$accountId&per_page=50",
                method = "GET",
                headers = authHeaders
            )
            usedGas = usedGas || zonesResp.viaGas
            val matchedZoneId = runCatching {
                val arr = JSONObject(zonesResp.body).optJSONArray("result") ?: return@runCatching ""
                var bestLen = -1
                var bestId = ""
                for (i in 0 until arr.length()) {
                    val z = arr.optJSONObject(i) ?: continue
                    val zName = z.optString("name").lowercase()
                    val zId = z.optString("id")
                    if (zName.isNotBlank() && zId.isNotBlank() &&
                        (cleanDomain == zName || cleanDomain.endsWith(".$zName")) &&
                        zName.length > bestLen
                    ) {
                        bestLen = zName.length
                        bestId = zId
                    }
                }
                bestId
            }.getOrDefault("")
            if (matchedZoneId.isNotBlank()) {
                val domPayload = JSONObject().apply {
                    put("environment", "production")
                    put("hostname", cleanDomain)
                    put("service", scriptName)
                    put("zone_id", matchedZoneId)
                }.toString()
                val bindResp = request(
                    engine = engine,
                    url = "https://api.cloudflare.com/client/v4/accounts/$accountId/workers/domains",
                    method = "PUT",
                    headers = authHeaders + ("Content-Type" to "application/json"),
                    bodyBytes = domPayload.toByteArray(Charsets.UTF_8)
                )
                usedGas = usedGas || bindResp.viaGas
                if (bindResp.ok) {
                    workerUrl = "https://$cleanDomain"
                    domainNote = " • متصل به $cleanDomain"
                } else {
                    domainNote = " (خطای اتصال دامنه؛ از workers.dev استفاده شد)"
                }
            } else {
                domainNote = " (زون $cleanDomain در این اکانت پیدا نشد؛ از workers.dev استفاده شد)"
            }
        }
        onProgress("در حال تست /ping ورکر یکپارچه...")
        // a fresh worker needs a few seconds to propagate: retry instead of trusting one answer
        var pingOk = false
        var tgxMode = ""
        for (attempt in 1..5) {
            delay(if (attempt == 1) 1500L else 2500L)
            val pingResp = request(engine, "$workerUrl/ping", "GET", emptyMap())
            if (pingResp.ok && pingResp.body.contains("\"ok\":true")) {
                pingOk = true
                tgxMode = runCatching { JSONObject(pingResp.body).optString("tgxMode", "") }.getOrDefault("")
                break
            }
            onProgress("منتظر فعال شدن ورکر ($attempt/5)...")
        }

        val modeText = tgxMode.ifBlank { "نامشخص" }
        return@withContext DeployResult(
            ok = true,
            workerUrl = workerUrl,
            scriptName = scriptName,
            accountId = accountId,
            subdomain = subdomain,
            tgxMode = tgxMode,
            viaGas = usedGas,
            message = if (pingOk) {
                "ورکر یکپارچه کلودفلر (v14-unified-do) آماده و تایید شد (حالت: $modeText)$domainNote"
            } else {
                "ورکر آپلود شد ولی /ping از این شبکه جواب نداد؛ چند ثانیه بعد از تب سرورها تست کنید"
            }
        )
    }

    suspend fun inspectWorkerAndDomain(
        engine: ParallelTunnelEngine,
        apiToken: String,
        targetWorkerUrl: String
    ): CfInspectionReport = withContext(Dispatchers.IO) {
        val token = apiToken.trim()
        val normalizedUrl = targetWorkerUrl.trim()
            .replace("wss://", "https://")
            .replace("ws://", "http://")
            .trimEnd('/')
        val host = runCatching { java.net.URI(normalizedUrl).host.orEmpty() }.getOrDefault("")
        val scriptName = host.substringBefore('.').ifBlank { "edge-cache" }

        // 1. Check DNS poisoning (10.10.34.x) on system DNS for the worker domain
        val dnsPoisoned = if (host.isNotBlank()) {
            runCatching {
                java.net.InetAddress.getAllByName(host).any { addr ->
                    addr.hostAddress?.startsWith("10.10.34.") == true
                }
            }.getOrDefault(false)
        } else false

        // 2. Direct ping vs GAS ping to detect domain/SNI filtering
        val directPingOk = if (normalizedUrl.isNotBlank() && !dnsPoisoned) {
            runCatching {
                val req = Request.Builder().url("$normalizedUrl/ping").get().build()
                client.newCall(req).execute().use { it.isSuccessful }
            }.getOrDefault(false)
        } else false

        val hasGas = engine.selectOrderedCandidates(EndpointType.GAS_SCRIPT).isNotEmpty()
        val gasPingOk = if (normalizedUrl.isNotBlank() && hasGas) {
            runCatching {
                val r = engine.relayHttpViaGasPool("$normalizedUrl/ping", "GET")
                r.ok && r.statusCode in 200..299
            }.getOrDefault(false)
        } else false

        val domainFiltered = dnsPoisoned || (gasPingOk && !directPingOk)

        if (token.length < 12) {
            val summary = when {
                dnsPoisoned -> "دامنه $host در DNS مسموم/فیلتر شده است (10.10.34.x)!"
                domainFiltered -> "دامنه $host روی اینترنت مستقیم مسدود ولی از رله گوگل سالم است (احتمال فیلتر دامنه/SNI)"
                directPingOk -> "دامنه $host مستقیماً در دسترس است (بدون توکن API)"
                else -> "عدم دسترسی مستقیم به $host (توکن کلودفلر برای بررسی دقیق‌تر ذخیره نشده)"
            }
            return@withContext CfInspectionReport(
                tokenValid = false,
                targetScriptName = scriptName,
                dnsPoisoned = dnsPoisoned,
                directPingOk = directPingOk,
                gasPingOk = gasPingOk,
                domainFiltered = domainFiltered,
                summaryFa = summary
            )
        }

        val authHeaders = mapOf("Authorization" to "Bearer $token", "Accept" to "application/json")
        val accResp = request(engine, "https://api.cloudflare.com/client/v4/accounts?per_page=5", "GET", authHeaders)
        val accountId = if (accResp.ok) {
            runCatching {
                JSONObject(accResp.body).optJSONArray("result")?.optJSONObject(0)?.optString("id").orEmpty()
            }.getOrDefault("")
        } else ""

        if (!accResp.ok || accountId.isBlank()) {
            return@withContext CfInspectionReport(
                tokenValid = false,
                targetScriptName = scriptName,
                dnsPoisoned = dnsPoisoned,
                directPingOk = directPingOk,
                gasPingOk = gasPingOk,
                domainFiltered = domainFiltered,
                summaryFa = "توکن کلودفلر نامعتبر یا منقضی است (${extractCfError(accResp.body, accResp.code)})"
            )
        }

        val subResp = request(engine, "https://api.cloudflare.com/client/v4/accounts/$accountId/workers/subdomain", "GET", authHeaders)
        val subdomain = runCatching {
            JSONObject(subResp.body).optJSONObject("result")?.optString("subdomain").orEmpty()
        }.getOrDefault("")

        val scriptsResp = request(engine, "https://api.cloudflare.com/client/v4/accounts/$accountId/workers/scripts", "GET", authHeaders)
        val scripts = runCatching {
            val arr = JSONObject(scriptsResp.body).optJSONArray("result") ?: JSONArray()
            (0 until arr.length()).mapNotNull { arr.optJSONObject(it)?.optString("id")?.takeIf { id -> id.isNotBlank() } }
        }.getOrDefault(emptyList())

        val targetExists = scriptName in scripts
        val subRouteResp = if (targetExists) {
            request(engine, "https://api.cloudflare.com/client/v4/accounts/$accountId/workers/scripts/$scriptName/subdomain", "GET", authHeaders)
        } else null
        val subEnabled = subRouteResp?.let {
            runCatching { JSONObject(it.body).optJSONObject("result")?.optBoolean("enabled", false) }.getOrNull()
        } ?: false

        val summary = when {
            !targetExists -> "ورکر «$scriptName» روی اکانت کلودفلر وجود ندارد یا حذف شده است!"
            !subEnabled -> "مسیر workers.dev برای ورکر «$scriptName» غیرفعال است!"
            dnsPoisoned -> "ورکر سالم است ولی دامنه $host در DNS ایران فیلتر (10.10.34.x) شده است!"
            domainFiltered -> "ورکر روی کلودفلر سالم است ولی دامنه $host روی اینترنت شما فیلتر/تراتل شده است!"
            !directPingOk && !gasPingOk -> "ورکر روی کلودفلر هست ولی /ping پاسخ نداد؛ نیاز به ری‌دیپلوی دارد"
            else -> "ورکر «$scriptName» روی اکانت کلودفلر ($subdomain) کاملاً سالم و فعال است"
        }

        CfInspectionReport(
            tokenValid = true,
            accountId = accountId,
            subdomain = subdomain,
            scripts = scripts,
            targetScriptName = scriptName,
            targetScriptExists = targetExists,
            subdomainEnabled = subEnabled,
            dnsPoisoned = dnsPoisoned,
            directPingOk = directPingOk,
            gasPingOk = gasPingOk,
            domainFiltered = domainFiltered,
            summaryFa = summary
        )
    }

    private suspend fun ensureLonaKvNamespace(
        engine: ParallelTunnelEngine,
        accountId: String,
        authHeaders: Map<String, String>
    ): String? {
        val listResp = request(
            engine,
            "https://api.cloudflare.com/client/v4/accounts/$accountId/storage/kv/namespaces?per_page=50",
            "GET",
            authHeaders
        )
        if (listResp.ok) {
            val existing = runCatching {
                val arr = JSONObject(listResp.body).optJSONArray("result") ?: JSONArray()
                (0 until arr.length()).mapNotNull { arr.optJSONObject(it) }
                    .firstOrNull { it.optString("title") == "LONA_AI_BRAIN" }
                    ?.optString("id")
            }.getOrNull()
            if (!existing.isNullOrBlank()) return existing
        }
        val payload = "{\"title\":\"LONA_AI_BRAIN\"}"
        val createResp = request(
            engine,
            "https://api.cloudflare.com/client/v4/accounts/$accountId/storage/kv/namespaces",
            "POST",
            authHeaders + ("Content-Type" to "application/json"),
            payload.toByteArray(Charsets.UTF_8)
        )
        if (!createResp.ok) return null
        return runCatching {
            JSONObject(createResp.body).optJSONObject("result")?.optString("id")
        }.getOrNull()?.takeIf { it.isNotBlank() }
    }

    suspend fun syncBrainToCloudflareKv(
        engine: ParallelTunnelEngine,
        apiToken: String,
        accountIdHint: String,
        brainJson: String
    ): Boolean = withContext(Dispatchers.IO) {
        val token = apiToken.trim()
        if (token.length < 12 || brainJson.isBlank()) return@withContext false
        val authHeaders = mapOf("Authorization" to "Bearer $token", "Accept" to "application/json")
        val accountId = accountIdHint.ifBlank {
            val accResp = request(engine, "https://api.cloudflare.com/client/v4/accounts?per_page=5", "GET", authHeaders)
            if (!accResp.ok) "" else runCatching {
                JSONObject(accResp.body).optJSONArray("result")?.optJSONObject(0)?.optString("id").orEmpty()
            }.getOrDefault("")
        }
        if (accountId.isBlank()) return@withContext false
        val nsId = ensureLonaKvNamespace(engine, accountId, authHeaders) ?: return@withContext false
        val putResp = request(
            engine,
            "https://api.cloudflare.com/client/v4/accounts/$accountId/storage/kv/namespaces/$nsId/values/lona_brain_v3",
            "PUT",
            authHeaders + ("Content-Type" to "text/plain; charset=utf-8"),
            brainJson.toByteArray(Charsets.UTF_8)
        )
        putResp.ok
    }

    suspend fun restoreBrainFromCloudflareKv(
        engine: ParallelTunnelEngine,
        apiToken: String,
        accountIdHint: String
    ): String? = withContext(Dispatchers.IO) {
        val token = apiToken.trim()
        if (token.length < 12) return@withContext null
        val authHeaders = mapOf("Authorization" to "Bearer $token", "Accept" to "application/json")
        val accountId = accountIdHint.ifBlank {
            val accResp = request(engine, "https://api.cloudflare.com/client/v4/accounts?per_page=5", "GET", authHeaders)
            if (!accResp.ok) "" else runCatching {
                JSONObject(accResp.body).optJSONArray("result")?.optJSONObject(0)?.optString("id").orEmpty()
            }.getOrDefault("")
        }
        if (accountId.isBlank()) return@withContext null
        val nsId = ensureLonaKvNamespace(engine, accountId, authHeaders) ?: return@withContext null
        val getResp = request(
            engine,
            "https://api.cloudflare.com/client/v4/accounts/$accountId/storage/kv/namespaces/$nsId/values/lona_brain_v3",
            "GET",
            authHeaders
        )
        if (getResp.ok && getResp.body.trimStart().startsWith("{")) getResp.body else null
    }

    private val customCleanIps26 = listOf(
        "104.16.12.34", "104.16.132.229", "104.17.3.14", "104.18.21.45",
        "104.19.45.88", "104.20.15.62", "104.21.14.72", "104.22.64.11",
        "104.24.18.90", "104.25.44.19", "104.26.10.228", "104.27.145.63",
        "172.64.32.15", "172.64.155.12", "172.65.90.44", "172.66.43.8",
        "172.67.18.190", "172.67.188.41", "162.158.14.33", "162.159.135.42",
        "188.114.96.3", "188.114.97.7", "141.101.90.96", "198.41.209.140",
        "108.162.192.195", "103.21.244.14"
    )

    /**
     * One generated config = (TLS port, ClientHello-shaping mode, SNI shown to the censor).
     * [sni] indexes [frontSnis]; -1 = the worker's own host name (real SNI).
     */
    private data class CfProfile(val port: Int, val dpi: String, val sni: Int)

    /**
     * Cloudflare-hosted names used as the TLS SNI ("front") while the encrypted HTTP Host header still carries the
     * real *.workers.dev name. Whether the edge routes such a connection depends on Cloudflare's current policy, so
     * these configs are probes: the server test / pool health keeps the ones that really pass.
     */
    private val frontSnis = listOf(
        "cdnjs.cloudflare.com", "www.cloudflare.com", "speed.cloudflare.com",
        "developers.cloudflare.com", "blog.cloudflare.com", "workers.cloudflare.com"
    )

    /**
     * 26 profiles, ALL TLS (wss). Plain ws:// is gone on purpose: *.workers.dev is HSTS-preloaded / redirects to
     * https, so the 12 old non-TLS profiles could never carry a WebSocket and were fully visible to DPI anyway.
     *
     * Port 443 carries most of the strategy matrix (the only port that is usually not filtered); the other five
     * Cloudflare TLS ports are kept as fallbacks, each with the strongest shaping. "auto" starts at the strongest
     * mode and steps down by itself (combo -> sni -> rec -> tcp -> off) for as long as the route keeps failing.
     */
    private val customProfiles26 = listOf(
        // v46: no "front" SNIs (Cloudflare answers 403 when SNI and Host differ on workers.dev) and no "tcp"
        // mode (timed out on IR-TCI while the same IP answered with the other modes).
        CfProfile(443, "auto", -1),
        CfProfile(443, "combo", -1),
        CfProfile(443, "sni", -1),
        CfProfile(443, "rec", -1),
        CfProfile(443, "auto", -1),
        CfProfile(443, "combo", -1),
        CfProfile(8443, "combo", -1),
        CfProfile(8443, "sni", -1),
        CfProfile(8443, "rec", -1),
        CfProfile(8443, "auto", -1),
        CfProfile(2053, "combo", -1),
        CfProfile(2053, "sni", -1),
        CfProfile(2053, "rec", -1),
        CfProfile(2053, "auto", -1),
        CfProfile(2083, "combo", -1),
        CfProfile(2083, "sni", -1),
        CfProfile(2083, "rec", -1),
        CfProfile(2083, "auto", -1),
        CfProfile(2087, "combo", -1),
        CfProfile(2087, "sni", -1),
        CfProfile(2087, "rec", -1),
        CfProfile(2087, "auto", -1),
        CfProfile(2096, "combo", -1),
        CfProfile(2096, "sni", -1),
        CfProfile(2096, "rec", -1),
        CfProfile(2096, "auto", -1)
    )

    fun generate26CustomConfigs(
        workerUrl: String,
        secretKey: String,
        customCleanIps: List<String> = emptyList()
    ): List<com.example.data.local.ServerEndpointEntity> {
        val baseHost = workerUrl.trim()
            .removePrefix("https://").removePrefix("http://")
            .removePrefix("wss://").removePrefix("ws://")
            .substringBefore('/').substringBefore('?').substringBefore(':')
        val ips = (customCleanIps.map { CleanIpScanner.parseEndpoint(it).first }.filter { it.isNotBlank() } + customCleanIps26)
            .distinct()
            .take(26)
        return customProfiles26.mapIndexed { idx, p ->
            val ip = ips[idx % ips.size]
            val front = frontSnis.getOrNull(p.sni).orEmpty()
            val sniTag = if (front.isEmpty()) "real" else "front${p.sni + 1}"
            com.example.data.local.ServerEndpointEntity(
                name = "CF-${idx + 1}-TLS-${p.port}-${p.dpi.uppercase()}-$sniTag-$ip",
                url = "wss://$baseHost",
                secretKey = secretKey,
                type = EndpointType.CF_WORKER_WS.name,
                // "front.sni|dpi=mode"; an empty front name = real SNI ("dpi=mode" alone)
                customSniHost = com.example.core.net.DpiEvasion.buildSpec(front, p.dpi),
                customCleanIp = "$ip:${p.port}",
                weight = 1,
                isParallelActive = idx == 0
            )
        }
    }
}
