package com.example.network

import android.util.Base64
import com.example.core.scripts.ScriptTemplates
import com.example.data.local.ServerEndpointEntity
import com.example.data.model.EndpointType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.URLDecoder
import java.util.concurrent.TimeUnit

data class SubscriptionUserInfo(
    val uploadBytes: Long = -1L,
    val downloadBytes: Long = -1L,
    val totalBytes: Long = -1L,
    val expireEpochSec: Long = -1L
)

data class SubscriptionFetchResult(
    val servers: List<ServerEndpointEntity>,
    val suggestedTitle: String = "",
    val userInfo: SubscriptionUserInfo = SubscriptionUserInfo(),
    val error: String? = null
)

object SubscriptionManager {

    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }

    suspend fun fetchAndParse(url: String, subscriptionId: Long): SubscriptionFetchResult = withContext(Dispatchers.IO) {
        val cleanUrl = url.trim()
        if (!cleanUrl.startsWith("http://", ignoreCase = true) && !cleanUrl.startsWith("https://", ignoreCase = true)) {
            return@withContext SubscriptionFetchResult(emptyList(), error = "آدرس ساب‌اسکریپشن باید با http:// یا https:// شروع شود")
        }

        val req = Request.Builder()
            .url(cleanUrl)
            .header("User-Agent", "Azarakhsh/51 v2rayNG/2.0")
            .header("Accept", "*/*")
            .build()

        runCatching {
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) {
                    return@withContext SubscriptionFetchResult(
                        emptyList(),
                        error = "خطای سرور (${resp.code})"
                    )
                }
                val body = resp.body?.string().orEmpty()
                if (body.isBlank()) {
                    return@withContext SubscriptionFetchResult(emptyList(), error = "پاسخ ساب‌اسکریپشن خالی است")
                }

                val userInfo = parseUserInfoHeader(resp.header("subscription-userinfo").orEmpty())
                val suggestedTitle = parseProfileTitleHeader(resp.header("profile-title").orEmpty())
                val decoded = decodeSubscriptionBody(body)
                val parsedServers = parseLines(decoded, subscriptionId)

                if (parsedServers.isEmpty()) {
                    return@withContext SubscriptionFetchResult(
                        emptyList(),
                        suggestedTitle = suggestedTitle,
                        userInfo = userInfo,
                        error = "هیچ کانفیگ معتبری در ساب‌اسکریپشن پیدا نشد"
                    )
                }

                SubscriptionFetchResult(
                    servers = parsedServers,
                    suggestedTitle = suggestedTitle,
                    userInfo = userInfo
                )
            }
        }.getOrElse { e ->
            SubscriptionFetchResult(emptyList(), error = e.message ?: "خطا در دریافت ساب‌اسکریپشن")
        }
    }

    private fun parseUserInfoHeader(raw: String): SubscriptionUserInfo {
        if (raw.isBlank()) return SubscriptionUserInfo()
        var upload = -1L
        var download = -1L
        var total = -1L
        var expire = -1L
        raw.split(';').forEach { part ->
            val kv = part.trim().split('=', limit = 2)
            if (kv.size == 2) {
                val v = kv[1].trim().toLongOrNull() ?: return@forEach
                when (kv[0].trim().lowercase()) {
                    "upload" -> upload = v
                    "download" -> download = v
                    "total" -> total = v
                    "expire" -> expire = v
                }
            }
        }
        return SubscriptionUserInfo(upload, download, total, expire)
    }

    private fun parseProfileTitleHeader(raw: String): String {
        val t = raw.trim()
        if (t.isBlank()) return ""
        if (t.startsWith("base64:", ignoreCase = true)) {
            val b64 = t.substringAfter(':').trim()
            return decodeBase64Flexible(b64)?.trim().orEmpty()
        }
        return runCatching { URLDecoder.decode(t, "UTF-8") }.getOrDefault(t)
    }

    internal fun decodeSubscriptionBody(raw: String): String {
        val trimmed = raw.trim()
        // If it already contains known URI schemes or WireGuard headers, treat as plain text.
        val lower = trimmed.lowercase()
        if (lower.contains("vless://") || lower.contains("azx://") ||
            lower.contains("azxdns://") || lower.contains("dnstt://") || lower.contains("tgx://") ||
            lower.contains("[interface]")
        ) {
            return trimmed
        }
        val compact = trimmed.replace("\r", "").replace("\n", "").replace(" ", "")
        return decodeBase64Flexible(compact) ?: trimmed
    }

    private fun decodeBase64Flexible(input: String): String? {
        if (input.isBlank()) return null
        val normalized = input.replace('-', '+').replace('_', '/')
        val padded = when (normalized.length % 4) {
            2 -> "$normalized=="
            3 -> "$normalized="
            else -> normalized
        }
        return runCatching {
            val bytes = Base64.decode(padded, Base64.DEFAULT)
            val str = String(bytes, Charsets.UTF_8)
            if (str.any { it == '\uFFFD' }) null else str
        }.getOrNull()
    }

    private fun parseLines(text: String, subscriptionId: Long): List<ServerEndpointEntity> {
        val out = mutableListOf<ServerEndpointEntity>()
        val seenUrls = mutableSetOf<String>()

        // Support multi-line WireGuard blocks if present, plus single-line URIs
        val lines = text.replace("\r\n", "\n").lines()
        var i = 0
        while (i < lines.size) {
            val line = lines[i].trim()
            if (line.isBlank() || line.startsWith("#") || line.startsWith("//")) {
                i++
                continue
            }
            if (line.equals("[Interface]", ignoreCase = true)) {
                val block = StringBuilder(line)
                var j = i + 1
                while (j < lines.size) {
                    val next = lines[j].trim()
                    if (next.startsWith("vless://", true) || next.startsWith("azx://", true) ||
                        next.startsWith("azxdns://", true) || next.startsWith("dnstt://", true) || next.startsWith("tgx://", true) ||
                        next.equals("[Interface]", true)
                    ) {
                        break
                    }
                    block.append('\n').append(lines[j])
                    j++
                }
                WgConfigParser.parse(block.toString())?.let { entity ->
                    if (seenUrls.add(entity.url)) {
                        out += entity.copy(isParallelActive = false, subscriptionId = subscriptionId)
                    }
                }
                i = j
                continue
            }

            val entity: ServerEndpointEntity? = when {
                VlessConfigParser.looksLikeXrayUri(line) -> {
                    val parsed = VlessConfigParser.parseLink(line)
                    if (parsed != null && VlessConfigParser.unsupportedReason(parsed) == null) {
                        VlessConfigParser.parse(line)
                    } else null
                }
                else -> ScriptTemplates.decodeShareUri(line)
            }

            if (entity != null && seenUrls.add(entity.url)) {
                out += entity.copy(
                    isParallelActive = false,
                    subscriptionId = subscriptionId
                )
            }
            i++
        }
        return out
    }
}
