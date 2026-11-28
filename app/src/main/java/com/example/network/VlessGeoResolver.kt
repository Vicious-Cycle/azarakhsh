package com.example.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * Resolves a VLESS host (domain or IP) to its real IP address and GeoIP country
 * over [DirectNetwork] (bypassing the VPN tunnel), with in-memory caching.
 */
object VlessGeoResolver {

    data class GeoInfo(
        val ip: String,
        val countryCode: String = "",
        val countryName: String = ""
    )

    data class CountryFilter(
        val code: String,
        val nameFa: String
    )

    private val ipv4Regex = Regex("""^\d{1,3}(?:\.\d{1,3}){3}$""")
    private val dnsCache = ConcurrentHashMap<String, String>()
    private val geoCache = ConcurrentHashMap<String, GeoInfo>()

    private val httpClient: OkHttpClient by lazy {
        DirectNetwork.bind(OkHttpClient.Builder())
            .connectTimeout(3, TimeUnit.SECONDS)
            .readTimeout(4, TimeUnit.SECONDS)
            .callTimeout(5, TimeUnit.SECONDS)
            .build()
    }

    private fun isIpLiteral(host: String): Boolean {
        val h = host.trim()
        return ipv4Regex.matches(h) || h.contains(':')
    }

    fun cachedForUrl(rawUrl: String): GeoInfo? {
        val link = VlessConfigParser.parseLink(rawUrl) ?: return null
        val host = link.host.trim()
        val ip = if (isIpLiteral(host)) host else dnsCache[host]
        return ip?.let { geoCache[it] ?: GeoInfo(it) }
    }

    suspend fun resolveHostIp(host: String): String? = withContext(Dispatchers.IO) {
        val clean = host.trim().removePrefix("[").removeSuffix("]")
        if (clean.isBlank()) return@withContext null
        if (isIpLiteral(clean)) return@withContext clean
        dnsCache[clean]?.let { return@withContext it }

        val resolved = runCatching {
            val net = DirectNetwork.underlying()
            val all = if (net != null) {
                runCatching { net.getAllByName(clean) }.getOrElse { InetAddress.getAllByName(clean) }
            } else {
                InetAddress.getAllByName(clean)
            }
            all.sortedBy { it is Inet6Address }.firstOrNull()?.hostAddress
        }.getOrNull()

        if (!resolved.isNullOrBlank()) {
            dnsCache[clean] = resolved
        }
        resolved
    }

    suspend fun lookupGeo(hostOrIp: String): GeoInfo? = withContext(Dispatchers.IO) {
        val ip = resolveHostIp(hostOrIp) ?: return@withContext null
        geoCache[ip]?.let { if (it.countryCode.isNotBlank()) return@withContext it }

        val info = queryIpWhoIs(ip) ?: queryIpApi(ip) ?: queryIpApiCo(ip)
        val result = info ?: GeoInfo(ip = ip)
        geoCache[ip] = result
        result
    }

    suspend fun lookupForVlessUrl(rawUrl: String): GeoInfo? {
        val link = VlessConfigParser.parseLink(rawUrl) ?: return null
        return lookupGeo(link.host)
    }

    private fun queryIpWhoIs(ip: String): GeoInfo? = runCatching {
        val req = Request.Builder().url("https://ipwho.is/$ip").get().build()
        httpClient.newCall(req).execute().use { res ->
            if (!res.isSuccessful) return@runCatching null
            val obj = JSONObject(res.body?.string().orEmpty())
            if (!obj.optBoolean("success", false)) return@runCatching null
            val cc = obj.optString("country_code").trim().uppercase()
            val cn = obj.optString("country").trim()
            if (cc.isBlank()) null else GeoInfo(ip, cc, cn)
        }
    }.getOrNull()

    private fun queryIpApi(ip: String): GeoInfo? = runCatching {
        val req = Request.Builder().url("http://ip-api.com/json/$ip?fields=status,countryCode,country").get().build()
        httpClient.newCall(req).execute().use { res ->
            if (!res.isSuccessful) return@runCatching null
            val obj = JSONObject(res.body?.string().orEmpty())
            if (obj.optString("status") != "success") return@runCatching null
            val cc = obj.optString("countryCode").trim().uppercase()
            val cn = obj.optString("country").trim()
            if (cc.isBlank()) null else GeoInfo(ip, cc, cn)
        }
    }.getOrNull()

    private fun queryIpApiCo(ip: String): GeoInfo? = runCatching {
        val req = Request.Builder().url("https://ipapi.co/$ip/json/").header("User-Agent", "Azarakhsh/1.0").get().build()
        httpClient.newCall(req).execute().use { res ->
            if (!res.isSuccessful) return@runCatching null
            val obj = JSONObject(res.body?.string().orEmpty())
            val cc = obj.optString("country_code").trim().uppercase()
            val cn = obj.optString("country_name").trim()
            if (cc.isBlank()) null else GeoInfo(ip, cc, cn)
        }
    }.getOrNull()

    private val countryAliases: List<Pair<CountryFilter, List<String>>> = listOf(
        CountryFilter("US", "آمریکا") to listOf("آمریکا", "امریکا", "ایالات متحده", "usa", "united states", "us"),
        CountryFilter("DE", "آلمان") to listOf("آلمان", "المان", "germany"),
        CountryFilter("NL", "هلند") to listOf("هلند", "netherlands", "holland"),
        CountryFilter("FI", "فنلاند") to listOf("فنلاند", "finland"),
        CountryFilter("FR", "فرانسه") to listOf("فرانسه", "france"),
        CountryFilter("GB", "انگلیس") to listOf("انگلیس", "انگلستان", "بریتانیا", "england", "britain", "uk", "gb"),
        CountryFilter("TR", "ترکیه") to listOf("ترکیه", "turkey", "turkiye"),
        CountryFilter("AE", "امارات") to listOf("امارات", "دبی", "uae", "dubai"),
        CountryFilter("SG", "سنگاپور") to listOf("سنگاپور", "singapore"),
        CountryFilter("CA", "کانادا") to listOf("کانادا", "canada"),
        CountryFilter("JP", "ژاپن") to listOf("ژاپن", "japan"),
        CountryFilter("CH", "سوئیس") to listOf("سوئیس", "سوییس", "switzerland"),
        CountryFilter("SE", "سوئد") to listOf("سوئد", "sweden"),
        CountryFilter("PL", "لهستان") to listOf("لهستان", "poland"),
        CountryFilter("RU", "روسیه") to listOf("روسیه", "russia"),
        CountryFilter("AU", "استرالیا") to listOf("استرالیا", "australia"),
        CountryFilter("HK", "هنگ‌کنگ") to listOf("هنگ کنگ", "هنگ‌کنگ", "hong kong"),
        CountryFilter("KR", "کره‌جنوبی") to listOf("کره جنوبی", "کره‌جنوبی", "کره", "korea"),
        CountryFilter("IN", "هند") to listOf("هند", "هندوستان", "india"),
        CountryFilter("IT", "ایتالیا") to listOf("ایتالیا", "italy"),
        CountryFilter("ES", "اسپانیا") to listOf("اسپانیا", "spain"),
        CountryFilter("AT", "اتریش") to listOf("اتریش", "austria"),
        CountryFilter("NO", "نروژ") to listOf("نروژ", "norway"),
        CountryFilter("RO", "رومانی") to listOf("رومانی", "romania"),
        CountryFilter("MD", "مولداوی") to listOf("مولداوی", "moldova"),
        CountryFilter("UA", "اوکراین") to listOf("اوکراین", "ukraine"),
        CountryFilter("BR", "برزیل") to listOf("برزیل", "brazil"),
        CountryFilter("IE", "ایرلند") to listOf("ایرلند", "ireland")
    )

    /** Persian country name for an ISO code (falls back to the code itself). */
    fun nameFa(code: String): String =
        countryAliases.firstOrNull { it.first.code.equals(code, true) }?.first?.nameFa ?: code.uppercase()

    /** 🇬🇧 style flag emoji for an ISO-3166 alpha-2 code ("🌐" when unknown). */
    fun flag(code: String): String {
        val c = code.trim().uppercase()
        if (c.length != 2 || !c.all { it in 'A'..'Z' }) return "🌐"
        return String(Character.toChars(0x1F1E6 + (c[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (c[1] - 'A')))
    }

    private val urlLike = Regex("""[a-z][a-z0-9+.-]*://\S+""", RegexOption.IGNORE_CASE)

    fun parseCountryFilter(rawText: String): CountryFilter? {
        // pasted configs contain names like "#UK-1" / hosts like "de1.x.com": never read a country out of links
        val text = urlLike.replace(rawText, " ")
        val norm = " " + text.lowercase()
            .replace('ي', 'ی')
            .replace('ك', 'ک')
            .replace('آ', 'ا')
            .replace('\u200c', ' ')
            .replace(Regex("[?؟!.,،؛:]"), " ")
            .replace(Regex("\\s+"), " ")
            .trim() + " "

        for ((filter, aliases) in countryAliases) {
            for (alias in aliases) {
                val a = alias.lowercase()
                    .replace('آ', 'ا')
                    .replace('\u200c', ' ')
                if (a.length <= 3 && a.all { it in 'a'..'z' }) {
                    if (Regex("""\b${Regex.escape(a)}\b""").containsMatchIn(norm)) return filter
                } else {
                    if (norm.contains(" $a ") || norm.contains(a)) return filter
                }
            }
        }
        return null
    }
}
