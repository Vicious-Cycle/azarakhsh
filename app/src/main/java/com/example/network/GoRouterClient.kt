package com.example.network

import com.example.data.local.ServerEndpointEntity
import com.example.data.model.LoadBalanceMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * Thin Kotlin client talking to the Go core router HTTP control plane (127.0.0.1:10813).
 * Replaces local JVM pool sorting, cooldown tracking, and DoH caching in ParallelTunnelEngine.kt.
 */
class GoRouterClient(
    private val baseUrl: String = "http://127.0.0.1:10813"
) {
    private val client = OkHttpClient.Builder()
        .connectTimeout(1500, TimeUnit.MILLISECONDS)
        .readTimeout(4000, TimeUnit.MILLISECONDS)
        .build()

    private val jsonType = "application/json; charset=utf-8".toMediaType()
    private val dnsType = "application/dns-message".toMediaType()

    suspend fun pushPool(endpoints: List<ServerEndpointEntity>, mode: LoadBalanceMode): Boolean =
        withContext(Dispatchers.IO) {
            runCatching {
                val arr = JSONArray()
                for (ep in endpoints) {
                    arr.put(JSONObject().apply {
                        put("url", ep.url)
                        put("name", ep.name)
                        put("type", ep.endpointType.name)
                        put("weight", ep.weight)
                        put("is_healthy", ep.isHealthy)
                        put("last_latency_ms", ep.lastLatencyMs)
                        put("clean_ip", ep.customCleanIp)
                    })
                }
                val body = JSONObject().apply {
                    put("mode", mode.name)
                    put("endpoints", arr)
                }.toString().toRequestBody(jsonType)
                val req = Request.Builder().url("$baseUrl/router/pool").post(body).build()
                client.newCall(req).execute().use { it.isSuccessful }
            }.getOrDefault(false)
        }

    suspend fun selectCandidates(preferredType: String? = null): List<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val q = if (!preferredType.isNullOrBlank()) "?type=$preferredType" else ""
                val req = Request.Builder().url("$baseUrl/router/candidates$q").get().build()
                client.newCall(req).execute().use { res ->
                    if (!res.isSuccessful) return@withContext emptyList()
                    val arr = JSONArray(res.body?.string().orEmpty())
                    List(arr.length()) { i -> arr.getJSONObject(i).getString("url") }
                }
            }.getOrDefault(emptyList())
        }

    suspend fun noteFailure(url: String): Long = withContext(Dispatchers.IO) {
        runCatching {
            val body = JSONObject().put("url", url).toString().toRequestBody(jsonType)
            val req = Request.Builder().url("$baseUrl/router/node/fail").post(body).build()
            client.newCall(req).execute().use { res ->
                if (!res.isSuccessful) return@withContext 0L
                JSONObject(res.body?.string().orEmpty()).optLong("cooldown_ms", 0L)
            }
        }.getOrDefault(0L)
    }

    suspend fun noteSuccess(url: String, rttMs: Int = 0): Boolean = withContext(Dispatchers.IO) {
        runCatching {
            val body = JSONObject().put("url", url).put("rtt_ms", rttMs).toString().toRequestBody(jsonType)
            val req = Request.Builder().url("$baseUrl/router/node/success").post(body).build()
            client.newCall(req).execute().use { it.isSuccessful }
        }.getOrDefault(false)
    }

    suspend fun resolveDoh(dnsWire: ByteArray): ByteArray? = withContext(Dispatchers.IO) {
        runCatching {
            val req = Request.Builder()
                .url("$baseUrl/router/doh")
                .post(dnsWire.toRequestBody(dnsType))
                .build()
            client.newCall(req).execute().use { res ->
                if (res.isSuccessful) res.body?.bytes() else null
            }
        }.getOrNull()
    }

    suspend fun fetchStatsJson(): String? = withContext(Dispatchers.IO) {
        runCatching {
            val req = Request.Builder().url("$baseUrl/router/stats").get().build()
            client.newCall(req).execute().use { res ->
                if (res.isSuccessful) res.body?.string() else null
            }
        }.getOrNull()
    }

    data class GoScanResult(
        val ip: String,
        val port: Int,
        val latencyMs: Int,
        val jitterMs: Int
    )

    private val scannerClient = OkHttpClient.Builder()
        .connectTimeout(1500, TimeUnit.MILLISECONDS)
        .readTimeout(15000, TimeUnit.MILLISECONDS)
        .build()

    suspend fun scanCleanIpsDetailed(
        provider: String,
        cidrs: List<String> = emptyList(),
        seedIps: List<String> = emptyList(),
        port: Int = 443,
        sni: String = "",
        secondarySni: String = "",
        sampleSize: Int = 72,
        deep: Boolean = true,
        expand: Boolean = true,
        earlyExit: Int = 0
    ): List<GoScanResult> = withContext(Dispatchers.IO) {
        runCatching {
            val body = JSONObject().apply {
                put("provider", provider)
                if (cidrs.isNotEmpty()) put("cidrs", JSONArray(cidrs))
                if (seedIps.isNotEmpty()) put("seed_ips", JSONArray(seedIps))
                put("port", port)
                if (sni.isNotBlank()) put("sni", sni)
                if (secondarySni.isNotBlank()) put("secondary_sni", secondarySni)
                put("sample_size", sampleSize)
                put("deep", deep)
                put("expand", expand)
                if (earlyExit > 0) put("early_exit", earlyExit)
            }.toString().toRequestBody(jsonType)
            val req = Request.Builder().url("$baseUrl/scanner/scan").post(body).build()
            scannerClient.newCall(req).execute().use { res ->
                if (!res.isSuccessful) return@withContext emptyList()
                val raw = res.body?.string().orEmpty().trim()
                if (raw.isEmpty() || raw == "null") return@withContext emptyList()
                val arr = JSONArray(raw)
                List(arr.length()) { i ->
                    val o = arr.getJSONObject(i)
                    GoScanResult(
                        ip = o.getString("ip"),
                        port = o.optInt("port", port),
                        latencyMs = o.getInt("latency_ms"),
                        jitterMs = o.optInt("jitter_ms", 0)
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    suspend fun scanCleanIps(
        provider: String,
        port: Int = 443,
        sni: String = "",
        sampleSize: Int = 64
    ): List<Pair<String, Int>> =
        scanCleanIpsDetailed(provider = provider, port = port, sni = sni, sampleSize = sampleSize, deep = false)
            .map { it.ip to it.latencyMs }
}
