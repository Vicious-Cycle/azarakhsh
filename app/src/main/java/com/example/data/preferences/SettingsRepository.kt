package com.example.data.preferences

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.data.model.BypassSettings
import com.example.data.model.CompressionLevel
import com.example.data.model.LoadBalanceMode
import com.example.data.model.TunnelProtocol
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "script_tunnel_prefs")

class SettingsRepository(private val context: Context) {

    private val themePrefs by lazy {
        context.getSharedPreferences(THEME_PREFS_NAME, Context.MODE_PRIVATE)
    }

    fun readDarkThemeCached(): Boolean = themePrefs.getBoolean(THEME_PREF_KEY, true)

    private fun cacheDarkTheme(dark: Boolean) {
        if (themePrefs.getBoolean(THEME_PREF_KEY, true) != dark || !themePrefs.contains(THEME_PREF_KEY)) {
            themePrefs.edit().putBoolean(THEME_PREF_KEY, dark).apply()
        }
    }

    companion object {
        const val THEME_PREFS_NAME = "theme_prefs"
        const val THEME_PREF_KEY = "dark_theme"

        fun readDarkThemeCached(context: Context): Boolean =
            context.getSharedPreferences(THEME_PREFS_NAME, Context.MODE_PRIVATE)
                .getBoolean(THEME_PREF_KEY, true)
    }

    private object Keys {
        val PROTOCOL = stringPreferencesKey("protocol")
        val LOAD_BALANCE = stringPreferencesKey("load_balance")
        val COMPRESSION = stringPreferencesKey("compression")
        val TLS_FRAG = booleanPreferencesKey("tls_frag")
        val MITM_HTTP2 = booleanPreferencesKey("mitm_http2")
        val MTPROTO_HTTP_BRIDGE = booleanPreferencesKey("mtproto_http_bridge")
        val TG_HYBRID = booleanPreferencesKey("tg_hybrid")
        val TG_HYBRID_URL = stringPreferencesKey("tg_hybrid_url")
        val TG_HYBRID_SECRET = stringPreferencesKey("tg_hybrid_secret")
        val TG_HYBRID_ALL = booleanPreferencesKey("tg_hybrid_all")
        val CF_WS_SMART = booleanPreferencesKey("cf_ws_smart")
        val LOG_DEDUP = booleanPreferencesKey("log_dedup")
        val THERMAL_GUARD = booleanPreferencesKey("thermal_guard")
        val CLEAN_IP_BIND = booleanPreferencesKey("clean_ip_bind")
        val PAYLOAD_ENC = booleanPreferencesKey("payload_enc")
        val RANDOM_PADDING = booleanPreferencesKey("random_padding")
        val ADAPTIVE_KEEPALIVE = booleanPreferencesKey("adaptive_keepalive")
        val DOH_ENABLED = booleanPreferencesKey("doh_enabled")
        val DOH_URL = stringPreferencesKey("doh_url")
        val DOH_EXTRA = stringPreferencesKey("doh_extra")
        val SOCKS_PORT = intPreferencesKey("socks_port")
        val VPN_MODE = booleanPreferencesKey("vpn_mode")
        val CLEAN_GOOGLE_IP = stringPreferencesKey("clean_google_ip")
        val CLEAN_CF_IP = stringPreferencesKey("clean_cf_ip")
        val PROXY_IP_COUNTRY = stringPreferencesKey("proxy_ip_country")
        val PROXY_IP_CUSTOM = stringPreferencesKey("proxy_ip_custom")
        val WG_PORT_ROAM = booleanPreferencesKey("wg_port_roam")
        val XRAY_MUX = booleanPreferencesKey("xray_mux")
        val XRAY_FAKEDNS = booleanPreferencesKey("xray_fakedns")
        val XRAY_AUTO_SWITCH = booleanPreferencesKey("xray_auto_switch")
        val SUB_AUTO_UPDATE = booleanPreferencesKey("sub_auto_update")
        val SUB_INTERVAL_HOURS = intPreferencesKey("sub_interval_hours")
        val SUB_UPDATE_ON_START = booleanPreferencesKey("sub_update_on_start")
        val FRAG_PACKETS = stringPreferencesKey("frag_packets")
        val FRAG_LENGTH = stringPreferencesKey("frag_length")
        val FRAG_INTERVAL = stringPreferencesKey("frag_interval")
        val FRAG_MAXSPLIT = stringPreferencesKey("frag_maxsplit")
        val MUX_CONCURRENCY = intPreferencesKey("mux_concurrency")
        val MUX_XUDP = intPreferencesKey("mux_xudp")
        val MUX_UDP443 = stringPreferencesKey("mux_udp443")
        val DNSTT_ADAPTIVE_MOBILE = booleanPreferencesKey("dnstt_adaptive_mobile")
        val DNSTT_PRE_SCAN = booleanPreferencesKey("dnstt_pre_scan")
        val DNSTT_ENC_METHOD = intPreferencesKey("dnstt_enc_method")
        val DNSTT_COMPRESS_TYPE = intPreferencesKey("dnstt_compress_type")
        val DNSTT_MAX_RESOLVERS = intPreferencesKey("dnstt_max_resolvers")
        val DNSTT_CUSTOM_RESOLVERS = stringPreferencesKey("dnstt_custom_resolvers")
        val PER_APP_ENABLED = booleanPreferencesKey("per_app_enabled")
        val PER_APP_BYPASS = booleanPreferencesKey("per_app_bypass")
        val PER_APP_PACKAGES = stringSetPreferencesKey("per_app_packages")
        val DARK_THEME = booleanPreferencesKey("dark_theme")
        val GENERATED_SECRET = stringPreferencesKey("generated_secret")
        val LAST_SYNC_MS = longPreferencesKey("last_sync_ms")
        val CF_API_TOKENS_JSON = stringPreferencesKey("cf_api_tokens_json")
        val LONA_BRAIN_JSON = stringPreferencesKey("lona_brain_json")
    }

    val settingsFlow: Flow<BypassSettings> = context.dataStore.data.map { prefs ->
        BypassSettings(
            protocol = prefs[Keys.PROTOCOL]?.let {
                runCatching { TunnelProtocol.valueOf(it) }.getOrNull()
            } ?: TunnelProtocol.HYBRID_SMART,
            loadBalanceMode = prefs[Keys.LOAD_BALANCE]?.let {
                runCatching { LoadBalanceMode.valueOf(it) }.getOrNull()
            } ?: LoadBalanceMode.ADAPTIVE_LATENCY,
            compressionLevel = prefs[Keys.COMPRESSION]?.let {
                runCatching { CompressionLevel.valueOf(it) }.getOrNull()
            } ?: CompressionLevel.ULTRA_GZIP,
            tlsFragmentation = prefs[Keys.TLS_FRAG] ?: true,
            mitmHttp2Enabled = prefs[Keys.MITM_HTTP2] ?: true,
            mtProtoHttpBridgeEnabled = prefs[Keys.MTPROTO_HTTP_BRIDGE] ?: false,
            tgHybridEnabled = prefs[Keys.TG_HYBRID] ?: false,
            tgHybridWorkerUrl = prefs[Keys.TG_HYBRID_URL] ?: "",
            tgHybridWorkerSecret = prefs[Keys.TG_HYBRID_SECRET] ?: "",
            tgHybridAllTraffic = prefs[Keys.TG_HYBRID_ALL] ?: false,
            cfWsSmartEnabled = (prefs[Keys.CF_WS_SMART] ?: true) && !(prefs[Keys.TG_HYBRID] ?: false), // never both on
            logDedupEnabled = prefs[Keys.LOG_DEDUP] ?: false,
            thermalGuardEnabled = prefs[Keys.THERMAL_GUARD] ?: true,
            cleanIpBinding = prefs[Keys.CLEAN_IP_BIND] ?: false,
            payloadEncryption = prefs[Keys.PAYLOAD_ENC] ?: true,
            randomPadding = prefs[Keys.RANDOM_PADDING] ?: true,
            adaptiveKeepAlive = prefs[Keys.ADAPTIVE_KEEPALIVE] ?: true,
            dohEnabled = true,
            dohUrl = prefs[Keys.DOH_URL] ?: "https://dns.google/dns-query",
            dohExtra = prefs[Keys.DOH_EXTRA] ?: "",
            localSocksPort = prefs[Keys.SOCKS_PORT] ?: 10808,
            vpnModeEnabled = prefs[Keys.VPN_MODE] ?: true,
            activeCleanGoogleIp = prefs[Keys.CLEAN_GOOGLE_IP] ?: "",
            activeCleanCfIp = prefs[Keys.CLEAN_CF_IP] ?: "",
            proxyIpCountry = prefs[Keys.PROXY_IP_COUNTRY] ?: "AUTO",
            proxyIpCustom = prefs[Keys.PROXY_IP_CUSTOM] ?: "",
            wgPortRoamEnabled = prefs[Keys.WG_PORT_ROAM] ?: false,
            xrayMuxEnabled = prefs[Keys.XRAY_MUX] ?: false,
            xrayFakeDnsEnabled = prefs[Keys.XRAY_FAKEDNS] ?: false,
            xrayAutoSwitchEnabled = prefs[Keys.XRAY_AUTO_SWITCH] ?: false,
            subAutoUpdateEnabled = prefs[Keys.SUB_AUTO_UPDATE] ?: true,
            subUpdateIntervalHours = (prefs[Keys.SUB_INTERVAL_HOURS] ?: 6).coerceIn(1, 168),
            subUpdateOnStart = prefs[Keys.SUB_UPDATE_ON_START] ?: false,
            fragmentPackets = prefs[Keys.FRAG_PACKETS] ?: "auto",
            fragmentLength = prefs[Keys.FRAG_LENGTH] ?: "50-100",
            fragmentInterval = prefs[Keys.FRAG_INTERVAL] ?: "10-20",
            fragmentMaxSplit = prefs[Keys.FRAG_MAXSPLIT] ?: "10",
            xrayMuxConcurrency = (prefs[Keys.MUX_CONCURRENCY] ?: 8).coerceIn(1, 64),
            xrayMuxXudpConcurrency = (prefs[Keys.MUX_XUDP] ?: 16).coerceIn(1, 64),
            xrayMuxProxyUdp443 = prefs[Keys.MUX_UDP443] ?: "reject",
            dnsttAdaptiveMobile = prefs[Keys.DNSTT_ADAPTIVE_MOBILE] ?: true,
            dnsttPreScanEnabled = prefs[Keys.DNSTT_PRE_SCAN] ?: true,
            dnsttEncryptionMethod = (prefs[Keys.DNSTT_ENC_METHOD] ?: 1).coerceIn(0, 5),
            dnsttCompressionType = (prefs[Keys.DNSTT_COMPRESS_TYPE] ?: 0).coerceIn(0, 3),
            dnsttMaxActiveResolvers = (prefs[Keys.DNSTT_MAX_RESOLVERS] ?: 10).coerceIn(1, 20),
            dnsttCustomResolvers = prefs[Keys.DNSTT_CUSTOM_RESOLVERS] ?: "",
            perAppProxyEnabled = prefs[Keys.PER_APP_ENABLED] ?: false,
            perAppBypassMode = prefs[Keys.PER_APP_BYPASS] ?: true,
            perAppPackages = prefs[Keys.PER_APP_PACKAGES] ?: emptySet(),
            darkTheme = (prefs[Keys.DARK_THEME] ?: true).also { cacheDarkTheme(it) }
        )
    }

    val generatedSecretFlow: Flow<String> = context.dataStore.data.map { prefs ->
        prefs[Keys.GENERATED_SECRET] ?: "st_key_9f4a2c8e1d7b6035a4f9e2c1"
    }

    val lastSyncTimeFlow: Flow<Long> = context.dataStore.data.map { prefs ->
        prefs[Keys.LAST_SYNC_MS] ?: 0L
    }

    val cfApiTokensFlow: Flow<List<com.example.data.model.CfTokenEntry>> = context.dataStore.data.map { prefs ->
        parseCfTokens(prefs[Keys.CF_API_TOKENS_JSON].orEmpty())
    }

    val lonaBrainFlow: Flow<String> = context.dataStore.data.map { prefs ->
        prefs[Keys.LONA_BRAIN_JSON].orEmpty()
    }

    private fun parseCfTokens(raw: String): List<com.example.data.model.CfTokenEntry> {
        if (raw.isBlank()) return emptyList()
        return runCatching {
            val arr = org.json.JSONArray(raw)
            (0 until arr.length()).mapNotNull { i ->
                val o = arr.optJSONObject(i) ?: return@mapNotNull null
                val tok = o.optString("token").trim()
                if (tok.isBlank()) null else com.example.data.model.CfTokenEntry(
                    token = tok,
                    label = o.optString("label"),
                    accountId = o.optString("accountId"),
                    subdomain = o.optString("subdomain"),
                    savedAtMs = o.optLong("savedAtMs", 0L)
                )
            }
        }.getOrDefault(emptyList())
    }

    suspend fun saveCfApiToken(
        token: String,
        label: String = "",
        accountId: String = "",
        subdomain: String = ""
    ) {
        val clean = token.trim()
        if (clean.length < 12) return
        context.dataStore.edit { prefs ->
            val existing = parseCfTokens(prefs[Keys.CF_API_TOKENS_JSON].orEmpty()).toMutableList()
            val idx = existing.indexOfFirst { it.token == clean }
            val entry = com.example.data.model.CfTokenEntry(
                token = clean,
                label = label.ifBlank { existing.getOrNull(idx)?.label.orEmpty() }.ifBlank {
                    if (subdomain.isNotBlank()) "$subdomain.workers.dev" else "Cloudflare #${existing.size + 1}"
                },
                accountId = accountId.ifBlank { existing.getOrNull(idx)?.accountId.orEmpty() },
                subdomain = subdomain.ifBlank { existing.getOrNull(idx)?.subdomain.orEmpty() },
                savedAtMs = System.currentTimeMillis()
            )
            if (idx >= 0) existing[idx] = entry else existing.add(0, entry)
            val arr = org.json.JSONArray()
            existing.take(10).forEach { e ->
                arr.put(org.json.JSONObject().apply {
                    put("token", e.token)
                    put("label", e.label)
                    put("accountId", e.accountId)
                    put("subdomain", e.subdomain)
                    put("savedAtMs", e.savedAtMs)
                })
            }
            prefs[Keys.CF_API_TOKENS_JSON] = arr.toString()
        }
    }

    suspend fun removeCfApiToken(token: String) {
        val clean = token.trim()
        context.dataStore.edit { prefs ->
            val existing = parseCfTokens(prefs[Keys.CF_API_TOKENS_JSON].orEmpty()).filter { it.token != clean }
            val arr = org.json.JSONArray()
            existing.forEach { e ->
                arr.put(org.json.JSONObject().apply {
                    put("token", e.token)
                    put("label", e.label)
                    put("accountId", e.accountId)
                    put("subdomain", e.subdomain)
                    put("savedAtMs", e.savedAtMs)
                })
            }
            prefs[Keys.CF_API_TOKENS_JSON] = arr.toString()
        }
    }

    suspend fun saveLonaBrainSnapshot(json: String) {
        if (json.isBlank()) return
        context.dataStore.edit { it[Keys.LONA_BRAIN_JSON] = json }
    }

    suspend fun updateSettings(transform: (BypassSettings) -> BypassSettings) {
        context.dataStore.edit { prefs ->
            val current = BypassSettings(
                protocol = prefs[Keys.PROTOCOL]?.let { runCatching { TunnelProtocol.valueOf(it) }.getOrNull() }
                    ?: TunnelProtocol.HYBRID_SMART,
                loadBalanceMode = prefs[Keys.LOAD_BALANCE]?.let { runCatching { LoadBalanceMode.valueOf(it) }.getOrNull() }
                    ?: LoadBalanceMode.ADAPTIVE_LATENCY,
                compressionLevel = prefs[Keys.COMPRESSION]?.let { runCatching { CompressionLevel.valueOf(it) }.getOrNull() }
                    ?: CompressionLevel.ULTRA_GZIP,
                tlsFragmentation = prefs[Keys.TLS_FRAG] ?: true,
                mitmHttp2Enabled = prefs[Keys.MITM_HTTP2] ?: true,
                mtProtoHttpBridgeEnabled = prefs[Keys.MTPROTO_HTTP_BRIDGE] ?: false,
                tgHybridEnabled = prefs[Keys.TG_HYBRID] ?: false,
                tgHybridWorkerUrl = prefs[Keys.TG_HYBRID_URL] ?: "",
                tgHybridWorkerSecret = prefs[Keys.TG_HYBRID_SECRET] ?: "",
            tgHybridAllTraffic = prefs[Keys.TG_HYBRID_ALL] ?: false,
            cfWsSmartEnabled = (prefs[Keys.CF_WS_SMART] ?: true) && !(prefs[Keys.TG_HYBRID] ?: false), // never both on
                logDedupEnabled = prefs[Keys.LOG_DEDUP] ?: false,
                thermalGuardEnabled = prefs[Keys.THERMAL_GUARD] ?: true,
                cleanIpBinding = prefs[Keys.CLEAN_IP_BIND] ?: false,
                payloadEncryption = prefs[Keys.PAYLOAD_ENC] ?: true,
                randomPadding = prefs[Keys.RANDOM_PADDING] ?: true,
                adaptiveKeepAlive = prefs[Keys.ADAPTIVE_KEEPALIVE] ?: true,
                dohEnabled = true,
                dohUrl = prefs[Keys.DOH_URL] ?: "https://dns.google/dns-query",
            dohExtra = prefs[Keys.DOH_EXTRA] ?: "",
                localSocksPort = prefs[Keys.SOCKS_PORT] ?: 10808,
                vpnModeEnabled = prefs[Keys.VPN_MODE] ?: true,
                activeCleanGoogleIp = prefs[Keys.CLEAN_GOOGLE_IP] ?: "",
                activeCleanCfIp = prefs[Keys.CLEAN_CF_IP] ?: "",
            proxyIpCountry = prefs[Keys.PROXY_IP_COUNTRY] ?: "AUTO",
            proxyIpCustom = prefs[Keys.PROXY_IP_CUSTOM] ?: "",
                wgPortRoamEnabled = prefs[Keys.WG_PORT_ROAM] ?: false,
            xrayMuxEnabled = prefs[Keys.XRAY_MUX] ?: false,
            xrayFakeDnsEnabled = prefs[Keys.XRAY_FAKEDNS] ?: false,
            xrayAutoSwitchEnabled = prefs[Keys.XRAY_AUTO_SWITCH] ?: false,
                subAutoUpdateEnabled = prefs[Keys.SUB_AUTO_UPDATE] ?: true,
                subUpdateIntervalHours = (prefs[Keys.SUB_INTERVAL_HOURS] ?: 6).coerceIn(1, 168),
                subUpdateOnStart = prefs[Keys.SUB_UPDATE_ON_START] ?: false,
                fragmentPackets = prefs[Keys.FRAG_PACKETS] ?: "auto",
                fragmentLength = prefs[Keys.FRAG_LENGTH] ?: "50-100",
                fragmentInterval = prefs[Keys.FRAG_INTERVAL] ?: "10-20",
                fragmentMaxSplit = prefs[Keys.FRAG_MAXSPLIT] ?: "10",
                xrayMuxConcurrency = (prefs[Keys.MUX_CONCURRENCY] ?: 8).coerceIn(1, 64),
                xrayMuxXudpConcurrency = (prefs[Keys.MUX_XUDP] ?: 16).coerceIn(1, 64),
                xrayMuxProxyUdp443 = prefs[Keys.MUX_UDP443] ?: "reject",
                dnsttAdaptiveMobile = prefs[Keys.DNSTT_ADAPTIVE_MOBILE] ?: true,
                dnsttPreScanEnabled = prefs[Keys.DNSTT_PRE_SCAN] ?: true,
                dnsttEncryptionMethod = (prefs[Keys.DNSTT_ENC_METHOD] ?: 1).coerceIn(0, 5),
                dnsttCompressionType = (prefs[Keys.DNSTT_COMPRESS_TYPE] ?: 0).coerceIn(0, 3),
                dnsttMaxActiveResolvers = (prefs[Keys.DNSTT_MAX_RESOLVERS] ?: 10).coerceIn(1, 20),
                dnsttCustomResolvers = prefs[Keys.DNSTT_CUSTOM_RESOLVERS] ?: "",
                perAppProxyEnabled = prefs[Keys.PER_APP_ENABLED] ?: false,
                perAppBypassMode = prefs[Keys.PER_APP_BYPASS] ?: true,
                perAppPackages = prefs[Keys.PER_APP_PACKAGES] ?: emptySet(),
                darkTheme = prefs[Keys.DARK_THEME] ?: true
            )
            val updated = transform(current)
            prefs[Keys.PROTOCOL] = updated.protocol.name
            prefs[Keys.LOAD_BALANCE] = updated.loadBalanceMode.name
            prefs[Keys.COMPRESSION] = updated.compressionLevel.name
            prefs[Keys.TLS_FRAG] = updated.tlsFragmentation
            prefs[Keys.MITM_HTTP2] = updated.mitmHttp2Enabled
            prefs[Keys.MTPROTO_HTTP_BRIDGE] = updated.mtProtoHttpBridgeEnabled
            prefs[Keys.TG_HYBRID] = updated.tgHybridEnabled
            prefs[Keys.TG_HYBRID_URL] = updated.tgHybridWorkerUrl
            prefs[Keys.TG_HYBRID_SECRET] = updated.tgHybridWorkerSecret
            prefs[Keys.TG_HYBRID_ALL] = updated.tgHybridAllTraffic
            prefs[Keys.CF_WS_SMART] = updated.cfWsSmartEnabled
            prefs[Keys.LOG_DEDUP] = updated.logDedupEnabled
            prefs[Keys.THERMAL_GUARD] = updated.thermalGuardEnabled
            prefs[Keys.CLEAN_IP_BIND] = updated.cleanIpBinding
            prefs[Keys.PAYLOAD_ENC] = updated.payloadEncryption
            prefs[Keys.RANDOM_PADDING] = updated.randomPadding
            prefs[Keys.ADAPTIVE_KEEPALIVE] = updated.adaptiveKeepAlive
            prefs[Keys.DOH_ENABLED] = updated.dohEnabled
            prefs[Keys.DOH_URL] = updated.dohUrl
            prefs[Keys.DOH_EXTRA] = updated.dohExtra
            prefs[Keys.SOCKS_PORT] = updated.localSocksPort
            prefs[Keys.VPN_MODE] = updated.vpnModeEnabled
            prefs[Keys.CLEAN_GOOGLE_IP] = updated.activeCleanGoogleIp
            prefs[Keys.CLEAN_CF_IP] = updated.activeCleanCfIp
            prefs[Keys.PROXY_IP_COUNTRY] = updated.proxyIpCountry
            prefs[Keys.PROXY_IP_CUSTOM] = updated.proxyIpCustom
            prefs[Keys.WG_PORT_ROAM] = updated.wgPortRoamEnabled
            prefs[Keys.XRAY_MUX] = updated.xrayMuxEnabled
            prefs[Keys.XRAY_FAKEDNS] = updated.xrayFakeDnsEnabled
            prefs[Keys.XRAY_AUTO_SWITCH] = updated.xrayAutoSwitchEnabled
            prefs[Keys.SUB_AUTO_UPDATE] = updated.subAutoUpdateEnabled
            prefs[Keys.SUB_INTERVAL_HOURS] = updated.subUpdateIntervalHours
            prefs[Keys.SUB_UPDATE_ON_START] = updated.subUpdateOnStart
            prefs[Keys.FRAG_PACKETS] = updated.fragmentPackets
            prefs[Keys.FRAG_LENGTH] = updated.fragmentLength
            prefs[Keys.FRAG_INTERVAL] = updated.fragmentInterval
            prefs[Keys.FRAG_MAXSPLIT] = updated.fragmentMaxSplit
            prefs[Keys.MUX_CONCURRENCY] = updated.xrayMuxConcurrency
            prefs[Keys.MUX_XUDP] = updated.xrayMuxXudpConcurrency
            prefs[Keys.MUX_UDP443] = updated.xrayMuxProxyUdp443
            prefs[Keys.DNSTT_ADAPTIVE_MOBILE] = updated.dnsttAdaptiveMobile
            prefs[Keys.DNSTT_PRE_SCAN] = updated.dnsttPreScanEnabled
            prefs[Keys.DNSTT_ENC_METHOD] = updated.dnsttEncryptionMethod
            prefs[Keys.DNSTT_COMPRESS_TYPE] = updated.dnsttCompressionType
            prefs[Keys.DNSTT_MAX_RESOLVERS] = updated.dnsttMaxActiveResolvers
            prefs[Keys.DNSTT_CUSTOM_RESOLVERS] = updated.dnsttCustomResolvers
            prefs[Keys.PER_APP_ENABLED] = updated.perAppProxyEnabled
            prefs[Keys.PER_APP_BYPASS] = updated.perAppBypassMode
            prefs[Keys.PER_APP_PACKAGES] = updated.perAppPackages
            prefs[Keys.DARK_THEME] = updated.darkTheme
            cacheDarkTheme(updated.darkTheme)
        }
    }

    suspend fun saveGeneratedSecret(secret: String) {
        context.dataStore.edit { it[Keys.GENERATED_SECRET] = secret }
    }

    suspend fun updateLastSyncTime(timeMs: Long) {
        context.dataStore.edit { it[Keys.LAST_SYNC_MS] = timeMs }
    }
}
