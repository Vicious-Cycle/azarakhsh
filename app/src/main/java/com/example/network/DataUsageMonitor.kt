package com.example.network

import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import android.provider.Settings
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

data class DomainUsageItem(
    val host: String,
    val downBytes: Long,
    val upBytes: Long,
    val downBps: Long,
    val upBps: Long,
    val active: Long,
    val conns: Long
) {
    val totalBytes: Long get() = downBytes + upBytes
    val totalBps: Long get() = downBps + upBps
}

data class WgUsageSnapshot(
    val running: Boolean = false,
    val mode: String = "",
    val uptimeSec: Long = 0L,
    val rxWire: Long = 0L,
    val txWire: Long = 0L,
    val rxPay: Long = 0L,
    val txPay: Long = 0L,
    val junkWire: Long = 0L,
    val obfsOverheadBytes: Long = 0L,
    val obfsOverheadPct: Double = 0.0,
    val downBps: Long = 0L,
    val upBps: Long = 0L,
    val activeConns: Long = 0L,
    val domains: List<DomainUsageItem> = emptyList()
) {
    val totalWireBytes: Long get() = rxWire + txWire + junkWire
    val totalPayBytes: Long get() = rxPay + txPay
}

data class AppUsageItem(
    val packageName: String,
    val appName: String,
    val rxBytes: Long,
    val txBytes: Long,
    val isBypassed: Boolean
) {
    val totalBytes: Long get() = rxBytes + txBytes
}

object DataUsageMonitor {
    private const val PREFS_NAME = "azarakhsh_daily_usage_v1"
    private const val KEY_DAY = "day"
    private const val KEY_TODAY_TOTAL = "today_total_bytes"
    private const val KEY_TODAY_OBFS = "today_obfs_bytes"

    private fun todayKey(): String =
        SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())

    /**
     * Fetches exact byte counters, obfuscation overhead, live speed, and per-domain breakdown
     * from the local Go core control API (127.0.0.1:10813/wg-usage). Pure loopback: 0 bytes of internet.
     */
    fun fetchWgUsage(apiPort: Int = 10813): WgUsageSnapshot? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL("http://127.0.0.1:$apiPort/wg-usage").openConnection() as HttpURLConnection).apply {
                connectTimeout = 350
                readTimeout = 450
                requestMethod = "GET"
            }
            if (conn.responseCode != 200) return null
            val raw = conn.inputStream.bufferedReader().use { it.readText() }
            val json = JSONObject(raw)
            val domArr = json.optJSONArray("domains")
            val domains = ArrayList<DomainUsageItem>(domArr?.length() ?: 0)
            if (domArr != null) {
                for (i in 0 until domArr.length()) {
                    val o = domArr.optJSONObject(i) ?: continue
                    val host = o.optString("host").trim()
                    if (host.isEmpty()) continue
                    domains.add(
                        DomainUsageItem(
                            host = host,
                            downBytes = o.optLong("down_bytes", 0L),
                            upBytes = o.optLong("up_bytes", 0L),
                            downBps = o.optLong("down_bps", 0L),
                            upBps = o.optLong("up_bps", 0L),
                            active = o.optLong("active", 0L),
                            conns = o.optLong("conns", 0L)
                        )
                    )
                }
            }
            WgUsageSnapshot(
                running = json.optBoolean("running", false),
                mode = json.optString("mode", ""),
                uptimeSec = json.optLong("uptime_sec", 0L),
                rxWire = json.optLong("rx_wire", 0L),
                txWire = json.optLong("tx_wire", 0L),
                rxPay = json.optLong("rx_pay", 0L),
                txPay = json.optLong("tx_pay", 0L),
                junkWire = json.optLong("junk_wire", 0L),
                obfsOverheadBytes = json.optLong("obfs_overhead_bytes", 0L),
                obfsOverheadPct = json.optDouble("obfs_overhead_pct", 0.0),
                downBps = json.optLong("down_bps", 0L),
                upBps = json.optLong("up_bps", 0L),
                activeConns = json.optLong("active_conns", 0L),
                domains = domains
            )
        } catch (_: Exception) {
            null
        } finally {
            runCatching { conn?.disconnect() }
        }
    }

    /** Adds positive byte deltas into today's persistent counter so reconnects never reset today's total. */
    fun addTodayDelta(context: Context, totalDeltaBytes: Long, obfsDeltaBytes: Long): Pair<Long, Long> {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val today = todayKey()
        val savedDay = prefs.getString(KEY_DAY, "")
        var curTotal = if (savedDay == today) prefs.getLong(KEY_TODAY_TOTAL, 0L) else 0L
        var curObfs = if (savedDay == today) prefs.getLong(KEY_TODAY_OBFS, 0L) else 0L
        if (totalDeltaBytes > 0L) curTotal += totalDeltaBytes
        if (obfsDeltaBytes > 0L) curObfs += obfsDeltaBytes
        prefs.edit()
            .putString(KEY_DAY, today)
            .putLong(KEY_TODAY_TOTAL, curTotal)
            .putLong(KEY_TODAY_OBFS, curObfs)
            .apply()
        return curTotal to curObfs
    }

    fun readTodayTotals(context: Context): Pair<Long, Long> {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val today = todayKey()
        if (prefs.getString(KEY_DAY, "") != today) return 0L to 0L
        return prefs.getLong(KEY_TODAY_TOTAL, 0L) to prefs.getLong(KEY_TODAY_OBFS, 0L)
    }

    fun hasUsageStatsPermission(context: Context): Boolean {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager ?: return false
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    fun openUsageAccessSettings(context: Context) {
        runCatching {
            val intent = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
        }
    }

    /**
     * Reads exact kernel-level per-app data usage since 00:00 today via NetworkStatsManager.
     * Combines mobile + Wi-Fi buckets and maps UIDs to installed app names.
     */
    @Suppress("DEPRECATION")
    fun queryTodayAppUsage(
        context: Context,
        bypassedPackages: Set<String>,
        limit: Int = 15
    ): List<AppUsageItem> {
        if (!hasUsageStatsPermission(context)) return emptyList()
        val nsm = context.getSystemService(Context.NETWORK_STATS_SERVICE) as? NetworkStatsManager ?: return emptyList()
        val cal = Calendar.getInstance().apply {
            set(Calendar.HOUR_OF_DAY, 0)
            set(Calendar.MINUTE, 0)
            set(Calendar.SECOND, 0)
            set(Calendar.MILLISECOND, 0)
        }
        val startMs = cal.timeInMillis
        val endMs = System.currentTimeMillis()

        val uidRx = HashMap<Int, Long>()
        val uidTx = HashMap<Int, Long>()

        fun collect(networkType: Int) {
            var stats: NetworkStats? = null
            try {
                stats = nsm.querySummary(networkType, null, startMs, endMs)
                val bucket = NetworkStats.Bucket()
                while (stats.hasNextBucket()) {
                    if (!stats.getNextBucket(bucket)) break
                    val uid = bucket.uid
                    if (uid < 10000) continue
                    uidRx[uid] = (uidRx[uid] ?: 0L) + bucket.rxBytes
                    uidTx[uid] = (uidTx[uid] ?: 0L) + bucket.txBytes
                }
            } catch (_: Exception) {
                // Some devices restrict null subscriberId on mobile; Wi-Fi or partial stats still succeed.
            } finally {
                runCatching { stats?.close() }
            }
        }

        collect(ConnectivityManager.TYPE_MOBILE)
        collect(ConnectivityManager.TYPE_WIFI)

        if (uidRx.isEmpty() && uidTx.isEmpty()) return emptyList()

        val pm = context.packageManager
        val allUids = (uidRx.keys + uidTx.keys)
        val items = ArrayList<AppUsageItem>(allUids.size)
        for (uid in allUids) {
            val rx = uidRx[uid] ?: 0L
            val tx = uidTx[uid] ?: 0L
            if (rx + tx < 4096L) continue
            val pkgs = runCatching { pm.getPackagesForUid(uid) }.getOrNull()
            val pkg = pkgs?.firstOrNull() ?: continue
            val label = runCatching {
                val ai = pm.getApplicationInfo(pkg, 0)
                pm.getApplicationLabel(ai)?.toString()
            }.getOrNull()?.takeIf { it.isNotBlank() } ?: pkg
            items.add(
                AppUsageItem(
                    packageName = pkg,
                    appName = label,
                    rxBytes = rx,
                    txBytes = tx,
                    isBypassed = pkg in bypassedPackages
                )
            )
        }
        items.sortByDescending { it.totalBytes }
        return if (items.size > limit) items.take(limit) else items
    }
}
