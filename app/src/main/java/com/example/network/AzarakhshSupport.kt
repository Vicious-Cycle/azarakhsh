package com.example.network

import android.content.Context
import com.example.core.logging.LogCategory
import com.example.core.logging.TunnelLogger
import com.example.data.local.ServerEndpointEntity
import com.example.data.model.BypassSettings
import com.example.data.model.EndpointType
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Manages the native Go Azarakhsh core (`libazarakhsh.so` in jniLibs/arm64-v8a) as a child process.
 * Exposes a local SOCKS5 proxy on 127.0.0.1:10812 and a JSON stats API on 127.0.0.1:10813.
 */
object AzarakhshProcessManager {
    const val SOCKS_PORT = 10812
    const val API_PORT = 10813

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var process: Process? = null
    private var logJob: Job? = null
    private var cfgFile: File? = null
    private val running = AtomicBoolean(false)

    fun isRunning(): Boolean = running.get() && process?.isAlive == true

    fun findBinary(context: Context): File? {
        val bin = File(context.applicationInfo.nativeLibraryDir, "libazarakhsh.so")
        return if (bin.exists() && bin.canExecute()) bin else null
    }

    @Synchronized
    fun start(
        context: Context,
        endpoints: List<ServerEndpointEntity>,
        settings: BypassSettings
    ): Boolean {
        stop()
        val bin = findBinary(context)
        if (bin == null) {
            TunnelLogger.w(LogCategory.VPN, "AZARAKHSH", "باینری libazarakhsh.so یافت نشد")
            return false
        }
        val azEndpoints = endpoints.filter {
            it.isParallelActive && (
                it.endpointType == EndpointType.AZARAKHSH ||
                    it.endpointType == EndpointType.GAS_SCRIPT ||
                    it.endpointType == EndpointType.CF_WORKER_WS
                )
        }
        if (azEndpoints.isEmpty()) return false

        val epArray = JSONArray()
        for (ep in azEndpoints) {
            val isGas = ep.endpointType == EndpointType.GAS_SCRIPT
            val cleanIp = when {
                isGas && settings.cleanIpBinding -> settings.activeCleanGoogleIp
                !isGas && settings.cleanIpBinding -> settings.activeCleanCfIp
                else -> ""
            }
            epArray.put(JSONObject().apply {
                put("name", ep.name)
                put("url", ep.url)
                put("secret", ep.secretKey)
                put("clean_ip", cleanIp)
                put("sni", ep.customSniHost)
                put("tls_fragment", settings.tlsFragmentation)
                put("is_gas", isGas)
            })
        }

        val cfgJson = JSONObject().apply {
            put("socks_listen", "127.0.0.1:$SOCKS_PORT")
            put("api_listen", "127.0.0.1:$API_PORT")
            put("max_padding", if (settings.randomPadding) 48 else 0)
            put("endpoints", epArray)
        }

        val dir = File(context.filesDir, "azarakhsh").apply { mkdirs() }
        val file = File(dir, "azarakhsh.json")
        file.writeText(cfgJson.toString(2))
        cfgFile = file

        return runCatching {
            val pb = ProcessBuilder(
                bin.absolutePath, "-mode", "client", "-config", file.absolutePath,
                "-gc-percent", "50", "-mem-limit-mb", "64"
            )
                .redirectErrorStream(true)
            val proc = pb.start()
            process = proc
            running.set(true)
            logJob = scope.launch {
                runCatching {
                    BufferedReader(InputStreamReader(proc.inputStream)).useLines { lines ->
                        lines.forEach { line ->
                            TunnelLogger.d(LogCategory.VPN, "AZARAKHSH", line)
                        }
                    }
                }
                running.set(false)
            }
            waitForSocksReady()
        }.getOrElse {
            TunnelLogger.e(LogCategory.VPN, "AZARAKHSH", "خطا در اجرای هسته آذرخش: ${it.message}")
            stop()
            false
        }
    }

    private fun waitForSocksReady(): Boolean {
        repeat(15) {
            runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", SOCKS_PORT), 200)
                    return true
                }
            }
            Thread.sleep(100)
        }
        return isRunning()
    }

    @Synchronized
    fun stop() {
        running.set(false)
        runCatching { logJob?.cancel() }
        logJob = null
        runCatching { process?.destroy() }
        process = null
    }
}
/**
 * Manages the standalone Go gVisor tun2socks engine (`libazarakhsh.so -mode tun`)
 * for protocols that run through LocalSocks5Server (GAS, CF-WS, TGX, DNSTT, Direct).
 */
object GoTunProcessManager {
    const val GAS_SOCKS_PORT = 10814
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var process: Process? = null
    @Volatile private var gasActive: Boolean = false
    private var logJob: Job? = null
    private val running = AtomicBoolean(false)

    fun isRunning(): Boolean = running.get() && process?.isAlive == true
    fun isGasSocksActive(): Boolean = isRunning() && gasActive

    fun buildCommand(
        binPath: String,
        sockPath: String,
        socksPort: Int,
        mtu: Int = 1500,
        gasConfigPath: String? = null,
        apiAddr: String = "127.0.0.1:10813"
    ): List<String> = buildList {
        add(binPath)
        addAll(listOf("-mode", "gas"))
        addAll(listOf("-api", apiAddr))
        if (!gasConfigPath.isNullOrBlank()) {
            addAll(listOf("-gas-config", gasConfigPath))
        }
    }

    @Synchronized
    fun start(
        context: Context,
        socksPort: Int,
        mtu: Int = 1500,
        gasNodes: List<ServerEndpointEntity> = emptyList(),
        settings: BypassSettings? = null
    ): Boolean {
        stop()
        val bin = AzarakhshProcessManager.findBinary(context)
        if (bin == null) {
            TunnelLogger.e(LogCategory.VPN, "GO-TUN", "باینری libazarakhsh.so یافت نشد")
            return false
        }
        val sockPath = ""

        var gasConfigPath: String? = null
        if (gasNodes.isNotEmpty()) {
            val caDir = File(context.filesDir, "mitm_ca")
            val certFile = File(caDir, "ca_cert.der")
            val privFile = File(caDir, "ca_priv.pk8")
            val nodesArr = JSONArray()
            val discoveredGoogleIp = if (settings?.cleanIpBinding == true && settings.activeCleanGoogleIp.isBlank()) {
                CleanIpScanner.quickDiscoverGoogleIpBlocking().orEmpty()
            } else ""
            for (ep in gasNodes) {
                val cleanIp = if (settings?.cleanIpBinding == true) {
                    ep.customCleanIp.ifBlank { settings.activeCleanGoogleIp }.ifBlank { discoveredGoogleIp }.trim()
                } else ""
                nodesArr.put(JSONObject().apply {
                    put("name", ep.name)
                    put("url", ep.url)
                    put("secret", ep.secretKey)
                    put("clean_ip", cleanIp)
                })
            }
            val cfgJson = JSONObject().apply {
                put("listen", "127.0.0.1:$GAS_SOCKS_PORT")
                put("ca_cert_path", if (certFile.exists()) certFile.absolutePath else "")
                put("ca_key_path", if (privFile.exists()) privFile.absolutePath else "")
                put("tls_fragment", settings?.tlsFragmentation ?: false)
                put("nodes", nodesArr)
            }
            val gasDir = File(context.filesDir, "azarakhsh").apply { mkdirs() }
            val gasFile = File(gasDir, "gas_config.json")
            gasFile.writeText(cfgJson.toString(2))
            gasConfigPath = gasFile.absolutePath
        }

        val cmd = buildCommand(bin.absolutePath, sockPath, socksPort, mtu, gasConfigPath)
        return runCatching {
            val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
            process = proc
            running.set(true)
            gasActive = gasConfigPath != null
            logJob = scope.launch {
                runCatching {
                    BufferedReader(InputStreamReader(proc.inputStream)).useLines { lines ->
                        lines.forEach { line ->
                            TunnelLogger.d(LogCategory.VPN, "GO-TUN", line)
                        }
                    }
                }
                running.set(false)
                gasActive = false
            }
            TunnelLogger.i(LogCategory.VPN, "GO-TUN", "سرویس روتر/GAS Go آماده شد (gas=${gasActive})")
            true
        }.getOrElse {
            TunnelLogger.e(LogCategory.VPN, "GO-TUN", "خطا در اجرای سرویس GAS/روتر Go: ${it.message}")
            stop()
            false
        }
    }

    @Synchronized
    fun stop() {
        running.set(false)
        gasActive = false
        runCatching { logJob?.cancel() }
        logJob = null
        runCatching { process?.destroy() }
        process = null
    }
}
