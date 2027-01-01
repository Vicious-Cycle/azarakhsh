package com.example.network

import com.example.core.logging.LogCategory
import com.example.core.logging.TunnelLogger
import com.example.core.logging.TunnelStats
import com.example.core.mitm.MitmCa
import com.example.core.net.DirectRoute
import com.example.core.net.GeoRoute
import com.example.core.net.TlsSni
import com.example.data.local.ServerEndpointEntity
import com.example.data.model.BypassSettings
import com.example.data.model.EndpointType
import com.example.data.model.TunnelProtocol
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.IOException
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.io.SequenceInputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random

class LocalSocks5Server(
    private val engine: ParallelTunnelEngine,
    private val mitmCa: MitmCa? = null
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null

    @Volatile
    private var currentSettings: BypassSettings = BypassSettings()

    @Volatile
    var isRunning: Boolean = false
        private set

    val boundPort: Int
        get() = serverSocket?.localPort ?: -1

    @Volatile
    private var caInstalledCache = false

    @Volatile
    private var caCheckedAt = 0L

    private val cfConsecutiveFailures = AtomicInteger(0)
    private val cfRotationAttempts = AtomicInteger(0)

    @Volatile
    private var cfCooldownUntilMs = 0L

    private fun isIpLiteral(h: String): Boolean =
        h.isEmpty() || h.contains(':') || h.all { it.isDigit() || it == '.' }

    /** Telegram Web / t.me pages are ordinary HTTPS sites for the in-app browser (NOT MTProto DC traffic). */
    private fun isTelegramWebDomain(h: String): Boolean {
        val l = h.trim().lowercase()
        return l == "telegram.org" || l.endsWith(".telegram.org") || l == "t.me" || l.endsWith(".t.me") ||
            l == "telegram.me" || l.endsWith(".telegram.me") || l == "telesco.pe" || l.endsWith(".telesco.pe") ||
            l.endsWith(".telegram-cdn.org")
    }

    /**
     * MITM is only ever safe for DOMAIN-name targets: the in-app browser's OkHttp client trusts our local CA
     * and always connects by name. Everything that reaches us as a bare IP (Telegram MTProto DCs, system DoH to
     * 8.8.8.8 / 172.64.x.x, games ...) does not trust the CA and is not even TLS, so it must never be pushed
     * into the MITM ("first record does not look like a TLS handshake" / "unknown certificate").
     * Telegram Web hosts (web.telegram.org, venus.web.telegram.org, t.me ...) used to be excluded here, which sent the
     * browser's own requests down the direct (blocked) path: that is why Telegram Web never finished the login.
     */
    private fun isDnsServerIp(host: String): Boolean {
        val clean = host.trim()
        return clean == "8.8.8.8" || clean == "8.8.4.4" ||
            clean == "1.1.1.1" || clean == "1.0.0.1" ||
            clean == "9.9.9.9" || clean == "149.112.112.112"
    }

    private fun isBrowserMitmEligible(host: String): Boolean {
        val clean = host.trim()
        if (isDnsServerIp(clean) || MtProtoHttpBridge.isTelegramTarget(clean, 443)) return false
        if (!isIpLiteral(clean)) return true
        // Android VPN TUN (hev-socks5-tunnel) delivers external browser/app HTTPS connections as IP literals;
        // Go GAS SOCKS peeks the TLS ClientHello SNI, so IP literals are eligible whenever the user CA is installed.
        return MitmCa.isInAppBrowserActive || isUserCaInstalledNow()
    }

    private fun isUserCaInstalledNow(): Boolean {
        val ca = mitmCa ?: return false
        if (caInstalledCache) return true
        val now = System.currentTimeMillis()
        if (now - caCheckedAt < 5_000L) return false
        caCheckedAt = now
        caInstalledCache = runCatching { ca.isCaInstalled() }.getOrDefault(false)
        return caInstalledCache
    }

    private fun isMitmCaInstalledNow(targetHost: String? = null): Boolean {
        if (targetHost != null && !isBrowserMitmEligible(targetHost)) return false
        if (MitmCa.isInAppBrowserActive && targetHost != null) return true
        return isUserCaInstalledNow()
    }

    private fun recordCfSuccess() {
        cfConsecutiveFailures.set(0)
        cfRotationAttempts.set(0)
        cfCooldownUntilMs = 0L
    }

    private fun recordCfFailure(settings: BypassSettings, isStallOrNoAck: Boolean = false) {
        val fails = cfConsecutiveFailures.incrementAndGet()
        if (fails >= 8) {
            cfConsecutiveFailures.set(0)
            val rotations = cfRotationAttempts.incrementAndGet()
            if (settings.cleanIpBinding && settings.activeCleanCfIp.isNotBlank()) {
                val forcePort = isStallOrNoAck && (rotations % 2 == 1)
                engine.rotateCfCleanIp(settings.activeCleanCfIp, forcePortRotate = forcePort)
            }
            if (rotations >= 8) {
                cfCooldownUntilMs = System.currentTimeMillis() + 90_000L
                cfRotationAttempts.set(0)
            }
        }
    }

    fun start(settings: BypassSettings) {
        currentSettings = settings
        if (isRunning && serverSocket?.localPort == settings.localSocksPort && settings.localSocksPort != 0) return
        stop()

        acceptJob = scope.launch {
            try {
                val ss = ServerSocket()
                ss.reuseAddress = true
                ss.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), settings.localSocksPort))
                serverSocket = ss
                isRunning = true

                while (isActive && !ss.isClosed) {
                    val client = ss.accept()
                    launch { handleSocksClient(client) }
                }
            } catch (_: Exception) {
                // Stopped or port closed
            } finally {
                isRunning = false
            }
        }
    }

    fun updateSettings(settings: BypassSettings) {
        currentSettings = settings
    }

    fun stop() {
        isRunning = false
        acceptJob?.cancel()
        acceptJob = null
        runCatching { serverSocket?.close() }
        serverSocket = null
    }

    private suspend fun handleSocksClient(client: Socket) {
        engine.incrementStreams()
        try {
            client.soTimeout = 30_000
            client.tcpNoDelay = true
            val input = BufferedInputStream(client.getInputStream())
            val output = client.getOutputStream()

            // 1. Detect SOCKS5 (0x05) or HTTP CONNECT (for Psiphon Android / Upstream Proxy)
            val ver = input.read()
            var isHttpConnect = false
            val targetHost: String
            val targetPort: Int

            if (ver == 0x05) {
                val nMethods = input.read()
                if (nMethods <= 0) {
                    client.close()
                    return
                }
                val methods = ByteArray(nMethods)
                readFully(input, methods)
                // Reply: SOCKS5, NO AUTH (0x00)
                output.write(byteArrayOf(0x05, 0x00))
                output.flush()

                // 2. SOCKS5 Request
                val reqHeader = ByteArray(4)
                readFully(input, reqHeader)
                val cmd = reqHeader[1].toInt() and 0xFF
                val atyp = reqHeader[3].toInt() and 0xFF

                targetHost = when (atyp) {
                    0x01 -> { // IPv4
                        val addr = ByteArray(4)
                        readFully(input, addr)
                        InetAddress.getByAddress(addr).hostAddress ?: "0.0.0.0"
                    }
                    0x03 -> { // Domain
                        val len = input.read()
                        if (len <= 0) {
                            sendSocksReply(output, 0x01)
                            client.close()
                            return
                        }
                        val domainBytes = ByteArray(len)
                        readFully(input, domainBytes)
                        String(domainBytes, Charsets.UTF_8)
                    }
                    0x04 -> { // IPv6
                        val addr = ByteArray(16)
                        readFully(input, addr)
                        InetAddress.getByAddress(addr).hostAddress ?: "::1"
                    }
                    else -> {
                        sendSocksReply(output, 0x08)
                        client.close()
                        return
                    }
                }

                val portBytes = ByteArray(2)
                readFully(input, portBytes)
                targetPort = ByteBuffer.wrap(portBytes).short.toInt() and 0xFFFF

                if (cmd == 0x03) {
                    handleUdpAssociate(client, input, output)
                    return
                }

                if (cmd != 0x01) { // Only CONNECT (0x01) and UDP ASSOCIATE (0x03) supported
                    sendSocksReply(output, 0x07)
                    client.close()
                    return
                }
            } else if (ver == 'C'.code) {
                isHttpConnect = true
                val firstLine = "C" + readAsciiLine(input)
                val parts = firstLine.trim().split(' ')
                if (parts.size < 2 || !parts[0].equals("CONNECT", ignoreCase = true)) {
                    sendProxyReply(output, 0x01, true)
                    client.close()
                    return
                }
                while (true) {
                    val hdr = readAsciiLine(input)
                    if (hdr.isEmpty()) break
                }
                val authority = parts[1].trim()
                if (authority.startsWith("[")) {
                    val endBracket = authority.indexOf(']')
                    if (endBracket <= 1) {
                        sendProxyReply(output, 0x01, true)
                        client.close()
                        return
                    }
                    targetHost = authority.substring(1, endBracket)
                    val portStr = authority.substring(endBracket + 1).removePrefix(":")
                    targetPort = portStr.toIntOrNull()?.takeIf { it in 1..65535 } ?: 443
                } else {
                    val colon = authority.lastIndexOf(':')
                    if (colon > 0) {
                        targetHost = authority.substring(0, colon)
                        targetPort = authority.substring(colon + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: 443
                    } else {
                        targetHost = authority
                        targetPort = 443
                    }
                }
            } else {
                client.close()
                return
            }

            if (targetHost.startsWith("10.10.34.")) {
                TunnelStats.inc("drop.filtered")
                sendProxyReply(output, 0x02, isHttpConnect)
                client.close()
                return
            }

            val settings = currentSettings
            val wsNodes = engine.selectOrderedCandidates(EndpointType.CF_WORKER_WS)
                .filter { it.endpointType == EndpointType.CF_WORKER_WS }
            val gasNodes = engine.selectOrderedCandidates(EndpointType.GAS_SCRIPT)
                .filter { it.endpointType == EndpointType.GAS_SCRIPT }
            val dnsttNodes = engine.selectOrderedCandidates(EndpointType.DNSTT)
                .filter { it.endpointType == EndpointType.DNSTT }

            val dnsttWanted = settings.protocol == TunnelProtocol.DNSTT_TUNNEL ||
                (dnsttNodes.isNotEmpty() && wsNodes.isEmpty() && gasNodes.isEmpty())
            val useDnstt = dnsttWanted && DnsttProcessManager.isRunning()
            // Tunnel is meant to be up but its process is down/restarting: fail closed instead of leaking direct.
            val dnsttDown = dnsttWanted && !useDnstt && DnsttProcessManager.isSupervised()

            val tgxConfigured = settings.tgHybridEnabled &&
                TgxBridge.resolveWorker(settings, engine) != null
            // Telegram Web hosts reached by NAME while the in-app browser is open are browser HTTPS traffic (GAS/MITM),
            // not MTProto: keep them away from the TGX / MTProto-bridge branches.
            val browserWebTarget = MitmCa.isInAppBrowserActive && !isIpLiteral(targetHost) && isTelegramWebDomain(targetHost)
            val isTg = !browserWebTarget && TgxBridge.isTelegramHost(targetHost)
            // Routing priority:
            // 1) If only Cloudflare Worker is active (no GAS), send all traffic directly over CF WebSocket.
            // 2) If GAS + CF Worker (TGX) are active with tgHybridEnabled, use TGX (Durable Object) for Telegram first.
            // 3) If only GAS is active (or tgHybridEnabled is off), use pure GAS MTProto-over-HTTP bridge for Telegram.
            val cfOnlyMode = wsNodes.isNotEmpty() && gasNodes.isEmpty()
            val useTgx = !cfOnlyMode && tgxConfigured && targetPort != 25 &&
                (isTg || (settings.tgHybridAllTraffic && TgxBridge.shouldTunnelGeneric(targetHost, targetPort) && !DirectRoute.shouldGoDirect(null, targetHost)))
            val bridgeCandidate = !browserWebTarget && gasNodes.isNotEmpty() &&
                MtProtoHttpBridge.isTelegramTarget(targetHost, targetPort)
            val useMtProtoBridge = !useTgx && bridgeCandidate

            val allWorkersBenched = wsNodes.isNotEmpty() && wsNodes.all { engine.isWorkerCooling(it.url) } &&
                gasNodes.isNotEmpty() && (targetPort == 80 || (targetPort == 443 && isMitmCaInstalledNow(targetHost)))

            val useWebSocket = wsNodes.isNotEmpty() && !allWorkersBenched &&
                (cfOnlyMode || !settings.tgHybridEnabled) &&
                (settings.protocol == TunnelProtocol.CF_WEBSOCKET ||
                    settings.protocol == TunnelProtocol.HYBRID_SMART ||
                    settings.protocol == TunnelProtocol.SOCKS5_LOCAL)

            val cfInCooldown = System.currentTimeMillis() < cfCooldownUntilMs

            // Drop poisoned/sinkhole filtering IPs immediately without wasting sockets
            if (targetHost == "10.10.34.34" || targetHost == "10.10.34.35" || targetHost == "10.10.34.36") {
                sendProxyReply(output, 0x02, isHttpConnect) // connection not allowed by ruleset
                return
            }

            when {
                settings.protocol == TunnelProtocol.PLAIN_DNS_ONLY -> {
                    sendProxyReply(output, 0x00, isHttpConnect)
                    relayViaProtectedDirectSocket(targetHost, targetPort, settings, input, output, client)
                }
                DirectRoute.shouldGoDirect(null, targetHost) -> {
                    sendProxyReply(output, 0x00, isHttpConnect)
                    relayViaProtectedDirectSocket(targetHost, targetPort, settings.copy(tlsFragmentation = false), input, output, client)
                }
                useMtProtoBridge && GoTunProcessManager.isGasSocksActive() -> {
                    relayViaUpstreamSocks5("127.0.0.1", GoTunProcessManager.GAS_SOCKS_PORT, targetHost, targetPort, input, output, client, isHttpConnect)
                }
                useMtProtoBridge -> {
                    sendProxyReply(output, 0x00, isHttpConnect)
                    relayViaMtProtoBridge(targetHost, targetPort, settings, input, output, client, tgxFallback = tgxConfigured)
                }
                useTgx -> {
                    sendProxyReply(output, 0x00, isHttpConnect)
                    relayViaTgx(targetHost, targetPort, settings, input, output, client)
                }
                dnsttDown -> {
                    TunnelStats.inc("dnstt.failClosed")
                    sendProxyReply(output, 0x05, isHttpConnect)
                }
                useDnstt -> {
                    relayViaUpstreamSocks5("127.0.0.1", DnsttProcessManager.SOCKS_PORT, targetHost, targetPort, input, output, client, isHttpConnect)
                }
                useWebSocket && !cfInCooldown -> {
                    val wsOk = relayViaWorkerWebSocket(wsNodes.first(), targetHost, targetPort, settings, input, output, client, isHttpConnect)
                    if (!wsOk) {
                        fallbackAfterWsFailure(targetHost, targetPort, settings, gasNodes, dnsttNodes, input, output, client, isHttpConnect)
                    }
                }
                targetPort == 443 && (tgxConfigured || (gasNodes.isNotEmpty() && GoTunProcessManager.isGasSocksActive())) -> {
                    handleHttpsPort443(
                        targetHost = targetHost,
                        targetPort = targetPort,
                        settings = settings,
                        gasNodes = gasNodes,
                        tgxConfigured = tgxConfigured,
                        input = input,
                        output = output,
                        client = client,
                        isHttpConnect = isHttpConnect
                    )
                }
                targetPort == 80 && gasNodes.isNotEmpty() && GoTunProcessManager.isGasSocksActive() -> {
                    relayViaUpstreamSocks5("127.0.0.1", GoTunProcessManager.GAS_SOCKS_PORT, targetHost, targetPort, input, output, client, isHttpConnect)
                }
                dnsttNodes.isNotEmpty() && DnsttProcessManager.isRunning() -> {
                    relayViaUpstreamSocks5("127.0.0.1", DnsttProcessManager.SOCKS_PORT, targetHost, targetPort, input, output, client, isHttpConnect)
                }
                else -> {
                    sendProxyReply(output, 0x00, isHttpConnect)
                    relayViaProtectedDirectSocket(targetHost, targetPort, settings, input, output, client)
                }
            }
        } catch (_: Exception) {
            // Stream ended
        } finally {
            runCatching { client.close() }
            engine.decrementStreams()
        }
    }

    private suspend fun relayViaMtProtoBridge(
        targetHost: String,
        targetPort: Int,
        settings: BypassSettings,
        input: InputStream,
        output: OutputStream,
        client: Socket,
        tgxFallback: Boolean = false
    ) {
        val initBuf = ByteArray(1024)
        var total = 0
        val prevTimeout = runCatching { client.soTimeout }.getOrDefault(0)
        runCatching { client.soTimeout = 4_000 }
        try {
            while (total < 64) {
                val n = try {
                    input.read(initBuf, total, initBuf.size - total)
                } catch (_: Exception) {
                    -1
                }
                if (n <= 0) break
                total += n
            }
        } finally {
            runCatching { client.soTimeout = prevTimeout }
        }
        val initialBytes = initBuf.copyOf(total)
        val handled = if (initialBytes.size >= 64) {
            runCatching { client.soTimeout = 0 }
            MtProtoHttpBridge.bridgeObfuscatedStream(
                engine = engine,
                targetHost = targetHost,
                targetPort = targetPort,
                initialBytes = initialBytes,
                clientIn = input,
                clientOut = output
            )
        } else false
        if (!handled && initialBytes.isNotEmpty()) {
            val replayIn = SequenceInputStream(ByteArrayInputStream(initialBytes), input)
            if (tgxFallback) {
                relayViaTgx(targetHost, targetPort, settings, replayIn, output, client)
            } else {
                relayViaProtectedDirectSocket(targetHost, targetPort, settings, replayIn, output, client)
            }
        }
    }

    /**
     * Handles RFC 1928 UDP ASSOCIATE (0x03), primarily for DNS (port 53) queries
     * routed through `tun2socks`, resolving them via [ParallelTunnelEngine.resolveDohPacket].
     */
    private suspend fun handleUdpAssociate(
        tcpControl: Socket,
        tcpIn: InputStream,
        tcpOut: OutputStream
    ) {
        val udpSocket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        try {
            val localPort = udpSocket.localPort
            val reply = byteArrayOf(
                0x05, 0x00, 0x00, 0x01,
                127, 0, 0, 1,
                ((localPort ushr 8) and 0xFF).toByte(),
                (localPort and 0xFF).toByte()
            )
            tcpOut.write(reply)
            tcpOut.flush()
            tcpControl.soTimeout = 0

            val udpJob = scope.launch {
                val buf = ByteArray(4096)
                while (isActive && !udpSocket.isClosed) {
                    val pkt = DatagramPacket(buf, buf.size)
                    runCatching { udpSocket.receive(pkt) }.onFailure { break }
                    val data = pkt.data.copyOf(pkt.length)
                    val clientAddr: SocketAddress = pkt.socketAddress
                    launch {
                        val parsed = parseSocks5UdpPacket(data) ?: return@launch
                        if (parsed.frag != 0) return@launch
                        if (parsed.dstPort == 53) {
                            val dnsAnswer = (if (GoTunProcessManager.isRunning()) GoRouterClient().resolveDoh(parsed.payload) else null)
                                ?: engine.resolveDohPacket(parsed.payload)
                                ?: return@launch
                            val wrapped = buildSocks5UdpPacket(parsed.rawHeader, dnsAnswer)
                            runCatching {
                                synchronized(udpSocket) {
                                    udpSocket.send(DatagramPacket(wrapped, wrapped.size, clientAddr))
                                }
                            }
                        } else {
                            // Fail fast on non-DNS UDP (e.g., QUIC/443, STUN) so tun2socks tears down
                            // the association immediately and apps fall back to TCP without waiting.
                            TunnelStats.inc("udp.rejected")
                            runCatching { udpSocket.close() }
                            runCatching { tcpControl.close() }
                        }
                    }
                }
            }

            // RFC 1928: association terminates when the TCP control connection closes.
            val discard = ByteArray(64)
            while (runCatching { tcpIn.read(discard) }.getOrDefault(-1) >= 0) {
                // keep waiting until EOF
            }
            udpJob.cancel()
        } finally {
            runCatching { udpSocket.close() }
        }
    }

    private suspend fun fallbackAfterWsFailure(
        targetHost: String,
        targetPort: Int,
        settings: BypassSettings,
        gasNodes: List<ServerEndpointEntity>,
        dnsttNodes: List<ServerEndpointEntity>,
        input: InputStream,
        output: OutputStream,
        client: Socket,
        isHttpConnect: Boolean = false
    ) {
        when {
            (targetPort == 80 || (targetPort == 443 && isMitmCaInstalledNow(targetHost))) && gasNodes.isNotEmpty() && GoTunProcessManager.isGasSocksActive() -> {
                relayViaUpstreamSocks5("127.0.0.1", GoTunProcessManager.GAS_SOCKS_PORT, targetHost, targetPort, input, output, client, isHttpConnect)
            }
            dnsttNodes.isNotEmpty() && DnsttProcessManager.isRunning() -> {
                relayViaUpstreamSocks5("127.0.0.1", DnsttProcessManager.SOCKS_PORT, targetHost, targetPort, input, output, client, isHttpConnect)
            }
            else -> {
                sendProxyReply(output, 0x05, isHttpConnect)
            }
        }
    }

    private suspend fun relayViaWorkerWebSocket(
        workerNode: ServerEndpointEntity,
        targetHost: String,
        targetPort: Int,
        settings: BypassSettings,
        clientIn: InputStream,
        clientOut: OutputStream,
        clientSocket: Socket,
        isHttpConnect: Boolean = false
    ): Boolean {
        val connectedSignal = CompletableDeferred<Boolean>()
        val incomingFromWs = Channel<ByteArray>(capacity = 64)

        val ws = engine.openWorkerWebSocket(workerNode, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                val ctrl = JSONObject().apply {
                    put("type", "CONNECT")
                    put("host", targetHost)
                    put("port", targetPort)
                }.toString()
                webSocket.send(ctrl)
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                val obj = runCatching { JSONObject(text) }.getOrNull() ?: return
                when (obj.optString("type")) {
                    "CONNECTED" -> connectedSignal.complete(true)
                    "ERROR" -> connectedSignal.complete(false)
                }
            }

            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                val arr = bytes.toByteArray()
                engine.recordTraffic(upBytes = 0L, downBytes = arr.size.toLong())
                if (incomingFromWs.trySend(arr).isFailure) {
                    runCatching { runBlocking { incomingFromWs.send(arr) } }
                }
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                incomingFromWs.close()
                connectedSignal.complete(false)
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                incomingFromWs.close()
                connectedSignal.complete(false)
            }
        })

        val ready = withTimeoutOrNull(8_000L) { connectedSignal.await() } ?: false
        if (!ready) {
            runCatching { engine.noteWorkerFailure(workerNode.url, workerNode.name, "socks-connect-fail") }
            recordCfFailure(settings, isStallOrNoAck = true)
            ws.cancel()
            return false
        }

        runCatching { engine.noteWorkerSuccess(workerNode.url) }
        recordCfSuccess()
        sendProxyReply(clientOut, 0x00, isHttpConnect)
        clientSocket.soTimeout = 0

        val writerJob = scope.launch {
            try {
                var consumed = 0L
                var lastAck = 0L
                runCatching { ws.send("{\"type\":\"ACK\",\"n\":0}") }
                for (chunk in incomingFromWs) {
                    clientOut.write(chunk)
                    clientOut.flush()
                    consumed += chunk.size
                    if (consumed - lastAck >= 192 * 1024L) {
                        lastAck = consumed
                        runCatching { ws.send("{\"type\":\"ACK\",\"n\":$consumed}") }
                    }
                }
            } catch (_: Exception) {
                // client closed
            } finally {
                runCatching { clientSocket.close() }
            }
        }

        try {
            val buf = ByteArray(32_768)
            while (true) {
                val read = clientIn.read(buf)
                if (read <= 0) break
                val slice = buf.copyOf(read)
                engine.recordTraffic(upBytes = read.toLong(), downBytes = 0L)
                if (!ws.send(slice.toByteString(0, read))) break
            }
        } catch (_: Exception) {
            // EOF or error
        } finally {
            writerJob.cancel()
            ws.close(1000, "EOF")
        }
        return true
    }

    private fun peekTlsClientHello(clientIn: InputStream, clientSocket: Socket): ByteArray? {
        val buf = ByteArray(8192)
        var total = 0
        val prevTimeout = runCatching { clientSocket.soTimeout }.getOrDefault(0)
        try {
            runCatching { clientSocket.soTimeout = 4_000 }
            val first = try { clientIn.read(buf, 0, buf.size) } catch (_: Exception) { -1 }
            if (first <= 0) return null
            total = first
            // If it's a TLS Handshake record split across TCP segments (e.g. Chrome PQ ML-KEM ClientHello ~1.7KB),
            // read the rest of the record so TlsSni.parse always sees the SNI extension.
            if (total >= 5 && buf[0] == 0x16.toByte()) {
                val recLen = ((buf[3].toInt() and 0xFF) shl 8) or (buf[4].toInt() and 0xFF)
                val targetLen = (5 + recLen).coerceAtMost(buf.size)
                runCatching { clientSocket.soTimeout = 1_500 }
                while (total < targetLen) {
                    val more = try { clientIn.read(buf, total, targetLen - total) } catch (_: Exception) { -1 }
                    if (more <= 0) break
                    total += more
                }
            }
            return buf.copyOf(total)
        } finally {
            runCatching { clientSocket.soTimeout = prevTimeout }
        }
    }

    private suspend fun handleHttpsPort443(
        targetHost: String,
        targetPort: Int,
        settings: BypassSettings,
        gasNodes: List<ServerEndpointEntity>,
        tgxConfigured: Boolean,
        input: InputStream,
        output: OutputStream,
        client: Socket,
        isHttpConnect: Boolean
    ) {
        if (isDnsServerIp(targetHost)) {
            sendProxyReply(output, 0x05, isHttpConnect)
            return
        }
        sendProxyReply(output, 0x00, isHttpConnect)

        val firstChunk = peekTlsClientHello(input, client) ?: return
        val sni = TlsSni.parse(firstChunk) ?: targetHost.takeIf { !isIpLiteral(it) }
        val effectiveHost = sni?.takeIf { it.isNotBlank() } ?: targetHost

        // 1) Domestic Iranian sites bypass the tunnel directly (faster + zero quota burn).
        if (DirectRoute.shouldGoDirect(sni, targetHost)) {
            relayViaProtectedDirectSocket(targetHost, targetPort, settings.copy(tlsFragmentation = false), input, output, client, initialChunk = firstChunk)
            return
        }

        // 2) Gemini / Google AI / OpenAI / Claude over TGX raw-TCP (when Worker is configured):
        //    Works in BOTH native Android apps (which ignore User CAs / pin certs) AND Chrome with live SSE streaming
        //    and a US Cloudflare egress IP (no geo-block, no MITM CA errors).
        if (tgxConfigured && !sni.isNullOrEmpty() && GeoRoute.isAiOrGoogleHost(sni) &&
            !TgxBridge.isCloudflareIp(targetHost) && !TgxBridge.isBadHost(sni)
        ) {
            TunnelStats.inc("geo.forced")
            relayViaTgx(sni, targetPort, settings, input, output, client, initialChunk = firstChunk)
            return
        }

        // 3) General HTTPS via Go GAS MITM when user CA is installed (or in-app browser is active).
        val caReady = MitmCa.isInAppBrowserActive || isUserCaInstalledNow()
        if (caReady && gasNodes.isNotEmpty() && GoTunProcessManager.isGasSocksActive() &&
            !MtProtoHttpBridge.isTelegramTarget(targetHost, targetPort)
        ) {
            relayViaUpstreamSocks5(
                proxyHost = "127.0.0.1",
                proxyPort = GoTunProcessManager.GAS_SOCKS_PORT,
                targetHost = effectiveHost,
                targetPort = targetPort,
                clientIn = input,
                clientOut = output,
                clientSocket = client,
                isHttpConnect = isHttpConnect,
                initialChunk = firstChunk,
                replyAlreadySent = true
            )
            return
        }

        // 4) Optional TGX all-traffic fallback when enabled and destination is not Cloudflare.
        if (tgxConfigured && settings.tgHybridAllTraffic &&
            !TgxBridge.isCloudflareIp(targetHost) && !TgxBridge.isBadHost(effectiveHost)
        ) {
            relayViaTgx(effectiveHost, targetPort, settings, input, output, client, initialChunk = firstChunk)
            return
        }

        // 5) Direct protected socket fallback (with TLS fragmentation if enabled).
        relayViaProtectedDirectSocket(targetHost, targetPort, settings, input, output, client, initialChunk = firstChunk)
    }

    private suspend fun relayViaTgx(
        targetHost: String,
        targetPort: Int,
        settings: BypassSettings,
        clientIn: InputStream,
        clientOut: OutputStream,
        clientSocket: Socket,
        initialChunk: ByteArray? = null
    ) {
        val tgxWorker = TgxBridge.resolveWorker(settings, engine)
        if (tgxWorker == null) {
            relayViaProtectedDirectSocket(targetHost, targetPort, settings, clientIn, clientOut, clientSocket, initialChunk)
            return
        }
        val firstBytes = if (initialChunk != null && initialChunk.isNotEmpty()) {
            initialChunk
        } else {
            val buf = ByteArray(32_768)
            val n = clientIn.read(buf)
            if (n <= 0) return
            buf.copyOf(n)
        }

        clientSocket.soTimeout = 0
        val served = TgxBridge.bridgeStream(
            engine = engine,
            targetHost = targetHost,
            targetPort = targetPort,
            initialBytes = firstBytes,
            clientIn = clientIn,
            clientOut = clientOut,
            workerUrl = tgxWorker.first,
            secret = tgxWorker.second,
            generic = !TgxBridge.isTelegramHost(targetHost)
        )
        if (!served) {
            TunnelLogger.w(LogCategory.VPN, "SOCKS5-TGX", "ارتباط TGX ناموفق بود: $targetHost:$targetPort")
        }
    }

    private suspend fun relayViaUpstreamSocks5(
        proxyHost: String,
        proxyPort: Int,
        targetHost: String,
        targetPort: Int,
        clientIn: InputStream,
        clientOut: OutputStream,
        clientSocket: Socket,
        isHttpConnect: Boolean = false,
        initialChunk: ByteArray? = null,
        replyAlreadySent: Boolean = false
    ) {
        val upstream = Socket()
        try {
            BypassOkHttpFactory.socketProtector?.invoke(upstream)
            upstream.soTimeout = 30_000
            upstream.tcpNoDelay = true
            upstream.connect(InetSocketAddress(proxyHost, proxyPort), 5_000)

            val upIn = BufferedInputStream(upstream.getInputStream())
            val upOut = upstream.getOutputStream()

            // SOCKS5 greeting
            upOut.write(byteArrayOf(0x05, 0x01, 0x00))
            upOut.flush()
            val greet = ByteArray(2)
            readFully(upIn, greet)
            if (greet[0] != 0x05.toByte() || greet[1] != 0x00.toByte()) {
                if (!replyAlreadySent) sendProxyReply(clientOut, 0x01, isHttpConnect)
                return
            }

            // SOCKS5 CONNECT
            val hostBytes = targetHost.toByteArray(Charsets.UTF_8)
            val req = ByteArray(4 + 1 + hostBytes.size + 2)
            req[0] = 0x05
            req[1] = 0x01
            req[2] = 0x00
            req[3] = 0x03
            req[4] = hostBytes.size.toByte()
            System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
            req[5 + hostBytes.size] = ((targetPort ushr 8) and 0xFF).toByte()
            req[6 + hostBytes.size] = (targetPort and 0xFF).toByte()
            upOut.write(req)
            upOut.flush()

            val respHead = ByteArray(4)
            readFully(upIn, respHead)
            if (respHead[1] != 0x00.toByte()) {
                if (!replyAlreadySent) sendProxyReply(clientOut, respHead[1].toInt() and 0xFF, isHttpConnect)
                return
            }
            when (respHead[3].toInt() and 0xFF) {
                0x01 -> readFully(upIn, ByteArray(6))
                0x03 -> {
                    val l = upIn.read()
                    if (l > 0) readFully(upIn, ByteArray(l + 2))
                }
                0x04 -> readFully(upIn, ByteArray(18))
            }

            if (!replyAlreadySent) {
                sendProxyReply(clientOut, 0x00, isHttpConnect)
            }
            clientSocket.soTimeout = 0
            upstream.soTimeout = 0
            if (initialChunk != null && initialChunk.isNotEmpty()) {
                upOut.write(initialChunk)
                upOut.flush()
            }
            pipeBidirectional(clientIn, clientOut, upIn, upOut, clientSocket, upstream)
        } catch (_: Exception) {
            if (!replyAlreadySent) runCatching { sendProxyReply(clientOut, 0x05, isHttpConnect) }
        } finally {
            runCatching { upstream.close() }
        }
    }

    private suspend fun relayViaProtectedDirectSocket(
        targetHost: String,
        targetPort: Int,
        settings: BypassSettings,
        clientIn: InputStream,
        clientOut: OutputStream,
        clientSocket: Socket,
        initialChunk: ByteArray? = null
    ) {
        val socket = Socket()
        try {
            BypassOkHttpFactory.socketProtector?.invoke(socket)
            socket.soTimeout = 30_000
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(targetHost, targetPort), 7_000)

            val sockIn = socket.getInputStream()
            val sockOut = socket.getOutputStream()

            var firstWrite = true
            suspend fun writeWithFrag(chunk: ByteArray) {
                if (firstWrite && settings.tlsFragmentation && chunk.size > 32 && targetPort == 443) {
                    firstWrite = false
                    var off = 0
                    while (off < chunk.size) {
                        val part = Random.nextInt(32, 64).coerceAtMost(chunk.size - off)
                        sockOut.write(chunk, off, part)
                        sockOut.flush()
                        off += part
                        if (off < chunk.size) delay(2L)
                    }
                } else {
                    firstWrite = false
                    sockOut.write(chunk)
                    sockOut.flush()
                }
            }

            if (initialChunk != null && initialChunk.isNotEmpty()) {
                writeWithFrag(initialChunk)
                engine.recordTraffic(upBytes = initialChunk.size.toLong(), downBytes = 0L)
            }

            clientSocket.soTimeout = 0
            socket.soTimeout = 0

            val readerJob = scope.launch {
                val buf = ByteArray(32_768)
                try {
                    while (true) {
                        val n = sockIn.read(buf)
                        if (n <= 0) break
                        clientOut.write(buf, 0, n)
                        clientOut.flush()
                        engine.recordTraffic(upBytes = 0L, downBytes = n.toLong())
                    }
                } catch (_: Exception) {
                    // EOF
                } finally {
                    runCatching { clientSocket.close() }
                }
            }

            val upBuf = ByteArray(16_384)
            while (true) {
                val n = clientIn.read(upBuf)
                if (n <= 0) break
                val slice = upBuf.copyOf(n)
                writeWithFrag(slice)
                engine.recordTraffic(upBytes = n.toLong(), downBytes = 0L)
            }
            readerJob.cancel()
        } catch (_: Exception) {
            // Connection failed or closed
        } finally {
            runCatching { socket.close() }
        }
    }

    private suspend fun pipeBidirectional(
        clientIn: InputStream,
        clientOut: OutputStream,
        upIn: InputStream,
        upOut: OutputStream,
        clientSocket: Socket,
        upstreamSocket: Socket
    ) {
        val readerJob = scope.launch {
            val buf = ByteArray(32_768)
            try {
                while (true) {
                    val n = upIn.read(buf)
                    if (n <= 0) break
                    clientOut.write(buf, 0, n)
                    clientOut.flush()
                    engine.recordTraffic(upBytes = 0L, downBytes = n.toLong())
                }
            } catch (_: Exception) {
                // EOF
            } finally {
                runCatching { clientSocket.close() }
            }
        }
        try {
            val buf = ByteArray(32_768)
            while (true) {
                val n = clientIn.read(buf)
                if (n <= 0) break
                upOut.write(buf, 0, n)
                upOut.flush()
                engine.recordTraffic(upBytes = n.toLong(), downBytes = 0L)
            }
        } catch (_: Exception) {
            // EOF
        } finally {
            readerJob.cancel()
            runCatching { upstreamSocket.close() }
        }
    }

    private fun sendProxyReply(output: OutputStream, socksCode: Int, isHttpConnect: Boolean) {
        if (isHttpConnect) {
            val resp = if (socksCode == 0x00) {
                "HTTP/1.1 200 Connection Established\r\n\r\n"
            } else {
                "HTTP/1.1 502 Bad Gateway\r\n\r\n"
            }
            output.write(resp.toByteArray(Charsets.US_ASCII))
            output.flush()
        } else {
            sendSocksReply(output, socksCode)
        }
    }

    private fun readAsciiLine(input: InputStream): String {
        val sb = StringBuilder()
        var count = 0
        while (count < 8192) {
            val b = input.read()
            if (b < 0 || b == '\n'.code) break
            if (b != '\r'.code) sb.append(b.toChar())
            count++
        }
        return sb.toString()
    }

    private fun sendSocksReply(out: OutputStream, rep: Int) {
        // VER=5, REP=rep, RSV=0, ATYP=1(IPv4), BND.ADDR=0.0.0.0, BND.PORT=0
        out.write(byteArrayOf(0x05, rep.toByte(), 0x00, 0x01, 0, 0, 0, 0, 0, 0))
        out.flush()
    }

    private fun readFully(input: InputStream, dst: ByteArray) {
        var offset = 0
        while (offset < dst.size) {
            val n = input.read(dst, offset, dst.size - offset)
            if (n < 0) throw IOException("Unexpected EOF")
            offset += n
        }
    }

    internal data class Socks5UdpPacket(
        val frag: Int,
        val dstHost: String,
        val dstPort: Int,
        val rawHeader: ByteArray,
        val payload: ByteArray
    )

    companion object {
        internal fun parseSocks5UdpPacket(data: ByteArray): Socks5UdpPacket? {
            if (data.size < 10) return null
            val frag = data[2].toInt() and 0xFF
            val atyp = data[3].toInt() and 0xFF
            val (host, headerLen) = when (atyp) {
                0x01 -> {
                    if (data.size < 10) return null
                    val h = InetAddress.getByAddress(data.copyOfRange(4, 8)).hostAddress ?: return null
                    h to 10
                }
                0x03 -> {
                    val dLen = data[4].toInt() and 0xFF
                    if (data.size < 4 + 1 + dLen + 2) return null
                    val h = String(data, 5, dLen, Charsets.UTF_8)
                    h to (4 + 1 + dLen + 2)
                }
                0x04 -> {
                    if (data.size < 22) return null
                    val h = InetAddress.getByAddress(data.copyOfRange(4, 20)).hostAddress ?: return null
                    h to 22
                }
                else -> return null
            }
            val port = ((data[headerLen - 2].toInt() and 0xFF) shl 8) or (data[headerLen - 1].toInt() and 0xFF)
            val rawHeader = data.copyOfRange(0, headerLen)
            val payload = data.copyOfRange(headerLen, data.size)
            return Socks5UdpPacket(frag, host, port, rawHeader, payload)
        }

        internal fun buildSocks5UdpPacket(rawHeader: ByteArray, payload: ByteArray): ByteArray {
            val out = ByteArray(rawHeader.size + payload.size)
            System.arraycopy(rawHeader, 0, out, 0, rawHeader.size)
            System.arraycopy(payload, 0, out, rawHeader.size, payload.size)
            return out
        }
    }
}
