package com.example

import com.example.network.GoTunProcessManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class GoTunProcessManagerTest {

    @Test
    fun buildCommandIncludesTunModeSocketProxyAndEmptyApi() {
        val cmd = GoTunProcessManager.buildCommand(
            binPath = "/data/app/lib/arm64/libazarakhsh.so",
            sockPath = "/data/user/0/com.example/files/azarakhsh_tun.sock",
            socksPort = 10808,
            mtu = 1500
        )

        assertEquals("/data/app/lib/arm64/libazarakhsh.so", cmd[0])
        assertTrue(cmd.containsAll(listOf("-mode", "tun")))
        assertTrue(cmd.containsAll(listOf("-tun-sock", "/data/user/0/com.example/files/azarakhsh_tun.sock")))
        assertTrue(cmd.containsAll(listOf("-tun-mtu", "1500")))
        assertTrue(cmd.containsAll(listOf("-tun-proxy", "socks5://127.0.0.1:10808")))
        assertTrue(cmd.containsAll(listOf("-api", "127.0.0.1:10813")))
    }

    @Test
    fun buildCommandIncludesGasConfigWhenProvided() {
        val cmd = GoTunProcessManager.buildCommand(
            binPath = "/data/app/lib/arm64/libazarakhsh.so",
            sockPath = "/data/user/0/com.example/files/azarakhsh_tun.sock",
            socksPort = 10808,
            mtu = 1500,
            gasConfigPath = "/data/user/0/com.example/files/azarakhsh/gas_config.json"
        )

        assertTrue(cmd.containsAll(listOf("-gas-config", "/data/user/0/com.example/files/azarakhsh/gas_config.json")))
    }
}
