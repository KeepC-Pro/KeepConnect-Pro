package com.example.vpnclient.utils

import com.example.vpnclient.core.AwgLocalProxy
import com.example.vpnclient.core.CoreBridge
import com.example.vpnclient.parser.ConfigParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket

object PingHelper {

    suspend fun measureRealDelay(
        address: String,
        port: Int,
        rawConfig: String? = null,
        timeoutMs: Int = 3000
    ): Int = withContext(Dispatchers.IO) {
        if (!rawConfig.isNullOrBlank()) {
            val parsed = ConfigParser.parse(rawConfig)
            if (parsed != null) {
                val proto = parsed.protocol.lowercase()
                if (proto == "openvpn" || proto == "ovpn") {
                    val ovpnDelay = com.example.vpnclient.core.OpenVpnEngine.measureOpenVpnPing(parsed, timeoutMs)
                    return@withContext if (ovpnDelay > 0L) ovpnDelay.toInt() else -1
                }
                if (com.example.vpnclient.core.DnsTunnelLocalProxy.isDnsTunnelProtocol(proto)) {
                    val dnsDelay = com.example.vpnclient.core.DnsTunnelLocalProxy.measureDnsTunnelPing(parsed, timeoutMs)
                    return@withContext if (dnsDelay > 0L) dnsDelay.toInt() else -1
                }
                if (proto == "amneziawg" || proto == "awg" || proto == "wireguard" || proto == "wg") {
                    val udpDelay = AwgLocalProxy.measureUdpAwgPing(parsed, timeoutMs)
                    return@withContext if (udpDelay > 0L) udpDelay.toInt() else -1
                }
            }
            val coreDelay = CoreBridge.measurePing(rawConfig, "https://www.gstatic.com/generate_204", timeoutMs)
            return@withContext if (coreDelay > 0L) coreDelay.toInt() else -1
        }

        return@withContext measureTcpHandshake(address, port, timeoutMs)
    }

    fun measureTcpHandshake(host: String, port: Int, timeoutMs: Int = 2500): Int {
        val cleanHost = host.trim().removeSurrounding("[", "]")
        if (cleanHost.isEmpty() || port <= 0) return -1
        return try {
            val start = System.nanoTime()
            Socket().use { socket ->
                socket.tcpNoDelay = true
                socket.connect(InetSocketAddress(cleanHost, port), timeoutMs)
            }
            ((System.nanoTime() - start) / 1_000_000L).coerceAtLeast(1L).toInt()
        } catch (_: Throwable) {
            -1
        }
    }
}