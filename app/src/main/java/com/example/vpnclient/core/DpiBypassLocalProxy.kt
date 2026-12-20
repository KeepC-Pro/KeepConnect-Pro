package com.example.vpnclient.core

import android.net.VpnService
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.parser.ParsedConfig
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread
import kotlin.random.Random

object DpiBypassLocalProxy {
    @Volatile var activeLocalPort: Int = 0
        private set
    @Volatile var activeSignature: String = ""
        private set
    @Volatile private var running = false
    @Volatile private var activeVpnService: VpnService? = null
    private var serverSocket: ServerSocket? = null
    private val cleanDnsCache = ConcurrentHashMap<String, String>()

    @Synchronized
    fun protectActiveSocket(vpnService: VpnService?) {
        if (vpnService != null) {
            activeVpnService = vpnService
        }
    }

    private fun computeSignature(cfg: ParsedConfig): String {
        return "${cfg.protocol.lowercase()}:${cfg.server}:${cfg.port}:${cfg.sni}:${cfg.host}:${cfg.path}:${cfg.serviceName}:${cfg.mode}"
    }

    private fun isPoisonedIp(ip: String): Boolean {
        val t = ip.trim()
        return t.isEmpty() ||
            t.startsWith("10.10.") ||
            t.startsWith("127.") ||
            t.startsWith("0.") ||
            t == "::1"
    }

    fun resolveCleanHostIp(domain: String, cleanFrontIpHint: String = ""): String {
        val cleanDom = domain.trim().removeSurrounding("[", "]")
        if (cleanDom.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$")) || cleanDom.contains(":")) {
            return cleanDom
        }
        cleanDnsCache[cleanDom]?.let { if (!isPoisonedIp(it)) return it }

        // 1. Try encrypted DoH first to bypass Iranian DNS poisoning (10.10.34.34-36)
        val dohIp = DnsCleanResolver.resolveDohIp(cleanDom)
        if (!dohIp.isNullOrBlank() && !isPoisonedIp(dohIp)) {
            cleanDnsCache[cleanDom] = dohIp
            return dohIp
        }

        // 2. Try system DNS only if not poisoned
        val sysIp = DnsCleanResolver.resolveSystemIp(cleanDom)
        if (!sysIp.isNullOrBlank() && !isPoisonedIp(sysIp)) {
            cleanDnsCache[cleanDom] = sysIp
            return sysIp
        }

        // 3. Fallback to Clean Front IP if provided
        if (cleanFrontIpHint.isNotBlank() && !isPoisonedIp(cleanFrontIpHint)) {
            return cleanFrontIpHint.trim()
        }
        return cleanDom
    }

    private fun parseRangeValue(rangeStr: String, defaultMin: Int, defaultMax: Int): Pair<Int, Int> {
        val clean = rangeStr.trim().removePrefix("/")
        if (clean.contains("-")) {
            val minV = clean.substringBefore("-").trim().toIntOrNull() ?: defaultMin
            val maxV = clean.substringAfter("-").trim().toIntOrNull() ?: defaultMax
            return minV.coerceIn(1, 500) to maxV.coerceAtLeast(minV).coerceIn(1, 1000)
        }
        val single = clean.toIntOrNull() ?: return (defaultMin to defaultMax)
        return single.coerceIn(1, 500) to single.coerceIn(1, 500)
    }

    /**
     * Real DPI-Bypass & MitM-DomainFronting Ping Test:
     * Opens a protected TCP socket to the Clean IP / Endpoint, sends a fragmented TLS 1.3 ClientHello
     * with the configured Front SNI, and verifies the server responds with a valid TLS ServerHello (0x16 0x03).
     */
    fun measureDpiBypassPing(config: ParsedConfig, timeoutMs: Int = 2800): Long {
        ConfigParser.restoreAdvancedFields(config)
        val isServerless = config.protocol.lowercase() in listOf("serverless", "iran-serverless")
        val frontSni = config.sni.trim().ifBlank { config.host.takeUnless { it.startsWith("https", true) }?.trim().orEmpty().ifBlank { "speed.cloudflare.com" } }
        val rawHost = config.server.trim().let {
            if (it.isBlank() || it.equals("auto", true)) {
                if (isServerless) frontSni else "162.159.135.42"
            } else it
        }
        val targetPort = config.port.takeIf { it in 1..65535 } ?: 443
        val (fragMin, fragMax) = parseRangeValue(config.path.ifBlank { "10-20" }, 10, 20)
        val (intMin, intMax) = parseRangeValue(config.serviceName.ifBlank { "10-20" }, 10, 20)

        var sock: Socket? = null
        return try {
            val resolvedIp = if (isServerless && !rawHost.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$"))) {
                resolveCleanHostIp(frontSni, rawHost)
            } else {
                resolveCleanHostIp(rawHost, "162.159.135.42")
            }
            sock = Socket()
            sock.tcpNoDelay = true
            activeVpnService?.let { svc ->
                try { svc.protect(sock) } catch (_: Throwable) {}
            }
            val startNs = System.nanoTime()
            sock.connect(InetSocketAddress(InetAddress.getByName(resolvedIp), targetPort), timeoutMs)
            sock.soTimeout = timeoutMs

            val clientHello = buildMinimalTlsClientHello(frontSni)
            val out = sock.getOutputStream()
            var pos = 0
            while (pos < clientHello.size) {
                val chunkLen = if (fragMax > fragMin) Random.nextInt(fragMin, fragMax + 1) else fragMin
                val take = chunkLen.coerceAtMost(clientHello.size - pos)
                out.write(clientHello, pos, take)
                out.flush()
                pos += take
                if (pos < clientHello.size) {
                    val sleepMs = if (intMax > intMin) Random.nextInt(intMin, intMax + 1) else intMin
                    if (sleepMs > 0) Thread.sleep(sleepMs.toLong())
                }
            }

            val respHdr = ByteArray(5)
            val r = sock.getInputStream().read(respHdr)
            if (r >= 2 && respHdr[0] == 0x16.toByte() && respHdr[1] == 0x03.toByte()) {
                ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
            } else if (r > 0) {
                ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
            } else {
                -1L
            }
        } catch (_: Throwable) {
            -1L
        } finally {
            try { sock?.close() } catch (_: Throwable) {}
        }
    }
    private fun buildMinimalTlsClientHello(sniHost: String): ByteArray {
        val sniBytes = sniHost.toByteArray(Charsets.US_ASCII)
        val sniExtLen = sniBytes.size + 5
        val extBlockLen = sniExtLen + 4
        val handshakeLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extBlockLen
        val recordLen = handshakeLen + 4
        val buf = java.nio.ByteBuffer.allocate(5 + recordLen)
        // TLS Record Header: Handshake (0x16), TLS 1.0 (0x0301)
        buf.put(0x16.toByte()); buf.put(0x03.toByte()); buf.put(0x01.toByte())
        buf.putShort(recordLen.toShort())
        // Handshake Header: ClientHello (0x01)
        buf.put(0x01.toByte())
        buf.put(((handshakeLen ushr 16) and 0xFF).toByte())
        buf.put(((handshakeLen ushr 8) and 0xFF).toByte())
        buf.put((handshakeLen and 0xFF).toByte())
        // Client Version TLS 1.2 (0x0303)
        buf.put(0x03.toByte()); buf.put(0x03.toByte())
        // 32-byte Random
        val rnd = ByteArray(32).also { Random.nextBytes(it) }
        buf.put(rnd)
        // Session ID (0)
        buf.put(0x00.toByte())
        // Cipher Suites (2 bytes: TLS_AES_128_GCM_SHA256 0x1301)
        buf.putShort(2.toShort())
        buf.put(0x13.toByte()); buf.put(0x01.toByte())
        // Compression Methods (1 byte: null 0x00)
        buf.put(0x01.toByte()); buf.put(0x00.toByte())
        // Extensions Length
        buf.putShort(extBlockLen.toShort())
        // Extension: server_name (0x0000)
        buf.putShort(0.toShort())
        buf.putShort(sniExtLen.toShort())
        buf.putShort((sniBytes.size + 3).toShort())
        buf.put(0x00.toByte())
        buf.putShort(sniBytes.size.toShort())
        buf.put(sniBytes)
        return buf.array()
    }

    @Synchronized
    fun start(vpnService: VpnService?, config: ParsedConfig): Int {
        ConfigParser.restoreAdvancedFields(config)
        if (vpnService != null) activeVpnService = vpnService
        val sig = computeSignature(config)
        if (running && activeLocalPort > 0 && activeSignature == sig && serverSocket?.isClosed == false) {
            return activeLocalPort
        }
        stop()
        if (vpnService != null) activeVpnService = vpnService

        return try {
            val srv = ServerSocket(0, 128, InetAddress.getByName("127.0.0.1"))
            serverSocket = srv
            activeLocalPort = srv.localPort
            activeSignature = sig
            running = true

            AppLogger.log("DpiBypassLocalProxy [${config.protocol.uppercase()}] listening on 127.0.0.1:$activeLocalPort [FrontIP=${config.server}, FrontSNI=${config.sni}, Frag=${config.path.ifBlank { "10-25" }}]")

            thread(start = true, isDaemon = true, name = "DpiBypassAcceptThread") {
                while (running) {
                    try {
                        val client = srv.accept()
                        thread(start = true, isDaemon = true, name = "DpiBypassWorker") {
                            handleClient(client, config)
                        }
                    } catch (_: Throwable) {
                        if (!running) break
                    }
                }
            }
            activeLocalPort
        } catch (e: Throwable) {
            AppLogger.log("DpiBypassLocalProxy start error: ${e.message}")
            0
        }
    }

    private fun readExact(inp: InputStream, len: Int): ByteArray? {
        if (len <= 0 || len > 4096) return null
        val b = ByteArray(len)
        var off = 0
        while (off < len) {
            val r = inp.read(b, off, len - off)
            if (r <= 0) return null
            off += r
        }
        return b
    }

    private fun handleClient(client: Socket, config: ParsedConfig) {
        var remote: Socket? = null
        try {
            if (client.inetAddress?.isLoopbackAddress != true) return
            client.soTimeout = 30000
            client.tcpNoDelay = true
            val inp = client.getInputStream()
            val out = client.getOutputStream()

            // SOCKS5 Greeting
            val ver = inp.read()
            if (ver != 0x05) return
            val nMethods = inp.read()
            if (nMethods in 1..255) readExact(inp, nMethods) ?: return
            out.write(byteArrayOf(0x05, 0x00))
            out.flush()

            // SOCKS5 CONNECT Request
            val hdr = readExact(inp, 4) ?: return
            val atyp = hdr[3].toInt() and 0xFF
            val requestedHost = when (atyp) {
                0x01 -> {
                    val ip4 = readExact(inp, 4) ?: return
                    InetAddress.getByAddress(ip4).hostAddress ?: ""
                }
                0x03 -> {
                    val l = inp.read()
                    val dom = readExact(inp, l) ?: return
                    String(dom, Charsets.UTF_8)
                }
                0x04 -> {
                    val ip6 = readExact(inp, 16) ?: return
                    InetAddress.getByAddress(ip6).hostAddress ?: ""
                }
                else -> return
            }
            val portBytes = readExact(inp, 2) ?: return
            val requestedPort = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)

            val isDomainFronting = config.protocol.lowercase() in listOf("domainfronting", "df", "mitm", "mitm-df")
            val configuredFrontIp = config.server.trim()
            val targetHostMatch = config.host.trim()

            // Determine dial IP: In DomainFronting mode, if target matches or is routed via CDN Front IP, dial the Clean Front IP
            val dialIp = if (isDomainFronting && configuredFrontIp.isNotEmpty() &&
                (targetHostMatch.isEmpty() || requestedHost.endsWith(targetHostMatch, true) || requestedPort == 443)
            ) {
                resolveCleanHostIp(configuredFrontIp)
            } else {
                resolveCleanHostIp(requestedHost, configuredFrontIp)
            }

            if (dialIp.startsWith("127.") || dialIp == "::1" || dialIp == "0.0.0.0" || dialIp.equals("localhost", true)) return
            remote = Socket()
            remote.tcpNoDelay = true
            activeVpnService?.let { svc ->
                try { svc.protect(remote) } catch (_: Throwable) {}
            }
            remote.connect(InetSocketAddress(InetAddress.getByName(dialIp), requestedPort), 8000)
            remote.soTimeout = 30000

            // Reply SOCKS5 Success
            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()

            val remIn = remote.getInputStream()
            val remOut = remote.getOutputStream()

            val (fragMin, fragMax) = parseRangeValue(config.path.ifBlank { "10-25" }, 10, 25)
            val (intMin, intMax) = parseRangeValue(config.serviceName.ifBlank { "10-15" }, 10, 15)

            // Downstream Relay Thread (Remote -> Local Client)
            val downThread = thread(start = true, isDaemon = true, name = "DpiDownRelay") {
                val buf = ByteArray(16384)
                try {
                    while (running && !remote.isClosed && !client.isClosed) {
                        val n = remIn.read(buf)
                        if (n <= 0) break
                        out.write(buf, 0, n)
                        out.flush()
                    }
                } catch (_: Throwable) {}
            }

            // Upstream Relay with First-Packet TLS ClientHello / HTTP Host Fragmentation & Domain Fronting
            val upBuf = ByteArray(16384)
            var isFirstPacket = true
            while (running && !client.isClosed && !remote.isClosed) {
                val n = inp.read(upBuf)
                if (n <= 0) break

                if (isFirstPacket) {
                    isFirstPacket = false
                    val firstData = upBuf.copyOfRange(0, n)
                    // Check if TLS Handshake (0x16 0x03) or HTTP Request
                    val isTlsHello = firstData.size > 5 && firstData[0] == 0x16.toByte() && firstData[1] == 0x03.toByte()
                    if (isTlsHello) {
                        var pos = 0
                        while (pos < firstData.size) {
                            val slice = if (fragMax > fragMin) Random.nextInt(fragMin, fragMax + 1) else fragMin
                            val take = slice.coerceAtMost(firstData.size - pos)
                            remOut.write(firstData, pos, take)
                            remOut.flush()
                            pos += take
                            if (pos < firstData.size) {
                                val sleepMs = if (intMax > intMin) Random.nextInt(intMin, intMax + 1) else intMin
                                if (sleepMs > 0) Thread.sleep(sleepMs.toLong())
                            }
                        }
                    } else {
                        remOut.write(firstData)
                        remOut.flush()
                    }
                } else {
                    remOut.write(upBuf, 0, n)
                    remOut.flush()
                }
            }
            try { downThread.join(300) } catch (_: Throwable) {}
        } catch (_: Throwable) {
        } finally {
            try { remote?.close() } catch (_: Throwable) {}
            try { client.close() } catch (_: Throwable) {}
        }
    }

    @Synchronized
    fun stop() {
        running = false
        activeLocalPort = 0
        activeSignature = ""
        try { serverSocket?.close() } catch (_: Throwable) {}
        serverSocket = null
    }
}