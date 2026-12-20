package com.example.vpnclient.core

import android.net.VpnService
import android.util.Base64
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.parser.ParsedConfig
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.thread

object AwgLocalProxy {
    data class VerifiedAwgProfile(
        val s1: Int,
        val s2: Int,
        val s3: Int,
        val s4: Int,
        val h1Min: Long,
        val h1Max: Long,
        val h2Min: Long,
        val h2Max: Long,
        val h3Min: Long,
        val h3Max: Long,
        val h4Min: Long,
        val h4Max: Long
    )

    private val verifiedProfiles = ConcurrentHashMap<String, VerifiedAwgProfile>()

    @Volatile var activeLocalPort: Int = 0
        private set
    @Volatile var activeServerSignature: String = ""
        private set
    @Volatile var activeResolvedIp: String = ""
        private set
    @Volatile var lastHandshakeRttMs: Long = -1L
        private set
    @Volatile private var running = false
    @Volatile private var xrayClientEndpoint: InetSocketAddress? = null
    @Volatile private var activeVpnService: VpnService? = null
    @Volatile private var handshakeReceivedForSession = false
    @Volatile private var lastClientSenderIndex: Int = 0
    @Volatile private var prevClientSenderIndex: Int = 0
    @Volatile private var lastInitiationSentNs: Long = 0L

    private var localSocket: DatagramSocket? = null
    private var remoteSocket: DatagramSocket? = null
    private val secureRandom = SecureRandom()
    private val cpsCounter = AtomicInteger(1)
    private val LABEL_MAC1 = "mac1----".toByteArray(Charsets.US_ASCII)
    private val NOISE_CONSTRUCTION = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".toByteArray(Charsets.US_ASCII)
    private val WG_IDENTIFIER = "WireGuard v1 zx2c4 Jason@zx2c4.com".toByteArray(Charsets.US_ASCII)

    @Synchronized
    fun protectActiveSocket(vpnService: VpnService?) {
        if (vpnService != null) {
            activeVpnService = vpnService
            remoteSocket?.let { sock ->
                try { vpnService.protect(sock) } catch (_: Throwable) {}
            }
        }
    }

    fun computeSignature(config: ParsedConfig): String {
        val canonicalHost = config.server.trim().lowercase().removeSurrounding("[", "]")
        return "$canonicalHost:${config.port}:${config.uuid.trim()}:${config.publicKey.trim()}:" +
            "${config.awgJc}:${config.awgJmin}:${config.awgJmax}:" +
            "${config.awgS1}:${config.awgS2}:${config.awgS3}:${config.awgS4}:" +
            "${config.awgH1}-${config.awgH1Max}:${config.awgH2}-${config.awgH2Max}:" +
            "${config.awgH3}-${config.awgH3Max}:${config.awgH4}-${config.awgH4Max}:" +
            "${config.awgI1.hashCode()}:${config.awgHeaderProtectionKey.trim()}:${config.awgRandomTrailers}:" +
            "${config.awgContentPaddingAddition.trim()}:${config.awgDisableCookies}"
    }

    private fun isIpLiteral(value: String): Boolean {
        val v = value.trim().removeSurrounding("[", "]")
        return v.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) || v.contains(":")
    }

    private fun resolveAwgHost(rawHost: String, hintIp: String = ""): String {
        val cleanHint = hintIp.trim().removeSurrounding("[", "]")
        if (isIpLiteral(cleanHint) && !cleanHint.startsWith("10.") && !cleanHint.startsWith("127.") && cleanHint != "0.0.0.0") {
            return cleanHint
        }
        val clean = rawHost.trim().removeSurrounding("[", "]")
        if (isIpLiteral(clean)) {
            return clean
        }
        val dohIp = DnsCleanResolver.resolveDohIp(clean)
        if (!dohIp.isNullOrBlank() && isIpLiteral(dohIp) && !dohIp.startsWith("10.") && !dohIp.startsWith("127.")) {
            if (com.example.vpnclient.utils.GeoIpHelper.isCloudflareAnycastIp(dohIp)) {
                AppLogger.log("WARN: AWG domain '$clean' resolved to Cloudflare Proxy IP ($dohIp)! Turn OFF Orange Cloud (DNS Only)!")
            } else {
                AppLogger.log("AWG DNS (DoH): '$clean' -> $dohIp")
            }
            return dohIp
        }
        val sysIp = DnsCleanResolver.resolveSystemIp(clean)
        if (!sysIp.isNullOrBlank() && isIpLiteral(sysIp) && !sysIp.startsWith("10.") && !sysIp.startsWith("127.") && sysIp != "0.0.0.0") {
            if (com.example.vpnclient.utils.GeoIpHelper.isCloudflareAnycastIp(sysIp)) {
                AppLogger.log("WARN: AWG domain '$clean' resolved to Cloudflare Proxy IP ($sysIp)! Turn OFF Orange Cloud (DNS Only)!")
            } else {
                AppLogger.log("AWG DNS (Sys): '$clean' -> $sysIp")
            }
            return sysIp
        }
        AppLogger.log("WARN: AWG DNS failed to resolve domain '$clean'")
        return clean
    }

    private fun pickHeaderInt(minVal: Long, maxVal: Long): Int {
        if (maxVal <= minVal) return minVal.toInt()
        val span = (maxVal - minVal + 1L).coerceAtLeast(1L)
        val offset = (secureRandom.nextLong() and Long.MAX_VALUE) % span
        return (minVal + offset).toInt()
    }

    private fun matchesHeader(hdrInt: Int, minVal: Long, maxVal: Long, stdType: Int): Boolean {
        if (hdrInt == stdType || hdrInt == minVal.toInt() || hdrInt == maxVal.toInt()) return true
        val uHdr = hdrInt.toLong() and 0xFFFFFFFFL
        val lo = minOf(minVal, maxVal)
        val hi = maxOf(minVal, maxVal)
        return uHdr in lo..hi || hdrInt.toLong() in lo..hi
    }

    /**
     * Pure-Kotlin RFC 8439 ChaCha20-IETF (counter = 0), matching golang.org/x/crypto/chacha20
     * used by amneziawg-go v3.0 / v3.1 HeaderProtectionCipher(packet[:12]).
     */
    private fun chacha20XorInPlace(
        key32: ByteArray,
        nonce12: ByteArray,
        buf: ByteArray,
        offset: Int,
        length: Int,
        initialCounter: Int = 0
    ) {
        if (length <= 0 || offset < 0 || offset + length > buf.size) return
        val state = IntArray(16)
        state[0] = 0x61707865
        state[1] = 0x3320646e
        state[2] = 0x79622d32
        state[3] = 0x6b206574
        val kb = ByteBuffer.wrap(key32).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 8) state[4 + i] = kb.int
        val nb = ByteBuffer.wrap(nonce12).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 3) state[13 + i] = nb.int

        fun rotl(v: Int, c: Int): Int = (v shl c) or (v ushr (32 - c))
        fun qr(x: IntArray, a: Int, b: Int, c: Int, d: Int) {
            x[a] += x[b]; x[d] = rotl(x[d] xor x[a], 16)
            x[c] += x[d]; x[b] = rotl(x[b] xor x[c], 12)
            x[a] += x[b]; x[d] = rotl(x[d] xor x[a], 8)
            x[c] += x[d]; x[b] = rotl(x[b] xor x[c], 7)
        }

        var pos = 0
        var counter = initialCounter
        val blockBytes = ByteArray(64)
        val blockBb = ByteBuffer.wrap(blockBytes).order(ByteOrder.LITTLE_ENDIAN)
        while (pos < length) {
            state[12] = counter++
            val work = state.copyOf()
            for (r in 0 until 10) {
                qr(work, 0, 4, 8, 12); qr(work, 1, 5, 9, 13)
                qr(work, 2, 6, 10, 14); qr(work, 3, 7, 11, 15)
                qr(work, 0, 5, 10, 15); qr(work, 1, 6, 11, 12)
                qr(work, 2, 7, 8, 13); qr(work, 3, 4, 9, 14)
            }
            blockBb.clear()
            for (i in 0 until 16) blockBb.putInt(work[i] + state[i])
            val take = minOf(64, length - pos)
            for (i in 0 until take) {
                buf[offset + pos + i] = (buf[offset + pos + i].toInt() xor blockBytes[i].toInt()).toByte()
            }
            pos += take
        }
    }

    private fun chacha20Keystream4IntLE(key32: ByteArray, nonce12: ByteArray): Int {
        val zeros = ByteArray(4)
        chacha20XorInPlace(key32, nonce12, zeros, 0, 4, 0)
        return readIntLE(zeros, 0)
    }

    private fun buildCpsPacket(spec: String): ByteArray? {
        val trimmed = spec.trim()
        if (trimmed.isEmpty()) return null
        return try {
            val out = ByteArrayOutputStream(256)
            val tagRegex = Regex("<([^>]+)>")
            val matches = tagRegex.findAll(trimmed).toList()
            if (matches.isEmpty()) {
                val hex = trimmed.removePrefix("0x").removePrefix("0X").replace(" ", "")
                if (hex.length >= 2 && hex.length % 2 == 0 && hex.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
                    for (i in hex.indices step 2) out.write(hex.substring(i, i + 2).toInt(16))
                    return out.toByteArray()
                }
                return null
            }
            val alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
            val digits = "0123456789"
            for (m in matches) {
                val parts = m.groupValues[1].trim().split(Regex("\\s+"))
                val tag = parts.firstOrNull()?.lowercase() ?: continue
                val arg = parts.getOrNull(1).orEmpty()
                when (tag) {
                    "b" -> {
                        val hex = arg.removePrefix("0x").removePrefix("0X")
                        val padded = if (hex.length % 2 == 1) "0$hex" else hex
                        for (i in padded.indices step 2) out.write(padded.substring(i, i + 2).toInt(16))
                    }
                    "r" -> {
                        val n = (arg.toIntOrNull() ?: 16).coerceIn(1, 1024)
                        val rnd = ByteArray(n).also { secureRandom.nextBytes(it) }
                        out.write(rnd)
                    }
                    "rc" -> {
                        val n = (arg.toIntOrNull() ?: 8).coerceIn(1, 512)
                        repeat(n) { out.write(alnum[secureRandom.nextInt(alnum.length)].code) }
                    }
                    "rd" -> {
                        val n = (arg.toIntOrNull() ?: 8).coerceIn(1, 512)
                        repeat(n) { out.write(digits[secureRandom.nextInt(digits.length)].code) }
                    }
                    "t" -> {
                        val ts = (System.currentTimeMillis() / 1000L).toInt()
                        out.write(ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(ts).array())
                    }
                    "c" -> {
                        val cnt = cpsCounter.getAndIncrement()
                        out.write(ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(cnt).array())
                    }
                }
            }
            val bytes = out.toByteArray()
            if (bytes.isEmpty()) null else bytes
        } catch (_: Throwable) {
            null
        }
    }

    private fun sendCpsAndJunkPackets(
        rSock: DatagramSocket,
        remoteAddr: InetSocketAddress,
        cpsSpecs: List<String>,
        jc: Int,
        jmin: Int,
        jmax: Int
    ) {
        for (spec in cpsSpecs) {
            val cpsBytes = buildCpsPacket(spec) ?: continue
            try { rSock.send(DatagramPacket(cpsBytes, cpsBytes.size, remoteAddr)) } catch (_: Throwable) {}
        }
        for (i in 0 until jc) {
            val junkLen = if (jmax > jmin) jmin + secureRandom.nextInt(jmax - jmin + 1) else jmin
            if (junkLen > 0) {
                val junkBytes = ByteArray(junkLen)
                secureRandom.nextBytes(junkBytes)
                try { rSock.send(DatagramPacket(junkBytes, junkBytes.size, remoteAddr)) } catch (_: Throwable) {}
            }
        }
    }

    private fun wrapOutboundAwgPacket(
        wgMsg: ByteArray,
        paddingSize: Int,
        hpkKey32: ByteArray?,
        isTransport: Boolean,
        appendRandomTrailer: Boolean
    ): ByteArray {
        val maxSafeTrailer = (1380 - paddingSize - wgMsg.size).coerceIn(0, 32)
        val trailerLen = if (appendRandomTrailer && !isTransport && maxSafeTrailer >= 4) {
            4 + secureRandom.nextInt(maxSafeTrailer - 3)
        } else 0
        val out = ByteArray(paddingSize + wgMsg.size + trailerLen)
        if (paddingSize > 0) {
            val prefix = ByteArray(paddingSize).also { secureRandom.nextBytes(it) }
            System.arraycopy(prefix, 0, out, 0, paddingSize)
        }
        System.arraycopy(wgMsg, 0, out, paddingSize, wgMsg.size)
        if (trailerLen > 0) {
            val trailer = ByteArray(trailerLen).also { secureRandom.nextBytes(it) }
            System.arraycopy(trailer, 0, out, paddingSize + wgMsg.size, trailerLen)
        }
        // AWG 3.0 / 3.1 Header Protection: ChaCha20 with first 12 bytes of S-padding as nonce
        if (hpkKey32 != null && hpkKey32.size == 32 && paddingSize >= 12) {
            val nonce12 = out.copyOfRange(0, 12)
            val encLen = if (isTransport) minOf(16, wgMsg.size) else wgMsg.size
            chacha20XorInPlace(hpkKey32, nonce12, out, paddingSize, encLen, 0)
        }
        return out
    }

    @Synchronized
    fun start(vpnService: VpnService?, config: ParsedConfig, resolvedServerIp: String = ""): Int {
        ConfigParser.restoreAdvancedFields(config)
        if (vpnService != null) activeVpnService = vpnService
        val sig = computeSignature(config)
        val rawServerHost = config.server.trim().removeSurrounding("[", "]")
        val targetHost = resolveAwgHost(rawServerHost, resolvedServerIp)
        if (targetHost.isNotEmpty()) activeResolvedIp = targetHost

        if (running && activeLocalPort > 0 && activeServerSignature == sig && localSocket?.isClosed == false && remoteSocket?.isClosed == false) {
            protectActiveSocket(activeVpnService)
            return activeLocalPort
        }
        stop()
        if (vpnService != null) activeVpnService = vpnService

        return try {
            val targetPort = config.port.takeIf { it in 1..65535 } ?: 51820
            val remoteAddr = InetSocketAddress(InetAddress.getByName(targetHost), targetPort)
            val lSock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
            lSock.soTimeout = 0
            try {
                lSock.receiveBufferSize = 2 * 1024 * 1024
                lSock.sendBufferSize = 2 * 1024 * 1024
            } catch (_: Throwable) {}
            localSocket = lSock
            activeLocalPort = lSock.localPort
            activeServerSignature = sig

            val rSock = DatagramSocket(0)
            rSock.soTimeout = 0
            try {
                rSock.receiveBufferSize = 2 * 1024 * 1024
                rSock.sendBufferSize = 2 * 1024 * 1024
            } catch (_: Throwable) {}
            activeVpnService?.let { svc ->
                try { svc.protect(rSock) } catch (_: Throwable) {}
            }
            remoteSocket = rSock

            val jc = config.awgJc.coerceIn(0, 25)
            val jmin = config.awgJmin.coerceIn(8, 1200)
            val jmax = config.awgJmax.coerceIn(jmin + 1, 1280)
            val cpsSpecs = listOf(config.awgI1, config.awgI2, config.awgI3, config.awgI4, config.awgI5)
                .map { it.trim() }.filter { it.isNotEmpty() }
            val hpkKey32 = decodeKeyBytes(config.awgHeaderProtectionKey)?.takeIf { it.size == 32 }
            val randomTrailers = config.awgRandomTrailers

            val cachedProf = verifiedProfiles[sig]
            var activeS1 = cachedProf?.s1 ?: config.awgS1.coerceIn(0, 400)
            var activeS2 = cachedProf?.s2 ?: config.awgS2.coerceIn(0, 400)
            var activeS3 = cachedProf?.s3 ?: config.awgS3.coerceIn(0, 400)
            var activeS4 = cachedProf?.s4 ?: config.awgS4.coerceIn(0, 400)
            var h1Min = cachedProf?.h1Min ?: config.awgH1
            var h1Max = cachedProf?.h1Max ?: config.awgH1Max.takeIf { it >= h1Min } ?: h1Min
            var h2Min = cachedProf?.h2Min ?: config.awgH2
            var h2Max = cachedProf?.h2Max ?: config.awgH2Max.takeIf { it >= h2Min } ?: h2Min
            var h3Min = cachedProf?.h3Min ?: config.awgH3
            var h3Max = cachedProf?.h3Max ?: config.awgH3Max.takeIf { it >= h3Min } ?: h3Min
            var h4Min = cachedProf?.h4Min ?: config.awgH4
            var h4Max = cachedProf?.h4Max ?: config.awgH4Max.takeIf { it >= h4Min } ?: h4Min

            val serverPubKeyBytes = decodeKeyBytes(config.publicKey)
            val clientPrivKeyBytes = decodeKeyBytes(config.uuid)
            val clientPubKeyBytes = if (clientPrivKeyBytes != null && clientPrivKeyBytes.size == 32) {
                X25519Helper.publicFromPrivate(clientPrivKeyBytes)
            } else null
            val serverMac1Key = if (serverPubKeyBytes != null && serverPubKeyBytes.size == 32) {
                Blake2sHelper.hash256(LABEL_MAC1 + serverPubKeyBytes)
            } else null
            val clientMac1Key = if (clientPubKeyBytes != null && clientPubKeyBytes.size == 32) {
                Blake2sHelper.hash256(LABEL_MAC1 + clientPubKeyBytes)
            } else null

            running = true
            handshakeReceivedForSession = false
            xrayClientEndpoint = null
            val initAttemptCounter = AtomicInteger(0)
            val txDataCounter = AtomicLong(0L)
            val rxDataCounter = AtomicLong(0L)
            if (hpkKey32 != null && (activeS1 < 12 || activeS2 < 12 || activeS3 < 12 || activeS4 < 12)) {
                AppLogger.log("WARN: AWG3 HeaderProtectionKey requires S1..S4 >= 12 (current: S1=$activeS1, S2=$activeS2, S3=$activeS3, S4=$activeS4)!")
            }
            val isLockedName = config.name.startsWith("KeepConfig •")
            AppLogger.log(
                "AwgLocalProxy listening on 127.0.0.1:$activeLocalPort -> ${if (isLockedName) "***" else "$targetHost:$targetPort"} " +
                    "[Jc=$jc, S1=$activeS1, S2=$activeS2, S3=$activeS3, S4=$activeS4, HP=${hpkKey32 != null}, RT=$randomTrailers, DC=${config.awgDisableCookies}, CPA=${config.awgContentPaddingAddition.ifBlank { "0" }}, CPS=${cpsSpecs.size}]"
            )

            // Thread 1: Xray WireGuard -> AwgLocalProxy -> Remote AmneziaWG Server
            thread(start = true, isDaemon = true, name = "AwgTxThread") {
                val buf = ByteArray(65535)
                while (running) {
                    try {
                        val pkt = DatagramPacket(buf, buf.size)
                        lSock.receive(pkt)
                        if (pkt.length < 4) continue
                        xrayClientEndpoint = InetSocketAddress(pkt.address, pkt.port)
                        val rawIn = pkt.data.copyOfRange(pkt.offset, pkt.offset + pkt.length)
                        val msgTypeByte = rawIn[0].toInt() and 0xFF
                        when {
                            msgTypeByte == 1 && rawIn.size == 148 -> {
                                val attempt = initAttemptCounter.incrementAndGet()
                                val newSenderIdx = readIntLE(rawIn, 4)
                                if (newSenderIdx != lastClientSenderIndex) {
                                    prevClientSenderIndex = lastClientSenderIndex
                                    lastClientSenderIndex = newSenderIdx
                                }
                                lastInitiationSentNs = System.nanoTime()
                                sendCpsAndJunkPackets(rSock, remoteAddr, cpsSpecs, jc, jmin, jmax)

                                val chosenH1 = pickHeaderInt(h1Min, h1Max)
                                val modified = rawIn.copyOf()
                                if (chosenH1 != 1) {
                                    writeIntLE(modified, 0, chosenH1)
                                    if (serverMac1Key != null) {
                                        val mac1 = Blake2sHelper.keyedHash128(serverMac1Key, modified, 0, 116)
                                        System.arraycopy(mac1, 0, modified, 116, 16)
                                    }
                                }
                                val primaryOut = wrapOutboundAwgPacket(modified, activeS1, hpkKey32, isTransport = false, appendRandomTrailer = randomTrailers)
                                AppLogger.log("AWG TX: Handshake Initiation #$attempt (${primaryOut.size}b, S1=$activeS1, H1=${chosenH1.toUInt()}, HP=${hpkKey32 != null})")
                                rSock.send(DatagramPacket(primaryOut, primaryOut.size, remoteAddr))
                            }
                            msgTypeByte == 2 && rawIn.size == 92 -> {
                                val chosenH2 = pickHeaderInt(h2Min, h2Max)
                                val modified = rawIn.copyOf()
                                if (chosenH2 != 2) {
                                    writeIntLE(modified, 0, chosenH2)
                                    if (serverMac1Key != null) {
                                        val mac1 = Blake2sHelper.keyedHash128(serverMac1Key, modified, 0, 60)
                                        System.arraycopy(mac1, 0, modified, 60, 16)
                                    }
                                }
                                val outPayload = wrapOutboundAwgPacket(modified, activeS2, hpkKey32, isTransport = false, appendRandomTrailer = randomTrailers)
                                rSock.send(DatagramPacket(outPayload, outPayload.size, remoteAddr))
                            }
                            msgTypeByte == 3 && rawIn.size == 64 -> {
                                val chosenH3 = pickHeaderInt(h3Min, h3Max)
                                val modified = rawIn.copyOf()
                                if (chosenH3 != 3) writeIntLE(modified, 0, chosenH3)
                                val outPayload = wrapOutboundAwgPacket(modified, activeS3, hpkKey32, isTransport = false, appendRandomTrailer = randomTrailers)
                                rSock.send(DatagramPacket(outPayload, outPayload.size, remoteAddr))
                            }
                            msgTypeByte == 4 && rawIn.size >= 32 -> {
                                val chosenH4 = pickHeaderInt(h4Min, h4Max)
                                val modified = rawIn.copyOf()
                                if (chosenH4 != 4) writeIntLE(modified, 0, chosenH4)
                                val outPayload = wrapOutboundAwgPacket(modified, activeS4, hpkKey32, isTransport = true, appendRandomTrailer = false)
                                if (txDataCounter.incrementAndGet() == 1L) {
                                    AppLogger.log("AWG TX: First Transport Data packet sent (${outPayload.size}b, S4=$activeS4, HP=${hpkKey32 != null})")
                                }
                                rSock.send(DatagramPacket(outPayload, outPayload.size, remoteAddr))
                            }
                            else -> {
                                rSock.send(DatagramPacket(rawIn, rawIn.size, remoteAddr))
                            }
                        }
                    } catch (_: Throwable) {
                        if (!running) break
                    }
                }
            }

            // Thread 2: Remote AmneziaWG Server -> AwgLocalProxy -> Xray WireGuard
            thread(start = true, isDaemon = true, name = "AwgRxThread") {
                val buf = ByteArray(65535)
                var unmatchedLogs = 0
                while (running) {
                    try {
                        val pkt = DatagramPacket(buf, buf.size)
                        rSock.receive(pkt)
                        val clientAddr = xrayClientEndpoint ?: continue
                        if (pkt.length < 4) continue
                        val rawIn = pkt.data.copyOfRange(pkt.offset, pkt.offset + pkt.length)

                        val converted: ByteArray? = if (hpkKey32 != null) {
                            // ================= AWG 3.0 / 3.1 Header Protection Decode =================
                            if (rawIn.size < 12 + 32) {
                                null
                            } else {
                                val nonce12 = rawIn.copyOfRange(0, 12)
                                val typeMask = chacha20Keystream4IntLE(hpkKey32, nonce12)
                                fun decTypeAt(off: Int): Int =
                                    if (off >= 12 && rawIn.size >= off + 4) (readIntLE(rawIn, off) xor typeMask) else 0

                                val isResp = rawIn.size >= activeS2 + 92 &&
                                    (rawIn.size == activeS2 + 92 || (randomTrailers && (!handshakeReceivedForSession || rawIn.size <= activeS2 + 256))) &&
                                    matchesHeader(decTypeAt(activeS2), h2Min, h2Max, 2)
                                val isCookie = !isResp && rawIn.size >= activeS3 + 64 &&
                                    (rawIn.size == activeS3 + 64 || (randomTrailers && rawIn.size <= activeS3 + 224)) &&
                                    matchesHeader(decTypeAt(activeS3), h3Min, h3Max, 3)
                                val isTransportFirst = handshakeReceivedForSession &&
                                    !isResp && !isCookie &&
                                    rawIn.size >= activeS4 + 32 &&
                                    matchesHeader(decTypeAt(activeS4), h4Min, h4Max, 4)
                                val isInit = !isResp && !isCookie && !isTransportFirst &&
                                    rawIn.size >= activeS1 + 148 &&
                                    (rawIn.size == activeS1 + 148 || (randomTrailers && rawIn.size <= activeS1 + 320)) &&
                                    matchesHeader(decTypeAt(activeS1), h1Min, h1Max, 1)
                                val isTransport = isTransportFirst || (!isResp && !isInit && !isCookie &&
                                    rawIn.size >= activeS4 + 32 &&
                                    matchesHeader(decTypeAt(activeS4), h4Min, h4Max, 4))

                                when {
                                    isResp -> {
                                        val msg92 = rawIn.copyOfRange(activeS2, activeS2 + 92)
                                        chacha20XorInPlace(hpkKey32, nonce12, msg92, 0, 92, 0)
                                        val actualH2 = readIntLE(msg92, 0)
                                        if (lastInitiationSentNs > 0L) {
                                            lastHandshakeRttMs = ((System.nanoTime() - lastInitiationSentNs) / 1_000_000L).coerceAtLeast(1L)
                                        }
                                        if (!handshakeReceivedForSession) {
                                            handshakeReceivedForSession = true
                                            initAttemptCounter.set(0)
                                            AppLogger.log("AWG3 RX: Handshake Response OK (${rawIn.size}b, S2=$activeS2, H2=${actualH2.toUInt()}, RTT=${lastHandshakeRttMs}ms)")
                                        }
                                        if (actualH2 != 2) {
                                            writeIntLE(msg92, 0, 2)
                                            if (clientMac1Key != null) {
                                                val mac1 = Blake2sHelper.keyedHash128(clientMac1Key, msg92, 0, 60)
                                                System.arraycopy(mac1, 0, msg92, 60, 16)
                                            }
                                        }
                                        msg92
                                    }
                                    isInit -> {
                                        val msg148 = rawIn.copyOfRange(activeS1, activeS1 + 148)
                                        chacha20XorInPlace(hpkKey32, nonce12, msg148, 0, 148, 0)
                                        if (readIntLE(msg148, 0) != 1) {
                                            writeIntLE(msg148, 0, 1)
                                            if (clientMac1Key != null) {
                                                val mac1 = Blake2sHelper.keyedHash128(clientMac1Key, msg148, 0, 116)
                                                System.arraycopy(mac1, 0, msg148, 116, 16)
                                            }
                                        }
                                        msg148
                                    }
                                    isCookie -> {
                                        val msg64 = rawIn.copyOfRange(activeS3, activeS3 + 64)
                                        chacha20XorInPlace(hpkKey32, nonce12, msg64, 0, 64, 0)
                                        writeIntLE(msg64, 0, 3)
                                        msg64
                                    }
                                    isTransport -> {
                                        val stripped = rawIn.copyOfRange(activeS4, rawIn.size)
                                        // AWG 3.x: ONLY the 16-byte WG transport header (Type+Receiver+Counter) is encrypted!
                                        chacha20XorInPlace(hpkKey32, nonce12, stripped, 0, 16, 0)
                                        if (readIntLE(stripped, 0) != 4) writeIntLE(stripped, 0, 4) else stripped[0] = 4
                                        if (rxDataCounter.incrementAndGet() == 1L) {
                                            AppLogger.log("AWG3 RX: First Transport Data packet received (${rawIn.size}b -> ${stripped.size}b)")
                                        }
                                        stripped
                                    }
                                    else -> {
                                        if (unmatchedLogs < 4) {
                                            unmatchedLogs++
                                            AppLogger.log("AWG3 RX UNMATCHED: len=${rawIn.size}, decTypeAtS2=${decTypeAt(activeS2).toUInt()}, decTypeAtS4=${decTypeAt(activeS4).toUInt()}")
                                        }
                                        null
                                    }
                                }
                            }
                        } else {
                            // ================= AWG 1.0 / 1.5 / 2.0 Decode =================
                            var detectedS2Offset = -1
                            if (rawIn.size >= 92 && rawIn.size <= 92 + 400) {
                                val exactOff = rawIn.size - 92
                                val candidateOffsets = intArrayOf(activeS2.coerceAtLeast(0), 0, exactOff).distinct()
                                for (off in candidateOffsets) {
                                    if (rawIn.size == off + 92) {
                                        val rIdx = readIntLE(rawIn, off + 8)
                                        val hdrAtOff = readIntLE(rawIn, off)
                                        if ((lastClientSenderIndex != 0 && rIdx == lastClientSenderIndex) ||
                                            (prevClientSenderIndex != 0 && rIdx == prevClientSenderIndex) ||
                                            matchesHeader(hdrAtOff, h2Min, h2Max, 2)
                                        ) {
                                            detectedS2Offset = off
                                            break
                                        }
                                    }
                                }
                            }
                            if (detectedS2Offset < 0 && randomTrailers && rawIn.size > activeS2 + 92) {
                                val rIdx = readIntLE(rawIn, activeS2 + 8)
                                val hdrAtOff = readIntLE(rawIn, activeS2)
                                if (matchesHeader(hdrAtOff, h2Min, h2Max, 2) &&
                                    (lastClientSenderIndex == 0 || rIdx == lastClientSenderIndex || rIdx == prevClientSenderIndex)
                                ) {
                                    detectedS2Offset = activeS2
                                }
                            }
                            val isExactInit = rawIn.size == activeS1 + 148 &&
                                matchesHeader(readIntLE(rawIn, activeS1), h1Min, h1Max, 1)
                            val isExactCookie = rawIn.size == activeS3 + 64 &&
                                matchesHeader(readIntLE(rawIn, activeS3), h3Min, h3Max, 3)

                            val s4Candidate = if (activeS4 > 0 && rawIn.size >= activeS4 + 32) activeS4 else 0
                            val dataHdr = if (rawIn.size >= s4Candidate + 4) readIntLE(rawIn, s4Candidate) else 0
                            val dataReceiverIdx = if (rawIn.size >= s4Candidate + 8) readIntLE(rawIn, s4Candidate + 4) else 0
                            val isTransportByReceiverIdx = rawIn.size >= s4Candidate + 32 &&
                                ((lastClientSenderIndex != 0 && dataReceiverIdx == lastClientSenderIndex) ||
                                 (prevClientSenderIndex != 0 && dataReceiverIdx == prevClientSenderIndex))
                            val isTransportByHeader = rawIn.size >= s4Candidate + 32 &&
                                matchesHeader(dataHdr, h4Min, h4Max, 4)

                            when {
                                detectedS2Offset >= 0 -> {
                                    val actualS2 = detectedS2Offset
                                    val actualH2 = readIntLE(rawIn, actualS2)
                                    if (lastInitiationSentNs > 0L) {
                                        lastHandshakeRttMs = ((System.nanoTime() - lastInitiationSentNs) / 1_000_000L).coerceAtLeast(1L)
                                    }
                                    if (!handshakeReceivedForSession) {
                                        handshakeReceivedForSession = true
                                        initAttemptCounter.set(0)
                                        activeS2 = actualS2
                                        AppLogger.log("AWG RX: Handshake Response OK (${rawIn.size}b, S2=$actualS2, H2=${actualH2.toUInt()}, RTT=${lastHandshakeRttMs}ms)")
                                    }
                                    val stripped = rawIn.copyOfRange(actualS2, actualS2 + 92)
                                    if (readIntLE(stripped, 0) != 2) {
                                        writeIntLE(stripped, 0, 2)
                                        if (clientMac1Key != null) {
                                            val mac1 = Blake2sHelper.keyedHash128(clientMac1Key, stripped, 0, 60)
                                            System.arraycopy(mac1, 0, stripped, 60, 16)
                                        }
                                    }
                                    stripped
                                }
                                isExactInit -> {
                                    val stripped = rawIn.copyOfRange(activeS1, activeS1 + 148)
                                    if (readIntLE(stripped, 0) != 1) {
                                        writeIntLE(stripped, 0, 1)
                                        if (clientMac1Key != null) {
                                            val mac1 = Blake2sHelper.keyedHash128(clientMac1Key, stripped, 0, 116)
                                            System.arraycopy(mac1, 0, stripped, 116, 16)
                                        }
                                    }
                                    stripped
                                }
                                isExactCookie -> {
                                    val stripped = rawIn.copyOfRange(activeS3, activeS3 + 64)
                                    writeIntLE(stripped, 0, 3)
                                    stripped
                                }
                                isTransportByReceiverIdx || isTransportByHeader || (handshakeReceivedForSession && rawIn.size >= s4Candidate + 32) -> {
                                    val stripped = if (s4Candidate > 0) rawIn.copyOfRange(s4Candidate, rawIn.size) else rawIn.copyOf()
                                    if (readIntLE(stripped, 0) != 4) writeIntLE(stripped, 0, 4) else stripped[0] = 4
                                    if (rxDataCounter.incrementAndGet() == 1L) {
                                        AppLogger.log("AWG RX: First Transport Data packet received (${rawIn.size}b -> ${stripped.size}b)")
                                    }
                                    stripped
                                }
                                else -> null
                            }
                        }
                        if (converted != null) {
                            lSock.send(DatagramPacket(converted, converted.size, clientAddr))
                        }
                    } catch (_: Throwable) {
                        if (!running) break
                    }
                }
            }
            activeLocalPort
        } catch (e: Throwable) {
            AppLogger.log("AwgLocalProxy start error: ${e.message}")
            0
        }
    }

    @Synchronized
    fun stop() {
        running = false
        activeLocalPort = 0
        activeServerSignature = ""
        xrayClientEndpoint = null
        handshakeReceivedForSession = false
        try { localSocket?.close() } catch (_: Throwable) {}
        try { remoteSocket?.close() } catch (_: Throwable) {}
        localSocket = null
        remoteSocket = null
    }

    private fun buildRealNoiseInitiation148(
        clientPrivKey32: ByteArray,
        serverPubKey32: ByteArray,
        h1Header: Int,
        senderIdx: Int,
        reserved3: ByteArray? = null
    ): ByteArray? {
        return try {
            val clientPubKey32 = X25519Helper.publicFromPrivate(clientPrivKey32)
            var chainingKey = Blake2sHelper.hash256(NOISE_CONSTRUCTION)
            var hash = Blake2sHelper.hash256(chainingKey + WG_IDENTIFIER)
            hash = Blake2sHelper.hash256(hash + serverPubKey32)
            val ephPriv = ByteArray(32)
            secureRandom.nextBytes(ephPriv)
            ephPriv[0] = (ephPriv[0].toInt() and 248).toByte()
            ephPriv[31] = ((ephPriv[31].toInt() and 127) or 64).toByte()
            val ephPub = X25519Helper.publicFromPrivate(ephPriv)
            hash = Blake2sHelper.hash256(hash + ephPub)
            chainingKey = kdf1(chainingKey, ephPub)
            val sharedEs = X25519Helper.scalarMult(ephPriv, serverPubKey32)
            val kdfEs = kdf2(chainingKey, sharedEs)
            chainingKey = kdfEs.first
            val keyEs = kdfEs.second
            val encryptedStatic = chacha20Poly1305Seal(keyEs, clientPubKey32, hash) ?: return null
            hash = Blake2sHelper.hash256(hash + encryptedStatic)
            val sharedSs = X25519Helper.scalarMult(clientPrivKey32, serverPubKey32)
            val kdfSs = kdf2(chainingKey, sharedSs)
            chainingKey = kdfSs.first
            val keySs = kdfSs.second
            val nowMs = System.currentTimeMillis()
            val secs = 0x400000000000000aL + (nowMs / 1000L)
            val nanos = (((nowMs % 1000L) * 1_000_000L) + (System.nanoTime() % 1_000_000L)).toInt().coerceIn(0, 999_999_999)
            val tai64n = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN)
                .putLong(secs)
                .putInt(nanos)
                .array()
            val encryptedTimestamp = chacha20Poly1305Seal(keySs, tai64n, hash) ?: return null
            val msg = ByteArray(148)
            writeIntLE(msg, 0, h1Header)
            if (h1Header == 1 && reserved3 != null && reserved3.size >= 3) {
                msg[1] = reserved3[0]
                msg[2] = reserved3[1]
                msg[3] = reserved3[2]
            }
            writeIntLE(msg, 4, senderIdx)
            System.arraycopy(ephPub, 0, msg, 8, 32)
            System.arraycopy(encryptedStatic, 0, msg, 40, 48)
            System.arraycopy(encryptedTimestamp, 0, msg, 88, 28)
            val mac1Key = Blake2sHelper.hash256(LABEL_MAC1 + serverPubKey32)
            val mac1 = Blake2sHelper.keyedHash128(mac1Key, msg, 0, 116)
            System.arraycopy(mac1, 0, msg, 116, 16)
            return msg
        } catch (_: Throwable) {
            null
        }
    }

    private fun chacha20Poly1305Seal(key32: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray? {
        val nonce12 = ByteArray(12)
        for (alg in listOf("ChaCha20", "ChaCha20-Poly1305")) {
            try {
                val cipher = Cipher.getInstance("ChaCha20-Poly1305")
                cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key32, alg), IvParameterSpec(nonce12))
                cipher.updateAAD(aad)
                return cipher.doFinal(plaintext)
            } catch (_: Throwable) {}
        }
        AppLogger.log("WARN: ChaCha20-Poly1305 unavailable on device during AWG ping")
        return null
    }

    private fun hmacBlake2s(key: ByteArray, input: ByteArray): ByteArray {
        val blockKey = ByteArray(64)
        if (key.size > 64) {
            val hashed = Blake2sHelper.hash256(key)
            System.arraycopy(hashed, 0, blockKey, 0, hashed.size)
        } else {
            System.arraycopy(key, 0, blockKey, 0, key.size)
        }
        val ipad = ByteArray(64) { i -> (blockKey[i].toInt() xor 0x36).toByte() }
        val opad = ByteArray(64) { i -> (blockKey[i].toInt() xor 0x5c).toByte() }
        val inner = Blake2sHelper.hash256(ipad + input)
        return Blake2sHelper.hash256(opad + inner)
    }

    private fun kdf1(key: ByteArray, input: ByteArray): ByteArray {
        val prk = hmacBlake2s(key, input)
        return hmacBlake2s(prk, byteArrayOf(0x01))
    }

    private fun kdf2(key: ByteArray, input: ByteArray): Pair<ByteArray, ByteArray> {
        val prk = hmacBlake2s(key, input)
        val t0 = hmacBlake2s(prk, byteArrayOf(0x01))
        val t1 = hmacBlake2s(prk, t0 + byteArrayOf(0x02))
        return Pair(t0, t1)
    }

    fun measureUdpAwgPing(config: ParsedConfig, timeoutMs: Int = 2500): Long {
        ConfigParser.restoreAdvancedFields(config)
        val host = config.server.trim().removeSurrounding("[", "]")
        val port = config.port.takeIf { it in 1..65535 } ?: 51820
        if (host.isEmpty()) return -1L
        val sig = computeSignature(config)
        if (running && activeServerSignature == sig) {
            if (handshakeReceivedForSession && lastHandshakeRttMs > 0L) {
                return lastHandshakeRttMs
            }
            val waitStart = System.currentTimeMillis()
            while (running && !handshakeReceivedForSession && System.currentTimeMillis() - waitStart < 1200L) {
                try { Thread.sleep(60) } catch (_: Throwable) { break }
            }
            if (handshakeReceivedForSession && lastHandshakeRttMs > 0L) {
                return lastHandshakeRttMs
            }
        }
        return try {
            val resolvedIp = resolveAwgHost(host)
            val serverAddr = InetSocketAddress(InetAddress.getByName(resolvedIp), port)
            val serverPubKey = decodeKeyBytes(config.publicKey) ?: return -1L
            val clientPrivKey = decodeKeyBytes(config.uuid) ?: return -1L
            if (serverPubKey.size != 32 || clientPrivKey.size != 32) return -1L

            val s1 = config.awgS1.coerceIn(0, 400)
            val h1 = pickHeaderInt(config.awgH1, config.awgH1Max.takeIf { it >= config.awgH1 } ?: config.awgH1)
            val jc = config.awgJc.coerceIn(0, 10)
            val jmin = config.awgJmin.coerceIn(8, 500)
            val jmax = config.awgJmax.coerceIn(jmin + 1, 800)
            val cpsSpecs = listOf(config.awgI1, config.awgI2, config.awgI3, config.awgI4, config.awgI5)
                .map { it.trim() }.filter { it.isNotEmpty() }
            val hpkKey32 = decodeKeyBytes(config.awgHeaderProtectionKey)?.takeIf { it.size == 32 }
            val randomTrailers = config.awgRandomTrailers
            if (hpkKey32 != null && s1 < 12) {
                AppLogger.log("WARN: AWG3 Ping has HeaderProtectionKey with S1=$s1 (< 12)! Set S1..S4 >= 12.")
            }

            val senderIdx1 = 0x10203040
            val res3Bytes: ByteArray? = config.wgReserved.trim().takeIf { it.isNotEmpty() }?.let { rStr ->
                if (rStr.contains(",")) {
                    val parts = rStr.split(",").mapNotNull { it.trim().toIntOrNull()?.toByte() }
                    if (parts.size >= 3) byteArrayOf(parts[0], parts[1], parts[2]) else null
                } else {
                    try { Base64.decode(rStr, Base64.DEFAULT).takeIf { it.size >= 3 } } catch (_: Throwable) { null }
                }
            }
            val baseInitiation = buildRealNoiseInitiation148(clientPrivKey, serverPubKey, h1, senderIdx1, res3Bytes) ?: return -1L
            val paddedPacket = wrapOutboundAwgPacket(baseInitiation, s1, hpkKey32, isTransport = false, appendRandomTrailer = randomTrailers)
            DatagramSocket().use { sock ->
                sock.soTimeout = timeoutMs.coerceIn(1000, 3000)
                activeVpnService?.let { svc ->
                    try { svc.protect(sock) } catch (_: Throwable) {}
                }
                sendCpsAndJunkPackets(sock, serverAddr, cpsSpecs, jc, jmin, jmax)
                val startNs = System.nanoTime()
                AppLogger.log("AWG PING TX: $host ($resolvedIp:$port) [len=${paddedPacket.size}, S1=$s1, H1=${h1.toUInt()}, HP=${hpkKey32 != null}, RT=$randomTrailers]")
                sock.send(DatagramPacket(paddedPacket, paddedPacket.size, serverAddr))
                val recvBuf = ByteArray(1500)
                val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
                try {
                    sock.receive(recvPkt)
                    if (recvPkt.length >= 92) {
                        val rtt = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                        lastHandshakeRttMs = rtt
                        AppLogger.log("AWG PING OK: $resolvedIp:$port (${rtt}ms, rxLen=${recvPkt.length}, HP=${hpkKey32 != null})")
                        return rtt
                    } else if (recvPkt.length > 0) {
                        val rtt = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                        lastHandshakeRttMs = rtt
                        return rtt
                    }
                } catch (te: Throwable) {
                    AppLogger.log("AWG PING TIMEOUT: No UDP reply from $resolvedIp:$port (${te.javaClass.simpleName})")
                }
            }
            -1L
        } catch (_: Throwable) {
            -1L
        }
    }

    private fun decodeKeyBytes(rawKey: String?): ByteArray? {
        if (rawKey.isNullOrBlank()) return null
        val normB64 = ConfigGenerator.normalizeWgBase64Key(rawKey)
        if (normB64.isNotEmpty()) {
            return try { Base64.decode(normB64, Base64.NO_WRAP) } catch (_: Throwable) { null }
        }
        val clean = rawKey.trim()
        return try { Base64.decode(clean, Base64.DEFAULT) } catch (_: Throwable) {
            try { Base64.decode(clean, Base64.URL_SAFE) } catch (_: Throwable) { null }
        }
    }

    private fun readIntLE(buf: ByteArray, offset: Int): Int {
        if (offset < 0 || offset + 4 > buf.size) return 0
        return ByteBuffer.wrap(buf, offset, 4).order(ByteOrder.LITTLE_ENDIAN).int
    }

    private fun writeIntLE(buf: ByteArray, offset: Int, value: Int) {
        if (offset < 0 || offset + 4 > buf.size) return
        ByteBuffer.wrap(buf, offset, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(value)
    }

    private object X25519Helper {
        private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
        private val A24: BigInteger = BigInteger.valueOf(121665)
        private val NINE: BigInteger = BigInteger.valueOf(9)
        fun publicFromPrivate(privateKey32: ByteArray): ByteArray = scalarMultBase(privateKey32, NINE)
        fun scalarMult(scalar32: ByteArray, uPoint32: ByteArray): ByteArray {
            val uClean = uPoint32.copyOf(32)
            uClean[31] = (uClean[31].toInt() and 127).toByte()
            val uReversed = ByteArray(33)
            for (i in 0 until 32) uReversed[32 - i] = uClean[i]
            val uBig = BigInteger(uReversed).mod(P)
            return scalarMultBase(scalar32, uBig)
        }
        private fun scalarMultBase(privateKey32: ByteArray, x1Point: BigInteger): ByteArray {
            val k = privateKey32.copyOf(32)
            k[0] = (k[0].toInt() and 248).toByte()
            k[31] = ((k[31].toInt() and 127) or 64).toByte()
            val reversed = ByteArray(33)
            for (i in 0 until 32) reversed[32 - i] = k[i]
            val scalar = BigInteger(reversed)
            var x1 = x1Point
            var x2 = BigInteger.ONE
            var z2 = BigInteger.ZERO
            var x3 = x1Point
            var z3 = BigInteger.ONE
            var swap = 0
            for (t in 254 downTo 0) {
                val kt = if (scalar.testBit(t)) 1 else 0
                if ((swap xor kt) == 1) {
                    val tx = x2; x2 = x3; x3 = tx
                    val tz = z2; z2 = z3; z3 = tz
                }
                swap = kt
                val a = x2.add(z2).mod(P)
                val aa = a.multiply(a).mod(P)
                val b = x2.subtract(z2).add(P).mod(P)
                val bb = b.multiply(b).mod(P)
                val e = aa.subtract(bb).add(P).mod(P)
                val c = x3.add(z3).mod(P)
                val d = x3.subtract(z3).add(P).mod(P)
                val da = d.multiply(a).mod(P)
                val cb = c.multiply(b).mod(P)
                val sum = da.add(cb).mod(P)
                x3 = sum.multiply(sum).mod(P)
                val diff = da.subtract(cb).add(P).mod(P)
                z3 = x1.multiply(diff.multiply(diff).mod(P)).mod(P)
                x2 = aa.multiply(bb).mod(P)
                z2 = e.multiply(aa.add(A24.multiply(e)).mod(P)).mod(P)
            }
            if (swap == 1) {
                val tx = x2; x2 = x3; x3 = tx
                val tz = z2; z2 = z3; z3 = tz
            }
            val z2Inv = z2.modPow(P.subtract(BigInteger.valueOf(2)), P)
            val uOut = x2.multiply(z2Inv).mod(P)
            val beBytes = uOut.toByteArray()
            val outLe = ByteArray(32)
            for (i in beBytes.indices) {
                val leIdx = beBytes.size - 1 - i
                if (leIdx in 0..31) outLe[leIdx] = beBytes[i]
            }
            return outLe
        }
    }

    private object Blake2sHelper {
        private val IV = intArrayOf(
            0x6A09E667, -0x4498517B, 0x3C6EF372, -0x5AB00AC6,
            0x510E527F, -0x64FA9774, 0x1F83D9AB, 0x5BE0CD19
        )
        private val SIGMA = arrayOf(
            intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
            intArrayOf(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
            intArrayOf(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
            intArrayOf(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
            intArrayOf(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
            intArrayOf(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
            intArrayOf(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
            intArrayOf(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
            intArrayOf(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
            intArrayOf(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0)
        )
        fun hash256(input: ByteArray): ByteArray = digest(null, input, 0, input.size, 32)
        fun keyedHash128(key32: ByteArray, input: ByteArray, offset: Int, len: Int): ByteArray =
            digest(key32, input, offset, len, 16)
        private fun digest(key: ByteArray?, input: ByteArray, offset: Int, len: Int, outLen: Int): ByteArray {
            val h = IV.copyOf()
            val keyLen = key?.size ?: 0
            h[0] = h[0] xor (0x01010000 or (keyLen shl 8) or outLen)
            val blocks = ArrayList<ByteArray>()
            if (key != null && key.isNotEmpty()) {
                val keyBlock = ByteArray(64)
                System.arraycopy(key, 0, keyBlock, 0, key.size.coerceAtMost(32))
                blocks.add(keyBlock)
            }
            var pos = offset
            val end = offset + len
            if (len == 0 && blocks.isEmpty()) {
                blocks.add(ByteArray(64))
            } else {
                while (pos < end) {
                    val take = (end - pos).coerceAtMost(64)
                    val blk = ByteArray(64)
                    System.arraycopy(input, pos, blk, 0, take)
                    blocks.add(blk)
                    pos += take
                }
            }
            var totalBytes = 0L
            for (i in blocks.indices) {
                val isLast = (i == blocks.lastIndex)
                totalBytes += if (i == 0 && keyLen > 0) 64L
                else if (isLast) {
                    val rem = len % 64
                    if (len == 0) 0L else if (rem == 0) 64L else rem.toLong()
                } else 64L
                compress(h, blocks[i], totalBytes, isLast)
            }
            val outBuf = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN)
            for (w in h) outBuf.putInt(w)
            return outBuf.array().copyOf(outLen)
        }
        private fun compress(h: IntArray, block: ByteArray, t: Long, isLast: Boolean) {
            val m = IntArray(16)
            val bb = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 0 until 16) m[i] = bb.int
            val v = IntArray(16)
            for (i in 0 until 8) {
                v[i] = h[i]
                v[i + 8] = IV[i]
            }
            v[12] = v[12] xor t.toInt()
            v[13] = v[13] xor (t ushr 32).toInt()
            if (isLast) v[14] = v[14].inv()
            fun g(a: Int, b: Int, c: Int, d: Int, x: Int, y: Int) {
                v[a] = v[a] + v[b] + x
                v[d] = Integer.rotateRight(v[d] xor v[a], 16)
                v[c] = v[c] + v[d]
                v[b] = Integer.rotateRight(v[b] xor v[c], 12)
                v[a] = v[a] + v[b] + y
                v[d] = Integer.rotateRight(v[d] xor v[a], 8)
                v[c] = v[c] + v[d]
                v[b] = Integer.rotateRight(v[b] xor v[c], 7)
            }
            for (r in 0 until 10) {
                val s = SIGMA[r]
                g(0, 4, 8, 12, m[s[0]], m[s[1]])
                g(1, 5, 9, 13, m[s[2]], m[s[3]])
                g(2, 6, 10, 14, m[s[4]], m[s[5]])
                g(3, 7, 11, 15, m[s[6]], m[s[7]])
                g(0, 5, 10, 15, m[s[8]], m[s[9]])
                g(1, 6, 11, 12, m[s[10]], m[s[11]])
                g(2, 7, 8, 13, m[s[12]], m[s[13]])
                g(3, 4, 9, 14, m[s[14]], m[s[15]])
            }
            for (i in 0 until 8) {
                h[i] = h[i] xor v[i] xor v[i + 8]
            }
        }
    }
}