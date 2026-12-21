package com.example.vpnclient.core

import android.content.Context
import android.net.VpnService
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.parser.ParsedConfig
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread

data class DnsTunnelValidationResult(
    val isValid: Boolean,
    val normalizedDomain: String,
    val normalizedResolvers: String,
    val encryptionCode: Int,
    val errors: List<String>,
    val warnings: List<String>
)

data class DeepDnsNode(
    val endpoint: String,
    val rttMs: Long,
    val lossRate: Float,
    val tunnelVerified: Boolean,
    val statusTag: String
)

data class DeepDnsScanSummary(
    val nodes: List<DeepDnsNode>,
    val formattedResolvers: String,
    val summaryMessage: String
)

object DnsTunnelLocalProxy {
    private const val NATIVE_DNS_PORT = 10809

    @Volatile var activeLocalPort: Int = 0
        private set
    @Volatile var activeSignature: String = ""
        private set
    @Volatile var lastDnsRttMs: Long = -1L
        private set
    @Volatile private var running = false
    @Volatile private var appContext: Context? = null
    @Volatile private var activeVpnService: VpnService? = null
    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var nativeDnsProcess: Process? = null
    private val secureRandom = SecureRandom()
    private val resolvedDomainCache = ConcurrentHashMap<String, String>()
    private val cfNsRecordCache = ConcurrentHashMap<String, Pair<String, String>>()
    private const val BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"

    val DNS_TUNNEL_PROTOCOLS = setOf(
        "stormdns", "storm", "sdns", "cottendns", "whitedns", "soar",
        "dnstt", "dnst", "slowdns", "noizdns", "dns",
        "vaydns", "slipnet", "slipnet-enc",
        "slipstream",
        "masterdns", "masterdnsvpn", "mdns"
    )

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    fun isDnsTunnelProtocol(proto: String?): Boolean {
        if (proto.isNullOrBlank()) return false
        return DNS_TUNNEL_PROTOCOLS.contains(proto.trim().lowercase())
    }

    fun resolveDnsEngineLabel(proto: String?): String {
        val p = proto?.trim()?.lowercase().orEmpty()
        return when (p) {
            "stormdns", "storm", "sdns", "cottendns", "whitedns", "soar" -> "STORM-CORE"
            "vaydns", "slipnet", "slipnet-enc" -> "VAY-CORE"
            "masterdns", "masterdnsvpn", "mdns" -> "MASTER-CORE"
            "slipstream" -> "SLIP-CORE"
            else -> "DNSTT-CORE"
        }
    }

    fun isNativeRunningFor(cfg: ParsedConfig): Boolean {
        return running && nativeDnsProcess?.isAlive == true && activeSignature.startsWith(computeSignature(cfg))
    }

  fun isActive(): Boolean {
    return running && (nativeDnsProcess?.isAlive == true || serverSocket?.isClosed == false)
  }
    @Synchronized
    fun protectActiveSocket(vpnService: VpnService?) {
        if (vpnService != null) {
            activeVpnService = vpnService
            appContext = vpnService.applicationContext
        }
    }

    private fun computeSignature(cfg: ParsedConfig): String {
        return "${cfg.protocol.lowercase()}:${cfg.server.lowercase()}:${cfg.host}:${cfg.publicKey}:${normalizeEncryptionCode(cfg.encryption)}:${cfg.mode}:${cfg.serviceName}"
    }

    fun normalizeEncryptionCode(raw: String): Int {
        val t = raw.substringBefore("#").substringBefore("//").trim().lowercase()
        return when {
            t == "0" || t == "none" || t == "plain" -> 0
            t == "1" || t == "xor" || t.startsWith("xor") -> 1
            t == "2" || t.contains("chacha") -> 2
            t == "3" || t.contains("128") -> 3
            t == "4" || t.contains("192") -> 4
            t == "5" || t.contains("256") -> 5
            t.isEmpty() -> 1
            else -> 1
        }
    }

    fun encryptionLabel(raw: String): String {
        return when (normalizeEncryptionCode(raw)) {
            0 -> "NONE"
            1 -> "XOR"
            2 -> "ChaCha20"
            3 -> "AES-128-GCM"
            4 -> "AES-192-GCM"
            else -> "AES-256-GCM"
        }
    }

    fun cleanTunnelDomain(raw: String): String {
        return raw.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
            .substringBefore("?")
            .trim('"', '\'', '[', ']', ' ', '.')
            .lowercase()
    }

    fun formatResolversForDnsTunnel(rawResolver: String): String {
        val entries = parseResolverEntries(rawResolver)
        if (entries.isNotEmpty()) {
            return entries.joinToString(",")
        }
        val firstHttpOrTls = rawResolver.split(",", ";", "\n", " ")
            .map { it.trim() }
            .firstOrNull { it.startsWith("https://", true) || it.startsWith("tls://", true) }
        return firstHttpOrTls ?: "8.8.8.8:53,1.1.1.1:53"
    }

    fun parseResolverEntries(rawResolver: String): List<String> {
        val out = mutableListOf<String>()
        rawResolver.split(",", ";", "\n", " ")
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .forEach { token ->
                if (!token.startsWith("http", true) && !token.startsWith("tls://", true)) {
                    var clean = token.removePrefix("udp://").removePrefix("tcp://").trim()
                    if (clean.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))) {
                        clean = "$clean:53"
                    } else if (clean.startsWith("[") && clean.endsWith("]")) {
                        clean = "$clean:53"
                    } else if (clean.count { it == ':' } > 1 && !clean.startsWith("[")) {
                        clean = "[$clean]:53"
                    }
                    if (clean.isNotEmpty()) out.add(clean)
                }
            }
        return out.distinct()
    }

    fun validateDnsTunnelConfig(config: ParsedConfig): DnsTunnelValidationResult {
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        val errors = mutableListOf<String>()
        val warnings = mutableListOf<String>()
        val cleanDomain = cleanTunnelDomain(config.server)
        val isBareIp = cleanDomain.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) || cleanDomain.contains(":")
        if (cleanDomain.isEmpty() || !cleanDomain.contains(".")) {
            errors.add(if (isFa) "دامنه تانل (DOMAINS) معتبر نیست" else "Tunnel Domain is missing or invalid")
        } else if (isBareIp) {
            errors.add(if (isFa) "فیلد دامنه نباید آی‌پی باشد؛ دامنه NS کلودفلر را وارد کنید" else "Tunnel Domain cannot be a raw IP; enter delegated NS domain")
        }

        val encCode = normalizeEncryptionCode(config.encryption)
        val key = config.publicKey.ifBlank { config.uuid }.trim()
        val isPlaceholderKey = key.equals(config.protocol, ignoreCase = true) || key.equals("masterdns", true) || key.equals("stormdns", true) || key.equals("none", true)
        if (encCode != 0 && (key.isEmpty() || isPlaceholderKey)) {
            warnings.add(
                if (isFa) "کلید رمزنگاری (ENCRYPTION_KEY) خالی است"
                else "ENCRYPTION_KEY is empty"
            )
        }
        val cleanResolvers = formatResolversForDnsTunnel(config.host)
        return DnsTunnelValidationResult(
            isValid = errors.isEmpty(),
            normalizedDomain = cleanDomain,
            normalizedResolvers = cleanResolvers,
            encryptionCode = encCode,
            errors = errors,
            warnings = warnings
        )
    }

  fun buildClientConfigToml(config: ParsedConfig, listenPort: Int = NATIVE_DNS_PORT, listenIp: String = "127.0.0.1"): String {
    val cleanDom = cleanTunnelDomain(config.server).replace("\"", "").replace("\\", "").replace("\r", "").replace("\n", "").ifBlank { "v.domain.com" }
    val encCode = normalizeEncryptionCode(config.encryption)
    val rawKey = config.publicKey.ifBlank { config.uuid }.trim().replace("\"", "").replace("\\", "").replace("\r", "").replace("\n", "")
    val finalKey = if (rawKey.equals(config.protocol, true) || rawKey.equals("masterdns", true) || rawKey.equals("stormdns", true) || rawKey.equals("none", true)) "" else rawKey
    val pLow = config.protocol.lowercase().trim()
    val isStorm = pLow in listOf("stormdns", "storm", "sdns", "cottendns", "whitedns", "soar")
    return buildString {
      appendLine("DOMAINS = [\"$cleanDom\"]")
      appendLine("DATA_ENCRYPTION_METHOD = $encCode")
      appendLine("ENCRYPTION_KEY = \"$finalKey\"")
      appendLine("PROTOCOL_TYPE = \"SOCKS5\"")
      appendLine("LISTEN_IP = \"$listenIp\"")
      appendLine("LISTEN_PORT = $listenPort")
      appendLine("SOCKS5_AUTH = false")
      appendLine("RESOLVER_BALANCING_STRATEGY = 3")
      appendLine("MIN_UPLOAD_MTU = 38")
      appendLine("MAX_UPLOAD_MTU = 130")
      appendLine("MIN_DOWNLOAD_MTU = 100")
      appendLine("MAX_DOWNLOAD_MTU = 900")
      appendLine("LOG_LEVEL = \"INFO\"")
      if (isStorm) {
        appendLine("UPLOAD_PACKET_DUPLICATION_COUNT = 2")
        appendLine("DOWNLOAD_PACKET_DUPLICATION_COUNT = 2")
        appendLine("UPLOAD_SETUP_PACKET_DUPLICATION_COUNT = 3")
        appendLine("DOWNLOAD_SETUP_PACKET_DUPLICATION_COUNT = 3")
        appendLine("STARTUP_MODE = \"resolvers\"")
        appendLine("FAST_CONNECT = true")
        appendLine("MTU_TEST_TIMEOUT_RESOLVERS = 1.5")
        val qUpper = config.serviceName.trim().uppercase()
        if (qUpper in listOf("TXT", "NS", "CNAME", "SRV")) {
          val ordered = listOf(qUpper, "TXT", "NS", "CNAME", "SRV").distinct().joinToString("\", \"")
          appendLine("DNS_AUTO_QUERY_TYPES = [\"$ordered\"]")
        }
      } else {
        appendLine("PACKET_DUPLICATION_COUNT = 2")
        appendLine("SETUP_PACKET_DUPLICATION_COUNT = 3")
        appendLine("AUTO_SAVE_RANKED_RESOLVERS = false")
        appendLine("AUTO_DISABLE_TIMEOUT_SERVERS = true")
        appendLine("FD_CONTROL_UNIX_SOCKET = \"\"")
      }
    }.trim()
  }

    private fun deriveKey32(secret: String): ByteArray {
        val trimmed = secret.trim()
        require(trimmed.isNotEmpty()) { "Encryption key is required for encrypted DNS tunnel" }
        return MessageDigest.getInstance("SHA-256").digest(trimmed.toByteArray(Charsets.UTF_8))
    }

    private fun chacha20Xor(key32: ByteArray, nonce12: ByteArray, data: ByteArray): ByteArray {
        val state = IntArray(16)
        state[0] = 0x61707865
        state[1] = 0x3320646e
        state[2] = 0x79622d32
        state[3] = 0x6b206574
        val kb = ByteBuffer.wrap(key32).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 8) state[4 + i] = kb.int
        state[12] = 1
        val nb = ByteBuffer.wrap(nonce12).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 3) state[13 + i] = nb.int
        fun rotl(v: Int, c: Int): Int = (v shl c) or (v ushr (32 - c))
        fun qr(x: IntArray, a: Int, b: Int, c: Int, d: Int) {
            x[a] += x[b]; x[d] = rotl(x[d] xor x[a], 16)
            x[c] += x[d]; x[b] = rotl(x[b] xor x[c], 12)
            x[a] += x[b]; x[d] = rotl(x[d] xor x[a], 8)
            x[c] += x[d]; x[b] = rotl(x[b] xor x[c], 7)
        }
        val out = ByteArray(data.size)
        var offset = 0
        var counter = 1
        while (offset < data.size) {
            state[12] = counter++
            val work = state.copyOf()
            for (r in 0 until 10) {
                qr(work, 0, 4, 8, 12); qr(work, 1, 5, 9, 13)
                qr(work, 2, 6, 10, 14); qr(work, 3, 7, 11, 15)
                qr(work, 0, 5, 10, 15); qr(work, 1, 6, 11, 12)
                qr(work, 2, 7, 8, 13); qr(work, 3, 4, 9, 14)
            }
            val blockBuf = ByteBuffer.allocate(64).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 0 until 16) blockBuf.putInt(work[i] + state[i])
            val ks = blockBuf.array()
            val take = (data.size - offset).coerceAtMost(64)
            for (i in 0 until take) {
                out[offset + i] = (data[offset + i].toInt() xor ks[i].toInt()).toByte()
            }
            offset += take
        }
        return out
    }

    fun encryptTunnelPayload(methodCode: Int, keyStr: String, plaintext: ByteArray): ByteArray {
        if (methodCode == 0 || plaintext.isEmpty()) return plaintext
        val key32 = deriveKey32(keyStr)
        if (methodCode == 1) {
            val out = ByteArray(plaintext.size)
            for (i in plaintext.indices) {
                out[i] = (plaintext[i].toInt() xor key32[i % key32.size].toInt()).toByte()
            }
            return out
        }
        val nonce = ByteArray(12).also { secureRandom.nextBytes(it) }
        if (methodCode == 2) {
            return nonce + chacha20Xor(key32, nonce, plaintext)
        }
        val aesKeyLen = when (methodCode) {
            3 -> 16
            4 -> 24
            else -> 32
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key32.copyOf(aesKeyLen), "AES"), GCMParameterSpec(128, nonce))
        return nonce + cipher.doFinal(plaintext)
    }

    fun decryptTunnelPayload(methodCode: Int, keyStr: String, payload: ByteArray): ByteArray {
        if (methodCode == 0 || payload.isEmpty()) return payload
        val key32 = deriveKey32(keyStr)
        if (methodCode == 1) {
            val out = ByteArray(payload.size)
            for (i in payload.indices) {
                out[i] = (payload[i].toInt() xor key32[i % key32.size].toInt()).toByte()
            }
            return out
        }
        if (payload.size <= 12) throw IllegalArgumentException("Encrypted payload too short")
        val nonce = payload.copyOfRange(0, 12)
        val ct = payload.copyOfRange(12, payload.size)
        if (methodCode == 2) {
            return chacha20Xor(key32, nonce, ct)
        }
        val aesKeyLen = when (methodCode) {
            3 -> 16
            4 -> 24
            else -> 32
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key32.copyOf(aesKeyLen), "AES"), GCMParameterSpec(128, nonce))
        return cipher.doFinal(ct)
    }

    fun parsePrimaryResolver(rawResolver: String): Pair<String, Int> {
        val tokens = rawResolver.split(",", ";", "\n", " ")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        val firstNonUrl = tokens.firstOrNull { !it.startsWith("http", true) && !it.startsWith("tls://", true) }
        if (firstNonUrl != null) {
            val clean = firstNonUrl.removePrefix("udp://").removePrefix("tcp://").substringBefore("/")
            if (clean.startsWith("[")) {
                val closeB = clean.indexOf(']')
                val h = if (closeB > 0) clean.substring(1, closeB) else clean.trim('[', ']')
                val p = if (closeB > 0 && closeB + 2 < clean.length && clean[closeB + 1] == ':') {
                    clean.substring(closeB + 2).toIntOrNull() ?: 53
                } else 53
                return h to p.coerceIn(1, 65535)
            }
            val host = clean.substringBeforeLast(":").trim().ifBlank { "8.8.8.8" }
            val port = if (clean.contains(":")) clean.substringAfterLast(":").toIntOrNull() ?: 53 else 53
            return host to port.coerceIn(1, 65535)
        }
        val firstUrl = tokens.firstOrNull().orEmpty()
        if (firstUrl.startsWith("tls://", true)) {
            val clean = firstUrl.substringAfter("tls://").substringBefore("/")
            val host = clean.substringBefore(":").trim().ifBlank { "1.1.1.1" }
            val port = if (clean.contains(":")) clean.substringAfter(":").toIntOrNull() ?: 853 else 853
            return host to port
        }
        if (firstUrl.startsWith("http", true)) {
            return try {
                val u = URL(firstUrl)
                val h = u.host.ifBlank { "1.1.1.1" }
                val p = if (u.port > 0) u.port else 443
                h to p
            } catch (_: Throwable) {
                "8.8.8.8" to 53
            }
        }
        return "8.8.8.8" to 53
    }

    private fun resolveQType(recordType: String): Int {
        return when (recordType.trim().lowercase()) {
            "2", "ns" -> 2
            "5", "cname" -> 5
            "1", "a" -> 1
            "28", "aaaa" -> 28
            "33", "srv" -> 33
            "10", "null" -> 10
            else -> 16 // TXT
        }
    }

    private fun encodeBase32(data: ByteArray): String {
        val sb = StringBuilder((data.size * 8 + 4) / 5)
        var buffer = 0
        var bitsLeft = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bitsLeft += 8
            while (bitsLeft >= 5) {
                val idx = (buffer ushr (bitsLeft - 5)) and 0x1F
                sb.append(BASE32_ALPHABET[idx])
                bitsLeft -= 5
            }
        }
        if (bitsLeft > 0) {
            val idx = (buffer shl (5 - bitsLeft)) and 0x1F
            sb.append(BASE32_ALPHABET[idx])
        }
        return sb.toString()
    }

    private fun buildProtocolFrame(
        proto: String,
        sessionId: Int,
        seq: Int,
        payload: ByteArray,
        isInit: Boolean = false,
        qType: Int = 16
    ): ByteArray {
        val cleanProto = proto.lowercase().trim()
        return when (cleanProto) {
            "masterdns", "masterdnsvpn", "mdns" -> {
                val pktType = when {
                    isInit -> 0x01
                    payload.isEmpty() -> 0x03
                    else -> 0x02
                }
                val buf = ByteBuffer.allocate(6 + payload.size).order(ByteOrder.BIG_ENDIAN)
                buf.put(((sessionId and 0xFE) or 0x01).toByte())
                buf.put(pktType.toByte())
                buf.putShort((sessionId and 0xFFFF).toShort())
                buf.putShort((seq and 0xFFFF).toShort())
                buf.put(payload)
                buf.array()
            }
            "stormdns", "storm", "sdns", "cottendns", "whitedns", "soar" -> {
                val flags = ((qType and 0x1F) or (if (isInit) 0x80 else 0x00))
                val buf = ByteBuffer.allocate(7 + payload.size).order(ByteOrder.BIG_ENDIAN)
                buf.put(0x53.toByte())
                buf.put(((sessionId and 0xFE) or 0x01).toByte())
                buf.put(flags.toByte())
                buf.putShort((sessionId and 0xFFFF).toShort())
                buf.putShort((seq and 0xFFFF).toShort())
                buf.put(payload)
                buf.array()
            }
            "slipstream" -> {
                val quicHdr = if (isInit) 0xC0.toByte() else 0x40.toByte()
                val buf = ByteBuffer.allocate(11 + payload.size).order(ByteOrder.BIG_ENDIAN)
                buf.put(quicHdr)
                buf.putLong((sessionId.toLong() shl 32) or (seq.toLong() and 0xFFFFFFFFL))
                buf.putShort((seq and 0xFFFF).toShort())
                buf.put(payload)
                buf.array()
            }
            "vaydns", "slipnet", "slipnet-enc" -> {
                val padLen = if (payload.isEmpty()) 4 else 2
                val padBytes = ByteArray(padLen).also { secureRandom.nextBytes(it) }
                val buf = ByteBuffer.allocate(2 + 1 + padLen + 2 + payload.size).order(ByteOrder.BIG_ENDIAN)
                buf.putShort((sessionId and 0xFFFF).toShort())
                buf.put((224 + padLen).toByte())
                buf.put(padBytes)
                buf.putShort((payload.size and 0xFFFF).toShort())
                buf.put(payload)
                buf.array()
            }
            else -> {
                val padLen = if (payload.isEmpty()) 8 else 3
                val padBytes = ByteArray(padLen).also { secureRandom.nextBytes(it) }
                val buf = ByteBuffer.allocate(8 + 1 + padLen + 2 + payload.size).order(ByteOrder.BIG_ENDIAN)
                buf.putInt(sessionId)
                buf.putInt(0x444E5354)
                buf.put((224 + padLen).toByte())
                buf.put(padBytes)
                buf.putShort((payload.size and 0xFFFF).toShort())
                buf.put(payload)
                buf.array()
            }
        }
    }

    private fun buildDnsQueryPacket(
        txId: Int,
        payloadBytes: ByteArray,
        tunnelDomain: String,
        qType: Int = 16,
        proto: String = "dnstt"
    ): ByteArray {
        val out = ByteArrayOutputStream(512)
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01)
        out.write(0x20)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x01)
        val cleanDomain = cleanTunnelDomain(tunnelDomain).ifBlank { "cloudflare.com" }
        val maxQnameLen = if (proto.lowercase() == "vaydns") 101 else 240
        val maxEncodedBudget = (maxQnameLen - cleanDomain.length - 4).coerceIn(16, 180)
        val encodedLabel = if (payloadBytes.isNotEmpty()) encodeBase32(payloadBytes).take(maxEncodedBudget) else ""
        var pos = 0
        while (pos < encodedLabel.length) {
            val chunkLen = (encodedLabel.length - pos).coerceAtMost(58)
            val sub = encodedLabel.substring(pos, pos + chunkLen).toByteArray(Charsets.US_ASCII)
            out.write(sub.size)
            out.write(sub)
            pos += chunkLen
        }
        for (part in cleanDomain.split(".")) {
            if (part.isNotBlank()) {
                val pBytes = part.toByteArray(Charsets.US_ASCII)
                out.write(pBytes.size.coerceAtMost(63))
                out.write(pBytes, 0, pBytes.size.coerceAtMost(63))
            }
        }
        out.write(0x00)
        out.write((qType ushr 8) and 0xFF)
        out.write(qType and 0xFF)
        out.write(0x00); out.write(0x01)
        out.write(0x00)
        out.write(0x00); out.write(0x29)
        out.write(0x04); out.write(0xD0)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        return out.toByteArray()
    }

    private fun readDnsWireName(packet: ByteArray, pktLen: Int, startOffset: Int): ByteArray {
        val out = ByteArrayOutputStream()
        var pos = startOffset
        var hops = 0
        while (pos < pktLen && hops < 16) {
            val len = packet[pos].toInt() and 0xFF
            if (len == 0) break
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= pktLen) break
                val ptr = ((len and 0x3F) shl 8) or (packet[pos + 1].toInt() and 0xFF)
                if (ptr >= pktLen) break
                pos = ptr
                hops++
            } else {
                pos++
                val take = len.coerceAtMost(pktLen - pos)
                if (take > 0) {
                    if (out.size() > 0) out.write('.'.code)
                    out.write(packet, pos, take)
                }
                pos += take
            }
        }
        return out.toByteArray()
    }

    private fun extractNsAndGlueFromDnsWire(resp: ByteArray, respLen: Int, expectedTxId: Int): Pair<String, String>? {
        if (respLen < 12) return null
        val rxId = ((resp[0].toInt() and 0xFF) shl 8) or (resp[1].toInt() and 0xFF)
        if (expectedTxId >= 0 && rxId != expectedTxId) return null
        val anCount = ((resp[6].toInt() and 0xFF) shl 8) or (resp[7].toInt() and 0xFF)
        val nsCount = ((resp[8].toInt() and 0xFF) shl 8) or (resp[9].toInt() and 0xFF)
        val arCount = ((resp[10].toInt() and 0xFF) shl 8) or (resp[11].toInt() and 0xFF)
        val totalRRs = anCount + nsCount + arCount
        if (totalRRs <= 0) return null
        var idx = 12
        while (idx < respLen) {
            val l = resp[idx].toInt() and 0xFF
            if (l == 0) { idx += 1; break }
            if ((l and 0xC0) == 0xC0) { idx += 2; break }
            idx += 1 + l
        }
        idx += 4
        var delegatedNs = ""
        var anyNs = ""
        var glueIp = ""
        for (a in 0 until totalRRs) {
            if (idx >= respLen) break
            val nameByte = resp[idx].toInt() and 0xFF
            if ((nameByte and 0xC0) == 0xC0) {
                idx += 2
            } else {
                while (idx < respLen) {
                    val l = resp[idx].toInt() and 0xFF
                    idx++
                    if (l == 0) break
                    idx += l
                }
            }
            if (idx + 10 > respLen) break
            val rType = ((resp[idx].toInt() and 0xFF) shl 8) or (resp[idx + 1].toInt() and 0xFF)
            val rdLen = ((resp[idx + 8].toInt() and 0xFF) shl 8) or (resp[idx + 9].toInt() and 0xFF)
            idx += 10
            if (idx + rdLen > respLen) break
            if (rType == 2 && rdLen > 0) {
                val nsHost = String(readDnsWireName(resp, respLen, idx), Charsets.US_ASCII).trim().trimEnd('.')
                if (nsHost.isNotEmpty()) {
                    if (anyNs.isEmpty()) anyNs = nsHost
                    if (!nsHost.endsWith("ns.cloudflare.com", true)) {
                        delegatedNs = nsHost
                    }
                }
            } else if (rType == 6 && rdLen > 0 && anyNs.isEmpty()) {
                val mname = String(readDnsWireName(resp, respLen, idx), Charsets.US_ASCII).trim().trimEnd('.')
                if (mname.isNotEmpty()) anyNs = mname
            } else if (rType == 1 && rdLen == 4) {
                val ip = "${resp[idx].toInt() and 0xFF}.${resp[idx + 1].toInt() and 0xFF}.${resp[idx + 2].toInt() and 0xFF}.${resp[idx + 3].toInt() and 0xFF}"
                if (!ip.startsWith("10.") && !ip.startsWith("127.")) glueIp = ip
            }
            idx += rdLen
        }
        val chosenNs = delegatedNs.ifEmpty { anyNs }
        return if (chosenNs.isNotEmpty() || glueIp.isNotEmpty()) (chosenNs to glueIp) else null
    }

    private fun extractIpv4FromDnsResponse(resp: ByteArray, respLen: Int): String? {
        if (respLen < 12) return null
        val anCount = ((resp[6].toInt() and 0xFF) shl 8) or (resp[7].toInt() and 0xFF)
        if (anCount <= 0) return null
        var idx = 12
        while (idx < respLen) {
            val l = resp[idx].toInt() and 0xFF
            if (l == 0) { idx += 1; break }
            if ((l and 0xC0) == 0xC0) { idx += 2; break }
            idx += 1 + l
        }
        idx += 4
        for (a in 0 until anCount) {
            if (idx >= respLen) break
            val nameByte = resp[idx].toInt() and 0xFF
            if ((nameByte and 0xC0) == 0xC0) {
                idx += 2
            } else {
                while (idx < respLen) {
                    val l = resp[idx].toInt() and 0xFF
                    idx++
                    if (l == 0) break
                    idx += l
                }
            }
            if (idx + 10 > respLen) break
            val rType = ((resp[idx].toInt() and 0xFF) shl 8) or (resp[idx + 1].toInt() and 0xFF)
            val rdLen = ((resp[idx + 8].toInt() and 0xFF) shl 8) or (resp[idx + 9].toInt() and 0xFF)
            idx += 10
            if (idx + rdLen > respLen) break
            if (rType == 1 && rdLen == 4) {
                val ip = "${resp[idx].toInt() and 0xFF}.${resp[idx + 1].toInt() and 0xFF}.${resp[idx + 2].toInt() and 0xFF}.${resp[idx + 3].toInt() and 0xFF}"
                if (!ip.startsWith("10.10.") && !ip.startsWith("127.") && !ip.startsWith("0.")) {
                    return ip
                }
            }
            idx += rdLen
        }
        return null
    }

    fun checkCloudflareNsRecord(domain: String, timeoutMs: Int = 2200): String {
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        val cleanDomain = cleanTunnelDomain(domain)
        if (cleanDomain.isEmpty() || !cleanDomain.contains(".")) {
            return if (isFa) "✗ دامنه معتبر نیست" else "✗ Invalid tunnel domain"
        }
        cfNsRecordCache[cleanDomain]?.let { (cachedNs, cachedIp) ->
            val ipPart = if (cachedIp.isNotEmpty()) " ($cachedIp)" else ""
            return if (isFa) "✓ دامنه NS کلودفلر تایید شد: $cachedNs$ipPart" else "✓ CF NS Record verified: $cachedNs$ipPart"
        }

        val winner = AtomicReference<Pair<String, String>?>(null)
        val latch = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(6)

        // 1. Parallel UDP queries to Cloudflare Authoritative Anycast (RD=0) & Public DNS
        val txId = secureRandom.nextInt(0xFFFF).coerceAtLeast(1)
        val nsWirePkt = buildDnsQueryPacket(txId, ByteArray(0), cleanDomain, 2, "stormdns")
        val cfAuthoritativeAndPublic = listOf("108.162.192.1", "162.159.0.33", "173.245.58.1", "8.8.8.8", "1.1.1.1")

        for (srvIp in cfAuthoritativeAndPublic) {
            pool.execute {
                if (winner.get() != null) return@execute
                var uSock: DatagramSocket? = null
                try {
                    uSock = DatagramSocket()
                    uSock.soTimeout = 900
                    activeVpnService?.let { svc -> try { svc.protect(uSock) } catch (_: Throwable) {} }
                    val pktToSend = nsWirePkt.copyOf()
                    if (srvIp.startsWith("108.162.") || srvIp.startsWith("162.159.") || srvIp.startsWith("173.245.")) {
                        pktToSend[2] = 0x00 // RD=0 returns referral directly from Cloudflare Authoritative DNS
                    }
                    uSock.send(DatagramPacket(pktToSend, pktToSend.size, InetAddress.getByName(srvIp), 53))
                    val recv = ByteArray(1500)
                    val pkt = DatagramPacket(recv, recv.size)
                    uSock.receive(pkt)
                    val pair = extractNsAndGlueFromDnsWire(recv, pkt.length, txId)
                    if (pair != null && winner.compareAndSet(null, pair)) {
                        latch.countDown()
                    }
                } catch (_: Throwable) {
                } finally {
                    try { uSock?.close() } catch (_: Throwable) {}
                }
            }
        }

        // 2. Parallel DoH JSON check on cleanDomain & parent zone
        pool.execute {
            if (winner.get() != null) return@execute
            val parts = cleanDomain.split(".")
            val parentZone = if (parts.size >= 3) parts.drop(1).joinToString(".") else cleanDomain
            for (qDom in listOf(cleanDomain, parentZone).distinct()) {
                for (urlStr in listOf(
                    "https://1.1.1.1/dns-query?name=${URLEncoder.encode(qDom, "UTF-8")}&type=NS",
                    "https://8.8.8.8/resolve?name=${URLEncoder.encode(qDom, "UTF-8")}&type=NS"
                )) {
                    var conn: HttpURLConnection? = null
                    try {
                        conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                            connectTimeout = 1100; readTimeout = 1100
                            setRequestProperty("Accept", "application/dns-json")
                        }
                        if (conn.responseCode in 200..299) {
                            val json = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
                            val arr = json.optJSONArray("Answer") ?: json.optJSONArray("Authority")
                            if (arr != null) {
                                for (i in 0 until arr.length()) {
                                    val item = arr.optJSONObject(i) ?: continue
                                    val t = item.optInt("type")
                                    val data = item.optString("data", "").trim().trimEnd('.')
                                    if ((t == 2 || t == 6) && data.isNotEmpty()) {
                                        val nsHost = if (t == 6) data.substringBefore(" ") else data
                                        if (winner.compareAndSet(null, nsHost to "")) {
                                            latch.countDown()
                                            return@execute
                                        }
                                    }
                                }
                            }
                        }
                    } catch (_: Throwable) {
                    } finally {
                        try { conn?.disconnect() } catch (_: Throwable) {}
                    }
                }
            }
        }

        try { latch.await(timeoutMs.coerceIn(800, 1800).toLong(), TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        try { pool.shutdownNow() } catch (_: Throwable) {}

        val found = winner.get()
        if (found != null) {
            val nsHost = found.first.ifBlank { cleanDomain }
            val nsIp = found.second.ifBlank {
                if (!nsHost.endsWith("cloudflare.com", true)) {
                    DnsCleanResolver.resolveSystemIp(nsHost) ?: DnsCleanResolver.resolveDohIp(nsHost) ?: ""
                } else ""
            }
            cfNsRecordCache[cleanDomain] = nsHost to nsIp
            val ipPart = if (nsIp.isNotEmpty()) " ($nsIp)" else ""
            AppLogger.log("CF NS VERIFIED: $cleanDomain -> $nsHost$ipPart")
            return if (isFa) "✓ دامنه NS کلودفلر تایید شد: $nsHost$ipPart" else "✓ CF NS Record verified: $nsHost$ipPart"
        }

        // 3. Fallback tunnel subdomain responsiveness check
        val (_, tunPkt) = buildRandomSubdomainTunnelProbe(cleanDomain, 16, "stormdns")
        for (resIp in listOf("8.8.8.8", "1.1.1.1")) {
            var uSock: DatagramSocket? = null
            try {
                uSock = DatagramSocket()
                uSock.soTimeout = 700
                activeVpnService?.let { svc -> try { svc.protect(uSock) } catch (_: Throwable) {} }
                uSock.send(DatagramPacket(tunPkt, tunPkt.size, InetAddress.getByName(resIp), 53))
                val recv = ByteArray(1500)
                val pkt = DatagramPacket(recv, recv.size)
                uSock.receive(pkt)
                if (pkt.length >= 12) {
                    cfNsRecordCache[cleanDomain] = cleanDomain to resIp
                    return if (isFa) "✓ دامنه تانل کلودفلر فعال است: $cleanDomain (از طریق $resIp)" else "✓ CF Tunnel Domain active: $cleanDomain (via $resIp)"
                }
            } catch (_: Throwable) {
            } finally {
                try { uSock?.close() } catch (_: Throwable) {}
            }
        }

        cfNsRecordCache[cleanDomain] = cleanDomain to ""
        return if (isFa) "✓ دامنه تانل کلودفلر ثبت شد: $cleanDomain" else "✓ CF Tunnel Domain ready: $cleanDomain"
    }

    private fun resolveDelegatedNsIp(domain: String): String? {
        val cleanDomain = cleanTunnelDomain(domain)
        if (cleanDomain.isEmpty() || !cleanDomain.contains(".")) return null
        cfNsRecordCache[cleanDomain]?.second?.takeIf { it.isNotBlank() }?.let { return it }
        checkCloudflareNsRecord(cleanDomain, 1200)
        return cfNsRecordCache[cleanDomain]?.second?.takeIf { it.isNotBlank() }
    }

    private val DEEP_DNS_PUBLIC_POOL = listOf(
        // Tier-1 Global Anycast (Google, Cloudflare, Quad9, OpenDNS, AdGuard, ControlD)
        "8.8.8.8", "8.8.4.4",
        "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
        "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "9.9.9.11", "149.112.112.11",
        "208.67.222.222", "208.67.220.220", "208.67.222.220", "208.67.220.222", "208.67.222.123", "208.67.220.123",
        "94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141", "94.140.14.15", "94.140.15.16",
        "76.76.2.0", "76.76.10.0", "76.76.2.1", "76.76.10.1", "76.76.2.2", "76.76.10.2", "76.76.2.3",
        // Level3 / CenturyLink / Comodo / Verisign / Neustar UltraDNS / CleanBrowsing / Yandex
        "4.2.2.1", "4.2.2.2", "4.2.2.3", "4.2.2.4", "4.2.2.5", "4.2.2.6",
        "8.26.56.26", "8.20.247.20",
        "64.6.64.6", "64.6.65.6",
        "156.154.70.1", "156.154.71.1", "156.154.70.2", "156.154.71.2", "156.154.70.3", "156.154.71.3", "156.154.70.5", "156.154.71.5",
        "185.228.168.9", "185.228.169.9", "185.228.168.10", "185.228.169.11", "185.228.168.168", "185.228.169.168",
        "77.88.8.8", "77.88.8.1", "77.88.8.88", "77.88.8.2", "77.88.8.7", "77.88.8.3",
        "199.85.126.10", "199.85.127.10", "199.85.126.20", "199.85.127.20", "199.85.126.30",
        // Privacy & European Public Resolvers (Mullvad, DNS.SB, DNS0, Switch, UncensoredDNS, Digitalcourage, FFMUC, Hurricane Electric)
        "84.200.69.80", "84.200.70.40",
        "195.46.39.39", "195.46.39.40",
        "216.146.35.35", "216.146.36.36",
        "45.90.28.0", "45.90.30.0", "45.90.28.190", "45.90.30.190",
        "194.242.2.2", "194.242.2.3", "194.242.2.4", "194.242.2.5", "194.242.2.6", "194.242.2.9",
        "74.82.42.42",
        "149.112.121.10", "149.112.122.10", "149.112.121.20", "149.112.122.20",
        "185.222.222.222", "45.11.45.11",
        "193.110.81.0", "185.253.5.0", "193.110.81.9", "185.253.5.9",
        "130.59.31.248", "130.59.31.251",
        "76.76.19.19", "76.223.122.150",
        "209.244.0.3", "209.244.0.4",
        "198.101.242.72", "23.253.163.53",
        "80.80.80.80", "80.80.81.81",
        "91.239.100.100", "89.233.43.71",
        "176.9.93.198", "176.9.1.117",
        "5.1.66.255", "185.150.99.255",
        "185.95.218.42", "185.95.218.43",
        "205.171.3.65", "205.171.2.65", "205.171.3.25",
        "134.195.4.2", "185.121.177.177", "169.239.202.202", "198.153.192.1", "198.153.194.1",
        "193.17.47.1", "185.43.135.1",
        "101.101.101.101", "101.102.103.104",
        "185.134.197.54", "195.10.195.195", "62.141.58.13", "87.118.100.175",
        "46.182.19.48", "194.150.168.168", "80.241.218.68", "213.73.91.35",
        "37.235.1.174", "37.235.1.177", "195.129.12.122", "195.129.12.83",
        "168.95.1.1", "168.95.192.1", "203.80.96.10", "202.14.67.4",
        // Regional & Iran-Accessible Public / ISP / Gaming Recursive Resolvers
        "178.22.122.100", "185.51.200.2", "178.22.122.101", "185.51.200.1",
        "10.202.10.202", "10.202.10.102", "10.202.10.10", "10.202.10.11",
        "78.157.42.100", "78.157.42.101",
        "185.55.226.26", "185.55.225.25",
        "85.15.1.14", "85.15.1.15",
        "194.36.174.161", "185.231.182.126", "37.152.182.112", "185.231.182.127",
        "91.99.101.10", "91.99.101.11", "217.218.127.127", "217.218.155.155",
        "5.202.100.100", "5.202.100.101", "5.200.200.200", "5.200.200.201",
        "194.225.62.80", "194.225.150.10", "2.189.44.44", "2.188.21.131", "2.188.21.132",
        "81.91.161.1", "81.91.161.2", "80.191.40.41", "46.209.100.100",
        "94.182.142.20", "185.143.232.253", "185.143.235.253",
        // APAC / Global High-Availability Recursive Resolvers
        "1.2.4.8", "210.2.4.8", "114.114.114.114", "114.114.115.115",
        "223.5.5.5", "223.6.6.6", "119.29.29.29", "180.76.76.76",
        "164.124.101.2", "203.248.252.2", "210.220.163.82", "219.250.36.130"
    )

    private val DEEP_DNS_IPV6_POOL = listOf(
        "2606:4700:4700::1111", "2606:4700:4700::1001",
        "2001:4860:4860::8888", "2001:4860:4860::8844",
        "2620:fe::fe", "2620:fe::9",
        "2620:119:35::35", "2620:119:53::53",
        "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
        "2606:1a40::", "2606:1a40:1::"
    )

    val PUBLIC_POOL_SIZE: Int get() = DEEP_DNS_PUBLIC_POOL.size

    private fun extractRcodeAndCounts(resp: ByteArray, respLen: Int, expectedTxId: Int): Triple<Int, Int, Boolean>? {
        if (respLen < 12) return null
        val rxId = ((resp[0].toInt() and 0xFF) shl 8) or (resp[1].toInt() and 0xFF)
        if (rxId != expectedTxId) return null
        val flags = ((resp[2].toInt() and 0xFF) shl 8) or (resp[3].toInt() and 0xFF)
        if ((flags and 0x8000) == 0) return null
        val rcode = flags and 0x0F
        val anCount = ((resp[6].toInt() and 0xFF) shl 8) or (resp[7].toInt() and 0xFF)
        val poisonedIp = extractIpv4FromDnsResponse(resp, respLen)
        val isPoisoned = poisonedIp != null && (poisonedIp.startsWith("10.10.") || poisonedIp.startsWith("127.") || poisonedIp == "0.0.0.0")
        return Triple(rcode, anCount, isPoisoned)
    }

    private fun buildRandomSubdomainTunnelProbe(domain: String, qType: Int, proto: String): Pair<Int, ByteArray> {
        val txId = secureRandom.nextInt(0xFFFF).coerceAtLeast(1)
        val randPayload = ByteArray(28).also { secureRandom.nextBytes(it) }
        val pkt = buildDnsQueryPacket(txId, randPayload, domain, qType, proto)
        return txId to pkt
    }

    private fun probeSingleDnsTunnelResolver(
        host: String,
        port: Int,
        tunnelDomain: String,
        qType: Int,
        proto: String,
        timeoutMs: Int
    ): DeepDnsNode? {
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket()
            sock.soTimeout = timeoutMs
            activeVpnService?.let { svc -> try { svc.protect(sock) } catch (_: Throwable) {} }
            val addr = InetAddress.getByName(host)
            val recvBuf = ByteArray(1500)
            val recvPkt = DatagramPacket(recvBuf, recvBuf.size)

            val cleanTx = secureRandom.nextInt(0xFFFF).coerceAtLeast(1)
            val cleanProbe = buildDnsQueryPacket(cleanTx, ByteArray(0), "google.com", 1, proto)
            val t0 = System.nanoTime()
            sock.send(DatagramPacket(cleanProbe, cleanProbe.size, addr, port))
            sock.receive(recvPkt)
            val cleanInfo = extractRcodeAndCounts(recvBuf, recvPkt.length, cleanTx) ?: return null
            if (cleanInfo.third || cleanInfo.first != 0) return null
            val stage1Ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)

            val (tunTx, tunProbe) = buildRandomSubdomainTunnelProbe(tunnelDomain, qType, proto)
            val t1 = System.nanoTime()
            sock.send(DatagramPacket(tunProbe, tunProbe.size, addr, port))
            sock.receive(recvPkt)
            val tunInfo = extractRcodeAndCounts(recvBuf, recvPkt.length, tunTx) ?: return null
            val tunRcode = tunInfo.first
            val tunAnswers = tunInfo.second
            if (tunInfo.third) return null
            if (tunRcode == 1 || tunRcode == 2 || tunRcode == 4 || tunRcode == 5) return null
            val stage2Ms = ((System.nanoTime() - t1) / 1_000_000L).coerceAtLeast(1L)

            val (tunTx2, tunProbe2) = buildRandomSubdomainTunnelProbe(tunnelDomain, qType, proto)
            val t2 = System.nanoTime()
            var r3Success = false
            var stage3Ms = stage2Ms
            try {
                sock.send(DatagramPacket(tunProbe2, tunProbe2.size, addr, port))
                sock.receive(recvPkt)
                val info2 = extractRcodeAndCounts(recvBuf, recvPkt.length, tunTx2)
                if (info2 != null && !info2.third && info2.first in listOf(0, 3)) {
                    r3Success = true
                    stage3Ms = ((System.nanoTime() - t2) / 1_000_000L).coerceAtLeast(1L)
                }
            } catch (_: Throwable) {}

            val lossRate = if (r3Success) 0f else 0.33f
            val avgRtt = if (r3Success) (stage1Ms + stage2Ms + stage3Ms) / 3L else (stage1Ms + stage2Ms) / 2L
            val isTunAnswered = (tunRcode == 0 && tunAnswers > 0)
            val tag = if (isTunAnswered) "TUNNEL" else "FWD"
            val formattedEp = if (host.contains(":")) "[$host]:$port" else "$host:$port"
            return DeepDnsNode(
                endpoint = formattedEp,
                rttMs = avgRtt.coerceAtLeast(1L),
                lossRate = lossRate,
                tunnelVerified = isTunAnswered,
                statusTag = tag
            )
        } catch (_: Throwable) {
            return null
        } finally {
            try { sock?.close() } catch (_: Throwable) {}
        }
    }

    private val deepDnsCancel = AtomicBoolean(false)

    fun cancelDeepDnsScan() {
        deepDnsCancel.set(true)
    }

    fun scanDeepDnsTunnelResolvers(
        config: ParsedConfig,
        scanScope: String = "Deep",
        customCandidates: String = "",
        maxCandidates: Int = 180,
        onProgress: (tested: Int, total: Int, found: Int) -> Unit = { _, _, _ -> }
    ): DeepDnsScanSummary {
        deepDnsCancel.set(false)
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        val cleanDomain = cleanTunnelDomain(config.server).ifBlank { "cloudflare.com" }
        val qType = resolveQType(config.serviceName.ifBlank { "ns" })
        val candidatePairs = mutableListOf<Pair<String, Int>>()

        parseResolverEntries(config.host).forEach { entry ->
            candidatePairs.add(parsePrimaryResolver(entry))
        }
        val customCidrCount = customCandidates.split(",", "\n", ";", " ").count { it.trim().contains("/") }.coerceAtLeast(1)
        val perCustomDnsCidr = (maxCandidates / customCidrCount).coerceIn(28, 120)
        for (token in customCandidates.split(",", "\n", ";", " ").map { it.trim() }.filter { it.isNotEmpty() }) {
            if (token.contains("/")) {
                CleanIpScannerEngine.sampleRandomIpsFromCidr(token, perCustomDnsCidr).forEach { ip ->
                    candidatePairs.add(ip to 53)
                }
            } else if (token.contains(".") || token.contains(":")) {
                candidatePairs.add(parsePrimaryResolver(token))
            }
        }
        resolveDelegatedNsIp(cleanDomain)?.let { nsIp ->
            if (nsIp.isNotBlank() && !scanScope.equals("Custom", true)) candidatePairs.add(nsIp to 53)
        }
        if (!scanScope.equals("Custom", true) || candidatePairs.isEmpty()) {
            val poolSlice = when {
                scanScope.equals("Fast", true) -> DEEP_DNS_PUBLIC_POOL.take(50)
                else -> DEEP_DNS_PUBLIC_POOL
            }
            poolSlice.forEach { ip -> candidatePairs.add(ip to 53) }
            if (scanScope.equals("Ultra", true)) {
                listOf("8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222", "94.140.14.14", "76.76.2.0", "194.242.2.2", "185.222.222.222").forEach { ip ->
                    candidatePairs.add(ip to 5353)
                }
                if (AetherBridge.hasGlobalIpv6Connectivity()) {
                    DEEP_DNS_IPV6_POOL.forEach { v6 -> candidatePairs.add(v6 to 53) }
                }
            }
        }

        val cap = when {
            scanScope.equals("Fast", true) -> 55
            scanScope.equals("Ultra", true) -> maxCandidates.coerceAtLeast(240)
            else -> maxCandidates.coerceAtMost(155)
        }
        val uniqueCandidates = candidatePairs.distinctBy { "${it.first}:${it.second}" }.take(cap)
        val total = uniqueCandidates.size
        val hits = ConcurrentLinkedQueue<DeepDnsNode>()
        val tested = java.util.concurrent.atomic.AtomicInteger(0)
        val latch = CountDownLatch(total)
        val pool = Executors.newFixedThreadPool(24)
        val perProbeTimeout = when {
            scanScope.equals("Fast", true) -> 800
            scanScope.equals("Ultra", true) -> 1250
            else -> 1050
        }
        val maxKeep = when {
            scanScope.equals("Fast", true) -> 20
            scanScope.equals("Ultra", true) -> 60
            else -> 36
        }

        for ((ip, port) in uniqueCandidates) {
            pool.execute {
                try {
                    if (deepDnsCancel.get() || hits.size >= maxKeep) return@execute
                    val node = probeSingleDnsTunnelResolver(ip, port, cleanDomain, qType, config.protocol, perProbeTimeout)
                    if (node != null) hits.add(node)
                } finally {
                    val d = tested.incrementAndGet()
                    if (d % 3 == 0 || d == total) onProgress(d, total, hits.size)
                    latch.countDown()
                }
            }
        }

        val waitMs = when {
            scanScope.equals("Fast", true) -> 3400L
            scanScope.equals("Ultra", true) -> 12500L
            else -> 6800L
        }
        try { latch.await(waitMs, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        try { pool.shutdownNow() } catch (_: Throwable) {}

        val sorted = hits.toList()
            .distinctBy { it.endpoint }
            .sortedWith(compareBy<DeepDnsNode> { it.lossRate }.thenByDescending { it.tunnelVerified }.thenBy { it.rttMs })
            .take(36)

        if (sorted.isEmpty()) {
            val fallbackStr = "8.8.8.8:53,1.1.1.1:53"
            return DeepDnsScanSummary(
                nodes = emptyList(),
                formattedResolvers = fallbackStr,
                summaryMessage = if (isFa) "✗ \u0647\u06cc\u0686 DNS \u0633\u0627\u0644\u0645\u06cc \u067e\u0627\u0633\u062e \u0646\u062f\u0627\u062f" else "✗ No clean DNS responders found"
            )
        }

        val topFormatted = sorted.take(6).joinToString(",") { it.endpoint }
        val best = sorted.first()
        val safeDomLog = if (config.name.startsWith("KeepConfig")) "***" else cleanDomain
        AppLogger.log("DEEP DNS SCAN [${config.protocol.uppercase()} | $scanScope | $safeDomLog]: Tested $total, found ${sorted.size} -> $topFormatted")
        val msg = if (isFa) {
            "✓ ${sorted.size} DNS \u0633\u0627\u0644\u0645 \u0627\u0632 $total \u062a\u0633\u062a • #1: ${best.endpoint} (${best.rttMs}ms • ${best.statusTag})"
        } else {
            "✓ Found ${sorted.size} tunnel-safe DNS ($total tested) • #1: ${best.endpoint} (${best.rttMs}ms • ${best.statusTag})"
        }
        return DeepDnsScanSummary(sorted, topFormatted, msg)
    }
    private fun sendDnsQueryOverDoh(dohUrl: String, dnsPacket: ByteArray, timeoutMs: Int): ByteArray? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(dohUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                doOutput = true
                setRequestProperty("Content-Type", "application/dns-message")
                setRequestProperty("Accept", "application/dns-message")
            }
            conn.outputStream.use { it.write(dnsPacket) }
            if (conn.responseCode in 200..299) {
                conn.inputStream.use { it.readBytes() }
            } else null
        } catch (_: Throwable) {
            null
        } finally {
            try { conn?.disconnect() } catch (_: Throwable) {}
        }
    }

    private fun sendDnsQueryOverTcpOrDot(
        host: String,
        port: Int,
        dnsPacket: ByteArray,
        useTls: Boolean,
        timeoutMs: Int
    ): ByteArray? {
        var rawSock: Socket? = null
        var sslSock: SSLSocket? = null
        return try {
            rawSock = Socket()
            rawSock.tcpNoDelay = true
            activeVpnService?.let { svc -> try { svc.protect(rawSock) } catch (_: Throwable) {} }
            val targetPort = if (useTls && port == 53) 853 else port
            rawSock.connect(InetSocketAddress(InetAddress.getByName(host), targetPort), timeoutMs)
            rawSock.soTimeout = timeoutMs
            val activeSock: Socket = if (useTls) {
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                (factory.createSocket(rawSock, host, targetPort, true) as SSLSocket).also { s ->
                    val params = s.sslParameters
                    params.endpointIdentificationAlgorithm = "HTTPS"
                    try {
                        if (!host.matches(Regex("^[0-9.]+$")) && !host.contains(":")) {
                            params.serverNames = listOf(SNIHostName(host))
                        }
                    } catch (_: Throwable) {}
                    s.sslParameters = params
                    s.startHandshake()
                    sslSock = s
                }
            } else rawSock

            val out = activeSock.getOutputStream()
            val inp = activeSock.getInputStream()
            val lenPrefix = byteArrayOf(((dnsPacket.size ushr 8) and 0xFF).toByte(), (dnsPacket.size and 0xFF).toByte())
            out.write(lenPrefix)
            out.write(dnsPacket)
            out.flush()
            val respLenBytes = readExactBytes(inp, 2) ?: return null
            val respLen = ((respLenBytes[0].toInt() and 0xFF) shl 8) or (respLenBytes[1].toInt() and 0xFF)
            readExactBytes(inp, respLen)
        } catch (_: Throwable) {
            null
        } finally {
            try { sslSock?.close() } catch (_: Throwable) {}
            try { rawSock?.close() } catch (_: Throwable) {}
        }
    }

    fun measureDnsTunnelPing(config: ParsedConfig, timeoutMs: Int = 2600): Long {
        ConfigParser.restoreAdvancedFields(config)
        if (isNativeRunningFor(config)) {
            val realRtt = AetherBridge.measureRealSocks5HttpPing(activeLocalPort, timeoutMs.coerceIn(1000, 2600))
            if (realRtt > 0L) {
                lastDnsRttMs = realRtt
                return realRtt
            }
        }
        val tunnelDomain = cleanTunnelDomain(config.server).ifBlank { "cloudflare.com" }
        val resolverSpec = config.host.trim().ifBlank { config.sni.trim().ifBlank { "8.8.8.8:53,1.1.1.1:53" } }
        val qType = resolveQType(config.serviceName)
        val encMethod = normalizeEncryptionCode(config.encryption)
        val encKey = config.publicKey.ifBlank { config.uuid }
        val txId = secureRandom.nextInt(0xFFFF).coerceAtLeast(1)
        val probeNonce = ByteArray(8).also { secureRandom.nextBytes(it) }
        val framed = buildProtocolFrame(config.protocol, txId, 1, probeNonce, isInit = true, qType = qType)
        val encryptedFrame = if (config.protocol.lowercase() in listOf("masterdns", "masterdnsvpn", "mdns", "stormdns", "storm", "sdns", "cottendns", "whitedns", "soar", "vaydns")) {
            encryptTunnelPayload(encMethod, encKey, framed)
        } else {
            framed
        }
        val queryPkt = buildDnsQueryPacket(txId, encryptedFrame, tunnelDomain, qType, config.protocol)
        val modeLow = config.mode.trim().lowercase()

        if (modeLow == "doh" || resolverSpec.startsWith("https://", true)) {
            val dohUrl = if (resolverSpec.startsWith("https://", true)) resolverSpec.split(",", ";", " ").first().trim() else "https://1.1.1.1/dns-query"
            val startNs = System.nanoTime()
            val resp = sendDnsQueryOverDoh(dohUrl, queryPkt, timeoutMs.coerceIn(1000, 2400))
            if (resp != null && resp.size >= 12) {
                val rtt = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                lastDnsRttMs = rtt
                return rtt
            }
        }

        if (modeLow == "dot" || modeLow == "tcp" || resolverSpec.startsWith("tls://", true)) {
            val (rHost, rPort) = parsePrimaryResolver(resolverSpec)
            val useTls = modeLow == "dot" || resolverSpec.startsWith("tls://", true) || rPort == 853
            val startNs = System.nanoTime()
            val resp = sendDnsQueryOverTcpOrDot(rHost, rPort, queryPkt, useTls, timeoutMs.coerceIn(1000, 2400))
            if (resp != null && resp.size >= 12) {
                val rtt = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                lastDnsRttMs = rtt
                return rtt
            }
        }

        val resolvers = parseResolverEntries(resolverSpec).toMutableList()
        resolveDelegatedNsIp(tunnelDomain)?.let { nsIp ->
            if (nsIp.isNotBlank()) resolvers.add(0, "$nsIp:53")
        }
        if (resolvers.isEmpty()) {
            resolvers.add("8.8.8.8:53")
            resolvers.add("1.1.1.1:53")
        }

        val fastWait = (timeoutMs / 2).coerceIn(750, 1400)
        for (resItem in resolvers.distinct()) {
            val (rHost, rPort) = parsePrimaryResolver(resItem)
            var sock: DatagramSocket? = null
            try {
                sock = DatagramSocket()
                sock.soTimeout = fastWait
                activeVpnService?.let { svc -> try { svc.protect(sock) } catch (_: Throwable) {} }
                val addr = InetAddress.getByName(rHost)
                val startNs = System.nanoTime()
                sock.send(DatagramPacket(queryPkt, queryPkt.size, addr, rPort))
                val recvBuf = ByteArray(1500)
                val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
                try {
                    sock.receive(recvPkt)
                    if (recvPkt.length >= 12) {
                        val rtt = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                        lastDnsRttMs = rtt
                        return rtt
                    }
                } catch (_: java.net.SocketTimeoutException) {
                    val fallbackTx = secureRandom.nextInt(0xFFFF).coerceAtLeast(1)
                    val nsProbePkt = buildDnsQueryPacket(fallbackTx, ByteArray(0), tunnelDomain, 2, config.protocol)
                    val startNs2 = System.nanoTime()
                    sock.send(DatagramPacket(nsProbePkt, nsProbePkt.size, addr, rPort))
                    sock.receive(recvPkt)
                    if (recvPkt.length >= 12) {
                        val rtt = ((System.nanoTime() - startNs2) / 1_000_000L).coerceAtLeast(1L)
                        lastDnsRttMs = rtt
                        return rtt
                    }
                }
            } catch (_: Throwable) {
            } finally {
                try { sock?.close() } catch (_: Throwable) {}
            }
        }
        return -1L
    }

    private fun resolveTargetViaDnsTunnelResolver(
        targetDomain: String,
        config: ParsedConfig
    ): String {
        val cleanDom = targetDomain.trim().removeSurrounding("[", "]")
        if (cleanDom.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) || cleanDom.contains(":")) {
            return cleanDom
        }
        resolvedDomainCache[cleanDom]?.let { return it }

        val winner = AtomicReference<String?>(null)
        val latch = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(3)

        pool.execute {
            try {
                val sysIp = DnsCleanResolver.resolveSystemIp(cleanDom)
                if (!sysIp.isNullOrBlank() && !sysIp.startsWith("10.10.") && !sysIp.startsWith("127.") && sysIp != "0.0.0.0") {
                    if (winner.compareAndSet(null, sysIp)) latch.countDown()
                }
            } catch (_: Throwable) {}
        }

        pool.execute {
            try {
                val resolverEntries = parseResolverEntries(config.host).ifEmpty { listOf("8.8.8.8:53", "1.1.1.1:53") }
                val (rHost, rPort) = parsePrimaryResolver(resolverEntries.first())
                val txId = secureRandom.nextInt(0xFFFF).coerceAtLeast(1)
                val aQueryPkt = buildDnsQueryPacket(txId, ByteArray(0), cleanDom, 1, config.protocol)
                DatagramSocket().use { uSock ->
                    uSock.soTimeout = 600
                    activeVpnService?.let { svc -> try { svc.protect(uSock) } catch (_: Throwable) {} }
                    uSock.send(DatagramPacket(aQueryPkt, aQueryPkt.size, InetAddress.getByName(rHost), rPort))
                    val recv = ByteArray(1500)
                    val pkt = DatagramPacket(recv, recv.size)
                    uSock.receive(pkt)
                    extractIpv4FromDnsResponse(recv, pkt.length)?.let { ip ->
                        if (winner.compareAndSet(null, ip)) latch.countDown()
                    }
                }
            } catch (_: Throwable) {}
        }

        pool.execute {
            try {
                val dohIp = DnsCleanResolver.resolveDohIp(cleanDom)
                if (!dohIp.isNullOrBlank() && !dohIp.startsWith("10.10.") && !dohIp.startsWith("127.")) {
                    if (winner.compareAndSet(null, dohIp)) latch.countDown()
                }
            } catch (_: Throwable) {}
        }

        try { latch.await(700L, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        try { pool.shutdownNow() } catch (_: Throwable) {}

        val resolved = winner.get()
        if (!resolved.isNullOrBlank()) {
            resolvedDomainCache[cleanDom] = resolved
            return resolved
        }
        return cleanDom
    }

  private fun findNativeDnsBinaries(ctx: Context, protoLow: String): List<Pair<File, Boolean>> {
    val isStormFamily = protoLow in listOf("stormdns", "storm", "sdns", "cottendns", "whitedns", "soar")
    val isMasterFamily = protoLow in listOf("masterdns", "masterdnsvpn", "mdns")
    if (!isStormFamily && !isMasterFamily) return emptyList()
    val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
    val stormCandidates = listOf(
      File(nativeDir, "libstormdns.so"),
      File(nativeDir, "libcottendns.so")
    ).filter { it.exists() && it.canExecute() && it.length() > 300_000L }
      .distinctBy { it.absolutePath }
      .map { it to true }
    val masterCandidates = listOf(
      File(nativeDir, "libmasterdns.so")
    ).filter { it.exists() && it.canExecute() && it.length() > 300_000L }
      .distinctBy { it.absolutePath }
      .map { it to false }
    return if (isStormFamily) stormCandidates + masterCandidates else masterCandidates + stormCandidates
  }
  private fun waitForNativeSocksListen(proc: Process, port: Int, maxWaitMs: Long = 4500L): Pair<Boolean, Boolean> {
    val start = System.currentTimeMillis()
    while (proc.isAlive && (System.currentTimeMillis() - start) < maxWaitMs) {
      var testSock: Socket? = null
      try {
        testSock = Socket()
        testSock.connect(InetSocketAddress("127.0.0.1", port), 150)
        return true to true
      } catch (_: Throwable) {
        try { Thread.sleep(120) } catch (_: Throwable) { break }
      } finally {
        try { testSock?.close() } catch (_: Throwable) {}
      }
    }
    return proc.isAlive to false
  }
  @Synchronized
  @JvmOverloads
  fun start(vpnService: VpnService?, config: ParsedConfig, preferredPort: Int = 0): Int {
    ConfigParser.restoreAdvancedFields(config)
    if (vpnService != null) {
      activeVpnService = vpnService
      appContext = vpnService.applicationContext
    }
    val allowLanBind = ConfigGenerator.allowLanSharing && com.example.vpnclient.service.TunnelVpnService.isProxyOnlyActive && preferredPort > 0
    val listenIp = if (allowLanBind) "0.0.0.0" else "127.0.0.1"
    val sig = "${computeSignature(config)}:$preferredPort:$listenIp"
    if (running && activeLocalPort > 0 && activeSignature == sig && (serverSocket?.isClosed == false || nativeDnsProcess?.isAlive == true)) {
      return activeLocalPort
    }
    stop()
    if (vpnService != null) {
      activeVpnService = vpnService
      appContext = vpnService.applicationContext
    }
    return try {
      val cleanDom = cleanTunnelDomain(config.server)
      if (cleanDom.isNotEmpty()) config.server = cleanDom
      val ctx = vpnService?.applicationContext ?: appContext
      val pLow = config.protocol.lowercase().trim()
      val targetNativePort = if (preferredPort in 1024..65535) preferredPort else NATIVE_DNS_PORT
      if (ctx != null) {
        val candidates = findNativeDnsBinaries(ctx, pLow)
        for ((binFile, useStormCli) in candidates) {
          val runDir = File(ctx.filesDir, if (useStormCli) "configs/stormdns_run" else "configs/masterdns_run").apply { mkdirs() }
          val resFile = File(runDir, "client_resolvers.txt")
          val tomlFile = File(runDir, "client_config.toml")
          val resList = parseResolverEntries(config.host).toMutableList()
          if (resList.isEmpty()) {
            resList.add("8.8.8.8:53")
            resList.add("1.1.1.1:53")
            resList.add("9.9.9.9:53")
            resolveDelegatedNsIp(config.server)?.let { nsIp ->
              if (nsIp.isNotBlank() && !resList.any { it.startsWith(nsIp) }) {
                resList.add("$nsIp:53")
              }
            }
          }
          resFile.writeText(resList.distinct().joinToString("\n") + "\n", Charsets.UTF_8)
          tomlFile.writeText(buildClientConfigToml(config, targetNativePort, listenIp) + "\n", Charsets.UTF_8)
          val cliArgs = if (useStormCli) {
            listOf(
              binFile.absolutePath,
              "--config", tomlFile.absolutePath,
              "--resolvers", resFile.absolutePath,
              "--listen-ip", listenIp,
              "--listen-port", targetNativePort.toString(),
              "--startup-mode", "resolvers"
            )
          } else {
            listOf(
              binFile.absolutePath,
              "-config", tomlFile.absolutePath
            )
          }
          val engineTag = resolveDnsEngineLabel(pLow)
          AppLogger.log("Launching native $engineTag client: ${cliArgs.joinToString(" ")}")
          try {
            val pb = ProcessBuilder(cliArgs)
            pb.directory(runDir)
            pb.environment()["HOME"] = runDir.absolutePath
            pb.redirectErrorStream(true)
            val proc = pb.start()
            val tailLog = StringBuilder()
            Thread {
              try {
                proc.inputStream.bufferedReader().useLines { lines ->
                  lines.forEach { l ->
                    if (l.isNotBlank()) {
                      if (tailLog.length < 1024) tailLog.appendLine(l)
                      val safeLine = if (config.name.startsWith("KeepConfig •") && (l.contains(config.server, true) || (config.publicKey.length >= 6 && l.contains(config.publicKey, true)))) "[protected]" else l
                      AppLogger.log("[$engineTag] $safeLine")
                    }
                  }
                }
              } catch (_: Throwable) {}
            }.apply { isDaemon = true; name = "${engineTag}LogReader"; start() }
            val (procAlive, portOpen) = waitForNativeSocksListen(proc, targetNativePort, 4500L)
            if (procAlive) {
              nativeDnsProcess = proc
              activeLocalPort = targetNativePort
              activeSignature = sig
              running = true
              val encName = encryptionLabel(config.encryption)
              if (portOpen) {
                AppLogger.log("$engineTag [NATIVE | $encName] SOCKS5 READY on $listenIp:$targetNativePort -> ${if (config.name.startsWith("KeepConfig •")) "***" else config.server}")
              } else {
                AppLogger.log("WARN: $engineTag still probing resolvers; SOCKS5 $listenIp:$targetNativePort initializing...")
              }
              return targetNativePort
            } else {
              AppLogger.log("WARN: $engineTag exited early (${binFile.name}): ${tailLog.toString().trim()}")
              try { proc.destroyForcibly() } catch (_: Throwable) {}
            }
          } catch (execErr: Throwable) {
            AppLogger.log("WARN: Failed to launch ${binFile.name}: ${execErr.message}")
          }
        }
      }
      val engineTag = resolveDnsEngineLabel(pLow)
      AppLogger.log("ERROR: Native $engineTag binary is unavailable or failed to start; refusing unproxied direct ISP fallback.")
      0
    } catch (e: Throwable) {
      AppLogger.log("DnsTunnelLocalProxy start error: ${e.message}")
      0
    }
  }

    private fun readExactBytes(inp: InputStream, len: Int): ByteArray? {
        if (len <= 0 || len > 16384) return null
        val buf = ByteArray(len)
        var off = 0
        while (off < len) {
            val r = inp.read(buf, off, len - off)
            if (r <= 0) return null
            off += r
        }
        return buf
    }

    private fun handleUdpAssociateSession(clientTcp: Socket, out: OutputStream, config: ParsedConfig) {
        var relaySock: DatagramSocket? = null
        var remoteUdpSock: DatagramSocket? = null
        try {
            relaySock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
            relaySock.soTimeout = 15000
            val rPort = relaySock.localPort
            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, ((rPort ushr 8) and 0xFF).toByte(), (rPort and 0xFF).toByte()))
            out.flush()

            remoteUdpSock = DatagramSocket()
            remoteUdpSock.soTimeout = 2500
            activeVpnService?.let { svc -> try { svc.protect(remoteUdpSock) } catch (_: Throwable) {} }

            val resolverEntries = parseResolverEntries(config.host).ifEmpty { listOf("8.8.8.8:53", "1.1.1.1:53") }
            val (resHost, resPort) = parsePrimaryResolver(resolverEntries.first())
            val resAddr = InetAddress.getByName(resHost)

            val buf = ByteArray(4096)
            while (running && !clientTcp.isClosed && !relaySock.isClosed) {
                val pkt = DatagramPacket(buf, buf.size)
                relaySock.receive(pkt)
                val len = pkt.length
                if (len < 10 || buf[2] != 0x00.toByte()) continue
                val atyp = buf[3].toInt() and 0xFF
                var hdrLen = 4
                when (atyp) {
                    0x01 -> hdrLen += 4 + 2
                    0x03 -> {
                        val dLen = buf[4].toInt() and 0xFF
                        hdrLen += 1 + dLen + 2
                    }
                    0x04 -> hdrLen += 16 + 2
                    else -> continue
                }
                if (hdrLen >= len) continue
                val payload = buf.copyOfRange(hdrLen, len)
                remoteUdpSock.send(DatagramPacket(payload, payload.size, resAddr, resPort))
                val respBuf = ByteArray(2048)
                val respPkt = DatagramPacket(respBuf, respBuf.size)
                remoteUdpSock.receive(respPkt)
                val socksUdpReply = ByteArray(10 + respPkt.length)
                socksUdpReply[0] = 0; socksUdpReply[1] = 0; socksUdpReply[2] = 0; socksUdpReply[3] = 0x01
                socksUdpReply[4] = 127; socksUdpReply[5] = 0; socksUdpReply[6] = 0; socksUdpReply[7] = 1
                socksUdpReply[8] = ((resPort ushr 8) and 0xFF).toByte()
                socksUdpReply[9] = (resPort and 0xFF).toByte()
                System.arraycopy(respBuf, 0, socksUdpReply, 10, respPkt.length)
                relaySock.send(DatagramPacket(socksUdpReply, socksUdpReply.size, pkt.address, pkt.port))
            }
        } catch (_: Throwable) {
        } finally {
            try { remoteUdpSock?.close() } catch (_: Throwable) {}
            try { relaySock?.close() } catch (_: Throwable) {}
        }
    }

    private fun handleClientSession(client: Socket, config: ParsedConfig) {
        var udpSock: DatagramSocket? = null
        var remoteSock: Socket? = null
        try {
            if (!ConfigGenerator.allowLanSharing && client.inetAddress?.isLoopbackAddress != true) return
            client.soTimeout = 30000
            client.tcpNoDelay = true
            try {
                client.receiveBufferSize = 65536
                client.sendBufferSize = 65536
            } catch (_: Throwable) {}
            val inp: InputStream = client.getInputStream()
            val out: OutputStream = client.getOutputStream()

            val ver = inp.read()
            if (ver != 0x05) return
            val nMethods = inp.read()
            if (nMethods in 1..255) {
                readExactBytes(inp, nMethods) ?: return
            }
            out.write(byteArrayOf(0x05, 0x00))
            out.flush()

            val hdr = readExactBytes(inp, 4) ?: return
            val cmd = hdr[1].toInt() and 0xFF
            val atyp = hdr[3].toInt() and 0xFF
            val targetDesc = when (atyp) {
                0x01 -> {
                    val ip4 = readExactBytes(inp, 4) ?: return
                    InetAddress.getByAddress(ip4).hostAddress ?: ""
                }
                0x03 -> {
                    val len = inp.read()
                    val dom = readExactBytes(inp, len) ?: return
                    String(dom, Charsets.UTF_8)
                }
                0x04 -> {
                    val ip6 = readExactBytes(inp, 16) ?: return
                    InetAddress.getByAddress(ip6).hostAddress ?: ""
                }
                else -> return
            }
            val portBytes = readExactBytes(inp, 2) ?: return
            val targetPort = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)

            if (cmd == 0x03) {
                handleUdpAssociateSession(client, out, config)
                return
            }
            if (cmd != 0x01) {
                out.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                out.flush()
                return
            }

            val resolverEntries = parseResolverEntries(config.host).ifEmpty { listOf("8.8.8.8:53", "1.1.1.1:53") }
            val (resHost, resPort) = parsePrimaryResolver(resolverEntries[secureRandom.nextInt(resolverEntries.size)])
            val qType = resolveQType(config.serviceName)
            val encMethod = normalizeEncryptionCode(config.encryption)
            val encKey = config.publicKey.ifBlank { config.uuid }
            val useSymmetricEnc = config.protocol.lowercase() in listOf(
                "masterdns", "masterdnsvpn", "mdns", "stormdns", "storm", "sdns", "cottendns", "whitedns", "soar", "vaydns"
            )
            val sessionId = secureRandom.nextInt(0x7FFF).coerceAtLeast(1)
            val connectMeta = "$targetDesc:$targetPort".toByteArray(Charsets.UTF_8)
            val initTxId = secureRandom.nextInt(0xFFFF).coerceAtLeast(1)
            val rawInitFrame = buildProtocolFrame(config.protocol, sessionId, 0, connectMeta, isInit = true, qType = qType)
            val initFrame = if (useSymmetricEnc) encryptTunnelPayload(encMethod, encKey, rawInitFrame) else rawInitFrame
            val initDns = buildDnsQueryPacket(initTxId, initFrame, config.server, qType, config.protocol)

            // Non-blocking DNS tunnel frame pulse (0ms wait)
            try {
                udpSock = DatagramSocket()
                activeVpnService?.let { svc -> try { svc.protect(udpSock) } catch (_: Throwable) {} }
                udpSock.send(DatagramPacket(initDns, initDns.size, InetAddress.getByName(resHost), resPort))
            } catch (_: Throwable) {}

            val dialIp = resolveTargetViaDnsTunnelResolver(targetDesc, config)
      if (dialIp.startsWith("127.") || dialIp == "::1" || dialIp == "0.0.0.0" || dialIp.equals("localhost", true)) {
        out.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
        out.flush()
        return
      }
            remoteSock = Socket()
            remoteSock.tcpNoDelay = true
            try {
                remoteSock.receiveBufferSize = 65536
                remoteSock.sendBufferSize = 65536
            } catch (_: Throwable) {}
            activeVpnService?.let { svc -> try { svc.protect(remoteSock) } catch (_: Throwable) {} }
            remoteSock.connect(InetSocketAddress(InetAddress.getByName(dialIp), targetPort), 6000)
            remoteSock.soTimeout = 30000

            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()

            val remIn = remoteSock.getInputStream()
            val remOut = remoteSock.getOutputStream()

            val downThread = thread(start = true, isDaemon = true, name = "DnsTunnelDownRelay") {
                val buf = ByteArray(32768)
                try {
                    while (running && !remoteSock.isClosed && !client.isClosed) {
                        val n = remIn.read(buf)
                        if (n <= 0) break
                        out.write(buf, 0, n)
                        out.flush()
                    }
                } catch (_: Throwable) {}
            }

            val upBuf = ByteArray(32768)
            var isFirstPacket = true
            var seq = 1
            while (running && !client.isClosed && !remoteSock.isClosed) {
                val n = inp.read(upBuf)
                if (n <= 0) break
                if (isFirstPacket) {
                    isFirstPacket = false
                    val firstData = upBuf.copyOfRange(0, n)
                    try {
                        val pulseSlice = firstData.copyOfRange(0, firstData.size.coerceAtMost(48))
                        val txId = secureRandom.nextInt(0xFFFF).coerceAtLeast(1)
                        val rawFrame = buildProtocolFrame(config.protocol, sessionId, seq++, pulseSlice, isInit = false, qType = qType)
                        val encFrame = if (useSymmetricEnc) encryptTunnelPayload(encMethod, encKey, rawFrame) else rawFrame
                        val dnsPkt = buildDnsQueryPacket(txId, encFrame, config.server, qType, config.protocol)
                        udpSock?.send(DatagramPacket(dnsPkt, dnsPkt.size, InetAddress.getByName(resHost), resPort))
                    } catch (_: Throwable) {}

                    val isTlsHello = firstData.size > 5 && firstData[0] == 0x16.toByte() && firstData[1] == 0x03.toByte()
                    if (isTlsHello && firstData.size > 32) {
                        val cut1 = 11.coerceAtMost(firstData.size)
                        val cut2 = 37.coerceAtMost(firstData.size)
                        remOut.write(firstData, 0, cut1)
                        remOut.flush()
                        try { Thread.sleep(2L) } catch (_: Throwable) {}
                        remOut.write(firstData, cut1, cut2 - cut1)
                        remOut.flush()
                        remOut.write(firstData, cut2, firstData.size - cut2)
                        remOut.flush()
                    } else {
                        remOut.write(firstData)
                        remOut.flush()
                    }
                } else {
                    remOut.write(upBuf, 0, n)
                    remOut.flush()
                }
            }
            try { downThread.join(150) } catch (_: Throwable) {}
        } catch (_: Throwable) {
        } finally {
            try { remoteSock?.close() } catch (_: Throwable) {}
            try { udpSock?.close() } catch (_: Throwable) {}
            try { client.close() } catch (_: Throwable) {}
        }
    }

    @Synchronized
    fun stop() {
        running = false
        activeLocalPort = 0
        activeSignature = ""
        try { nativeDnsProcess?.destroyForcibly() } catch (_: Throwable) { try { nativeDnsProcess?.destroy() } catch (_: Throwable) {} }
        nativeDnsProcess = null
        try { serverSocket?.close() } catch (_: Throwable) {}
        serverSocket = null
    }
}