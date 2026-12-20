package com.example.vpnclient.core

import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Base64
import com.example.vpnclient.parser.ParsedConfig
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.TreeMap
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread

data class OvpnProfileData(
    val host: String = "",
    val port: Int = 1194,
    val proto: String = "udp",
    val cipher: String = "AES-256-GCM",
    val authDigest: String = "SHA256",
    val tlsMode: String = "none", // none, tls-auth, tls-crypt
    val keyDirection: Int = 1,
    val caPem: String = "",
    val certPem: String = "",
    val keyPem: String = "",
    val staticKeyHex: String = "",
    val username: String = "",
    val password: String = "",
    val mtu: Int = 1400,
    val compressMode: String = "",
    val verifyServerCert: Boolean = false,
    val rawOvpn: String = ""
)

data class OvpnTunSpec(
    val localIpv4: String,
    val ipv4Prefix: Int,
    val localIpv6: String = "",
    val ipv6Prefix: Int = 64,
    val dnsServers: List<String>,
    val mtu: Int,
    val negotiatedCipher: String,
    val peerId: Int
)

object OpenVpnEngine {
    private const val P_CONTROL_HARD_RESET_CLIENT_V2 = 7
    private const val P_CONTROL_HARD_RESET_SERVER_V2 = 8
    private const val P_CONTROL_V1 = 4
    private const val P_ACK_V1 = 5
    private const val P_DATA_V1 = 6
    private const val P_DATA_V2 = 9

    private val OVPN_PING_PAYLOAD = byteArrayOf(
        0x2a, 0x18, 0x7b, 0xf3.toByte(), 0x64, 0x1e, 0xb4.toByte(), 0xcb.toByte(),
        0x07, 0xed.toByte(), 0x2d, 0x0a, 0x98.toByte(), 0x1f, 0xc7.toByte(), 0x48
    )

    @Volatile var isRunning: Boolean = false
        private set
    @Volatile var activeCipherLabel: String = "AES-256-GCM"
        private set
    @Volatile var activeRemoteEndpoint: String = ""
        private set

    private val stopFlag = AtomicBoolean(false)
    private val sessionSeq = AtomicLong(0L)
    private val txBytesTotal = AtomicLong(0L)
    private val rxBytesTotal = AtomicLong(0L)
    private val lastPolledTx = AtomicLong(0L)
    private val lastPolledRx = AtomicLong(0L)

    @Volatile private var activeUdpSocket: DatagramSocket? = null
    @Volatile private var activeTcpSocket: Socket? = null
    @Volatile private var keepaliveThread: Thread? = null
    @Volatile private var activeTunPfd: ParcelFileDescriptor? = null
    private val secureRandom = SecureRandom()

    fun getVersion(): String = "v2.6.12-kpc"

    fun pollSpeedDelta(): Pair<Long, Long> {
        val curTx = txBytesTotal.get()
        val curRx = rxBytesTotal.get()
        val prevTx = lastPolledTx.getAndSet(curTx)
        val prevRx = lastPolledRx.getAndSet(curRx)
        return (curTx - prevTx).coerceAtLeast(0L) to (curRx - prevRx).coerceAtLeast(0L)
    }

    fun isOpenVpnProfile(raw: String): Boolean {
        val t = raw.trim()
        if (t.isEmpty()) return false
        val low = t.lowercase()
        if (low.startsWith("openvpn://") || low.startsWith("ovpn://")) return true
        val hasRemote = Regex("(?m)^\\s*remote\\s+\\S+").containsMatchIn(t)
        val hasOvpnMarker = low.contains("dev tun") ||
            low.contains("<ca>") ||
            low.contains("<tls-crypt>") ||
            low.contains("<tls-auth>") ||
            (Regex("(?m)^\\s*client\\s*$").containsMatchIn(t) && (low.contains("proto ") || low.contains("cipher ") || low.contains("data-ciphers")))
        return hasRemote && hasOvpnMarker
    }

    fun parseOvpnText(rawText: String, usernameOverride: String = "", passwordOverride: String = ""): OvpnProfileData? {
        val text = rawText.replace("\r\n", "\n").trim()
        if (text.isEmpty()) return null

        fun extractBlock(tag: String): String {
            val openTag = "<$tag>"
            val closeTag = "</$tag>"
            val s = text.indexOf(openTag, ignoreCase = true)
            if (s < 0) return ""
            val e = text.indexOf(closeTag, s + openTag.length, ignoreCase = true)
            if (e < 0) return ""
            return text.substring(s + openTag.length, e).trim()
        }

        var host = ""
        var port = 1194
        var proto = "udp"
        var cipher = "AES-256-GCM"
        var authDigest = "SHA256"
        var tlsMode = "none"
        var keyDir = 1
        var mtu = 1400
        var compressMode = ""
        var verifyServer = false
        var parsedUser = usernameOverride
        var parsedPass = passwordOverride

        val caPem = extractBlock("ca")
        val certPem = extractBlock("cert")
        val keyPem = extractBlock("key")
        val tlsCryptBlock = extractBlock("tls-crypt")
        val tlsAuthBlock = extractBlock("tls-auth")
        var staticKeyHex = ""
        if (tlsCryptBlock.isNotBlank()) {
            tlsMode = "tls-crypt"
            staticKeyHex = extractStaticKeyHex(tlsCryptBlock)
        } else if (tlsAuthBlock.isNotBlank()) {
            tlsMode = "tls-auth"
            staticKeyHex = extractStaticKeyHex(tlsAuthBlock)
        }

        var insideXmlBlock = false
        for (rawLine in text.lines()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue
            if (line.startsWith("</")) { insideXmlBlock = false; continue }
            if (line.startsWith("<") && line.endsWith(">")) { insideXmlBlock = true; continue }
            if (insideXmlBlock) continue

            val cleanLine = line.substringBefore("#").substringBefore(";").trim()
            val parts = cleanLine.split(Regex("\\s+")).filter { it.isNotEmpty() }
            if (parts.isEmpty()) continue
            when (parts[0].lowercase()) {
                "remote" -> {
                    if (host.isEmpty() && parts.size >= 2) {
                        host = parts[1].trim()
                        if (parts.size >= 3) port = parts[2].toIntOrNull()?.takeIf { it in 1..65535 } ?: port
                        if (parts.size >= 4) {
                            val p = parts[3].lowercase()
                            proto = if (p.startsWith("tcp")) "tcp" else "udp"
                        }
                    }
                }
                "port" -> if (parts.size >= 2) port = parts[1].toIntOrNull()?.takeIf { it in 1..65535 } ?: port
                "proto" -> if (parts.size >= 2) {
                    proto = if (parts[1].lowercase().startsWith("tcp")) "tcp" else "udp"
                }
                "data-ciphers", "ncp-ciphers" -> if (parts.size >= 2) {
                    val firstC = parts[1].split(":").firstOrNull { it.isNotBlank() }?.uppercase()
                    if (!firstC.isNullOrBlank()) cipher = firstC
                }
                "cipher" -> if (parts.size >= 2) cipher = parts[1].uppercase()
                "auth" -> if (parts.size >= 2) authDigest = parts[1].uppercase()
                "key-direction" -> if (parts.size >= 2) keyDir = parts[1].toIntOrNull() ?: 1
                "tls-auth" -> {
                    if (tlsMode == "none") tlsMode = "tls-auth"
                    if (parts.size >= 3) keyDir = parts[2].toIntOrNull() ?: keyDir
                }
                "tls-crypt" -> tlsMode = "tls-crypt"
                "tun-mtu" -> if (parts.size >= 2) mtu = parts[1].toIntOrNull()?.coerceIn(1200, 1500) ?: mtu
                "compress", "comp-lzo" -> compressMode = if (parts.size >= 2) parts[1].lowercase() else "lzo"
                "remote-cert-tls" -> verifyServer = true
                "kpc-user" -> if (parsedUser.isBlank() && parts.size >= 2) parsedUser = parts.drop(1).joinToString(" ")
                "kpc-pass" -> if (parsedPass.isBlank() && parts.size >= 2) parsedPass = parts.drop(1).joinToString(" ")
            }
        }

        if (host.isBlank()) return null
        return OvpnProfileData(
            host = host,
            port = port,
            proto = proto,
            cipher = cipher,
            authDigest = authDigest,
            tlsMode = tlsMode,
            keyDirection = keyDir,
            caPem = caPem,
            certPem = certPem,
            keyPem = keyPem,
            staticKeyHex = staticKeyHex,
            username = parsedUser,
            password = parsedPass,
            mtu = mtu,
            compressMode = compressMode,
            verifyServerCert = verifyServer,
            rawOvpn = text
        )
    }

    fun encodeProfileToUri(cfg: ParsedConfig): String {
        val ovpnBody = cfg.ovpnRawProfile.trim().ifBlank { buildMinimalOvpnFromFields(cfg) }
        val bos = ByteArrayOutputStream()
        GZIPOutputStream(bos).use { gz ->
            gz.write(ovpnBody.toByteArray(Charsets.UTF_8))
        }
        val b64 = Base64.encodeToString(bos.toByteArray(), Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        val params = mutableListOf<String>()
        params.add("proto=${cfg.ovpnProto.ifBlank { "udp" }}")
        params.add("cipher=${java.net.URLEncoder.encode(cfg.ovpnCipher.ifBlank { "AES-256-GCM" }, "UTF-8")}")
        params.add("tls=${java.net.URLEncoder.encode(cfg.ovpnTlsMode.ifBlank { "none" }, "UTF-8")}")
        params.add("kd=${cfg.ovpnKeyDirection}")
        if (cfg.ovpnUsername.isNotBlank()) params.add("user=${java.net.URLEncoder.encode(cfg.ovpnUsername, "UTF-8")}")
        if (cfg.ovpnPassword.isNotBlank()) params.add("pass=${java.net.URLEncoder.encode(cfg.ovpnPassword, "UTF-8")}")
        params.add("ovpn=$b64")
        val hostPart = if (cfg.server.contains(":") && !cfg.server.startsWith("[")) "[${cfg.server}]" else cfg.server.trim()
        val remark = if (cfg.name.isNotBlank()) "#" + java.net.URLEncoder.encode(cfg.name.trim(), "UTF-8").replace("+", "%20") else "#OpenVPN-$hostPart"
        return "openvpn://$hostPart:${cfg.port.takeIf { it in 1..65535 } ?: 1194}?${params.joinToString("&")}$remark"
    }

    fun decodeCompressedOvpn(b64: String): String {
        if (b64.isBlank()) return ""
        return try {
            val raw = Base64.decode(b64.trim(), Base64.URL_SAFE or Base64.NO_WRAP)
            GZIPInputStream(ByteArrayInputStream(raw)).use { it.bufferedReader(Charsets.UTF_8).readText() }
        } catch (_: Throwable) {
            try {
                String(Base64.decode(b64.trim(), Base64.DEFAULT), Charsets.UTF_8)
            } catch (_: Throwable) { "" }
        }
    }

    fun buildMinimalOvpnFromFields(cfg: ParsedConfig): String {
        return buildString {
            appendLine("client")
            appendLine("dev tun")
            appendLine("proto ${cfg.ovpnProto.ifBlank { "udp" }}")
            appendLine("remote ${cfg.server.trim()} ${cfg.port.takeIf { it in 1..65535 } ?: 1194}")
            appendLine("resolv-retry infinite")
            appendLine("nobind")
            appendLine("persist-key")
            appendLine("persist-tun")
            appendLine("remote-cert-tls server")
            appendLine("cipher ${cfg.ovpnCipher.ifBlank { "AES-256-GCM" }}")
            appendLine("data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305")
            if (cfg.ovpnUsername.isNotBlank()) appendLine("auth-user-pass")
            appendLine("verb 3")
        }.trim()
    }

    private fun extractStaticKeyHex(block: String): String {
        val sb = StringBuilder()
        for (line in block.lines()) {
            val t = line.trim()
            if (t.isEmpty() || t.startsWith("#") || t.startsWith("-----")) continue
            val clean = t.filter { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
            sb.append(clean)
        }
        return sb.toString()
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        val len = clean.length / 2
        val out = ByteArray(len)
        for (i in 0 until len) {
            out[i] = clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    private fun decodePemSection(pem: String): ByteArray? {
        val lines = pem.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("-----") }
        if (lines.isEmpty()) return null
        return try { Base64.decode(lines.joinToString(""), Base64.DEFAULT) } catch (_: Throwable) { null }
    }

    private fun encodeDerLength(len: Int): ByteArray = when {
        len < 128 -> byteArrayOf(len.toByte())
        len < 256 -> byteArrayOf(0x81.toByte(), len.toByte())
        else -> byteArrayOf(0x82.toByte(), ((len ushr 8) and 0xFF).toByte(), (len and 0xFF).toByte())
    }

    private fun wrapPkcs1RsaToPkcs8(pkcs1: ByteArray): ByteArray {
        val algId = byteArrayOf(
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86.toByte(), 0x48, 0x86.toByte(),
            0xf7.toByte(), 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00
        )
        val version = byteArrayOf(0x02, 0x01, 0x00)
        val octLen = encodeDerLength(pkcs1.size)
        val body = ByteArrayOutputStream()
        body.write(version)
        body.write(algId)
        body.write(0x04)
        body.write(octLen)
        body.write(pkcs1)
        val bodyBytes = body.toByteArray()
        val seq = ByteArrayOutputStream()
        seq.write(0x30)
        seq.write(encodeDerLength(bodyBytes.size))
        seq.write(bodyBytes)
        return seq.toByteArray()
    }

    private fun parsePrivateKeyPem(keyPem: String): PrivateKey? {
        val der = decodePemSection(keyPem) ?: return null
        val isPkcs1Rsa = keyPem.contains("BEGIN RSA PRIVATE KEY", ignoreCase = true)
        val pkcs8Bytes = if (isPkcs1Rsa) wrapPkcs1RsaToPkcs8(der) else der
        for (alg in listOf("RSA", "EC")) {
            try {
                return KeyFactory.getInstance(alg).generatePrivate(PKCS8EncodedKeySpec(pkcs8Bytes))
            } catch (_: Throwable) {}
        }
        return null
    }

    private fun buildSslContext(profile: OvpnProfileData): SSLContext {
        val cf = CertificateFactory.getInstance("X.509")
        val baseTrustManagers: Array<TrustManager> = if (profile.caPem.isNotBlank()) {
            try {
                val caKs = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
                val certs = cf.generateCertificates(ByteArrayInputStream(profile.caPem.toByteArray(Charsets.UTF_8)))
                var idx = 0
                for (c in certs) {
                    caKs.setCertificateEntry("ca_${idx++}", c)
                }
                val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                tmf.init(caKs)
                tmf.trustManagers
            } catch (e: Throwable) {
                AppLogger.log("OPENVPN SECURITY ERROR: Failed to parse inline <ca> certificate: ${e.message}")
                throw IllegalArgumentException("Invalid OpenVPN CA certificate", e)
            }
        } else {
            // Never fall back to Trust-All: use the Android system CA trust store when inline <ca> is omitted.
            val sysTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            sysTmf.init(null as KeyStore?)
            sysTmf.trustManagers
        }

        val delegateX509 = baseTrustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
            ?: throw IllegalStateException("No X509TrustManager available for OpenVPN TLS")

        val enforcedTm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {
                delegateX509.checkClientTrusted(chain, authType)
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = delegateX509.acceptedIssuers
            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {
                if (chain.isNullOrEmpty()) {
                    throw java.security.cert.CertificateException("Empty OpenVPN server certificate chain")
                }
                delegateX509.checkServerTrusted(chain, authType)
                if (profile.verifyServerCert) {
                    val leaf = chain[0]
                    if (leaf.basicConstraints >= 0) {
                        throw java.security.cert.CertificateException("OpenVPN server cert must be an end-entity certificate")
                    }
                    val eku = leaf.extendedKeyUsage
                    if (eku != null && !eku.contains("1.3.6.1.5.5.7.3.1")) {
                        throw java.security.cert.CertificateException("OpenVPN remote-cert-tls server failed: missing serverAuth EKU")
                    }
                }
            }
        }

        val keyManagers = if (profile.certPem.isNotBlank() && profile.keyPem.isNotBlank()) {
            try {
                val clientCert = cf.generateCertificate(ByteArrayInputStream(profile.certPem.toByteArray(Charsets.UTF_8))) as X509Certificate
                val privKey = parsePrivateKeyPem(profile.keyPem)
                if (privKey != null) {
                    val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
                    ks.setKeyEntry("client", privKey, charArrayOf(), arrayOf(clientCert))
                    val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
                    kmf.init(ks, charArrayOf())
                    kmf.keyManagers
                } else null
            } catch (_: Throwable) { null }
        } else null

        val sslCtx = SSLContext.getInstance("TLS")
        sslCtx.init(keyManagers, arrayOf<TrustManager>(enforcedTm), secureRandom)
        return sslCtx
    }

    private fun hmac(alg: String, key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(alg)
        mac.init(SecretKeySpec(key, alg))
        return mac.doFinal(data)
    }

    private fun pHash(alg: String, secret: ByteArray, seed: ByteArray, outLen: Int): ByteArray {
        val out = ByteArrayOutputStream(outLen + 32)
        var a = hmac(alg, secret, seed)
        while (out.size() < outLen) {
            out.write(hmac(alg, secret, a + seed))
            a = hmac(alg, secret, a)
        }
        return out.toByteArray().copyOf(outLen)
    }

    private fun openvpnPrf(secret: ByteArray, label: String, seed: ByteArray, outLen: Int): ByteArray {
        val half = (secret.size + 1) / 2
        val s1 = secret.copyOfRange(0, half)
        val s2 = secret.copyOfRange(secret.size - half, secret.size)
        val fullSeed = label.toByteArray(Charsets.US_ASCII) + seed
        val md5Part = pHash("HmacMD5", s1, fullSeed, outLen)
        val sha1Part = pHash("HmacSHA1", s2, fullSeed, outLen)
        val out = ByteArray(outLen)
        for (i in 0 until outLen) {
            out[i] = (md5Part[i].toInt() xor sha1Part[i].toInt()).toByte()
        }
        return out
    }

    private fun resolveHmacAlg(digestName: String): Pair<String, Int> = when (digestName.uppercase()) {
        "SHA1" -> "HmacSHA1" to 20
        "SHA384" -> "HmacSHA384" to 48
        "SHA512" -> "HmacSHA512" to 64
        else -> "HmacSHA256" to 32
    }

    private fun wrapControlPacket(
        opcode: Int,
        keyId: Int,
        localSid: ByteArray,
        remoteSid: ByteArray?,
        acks: List<Int>,
        msgPid: Int?,
        payload: ByteArray,
        profile: OvpnProfileData,
        staticKeyBytes: ByteArray?,
        replayPid: Int
    ): ByteArray {
        val opByte = (((opcode and 0x1F) shl 3) or (keyId and 0x07)).toByte()
        val inner = ByteArrayOutputStream(128 + payload.size)
        inner.write(acks.size and 0xFF)
        for (a in acks) {
            inner.write((a ushr 24) and 0xFF); inner.write((a ushr 16) and 0xFF)
            inner.write((a ushr 8) and 0xFF); inner.write(a and 0xFF)
        }
        if (acks.isNotEmpty() && remoteSid != null) inner.write(remoteSid)
        if (msgPid != null) {
            inner.write((msgPid ushr 24) and 0xFF); inner.write((msgPid ushr 16) and 0xFF)
            inner.write((msgPid ushr 8) and 0xFF); inner.write(msgPid and 0xFF)
        }
        if (payload.isNotEmpty()) inner.write(payload)
        val bodyBytes = inner.toByteArray()
        val nowSec = (System.currentTimeMillis() / 1000L).toInt()

        if (profile.tlsMode == "tls-crypt" && staticKeyBytes != null && staticKeyBytes.size >= 256) {
            val encKey = staticKeyBytes.copyOfRange(0, 32)
            val hmacKey = staticKeyBytes.copyOfRange(64, 96)
            val hdr = ByteBuffer.allocate(17).order(ByteOrder.BIG_ENDIAN)
                .put(opByte).put(localSid).putInt(replayPid).putInt(nowSec).array()
            val tag = hmac("HmacSHA256", hmacKey, hdr + bodyBytes)
            val iv = tag.copyOfRange(0, 16)
            val cipher = Cipher.getInstance("AES/CTR/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(encKey, "AES"), IvParameterSpec(iv))
            val enc = cipher.doFinal(bodyBytes)
            return hdr + tag + enc
        }

        if (profile.tlsMode == "tls-auth" && staticKeyBytes != null && staticKeyBytes.size >= 256) {
            val (hAlg, hLen) = resolveHmacAlg(profile.authDigest)
            val hmacOff = if (profile.keyDirection == 1) 192 else 64
            val hmacKey = staticKeyBytes.copyOfRange(hmacOff, hmacOff + hLen)
            val replayBytes = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putInt(replayPid).putInt(nowSec).array()
            val macInput = replayBytes + byteArrayOf(opByte) + localSid + bodyBytes
            val tag = hmac(hAlg, hmacKey, macInput)
            return byteArrayOf(opByte) + localSid + tag + replayBytes + bodyBytes
        }

        return byteArrayOf(opByte) + localSid + bodyBytes
    }

    private data class DecodedControlPacket(
        val opcode: Int,
        val keyId: Int,
        val remoteSid: ByteArray,
        val acks: List<Int>,
        val msgPid: Int?,
        val payload: ByteArray
    )

    private fun unwrapControlPacket(
        raw: ByteArray,
        profile: OvpnProfileData,
        staticKeyBytes: ByteArray?
    ): DecodedControlPacket? {
        if (raw.size < 10) return null
        val opByte = raw[0].toInt() and 0xFF
        val opcode = (opByte ushr 3) and 0x1F
        val keyId = opByte and 0x07
        if (opcode == P_DATA_V1 || opcode == P_DATA_V2) return null
        val remoteSid = raw.copyOfRange(1, 9)

        val body: ByteArray = when {
            profile.tlsMode == "tls-crypt" && staticKeyBytes != null && staticKeyBytes.size >= 256 -> {
                if (raw.size < 17 + 32) return null
                val encKey = staticKeyBytes.copyOfRange(128, 160)
                val hmacKey = staticKeyBytes.copyOfRange(192, 224)
                val hdr = raw.copyOfRange(0, 17)
                val tag = raw.copyOfRange(17, 49)
                val ct = raw.copyOfRange(49, raw.size)
                val iv = tag.copyOfRange(0, 16)
                val cipher = Cipher.getInstance("AES/CTR/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(encKey, "AES"), IvParameterSpec(iv))
                val pt = cipher.doFinal(ct)
                val expectedTag = hmac("HmacSHA256", hmacKey, hdr + pt)
                if (!MessageDigest.isEqual(tag, expectedTag)) return null
                pt
            }
            profile.tlsMode == "tls-auth" && staticKeyBytes != null && staticKeyBytes.size >= 256 -> {
                val (hAlg, hLen) = resolveHmacAlg(profile.authDigest)
                val off = 9 + hLen + 8
                if (raw.size <= off) return null
                val rxTag = raw.copyOfRange(9, 9 + hLen)
                val replayBytes = raw.copyOfRange(9 + hLen, off)
                val payloadBody = raw.copyOfRange(off, raw.size)
                val hmacInOff = if (profile.keyDirection == 1) 64 else 192
                val hmacInKey = staticKeyBytes.copyOfRange(hmacInOff, hmacInOff + hLen)
                val expectedTag = hmac(hAlg, hmacInKey, replayBytes + raw.copyOfRange(0, 9) + payloadBody)
                if (!MessageDigest.isEqual(rxTag, expectedTag)) return null
                payloadBody
            }
            else -> raw.copyOfRange(9, raw.size)
        }

        if (body.isEmpty()) return null
        var pos = 0
        val ackLen = body[pos++].toInt() and 0xFF
        if (pos + ackLen * 4 > body.size) return null
        val acks = mutableListOf<Int>()
        for (i in 0 until ackLen) {
            val a = ByteBuffer.wrap(body, pos, 4).order(ByteOrder.BIG_ENDIAN).int
            acks.add(a)
            pos += 4
        }
        if (ackLen > 0) {
            if (pos + 8 > body.size) return null
            pos += 8 // local_session_id echoed back
        }
        if (opcode == P_ACK_V1) {
            return DecodedControlPacket(opcode, keyId, remoteSid, acks, null, ByteArray(0))
        }
        if (pos + 4 > body.size) return null
        val msgPid = ByteBuffer.wrap(body, pos, 4).order(ByteOrder.BIG_ENDIAN).int
        pos += 4
        val payload = if (pos < body.size) body.copyOfRange(pos, body.size) else ByteArray(0)
        return DecodedControlPacket(opcode, keyId, remoteSid, acks, msgPid, payload)
    }

    fun measureOpenVpnPing(cfg: ParsedConfig, timeoutMs: Int = 2800): Long {
        val prof = parseOvpnText(cfg.ovpnRawProfile.ifBlank { buildMinimalOvpnFromFields(cfg) }, cfg.ovpnUsername, cfg.ovpnPassword)
            ?: OvpnProfileData(host = cfg.server, port = cfg.port, proto = cfg.ovpnProto, cipher = cfg.ovpnCipher, tlsMode = cfg.ovpnTlsMode, keyDirection = cfg.ovpnKeyDirection)
        val cleanHost = prof.host.trim().removeSurrounding("[", "]")
        if (cleanHost.isEmpty()) return -1L
        val resolvedIp = DnsCleanResolver.resolveDohIp(cleanHost) ?: DnsCleanResolver.resolveSystemIp(cleanHost) ?: cleanHost
        if (prof.proto.startsWith("tcp", true)) {
            var sock: Socket? = null
            return try {
                sock = Socket()
                sock.tcpNoDelay = true
                val t0 = System.nanoTime()
                sock.connect(InetSocketAddress(InetAddress.getByName(resolvedIp), prof.port), timeoutMs)
                ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
            } catch (_: Throwable) { -1L } finally {
                try { sock?.close() } catch (_: Throwable) {}
            }
        }
        var uSock: DatagramSocket? = null
        return try {
            val staticBytes = if (prof.staticKeyHex.length >= 512) hexToBytes(prof.staticKeyHex) else null
            val sid = ByteArray(8).also { secureRandom.nextBytes(it) }
            val resetPkt = wrapControlPacket(
                opcode = P_CONTROL_HARD_RESET_CLIENT_V2,
                keyId = 0,
                localSid = sid,
                remoteSid = null,
                acks = emptyList(),
                msgPid = 0,
                payload = ByteArray(0),
                profile = prof,
                staticKeyBytes = staticBytes,
                replayPid = 1
            )
            uSock = DatagramSocket()
            uSock.soTimeout = timeoutMs.coerceIn(1000, 3500)
            val t0 = System.nanoTime()
            uSock.send(DatagramPacket(resetPkt, resetPkt.size, InetAddress.getByName(resolvedIp), prof.port))
            val recv = ByteArray(1500)
            val resp = DatagramPacket(recv, recv.size)
            uSock.receive(resp)
            if (resp.length >= 10) ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L) else -1L
        } catch (_: Throwable) { -1L } finally {
            try { uSock?.close() } catch (_: Throwable) {}
        }
    }

    private fun maskToPrefix(mask: String): Int {
        val parts = mask.trim().split(".").mapNotNull { it.toIntOrNull() }
        if (parts.size != 4) return 24
        val v = (parts[0] shl 24) or (parts[1] shl 16) or (parts[2] shl 8) or parts[3]
        return Integer.bitCount(v).coerceIn(8, 32)
    }

    private fun writeOvpnStr(out: ByteArrayOutputStream, s: String) {
        if (s.isEmpty()) {
            out.write(0); out.write(0)
            return
        }
        val b = s.toByteArray(Charsets.UTF_8)
        val len = b.size + 1
        out.write((len ushr 8) and 0xFF); out.write(len and 0xFF)
        out.write(b); out.write(0)
    }

    private fun readOvpnStr(buf: ByteArray, posArr: IntArray): String {
        val pos = posArr[0]
        if (pos + 2 > buf.size) return ""
        val len = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
        posArr[0] = pos + 2
        if (len <= 0 || posArr[0] + len > buf.size) return ""
        val end = posArr[0] + len
        val str = String(buf, posArr[0], (len - 1).coerceAtLeast(0), Charsets.UTF_8)
        posArr[0] = end
        return str
    }

    fun startTunnel(
        vpnService: VpnService,
        cfg: ParsedConfig,
        resolvedIp: String,
        onEstablishTun: (OvpnTunSpec) -> ParcelFileDescriptor?,
        onStatus: (String) -> Unit = {}
    ): Boolean {
        stop()
        val mySeq = sessionSeq.incrementAndGet()
        val prof = parseOvpnText(cfg.ovpnRawProfile.ifBlank { buildMinimalOvpnFromFields(cfg) }, cfg.ovpnUsername, cfg.ovpnPassword)
            ?: return false
        val targetIp = resolvedIp.ifBlank { DnsCleanResolver.resolveDohIp(prof.host) ?: prof.host }
        val isTcp = prof.proto.startsWith("tcp", ignoreCase = true)
        val staticBytes = if (prof.staticKeyHex.length >= 512) hexToBytes(prof.staticKeyHex) else null

        stopFlag.set(false)
        txBytesTotal.set(0L); rxBytesTotal.set(0L)
        lastPolledTx.set(0L); lastPolledRx.set(0L)
        activeRemoteEndpoint = "$targetIp:${prof.port} (${prof.proto.uppercase()})"
        AppLogger.log("OPENVPN: Connecting to $activeRemoteEndpoint [TLS=${prof.tlsMode}, Cipher=${prof.cipher}]")

        var uSock: DatagramSocket? = null
        var tSock: Socket? = null
        var tIn: DataInputStream? = null
        var tOut: DataOutputStream? = null

        try {
            val remoteAddr = InetSocketAddress(InetAddress.getByName(targetIp), prof.port)
            if (isTcp) {
                tSock = Socket()
                tSock.tcpNoDelay = true
                vpnService.protect(tSock)
                tSock.connect(remoteAddr, 8000)
                tSock.soTimeout = 1500
                activeTcpSocket = tSock
                tIn = DataInputStream(tSock.getInputStream())
                tOut = DataOutputStream(tSock.getOutputStream())
            } else {
                uSock = DatagramSocket()
                vpnService.protect(uSock)
                uSock.soTimeout = 1500
                activeUdpSocket = uSock
            }

            val txLock = Any()
            fun sendRawWire(pkt: ByteArray) {
                synchronized(txLock) {
                    if (isTcp) {
                        val o = tOut ?: return
                        o.writeShort(pkt.size)
                        o.write(pkt)
                        o.flush()
                    } else {
                        val s = uSock ?: return
                        s.send(DatagramPacket(pkt, pkt.size, remoteAddr))
                    }
                    txBytesTotal.addAndGet(pkt.size.toLong())
                }
            }

            fun recvRawWire(buf: ByteArray): ByteArray? {
                return try {
                    if (isTcp) {
                        val i = tIn ?: return null
                        val len = i.readUnsignedShort()
                        if (len <= 0 || len > buf.size) return null
                        val data = ByteArray(len)
                        i.readFully(data)
                        rxBytesTotal.addAndGet(len.toLong())
                        data
                    } else {
                        val s = uSock ?: return null
                        val p = DatagramPacket(buf, buf.size)
                        s.receive(p)
                        if (p.length <= 0) return null
                        rxBytesTotal.addAndGet(p.length.toLong())
                        p.data.copyOfRange(p.offset, p.offset + p.length)
                    }
                } catch (_: java.net.SocketTimeoutException) {
                    null
                }
            }

            val localSid = ByteArray(8).also { secureRandom.nextBytes(it) }
            var remoteSid: ByteArray? = null
            val replaySeq = AtomicInteger(1)
            val txCtrlPid = AtomicInteger(0)
            var nextExpectedRxPid = 0
            val pendingRxCtrl = TreeMap<Int, ByteArray>()
            val unackedTx = ConcurrentHashMap<Int, Pair<Long, ByteArray>>()
            val rxDataQueue = LinkedBlockingQueue<ByteArray>(512)
            val incomingTlsBytes = ByteArrayOutputStream()

            fun sendControlFrame(opcode: Int, payload: ByteArray, acks: List<Int> = emptyList(), withPid: Boolean = true) {
                val pid = if (withPid) txCtrlPid.getAndIncrement() else null
                val pkt = wrapControlPacket(
                    opcode = opcode, keyId = 0, localSid = localSid, remoteSid = remoteSid,
                    acks = acks, msgPid = pid, payload = payload,
                    profile = prof, staticKeyBytes = staticBytes, replayPid = replaySeq.getAndIncrement()
                )
                if (pid != null) unackedTx[pid] = System.currentTimeMillis() to pkt
                sendRawWire(pkt)
            }

            fun pumpWireOnce(recvBuf: ByteArray) {
                val raw = recvRawWire(recvBuf) ?: return
                if (raw.isEmpty()) return
                val op = ((raw[0].toInt() and 0xFF) ushr 3) and 0x1F
                if (op == P_DATA_V1 || op == P_DATA_V2) {
                    rxDataQueue.offer(raw)
                    return
                }
                val dec = unwrapControlPacket(raw, prof, staticBytes) ?: return
                if (remoteSid == null) remoteSid = dec.remoteSid
                dec.acks.forEach { unackedTx.remove(it) }
                if (dec.msgPid != null) {
                    sendControlFrame(P_ACK_V1, ByteArray(0), acks = listOf(dec.msgPid), withPid = false)
                    if (dec.msgPid >= nextExpectedRxPid) {
                        pendingRxCtrl[dec.msgPid] = dec.payload
                        while (pendingRxCtrl.containsKey(nextExpectedRxPid)) {
                            val chunk = pendingRxCtrl.remove(nextExpectedRxPid)
                            if (chunk != null && chunk.isNotEmpty()) incomingTlsBytes.write(chunk)
                            nextExpectedRxPid++
                        }
                    }
                }
            }

            fun retransmitOverdue() {
                val now = System.currentTimeMillis()
                for ((pid, entry) in unackedTx.entries) {
                    if (now - entry.first > 900L) {
                        unackedTx[pid] = now to entry.second
                        try { sendRawWire(entry.second) } catch (_: Throwable) {}
                    }
                }
            }

            // === STEP 1: Control Channel Hard Reset ===
            onStatus("OpenVPN: Handshaking...")
            sendControlFrame(P_CONTROL_HARD_RESET_CLIENT_V2, ByteArray(0))
            val wireBuf = ByteArray(4096)
            val resetDeadline = System.currentTimeMillis() + 7000L
            while (!stopFlag.get() && remoteSid == null && System.currentTimeMillis() < resetDeadline) {
                pumpWireOnce(wireBuf)
                if (remoteSid == null) retransmitOverdue()
            }
            if (remoteSid == null) {
                AppLogger.log("OPENVPN ERROR: No response to Hard Reset from $activeRemoteEndpoint")
                stop()
                return false
            }
            AppLogger.log("OPENVPN: Server Hard-Reset OK, starting TLS Handshake...")

            // === STEP 2: TLS Handshake over OpenVPN Control Channel (SSLEngine) ===
            val sslCtx = buildSslContext(prof)
            val engine: SSLEngine = sslCtx.createSSLEngine(prof.host, prof.port).apply {
                useClientMode = true
                enabledProtocols = supportedProtocols.filter { it == "TLSv1.3" || it == "TLSv1.2" }.toTypedArray()
            }
            engine.beginHandshake()
            val appBufSize = engine.session.applicationBufferSize.coerceAtLeast(16384)
            val netBufSize = engine.session.packetBufferSize.coerceAtLeast(16384)
            var netInBuf = ByteBuffer.allocate(netBufSize * 2)
            val netOutBuf = ByteBuffer.allocate(netBufSize * 2)
            val appInBuf = ByteBuffer.allocate(appBufSize * 2)
            val emptyApp = ByteBuffer.allocate(0)
            val plainFromServer = ByteArrayOutputStream()

            fun flushTlsOut(data: ByteArray) {
                var off = 0
                while (off < data.size) {
                    val take = minOf(1050, data.size - off)
                    sendControlFrame(P_CONTROL_V1, data.copyOfRange(off, off + take))
                    off += take
                }
            }

            fun feedIncomingToNetIn() {
                if (incomingTlsBytes.size() > 0) {
                    val fresh = incomingTlsBytes.toByteArray()
                    incomingTlsBytes.reset()
                    if (netInBuf.remaining() < fresh.size) {
                        val grown = ByteBuffer.allocate(netInBuf.position() + fresh.size + 4096)
                        netInBuf.flip()
                        grown.put(netInBuf)
                        netInBuf = grown
                    }
                    netInBuf.put(fresh)
                }
            }

            val tlsDeadline = System.currentTimeMillis() + 14000L
            while (!stopFlag.get() && engine.handshakeStatus != SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING &&
                engine.handshakeStatus != SSLEngineResult.HandshakeStatus.FINISHED
            ) {
                if (System.currentTimeMillis() > tlsDeadline) {
                    AppLogger.log("OPENVPN ERROR: TLS handshake timeout")
                    stop()
                    return false
                }
                when (engine.handshakeStatus) {
                    SSLEngineResult.HandshakeStatus.NEED_TASK -> {
                        var task = engine.delegatedTask
                        while (task != null) { task.run(); task = engine.delegatedTask }
                    }
                    SSLEngineResult.HandshakeStatus.NEED_WRAP -> {
                        netOutBuf.clear()
                        val res = engine.wrap(emptyApp, netOutBuf)
                        if (res.bytesProduced() > 0) {
                            netOutBuf.flip()
                            val arr = ByteArray(netOutBuf.remaining())
                            netOutBuf.get(arr)
                            flushTlsOut(arr)
                        }
                    }
                    SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> {
                        feedIncomingToNetIn()
                        netInBuf.flip()
                        appInBuf.clear()
                        val res = engine.unwrap(netInBuf, appInBuf)
                        netInBuf.compact()
                        if (res.bytesProduced() > 0) {
                            appInBuf.flip()
                            val arr = ByteArray(appInBuf.remaining())
                            appInBuf.get(arr)
                            plainFromServer.write(arr)
                        }
                        if (res.status == SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                            pumpWireOnce(wireBuf)
                            retransmitOverdue()
                        }
                    }
                    else -> break
                }
            }
            AppLogger.log("OPENVPN: TLS Handshake Complete (${engine.session.protocol} / ${engine.session.cipherSuite})")

            fun tlsSendPlain(data: ByteArray) {
                val src = ByteBuffer.wrap(data)
                var guard = 0
                while (src.hasRemaining() && !stopFlag.get() && guard++ < 512) {
                    netOutBuf.clear()
                    val r = engine.wrap(src, netOutBuf)
                    if (r.bytesProduced() > 0) {
                        netOutBuf.flip()
                        val arr = ByteArray(netOutBuf.remaining())
                        netOutBuf.get(arr)
                        flushTlsOut(arr)
                    }
                    when (r.status) {
                        SSLEngineResult.Status.CLOSED -> throw java.io.IOException("OpenVPN TLS engine closed")
                        SSLEngineResult.Status.BUFFER_OVERFLOW -> throw java.io.IOException("OpenVPN TLS output buffer overflow")
                        else -> if (r.bytesProduced() == 0 && r.bytesConsumed() == 0) break
                    }
                }
            }

            fun tlsReadSome(waitMs: Long): ByteArray {
                val endAt = System.currentTimeMillis() + waitMs
                while (!stopFlag.get() && System.currentTimeMillis() < endAt) {
                    feedIncomingToNetIn()
                    if (netInBuf.position() > 0) {
                        netInBuf.flip()
                        appInBuf.clear()
                        val r = engine.unwrap(netInBuf, appInBuf)
                        netInBuf.compact()
                        if (r.bytesProduced() > 0) {
                            appInBuf.flip()
                            val arr = ByteArray(appInBuf.remaining())
                            appInBuf.get(arr)
                            plainFromServer.write(arr)
                            break
                        }
                    }
                    pumpWireOnce(wireBuf)
                    retransmitOverdue()
                }
                val out = plainFromServer.toByteArray()
                plainFromServer.reset()
                return out
            }

            // === STEP 3: Key Method 2 + Auth + Push Options ===
            val preMaster = ByteArray(48).also { secureRandom.nextBytes(it) }
            val clientR1 = ByteArray(32).also { secureRandom.nextBytes(it) }
            val clientR2 = ByteArray(32).also { secureRandom.nextBytes(it) }
            val km2Out = ByteArrayOutputStream()
            km2Out.write(byteArrayOf(0, 0, 0, 0, 0x02))
            km2Out.write(preMaster)
            km2Out.write(clientR1)
            km2Out.write(clientR2)
            val optStr = "V4,dev-type tun,link-mtu 1549,tun-mtu ${prof.mtu},proto ${if (isTcp) "TCPv4_CLIENT" else "UDPv4"},cipher ${prof.cipher},auth ${prof.authDigest},keysize 256,key-method 2,tls-client"
            writeOvpnStr(km2Out, optStr)
            writeOvpnStr(km2Out, prof.username)
            writeOvpnStr(km2Out, prof.password)
            val ciphersList = if (Build.VERSION.SDK_INT >= 28) "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305" else "AES-256-GCM:AES-128-GCM"
            val peerInfo = "IV_VER=2.6.12\nIV_PLAT=android\nIV_NCP=2\nIV_CIPHERS=$ciphersList\nIV_PROTO=2\nIV_GUI_VER=KeepConnectPro\n"
            writeOvpnStr(km2Out, peerInfo)
            tlsSendPlain(km2Out.toByteArray())

            val srvKm2 = tlsReadSome(6000L)
            if (srvKm2.size < 69) {
                AppLogger.log("OPENVPN ERROR: Server Key Method 2 response invalid (${srvKm2.size} bytes)")
                stop()
                return false
            }
            val serverR1 = srvKm2.copyOfRange(5, 37)
            val serverR2 = srvKm2.copyOfRange(37, 69)
            val pIdx = intArrayOf(69)
            val serverOpts = readOvpnStr(srvKm2, pIdx)
            AppLogger.log("OPENVPN: Key Method 2 exchanged")

            // Derive 256-byte OpenVPN Data Channel key block via PRF
            val masterSecret = openvpnPrf(preMaster, "OpenVPN master secret", clientR1 + serverR1, 48)
            val keyBlock = openvpnPrf(masterSecret, "OpenVPN key expansion", clientR2 + serverR2 + localSid + remoteSid!!, 256)

            // Request PUSH_REPLY (accumulates multi-packet control replies until NUL terminator)
            tlsSendPlain("PUSH_REQUEST\u0000".toByteArray(Charsets.US_ASCII))
            var pushReplyStr = ""
            val pushAccum = StringBuilder()
            val pushDeadline = System.currentTimeMillis() + 9000L
            while (!stopFlag.get() && System.currentTimeMillis() < pushDeadline) {
                val chunk = tlsReadSome(1200L)
                if (chunk.isNotEmpty()) {
                    pushAccum.append(String(chunk, Charsets.UTF_8))
                    val fullStr = pushAccum.toString()
                    if (fullStr.contains("AUTH_FAILED")) {
                        AppLogger.log("OPENVPN ERROR: Authentication failed (wrong username/password)")
                        stop()
                        return false
                    }
                    val pStart = fullStr.indexOf("PUSH_REPLY,")
                    if (pStart >= 0) {
                        val afterPush = fullStr.substring(pStart + 11)
                        val nulIdx = afterPush.indexOf('\u0000')
                        if (nulIdx >= 0) {
                            pushReplyStr = afterPush.substring(0, nulIdx)
                            break
                        } else if (afterPush.contains("ifconfig")) {
                            val tail = tlsReadSome(450L)
                            if (tail.isNotEmpty()) pushAccum.append(String(tail, Charsets.UTF_8))
                            pushReplyStr = pushAccum.toString().substringAfter("PUSH_REPLY,").substringBefore("\u0000")
                            break
                        }
                    }
                } else {
                    tlsSendPlain("PUSH_REQUEST\u0000".toByteArray(Charsets.US_ASCII))
                }
            }
            if (pushReplyStr.isBlank()) {
                AppLogger.log("OPENVPN ERROR: Did not receive PUSH_REPLY from server")
                stop()
                return false
            }
            AppLogger.log("OPENVPN PUSH_REPLY: $pushReplyStr")

            // Parse PUSH_REPLY options
            var localV4 = "10.8.0.2"
            var v4Prefix = 24
            var localV6 = ""
            var v6Prefix = 64
            val dnsList = mutableListOf<String>()
            var negCipher = prof.cipher.uppercase()
            var peerId = -1
            var pushCompress = prof.compressMode

            for (rawOpt in pushReplyStr.split(",")) {
                val tok = rawOpt.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
                if (tok.isEmpty()) continue
                when (tok[0].lowercase()) {
                    "ifconfig" -> if (tok.size >= 3) {
                        localV4 = tok[1]
                        v4Prefix = if (tok[2].startsWith("255.")) maskToPrefix(tok[2]) else 30
                    }
                    "ifconfig-ipv6" -> if (tok.size >= 2) {
                        localV6 = tok[1].substringBefore("/")
                        v6Prefix = tok[1].substringAfter("/", "64").toIntOrNull() ?: 64
                    }
                    "dhcp-option" -> if (tok.size >= 3 && tok[1].equals("DNS", true)) {
                        dnsList.add(tok[2])
                    }
                    "cipher" -> if (tok.size >= 2) negCipher = tok[1].uppercase()
                    "peer-id" -> if (tok.size >= 2) peerId = tok[1].toIntOrNull() ?: -1
                    "compress" -> pushCompress = if (tok.size >= 2) tok[1].lowercase() else "stub-v2"
                    "comp-lzo" -> pushCompress = if (tok.size >= 2) tok[1].lowercase() else "no"
                }
            }
            if (dnsList.isEmpty()) { dnsList.add("1.1.1.1"); dnsList.add("8.8.8.8") }
            if (serverOpts.contains("AES-256-GCM", true) && negCipher.isBlank()) negCipher = "AES-256-GCM"
            activeCipherLabel = negCipher

            val tunSpec = OvpnTunSpec(
                localIpv4 = localV4, ipv4Prefix = v4Prefix,
                localIpv6 = localV6, ipv6Prefix = v6Prefix,
                dnsServers = dnsList, mtu = prof.mtu.coerceIn(1280, 1500),
                negotiatedCipher = negCipher, peerId = peerId
            )
            val pfd = onEstablishTun(tunSpec)
            if (pfd == null) {
                AppLogger.log("OPENVPN ERROR: TUN interface establish failed")
                stop()
                return false
            }
            activeTunPfd = pfd
            isRunning = true

            // === STEP 4: Data Channel Cipher Setup ===
            val isChaCha = negCipher.contains("CHACHA", true)
            val isAes128 = negCipher.contains("128")
            val isAead = negCipher.contains("GCM", true) || isChaCha
            val keyLen = if (isAes128) 16 else 32
            val txCipherKey = keyBlock.copyOfRange(0, keyLen)
            val txHmacOrIv = keyBlock.copyOfRange(64, 128)
            val rxCipherKey = keyBlock.copyOfRange(128, 128 + keyLen)
            val rxHmacOrIv = keyBlock.copyOfRange(192, 256)
            val txImplicitIv = txHmacOrIv.copyOfRange(0, 8)
            val rxImplicitIv = rxHmacOrIv.copyOfRange(0, 8)
            val dataPidSeq = AtomicInteger(1)
            val useDataV2 = peerId >= 0
            val v2Header = if (useDataV2) byteArrayOf(
                ((P_DATA_V2 shl 3) or 0).toByte(),
                ((peerId ushr 16) and 0xFF).toByte(),
                ((peerId ushr 8) and 0xFF).toByte(),
                (peerId and 0xFF).toByte()
            ) else byteArrayOf((P_DATA_V1 shl 3).toByte())

            val txCipherAlg = if (isAead) (if (isChaCha) "ChaCha20-Poly1305" else "AES/GCM/NoPadding") else "AES/CBC/PKCS5Padding"
            val keyAlgName = if (isAead && isChaCha) "ChaCha20" else "AES"
            val txKeySpec = SecretKeySpec(txCipherKey, keyAlgName)
            val rxKeySpec = SecretKeySpec(rxCipherKey, keyAlgName)
            val txCipher = Cipher.getInstance(txCipherAlg)
            val rxCipher = Cipher.getInstance(txCipherAlg)
            val txCipherLock = Any()
            val (cbcHmacAlg, cbcHmacLen) = if (!isAead) resolveHmacAlg(prof.authDigest) else ("" to 0)
            val txCbcMac = if (!isAead) Mac.getInstance(cbcHmacAlg).apply { init(SecretKeySpec(txHmacOrIv.copyOf(cbcHmacLen), cbcHmacAlg)) } else null
            val rxCbcMac = if (!isAead) Mac.getInstance(cbcHmacAlg).apply { init(SecretKeySpec(rxHmacOrIv.copyOf(cbcHmacLen), cbcHmacAlg)) } else null

            fun encryptDataPacket(ipPayload: ByteArray): ByteArray {
                val framedPayload = when (pushCompress) {
                    "stub-v2" -> byteArrayOf(0x50) + ipPayload
                    "no", "stub", "lzo" -> byteArrayOf(0xFA.toByte()) + ipPayload
                    else -> ipPayload
                }
                val pid = dataPidSeq.getAndIncrement()
                val pidBytes = byteArrayOf(
                    ((pid ushr 24) and 0xFF).toByte(),
                    ((pid ushr 16) and 0xFF).toByte(),
                    ((pid ushr 8) and 0xFF).toByte(),
                    (pid and 0xFF).toByte()
                )
                return synchronized(txCipherLock) {
                    if (isAead) {
                        val nonce = pidBytes + txImplicitIv
                        val aad = if (useDataV2) (v2Header + pidBytes) else pidBytes
                        val spec = if (isChaCha) IvParameterSpec(nonce) else GCMParameterSpec(128, nonce)
                        txCipher.init(Cipher.ENCRYPT_MODE, txKeySpec, spec)
                        txCipher.updateAAD(aad)
                        val encWithTag = txCipher.doFinal(framedPayload)
                        val tagStart = encWithTag.size - 16
                        val tag = encWithTag.copyOfRange(tagStart, encWithTag.size)
                        val ct = encWithTag.copyOfRange(0, tagStart)
                        v2Header + pidBytes + tag + ct
                    } else {
                        val iv = ByteArray(16).also { secureRandom.nextBytes(it) }
                        txCipher.init(Cipher.ENCRYPT_MODE, txKeySpec, IvParameterSpec(iv))
                        val ct = txCipher.doFinal(pidBytes + framedPayload)
                        val tag = txCbcMac!!.run { update(iv); doFinal(ct) }
                        v2Header + tag + iv + ct
                    }
                }
            }

            fun decryptDataPacket(raw: ByteArray): ByteArray? {
                val op = ((raw[0].toInt() and 0xFF) ushr 3) and 0x1F
                val hdrLen = if (op == P_DATA_V2) 4 else 1
                if (raw.size <= hdrLen + 20) return null
                val plain = if (isAead) {
                    val pidBytes = raw.copyOfRange(hdrLen, hdrLen + 4)
                    val tag = raw.copyOfRange(hdrLen + 4, hdrLen + 20)
                    val ct = raw.copyOfRange(hdrLen + 20, raw.size)
                    val nonce = pidBytes + rxImplicitIv
                    val aad = if (op == P_DATA_V2) raw.copyOfRange(0, hdrLen + 4) else pidBytes
                    val spec = if (isChaCha) IvParameterSpec(nonce) else GCMParameterSpec(128, nonce)
                    rxCipher.init(Cipher.DECRYPT_MODE, rxKeySpec, spec)
                    rxCipher.updateAAD(aad)
                    rxCipher.doFinal(ct + tag)
                } else {
                    if (raw.size <= hdrLen + cbcHmacLen + 16) return null
                    val tag = raw.copyOfRange(hdrLen, hdrLen + cbcHmacLen)
                    val ivAndCt = raw.copyOfRange(hdrLen + cbcHmacLen, raw.size)
                    val expected = rxCbcMac!!.doFinal(ivAndCt)
                    if (!MessageDigest.isEqual(tag, expected)) return null
                    val iv = ivAndCt.copyOfRange(0, 16)
                    val ct = ivAndCt.copyOfRange(16, ivAndCt.size)
                    rxCipher.init(Cipher.DECRYPT_MODE, rxKeySpec, IvParameterSpec(iv))
                    val pt = rxCipher.doFinal(ct)
                    if (pt.size <= 4) return null
                    pt.copyOfRange(4, pt.size)
                }
                if (plain.isEmpty()) return null
                val ipPkt = when {
                    (plain[0].toInt() and 0xF0) == 0x40 || (plain[0].toInt() and 0xF0) == 0x60 -> plain
                    plain.size > 1 && (plain[0] == 0xFA.toByte() || plain[0] == 0x50.toByte()) -> plain.copyOfRange(1, plain.size)
                    else -> plain
                }
                if (ipPkt.size == OVPN_PING_PAYLOAD.size && MessageDigest.isEqual(ipPkt, OVPN_PING_PAYLOAD)) {
                    return null
                }
                return ipPkt
            }

            // Switch transport socket to zero-CPU blocking mode after handshake completes
            try { uSock?.soTimeout = 0 } catch (_: Throwable) {}
            try { tSock?.soTimeout = 0 } catch (_: Throwable) {}
            val lastDataActivityMs = AtomicLong(System.currentTimeMillis())
            val tunIn = FileInputStream(pfd.fileDescriptor)
            val tunOut = FileOutputStream(pfd.fileDescriptor)

            // Thread A: TUN -> Encrypt -> Remote OpenVPN Server
            thread(start = true, isDaemon = true, name = "OvpnTxThread") {
                val readBuf = ByteArray(32768)
                try {
                    while (!stopFlag.get() && isRunning && sessionSeq.get() == mySeq) {
                        val n = tunIn.read(readBuf)
                        if (n <= 0) continue
                        val ipPacket = readBuf.copyOfRange(0, n)
                        val encrypted = encryptDataPacket(ipPacket)
                        sendRawWire(encrypted)
                        lastDataActivityMs.set(System.currentTimeMillis())
                    }
                } catch (_: Throwable) {
                } finally {
                    if (sessionSeq.get() == mySeq && !stopFlag.get()) stop()
                }
            }

            // Thread B: Remote OpenVPN Server -> Decrypt -> TUN
            thread(start = true, isDaemon = true, name = "OvpnRxThread") {
                val rxBuf = ByteArray(32768)
                try {
                    while (!stopFlag.get() && isRunning && sessionSeq.get() == mySeq) {
                        val queued = rxDataQueue.poll()
                        val rawPkt = queued ?: recvRawWire(rxBuf) ?: continue
                        if (rawPkt.isEmpty()) continue
                        val op = ((rawPkt[0].toInt() and 0xFF) ushr 3) and 0x1F
                        if (op == P_DATA_V1 || op == P_DATA_V2) {
                            val ipPkt = try { decryptDataPacket(rawPkt) } catch (_: Throwable) { null }
                            if (ipPkt != null && ipPkt.isNotEmpty()) {
                                tunOut.write(ipPkt)
                            }
                        } else {
                            val dec = unwrapControlPacket(rawPkt, prof, staticBytes)
                            if (dec?.msgPid != null) {
                                try { sendControlFrame(P_ACK_V1, ByteArray(0), acks = listOf(dec.msgPid), withPid = false) } catch (_: Throwable) {}
                            }
                        }
                    }
                } catch (_: Throwable) {
                } finally {
                    if (sessionSeq.get() == mySeq && !stopFlag.get()) stop()
                }
            }

            // Thread C: Battery-friendly OpenVPN Keepalive (only sends when idle >= 14s)
            keepaliveThread = thread(start = true, isDaemon = true, name = "OvpnKeepaliveThread") {
                try {
                    while (!stopFlag.get() && isRunning && sessionSeq.get() == mySeq) {
                        Thread.sleep(15_000L)
                        if (!stopFlag.get() && isRunning && sessionSeq.get() == mySeq && (System.currentTimeMillis() - lastDataActivityMs.get() >= 14_000L)) {
                            sendRawWire(encryptDataPacket(OVPN_PING_PAYLOAD))
                            lastDataActivityMs.set(System.currentTimeMillis())
                        }
                    }
                } catch (_: Throwable) {}
            }

            AppLogger.log("OPENVPN CONNECTED: Tunnel IP=$localV4/$v4Prefix | Cipher=$negCipher | PeerID=$peerId")
            return true
        } catch (e: Throwable) {
            AppLogger.log("OPENVPN ERROR: ${e.javaClass.simpleName}: ${e.message}")
            if (sessionSeq.get() == mySeq) stop()
            return false
        }
    }

    @Synchronized
    fun stop() {
        sessionSeq.incrementAndGet()
        stopFlag.set(true)
        isRunning = false
        try { keepaliveThread?.interrupt() } catch (_: Throwable) {}
        keepaliveThread = null
        try { activeUdpSocket?.close() } catch (_: Throwable) {}
        try { activeTcpSocket?.close() } catch (_: Throwable) {}
        try { activeTunPfd?.close() } catch (_: Throwable) {}
        activeUdpSocket = null
        activeTcpSocket = null
        activeTunPfd = null
    }
}