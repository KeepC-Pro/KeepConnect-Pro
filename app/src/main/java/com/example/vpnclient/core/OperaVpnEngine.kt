package com.example.vpnclient.core

import android.content.Context
import android.net.VpnService
import android.util.Base64
import com.example.vpnclient.parser.ParsedConfig
import com.example.vpnclient.service.TunnelVpnService
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.FilterOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Real Opera Free VPN (SurfEasy v4 HTTPS CONNECT Proxy) engine.
 * - Uses official `api2.sec-tunnel.com/v4/` with RFC 2617 HTTP Digest Auth + Session Cookies.
 * - Supports Anti-DPI Direct Fetch (DoH + verified IPs + 3-byte TLS ClientHello Fragmentation)
 *   so anonymous registration and gateway discovery work even WITHOUT an active VPN!
 * - Persists credentials & regional gateway lists in EncryptedSharedPreferences.
 * - Runs a local SOCKS5 -> HTTPS CONNECT tunnel with Basic Proxy-Authorization
 *   (`UPPERCASE_SHA1(device_id):device_password`), optional ClientHello fragmentation, and VpnService.protect().
 */
object OperaVpnEngine {
    const val LOCAL_OPERA_SOCKS_PORT = 10827
    private const val API_HOST = "api2.sec-tunnel.com"
    private const val API_LOGIN = "se0316"
    private const val API_PASS = "SILrMEPBmJuhomxWkfm3JalqHX2Eheg1YhlEZiMh8II"
    private const val CLIENT_TYPE = "se0316"
    private const val CLIENT_VERSION = "Stable 114.0.5282.21"
    private const val CLIENT_OS = "Windows"
    private const val USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 OPR/114.0.0.0"
    private const val PREFS_NAME = "kpc_opera_vpn_secure_v2"

    // Verified live IPs of api2.sec-tunnel.com (bypass DNS poisoning 10.10.34.36)
    private val FALLBACK_API_IPS = listOf("77.111.247.143", "77.111.247.139")

    val REGIONS = listOf(
        "EU" to "Europe (EU)",
        "AM" to "Americas (AM)",
        "AS" to "Asia (AS)"
    )

    data class OperaGateway(
        val country: String,
        val host: String,
        val ip: String,
        val port: Int,
        val region: String
    )

    data class OperaCredentials(
        val deviceId: String,
        val deviceIdHash: String,
        val devicePassword: String,
        val subscriberEmail: String = "",
        val subscriberPassword: String = ""
    )

    @Volatile private var appContext: Context? = null
    @Volatile private var activeVpnService: VpnService? = null
    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var workerPool = Executors.newCachedThreadPool()
    private val running = AtomicBoolean(false)

    @Volatile var isRunning: Boolean = false
        private set
    @Volatile var activeLocalPort: Int = 0
        private set
    @Volatile var lastError: String = ""
        private set
    @Volatile var activeGatewayLabel: String = ""
        private set

    private val secureRandom = SecureRandom()
    @Volatile private var cachedPrefs: android.content.SharedPreferences? = null

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    fun protectActiveSocket(vpnService: VpnService?) {
        activeVpnService = vpnService
    }

    private fun getPrefs(context: Context): android.content.SharedPreferences {
        cachedPrefs?.let { return it }
        synchronized(this) {
            cachedPrefs?.let { return it }
            val appCtx = context.applicationContext
            val p = try {
                val masterKey = androidx.security.crypto.MasterKeys.getOrCreate(androidx.security.crypto.MasterKeys.AES256_GCM_SPEC)
                androidx.security.crypto.EncryptedSharedPreferences.create(
                    PREFS_NAME,
                    masterKey,
                    appCtx,
                    androidx.security.crypto.EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    androidx.security.crypto.EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
                )
            } catch (_: Throwable) {
                appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            }
            cachedPrefs = p
            return p
        }
    }

    private fun sha1UpperHex(input: String): String =
        MessageDigest.getInstance("SHA-1").digest(input.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02X".format(it) }

    private fun md5Hex(input: String): String =
        MessageDigest.getInstance("MD5").digest(input.toByteArray(Charsets.ISO_8859_1))
            .joinToString("") { "%02x".format(it) }

    private fun sha256Hex(input: String): String =
        MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.ISO_8859_1))
            .joinToString("") { "%02x".format(it) }

    private fun digestHash(algorithm: String, input: String): String {
        val alg = algorithm.trim().uppercase(Locale.ROOT)
        return when {
            alg.startsWith("SHA-256") || alg.startsWith("SHA256") -> sha256Hex(input)
            else -> md5Hex(input)
        }
    }

    private fun isIpLiteral(value: String): Boolean {
        val clean = value.trim().removeSurrounding("[", "]")
        return clean.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) || clean.contains(":")
    }

    private fun normalizeGatewaySni(rawSni: String, regionOrGeo: String, index: Int = 0): String {
        val trimmed = rawSni.trim().removeSurrounding("[", "]")
        if (trimmed.isNotEmpty() && !isIpLiteral(trimmed) && trimmed.contains(".")) return trimmed
        val prefix = regionOrGeo.trim().lowercase(Locale.ROOT).filter { it in 'a'..'z' }.ifBlank { "eu" }
        return "${prefix}${index}.sec-tunnel.com"
    }

    private fun randomUpperHex(bytesLen: Int): String =
        ByteArray(bytesLen).also { secureRandom.nextBytes(it) }.joinToString("") { "%02X".format(it) }

    private fun randomEmailLocalPart(): String {
        val b = ByteArray(24).also { secureRandom.nextBytes(it) }
        return Base64.encodeToString(b, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    }

    fun getSavedCredentials(context: Context): OperaCredentials? {
        val p = getPrefs(context)
        val devId = p.getString("device_id", "")?.trim().orEmpty()
        val devHash = p.getString("device_id_hash", "")?.trim().orEmpty()
        val devPass = p.getString("device_pass", "")?.trim().orEmpty()
        val email = p.getString("sub_email", "")?.trim().orEmpty()
        val subPass = p.getString("sub_pass", "")?.trim().orEmpty()
        if (devId.isEmpty() || devPass.isEmpty()) return null
        val effHash = devHash.ifBlank { sha1UpperHex(devId) }
        return OperaCredentials(devId, effHash, devPass, email, subPass)
    }

    fun clearCredentials(context: Context) {
        getPrefs(context).edit().clear().apply()
    }

    fun loadCachedGateways(context: Context, regionCode: String = "EU"): List<OperaGateway> {
        val region = regionCode.trim().uppercase().takeIf { it in listOf("EU", "AM", "AS") } ?: "EU"
        val cached = getPrefs(context).getString("gw_$region", "").orEmpty()
        if (cached.isBlank()) return emptyList()
        return parseDiscoverIpsJson(cached, region)
    }

    private fun parseDiscoverIpsJson(rawJson: String, region: String): List<OperaGateway> {
        return try {
            val root = JSONObject(rawJson)
            val dataObj = root.optJSONObject("data") ?: root
            val arr = dataObj.optJSONArray("ips") ?: return emptyList()
            val list = mutableListOf<OperaGateway>()
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                val ip = item.optString("ip", "").trim()
                val portsArr = item.optJSONArray("ports")
                val port = if (portsArr != null && portsArr.length() > 0) {
                    portsArr.optInt(0, 443).takeIf { it in 1..65535 } ?: 443
                } else {
                    item.optInt("port", 443).takeIf { it in 1..65535 } ?: 443
                }
                val geoObj = item.optJSONObject("geo")
                val geoCode = geoObj?.optString("country_code", "")?.trim()?.uppercase().orEmpty()
                    .ifBlank { item.optString("geo", region).trim().uppercase() }
                    .ifBlank { region }
                val rawHost = item.optString("host", "").trim()
                val host = normalizeGatewaySni(rawHost, geoCode, i)
                if (ip.isNotEmpty()) {
                    list.add(OperaGateway(country = geoCode, host = host, ip = ip, port = port, region = region))
                }
            }
            list
        } catch (_: Throwable) {
            emptyList()
        }
    }

    // ==================== LOW-LEVEL HTTP DIGEST (RFC 7616 SHA-256 + MD5) + TLS RECORD FRAG ====================

    /**
     * TLS Record-Layer ClientHello Fragmentation (24-byte TLS records across full ClientHello,
     * including Android 14–17 Post-Quantum ML-KEM ClientHellos > 1600 bytes).
     */
    private class AntiDpiFragmentStream(
        out: OutputStream,
        private val recordChunkBytes: Int = 24,
        private val delayMs: Long = 3L
    ) : FilterOutputStream(out) {
        private var fragmentedFirstHello = false
        override fun write(b: ByteArray, off: Int, len: Int) {
            if (!fragmentedFirstHello && len > 5 && b[off] == 0x16.toByte()) {
                fragmentedFirstHello = true
                val verHi = b[off + 1]
                val verLo = b[off + 2]
                val recLen = ((b[off + 3].toInt() and 0xFF) shl 8) or (b[off + 4].toInt() and 0xFF)
                val avail = (len - 5).coerceAtMost(recLen)
                if (avail > recordChunkBytes && recLen == len - 5) {
                    var pos = 0
                    val chunk = recordChunkBytes.coerceIn(8, 128)
                    while (pos < avail) {
                        val step = (avail - pos).coerceAtMost(chunk)
                        val hdr = byteArrayOf(
                            0x16.toByte(), verHi, verLo,
                            ((step ushr 8) and 0xFF).toByte(), (step and 0xFF).toByte()
                        )
                        out.write(hdr)
                        out.write(b, off + 5 + pos, step)
                        out.flush()
                        pos += step
                        if (pos < avail && delayMs > 0L) try { Thread.sleep(delayMs) } catch (_: Throwable) {}
                    }
                    return
                }
            }
            out.write(b, off, len)
        }
    }

    private data class RawHttpResp(
        val statusCode: Int,
        val headers: Map<String, List<String>>,
        val body: String
    ) {
        fun firstHeader(name: String): String? =
            headers.entries.firstOrNull { it.key.equals(name, true) }?.value?.firstOrNull()
        fun allHeaders(name: String): List<String> =
            headers.entries.filter { it.key.equals(name, true) }.flatMap { it.value }
    }

    private fun findBytes(haystack: ByteArray, needle: ByteArray, start: Int = 0): Int {
        if (needle.isEmpty() || haystack.size < needle.size) return -1
        outer@ for (i in start..(haystack.size - needle.size)) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }

    private fun parseRawHttpResp(rawBytes: ByteArray): RawHttpResp {
        val sep = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte(), '\r'.code.toByte(), '\n'.code.toByte())
        val crlf = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte())
        val sepIdx = findBytes(rawBytes, sep, 0)
        if (sepIdx < 0) return RawHttpResp(0, emptyMap(), "")
        val hdrText = String(rawBytes, 0, sepIdx, Charsets.ISO_8859_1)
        val lines = hdrText.split("\r\n")
        val status = lines.firstOrNull().orEmpty().split(' ').getOrNull(1)?.toIntOrNull() ?: 0
        val hdrMap = linkedMapOf<String, MutableList<String>>()
        for (l in lines.drop(1)) {
            val col = l.indexOf(':')
            if (col > 0) {
                val k = l.substring(0, col).trim()
                val v = l.substring(col + 1).trim()
                hdrMap.getOrPut(k) { mutableListOf() }.add(v)
            }
        }
        val bodyStart = sepIdx + 4
        val isChunked = hdrMap.entries.any { it.key.equals("transfer-encoding", true) && it.value.any { v -> v.contains("chunked", true) } }
        val bodyStr = if (!isChunked) {
            String(rawBytes, bodyStart, rawBytes.size - bodyStart, Charsets.UTF_8).trim()
        } else {
            val bos = ByteArrayOutputStream()
            var pos = bodyStart
            while (pos < rawBytes.size) {
                val lineEnd = findBytes(rawBytes, crlf, pos)
                if (lineEnd < 0) break
                val sz = String(rawBytes, pos, lineEnd - pos, Charsets.ISO_8859_1).substringBefore(";").trim().toIntOrNull(16) ?: break
                if (sz == 0) break
                val dataStart = lineEnd + 2
                val take = sz.coerceAtMost((rawBytes.size - dataStart).coerceAtLeast(0))
                bos.write(rawBytes, dataStart, take)
                pos = (dataStart + take + 2).coerceAtMost(rawBytes.size)
            }
            String(bos.toByteArray(), Charsets.UTF_8).trim()
        }
        return RawHttpResp(status, hdrMap, bodyStr)
    }

    private fun parseDigestChallenge(headerValue: String): Map<String, String> {
        val map = linkedMapOf<String, String>()
        val clean = headerValue.trim().removePrefix("Digest ").trim()
        Regex("""([a-zA-Z0-9_-]+)=(?:"([^"]*)"|([^,\s]*))""").findAll(clean).forEach { m ->
            val k = m.groupValues[1].lowercase(Locale.ROOT)
            val v = m.groupValues[2].ifEmpty { m.groupValues[3] }
            map[k] = v
        }
        return map
    }

    private fun buildDigestAuthHeader(challenge: Map<String, String>, method: String, uriPath: String): String? {
        val realm = challenge["realm"] ?: return null
        val nonce = challenge["nonce"] ?: return null
        val qopRaw = challenge["qop"].orEmpty()
        val opaque = challenge["opaque"].orEmpty()
        val algRaw = challenge["algorithm"]?.trim().orEmpty().ifBlank { "MD5" }
        val qop = qopRaw.split(",").map { it.trim() }.firstOrNull { it == "auth" }
        val cnonce = randomUpperHex(8).lowercase(Locale.ROOT)
        val baseHa1 = digestHash(algRaw, "$API_LOGIN:$realm:$API_PASS")
        val ha1 = if (algRaw.endsWith("-sess", ignoreCase = true)) {
            digestHash(algRaw, "$baseHa1:$nonce:$cnonce")
        } else {
            baseHa1
        }
        val ha2 = digestHash(algRaw, "$method:$uriPath")
        val sb = StringBuilder("Digest ")
        sb.append("username=\"$API_LOGIN\", realm=\"$realm\", nonce=\"$nonce\", uri=\"$uriPath\", algorithm=$algRaw")
        if (qop != null) {
            val nc = "00000001"
            val resp = digestHash(algRaw, "$ha1:$nonce:$nc:$cnonce:$qop:$ha2")
            sb.append(", qop=$qop, nc=$nc, cnonce=\"$cnonce\", response=\"$resp\"")
        } else {
            val resp = digestHash(algRaw, "$ha1:$nonce:$ha2")
            sb.append(", response=\"$resp\"")
        }
        if (opaque.isNotEmpty()) sb.append(", opaque=\"$opaque\"")
        return sb.toString()
    }

    private fun isExternalVpnActive(): Boolean {
        val ctx = appContext ?: return false
        if (TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive) return false
        return try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager ?: return false
            val active = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(active) ?: return false
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)
        } catch (_: Throwable) {
            false
        }
    }

    private fun openSocks5RemoteDnsSocket(
        socksHost: String,
        socksPort: Int,
        destHost: String,
        destPort: Int,
        timeoutMs: Int
    ): Socket {
        val s = Socket()
        s.tcpNoDelay = true
        s.connect(InetSocketAddress(socksHost, socksPort), timeoutMs)
        s.soTimeout = timeoutMs
        val out = s.getOutputStream()
        val inp = s.getInputStream()
        // Greeting: VER=5, NMETHODS=1, NO AUTH
        out.write(byteArrayOf(0x05, 0x01, 0x00))
        out.flush()
        val gResp = readExact(inp, 2) ?: throw java.io.IOException("SOCKS5 greeting EOF")
        if (gResp[0] != 0x05.toByte() || gResp[1] != 0x00.toByte()) {
            throw java.io.IOException("SOCKS5 auth rejected")
        }
        // CONNECT with ATYP=0x03 (remote domain name resolution inside VPN tunnel — avoids ISP DNS poisoning!)
        val hostBytes = destHost.toByteArray(Charsets.UTF_8)
        val req = ByteArray(4 + 1 + hostBytes.size + 2)
        req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03
        req[4] = hostBytes.size.toByte()
        System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
        req[5 + hostBytes.size] = ((destPort ushr 8) and 0xFF).toByte()
        req[6 + hostBytes.size] = (destPort and 0xFF).toByte()
        out.write(req)
        out.flush()
        val head = readExact(inp, 4) ?: throw java.io.IOException("SOCKS5 connect EOF")
        if (head[1] != 0x00.toByte()) throw java.io.IOException("SOCKS5 connect err=${head[1].toInt() and 0xFF}")
        when (head[3].toInt() and 0xFF) {
            0x01 -> readExact(inp, 6) ?: throw java.io.IOException("SOCKS5 v4 tail EOF")
            0x03 -> {
                val n = inp.read()
                if (n < 0) throw java.io.IOException("SOCKS5 dom len EOF")
                readExact(inp, n + 2) ?: throw java.io.IOException("SOCKS5 dom tail EOF")
            }
            0x04 -> readExact(inp, 18) ?: throw java.io.IOException("SOCKS5 v6 tail EOF")
            else -> throw java.io.IOException("SOCKS5 unknown atyp")
        }
        return s
    }

    private fun openApiSocket(ip: String, useSocksProxy: Boolean, useFrag: Boolean): Pair<Socket, SSLSocket> {
        val raw = if (useSocksProxy) {
            val socksPort = CoreBridge.getActiveSocks5Port()
            openSocks5RemoteDnsSocket("127.0.0.1", socksPort, API_HOST, 443, 12_000)
        } else if (ip == "system") {
            val s = Socket()
            s.tcpNoDelay = true
            s.connect(InetSocketAddress(API_HOST, 443), 9000)
            s.soTimeout = 12_000
            s
        } else {
            val s = Socket()
            s.tcpNoDelay = true
            try { s.bind(InetSocketAddress(0)) } catch (_: Throwable) {}
            activeVpnService?.let { svc -> try { svc.protect(s) } catch (_: Throwable) {} }
            s.connect(InetSocketAddress(InetAddress.getByName(ip), 443), 7500)
            s.soTimeout = 12_000
            s
        }
        val base = if (!useSocksProxy && useFrag) {
            object : Socket() {
                override fun getInputStream() = raw.getInputStream()
                override fun getOutputStream() = AntiDpiFragmentStream(raw.getOutputStream(), 24, 3L)
                override fun close() = raw.close()
                override fun isConnected() = raw.isConnected
                override fun isClosed() = raw.isClosed
                override fun getInetAddress() = raw.inetAddress
                override fun getPort() = raw.port
                override fun getLocalAddress() = raw.localAddress
                override fun getLocalPort() = raw.localPort
                override fun getRemoteSocketAddress() = raw.remoteSocketAddress
                override fun getLocalSocketAddress() = raw.localSocketAddress
                override fun setSoTimeout(t: Int) { raw.soTimeout = t }
                override fun getSoTimeout() = raw.soTimeout
                override fun setTcpNoDelay(on: Boolean) { raw.tcpNoDelay = on }
                override fun getTcpNoDelay() = raw.tcpNoDelay
            }
        } else raw
        val factory = SSLContext.getDefault().socketFactory as SSLSocketFactory
        val ssl = factory.createSocket(base, API_HOST, 443, true) as SSLSocket
        val sp = ssl.sslParameters
        sp.endpointIdentificationAlgorithm = "HTTPS"
        sp.applicationProtocols = arrayOf("http/1.1")
        try { sp.serverNames = listOf(SNIHostName(API_HOST)) } catch (_: Throwable) {}
        ssl.sslParameters = sp
        ssl.startHandshake()
        return raw to ssl
    }

    private fun executeSinglePost(
        ip: String,
        useSocksProxy: Boolean,
        useFrag: Boolean,
        path: String,
        formBody: String,
        cookies: MutableMap<String, String>,
        authHeader: String?
    ): RawHttpResp {
        val bodyBytes = formBody.toByteArray(Charsets.UTF_8)
        val (raw, ssl) = openApiSocket(ip, useSocksProxy, useFrag)
        try {
            val sb = StringBuilder()
            sb.append("POST $path HTTP/1.1\r\n")
            sb.append("Host: $API_HOST\r\n")
            sb.append("User-Agent: $USER_AGENT\r\n")
            sb.append("SE-Client-Version: $CLIENT_VERSION\r\n")
            sb.append("SE-Operating-System: $CLIENT_OS\r\n")
            sb.append("Content-Type: application/x-www-form-urlencoded\r\n")
            sb.append("Accept: application/json\r\n")
            if (cookies.isNotEmpty()) {
                sb.append("Cookie: ${cookies.entries.joinToString("; ") { "${it.key}=${it.value}" }}\r\n")
            }
            if (!authHeader.isNullOrBlank()) {
                sb.append("Authorization: $authHeader\r\n")
            }
            sb.append("Content-Length: ${bodyBytes.size}\r\n")
            sb.append("Connection: close\r\n\r\n")
            val out = ssl.outputStream
            out.write(sb.toString().toByteArray(Charsets.ISO_8859_1))
            out.write(bodyBytes)
            out.flush()

            val bos = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            var total = 0
            val maxBytes = 256 * 1024
            ssl.inputStream.use { inp ->
                while (total < maxBytes) {
                    val r = inp.read(buf, 0, minOf(buf.size, maxBytes - total))
                    if (r <= 0) break
                    bos.write(buf, 0, r)
                    total += r
                }
            }
            val resp = parseRawHttpResp(bos.toByteArray())
            resp.allHeaders("Set-Cookie").forEach { sc ->
                val pair = sc.substringBefore(';').trim()
                val eq = pair.indexOf('=')
                if (eq > 0) cookies[pair.substring(0, eq).trim()] = pair.substring(eq + 1).trim()
            }
            return resp
        } finally {
            try { ssl.close() } catch (_: Throwable) {}
            try { raw.close() } catch (_: Throwable) {}
        }
    }

    private fun rpcDigestPost(
        ip: String,
        useSocksProxy: Boolean,
        useFrag: Boolean,
        path: String,
        params: Map<String, String>,
        cookies: MutableMap<String, String>
    ): RawHttpResp {
        val formBody = params.entries.joinToString("&") {
            "${URLEncoder.encode(it.key, "UTF-8")}=${URLEncoder.encode(it.value, "UTF-8")}"
        }
        // Step 1: initial POST to obtain Digest challenge (or 200 directly if cookie-authenticated)
        val first = executeSinglePost(ip, useSocksProxy, useFrag, path, formBody, cookies, null)
        if (first.statusCode != 401) return first
        val wwwAuth = first.firstHeader("WWW-Authenticate") ?: return first
        if (!wwwAuth.startsWith("Digest", ignoreCase = true)) return first
        val challenge = parseDigestChallenge(wwwAuth)
        val authHdr = buildDigestAuthHeader(challenge, "POST", path) ?: return first
        // Step 2: authenticated POST with RFC 2617 Digest Authorization header
        return executeSinglePost(ip, useSocksProxy, useFrag, path, formBody, cookies, authHdr)
    }

    private fun resolveApiCandidates(): List<String> {
        val ips = mutableListOf<String>()
        DnsCleanResolver.resolveDohIp(API_HOST)?.let { ip ->
            if (!ip.startsWith("10.") && !ip.startsWith("127.")) ips.add(ip)
        }
        ips.addAll(FALLBACK_API_IPS)
        return ips.distinct()
    }

    private fun isReturnCodeOk(json: JSONObject): Boolean {
        val rc = json.optJSONObject("return_code") ?: return true
        return rc.has("0")
    }

    // ==================== REGISTRATION & GATEWAY DISCOVERY ====================

    fun registerOrLoadCredentials(context: Context, forceRenew: Boolean = false): Pair<OperaCredentials?, String> {
        init(context)
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        if (!forceRenew) {
            getSavedCredentials(context)?.let {
                return it to (if (isFa) "✓ هویت Opera VPN آماده است" else "✓ Opera VPN credentials ready")
            }
        }
        val isProxyUp = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
        val hasExternalVpn = isExternalVpnActive()
        val candidates = resolveApiCandidates()
        val attempts = buildList {
            if (isProxyUp) add(Triple("proxy", true, false))
            if (hasExternalVpn) add(Triple("system", false, false))
            for (ip in candidates) add(Triple(ip, false, true)) // Anti-DPI TLS Record-Layer fragment
            for (ip in candidates) add(Triple(ip, false, false)) // Direct unfragmented fallback
        }

        var lastErrMsg = ""
        for ((ip, viaProxy, useFrag) in attempts) {
            try {
                val cookies = linkedMapOf<String, String>()
                val email = "${randomEmailLocalPart()}@$CLIENT_TYPE.best.vpn"
                val subPass = sha1UpperHex(email)
                val deviceHash = randomUpperHex(20)

                val subResp = rpcDigestPost(
                    ip = ip,
                    useSocksProxy = viaProxy,
                    useFrag = useFrag,
                    path = "/v4/register_subscriber",
                    params = mapOf("email" to email, "password" to subPass),
                    cookies = cookies
                )
                if (subResp.statusCode != 200) {
                    lastErrMsg = "Subscriber HTTP ${subResp.statusCode}"
                    continue
                }
                val subJson = JSONObject(subResp.body)
                if (!isReturnCodeOk(subJson)) {
                    lastErrMsg = "Subscriber API ${subJson.optJSONObject("return_code")}"
                    continue
                }

                val devResp = rpcDigestPost(
                    ip = ip,
                    useSocksProxy = viaProxy,
                    useFrag = useFrag,
                    path = "/v4/register_device",
                    params = mapOf(
                        "client_type" to CLIENT_TYPE,
                        "device_hash" to deviceHash,
                        "device_name" to "Opera-Browser-Client"
                    ),
                    cookies = cookies
                )
                if (devResp.statusCode != 200) {
                    lastErrMsg = "Device HTTP ${devResp.statusCode}"
                    continue
                }
                val devJson = JSONObject(devResp.body)
                if (!isReturnCodeOk(devJson)) {
                    lastErrMsg = "Device API ${devJson.optJSONObject("return_code")}"
                    continue
                }
                val dataObj = devJson.optJSONObject("data") ?: devJson
                val devId = dataObj.optString("device_id", "").trim()
                val devPass = dataObj.optString("device_password", "").trim()
                if (devId.isNotEmpty() && devPass.isNotEmpty()) {
                    val devHash = sha1UpperHex(devId)
                    val creds = OperaCredentials(devId, devHash, devPass, email, subPass)
                    getPrefs(context).edit()
                        .putString("device_id", devId)
                        .putString("device_id_hash", devHash)
                        .putString("device_pass", devPass)
                        .putString("sub_email", email)
                        .putString("sub_pass", subPass)
                        .apply()
                    val viaTag = if (viaProxy) "Proxy" else if (useFrag) "Anti-DPI Frag" else "Direct"
                    AppLogger.log("OPERA VPN: Registered anonymous device via $viaTag (hash=${devHash.take(10)}...)")
                    return creds to (if (isFa) "✓ اکانت رایگان Opera VPN ثبت شد ($viaTag)" else "✓ Opera Free VPN registered ($viaTag)")
                }
            } catch (e: Throwable) {
                lastErrMsg = e.message?.take(60) ?: e.javaClass.simpleName
            }
        }
        return null to (if (isFa) "✗ ثبت‌نام Opera VPN ناموفق بود ($lastErrMsg)" else "✗ Opera VPN registration failed ($lastErrMsg)")
    }

    fun discoverGateways(context: Context, regionCode: String = "EU"): Pair<List<OperaGateway>, String> {
        init(context)
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        val region = regionCode.trim().uppercase().takeIf { it in listOf("EU", "AM", "AS") } ?: "EU"
        val (creds, regMsg) = registerOrLoadCredentials(context, forceRenew = false)
        if (creds == null) {
            val cached = loadCachedGateways(context, region)
            return if (cached.isNotEmpty()) cached to "$regMsg (Cached ${cached.size})" else emptyList<OperaGateway>() to regMsg
        }

        val isProxyUp = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
        val hasExternalVpn = isExternalVpnActive()
        val candidates = resolveApiCandidates()
        val attempts = buildList {
            if (isProxyUp) add(Triple("proxy", true, false))
            if (hasExternalVpn) add(Triple("system", false, false))
            for (ip in candidates) add(Triple(ip, false, true))
            for (ip in candidates) add(Triple(ip, false, false))
        }

        var lastErrMsg = ""
        for ((ip, viaProxy, useFrag) in attempts) {
            try {
                val cookies = linkedMapOf<String, String>()
                // Login subscriber session if needed so discover has valid session cookies
                if (creds.subscriberEmail.isNotBlank() && creds.subscriberPassword.isNotBlank()) {
                    rpcDigestPost(
                        ip = ip,
                        useSocksProxy = viaProxy,
                        useFrag = useFrag,
                        path = "/v4/subscriber_login",
                        params = mapOf(
                            "login" to creds.subscriberEmail,
                            "password" to creds.subscriberPassword,
                            "client_type" to CLIENT_TYPE
                        ),
                        cookies = cookies
                    )
                }
                val resp = rpcDigestPost(
                    ip = ip,
                    useSocksProxy = viaProxy,
                    useFrag = useFrag,
                    path = "/v4/discover",
                    params = mapOf(
                        "serial_no" to creds.deviceIdHash,
                        "requested_geo" to region
                    ),
                    cookies = cookies
                )
                if (resp.statusCode != 200) {
                    lastErrMsg = "Discover HTTP ${resp.statusCode}"
                    continue
                }
                val list = parseDiscoverIpsJson(resp.body, region)
                if (list.isNotEmpty()) {
                    getPrefs(context).edit().putString("gw_$region", resp.body).apply()
                    val viaTag = if (viaProxy) "Proxy" else if (useFrag) "Anti-DPI Frag" else "Direct"
                    AppLogger.log("OPERA VPN: Discovered ${list.size} gateway(s) in $region via $viaTag")
                    return list to (if (isFa) "✓ ${list.size} گیت‌وی Opera VPN در منطقه $region دریافت و ذخیره شد ($viaTag)" else "✓ Found & cached ${list.size} Opera gateway(s) in $region ($viaTag)")
                } else {
                    lastErrMsg = "Empty gateway list"
                }
            } catch (e: Throwable) {
                lastErrMsg = e.message?.take(60) ?: e.javaClass.simpleName
            }
        }
        val cached = loadCachedGateways(context, region)
        if (cached.isNotEmpty()) {
            return cached to (if (isFa) "⚠ آپدیت ناموفق ($lastErrMsg) • ${cached.size} گیت‌وی ذخیره‌شده نمایش داده شد" else "⚠ Refresh failed ($lastErrMsg) • showing ${cached.size} cached gateway(s)")
        }
        return emptyList<OperaGateway>() to (if (isFa) "✗ دریافت لیست گیت‌وی Opera VPN ناموفق بود ($lastErrMsg)" else "✗ Failed to discover Opera gateways ($lastErrMsg)")
    }

    fun buildUriForGateway(gw: OperaGateway, creds: OperaCredentials, enableFrag: Boolean = true): String {
        val remark = URLEncoder.encode("Opera VPN • ${gw.country} (${gw.ip})", "UTF-8").replace("+", "%20")
        // Opera HTTPS CONNECT proxy expects UPPERCASE_SHA1(device_id) as Basic Auth username!
        val userPart = "${URLEncoder.encode(creds.deviceIdHash, "UTF-8")}:${URLEncoder.encode(creds.devicePassword, "UTF-8")}"
        val params = mutableListOf(
            "region=${URLEncoder.encode(gw.region, "UTF-8")}",
            "sni=${URLEncoder.encode(gw.host, "UTF-8")}"
        )
        if (enableFrag) params.add("frag=1")
        return "operavpn://$userPart@${gw.ip}:${gw.port}?${params.joinToString("&")}#$remark"
    }

    fun measureGatewayPing(parsed: ParsedConfig, timeoutMs: Int = 2200): Long {
        val host = parsed.server.trim().removeSurrounding("[", "]")
        val port = parsed.port.takeIf { it in 1..65535 } ?: 443
        if (host.isBlank() || host.equals("auto", true)) return -1L
        val region = parsed.spiderX.trim().ifBlank { "eu" }
        val sni = normalizeGatewaySni(parsed.sni, region, 0)
        val useFrag = parsed.allowInsecure
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            val t0 = System.nanoTime()
            raw = Socket()
            raw.tcpNoDelay = true
            try { raw.bind(InetSocketAddress(0)) } catch (_: Throwable) {}
            activeVpnService?.let { svc -> try { svc.protect(raw) } catch (_: Throwable) {} }
            raw.connect(InetSocketAddress(InetAddress.getByName(host), port), timeoutMs)
            raw.soTimeout = timeoutMs
            val base = if (useFrag) {
                val rSock = raw
                object : Socket() {
                    override fun getInputStream() = rSock.getInputStream()
                    override fun getOutputStream() = AntiDpiFragmentStream(rSock.getOutputStream(), 24, 2L)
                    override fun close() = rSock.close()
                    override fun isConnected() = rSock.isConnected
                    override fun isClosed() = rSock.isClosed
                    override fun getInetAddress() = rSock.inetAddress
                    override fun getPort() = rSock.port
                    override fun getLocalAddress() = rSock.localAddress
                    override fun getLocalPort() = rSock.localPort
                    override fun getRemoteSocketAddress() = rSock.remoteSocketAddress
                    override fun getLocalSocketAddress() = rSock.localSocketAddress
                    override fun setSoTimeout(t: Int) { rSock.soTimeout = t }
                    override fun getSoTimeout() = rSock.soTimeout
                    override fun setTcpNoDelay(on: Boolean) { rSock.tcpNoDelay = on }
                    override fun getTcpNoDelay() = rSock.tcpNoDelay
                }
            } else raw
            val factory = SSLContext.getDefault().socketFactory as SSLSocketFactory
            ssl = factory.createSocket(base, sni, port, true) as SSLSocket
            val p = ssl.sslParameters
            p.endpointIdentificationAlgorithm = "HTTPS"
            try { p.serverNames = listOf(SNIHostName(sni)) } catch (_: Throwable) {}
            ssl.sslParameters = p
            ssl.startHandshake()
            ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
        } catch (_: Throwable) {
            -1L
        } finally {
            try { ssl?.close() } catch (_: Throwable) {}
            try { raw?.close() } catch (_: Throwable) {}
        }
    }

    @Synchronized
    fun start(context: Context?, parsed: ParsedConfig): Int {
        stop()
        if (context != null) init(context)
        val ctx = context ?: appContext
        lastError = ""

        var proxyUser = parsed.uuid.trim()
        var proxyPass = parsed.encryption.takeUnless { it == "none" }?.trim().orEmpty()
        var targetIp = parsed.server.trim().removeSurrounding("[", "]")
        var targetPort = parsed.port.takeIf { it in 1..65535 } ?: 443
        var targetSni = parsed.sni.trim()
        val region = parsed.spiderX.trim().uppercase().ifBlank { "EU" }
        val useFrag = parsed.allowInsecure

        if ((proxyUser.isBlank() || proxyPass.isBlank()) && ctx != null) {
            val (creds, err) = registerOrLoadCredentials(ctx, forceRenew = false)
            if (creds == null) {
                lastError = err
                return 0
            }
            proxyUser = creds.deviceIdHash
            proxyPass = creds.devicePassword
        }
        if ((targetIp.isBlank() || targetIp.equals("auto", true)) && ctx != null) {
            val cached = loadCachedGateways(ctx, region)
            val first = cached.firstOrNull() ?: discoverGateways(ctx, region).first.firstOrNull()
            if (first == null) {
                lastError = "No Opera VPN gateway available for $region"
                return 0
            }
            targetIp = first.ip
            targetPort = first.port
            if (targetSni.isBlank()) targetSni = first.host
        }
        targetSni = normalizeGatewaySni(targetSni, region, 0)
        if (proxyUser.isBlank() || proxyPass.isBlank() || targetIp.isBlank()) {
            lastError = "Opera VPN credentials or gateway missing"
            return 0
        }

        val authHeader = "Basic " + Base64.encodeToString("$proxyUser:$proxyPass".toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
        return try {
            val srv = ServerSocket()
            srv.reuseAddress = true
            srv.bind(InetSocketAddress("127.0.0.1", LOCAL_OPERA_SOCKS_PORT))
            serverSocket = srv
            if (workerPool.isShutdown) workerPool = Executors.newCachedThreadPool()
            running.set(true)
            isRunning = true
            activeLocalPort = LOCAL_OPERA_SOCKS_PORT
            activeGatewayLabel = "$region ($targetIp:$targetPort)"
            AppLogger.log("OPERA VPN: Local SOCKS5 bridge listening on 127.0.0.1:$LOCAL_OPERA_SOCKS_PORT -> $targetIp:$targetPort (SNI=$targetSni, frag=$useFrag)")

            workerPool.execute {
                while (running.get() && !srv.isClosed) {
                    try {
                        val clientSock = srv.accept()
                        workerPool.execute {
                            handleSocksClient(clientSock, targetIp, targetPort, targetSni, authHeader, useFrag)
                        }
                    } catch (_: Throwable) {
                        if (!running.get()) break
                    }
                }
            }
            LOCAL_OPERA_SOCKS_PORT
        } catch (e: Throwable) {
            lastError = "Opera VPN bind failed: ${e.message}"
            stop()
            0
        }
    }

    private fun readExact(inp: InputStream, n: Int): ByteArray? {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = inp.read(buf, off, n - off)
            if (r <= 0) return null
            off += r
        }
        return buf
    }

    private fun readHttpStatusBlock(inp: InputStream): String? {
        val bos = ByteArrayOutputStream(256)
        var state = 0
        var count = 0
        while (count < 4096) {
            val b = inp.read()
            if (b < 0) return null
            bos.write(b)
            count++
            state = when (state) {
                0 -> if (b == 13) 1 else 0
                1 -> if (b == 10) 2 else if (b == 13) 1 else 0
                2 -> if (b == 13) 3 else 0
                3 -> if (b == 10) 4 else if (b == 13) 1 else 0
                else -> 4
            }
            if (state == 4) return bos.toString("ISO-8859-1")
        }
        return null
    }

    private fun handleSocksClient(
        client: Socket,
        gwIp: String,
        gwPort: Int,
        gwSni: String,
        proxyAuth: String,
        useFrag: Boolean
    ) {
        var rawUp: Socket? = null
        var sslUp: SSLSocket? = null
        try {
            client.tcpNoDelay = true
            client.soTimeout = 20_000
            val cIn = client.getInputStream()
            val cOut = client.getOutputStream()

            if (cIn.read() != 0x05) return
            val nMethods = cIn.read()
            if (nMethods <= 0) return
            readExact(cIn, nMethods) ?: return
            cOut.write(byteArrayOf(0x05, 0x00))
            cOut.flush()

            val hdr = readExact(cIn, 4) ?: return
            if (hdr[0] != 0x05.toByte() || hdr[1] != 0x01.toByte()) {
                cOut.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                cOut.flush()
                return
            }
            val destHost = when (hdr[3].toInt() and 0xFF) {
                0x01 -> {
                    val b = readExact(cIn, 4) ?: return
                    InetAddress.getByAddress(b).hostAddress ?: return
                }
                0x03 -> {
                    val dLen = cIn.read()
                    if (dLen <= 0) return
                    String(readExact(cIn, dLen) ?: return, Charsets.UTF_8)
                }
                0x04 -> {
                    val b = readExact(cIn, 16) ?: return
                    "[${InetAddress.getByAddress(b).hostAddress}]"
                }
                else -> return
            }
            val pBytes = readExact(cIn, 2) ?: return
            val destPort = ((pBytes[0].toInt() and 0xFF) shl 8) or (pBytes[1].toInt() and 0xFF)

            rawUp = Socket()
            rawUp.tcpNoDelay = true
            try { rawUp.bind(InetSocketAddress(0)) } catch (_: Throwable) {}
            activeVpnService?.let { svc -> try { svc.protect(rawUp) } catch (_: Throwable) {} }
            rawUp.connect(InetSocketAddress(InetAddress.getByName(gwIp), gwPort), 7000)
            rawUp.soTimeout = 25_000

            val wrapped = if (useFrag) {
                val rSock = rawUp
                object : Socket() {
                    override fun getInputStream() = rSock.getInputStream()
                    override fun getOutputStream() = AntiDpiFragmentStream(rSock.getOutputStream(), 24, 2L)
                    override fun close() = rSock.close()
                    override fun isConnected() = rSock.isConnected
                    override fun isClosed() = rSock.isClosed
                    override fun getInetAddress() = rSock.inetAddress
                    override fun getPort() = rSock.port
                    override fun getLocalAddress() = rSock.localAddress
                    override fun getLocalPort() = rSock.localPort
                    override fun getRemoteSocketAddress() = rSock.remoteSocketAddress
                    override fun getLocalSocketAddress() = rSock.localSocketAddress
                    override fun setSoTimeout(t: Int) { rSock.soTimeout = t }
                    override fun getSoTimeout() = rSock.soTimeout
                    override fun setTcpNoDelay(on: Boolean) { rSock.tcpNoDelay = on }
                    override fun getTcpNoDelay() = rSock.tcpNoDelay
                }
            } else rawUp

            val factory = SSLContext.getDefault().socketFactory as SSLSocketFactory
            sslUp = factory.createSocket(wrapped, gwSni, gwPort, true) as SSLSocket
            val sp = sslUp.sslParameters
            sp.endpointIdentificationAlgorithm = "HTTPS"
            sp.applicationProtocols = arrayOf("http/1.1")
            try { sp.serverNames = listOf(SNIHostName(gwSni)) } catch (_: Throwable) {}
            sslUp.sslParameters = sp
            sslUp.startHandshake()

            val connectReq = "CONNECT $destHost:$destPort HTTP/1.1\r\n" +
                "Host: $destHost:$destPort\r\n" +
                "Proxy-Authorization: $proxyAuth\r\n" +
                "User-Agent: $USER_AGENT\r\n" +
                "Proxy-Connection: Keep-Alive\r\n\r\n"
            val upOut = sslUp.getOutputStream()
            val upIn = sslUp.getInputStream()
            upOut.write(connectReq.toByteArray(Charsets.US_ASCII))
            upOut.flush()

            val respHdr = readHttpStatusBlock(upIn) ?: return
            val firstLine = respHdr.lineSequence().firstOrNull().orEmpty()
            if (!firstLine.contains(" 200")) {
                cOut.write(byteArrayOf(0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                cOut.flush()
                return
            }

            cOut.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            cOut.flush()
            client.soTimeout = 0
            sslUp.soTimeout = 0

            val tUp = workerPool.submit {
                try {
                    val buf = ByteArray(16384)
                    while (true) {
                        val r = cIn.read(buf)
                        if (r <= 0) break
                        upOut.write(buf, 0, r)
                        upOut.flush()
                    }
                } catch (_: Throwable) {} finally {
                    try { sslUp.shutdownOutput() } catch (_: Throwable) {}
                }
            }
            try {
                val buf = ByteArray(16384)
                while (true) {
                    val r = upIn.read(buf)
                    if (r <= 0) break
                    cOut.write(buf, 0, r)
                    cOut.flush()
                }
            } catch (_: Throwable) {}
            try { tUp.cancel(true) } catch (_: Throwable) {}
        } catch (_: Throwable) {
        } finally {
            try { sslUp?.close() } catch (_: Throwable) {}
            try { rawUp?.close() } catch (_: Throwable) {}
            try { client.close() } catch (_: Throwable) {}
        }
    }

    @Synchronized
    fun stop() {
        running.set(false)
        isRunning = false
        activeLocalPort = 0
        activeGatewayLabel = ""
        try { serverSocket?.close() } catch (_: Throwable) {}
        serverSocket = null
    }
}
