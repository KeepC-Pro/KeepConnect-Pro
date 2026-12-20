package com.example.vpnclient.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import com.example.vpnclient.parser.ParsedConfig
import com.example.vpnclient.service.TunnelVpnService
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.FilterOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Real Riseup VPN (LEAP v3 API) client generator with:
 * - Native RFC 1928 SOCKS5 Remote-DNS HTTPS transport (bypasses local ISP DNS poisoning when KeepConnect VPN is active!)
 * - External VPN auto-detection (uses system TrustManager & network when another VPN app is active)
 * - Upgraded Anti-DPI TLS Record-Layer + TCP Fragmentation (splits Android 15-17 PQ ClientHello SNI without VPN!)
 * - Native Android TrustManagerFactory combining AndroidCAStore + official Riseup LEAP Root CA (full Android 14-17 Conscrypt support)
 * - Persistent EncryptedSharedPreferences cache (server list & cert remain visible across dialog/app restarts)
 */
object RiseupVpnEngine {
    private const val EIP_URL = "https://api.black.riseup.net/3/config/eip-service.json"
    private const val CERT_URL = "https://api.black.riseup.net/3/cert"
    private const val CA_URL = "https://black.riseup.net/ca.crt"
    private const val PREFS_NAME = "kpc_riseup_vpn_secure_v1"

    // Verified official Riseup LEAP API IPs (bypass DNS poisoning like 10.10.34.36 when DoH is slow)
    private val FALLBACK_API_IPS = listOf("198.252.153.67", "198.252.153.106")

    // Verified official Riseup LEAP Root CA (valid 2026-11-03..2031-11-03) used ONLY as fallback
    // when black.riseup.net/ca.crt is transiently unreachable while api.black.riseup.net succeeds.
    private const val EMBEDDED_RISEUP_CA_PEM =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBYjCCAQigAwIBAgIBATAKBggqhkjOPQQDAjAXMRUwEwYDVQQDEwxMRUFQIFJv\n" +
        "b3QgQ0EwHhcNMjYxMTAzMTkwNDQ4WhcNMzExMTAzMTkwOTQ4WjAXMRUwEwYDVQQD\n" +
        "EwxMRUFQIFJvb3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQxOXBGu+gf\n" +
        "pjHzVteGTWL6XnFxtEnKMFpKaJkA/VOHmESzoLsZRQxt88GssxaqC01J17idQiqv\n" +
        "zgNpedmtvFtyo0UwQzAOBgNVHQ8BAf8EBAMCAqQwEgYDVR0TAQH/BAgwBgEB/wIB\n" +
        "ATAdBgNVHQ4EFgQUZdoUlJrCIUNFrpffAq+LQjnwEz4wCgYIKoZIzj0EAwIDSAAw\n" +
        "RQIgAQj003fHNaIWVth97ldbW7RFHIlPBMOpzlnIAXGRGqsCIQDM0Jup2mwcolhm\n" +
        "4tgylCf58Z5pmt7bXAn6fBtoFbwjmA==\n" +
        "-----END CERTIFICATE-----"

    @Volatile private var activeVpnService: android.net.VpnService? = null

    fun protectActiveSocket(vpnService: android.net.VpnService?) {
        activeVpnService = vpnService
    }

    private fun isLocalPortReachable(port: Int): Boolean {
        if (port !in 1024..65535) return false
        return try {
            Socket().use { s -> s.connect(InetSocketAddress("127.0.0.1", port), 220) }
            true
        } catch (_: Throwable) {
            false
        }
    }

    private fun isExternalVpnActive(context: Context): Boolean {
        if (TunnelVpnService.isVpnActive) return false
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return false
            val active = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(active) ?: return false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } catch (_: Throwable) {
            false
        }
    }

    private fun isBogonOrPoisonedIp(ip: String): Boolean {
        val s = ip.trim()
        return s.isEmpty() ||
            s.startsWith("10.") ||
            s.startsWith("127.") ||
            s.startsWith("0.") ||
            s.startsWith("192.168.") ||
            s.startsWith("169.254.") ||
            s.startsWith("100.64.") ||
            s == "::1"
    }

    data class RiseupGateway(
        val host: String,
        val ip: String,
        val location: String,
        val countryCode: String,
        val tcpPorts: List<Int>,
        val udpPorts: List<Int>
    )

    data class RiseupBundle(
        val gateways: List<RiseupGateway>,
        val caCertPem: String,
        val clientCertAndKeyPem: String,
        val fetchedAtMs: Long = System.currentTimeMillis()
    )

    @Volatile private var cachedPrefs: android.content.SharedPreferences? = null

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

    fun loadCachedBundle(context: Context): RiseupBundle? {
        return try {
            val p = getPrefs(context)
            val eipRaw = p.getString("eip_json", "")?.trim().orEmpty()
            val caPem = p.getString("ca_pem", "")?.trim().orEmpty()
            val certPem = p.getString("cert_pem", "")?.trim().orEmpty()
            val ts = p.getLong("fetched_at", 0L)
            if (eipRaw.isBlank() || caPem.isBlank() || certPem.isBlank()) return null
            val gws = parseGateways(eipRaw)
            if (gws.isEmpty()) return null
            RiseupBundle(gws, caPem, certPem, ts)
        } catch (_: Throwable) {
            null
        }
    }

    private fun saveCachedBundle(context: Context, eipRaw: String, caPem: String, certPem: String) {
        try {
            getPrefs(context).edit()
                .putString("eip_json", eipRaw)
                .putString("ca_pem", caPem)
                .putString("cert_pem", certPem)
                .putLong("fetched_at", System.currentTimeMillis())
                .apply()
        } catch (_: Throwable) {}
    }

    fun clearCache(context: Context) {
        try { getPrefs(context).edit().clear().apply() } catch (_: Throwable) {}
    }

    fun formatFetchedTime(tsMs: Long): String {
        if (tsMs <= 0L) return ""
        return try {
            SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date(tsMs))
        } catch (_: Throwable) { "" }
    }

    /**
     * Builds a genuine native Conscrypt/TrustManagerImpl-backed SSLSocketFactory combining
     * Android's system CA store with optional Riseup LEAP Root CA.
     * IMPORTANT: Never uses an anonymous X509TrustManager, which breaks X509TrustManagerExtensions on Android 14-17!
     */
    private fun buildNativeSslSocketFactory(extraCaPem: String?): Pair<SSLSocketFactory, X509TrustManager> {
        val defaultTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(null as KeyStore?)
        }
        val sysTm = defaultTmf.trustManagers.filterIsInstance<X509TrustManager>().first()

        if (extraCaPem.isNullOrBlank() || !extraCaPem.contains("BEGIN CERTIFICATE")) {
            val sc = SSLContext.getInstance("TLS").apply { init(null, arrayOf(sysTm), null) }
            return sc.socketFactory to sysTm
        }

        return try {
            val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
            // Copy all trusted Android system CAs into unified KeyStore
            var idx = 0
            sysTm.acceptedIssuers.forEach { cert ->
                try { ks.setCertificateEntry("sys-ca-${idx++}", cert) } catch (_: Throwable) {}
            }
            // Add Riseup LEAP CA certificate(s)
            val cf = CertificateFactory.getInstance("X.509")
            Regex("-----BEGIN CERTIFICATE-----[\\s\\S]*?-----END CERTIFICATE-----").findAll(extraCaPem).forEach { m ->
                try {
                    val cert = cf.generateCertificate(ByteArrayInputStream(m.value.toByteArray(Charsets.US_ASCII)))
                    ks.setCertificateEntry("riseup-ca-${idx++}", cert)
                } catch (_: Throwable) {}
            }
            val unifiedTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(ks)
            }
            val unifiedTm = unifiedTmf.trustManagers.filterIsInstance<X509TrustManager>().first()
            val sc = SSLContext.getInstance("TLS").apply { init(null, arrayOf(unifiedTm), null) }
            sc.socketFactory to unifiedTm
        } catch (_: Throwable) {
            val sc = SSLContext.getInstance("TLS").apply { init(null, arrayOf(sysTm), null) }
            sc.socketFactory to sysTm
        }
    }

    /**
     * TLS Record-Layer + TCP ClientHello Fragmenter.
     * Splits the ENTIRE initial TLS Handshake record (even large 1200-1600B Android 15-17 PQ ClientHello!)
     * into tiny 24-byte valid TLS handshake records flushed separately over TCP so DPI cannot inspect SNI.
     */
    private class AntiDpiFragmentStream(out: OutputStream) : FilterOutputStream(out) {
        private var fragmentedClientHello = false
        private val headerBuf = ByteArrayOutputStream()

        override fun write(b: ByteArray, off: Int, len: Int) {
            if (len <= 0) return
            if (!fragmentedClientHello) {
                // Conscrypt may write the 5-byte TLS record header first, then the payload in a second write,
                // OR write the entire ClientHello record in one call. Buffer until we have the full first TLS record!
                headerBuf.write(b, off, len)
                val acc = headerBuf.toByteArray()
                if (acc.size >= 5) {
                    val recType = acc[0].toInt() and 0xFF
                    val recMajor = acc[1].toInt() and 0xFF
                    val recMinor = acc[2].toInt() and 0xFF
                    val recLen = ((acc[3].toInt() and 0xFF) shl 8) or (acc[4].toInt() and 0xFF)
                    if (recType == 0x16 && recMajor == 0x03 && recLen in 40..16384) {
                        if (acc.size < 5 + recLen) {
                            // Wait for the rest of the first TLS Handshake record
                            return
                        }
                        fragmentedClientHello = true
                        val payloadStart = 5
                        val payloadEnd = 5 + recLen
                        var pos = payloadStart
                        val chunkMax = 24
                        while (pos < payloadEnd) {
                            val chunkLen = minOf(chunkMax, payloadEnd - pos)
                            val rec = ByteArray(5 + chunkLen)
                            rec[0] = 0x16
                            rec[1] = 0x03
                            rec[2] = recMinor.toByte()
                            rec[3] = ((chunkLen shr 8) and 0xFF).toByte()
                            rec[4] = (chunkLen and 0xFF).toByte()
                            System.arraycopy(acc, pos, rec, 5, chunkLen)
                            out.write(rec)
                            out.flush()
                            pos += chunkLen
                            if (pos < payloadEnd) {
                                try { Thread.sleep(3) } catch (_: Throwable) {}
                            }
                        }
                        // Write any trailing bytes after the first TLS record intact
                        if (acc.size > payloadEnd) {
                            out.write(acc, payloadEnd, acc.size - payloadEnd)
                            out.flush()
                        }
                        headerBuf.reset()
                        return
                    } else {
                        // Not a standard TLS Handshake record -> flush raw bytes in small TCP chunks
                        fragmentedClientHello = true
                        var pos = 0
                        while (pos < acc.size) {
                            val chunk = minOf(16, acc.size - pos)
                            out.write(acc, pos, chunk)
                            out.flush()
                            pos += chunk
                            if (pos < acc.size) try { Thread.sleep(2) } catch (_: Throwable) {}
                        }
                        headerBuf.reset()
                        return
                    }
                }
                return
            }
            out.write(b, off, len)
        }

        override fun flush() {
            if (!fragmentedClientHello && headerBuf.size() > 0) {
                val acc = headerBuf.toByteArray()
                // Only flush early if it's NOT waiting for the second half of a 5-byte TLS header
                if (acc.size != 5 || (acc[0].toInt() and 0xFF) != 0x16) {
                    fragmentedClientHello = true
                    out.write(acc)
                    headerBuf.reset()
                }
            }
            out.flush()
        }
    }

    private fun findBytes(haystack: ByteArray, needle: ByteArray, start: Int = 0): Int {
        if (needle.isEmpty() || haystack.size < needle.size) return -1
        outer@ for (i in start..(haystack.size - needle.size)) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }

    private fun decodeHttpResponse(raw: ByteArray): Pair<Int, String> {
        val sep = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte(), '\r'.code.toByte(), '\n'.code.toByte())
        val crlf = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte())
        val hdrEnd = findBytes(raw, sep, 0)
        if (hdrEnd < 0) return 0 to ""
        val hdr = String(raw, 0, hdrEnd, Charsets.ISO_8859_1)
        val status = hdr.lineSequence().firstOrNull().orEmpty().split(' ').getOrNull(1)?.toIntOrNull() ?: 0
        val bodyStart = hdrEnd + 4
        if (!hdr.lowercase().contains("transfer-encoding: chunked")) {
            return status to String(raw, bodyStart, raw.size - bodyStart, Charsets.UTF_8).trim()
        }
        val out = ByteArrayOutputStream()
        var pos = bodyStart
        while (pos < raw.size) {
            val lineEnd = findBytes(raw, crlf, pos)
            if (lineEnd < 0) break
            val sz = String(raw, pos, lineEnd - pos, Charsets.ISO_8859_1).substringBefore(";").trim().toIntOrNull(16) ?: break
            if (sz == 0) break
            val dataStart = lineEnd + 2
            val take = sz.coerceAtMost((raw.size - dataStart).coerceAtLeast(0))
            out.write(raw, dataStart, take)
            pos = (dataStart + take + 2).coerceAtMost(raw.size)
        }
        return status to String(out.toByteArray(), Charsets.UTF_8).trim()
    }

    private fun readFully(inp: InputStream, buf: ByteArray, off: Int, len: Int): Boolean {
        var read = 0
        while (read < len) {
            val r = inp.read(buf, off + read, len - read)
            if (r <= 0) return false
            read += r
        }
        return true
    }

    private fun executeHttpsOverSocket(
        transportSocket: Socket,
        host: String,
        port: Int,
        path: String,
        sslFactory: SSLSocketFactory
    ): Pair<String?, String> {
        var ssl: SSLSocket? = null
        try {
            ssl = sslFactory.createSocket(transportSocket, host, port, true) as SSLSocket
            val params = ssl.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            params.applicationProtocols = arrayOf("http/1.1")
            try { params.serverNames = listOf(SNIHostName(host)) } catch (_: Throwable) {}
            ssl.sslParameters = params
            ssl.soTimeout = 16_000
            ssl.startHandshake()

            val hv = HttpsURLConnection.getDefaultHostnameVerifier()
            if (!hv.verify(host, ssl.session)) {
                return null to "TLS hostname mismatch for $host"
            }

            val req = "GET $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: KeepConnectPro/1.0 (LEAP)\r\nAccept: */*\r\nConnection: close\r\n\r\n"
            ssl.outputStream.write(req.toByteArray(Charsets.US_ASCII))
            ssl.outputStream.flush()

            val bos = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            var total = 0
            val maxBytes = 512 * 1024
            val inp = ssl.inputStream
            while (total < maxBytes) {
                val r = inp.read(buf, 0, minOf(buf.size, maxBytes - total))
                if (r <= 0) break
                bos.write(buf, 0, r)
                total += r
            }
            val (code, body) = decodeHttpResponse(bos.toByteArray())
            if (code in 200..299 && body.isNotEmpty()) return body to ""
            return null to "HTTP $code (${body.length}B)"
        } catch (e: Throwable) {
            return null to "${e.javaClass.simpleName}: ${e.message?.take(60) ?: "err"}"
        } finally {
            try { ssl?.close() } catch (_: Throwable) {}
        }
    }

    /**
     * Direct RFC 1928 SOCKS5 Remote-DNS HTTPS client!
     * Sends ATYP=0x03 (DOMAINNAME) directly to local VPN SOCKS5 proxy so DNS is resolved on the REMOTE VPN server
     * (100% immune to Iran ISP DNS poisoning like 10.10.34.36 even when KeepConnect is excluded from TUN!).
     */
    private fun fetchViaSocks5RemoteDns(socksPort: Int, urlStr: String, extraCaPem: String? = null): Pair<String?, String> {
        val u = try { URL(urlStr) } catch (e: Throwable) { return null to "bad url" }
        val host = u.host
        val port = if (u.port > 0) u.port else 443
        val path = u.path.ifBlank { "/" } + (if (!u.query.isNullOrBlank()) "?${u.query}" else "")
        val (sslFactory, _) = buildNativeSslSocketFactory(extraCaPem)

        var raw: Socket? = null
        try {
            raw = Socket()
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress("127.0.0.1", socksPort), 6000)
            raw.soTimeout = 16_000
            val out = raw.getOutputStream()
            val inp = raw.getInputStream()

            // SOCKS5 Greeting: VER=5, NMETHODS=1, NO-AUTH=0
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val greetResp = ByteArray(2)
            if (!readFully(inp, greetResp, 0, 2) || greetResp[0] != 0x05.toByte() || greetResp[1] != 0x00.toByte()) {
                return null to "SOCKS5 auth reject"
            }

            // SOCKS5 CONNECT with ATYP=0x03 (Domain Name -> resolved remotely!)
            val hostBytes = host.toByteArray(Charsets.US_ASCII)
            val req = ByteArray(4 + 1 + hostBytes.size + 2)
            req[0] = 0x05
            req[1] = 0x01 // CONNECT
            req[2] = 0x00
            req[3] = 0x03 // DOMAINNAME
            req[4] = hostBytes.size.toByte()
            System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
            req[5 + hostBytes.size] = ((port shr 8) and 0xFF).toByte()
            req[6 + hostBytes.size] = (port and 0xFF).toByte()
            out.write(req)
            out.flush()

            val hdr = ByteArray(4)
            if (!readFully(inp, hdr, 0, 4) || hdr[0] != 0x05.toByte() || hdr[1] != 0x00.toByte()) {
                val rep = hdr[1].toInt() and 0xFF
                return null to "SOCKS5 connect err=$rep"
            }
            // Drain BND.ADDR + BND.PORT
            when (hdr[3].toInt() and 0xFF) {
                0x01 -> { val skip = ByteArray(6); readFully(inp, skip, 0, 6) }
                0x04 -> { val skip = ByteArray(18); readFully(inp, skip, 0, 18) }
                0x03 -> {
                    val lb = ByteArray(1)
                    if (readFully(inp, lb, 0, 1)) {
                        val dlen = lb[0].toInt() and 0xFF
                        val skip = ByteArray(dlen + 2)
                        readFully(inp, skip, 0, skip.size)
                    }
                }
            }

            return executeHttpsOverSocket(raw, host, port, path, sslFactory)
        } catch (e: Throwable) {
            return null to "${e.javaClass.simpleName}: ${e.message?.take(60) ?: "err"}"
        } finally {
            try { raw?.close() } catch (_: Throwable) {}
        }
    }

    /** Direct Anti-DPI fetch using DoH / verified IPs + TLS Record-Layer ClientHello Fragmentation (no VPN required). */
    private fun fetchViaAntiDpiFragment(urlStr: String, extraCaPem: String? = null): Pair<String?, String> {
        val u = try { URL(urlStr) } catch (_: Throwable) { return null to "bad url" }
        val host = u.host
        val port = if (u.port > 0) u.port else 443
        val path = u.path.ifBlank { "/" } + (if (!u.query.isNullOrBlank()) "?${u.query}" else "")
        val ips = mutableListOf<String>()
        DnsCleanResolver.resolveDohIp(host)?.let { ip ->
            if (!isBogonOrPoisonedIp(ip)) ips.add(ip)
        }
        ips.addAll(FALLBACK_API_IPS)

        val (sslFactory, _) = buildNativeSslSocketFactory(extraCaPem)
        var lastErr = "no ip"
        for (ip in ips.distinct()) {
            var raw: Socket? = null
            try {
                raw = Socket()
                raw.tcpNoDelay = true
                if (TunnelVpnService.isVpnActive) {
                    val svc = activeVpnService ?: TunnelVpnService.getActiveVpnService()
                    if (svc != null) {
                        try { raw.bind(InetSocketAddress(0)) } catch (_: Throwable) {}
                        try { svc.protect(raw) } catch (_: Throwable) {}
                    }
                }
                raw.connect(InetSocketAddress(InetAddress.getByName(ip), port), 6500)
                raw.soTimeout = 14_000
                val fragSock = object : Socket() {
                    override fun getInputStream() = raw.getInputStream()
                    override fun getOutputStream() = AntiDpiFragmentStream(raw.getOutputStream())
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
                val (body, err) = executeHttpsOverSocket(fragSock, host, port, path, sslFactory)
                if (!body.isNullOrEmpty()) return body to ""
                lastErr = "$ip -> $err"
            } catch (e: Throwable) {
                lastErr = "$ip -> ${e.javaClass.simpleName}: ${e.message?.take(50) ?: "err"}"
            } finally {
                try { raw?.close() } catch (_: Throwable) {}
            }
        }
        return null to lastErr
    }

    private fun buildOkHttpClient(
        socksPort: Int = -1,
        useSystemDnsOnly: Boolean = false,
        extraCaPem: String? = null
    ): OkHttpClient {
        val (sf, tm) = buildNativeSslSocketFactory(extraCaPem)
        val b = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(16, TimeUnit.SECONDS)
            .sslSocketFactory(sf, tm)

        if (useSystemDnsOnly) {
            // Still guard against ISP poisoned sinkhole IPs (10.10.34.x) if system DNS returns one
            b.dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> {
                    val sys = try { Dns.SYSTEM.lookup(hostname) } catch (_: Throwable) { emptyList() }
                    val clean = sys.filter { !isBogonOrPoisonedIp(it.hostAddress.orEmpty()) }
                    if (clean.isNotEmpty()) return clean
                    return FALLBACK_API_IPS.mapNotNull { try { InetAddress.getByName(it) } catch (_: Throwable) { null } }
                        .ifEmpty { sys }
                }
            })
        } else {
            val dohDns = object : Dns {
                override fun lookup(hostname: String): List<InetAddress> {
                    val ip = DnsCleanResolver.resolveDohIp(hostname)
                    if (!ip.isNullOrBlank() && !isBogonOrPoisonedIp(ip)) {
                        try { return listOf(InetAddress.getByName(ip)) } catch (_: Throwable) {}
                    }
                    return FALLBACK_API_IPS.mapNotNull { try { InetAddress.getByName(it) } catch (_: Throwable) { null } }
                        .ifEmpty { Dns.SYSTEM.lookup(hostname) }
                }
            }
            b.dns(dohDns)
        }

        if (socksPort in 1024..65535) {
            b.proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort)))
        }
        return b.build()
    }

    private fun fetchViaOkHttp(client: OkHttpClient, url: String): Pair<String?, String> {
        return try {
            val req = Request.Builder()
                .url(url)
                .header("User-Agent", "KeepConnectPro/1.0 (LEAP)")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null to "HTTP ${resp.code}"
                val body = resp.body?.string()?.trim()
                if (body.isNullOrEmpty()) return null to "empty body"
                body to ""
            }
        } catch (e: Throwable) {
            null to "${e.javaClass.simpleName}: ${e.message?.take(60) ?: "err"}"
        }
    }

    private fun parseGateways(eipRaw: String): List<RiseupGateway> {
        val root = JSONObject(eipRaw)
        val locationsObj = root.optJSONObject("locations") ?: JSONObject()
        val gwsArr = root.optJSONArray("gateways") ?: return emptyList()
        val parsedGws = mutableListOf<RiseupGateway>()
        for (i in 0 until gwsArr.length()) {
            val gw = gwsArr.optJSONObject(i) ?: continue
            val ip = gw.optString("ip_address", "").trim()
            val host = gw.optString("host", "").trim()
            val locKey = gw.optString("location", "").trim()
            val locInfo = locationsObj.optJSONObject(locKey)
            val locName = locInfo?.optString("name", locKey)?.trim().orEmpty().ifBlank { locKey }
            val cc = locInfo?.optString("country_code", "US")?.trim()?.uppercase().orEmpty().ifBlank { "US" }

            val tcpPorts = mutableListOf<Int>()
            val udpPorts = mutableListOf<Int>()
            val transports = gw.optJSONObject("capabilities")?.optJSONArray("transport")
            if (transports != null) {
                for (t in 0 until transports.length()) {
                    val tr = transports.optJSONObject(t) ?: continue
                    if (!tr.optString("type", "").equals("openvpn", true)) continue
                    val protos = tr.optJSONArray("protocols")
                    val ports = tr.optJSONArray("ports")
                    val protoList = mutableListOf<String>()
                    if (protos != null) for (p in 0 until protos.length()) protoList.add(protos.optString(p).lowercase())
                    if (ports != null) {
                        for (p in 0 until ports.length()) {
                            val pn = ports.optString(p).toIntOrNull() ?: continue
                            if ("tcp" in protoList && pn !in tcpPorts) tcpPorts.add(pn)
                            if ("udp" in protoList && pn !in udpPorts) udpPorts.add(pn)
                        }
                    }
                }
            }
            if (tcpPorts.isEmpty()) tcpPorts.add(1194)
            if (udpPorts.isEmpty()) udpPorts.add(1194)
            if (ip.isNotEmpty()) {
                parsedGws.add(RiseupGateway(host, ip, locName, cc, tcpPorts, udpPorts))
            }
        }
        return parsedGws
    }

    private fun detectActiveLocalSocksPort(): Int {
        val candidates = listOf(CoreBridge.getActiveSocks5Port(), TunnelVpnService.LOCAL_PROXY_PORT).distinct()
        for (p in candidates) {
            if (isLocalPortReachable(p)) return p
        }
        return -1
    }

    fun fetchRiseupBundle(context: Context): Pair<RiseupBundle?, String> {
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        val isKeepConnectVpnUp = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
        val liveSocksPort = if (isKeepConnectVpnUp) detectActiveLocalSocksPort() else -1
        val hasExternalVpn = isExternalVpnActive(context)

        // Fetch order tailored to exact network state:
        // 1) KeepConnect VPN active -> SOCKS5-RemoteDNS FIRST (sends domain to remote VPN, 0% DNS poisoning!),
        //    then SOCKS5-OkHttp (with clean fallback IPs), then Anti-DPI Frag (protected bypass), then Direct-DoH.
        // 2) External VPN app active -> Direct-System FIRST (routes straight through external VPN TUN!),
        //    then Direct-DoH, then Anti-DPI Frag.
        // 3) No VPN active -> Anti-DPI Frag FIRST (TLS record-layer split bypasses SNI DPI!),
        //    then Direct-DoH, then Direct-System.
        val strategies = buildList {
            if (liveSocksPort > 0) {
                add("VPN-SOCKS5")
                add("VPN-OkHttp")
            }
            if (hasExternalVpn) {
                add("External-VPN")
            }
            add("Anti-DPI Frag")
            add("Direct-DoH")
            if (!hasExternalVpn) add("Direct-System")
        }

        fun fetchUrl(mode: String, url: String, extraCaPem: String? = null): Pair<String?, String> {
            return when (mode) {
                "VPN-SOCKS5" -> fetchViaSocks5RemoteDns(liveSocksPort, url, extraCaPem)
                "VPN-OkHttp" -> fetchViaOkHttp(buildOkHttpClient(socksPort = liveSocksPort, useSystemDnsOnly = false, extraCaPem = extraCaPem), url)
                "External-VPN" -> fetchViaOkHttp(buildOkHttpClient(socksPort = -1, useSystemDnsOnly = true, extraCaPem = extraCaPem), url)
                "Anti-DPI Frag" -> fetchViaAntiDpiFragment(url, extraCaPem)
                "Direct-DoH" -> fetchViaOkHttp(buildOkHttpClient(socksPort = -1, useSystemDnsOnly = false, extraCaPem = extraCaPem), url)
                else -> fetchViaOkHttp(buildOkHttpClient(socksPort = -1, useSystemDnsOnly = true, extraCaPem = extraCaPem), url)
            }
        }

        var lastErr = ""
        for (mode in strategies) {
            try {
                // Step A: Fetch live Riseup official CA cert (fallback to verified embedded CA if ca.crt endpoint glitches)
                val (liveCa, caErr) = fetchUrl(mode, CA_URL, null)
                val caPem = if (!liveCa.isNullOrBlank() && liveCa.contains("BEGIN CERTIFICATE")) liveCa else EMBEDDED_RISEUP_CA_PEM
                if (liveCa.isNullOrBlank()) {
                    AppLogger.log("RISEUP VPN [$mode]: ca.crt fallback to embedded ($caErr)")
                }

                // Step B: Fetch EIP gateway list + client cert/key using native Android TrustManager (+ Riseup CA)
                val (eipRaw, eipErr) = fetchUrl(mode, EIP_URL, caPem)
                if (eipRaw.isNullOrBlank()) {
                    lastErr = "$mode eip: $eipErr"
                    AppLogger.log("RISEUP VPN: $lastErr")
                    continue
                }
                val (certPem, certErr) = fetchUrl(mode, CERT_URL, caPem)
                if (certPem.isNullOrBlank() || !certPem.contains("BEGIN CERTIFICATE")) {
                    lastErr = "$mode cert: ${certErr.ifBlank { "missing PEM" }}"
                    AppLogger.log("RISEUP VPN: $lastErr")
                    continue
                }

                val parsedGws = parseGateways(eipRaw)
                if (parsedGws.isNotEmpty()) {
                    saveCachedBundle(context, eipRaw, caPem, certPem)
                    val bundle = RiseupBundle(parsedGws, caPem, certPem, System.currentTimeMillis())
                    AppLogger.log("RISEUP VPN: Fetched & cached ${parsedGws.size} live gateway(s) + LEAP cert via $mode")
                    val msg = if (isFa) {
                        "✓ ${parsedGws.size} سرور زنده Riseup VPN + گواهی تازه دریافت و ذخیره شد ($mode)"
                    } else {
                        "✓ Fetched & saved ${parsedGws.size} live Riseup gateway(s) + cert ($mode)"
                    }
                    return bundle to msg
                }
            } catch (e: Throwable) {
                lastErr = "$mode: ${e.message?.take(60) ?: e.javaClass.simpleName}"
                AppLogger.log("RISEUP VPN: $lastErr")
            }
        }

        // If network failed, keep showing previously cached bundle if present!
        val cached = loadCachedBundle(context)
        if (cached != null) {
            val msg = if (isFa) {
                "⚠ آپدیت تازه ناموفق بود ($lastErr) • لیست ذخیره‌شده (${cached.gateways.size} سرور) نمایش داده شد"
            } else {
                "⚠ Fresh fetch failed ($lastErr) • showing cached ${cached.gateways.size} gateway(s)"
            }
            return cached to msg
        }
        return null to (if (isFa) "✗ دریافت گواهی Riseup ناموفق بود ($lastErr)" else "✗ Failed to fetch Riseup cert/gateways ($lastErr)")
    }

    fun buildOpenVpnUri(bundle: RiseupBundle, gw: RiseupGateway, preferTcp: Boolean = true): String {
        val proto = if (preferTcp) "tcp" else "udp"
        val port = if (preferTcp) {
            gw.tcpPorts.firstOrNull { it == 443 }
                ?: gw.tcpPorts.firstOrNull { it == 80 }
                ?: gw.tcpPorts.firstOrNull { it == 1194 }
                ?: gw.tcpPorts.firstOrNull()
                ?: 1194
        } else {
            gw.udpPorts.firstOrNull { it == 1194 }
                ?: gw.udpPorts.firstOrNull { it == 53 }
                ?: gw.udpPorts.firstOrNull()
                ?: 1194
        }
        val keyMatch = Regex("-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z ]*PRIVATE KEY-----").find(bundle.clientCertAndKeyPem)?.value.orEmpty()
        val certMatch = Regex("-----BEGIN CERTIFICATE-----[\\s\\S]*?-----END CERTIFICATE-----").find(bundle.clientCertAndKeyPem)?.value.orEmpty()
        val rawOvpn = buildString {
            appendLine("client")
            appendLine("dev tun")
            appendLine("proto $proto")
            appendLine("remote ${gw.ip} $port")
            appendLine("resolv-retry infinite")
            appendLine("nobind")
            appendLine("persist-key")
            appendLine("persist-tun")
            appendLine("remote-cert-tls server")
            appendLine("cipher AES-256-GCM")
            appendLine("data-ciphers AES-256-GCM")
            appendLine("auth SHA512")
            appendLine("tls-version-min 1.2")
            appendLine("verb 3")
            appendLine("<ca>")
            appendLine(bundle.caCertPem.trim())
            appendLine("</ca>")
            appendLine("<cert>")
            appendLine(certMatch.trim())
            appendLine("</cert>")
            appendLine("<key>")
            appendLine(keyMatch.trim())
            appendLine("</key>")
        }
        val parsed = ParsedConfig(
            protocol = "openvpn",
            name = "Riseup VPN • ${gw.countryCode} ${gw.location} (${proto.uppercase()}:$port)",
            server = gw.ip,
            port = port,
            ovpnRawProfile = rawOvpn,
            ovpnProto = proto,
            ovpnCipher = "AES-256-GCM"
        )
        return OpenVpnEngine.encodeProfileToUri(parsed)
    }
}
