package com.example.vpnclient.core

import android.content.Context
import com.example.vpnclient.parser.ParsedConfig
import com.example.vpnclient.service.TunnelVpnService
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.FilterOutputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Real Riseup VPN (LEAP v3 API) client generator with:
 * - Anti-DPI Direct Fetch (DoH + tiny 3-byte TLS ClientHello Fragmentation -> works WITHOUT any active VPN!)
 * - Automatic Riseup LEAP CA pinning (combines Android system CAs + official Riseup ca.crt)
 * - Persistent EncryptedSharedPreferences cache (server list & cert remain visible across dialog/app restarts!)
 */
object RiseupVpnEngine {
    private const val EIP_URL = "https://api.black.riseup.net/3/config/eip-service.json"
    private const val CERT_URL = "https://api.black.riseup.net/3/cert"
    private const val CA_URL = "https://black.riseup.net/ca.crt"
    private const val PREFS_NAME = "kpc_riseup_vpn_secure_v1"

    // Verified official Riseup LEAP API IPs (bypass DNS poisoning like 10.10.34.36 when DoH is slow)
    private val FALLBACK_API_IPS = listOf("198.252.153.67", "198.252.153.106")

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

    private fun buildCombinedSslSocketFactory(extraCaPem: String?): Pair<SSLSocketFactory, X509TrustManager> {
        val sysTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        sysTmf.init(null as KeyStore?)
        val sysTm = sysTmf.trustManagers.filterIsInstance<X509TrustManager>().first()

        var extraTm: X509TrustManager? = null
        if (!extraCaPem.isNullOrBlank() && extraCaPem.contains("BEGIN CERTIFICATE")) {
            try {
                val cf = CertificateFactory.getInstance("X.509")
                val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
                var idx = 0
                Regex("-----BEGIN CERTIFICATE-----[\\s\\S]*?-----END CERTIFICATE-----").findAll(extraCaPem).forEach { m ->
                    val cert = cf.generateCertificate(ByteArrayInputStream(m.value.toByteArray(Charsets.US_ASCII)))
                    ks.setCertificateEntry("riseup-ca-${idx++}", cert)
                }
                val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                tmf.init(ks)
                extraTm = tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
            } catch (_: Throwable) {}
        }

        val combinedTm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                sysTm.checkClientTrusted(chain, authType)
            }
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                try {
                    sysTm.checkServerTrusted(chain, authType)
                } catch (e: Exception) {
                    val custom = extraTm ?: throw e
                    custom.checkServerTrusted(chain, authType)
                }
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> {
                val list = sysTm.acceptedIssuers.toMutableList()
                extraTm?.acceptedIssuers?.let { list.addAll(it) }
                return list.toTypedArray()
            }
        }
        val sc = SSLContext.getInstance("TLS")
        sc.init(null, arrayOf(combinedTm), null)
        return sc.socketFactory to combinedTm
    }

    /** Tiny 3-byte TLS ClientHello fragmenter to bypass SNI DPI without needing an active VPN! */
    private class AntiDpiFragmentStream(out: OutputStream) : FilterOutputStream(out) {
        private var remainingToFrag = 512
        override fun write(b: ByteArray, off: Int, len: Int) {
            if (remainingToFrag > 0 && len > 0) {
                var pos = off
                val end = off + len
                while (pos < end) {
                    val chunk = if (remainingToFrag > 0) (end - pos).coerceAtMost(3) else end - pos
                    out.write(b, pos, chunk)
                    out.flush()
                    pos += chunk
                    if (remainingToFrag > 0) {
                        remainingToFrag = (remainingToFrag - chunk).coerceAtLeast(0)
                        if (pos < end) try { Thread.sleep(6) } catch (_: Throwable) {}
                    }
                }
            } else {
                out.write(b, off, len)
            }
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

    /** Direct Anti-DPI fetch using DoH / verified IPs + 3-byte TLS ClientHello Fragmentation (no VPN required). */
    private fun fetchViaAntiDpiFragment(urlStr: String, extraCaPem: String? = null): String? {
        val u = try { URL(urlStr) } catch (_: Throwable) { return null }
        val host = u.host
        val port = if (u.port > 0) u.port else 443
        val path = u.path.ifBlank { "/" } + (if (!u.query.isNullOrBlank()) "?${u.query}" else "")
        val ips = mutableListOf<String>()
        DnsCleanResolver.resolveDohIp(host)?.let { ip ->
            if (!ip.startsWith("10.") && !ip.startsWith("127.")) ips.add(ip)
        }
        ips.addAll(FALLBACK_API_IPS)

        val (sslFactory, _) = buildCombinedSslSocketFactory(extraCaPem)
        for (ip in ips.distinct()) {
            var raw: Socket? = null
            var ssl: SSLSocket? = null
            try {
                raw = Socket()
                raw.tcpNoDelay = true
                raw.connect(InetSocketAddress(InetAddress.getByName(ip), port), 5500)
                raw.soTimeout = 10_000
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
                ssl = sslFactory.createSocket(fragSock, host, port, true) as SSLSocket
                val params = ssl.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                params.applicationProtocols = arrayOf("http/1.1")
                try { params.serverNames = listOf(SNIHostName(host)) } catch (_: Throwable) {}
                ssl.sslParameters = params
                ssl.startHandshake()

                val req = "GET $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: KeepConnectPro/1.0 (LEAP)\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                ssl.outputStream.write(req.toByteArray(Charsets.US_ASCII))
                ssl.outputStream.flush()

                val bos = ByteArrayOutputStream()
                val buf = ByteArray(4096)
                var total = 0
                val maxBytes = 512 * 1024
                ssl.inputStream.use { inp ->
                    while (total < maxBytes) {
                        val r = inp.read(buf, 0, minOf(buf.size, maxBytes - total))
                        if (r <= 0) break
                        bos.write(buf, 0, r)
                        total += r
                    }
                }
                val (code, body) = decodeHttpResponse(bos.toByteArray())
                if (code in 200..299 && body.isNotEmpty()) return body
            } catch (_: Throwable) {
            } finally {
                try { ssl?.close() } catch (_: Throwable) {}
                try { raw?.close() } catch (_: Throwable) {}
            }
        }
        return null
    }

    private fun buildOkHttpClient(viaSocks: Boolean, extraCaPem: String? = null): OkHttpClient {
        val dohDns = object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                val ip = DnsCleanResolver.resolveDohIp(hostname)
                if (!ip.isNullOrBlank() && !ip.startsWith("10.")) {
                    try { return listOf(InetAddress.getByName(ip)) } catch (_: Throwable) {}
                }
                return FALLBACK_API_IPS.mapNotNull { try { InetAddress.getByName(it) } catch (_: Throwable) { null } }
                    .ifEmpty { Dns.SYSTEM.lookup(hostname) }
            }
        }
        val (sf, tm) = buildCombinedSslSocketFactory(extraCaPem)
        return OkHttpClient.Builder()
            .connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(12, TimeUnit.SECONDS)
            .sslSocketFactory(sf, tm)
            .dns(dohDns)
            .apply {
                if (viaSocks) {
                    val p = CoreBridge.getActiveSocks5Port()
                    if (p in 1024..65535) proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", p)))
                }
            }
            .build()
    }

    private fun fetchViaOkHttp(client: OkHttpClient, url: String): String? {
        return try {
            val req = Request.Builder()
                .url(url)
                .header("User-Agent", "KeepConnectPro/1.0 (LEAP)")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                resp.body?.string()?.trim()
            }
        } catch (_: Throwable) { null }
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
            if (tcpPorts.isEmpty()) tcpPorts.add(443)
            if (udpPorts.isEmpty()) udpPorts.add(1194)
            if (ip.isNotEmpty()) {
                parsedGws.add(RiseupGateway(host, ip, locName, cc, tcpPorts, udpPorts))
            }
        }
        return parsedGws
    }

    fun fetchRiseupBundle(context: Context): Pair<RiseupBundle?, String> {
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        val isProxyUp = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive

        // Fetch order:
        // 1) Active SOCKS5 Proxy (if VPN is connected)
        // 2) Anti-DPI Direct (DoH + 3-byte TLS ClientHello Fragmentation -> bypasses Iran SNI DPI without VPN!)
        // 3) Plain OkHttp + DoH fallback
        val strategies = buildList {
            if (isProxyUp) add("Proxy")
            add("Anti-DPI Frag")
            add("Direct-DoH")
        }
        var lastErr = ""
        for (mode in strategies) {
            try {
                // Step A: Fetch Riseup official CA cert FIRST so api.black.riseup.net LEAP CA is trusted!
                val caPem = when (mode) {
                    "Proxy" -> fetchViaOkHttp(buildOkHttpClient(viaSocks = true), CA_URL)
                    "Anti-DPI Frag" -> fetchViaAntiDpiFragment(CA_URL, null)
                    else -> fetchViaOkHttp(buildOkHttpClient(viaSocks = false), CA_URL)
                }
                if (caPem.isNullOrBlank() || !caPem.contains("BEGIN CERTIFICATE")) {
                    lastErr = "$mode: ca.crt failed"
                    continue
                }

                // Step B: Fetch EIP gateway list + client cert/key using combined System + Riseup CA!
                val eipRaw = when (mode) {
                    "Proxy" -> fetchViaOkHttp(buildOkHttpClient(viaSocks = true, extraCaPem = caPem), EIP_URL)
                    "Anti-DPI Frag" -> fetchViaAntiDpiFragment(EIP_URL, caPem)
                    else -> fetchViaOkHttp(buildOkHttpClient(viaSocks = false, extraCaPem = caPem), EIP_URL)
                }
                if (eipRaw.isNullOrBlank()) {
                    lastErr = "$mode: eip-service.json failed"
                    continue
                }
                val certPem = when (mode) {
                    "Proxy" -> fetchViaOkHttp(buildOkHttpClient(viaSocks = true, extraCaPem = caPem), CERT_URL)
                    "Anti-DPI Frag" -> fetchViaAntiDpiFragment(CERT_URL, caPem)
                    else -> fetchViaOkHttp(buildOkHttpClient(viaSocks = false, extraCaPem = caPem), CERT_URL)
                }
                if (certPem.isNullOrBlank() || !certPem.contains("BEGIN CERTIFICATE")) {
                    lastErr = "$mode: client cert failed"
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
                lastErr = "$mode: ${e.message?.take(55) ?: e.javaClass.simpleName}"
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
            gw.tcpPorts.firstOrNull { it == 443 } ?: gw.tcpPorts.firstOrNull() ?: 443
        } else {
            gw.udpPorts.firstOrNull { it == 1194 } ?: gw.udpPorts.firstOrNull() ?: 1194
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
            appendLine("auth SHA512")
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
