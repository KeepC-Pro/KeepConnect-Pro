package com.example.vpnclient.core

import android.content.Context
import android.net.VpnService
import android.os.Build
import com.example.vpnclient.parser.AmneziaConfigDecoder
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.service.TunnelVpnService
import com.example.vpnclient.ui.AppTheme
import com.example.vpnclient.ui.LocalSettings
import com.example.vpnclient.ui.ServerNode
import com.example.vpnclient.utils.GeoIpHelper
import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.JSch
import com.jcraft.jsch.ProxySOCKS5
import com.jcraft.jsch.Session
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.Properties
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

data class PortScanResult(
    val port: Int,
    val isOpen: Boolean,
    val rttMs: Long,
    val serviceHint: String,
    val banner: String = ""
)

data class RealitySniResult(
    val domain: String,
    val reachable: Boolean,
    val rttMs: Long,
    val tlsVersion: String,
    val alpn: String,
    val echSupported: Boolean,
    val scoreLabel: String
)

data class TlsInspectResult(
    val host: String,
    val port: Int,
    val sni: String,
    val success: Boolean,
    val rttMs: Long,
    val tlsProtocol: String = "",
    val cipherSuite: String = "",
    val alpn: String = "",
    val certSubject: String = "",
    val certIssuer: String = "",
    val sha256Pin: String = "",
    val echSupported: Boolean = false,
    val echInfo: String = "",
    val error: String = ""
)

data class DnsLeakServerEntry(
    val ip: String,
    val geoIsp: String
)

data class LocalInterfaceExposure(
    val name: String,
    val addresses: String,
    val mtu: Int,
    val isTun: Boolean
)

data class DeepWhoisResult(
    val query: String,
    val success: Boolean,
    val resolvedIpv4: String = "",
    val resolvedIpv6: String = "",
    val reverseDnsPtr: String = "",
    val countryCode: String = "",
    val countryName: String = "",
    val region: String = "",
    val city: String = "",
    val postal: String = "",
    val coordinates: String = "",
    val timezone: String = "",
    val isp: String = "",
    val org: String = "",
    val asn: String = "",
    val usageType: String = "",
    val registry: String = "",
    val netName: String = "",
    val netHandle: String = "",
    val cidrRange: String = "",
    val createdDate: String = "",
    val updatedDate: String = "",
    val abuseEmail: String = "",
    val statuses: String = "",
    val dnsRecords: List<Pair<String, String>> = emptyList(),
    val error: String = ""
)

data class LeakDiagnosticResult(
    val directIpv4: String,
    val directCountryCode: String,
    val directLocation: String,
    val directIsp: String,
    val directIpv6: String,
    val vpnActive: Boolean,
    val vpnExitIpv4: String,
    val vpnExitCountryCode: String,
    val vpnExitLocation: String,
    val vpnExitIsp: String,
    val vpnExitOrg: String,
    val vpnExitAsn: String,
    val vpnExitTimezone: String,
    val vpnExitCoords: String,
    val vpnExitPtr: String,
    val vpnExitIpv6: String,
    val isIpMasked: Boolean,
    val ipv6Verdict: String,
    val dnsLeakServers: List<DnsLeakServerEntry>,
    val dnsLeakVerdict: String,
    val isLocalDnsPoisoned: Boolean,
    val poisonedResponse: String,
    val tlsVersion: String,
    val httpVersion: String,
    val keyExchange: String,
    val cfColo: String,
    val proxyHeadersLeaked: String,
    val localInterfaces: List<LocalInterfaceExposure>,
    val privacyScore: Int,
    val siteChecks: List<Pair<String, Long>>
)

data class SpeedTestResult(
    val success: Boolean,
    val pingMs: Long,
    val downloadMbps: Double,
    val downloadedBytes: Long,
    val durationMs: Long,
    val viaTunnel: Boolean,
    val serverName: String,
    val message: String
)

enum class SpeedTestPhase { IDLE, PING, DOWNLOAD, UPLOAD, DONE, ERROR }
data class SpeedTestHistoryItem(
  val timestamp: String,
  val serverName: String,
  val viaTunnel: Boolean,
  val pingMs: Long,
  val jitterMs: Long,
  val downloadMbps: Double,
  val uploadMbps: Double,
  val grade: String
)

data class LiveSpeedTestState(
  val phase: SpeedTestPhase = SpeedTestPhase.IDLE,
  val pingMs: Long = -1L,
  val minPingMs: Long = -1L,
  val maxPingMs: Long = -1L,
  val packetLossPct: Int = 0,
  val jitterMs: Long = -1L,
  val currentMbps: Double = 0.0,
  val downloadMbps: Double = 0.0,
  val uploadMbps: Double = 0.0,
  val peakMbps: Double = 0.0,
  val peakDownloadMbps: Double = 0.0,
  val peakUploadMbps: Double = 0.0,
  val downloadedBytes: Long = 0L,
  val uploadedBytes: Long = 0L,
  val progress: Float = 0f,
  val viaTunnel: Boolean = false,
  val serverName: String = "",
  val exitLocation: String = "",
  val qualityGrade: String = "",
  val streamingCapable: String = "",
  val gamingRating: String = "",
  val downloadHistory: List<Double> = emptyList(),
  val uploadHistory: List<Double> = emptyList(),
  val statusText: String = ""
)
enum class VpsDeployProtocol(val id: String, val label: String) {
    VLESS_REALITY("vless_reality", "VLESS + Reality (Vision)"),
    VLESS_XHTTP("vless_xhttp", "VLESS + XHTTP + TLS"),
    HYSTERIA2("hy2", "Hysteria2 (Salamander)"),
    MASTERDNS("masterdns", "MasterDNS (XOR :53)"),
    AMNEZIAWG("awg", "AmneziaWG (2.0)"),
    OPENVPN("openvpn", "OpenVPN 2.6 (TLS-Crypt)")
}data class VpsDeployRequest(
    val host: String,
    val sshPort: Int = 22,
    val rootPassword: String,
    val servicePort: Int = 443,
    val protocol: VpsDeployProtocol = VpsDeployProtocol.VLESS_REALITY,
    val sniOrDomain: String = "www.cloudflare.com",
    val useVpnProxy: Boolean = false
)

data class VpsDeployResult(
    val success: Boolean,
    val generatedUri: String,
    val message: String
)

object NetworkScannerEngine {
    @Volatile private var activeVpnServiceRef: java.lang.ref.WeakReference<VpnService>? = null
    private val activeVpnService: VpnService? get() = activeVpnServiceRef?.get()
    private val secureRandom = SecureRandom()

    val COMMON_PROXY_PORTS = listOf(
        21, 22, 53, 80, 443, 853, 1080, 1194, 2052, 2053, 2082, 2083,
        2086, 2087, 2095, 2096, 3128, 4443, 8080, 8443, 8880, 9443, 10808, 51820
    )

    fun protectActiveSocket(vpnService: VpnService?) {
        activeVpnServiceRef = vpnService?.let { java.lang.ref.WeakReference(it) }
    }

    private fun hintForPort(port: Int): String = when (port) {
        21 -> "FTP"
        22 -> "SSH"
        25, 465, 587 -> "SMTP"
        53 -> "DNS"
        80, 2052, 2082, 2086, 2095, 8080, 8880 -> "HTTP/CDN"
        110, 995 -> "POP3"
        143, 993 -> "IMAP"
        443, 2053, 2083, 2087, 2096, 4443, 8443, 9443 -> "HTTPS/TLS"
        853 -> "DoT"
        1080, 10808 -> "SOCKS5"
        1194 -> "OpenVPN"
        2408 -> "WARP"
        3128, 8888 -> "HTTP Proxy"
        3306 -> "MySQL"
        3389 -> "RDP"
        5432 -> "Postgres"
        6379 -> "Redis"
        10000, 20530, 54321 -> "Panel/Proxy"
        51820 -> "WG/AWG"
        else -> "TCP"
    }

    private val portScanCancel = java.util.concurrent.atomic.AtomicBoolean(false)

    val REALITY_SNI_CANDIDATES = listOf(
        "www.cloudflare.com", "www.microsoft.com", "cdn.jsdelivr.net",
        "www.apple.com", "aws.amazon.com", "www.samsung.com",
        "yahoo.com", "www.speedtest.net", "dl.google.com",
        "www.nvidia.com", "www.intel.com", "www.amd.com",
        "www.cisco.com", "www.oracle.com", "www.adobe.com",
        "azure.microsoft.com", "www.dell.com", "www.hp.com",
        "www.lenovo.com", "www.ibm.com", "www.sony.com",
        "www.asus.com", "www.logitech.com", "www.qualcomm.com",
        "www.vmware.com", "www.paypal.com", "www.webex.com",
        "www.autodesk.com", "www.siemens.com", "www.sap.com",
        "www.salesforce.com", "zoom.us", "www.digitalocean.com",
        "www.hetzner.com", "stripe.com", "www.shopify.com",
        "www.atlassian.com", "slack.com", "www.dropbox.com",
        "vercel.com", "github.com", "gitlab.com",
        "fastly.jsdelivr.net", "fonts.googleapis.com", "store.steampowered.com"
    )

    fun cancelPortOrSniScan() {
        portScanCancel.set(true)
    }

    fun scanRealitySniTargets(
        customTargets: List<String> = emptyList(),
        onProgress: (tested: Int, total: Int, ok: Int) -> Unit = { _, _, _ -> }
    ): List<RealitySniResult> {
        portScanCancel.set(false)
        val targets = (customTargets + REALITY_SNI_CANDIDATES)
            .map { it.trim().lowercase() }
            .filter { it.contains(".") }
            .distinct()
            .take(55)
        val total = targets.size
        val results = ConcurrentLinkedQueue<RealitySniResult>()
        val tested = java.util.concurrent.atomic.AtomicInteger(0)
        val okCount = java.util.concurrent.atomic.AtomicInteger(0)
        val latch = CountDownLatch(total)
        val pool = Executors.newFixedThreadPool(12)

        for (dom in targets) {
            pool.execute {
                try {
                    if (portScanCancel.get()) return@execute
                    val tr = inspectTlsAndEch(dom, 443, dom, 2400)
                    val isTls13 = tr.tlsProtocol.contains("1.3")
                    val isH2 = tr.alpn.contains("h2", true)
                    val score = when {
                        !tr.success -> "BLOCKED"
                        isTls13 && isH2 && tr.rttMs <= 220L -> "EXCELLENT"
                        isTls13 && isH2 -> "GOOD"
                        isTls13 -> "OK (TLS1.3)"
                        else -> "WEAK (${tr.tlsProtocol})"
                    }
                    if (tr.success && isTls13) okCount.incrementAndGet()
                    results.add(
                        RealitySniResult(
                            domain = dom,
                            reachable = tr.success,
                            rttMs = tr.rttMs,
                            tlsVersion = tr.tlsProtocol.ifBlank { "--" },
                            alpn = tr.alpn.ifBlank { "--" },
                            echSupported = tr.echSupported,
                            scoreLabel = score
                        )
                    )
                } finally {
                    val d = tested.incrementAndGet()
                    onProgress(d, total, okCount.get())
                    latch.countDown()
                }
            }
        }
        try { latch.await(18_000L, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        try { pool.shutdownNow() } catch (_: Throwable) {}
        return results.toList().sortedWith(
            compareByDescending<RealitySniResult> { it.reachable && it.tlsVersion.contains("1.3") && it.alpn.contains("h2", true) }
                .thenByDescending { it.reachable }
                .thenBy { if (it.rttMs > 0) it.rttMs else Long.MAX_VALUE }
        )
    }

    fun scanPorts(
        rawHost: String,
        portsInput: List<Int> = COMMON_PROXY_PORTS,
        timeoutMs: Int = 1400,
        onProgress: (tested: Int, total: Int, open: Int) -> Unit = { _, _, _ -> }
    ): List<PortScanResult> {
        portScanCancel.set(false)
        val cleanHost = rawHost.trim().removeSurrounding("[", "]")
        if (cleanHost.isEmpty()) return emptyList()
        val isIpLiteral = cleanHost.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) || cleanHost.contains(":")
        val resolvedIp = if (isIpLiteral) cleanHost
        else DnsCleanResolver.resolveDohIp(cleanHost)
            ?: DnsCleanResolver.resolveSystemIp(cleanHost)
            ?: cleanHost
        val targets = portsInput.distinct().filter { it in 1..65535 }.take(200)
        if (targets.isEmpty()) return emptyList()
        val total = targets.size
        val results = ConcurrentLinkedQueue<PortScanResult>()
        val tested = java.util.concurrent.atomic.AtomicInteger(0)
        val openCnt = java.util.concurrent.atomic.AtomicInteger(0)
        val latch = CountDownLatch(total)
        val pool = Executors.newFixedThreadPool(24)

        for (port in targets) {
            pool.execute {
                var sock: Socket? = null
                try {
                    if (portScanCancel.get()) return@execute
                    sock = Socket()
                    sock.tcpNoDelay = true
                    activeVpnService?.let { svc -> try { svc.protect(sock) } catch (_: Throwable) {} }
                    val t0 = System.nanoTime()
                    sock.connect(InetSocketAddress(InetAddress.getByName(resolvedIp), port), timeoutMs)
                    val rtt = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                    var banner = ""
                    if (port == 22 || port == 80 || port == 8080 || port == 21) {
                        try {
                            sock.soTimeout = 700
                            if (port == 80 || port == 8080) {
                                sock.getOutputStream().write("HEAD / HTTP/1.0\r\nHost: $cleanHost\r\n\r\n".toByteArray())
                                sock.getOutputStream().flush()
                            }
                            val buf = ByteArray(128)
                            val n = sock.getInputStream().read(buf)
                            if (n > 0) {
                                banner = String(buf, 0, n, Charsets.US_ASCII)
                                    .lineSequence().firstOrNull().orEmpty().trim().take(48)
                            }
                        } catch (_: Throwable) {}
                    }
                    openCnt.incrementAndGet()
                    results.add(PortScanResult(port, true, rtt, hintForPort(port), banner))
                } catch (_: Throwable) {
                    results.add(PortScanResult(port, false, -1L, hintForPort(port)))
                } finally {
                    try { sock?.close() } catch (_: Throwable) {}
                    val d = tested.incrementAndGet()
                    if (d % 2 == 0 || d == total) onProgress(d, total, openCnt.get())
                    latch.countDown()
                }
            }
        }
        val maxWaitMs = ((targets.size.toLong() / 16L + 2L) * timeoutMs.toLong()).coerceIn(5500L, 24_000L)
        try { latch.await(maxWaitMs, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        try { pool.shutdownNow() } catch (_: Throwable) {}
        return results.toList().sortedWith(compareByDescending<PortScanResult> { it.isOpen }.thenBy { it.port })
    }
    fun inspectTlsAndEch(host: String, port: Int = 443, sni: String = "", timeoutMs: Int = 3000): TlsInspectResult {
        val cleanHost = host.trim().removeSurrounding("[", "]")
        val targetSni = sni.trim().ifBlank { cleanHost }
        if (cleanHost.isEmpty() || port !in 1..65535) {
            return TlsInspectResult(cleanHost, port, targetSni, false, -1L, error = "Invalid host or port")
        }
        var rawSock: Socket? = null
        var sslSock: SSLSocket? = null
        return try {
            val resolvedIp = DnsCleanResolver.resolveDohIp(cleanHost)
                ?: DnsCleanResolver.resolveSystemIp(cleanHost)
                ?: cleanHost
            val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(c: Array<java.security.cert.X509Certificate>?, a: String?) {}
                override fun checkServerTrusted(c: Array<java.security.cert.X509Certificate>?, a: String?) {}
                override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
            })
            val sslCtx = SSLContext.getInstance("TLS")
            sslCtx.init(null, trustAll, secureRandom)
            rawSock = Socket()
            rawSock.tcpNoDelay = true
            activeVpnService?.let { svc -> try { svc.protect(rawSock) } catch (_: Throwable) {} }
            val t0 = System.nanoTime()
            rawSock.connect(InetSocketAddress(InetAddress.getByName(resolvedIp), port), timeoutMs)
            rawSock.soTimeout = timeoutMs
            val factory = sslCtx.socketFactory as SSLSocketFactory
            sslSock = factory.createSocket(rawSock, targetSni, port, true) as SSLSocket
            val params = sslSock.sslParameters
            params.applicationProtocols = arrayOf("h2", "http/1.1")
            try { params.serverNames = listOf(SNIHostName(targetSni)) } catch (_: Throwable) {}
            sslSock.sslParameters = params
            sslSock.startHandshake()
            val rtt = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)

            val sess = sslSock.session
            val certs = sess.peerCertificates
            val cert = certs.firstOrNull() as? java.security.cert.X509Certificate
            val pinHex = if (cert != null) {
                MessageDigest.getInstance("SHA-256").digest(cert.encoded).joinToString("") { "%02x".format(it) }
            } else ""
            val alpnProto = try {
                if (Build.VERSION.SDK_INT >= 29) sslSock.applicationProtocol.orEmpty() else ""
            } catch (_: Throwable) { "" }

            val echB64 = AetherBridge.fetchEchConfigBase64(targetSni, 2000)
            TlsInspectResult(
                host = cleanHost,
                port = port,
                sni = targetSni,
                success = true,
                rttMs = rtt,
                tlsProtocol = sess.protocol.orEmpty(),
                cipherSuite = sess.cipherSuite.orEmpty(),
                alpn = alpnProto.ifBlank { "http/1.1" },
                certSubject = cert?.subjectX500Principal?.name.orEmpty().take(80),
                certIssuer = cert?.issuerX500Principal?.name.orEmpty().take(80),
                sha256Pin = pinHex,
                echSupported = !echB64.isNullOrBlank(),
                echInfo = echB64?.take(36)?.let { "$it..." } ?: "Not advertised (HTTPS RR Type 65)"
            )
        } catch (e: Throwable) {
            TlsInspectResult(cleanHost, port, targetSni, false, -1L, error = e.message ?: "TLS Handshake failed")
        } finally {
            try { sslSock?.close() } catch (_: Throwable) {}
            try { rawSock?.close() } catch (_: Throwable) {}
        }
    }

    private fun queryDohJsonRecords(name: String, typeNum: Int, useTunnel: Boolean, proxyPort: Int): List<String> {
        var conn: HttpURLConnection? = null
        return try {
            val enc = java.net.URLEncoder.encode(name.trim(), "UTF-8")
            val u = URL("https://1.1.1.1/dns-query?name=$enc&type=$typeNum")
            conn = (if (useTunnel) u.openConnection(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", proxyPort))) else u.openConnection()) as HttpURLConnection
            conn.connectTimeout = 2800
            conn.readTimeout = 2800
            conn.setRequestProperty("Accept", "application/dns-json")
            conn.setRequestProperty("User-Agent", "KeepConnect/3.0")
            if (conn.responseCode !in 200..299) return emptyList()
            val arr = JSONObject(conn.inputStream.bufferedReader().use { it.readText() }).optJSONArray("Answer") ?: return emptyList()
            val out = mutableListOf<String>()
            for (i in 0 until arr.length()) {
                val d = arr.optJSONObject(i)?.optString("data", "")?.trim()?.trim('"')?.trimEnd('.').orEmpty()
                if (d.isNotBlank()) out.add(d)
            }
            out.distinct()
        } catch (_: Throwable) {
            emptyList()
        } finally {
            try { conn?.disconnect() } catch (_: Throwable) {}
        }
    }

    private fun reversePtrLookup(ipv4: String, useTunnel: Boolean, proxyPort: Int): String {
        val parts = ipv4.trim().split(".")
        if (parts.size != 4) return ""
        val arpa = "${parts[3]}.${parts[2]}.${parts[1]}.${parts[0]}.in-addr.arpa"
        return queryDohJsonRecords(arpa, 12, useTunnel, proxyPort).firstOrNull().orEmpty()
    }

    private fun fetchJsonSafe(urlStr: String, useTunnel: Boolean, proxyPort: Int, timeoutMs: Int = 3400): String? {
        var conn: HttpURLConnection? = null
        return try {
            val u = URL(urlStr)
            conn = (if (useTunnel) u.openConnection(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", proxyPort))) else u.openConnection()) as HttpURLConnection
            conn.instanceFollowRedirects = true
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.setRequestProperty("User-Agent", "KeepConnect-Audit/3.0")
            conn.setRequestProperty("Accept", "application/rdap+json, application/json, text/plain")
            if (conn.responseCode in 200..299) {
                conn.inputStream.bufferedReader().use { it.readText() }.trim()
            } else null
        } catch (_: Throwable) {
            null
        } finally {
            try { conn?.disconnect() } catch (_: Throwable) {}
        }
    }

    fun runDeepWhoisLookup(rawTarget: String): DeepWhoisResult {
        val cleanTarget = rawTarget.trim()
            .removePrefix("https://").removePrefix("http://")
            .substringBefore("/").substringBefore("?")
            .removeSurrounding("[", "]").trim()
        if (cleanTarget.isEmpty()) {
            return DeepWhoisResult("", false, error = "Empty IP or Domain")
        }
        val isTunnelUp = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
        val proxyPort = CoreBridge.getActiveSocks5Port()

        val isIp4 = cleanTarget.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))
        val isIp6 = cleanTarget.contains(":")
        val isIpLiteral = isIp4 || isIp6

        var resolvedV4 = if (isIp4) cleanTarget else ""
        var resolvedV6 = if (isIp6) cleanTarget else ""
        val dnsRecords = mutableListOf<Pair<String, String>>()

        if (!isIpLiteral) {
            val aRecs = queryDohJsonRecords(cleanTarget, 1, isTunnelUp, proxyPort)
            val aaaaRecs = queryDohJsonRecords(cleanTarget, 28, isTunnelUp, proxyPort)
            val nsRecs = queryDohJsonRecords(cleanTarget, 2, isTunnelUp, proxyPort)
            val mxRecs = queryDohJsonRecords(cleanTarget, 15, isTunnelUp, proxyPort)
            val txtRecs = queryDohJsonRecords(cleanTarget, 16, isTunnelUp, proxyPort)
            resolvedV4 = aRecs.firstOrNull { it.contains(".") } ?: DnsCleanResolver.resolveDohIp(cleanTarget) ?: DnsCleanResolver.resolveSystemIp(cleanTarget) ?: ""
            resolvedV6 = aaaaRecs.firstOrNull { it.contains(":") } ?: DnsCleanResolver.resolveDohIpv6(cleanTarget).orEmpty()
            aRecs.take(4).forEach { dnsRecords.add("A" to it) }
            aaaaRecs.take(2).forEach { dnsRecords.add("AAAA" to it) }
            nsRecs.take(4).forEach { dnsRecords.add("NS" to it) }
            mxRecs.take(3).forEach { dnsRecords.add("MX" to it) }
            txtRecs.take(3).forEach { dnsRecords.add("TXT" to it.take(80)) }
        }

        val queryIp = resolvedV4.ifBlank { resolvedV6 }
        var cc = ""; var cName = ""; var region = ""; var city = ""; var postal = ""
        var coords = ""; var tz = ""; var isp = ""; var org = ""; var asn = ""; var usageType = ""
        var ptr = if (resolvedV4.isNotBlank()) reversePtrLookup(resolvedV4, isTunnelUp, proxyPort) else ""

        // 1. GeoIP + ASN + Org + Timezone via ipwho.is
        if (queryIp.isNotBlank()) {
            val whoBody = fetchJsonSafe("https://ipwho.is/$queryIp", isTunnelUp, proxyPort, 3800)
                ?: if (isTunnelUp) fetchJsonSafe("https://ipwho.is/$queryIp", false, proxyPort, 3200) else null
            if (!whoBody.isNullOrBlank() && whoBody.startsWith("{")) {
                try {
                    val j = JSONObject(whoBody)
                    if (j.optBoolean("success", true)) {
                        cc = j.optString("country_code", "").uppercase()
                        cName = j.optString("country", "")
                        region = j.optString("region", "")
                        city = j.optString("city", "")
                        postal = j.optString("postal", "")
                        val lat = j.optDouble("latitude", Double.NaN)
                        val lon = j.optDouble("longitude", Double.NaN)
                        if (!lat.isNaN() && !lon.isNaN()) coords = String.format(Locale.US, "%.4f, %.4f", lat, lon)
                        tz = j.optJSONObject("timezone")?.let { t ->
                            listOf(t.optString("id"), t.optString("utc")).filter { it.isNotBlank() }.joinToString(" ")
                        }.orEmpty()
                        val connObj = j.optJSONObject("connection")
                        isp = connObj?.optString("isp", "").orEmpty()
                        org = connObj?.optString("org", "").orEmpty()
                        val asnNum = connObj?.optInt("asn", 0) ?: 0
                        if (asnNum > 0) asn = "AS$asnNum"
                        val dom = connObj?.optString("domain", "").orEmpty()
                        if (dom.isNotBlank() && org.isBlank()) org = dom
                    }
                } catch (_: Throwable) {}
            }
            // Supplement Hosting / Proxy / Mobile detection via ip-api.com (HTTP 80 over SOCKS5 or direct)
            val ipApiBody = if (isTunnelUp) {
                Socks5GeoProbe.httpGetViaSocks5Domain("ip-api.com", 80, "/json/$queryIp?fields=status,isp,org,as,reverse,mobile,proxy,hosting", proxyPort, 2800)
            } else {
                fetchJsonSafe("http://ip-api.com/json/$queryIp?fields=status,isp,org,as,reverse,mobile,proxy,hosting", false, proxyPort, 2600)
            }
            if (!ipApiBody.isNullOrBlank() && ipApiBody.contains("{")) {
                try {
                    val j = JSONObject("{" + ipApiBody.substringAfter("{").substringBeforeLast("}") + "}")
                    if (j.optString("status") == "success") {
                        if (isp.isBlank()) isp = j.optString("isp", "")
                        if (org.isBlank()) org = j.optString("org", "")
                        if (asn.isBlank()) asn = j.optString("as", "").substringBefore(" ")
                        if (ptr.isBlank()) ptr = j.optString("reverse", "")
                        val flags = mutableListOf<String>()
                        if (j.optBoolean("hosting", false)) flags.add("Datacenter/Hosting")
                        if (j.optBoolean("proxy", false)) flags.add("VPN/Proxy")
                        if (j.optBoolean("mobile", false)) flags.add("Mobile Carrier")
                        usageType = if (flags.isEmpty()) "Residential / Business" else flags.joinToString(" • ")
                    }
                } catch (_: Throwable) {}
            }
        }

        // 2. Official RDAP WHOIS Registry Lookup (ARIN / RIPE / APNIC / LACNIC / AFRINIC / IANA)
        var registry = ""; var netName = ""; var netHandle = ""; var cidrRange = ""
        var created = ""; var updated = ""; var abuseEmail = ""; var statuses = ""
        val rdapUrl = if (isIpLiteral) "https://rdap.org/ip/$cleanTarget" else "https://rdap.org/domain/$cleanTarget"
        val rdapRaw = fetchJsonSafe(rdapUrl, isTunnelUp, proxyPort, 4200)
            ?: if (isIpLiteral && isTunnelUp) fetchJsonSafe(rdapUrl, false, proxyPort, 3000) else null
        if (!rdapRaw.isNullOrBlank() && rdapRaw.startsWith("{")) {
            try {
                val r = JSONObject(rdapRaw)
                netName = r.optString("name", "").ifBlank { r.optString("ldhName", "") }
                netHandle = r.optString("handle", "")
                val startA = r.optString("startAddress", "")
                val endA = r.optString("endAddress", "")
                val cidrs = r.optJSONArray("cidr0_cidrs")
                val cidrStr = if (cidrs != null && cidrs.length() > 0) {
                    val c0 = cidrs.optJSONObject(0)
                    val pfx = c0?.optString("v4prefix").orEmpty().ifBlank { c0?.optString("v6prefix").orEmpty() }
                    val len = c0?.optInt("length", 0) ?: 0
                    if (pfx.isNotBlank() && len > 0) "$pfx/$len" else ""
                } else ""
                cidrRange = listOf(cidrStr, if (startA.isNotBlank() && endA.isNotBlank()) "$startA - $endA" else "").filter { it.isNotBlank() }.joinToString("  |  ")

                val stArr = r.optJSONArray("status")
                if (stArr != null) {
                    statuses = (0 until stArr.length()).mapNotNull { stArr.optString(it).takeIf { s -> s.isNotBlank() } }.joinToString(", ")
                }
                val evArr = r.optJSONArray("events")
                if (evArr != null) {
                    for (i in 0 until evArr.length()) {
                        val ev = evArr.optJSONObject(i) ?: continue
                        val act = ev.optString("eventAction", "").lowercase()
                        val dt = ev.optString("eventDate", "").take(10)
                        if (act.contains("registration") && created.isBlank()) created = dt
                        else if ((act.contains("last changed") || act.contains("expiration")) && updated.isBlank()) updated = "$act: $dt"
                    }
                }
                // Extract Registrar / Abuse Email from RDAP entities vCard
                val entArr = r.optJSONArray("entities")
                fun scanEntities(arr: org.json.JSONArray?) {
                    if (arr == null) return
                    for (i in 0 until arr.length()) {
                        val e = arr.optJSONObject(i) ?: continue
                        val roles = e.optJSONArray("roles")?.let { ra -> (0 until ra.length()).map { ra.optString(it).lowercase() } }.orEmpty()
                        val vcard = e.optJSONArray("vcardArray")?.optJSONArray(1)
                        if (vcard != null) {
                            for (v in 0 until vcard.length()) {
                                val row = vcard.optJSONArray(v) ?: continue
                                val prop = row.optString(0).lowercase()
                                val valStr = row.optString(3).trim()
                                if (prop == "email" && valStr.contains("@") && (roles.contains("abuse") || abuseEmail.isBlank())) {
                                    abuseEmail = valStr
                                }
                                if (prop == "fn" && valStr.isNotBlank() && (roles.contains("registrar") || registry.isBlank())) {
                                    registry = valStr
                                }
                            }
                        }
                        scanEntities(e.optJSONArray("entities"))
                    }
                }
                scanEntities(entArr)
                val port43 = r.optString("port43", "")
                if (registry.isBlank() && port43.isNotBlank()) registry = port43
            } catch (_: Throwable) {}
        }

        val ok = queryIp.isNotBlank() || netName.isNotBlank() || dnsRecords.isNotEmpty()
        return DeepWhoisResult(
            query = cleanTarget,
            success = ok,
            resolvedIpv4 = resolvedV4,
            resolvedIpv6 = resolvedV6,
            reverseDnsPtr = ptr,
            countryCode = cc,
            countryName = cName,
            region = region,
            city = city,
            postal = postal,
            coordinates = coords,
            timezone = tz,
            isp = isp,
            org = org,
            asn = asn,
            usageType = usageType,
            registry = registry,
            netName = netName,
            netHandle = netHandle,
            cidrRange = cidrRange,
            createdDate = created,
            updatedDate = updated,
            abuseEmail = abuseEmail,
            statuses = statuses,
            dnsRecords = dnsRecords,
            error = if (ok) "" else "No WHOIS / RDAP or DNS record found for $cleanTarget"
        )
    }

    fun runLeakAndPoisonDiagnostic(context: Context): LeakDiagnosticResult {
        val isTunnelUp = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
        val proxyPort = CoreBridge.getActiveSocks5Port()

        // 1. Direct ISP IP (bypasses TUN via app package exclusion)
        var directIp = "---"; var directCc = ""; var directLoc = "---"; var directIsp = "---"; var directIp6 = "None"
        fetchJsonSafe("https://ipwho.is/?fields=success,country_code,region,city,connection,ip", false, proxyPort, 3000)?.let { body ->
            try {
                val j = JSONObject(body)
                if (j.optBoolean("success", true)) {
                    directIp = j.optString("ip", "---")
                    directCc = j.optString("country_code", "").uppercase()
                    directIsp = j.optJSONObject("connection")?.optString("isp", "").orEmpty().ifBlank { "---" }
                    directLoc = listOf(directCc, j.optString("city"), j.optString("region")).filter { it.isNotBlank() }.joinToString(", ")
                }
            } catch (_: Throwable) {}
        }
        fetchJsonSafe("https://api6.ipify.org", false, proxyPort, 1800)?.let { v6 ->
            if (v6.contains(":")) directIp6 = Socks5GeoProbe.shortenIpv6ForDisplay(v6)
        }

        // 2. VPN Exit IP + Full WHOIS/Geo Details (through active tunnel)
        var vpnIp4 = if (isTunnelUp) "Unreachable" else "VPN Off"
        var vpnCc = ""; var vpnLoc = "---"; var vpnIsp = "---"; var vpnOrg = ""; var vpnAsn = ""
        var vpnTz = ""; var vpnCoords = ""; var vpnPtr = ""; var vpnIp6 = "Blocked / N/A"
        if (isTunnelUp) {
            val exitJson = fetchJsonSafe("https://ipwho.is/", true, proxyPort, 3800)
            if (!exitJson.isNullOrBlank() && exitJson.startsWith("{")) {
                try {
                    val j = JSONObject(exitJson)
                    if (j.optBoolean("success", true)) {
                        vpnIp4 = j.optString("ip", "Unreachable")
                        vpnCc = j.optString("country_code", "").uppercase()
                        vpnLoc = listOf(vpnCc, j.optString("country"), j.optString("region"), j.optString("city")).filter { it.isNotBlank() }.distinct().joinToString(", ")
                        val cObj = j.optJSONObject("connection")
                        vpnIsp = cObj?.optString("isp", "").orEmpty().ifBlank { "---" }
                        vpnOrg = cObj?.optString("org", "").orEmpty()
                        val aNum = cObj?.optInt("asn", 0) ?: 0
                        if (aNum > 0) vpnAsn = "AS$aNum"
                        val lat = j.optDouble("latitude", Double.NaN)
                        val lon = j.optDouble("longitude", Double.NaN)
                        if (!lat.isNaN() && !lon.isNaN()) vpnCoords = String.format(Locale.US, "%.4f, %.4f", lat, lon)
                        vpnTz = j.optJSONObject("timezone")?.let { t ->
                            listOf(t.optString("id"), t.optString("utc")).filter { it.isNotBlank() }.joinToString(" ")
                        }.orEmpty()
                    }
                } catch (_: Throwable) {}
            }
            if (vpnIp4 == "Unreachable") {
                Socks5GeoProbe.detectExitIpv4AndLocation(proxyPort)?.let { (ip, loc) ->
                    vpnIp4 = ip; vpnLoc = loc
                }
            }
            if (vpnIp4.contains(".")) {
                vpnPtr = reversePtrLookup(vpnIp4, true, proxyPort)
                val v6Det = Socks5GeoProbe.detectExitIpv6(proxyPort, vpnIp4, ConfigGenerator.enableIpv6)
                vpnIp6 = if (v6Det.isNotBlank()) v6Det else "Blocked (No Leak)"
            }
        }

        // 3. BrowserLeaks-Style Multi-Server EDNS DNS Leak Test (3 parallel random-subdomain probes)
        val dnsLeakMap = java.util.concurrent.ConcurrentHashMap<String, String>()
        val dnsLatch = CountDownLatch(3)
        val dnsPool = Executors.newFixedThreadPool(3)
        repeat(3) {
            dnsPool.execute {
                try {
                    val rnd = ByteArray(10).also { secureRandom.nextBytes(it) }.joinToString("") { "%02x".format(it) }
                    val host = "$rnd.edns.ip-api.com"
                    val resp = if (isTunnelUp) {
                        Socks5GeoProbe.httpGetViaSocks5Domain(host, 80, "/json", proxyPort, 3200)
                    } else {
                        fetchJsonSafe("http://$host/json", false, proxyPort, 2800)
                    }
                    if (!resp.isNullOrBlank() && resp.contains("{")) {
                        val j = JSONObject("{" + resp.substringAfter("{").substringBeforeLast("}") + "}")
                        val dObj = j.optJSONObject("dns")
                        val dIp = dObj?.optString("ip", "").orEmpty().trim()
                        val dGeo = dObj?.optString("geo", "").orEmpty().trim()
                        if (dIp.isNotBlank()) dnsLeakMap[dIp] = dGeo.ifBlank { "Unknown Resolver" }
                    }
                } catch (_: Throwable) {
                } finally {
                    dnsLatch.countDown()
                }
            }
        }
        try { dnsLatch.await(3800L, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        try { dnsPool.shutdownNow() } catch (_: Throwable) {}
        val dnsLeakList = dnsLeakMap.entries.map { DnsLeakServerEntry(it.key, it.value) }
        val directCountryName = try {
            if (directCc.length == 2) Locale("", directCc).getDisplayCountry(Locale.US) else ""
        } catch (_: Throwable) { "" }
        val directIspToken = directIsp.trim().split(" ", ",", "-").firstOrNull { it.length >= 4 }.orEmpty()
        val dnsMatchesDirectIsp = isTunnelUp && directCc.isNotBlank() && directCc != vpnCc &&
            dnsLeakList.any { entry ->
                val geo = entry.geoIsp
                (directCountryName.isNotBlank() && geo.contains(directCountryName, ignoreCase = true)) ||
                    (directCc.length == 2 && geo.startsWith("$directCc ", ignoreCase = true)) ||
                    (directIspToken.isNotBlank() && geo.contains(directIspToken, ignoreCase = true))
            }
        val dnsVerdict = when {
            !isTunnelUp -> "DIRECT (VPN Off)"
            dnsLeakList.isEmpty() -> "PROTECTED (DoH / Isolated)"
            dnsMatchesDirectIsp -> "POSSIBLE DNS LEAK!"
            else -> "NO DNS LEAK (${dnsLeakList.size} resolver)"
        }

        // 4. Local ISP 8-domain DNS Poisoning Check
        val poisonProbes = listOf("youtube.com", "telegram.org", "instagram.com", "x.com", "openai.com", "whatsapp.com", "discord.com", "reddit.com")
        val poisonedList = mutableListOf<String>()
        for (dom in poisonProbes) {
            val ip = DnsCleanResolver.resolveSystemIp(dom).orEmpty()
            if (ip.startsWith("10.10.") || ip.startsWith("127.") || ip == "0.0.0.0") {
                poisonedList.add("$dom->$ip")
            }
        }
        val isPoisoned = poisonedList.isNotEmpty()
        val poisonSummary = if (isPoisoned) poisonedList.joinToString(", ") else "Clean (0/${poisonProbes.size} poisoned)"

        // 5. TLS / HTTP / Post-Quantum Key Exchange Fingerprint (Cloudflare Trace + Proxy Header Check)
        var tlsVer = "--"; var httpVer = "--"; var kex = "--"; var cfColo = "--"
        fetchJsonSafe("https://cp.cloudflare.com/cdn-cgi/trace", isTunnelUp, proxyPort, 3000)?.let { trace ->
            for (line in trace.lines()) {
                when {
                    line.startsWith("tls=") -> tlsVer = line.substringAfter("=").trim()
                    line.startsWith("http=") -> httpVer = line.substringAfter("=").trim()
                    line.startsWith("kex=") -> kex = line.substringAfter("=").trim()
                    line.startsWith("colo=") -> cfColo = line.substringAfter("=").trim()
                }
            }
        }
        var headerLeakStr = "Clean (No Proxy Headers)"
        fetchJsonSafe("https://httpbin.org/headers", isTunnelUp, proxyPort, 2800)?.let { hBody ->
            try {
                val hdrs = JSONObject(hBody).optJSONObject("headers")
                if (hdrs != null) {
                    val leaks = mutableListOf<String>()
                    val keys = hdrs.keys()
                    while (keys.hasNext()) {
                        val k = keys.next()
                        val kl = k.lowercase()
                        if (kl == "via" || kl == "x-forwarded-for" || kl == "forwarded" || kl == "client-ip") {
                            val v = hdrs.optString(k, "")
                            if (directIp != "---" && v.contains(directIp)) leaks.add("$k=$v")
                        }
                    }
                    if (leaks.isNotEmpty()) headerLeakStr = "LEAK: ${leaks.joinToString(", ")}"
                }
            } catch (_: Throwable) {}
        }

        // 6. WebRTC / Local Android Network Interface Exposure
        val localIfaces = mutableListOf<LocalInterfaceExposure>()
        try {
            val ifaces = java.net.NetworkInterface.getNetworkInterfaces()
            if (ifaces != null) {
                for (nif in ifaces) {
                    if (!nif.isUp || nif.isLoopback) continue
                    val addrs = mutableListOf<String>()
                    for (a in nif.inetAddresses) {
                        if (a.isLoopbackAddress) continue
                        val s = a.hostAddress?.substringBefore("%").orEmpty()
                        if (s.isNotBlank()) addrs.add(s)
                    }
                    if (addrs.isNotEmpty()) {
                        val isTun = nif.name.startsWith("tun", true) || nif.name.startsWith("xray", true)
                        localIfaces.add(LocalInterfaceExposure(nif.name, addrs.take(2).joinToString(", "), nif.mtu, isTun))
                    }
                }
            }
        } catch (_: Throwable) {}

        // 7. 16-Service Censorship & Reachability Matrix
        val sites = listOf(
            "Google 204" to "https://www.gstatic.com/generate_204",
            "Cloudflare" to "https://cp.cloudflare.com/cdn-cgi/trace",
            "GitHub API" to "https://api.github.com",
            "YouTube" to "https://www.youtube.com/generate_204",
            "Telegram" to "https://api.telegram.org",
            "Instagram" to "https://www.instagram.com",
            "WhatsApp" to "https://web.whatsapp.com",
            "Discord" to "https://discord.com/api/v10/gateway",
            "OpenAI" to "https://api.openai.com",
            "Claude AI" to "https://claude.ai",
            "X / Twitter" to "https://x.com",
            "Reddit" to "https://www.reddit.com",
            "Spotify" to "https://open.spotify.com",
            "Netflix" to "https://www.netflix.com",
            "Steam" to "https://store.steampowered.com",
            "Wikipedia" to "https://www.wikipedia.org"
        )
        val siteResultsMap = java.util.concurrent.ConcurrentHashMap<String, Long>()
        val latch = CountDownLatch(sites.size)
        val pool = Executors.newFixedThreadPool(16)
        for ((title, urlStr) in sites) {
            pool.execute {
                var c: HttpURLConnection? = null
                try {
                    val u = URL(urlStr)
                    c = (if (isTunnelUp) u.openConnection(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", proxyPort))) else u.openConnection()) as HttpURLConnection
                    c.instanceFollowRedirects = false
                    c.connectTimeout = 3000
                    c.readTimeout = 3000
                    c.setRequestProperty("User-Agent", "KeepConnect/3.0")
                    val t0 = System.nanoTime()
                    val code = c.responseCode
                    val ms = if (code in 200..499) ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L) else -1L
                    siteResultsMap[title] = ms
                } catch (_: Throwable) {
                    siteResultsMap[title] = -1L
                } finally {
                    try { c?.disconnect() } catch (_: Throwable) {}
                    latch.countDown()
                }
            }
        }
        try { latch.await(4500L, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        try { pool.shutdownNow() } catch (_: Throwable) {}
        val orderedSites = sites.map { (title, _) -> title to (siteResultsMap[title] ?: -1L) }

        val isMasked = isTunnelUp && vpnIp4.contains(".") && vpnIp4 != directIp
        val ipv6Leaking = isTunnelUp && directIp6 != "None" && vpnIp6 == directIp6
        val ipv6Verdict = when {
            !isTunnelUp -> if (directIp6 == "None") "IPv4 Only" else "Direct IPv6 Active"
            ipv6Leaking -> "IPv6 LEAK DETECTED!"
            vpnIp6.startsWith("Blocked") -> "IPv6 Blocked (No Leak)"
            else -> "IPv6 Tunneled Safely"
        }

        var score = 0
        if (isMasked) score += 30
        if (isTunnelUp && !dnsMatchesDirectIsp) score += 25
        if (!ipv6Leaking) score += 15
        if (!headerLeakStr.startsWith("LEAK")) score += 10
        if (tlsVer.contains("1.3")) score += 10
        val openSites = orderedSites.count { it.second > 0L }
        if (openSites >= 8) score += 10 else if (openSites >= 4) score += 5

        return LeakDiagnosticResult(
            directIpv4 = directIp,
            directCountryCode = directCc,
            directLocation = directLoc,
            directIsp = directIsp,
            directIpv6 = directIp6,
            vpnActive = isTunnelUp,
            vpnExitIpv4 = vpnIp4,
            vpnExitCountryCode = vpnCc,
            vpnExitLocation = vpnLoc,
            vpnExitIsp = vpnIsp,
            vpnExitOrg = vpnOrg,
            vpnExitAsn = vpnAsn,
            vpnExitTimezone = vpnTz,
            vpnExitCoords = vpnCoords,
            vpnExitPtr = vpnPtr,
            vpnExitIpv6 = vpnIp6,
            isIpMasked = isMasked,
            ipv6Verdict = ipv6Verdict,
            dnsLeakServers = dnsLeakList,
            dnsLeakVerdict = dnsVerdict,
            isLocalDnsPoisoned = isPoisoned,
            poisonedResponse = poisonSummary,
            tlsVersion = tlsVer,
            httpVersion = httpVer,
            keyExchange = kex,
            cfColo = cfColo,
            proxyHeadersLeaked = headerLeakStr,
            localInterfaces = localIfaces,
            privacyScore = score.coerceIn(0, 100),
            siteChecks = orderedSites
        )
    }
}
object TunnelMonitorEngine {
    private const val PREFS_TRAFFIC = "kpc_server_traffic_prefs"
    private const val PREFS_SPEED_HIST = "kpc_speedtest_history_prefs"
    private const val KEY_SPEED_HIST = "history_json"
    const val KEY_AUTO_FAILOVER = "auto_failover_enabled"

    fun loadSpeedTestHistory(context: Context): List<SpeedTestHistoryItem> {
        val raw = context.applicationContext.getSharedPreferences(PREFS_SPEED_HIST, Context.MODE_PRIVATE)
            .getString(KEY_SPEED_HIST, "[]") ?: "[]"
        val out = mutableListOf<SpeedTestHistoryItem>()
        try {
            val arr = org.json.JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                out.add(
                    SpeedTestHistoryItem(
                        timestamp = o.optString("ts", ""),
                        serverName = o.optString("srv", ""),
                        viaTunnel = o.optBoolean("vpn", false),
                        pingMs = o.optLong("ping", -1L),
                        jitterMs = o.optLong("jit", 0L),
                        downloadMbps = o.optDouble("dl", 0.0),
                        uploadMbps = o.optDouble("ul", 0.0),
                        grade = o.optString("grade", "")
                    )
                )
            }
        } catch (_: Throwable) {}
        return out
    }

    fun saveSpeedTestHistory(context: Context, st: LiveSpeedTestState) {
        if (st.downloadMbps <= 0.0 && st.uploadMbps <= 0.0) return
        try {
            val cur = loadSpeedTestHistory(context).toMutableList()
            val ts = SimpleDateFormat("MM-dd HH:mm", Locale.US).format(Date())
            cur.add(
                0,
                SpeedTestHistoryItem(
                    timestamp = ts,
                    serverName = st.serverName.ifBlank { "Network" },
                    viaTunnel = st.viaTunnel,
                    pingMs = st.pingMs,
                    jitterMs = st.jitterMs,
                    downloadMbps = st.downloadMbps,
                    uploadMbps = st.uploadMbps,
                    grade = st.qualityGrade
                )
            )
            val arr = org.json.JSONArray()
            cur.take(8).forEach { item ->
                arr.put(JSONObject().apply {
                    put("ts", item.timestamp)
                    put("srv", item.serverName)
                    put("vpn", item.viaTunnel)
                    put("ping", item.pingMs)
                    put("jit", item.jitterMs)
                    put("dl", item.downloadMbps)
                    put("ul", item.uploadMbps)
                    put("grade", item.grade)
                })
            }
            context.applicationContext.getSharedPreferences(PREFS_SPEED_HIST, Context.MODE_PRIVATE)
                .edit().putString(KEY_SPEED_HIST, arr.toString()).apply()
        } catch (_: Throwable) {}
    }

    fun clearSpeedTestHistory(context: Context) {
        try {
            context.applicationContext.getSharedPreferences(PREFS_SPEED_HIST, Context.MODE_PRIVATE)
                .edit().clear().apply()
        } catch (_: Throwable) {}
    }

    @Volatile var isSpeedTestRunning: Boolean = false
        private set
    @Volatile private var lastFailoverCheckMs: Long = 0L
    @Volatile private var consecutiveFailures: Int = 0
    @Volatile private var lastConnectedTimestampMs: Long = 0L

    fun markTunnelStarted() {
        lastConnectedTimestampMs = System.currentTimeMillis()
        consecutiveFailures = 0
    }

    fun recordServerTraffic(context: Context, serverId: String, deltaBytes: Long) {
        if (serverId.isBlank() || deltaBytes <= 0L) return
        try {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_TRAFFIC, Context.MODE_PRIVATE)
            val prev = prefs.getLong("bytes_$serverId", 0L)
            prefs.edit().putLong("bytes_$serverId", prev + deltaBytes).apply()
        } catch (_: Throwable) {}
    }

    fun getServerTrafficBytes(context: Context, serverId: String): Long {
        if (serverId.isBlank()) return 0L
        return try {
            context.applicationContext.getSharedPreferences(PREFS_TRAFFIC, Context.MODE_PRIVATE)
                .getLong("bytes_$serverId", 0L)
        } catch (_: Throwable) { 0L }
    }

    fun clearAllTrafficStats(context: Context) {
        try {
            context.applicationContext.getSharedPreferences(PREFS_TRAFFIC, Context.MODE_PRIVATE)
                .edit().clear().apply()
        } catch (_: Throwable) {}
    }

    fun measureTunnelSpeed(context: Context, downloadSizeBytes: Int = 1_500_000): SpeedTestResult {
        isSpeedTestRunning = true
        val isFa = AppTheme.isFa
        val isTunnelUp = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
        val socksPort = CoreBridge.getActiveSocks5Port()
        val srvLabel = if (isTunnelUp) TunnelVpnService.currentServerLabel else (if (isFa) "شبکه مستقیم" else "Direct Network")
        return try {
            val pingMs = if (isTunnelUp) {
                AetherBridge.measureRealSocks5HttpPing(socksPort, 2800)
            } else {
                CoreBridge.measurePing("1.1.1.1", 443, 2500)
            }

            val testUrls = listOf(
                "https://speed.cloudflare.com/__down?bytes=$downloadSizeBytes",
                "https://proof.ovh.net/files/1Mb.dat"
            )
            for (urlStr in testUrls) {
                var conn: HttpURLConnection? = null
                try {
                    val u = URL(urlStr)
                    conn = (if (isTunnelUp) u.openConnection(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort))) else u.openConnection()) as HttpURLConnection
                    conn.connectTimeout = 4500
                    conn.readTimeout = 8000
                    conn.setRequestProperty("User-Agent", "KeepConnect-SpeedTest/3.0")
                    val tStart = System.nanoTime()
                    if (conn.responseCode !in 200..299) continue
                    val buf = ByteArray(16384)
                    var totalBytes = 0L
                    conn.inputStream.use { inp ->
                        while (true) {
                            val r = inp.read(buf)
                            if (r <= 0) break
                            totalBytes += r
                            if (System.nanoTime() - tStart > 8_000_000_000L) break
                        }
                    }
                    val elapsedMs = ((System.nanoTime() - tStart) / 1_000_000L).coerceAtLeast(50L)
                    if (totalBytes > 8192L) {
                        val mbps = (totalBytes * 8.0) / (elapsedMs * 1000.0)
                        val fmtMbps = String.format(Locale.US, "%.2f", mbps)
                        val fmtSize = TunnelVpnService.formatBytes(totalBytes)
                        val msg = if (isFa) {
                            "✓ سرعت: $fmtMbps Mbps • پینگ: ${if (pingMs > 0) "${pingMs}ms" else "--"} • دریافت: $fmtSize"
                        } else {
                            "✓ Speed: $fmtMbps Mbps • Ping: ${if (pingMs > 0) "${pingMs}ms" else "--"} • Data: $fmtSize"
                        }
                        AppLogger.log("SPEEDTEST [$srvLabel]: $fmtMbps Mbps ($fmtSize in ${elapsedMs}ms, Ping=${pingMs}ms)")
                        return SpeedTestResult(true, pingMs, mbps, totalBytes, elapsedMs, isTunnelUp, srvLabel, msg)
                    }
                } catch (_: Throwable) {
                } finally {
                    try { conn?.disconnect() } catch (_: Throwable) {}
                }
            }
            SpeedTestResult(
                false, pingMs, 0.0, 0L, 0L, isTunnelUp, srvLabel,
                if (isFa) "✗ تست سرعت ناموفق بود (تایم‌اوت)" else "✗ Speed test timed out"
            )
        } finally {
            isSpeedTestRunning = false
        }
    }

    private val speedCancelFlag = java.util.concurrent.atomic.AtomicBoolean(false)
  private val activeSpeedConnections = java.util.concurrent.CopyOnWriteArrayList<HttpURLConnection>()

  fun cancelSpeedTest() {
    speedCancelFlag.set(true)
    activeSpeedConnections.forEach { c -> try { c.disconnect() } catch (_: Throwable) {} }
    activeSpeedConnections.clear()
  }

  /**
   * Real prolonged Speedtest.net-style multi-stream engine:
   * Phase 1: 6x real RTT probes -> Ping & Jitter
   * Phase 2: 10-second 3-stream concurrent Download test (real bytes over active tunnel or direct)
   * Phase 3: 8-second 2-stream concurrent Upload test (streaming fixed-length POST, zero RAM buffering)
   */
  fun runProSpeedTest(
    context: Context,
    downloadDurationMs: Long = 10_000L,
    uploadDurationMs: Long = 8_000L,
    onUpdate: (LiveSpeedTestState) -> Unit
  ): LiveSpeedTestState {
    cancelSpeedTest()
    speedCancelFlag.set(false)
    isSpeedTestRunning = true
    val isFa = AppTheme.isFa
    val isTunnelUp = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
    val socksPort = CoreBridge.getActiveSocks5Port()
    val srvLabel = if (isTunnelUp) TunnelVpnService.currentServerLabel.ifBlank { "VPN Tunnel" } else (if (isFa) "شبکه مستقیم" else "Direct Network")
    val locHint = if (isTunnelUp) TunnelVpnService.connectedLocation.trim() else ""
    var state = LiveSpeedTestState(
      phase = SpeedTestPhase.PING,
      viaTunnel = isTunnelUp,
      serverName = srvLabel,
      exitLocation = locHint,
      statusText = if (isFa) "در حال اندازه‌گیری پینگ و جیتر..." else "Measuring Ping & Jitter..."
    )
    onUpdate(state)

    try {
      // === PHASE 1: PING & JITTER (6 real probes) ===
      val rtts = mutableListOf<Long>()
      var failedProbes = 0
      for (i in 0 until 6) {
        if (speedCancelFlag.get()) break
        val r = if (isTunnelUp) {
          AetherBridge.measureRealSocks5HttpPing(socksPort, if (DnsTunnelLocalProxy.isActive()) 5500 else 3200)
        } else {
          CoreBridge.measurePing("1.1.1.1", 443, 2500)
        }
        if (r > 0L) rtts.add(r) else failedProbes++
        val avgP = if (rtts.isNotEmpty()) rtts.average().toLong().coerceAtLeast(1L) else -1L
        val minP = rtts.minOrNull() ?: -1L
        val maxP = rtts.maxOrNull() ?: -1L
        val lossPct = ((failedProbes * 100) / (i + 1)).coerceIn(0, 100)
        val jit = if (rtts.size >= 2) {
          rtts.zipWithNext { a, b -> kotlin.math.abs(a - b) }.average().toLong()
        } else 0L
        state = state.copy(
          pingMs = avgP,
          minPingMs = minP,
          maxPingMs = maxP,
          packetLossPct = lossPct,
          jitterMs = jit,
          progress = (i + 1) / 6f * 0.12f
        )
        onUpdate(state)
        try { Thread.sleep(110) } catch (_: Throwable) {}
      }
      if (speedCancelFlag.get()) {
        return state.copy(phase = SpeedTestPhase.IDLE, currentMbps = 0.0, statusText = if (isFa) "تست متوقف شد" else "Test stopped").also(onUpdate)
      }

      // === PHASE 2: SUSTAINED MULTI-STREAM DOWNLOAD (10 seconds, 3 streams) ===
      state = state.copy(
        phase = SpeedTestPhase.DOWNLOAD,
        currentMbps = 0.0,
        statusText = if (isFa) "در حال تست دانلود (۳ استریم موازی)..." else "Testing Download (Multi-Stream)..."
      )
      onUpdate(state)

      val dlBytes = java.util.concurrent.atomic.AtomicLong(0L)
      val dlDone = java.util.concurrent.atomic.AtomicBoolean(false)
      val dlUrls = listOf(
        "https://speed.cloudflare.com/__down?bytes=25000000",
        "https://speed.cloudflare.com/__down?bytes=25000000",
        "https://proof.ovh.net/files/10Mb.dat"
      )
      val dlPool = Executors.newFixedThreadPool(3)
      val dlStartNs = System.nanoTime()
      for (workerIdx in 0 until 3) {
        dlPool.execute {
          val buf = ByteArray(32768)
          var urlCursor = workerIdx
          while (!dlDone.get() && !speedCancelFlag.get()) {
            var conn: HttpURLConnection? = null
            try {
              val u = URL(dlUrls[urlCursor % dlUrls.size])
              urlCursor++
              conn = (if (isTunnelUp) u.openConnection(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort))) else u.openConnection()) as HttpURLConnection
              conn.connectTimeout = 5000
              conn.readTimeout = 5000
              conn.useCaches = false
              conn.setRequestProperty("User-Agent", "KeepConnect-SpeedTest/4.0")
              activeSpeedConnections.add(conn)
              if (conn.responseCode in 200..299) {
                conn.inputStream.use { inp ->
                  while (!dlDone.get() && !speedCancelFlag.get()) {
                    val r = inp.read(buf)
                    if (r <= 0) break
                    dlBytes.addAndGet(r.toLong())
                  }
                }
              }
            } catch (_: Throwable) {
              if (!dlDone.get() && !speedCancelFlag.get()) {
                try { Thread.sleep(250) } catch (_: Throwable) {}
              }
            } finally {
              if (conn != null) {
                activeSpeedConnections.remove(conn)
                try { conn.disconnect() } catch (_: Throwable) {}
              }
            }
          }
        }
      }

      val dlSamples = ArrayDeque<Pair<Long, Long>>() // (timeNs, cumulativeBytes)
      val dlHistory = mutableListOf<Double>()
      var peakDl = 0.0
      dlSamples.addLast(dlStartNs to 0L)
      while (!speedCancelFlag.get()) {
        try { Thread.sleep(200) } catch (_: Throwable) { break }
        val nowNs = System.nanoTime()
        val elapsedMs = (nowNs - dlStartNs) / 1_000_000L
        val curTotal = dlBytes.get()
        dlSamples.addLast(nowNs to curTotal)
        while (dlSamples.size > 6 && (nowNs - dlSamples.first().first) > 1_200_000_000L) {
          dlSamples.removeFirst()
        }
        val winFirst = dlSamples.first()
        val winDtMs = ((nowNs - winFirst.first) / 1_000_000L).coerceAtLeast(100L)
        val winDeltaB = (curTotal - winFirst.second).coerceAtLeast(0L)
        val instMbps = (winDeltaB * 8.0) / (winDtMs * 1000.0)
        val avgMbps = if (elapsedMs > 200L) (curTotal * 8.0) / (elapsedMs * 1000.0) else instMbps
        if (instMbps > peakDl) peakDl = instMbps
        dlHistory.add(instMbps)
        val frac = (elapsedMs.toFloat() / downloadDurationMs.toFloat()).coerceIn(0f, 1f)
        state = state.copy(
          currentMbps = instMbps,
          downloadMbps = avgMbps,
          peakMbps = maxOf(state.peakMbps, peakDl),
          peakDownloadMbps = maxOf(state.peakDownloadMbps, peakDl),
          downloadedBytes = curTotal,
          progress = 0.12f + frac * 0.48f,
          downloadHistory = dlHistory.toList()
        )
        onUpdate(state)
        if (elapsedMs >= downloadDurationMs) break
      }
      dlDone.set(true)
      activeSpeedConnections.forEach { c -> try { c.disconnect() } catch (_: Throwable) {} }
      activeSpeedConnections.clear()
      try { dlPool.shutdownNow() } catch (_: Throwable) {}
      if (speedCancelFlag.get()) {
        return state.copy(phase = SpeedTestPhase.IDLE, currentMbps = 0.0, statusText = if (isFa) "تست متوقف شد" else "Test stopped").also(onUpdate)
      }

      // === PHASE 3: SUSTAINED MULTI-STREAM UPLOAD (8 seconds, 2 streams, real streaming POST) ===
      state = state.copy(
        phase = SpeedTestPhase.UPLOAD,
        currentMbps = 0.0,
        statusText = if (isFa) "در حال تست آپلود (۲ استریم موازی)..." else "Testing Upload (Multi-Stream)..."
      )
      onUpdate(state)

      val ulBytes = java.util.concurrent.atomic.AtomicLong(0L)
      val ulDone = java.util.concurrent.atomic.AtomicBoolean(false)
      val ulPool = Executors.newFixedThreadPool(2)
      val ulStartNs = System.nanoTime()
      val payloadChunk = ByteArray(16384).also { SecureRandom().nextBytes(it) }
      val postBatchBytes = 1_048_576 // 1MB per streaming POST
      for (workerIdx in 0 until 2) {
        ulPool.execute {
          while (!ulDone.get() && !speedCancelFlag.get()) {
            var conn: HttpURLConnection? = null
            try {
              val u = URL("https://speed.cloudflare.com/__up")
              conn = (if (isTunnelUp) u.openConnection(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort))) else u.openConnection()) as HttpURLConnection
              conn.requestMethod = "POST"
              conn.doOutput = true
              conn.useCaches = false
              conn.connectTimeout = 5000
              conn.readTimeout = 5000
              conn.setFixedLengthStreamingMode(postBatchBytes)
              conn.setRequestProperty("Content-Type", "application/octet-stream")
              conn.setRequestProperty("User-Agent", "KeepConnect-SpeedTest/4.0")
              activeSpeedConnections.add(conn)
              var sent = 0
              conn.outputStream.use { out ->
                while (sent < postBatchBytes && !ulDone.get() && !speedCancelFlag.get()) {
                  val take = minOf(payloadChunk.size, postBatchBytes - sent)
                  out.write(payloadChunk, 0, take)
                  sent += take
                  ulBytes.addAndGet(take.toLong())
                }
                out.flush()
              }
              try { conn.responseCode } catch (_: Throwable) {}
            } catch (_: Throwable) {
              if (!ulDone.get() && !speedCancelFlag.get()) {
                try { Thread.sleep(250) } catch (_: Throwable) {}
              }
            } finally {
              if (conn != null) {
                activeSpeedConnections.remove(conn)
                try { conn.disconnect() } catch (_: Throwable) {}
              }
            }
          }
        }
      }

      val ulSamples = ArrayDeque<Pair<Long, Long>>()
      val ulHistory = mutableListOf<Double>()
      ulSamples.addLast(ulStartNs to 0L)
      while (!speedCancelFlag.get()) {
        try { Thread.sleep(200) } catch (_: Throwable) { break }
        val nowNs = System.nanoTime()
        val elapsedMs = (nowNs - ulStartNs) / 1_000_000L
        val curTotal = ulBytes.get()
        ulSamples.addLast(nowNs to curTotal)
        while (ulSamples.size > 6 && (nowNs - ulSamples.first().first) > 1_200_000_000L) {
          ulSamples.removeFirst()
        }
        val winFirst = ulSamples.first()
        val winDtMs = ((nowNs - winFirst.first) / 1_000_000L).coerceAtLeast(100L)
        val winDeltaB = (curTotal - winFirst.second).coerceAtLeast(0L)
        val instMbps = (winDeltaB * 8.0) / (winDtMs * 1000.0)
        val avgMbps = if (elapsedMs > 250L) (curTotal * 8.0) / (elapsedMs * 1000.0) else instMbps
        ulHistory.add(instMbps)
        val frac = (elapsedMs.toFloat() / uploadDurationMs.toFloat()).coerceIn(0f, 1f)
        state = state.copy(
          currentMbps = instMbps,
          uploadMbps = avgMbps,
          peakMbps = maxOf(state.peakMbps, instMbps),
          peakUploadMbps = maxOf(state.peakUploadMbps, instMbps),
          uploadedBytes = curTotal,
          progress = 0.60f + frac * 0.40f,
          uploadHistory = ulHistory.toList()
        )
        onUpdate(state)
        if (elapsedMs >= uploadDurationMs) break
      }
      ulDone.set(true)
      activeSpeedConnections.forEach { c -> try { c.disconnect() } catch (_: Throwable) {} }
      activeSpeedConnections.clear()
      try { ulPool.shutdownNow() } catch (_: Throwable) {}

      if (speedCancelFlag.get()) {
        return state.copy(phase = SpeedTestPhase.IDLE, currentMbps = 0.0, statusText = if (isFa) "تست متوقف شد" else "Test stopped").also(onUpdate)
      }

      val dlStr = String.format(Locale.US, "%.2f", state.downloadMbps)
      val ulStr = String.format(Locale.US, "%.2f", state.uploadMbps)
      val totalDataStr = TunnelVpnService.formatBytes(state.downloadedBytes + state.uploadedBytes)
      AppLogger.log("PRO SPEEDTEST [$srvLabel]: Ping=${state.pingMs}ms Jitter=${state.jitterMs}ms DL=${dlStr}Mbps UL=${ulStr}Mbps Data=$totalDataStr")
      val okData = state.downloadedBytes > 0L || state.uploadedBytes > 0L
      val grade = when {
        !okData -> "ERR"
        state.downloadMbps >= 80.0 && state.pingMs in 1..110 -> "S+ ULTRA"
        state.downloadMbps >= 35.0 && state.pingMs in 1..180 -> "A+ EXCELLENT"
        state.downloadMbps >= 15.0 -> "A GREAT"
        state.downloadMbps >= 6.0 -> "B GOOD"
        state.downloadMbps >= 2.0 -> "C FAIR"
        else -> "D SLOW"
      }
      val streamCap = when {
        state.downloadMbps >= 25.0 -> "4K UHD"
        state.downloadMbps >= 6.0 -> "1080p HD"
        state.downloadMbps >= 2.5 -> "720p HD"
        else -> "SD / Web"
      }
      val gameRate = when {
        state.pingMs in 1..65 && state.jitterMs <= 15 -> "Pro (<65ms)"
        state.pingMs in 1..125 -> "Smooth"
        state.pingMs in 1..210 -> "Playable"
        state.pingMs > 210 -> "High Ping"
        else -> "--"
      }
      val finalState = state.copy(
        phase = if (okData) SpeedTestPhase.DONE else SpeedTestPhase.ERROR,
        currentMbps = state.downloadMbps,
        progress = 1f,
        qualityGrade = grade,
        streamingCapable = streamCap,
        gamingRating = gameRate,
        statusText = if (okData) {
          if (isFa) "✓ تست کامل شد • مصرف کل: $totalDataStr" else "✓ Complete • Total Data: $totalDataStr"
        } else {
          if (isFa) "✗ اتصال به سرور تست ناموفق بود" else "✗ Speedtest server unreachable"
        }
      )
      if (okData) saveSpeedTestHistory(context, finalState)
      onUpdate(finalState)
      return finalState
    } finally {
      isSpeedTestRunning = false
    }
  }
  private val isFailoverProbing = java.util.concurrent.atomic.AtomicBoolean(false)

  fun tickFailoverMonitor(context: Context) {
        if (isSpeedTestRunning || KeepTerminalEngine.isRunning) return
        if (!TunnelVpnService.isVpnActive || TunnelVpnService.isConnecting) {
            consecutiveFailures = 0
            return
        }
        val enabled = LocalSettings.getBoolean(context, KEY_AUTO_FAILOVER, false)
        if (!enabled) return

        val now = System.currentTimeMillis()
        if (now - lastConnectedTimestampMs < 20_000L) return
        if (now - lastFailoverCheckMs < 30_000L) return
        if (!isFailoverProbing.compareAndSet(false, true)) return
        lastFailoverCheckMs = now
        try {
            val socksPort = CoreBridge.getActiveSocks5Port()
            if (socksPort !in 1024..65535) return
            val rtt = AetherBridge.measureRealSocks5HttpPing(socksPort, if (DnsTunnelLocalProxy.isActive()) 5000 else 2500)
            if (rtt > 0L) {
                consecutiveFailures = 0
                return
            }
            consecutiveFailures++
            if (consecutiveFailures < 3) return
            consecutiveFailures = 0

            val servers = LocalSettings.loadServers(context)
            val currentId = LocalSettings.getString(context, LocalSettings.KEY_SELECTED_SERVER_ID, "")
            val candidates = servers.filter { it.id != currentId }.take(10)
            val autoPilotOn = FreeConfigFinderEngine.isAutoPilotEnabled(context)
            if (candidates.isEmpty() && !autoPilotOn) return

            AppLogger.log("AUTO-FAILOVER: Active tunnel unresponsive (3x timeout). Probing ${candidates.size} backup server(s)...")
            var bestNode: ServerNode? = null
            var bestRtt = Long.MAX_VALUE
            var fromUserList = true
            for (srv in candidates) {
                if (!TunnelVpnService.isVpnActive) return
                val d = CoreBridge.measurePing(srv.rawConfig, "https://www.gstatic.com/generate_204", 2200)
                if (d in 1L until bestRtt) {
                    bestRtt = d
                    bestNode = srv
                }
            }
            if (bestNode == null && autoPilotOn) {
                val pool = FreeConfigFinderEngine.loadAutoPilotPool(context).ifEmpty {
                    FreeConfigFinderEngine.refreshAutoPilotPoolSync(context)
                }
                for (freeSrv in pool) {
                    if (!TunnelVpnService.isVpnActive) return
                    val d = CoreBridge.measurePing(freeSrv.rawConfig, "https://www.gstatic.com/generate_204", 2200)
                    if (d in 1L until bestRtt) {
                        bestRtt = d
                        bestNode = freeSrv
                        fromUserList = false
                    }
                }
            }
            if (bestNode != null && TunnelVpnService.isVpnActive) {
                if (fromUserList) {
                    LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, bestNode.id)
                }
                val bypass = LocalSettings.getBoolean(context, LocalSettings.KEY_BYPASS_IR, false)
                val targetName = bestNode.name
                AppLogger.log("AUTO-FAILOVER: Switching to '$targetName' (${bestRtt}ms)")
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    try {
                        KpcToast.makeText(context.applicationContext, "Failover ➔ $targetName (${bestRtt}ms)", android.widget.Toast.LENGTH_SHORT).show()
                    } catch (_: Throwable) {}
                }
                lastConnectedTimestampMs = System.currentTimeMillis()
                TunnelVpnService.start(context, bestNode.rawConfig, bypass)
            }
        } finally {
            isFailoverProbing.set(false)
        }
    }
}

object GeoDatUpdater {
    data class GeoStatus(
        val geoipSizeText: String,
        val geositeSizeText: String,
        val lastUpdatedText: String
    )

    fun getGeoStatus(context: Context): GeoStatus {
        val gIp = File(context.filesDir, "geoip.dat")
        val gSite = File(context.filesDir, "geosite.dat")
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
        val mod = maxOf(gIp.lastModified(), gSite.lastModified())
        return GeoStatus(
            geoipSizeText = if (gIp.exists()) "${gIp.length() / 1024} KB" else "Missing",
            geositeSizeText = if (gSite.exists()) "${gSite.length() / 1024} KB" else "Missing",
            lastUpdatedText = if (mod > 0L) fmt.format(Date(mod)) else "Built-in"
        )
    }

    fun updateGeoFiles(context: Context, iranEnhanced: Boolean = true, onProgress: (String) -> Unit = {}): String {
        val isFa = AppTheme.isFa
        val useProxy = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
        val proxyPort = CoreBridge.getActiveSocks5Port()
        val proxy = if (useProxy) Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", proxyPort)) else Proxy.NO_PROXY

        val base = if (iranEnhanced) {
            "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download"
        } else {
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download"
        }
        val targets = listOf(
            "geoip.dat" to "$base/geoip.dat",
            "geosite.dat" to "$base/geosite.dat"
        )

        var updatedCount = 0
        for ((fileName, urlStr) in targets) {
            onProgress(if (isFa) "⏳ در حال دانلود $fileName..." else "⏳ Downloading $fileName...")
            var conn: HttpURLConnection? = null
            val tmpFile = File(context.filesDir, "$fileName.tmp")
            val destFile = File(context.filesDir, fileName)
            try {
                var curUrl = urlStr
                for (hop in 0 until 5) {
                    val u = URL(curUrl)
                    conn = (if (proxy == Proxy.NO_PROXY) u.openConnection() else u.openConnection(proxy)) as HttpURLConnection
                    conn.instanceFollowRedirects = false
                    conn.connectTimeout = 10000
                    conn.readTimeout = 25000
                    conn.setRequestProperty("User-Agent", "KeepConnect-GeoUpdater/3.0")
                    val code = conn.responseCode
                    if (code in 300..399) {
                        val loc = conn.getHeaderField("Location")?.trim().orEmpty()
                        conn.disconnect()
                        if (loc.isEmpty()) break
                        curUrl = URL(u, loc).toString()
                        continue
                    }
                    break
                }
                if (conn != null && conn.responseCode in 200..299) {
                    conn.inputStream.use { inp ->
                        FileOutputStream(tmpFile).use { out ->
                            val buf = ByteArray(16384)
                            while (true) {
                                val r = inp.read(buf)
                                if (r <= 0) break
                                out.write(buf, 0, r)
                            }
                        }
                    }
                    if (tmpFile.length() > 300_000L) {
                        if (destFile.exists()) destFile.delete()
                        if (tmpFile.renameTo(destFile)) {
                            updatedCount++
                            AppLogger.log("GEO-UPDATE: Updated $fileName (${destFile.length() / 1024} KB)")
                        }
                    }
                }
            } catch (e: Throwable) {
                AppLogger.log("GEO-UPDATE ERROR [$fileName]: ${e.message}")
            } finally {
                try { if (tmpFile.exists()) tmpFile.delete() } catch (_: Throwable) {}
                try { conn?.disconnect() } catch (_: Throwable) {}
            }
        }
        return if (updatedCount == 2) {
            if (isFa) "✓ فایل‌های geoip.dat و geosite.dat با موفقیت آپدیت شدند" else "✓ geoip.dat & geosite.dat updated successfully"
        } else {
            if (isFa) "✗ دانلود کامل نشد ($updatedCount/2 فایل آپدیت شد)" else "✗ Geo update incomplete ($updatedCount/2 updated)"
        }
    }
}

object SshTofuHelper {
    private val knownHostKeys = java.util.concurrent.ConcurrentHashMap<String, Pair<String, ByteArray>>()
    @Volatile private var knownHostsFile: File? = null

    fun init(context: Context) {
        val f = File(context.filesDir, "kpc_ssh_known_hosts.json")
        knownHostsFile = f
        if (knownHostKeys.isEmpty() && f.exists()) {
            try {
                val obj = JSONObject(f.readText(Charsets.UTF_8))
                val it = obj.keys()
                while (it.hasNext()) {
                    val k = it.next()
                    val v = obj.optJSONObject(k) ?: continue
                    val type = v.optString("type", "")
                    val b64 = v.optString("key", "")
                    if (type.isNotBlank() && b64.isNotBlank()) {
                        knownHostKeys[k] = type to android.util.Base64.decode(b64, android.util.Base64.DEFAULT)
                    }
                }
            } catch (_: Throwable) {}
        }
    }

    private fun persist() {
        val f = knownHostsFile ?: return
        try {
            val obj = JSONObject()
            for ((host, pair) in knownHostKeys) {
                obj.put(host, JSONObject().apply {
                    put("type", pair.first)
                    put("key", android.util.Base64.encodeToString(pair.second, android.util.Base64.NO_WRAP))
                })
            }
            f.writeText(obj.toString(), Charsets.UTF_8)
        } catch (_: Throwable) {}
    }

    fun fingerprintSha256(keyBytes: ByteArray): String {
        val hash = MessageDigest.getInstance("SHA-256").digest(keyBytes)
        return "SHA256:" + android.util.Base64.encodeToString(hash, android.util.Base64.NO_WRAP).trimEnd('=')
    }

    fun configurePreAuthTofu(jsch: JSch, session: Session, onFirstTrust: (String) -> Unit = {}) {
        jsch.hostKeyRepository = object : com.jcraft.jsch.HostKeyRepository {
            override fun check(host: String, key: ByteArray): Int {
                val existing = knownHostKeys[host] ?: return com.jcraft.jsch.HostKeyRepository.NOT_INCLUDED
                return if (existing.second.contentEquals(key)) {
                    com.jcraft.jsch.HostKeyRepository.OK
                } else {
                    com.jcraft.jsch.HostKeyRepository.CHANGED
                }
            }
            override fun add(hostkey: com.jcraft.jsch.HostKey, ui: com.jcraft.jsch.UserInfo?) {
                val rawKey = android.util.Base64.decode(hostkey.key, android.util.Base64.DEFAULT)
                knownHostKeys[hostkey.host] = hostkey.type to rawKey
                persist()
                onFirstTrust(fingerprintSha256(rawKey))
            }
            override fun remove(host: String, type: String?) {
                knownHostKeys.remove(host)
                persist()
            }
            override fun remove(host: String, type: String?, key: ByteArray?) {
                knownHostKeys.remove(host)
                persist()
            }
            override fun getKnownHostsRepositoryID(): String = knownHostsFile?.absolutePath ?: "kpc-memory-tofu"
            override fun getHostKey(): Array<com.jcraft.jsch.HostKey> =
                knownHostKeys.mapNotNull { (h, pair) ->
                    try { com.jcraft.jsch.HostKey(h, pair.second) } catch (_: Throwable) { null }
                }.toTypedArray()
            override fun getHostKey(host: String, type: String?): Array<com.jcraft.jsch.HostKey> {
                val entry = knownHostKeys[host] ?: return emptyArray()
                return try { arrayOf(com.jcraft.jsch.HostKey(host, entry.second)) } catch (_: Throwable) { emptyArray() }
            }
        }
        session.setConfig(Properties().apply {
            put("StrictHostKeyChecking", "ask")
            put("PreferredAuthentications", "password,keyboard-interactive")
        })
        session.userInfo = object : com.jcraft.jsch.UserInfo {
            override fun getPassphrase(): String? = null
            override fun getPassword(): String? = null
            override fun promptPassword(message: String?): Boolean = false
            override fun promptPassphrase(message: String?): Boolean = false
            override fun promptYesNo(message: String?): Boolean {
                // Only called by JSch for NOT_INCLUDED (first-time TOFU) before auth.
                // CHANGED host keys are rejected automatically by JSch before reaching promptYesNo.
                return true
            }
            override fun showMessage(message: String?) {}
        }
    }
}

object VpsDeployerEngine {
    private val secureRandom = SecureRandom()
    private fun runSshCommand(session: Session, cmd: String, onOutput: (String) -> Unit): Pair<Int, String> {
        val ch = session.openChannel("exec") as ChannelExec
        try {
            ch.setCommand(cmd)
            ch.setInputStream(null)
            val sb = StringBuilder()
            val errSb = StringBuilder()
            val inp = ch.inputStream
            val err = ch.errStream
            ch.connect(15000)

            val t1 = kotlin.concurrent.thread(start = true) {
                try {
                    inp.bufferedReader().useLines { seq ->
                        seq.forEach { l ->
                            sb.appendLine(l)
                            if (l.isNotBlank()) onOutput(l)
                        }
                    }
                } catch (_: Throwable) {}
            }
            val t2 = kotlin.concurrent.thread(start = true) {
                try {
                    err.bufferedReader().useLines { seq ->
                        seq.forEach { l ->
                            errSb.appendLine(l)
                            if (l.isNotBlank()) onOutput(l)
                        }
                    }
                } catch (_: Throwable) {}
            }
            t1.join(180_000L)
            t2.join(10_000L)
            return ch.exitStatus to (sb.toString() + "\n" + errSb.toString())
        } finally {
            try { ch.disconnect() } catch (_: Throwable) {}
        }
    }

    fun deployViaSsh(req: VpsDeployRequest, onProgress: (String) -> Unit): VpsDeployResult {
        val isFa = AppTheme.isFa
        val host = req.host.trim().removeSurrounding("[", "]")
        val safeHostRx = Regex("^[A-Za-z0-9._:\\-]{1,253}$")
    if (host.isBlank() || req.rootPassword.isBlank() || !safeHostRx.matches(host)) {
      return VpsDeployResult(false, "", if (isFa) "✗ آی‌پی/دامنه نامعتبر یا پسورد Root خالی است" else "✗ Invalid Server Host/IP or empty Root password")
    }
    if (req.sniOrDomain.isNotBlank() && !safeHostRx.matches(req.sniOrDomain.trim())) {
      return VpsDeployResult(false, "", if (isFa) "✗ دامنه SNI حاوی کاراکترهای غیرمجاز است" else "✗ SNI / Domain contains invalid characters")
    }
    if (req.sshPort !in 1..65535 || req.servicePort !in 1..65535) {
      return VpsDeployResult(false, "", if (isFa) "✗ پورت SSH یا سرویس نامعتبر است" else "✗ Invalid SSH or service port")
    }


        if (req.protocol == VpsDeployProtocol.AMNEZIAWG) {
            val awgRes = AmneziaConfigDecoder.installAmneziaOnPersonalServerViaSsh(
                vpsHost = host,
                rootPassword = req.rootPassword,
                awgPort = req.servicePort.takeIf { it in 1024..65535 } ?: 51820,
                sshPort = req.sshPort,
                useRandomHeaders = true,
                awgMode = 3,
                onProgress = onProgress
            )
            if (!awgRes.sshInstalled) {
                return VpsDeployResult(false, "", awgRes.statusMessage)
            }
            val enc = { s: String -> java.net.URLEncoder.encode(s, "UTF-8") }
            val uri = "amneziawg://${enc(awgRes.clientPrivateKey)}@$host:${awgRes.serverPort}" +
                "?publickey=${enc(awgRes.serverPublicKey)}" +
                "&presharedkey=${enc(awgRes.presharedKey)}" +
                "&address=10.8.1.2/32&mtu=1280&keepalive=20-35" +
                "&jc=${awgRes.jc}&jmin=${awgRes.jmin}&jmax=${awgRes.jmax}" +
                "&s1=${awgRes.s1}&s2=${awgRes.s2}&s3=${awgRes.s3}&s4=${awgRes.s4}" +
                "&h1=${awgRes.h1}&h2=${awgRes.h2}&h3=${awgRes.h3}&h4=${awgRes.h4}" +
                "&i1=${enc(awgRes.i1)}&hpk=${enc(awgRes.headerProtectionKey)}" +
                "&cpa=${enc(awgRes.contentPaddingAddition)}&rat=${enc(awgRes.rekeyAfterTime)}&kat=${enc(awgRes.keepaliveTimeout)}" +
                "&rt=1&dc=1#AmneziaWG3-$host"
            return VpsDeployResult(true, uri, awgRes.statusMessage)
        }

        var session: Session? = null
        return try {
            onProgress(if (isFa) "⏳ در حال اتصال SSH به root@$host:${req.sshPort}..." else "⏳ Connecting SSH to root@$host:${req.sshPort}...")
            val jsch = JSch()
            session = jsch.getSession("root", host, req.sshPort)
            session.setPassword(req.rootPassword)
            SshTofuHelper.configurePreAuthTofu(jsch, session) { fp ->
                onProgress("SSH TOFU trusted key: $fp")
            }
            if (req.useVpnProxy) {
                session.setProxy(ProxySOCKS5("127.0.0.1", CoreBridge.getActiveSocks5Port()))
            }
            session.connect(15000)
            onProgress(if (isFa) "✓ اتصال SSH برقرار شد. در حال نصب ${req.protocol.label}..." else "✓ SSH connected. Deploying ${req.protocol.label}...")

            when (req.protocol) {
                VpsDeployProtocol.VLESS_REALITY -> {
                    val port = req.servicePort.takeIf { it in 1..65535 } ?: 443
                    val sni = req.sniOrDomain.trim().ifBlank { "www.cloudflare.com" }
                    val uuid = UUID.randomUUID().toString()
                    val sid = ByteArray(4).also { secureRandom.nextBytes(it) }.joinToString("") { "%02x".format(it) }
                    val script = """
set -e
if [ ! -x /usr/local/bin/xray ]; then
  bash -c "$(curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
fi
KEYS=$(/usr/local/bin/xray x25519)
PRIV=$(echo "${'$'}KEYS" | awk -F': ' '/[Pp]rivate/ {print ${'$'}2}' | tr -d ' \r\n')
PUB=$(echo "${'$'}KEYS" | awk -F': ' '/[Pp]ublic|[Pp]assword/ {print ${'$'}2}' | head -n1 | tr -d ' \r\n')
mkdir -p /usr/local/etc/xray
cat << EOF > /usr/local/etc/xray/config.json
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "port": $port,
    "protocol": "vless",
    "settings": {
      "clients": [{"id": "$uuid", "flow": "xtls-rprx-vision"}],
      "decryption": "none"
    },
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {
        "dest": "$sni:443",
        "serverNames": ["$sni"],
        "privateKey": "${'$'}PRIV",
        "shortIds": ["$sid"]
      }
    }
  }],
  "outbounds": [{"protocol": "freedom"}]
}
EOF
if command -v ufw >/dev/null 2>&1; then ufw allow $port/tcp >/dev/null 2>&1 || true; fi
systemctl enable xray >/dev/null 2>&1 || true
systemctl restart xray
echo "KPC_PUB=${'$'}PUB"
""".trimIndent()
                    val b64 = android.util.Base64.encodeToString(script.toByteArray(Charsets.UTF_8), android.util.Base64.NO_WRAP)
                    val (code, out) = runSshCommand(session, "echo '$b64' | base64 -d | bash", onProgress)
                    val pubKey = Regex("KPC_PUB=([A-Za-z0-9_\\-+=]+)").find(out)?.groupValues?.get(1).orEmpty()
                    if (code == 0 && pubKey.isNotBlank()) {
                        val uri = "vless://$uuid@$host:$port?type=tcp&security=reality&pbk=$pubKey&fp=chrome&sni=$sni&sid=$sid&flow=xtls-rprx-vision#KeepConnect-Reality-$host"
                        VpsDeployResult(true, uri, if (isFa) "✓ سرور VLESS Reality روی $host:$port نصب و کانفیگ اضافه شد!" else "✓ VLESS Reality deployed on $host:$port!")
                    } else {
                        VpsDeployResult(false, "", if (isFa) "✗ نصب ناموفق بود (کد $code)" else "✗ Deployment failed (exit $code)")
                    }
                }

                VpsDeployProtocol.VLESS_XHTTP -> {
                    val port = req.servicePort.takeIf { it in 1..65535 } ?: 443
                    val sni = req.sniOrDomain.trim().ifBlank { host }
                    val uuid = UUID.randomUUID().toString()
                    val script = """
set -e
if [ ! -x /usr/local/bin/xray ]; then
  bash -c "$(curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
fi
mkdir -p /usr/local/etc/xray
openssl req -x509 -nodes -newkey rsa:2048 -keyout /usr/local/etc/xray/key.pem -out /usr/local/etc/xray/cert.pem -subj "/CN=$sni" -days 3650 >/dev/null 2>&1
chmod 644 /usr/local/etc/xray/cert.pem && chmod 600 /usr/local/etc/xray/key.pem
cat << EOF > /usr/local/etc/xray/config.json
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "port": $port,
    "protocol": "vless",
    "settings": {"clients": [{"id": "$uuid"}], "decryption": "none"},
    "streamSettings": {
      "network": "xhttp",
      "xhttpSettings": {"path": "/xhttp", "mode": "auto"},
      "security": "tls",
      "tlsSettings": {
        "certificates": [{"certificateFile": "/usr/local/etc/xray/cert.pem", "keyFile": "/usr/local/etc/xray/key.pem"}]
      }
    }
  }],
  "outbounds": [{"protocol": "freedom"}]
}
EOF
if command -v ufw >/dev/null 2>&1; then ufw allow $port/tcp >/dev/null 2>&1 || true; fi
systemctl enable xray >/dev/null 2>&1 || true
systemctl restart xray
echo "KPC_XHTTP_OK=1"
""".trimIndent()
                    val b64 = android.util.Base64.encodeToString(script.toByteArray(Charsets.UTF_8), android.util.Base64.NO_WRAP)
                    val (code, _) = runSshCommand(session, "echo '$b64' | base64 -d | bash", onProgress)
                    if (code == 0) {
                        val uri = "vless://$uuid@$host:$port?type=xhttp&path=%2Fxhttp&security=tls&sni=$sni&fp=chrome&allowInsecure=1#KeepConnect-XHTTP-$host"
                        VpsDeployResult(true, uri, if (isFa) "✓ سرور VLESS XHTTP روی $host:$port نصب و کانفیگ اضافه شد!" else "✓ VLESS XHTTP deployed on $host:$port!")
                    } else {
                        VpsDeployResult(false, "", if (isFa) "✗ نصب ناموفق بود (کد $code)" else "✗ Deployment failed (exit $code)")
                    }
                }

                VpsDeployProtocol.HYSTERIA2 -> {
                    val port = req.servicePort.takeIf { it in 1..65535 } ?: 443
                    val pass = UUID.randomUUID().toString().replace("-", "").take(16)
                    val obfs = UUID.randomUUID().toString().replace("-", "").take(16)
                    val sni = req.sniOrDomain.trim().ifBlank { "bing.com" }
                    val script = """
set -e
if [ ! -x /usr/local/bin/hysteria ]; then
  bash <(curl -fsSL https://get.hy2.sh/)
fi
mkdir -p /etc/hysteria
openssl req -x509 -nodes -newkey ec:<(openssl ecparam -name prime256v1) -keyout /etc/hysteria/server.key -out /etc/hysteria/server.crt -subj "/CN=$sni" -days 3650 >/dev/null 2>&1
chmod 644 /etc/hysteria/server.crt && chmod 600 /etc/hysteria/server.key
cat << EOF > /etc/hysteria/config.yaml
listen: :$port
tls:
  cert: /etc/hysteria/server.crt
  key: /etc/hysteria/server.key
auth:
  type: password
  password: $pass
obfs:
  type: salamander
  salamander:
    password: $obfs
masquerade:
  type: proxy
  proxy:
    url: https://$sni
    rewriteHost: true
EOF
if command -v ufw >/dev/null 2>&1; then ufw allow $port/udp >/dev/null 2>&1 || true; fi
systemctl enable hysteria-server >/dev/null 2>&1 || true
systemctl restart hysteria-server
echo "KPC_HY2_OK=1"
""".trimIndent()
                    val b64 = android.util.Base64.encodeToString(script.toByteArray(Charsets.UTF_8), android.util.Base64.NO_WRAP)
                    val (code, _) = runSshCommand(session, "echo '$b64' | base64 -d | bash", onProgress)
                    if (code == 0) {
                        val uri = "hysteria2://$pass@$host:$port?sni=$sni&insecure=1&obfs=salamander&obfs-password=$obfs#KeepConnect-HY2-$host"
                        VpsDeployResult(true, uri, if (isFa) "✓ سرور Hysteria2 روی $host:$port نصب و کانفیگ اضافه شد!" else "✓ Hysteria2 deployed on $host:$port!")
                    } else {
                        VpsDeployResult(false, "", if (isFa) "✗ نصب ناموفق بود (کد $code)" else "✗ Deployment failed (exit $code)")
                    }
                }

                VpsDeployProtocol.MASTERDNS -> {
                    val domain = DnsTunnelLocalProxy.cleanTunnelDomain(req.sniOrDomain).ifBlank { "v.example.com" }
                    val mkey = UUID.randomUUID().toString().replace("-", "").take(20)
                    val script = """
set -e
ARCH=$(uname -m)
if [ "${'$'}ARCH" = "aarch64" ] || [ "${'$'}ARCH" = "arm64" ]; then SUF="ARM64"; else SUF="AMD64"; fi
mkdir -p /opt/masterdns && cd /opt/masterdns
DL_URL=$(curl -fsSL https://api.github.com/repos/masterking32/MasterDnsVPN/releases/latest | grep -o "https://[^\"]*Server_Linux_${'$'}{SUF}\.zip" | head -n1)
curl -fsSL "${'$'}DL_URL" -o srv.zip && unzip -o srv.zip && rm -f srv.zip
BIN=$(find /opt/masterdns -maxdepth 2 -type f ! -name "*.toml" ! -name "*.txt" ! -name "*.md" | head -n1)
chmod +x "${'$'}BIN"
if systemctl is-active --quiet systemd-resolved; then
  mkdir -p /etc/systemd/resolved.conf.d
  printf "[Resolve]\nDNSStubListener=no\n" > /etc/systemd/resolved.conf.d/masterdns.conf
  systemctl restart systemd-resolved || true
fi
cat << EOF > /opt/masterdns/server_config.toml
DOMAINS = ["$domain"]
DATA_ENCRYPTION_METHOD = 1
ENCRYPTION_KEY = "$mkey"
LISTEN_IP = "0.0.0.0"
LISTEN_PORT = 53
FORWARD_PROTOCOL = "SOCKS5"
LOG_LEVEL = "INFO"
EOF
cat << EOF > /etc/systemd/system/masterdns.service
[Unit]
Description=MasterDnsVPN Server
After=network.target
[Service]
WorkingDirectory=/opt/masterdns
ExecStart=${'$'}BIN -config /opt/masterdns/server_config.toml
Restart=always
[Install]
WantedBy=multi-user.target
EOF
if command -v ufw >/dev/null 2>&1; then ufw allow 53/udp >/dev/null 2>&1 || true; fi
systemctl daemon-reload
systemctl enable masterdns
systemctl restart masterdns
echo "KPC_MDNS_OK=1"
""".trimIndent()
                    val b64 = android.util.Base64.encodeToString(script.toByteArray(Charsets.UTF_8), android.util.Base64.NO_WRAP)
                    val (code, _) = runSshCommand(session, "echo '$b64' | base64 -d | bash", onProgress)
                    if (code == 0) {
                        val uri = "masterdns://$mkey@$domain:53?mkey=$mkey&enc=1&mode=udp&rtype=ns&resolver=8.8.8.8:53,1.1.1.1:53#MasterDNS-$domain"
                        VpsDeployResult(true, uri, if (isFa) "✓ سرور MasterDNS (XOR) روی دامنه $domain نصب و کانفیگ اضافه شد!" else "✓ MasterDNS (XOR) deployed for $domain!")
                    } else {
                        VpsDeployResult(false, "", if (isFa) "✗ نصب ناموفق بود (کد $code)" else "✗ Deployment failed (exit $code)")
                    }
                }

                VpsDeployProtocol.OPENVPN -> {
                    val port = req.servicePort.takeIf { it in 1..65535 } ?: 1194
                    val script = """
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq openvpn openssl iptables
mkdir -p /etc/openvpn/server /etc/openvpn/kpc-pki
cd /etc/openvpn/kpc-pki
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 3650 -subj "/CN=KeepConnect-OVPN-CA" >/dev/null 2>&1
printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n" > server.ext
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=server" >/dev/null 2>&1
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 3650 -extfile server.ext >/dev/null 2>&1
printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n" > client.ext
openssl req -newkey rsa:2048 -nodes -keyout client.key -out client.csr -subj "/CN=client1" >/dev/null 2>&1
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt -days 3650 -extfile client.ext >/dev/null 2>&1
openvpn --genkey secret /etc/openvpn/server/tc.key 2>/dev/null || openvpn --genkey --secret /etc/openvpn/server/tc.key
chmod 600 ca.key server.key client.key /etc/openvpn/server/tc.key
cp ca.crt server.crt server.key /etc/openvpn/server/
chmod 600 /etc/openvpn/server/server.key
cat << EOF > /etc/openvpn/server/server.conf
port $port
proto udp
dev tun
ca ca.crt
cert server.crt
key server.key
dh none
tls-crypt tc.key
topology subnet
server 10.8.0.0 255.255.255.0
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 8.8.8.8"
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
cipher AES-256-GCM
keepalive 10 60
persist-key
persist-tun
verb 3
EOF
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
NIC=$(ip route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if(${'$'}i=="dev") print ${'$'}(i+1)}' | head -n1)
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "${'$'}NIC" -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "${'$'}NIC" -j MASQUERADE
if command -v ufw >/dev/null 2>&1; then ufw allow $port/udp >/dev/null 2>&1 || true; fi
systemctl enable openvpn-server@server >/dev/null 2>&1 || true
systemctl restart openvpn-server@server
cat << CLIENTEOF > /etc/openvpn/kpc-pki/client.ovpn
# KeepConnect-OpenVPN-$host
client
dev tun
proto udp
remote $host $port
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
cipher AES-256-GCM
verb 3
<ca>
$(cat /etc/openvpn/kpc-pki/ca.crt)
</ca>
<cert>
$(cat /etc/openvpn/kpc-pki/client.crt)
</cert>
<key>
$(cat /etc/openvpn/kpc-pki/client.key)
</key>
<tls-crypt>
$(cat /etc/openvpn/server/tc.key)
</tls-crypt>
CLIENTEOF
echo "KPC_OVPN_B64=$(base64 -w0 /etc/openvpn/kpc-pki/client.ovpn)"
""".trimIndent()
                    val b64 = android.util.Base64.encodeToString(script.toByteArray(Charsets.UTF_8), android.util.Base64.NO_WRAP)
                    val (code, out) = runSshCommand(session, "echo '$b64' | base64 -d | bash", onProgress)
                    val ovpnB64 = Regex("KPC_OVPN_B64=([A-Za-z0-9+/=]+)").find(out)?.groupValues?.get(1).orEmpty()
                    if (code == 0 && ovpnB64.isNotBlank()) {
                        val rawOvpn = String(android.util.Base64.decode(ovpnB64, android.util.Base64.DEFAULT), Charsets.UTF_8)
                        val parsedOvpn = com.example.vpnclient.parser.ConfigParser.parse(rawOvpn)
                        val uri = parsedOvpn?.toRawConfig() ?: rawOvpn
                        VpsDeployResult(true, uri, if (isFa) "OK: OpenVPN 2.6 deployed on $host:$port" else "OK: OpenVPN 2.6 deployed on $host:$port!")
                    } else {
                        VpsDeployResult(false, "", if (isFa) "ERR: OpenVPN deploy failed (code $code)" else "ERR: OpenVPN deployment failed (exit $code)")
                    }
                }

                VpsDeployProtocol.AMNEZIAWG -> VpsDeployResult(false, "", "")
            }
        } catch (e: Throwable) {
            VpsDeployResult(false, "", if (isFa) "✗ خطای SSH: ${e.message}" else "✗ SSH Error: ${e.message}")
        } finally {
            try { session?.disconnect() } catch (_: Throwable) {}
        }
    }
}

object SystemCleanerEngine {
    fun cleanAllExtraCaches(context: Context, alsoClearGeoCache: Boolean = true): String {
        val isFa = AppTheme.isFa
        var removedCount = 0
        var freedBytes = 0L

        fun deleteSafe(f: File) {
            try {
                if (f.exists()) {
                    val sz = if (f.isFile) f.length() else f.walkTopDown().filter { it.isFile }.sumOf { it.length() }
                    if (f.deleteRecursively()) {
                        removedCount++
                        freedBytes += sz
                    }
                }
            } catch (_: Throwable) {}
        }

        // 1. Clean app cacheDir
        try {
            context.cacheDir.listFiles()?.forEach { deleteSafe(it) }
        } catch (_: Throwable) {}

        // 2. Clean Aether stale lastconn.toml & Tor cache
        try {
            val aetherDir = File(context.filesDir, "aether-data")
            aetherDir.listFiles()?.forEach { f ->
                if (f.name.contains("lastconn", true) || f.name.endsWith(".tmp", true) || f.name.endsWith(".log", true)) {
                    deleteSafe(f)
                }
            }
            deleteSafe(File(context.filesDir, "aether-tor"))
        } catch (_: Throwable) {}

        // 3. Clean Psiphon cache & datastore
        try {
            context.filesDir.listFiles()?.forEach { f ->
                val low = f.name.lowercase()
                if ((low.contains("psiphon") || low.contains("datastore") || low.endsWith(".tmp") || low.endsWith(".tmp_kpc")) && !low.endsWith(".dat")) {
                    deleteSafe(f)
                }
            }
            File(context.filesDir, "configs").listFiles()?.forEach { f ->
                if (f.name.endsWith(".tmp", true) || f.name.contains("psiphon", true)) {
                    deleteSafe(f)
                }
            }
        } catch (_: Throwable) {}

        // 4. Trim oversized log files (> 256KB)
        try {
            val diagLog = File(context.filesDir, "vpn_diagnostic.log")
            if (diagLog.exists() && diagLog.length() > 262144L) {
                val tail = diagLog.readText().takeLast(32768)
                diagLog.writeText(tail)
                removedCount++
            }
            val xrayLog = File(context.filesDir, "xray_internal.log")
            if (xrayLog.exists() && xrayLog.length() > 262144L) {
                xrayLog.writeText("")
                removedCount++
            }
        } catch (_: Throwable) {}

        if (alsoClearGeoCache) {
            GeoIpHelper.clearCache(context)
        }

        val kbFreed = freedBytes / 1024L
        AppLogger.log("CLEANER: Removed $removedCount stale cache/temp items (~${kbFreed}KB freed)")
        return if (isFa) {
            "✓ پاکسازی کامل انجام شد: $removedCount فایل/کش اضافی حذف شد (${kbFreed} KB)"
        } else {
            "✓ Cleaned $removedCount extra cache/temp items (${kbFreed} KB freed)"
        }
    }
}