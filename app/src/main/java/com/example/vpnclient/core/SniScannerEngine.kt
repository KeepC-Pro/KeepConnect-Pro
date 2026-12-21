package com.example.vpnclient.core

import android.net.VpnService
import android.os.Build
import java.io.EOFException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

data class SniScanResult(
    val domain: String,
    val category: String,
    val resolvedIp: String,
    val isDnsPoisoned: Boolean,
    val handshakeOk: Boolean,
    val rttMs: Long,
    val tlsVersion: String,
    val alpn: String,
    val cipherSuite: String,
    val certCn: String,
    val echSupported: Boolean,
    val isRealityIdeal: Boolean,
    val isDpiReset: Boolean,
    val score: Int,
    val verdict: String,
    val error: String = ""
)

data class SniScanOptions(
    val categories: Set<String> = setOf("reality"),
    val customDomainsRaw: String = "",
    val targetServerIp: String = "",
    val port: Int = 443,
    val checkEch: Boolean = true,
    val timeoutMs: Int = 2400,
    val maxConcurrency: Int = 10
)

object SniScannerEngine {
    @Volatile private var activeVpnServiceRef: java.lang.ref.WeakReference<VpnService>? = null
    private val activeVpnService: VpnService? get() = activeVpnServiceRef?.get()
    private val cancelFlag = AtomicBoolean(false)
    private val secureRandom = SecureRandom()

    val REALITY_TOP_DOMAINS = listOf(
        "www.microsoft.com", "www.apple.com", "www.samsung.com", "www.nvidia.com",
        "www.intel.com", "www.amd.com", "www.cisco.com", "www.oracle.com",
        "www.adobe.com", "www.dell.com", "www.hp.com", "www.lenovo.com",
        "aws.amazon.com", "azure.microsoft.com", "www.ibm.com", "www.sony.com",
        "www.asus.com", "www.logitech.com", "www.qualcomm.com", "www.vmware.com",
        "www.paypal.com", "www.webex.com", "www.autodesk.com", "www.siemens.com",
        "www.sap.com", "www.salesforce.com", "zoom.us", "www.mastercard.com",
        "www.visa.com", "www.booking.com", "www.huawei.com", "www.acer.com"
    )

    val CDN_DEV_DOMAINS = listOf(
        "www.cloudflare.com", "cdn.jsdelivr.net", "fastly.jsdelivr.net", "cdnjs.cloudflare.com",
        "www.speedtest.net", "dl.google.com", "fonts.googleapis.com", "ajax.googleapis.com",
        "www.bing.com", "yahoo.com", "www.wikipedia.org", "archive.org",
        "www.debian.org", "ubuntu.com", "www.kernel.org", "pypi.org",
        "registry.npmjs.org", "hub.docker.com", "github.com", "gitlab.com",
        "bitbucket.org", "www.nuget.org", "repo1.maven.org", "crates.io"
    )

    val CLOUD_SAAS_DOMAINS = listOf(
        "www.digitalocean.com", "www.hetzner.com", "www.vultr.com", "www.linode.com",
        "www.ovhcloud.com", "stripe.com", "www.shopify.com", "www.atlassian.com",
        "slack.com", "www.dropbox.com", "www.notion.so", "www.figma.com",
        "vercel.com", "www.netlify.com", "render.com", "railway.app",
        "fly.io", "supabase.com", "sentry.io", "www.datadoghq.com",
        "grafana.com", "www.hashicorp.com"
    )

    val GAMING_MEDIA_DOMAINS = listOf(
        "store.steampowered.com", "www.epicgames.com", "www.ea.com", "www.ubisoft.com",
        "www.battle.net", "www.riotgames.com", "www.playstation.com", "www.xbox.com",
        "www.nintendo.com", "www.twitch.tv", "open.spotify.com", "soundcloud.com",
        "vimeo.com", "www.dailymotion.com", "www.crunchyroll.com", "www.imdb.com",
        "www.ign.com", "www.chess.com"
    )

    val IRAN_LOCAL_DOMAINS = listOf(
        "www.digikala.com", "www.aparat.com", "www.varzesh3.com", "snapp.ir",
        "divar.ir", "torob.com", "shaparak.ir", "bmi.ir",
        "sadadpsp.ir", "tci.ir", "mci.ir", "irancell.ir",
        "shatel.ir", "asiatech.ir", "sanjesh.org", "ict.gov.ir",
        "telewebion.com", "www.filimo.com", "www.namava.ir", "cafebazaar.ir",
        "myket.ir", "www.sheypoor.com", "www.alibaba.ir", "www.arvancloud.ir"
    )

    val TOTAL_CURATED_COUNT: Int
        get() = REALITY_TOP_DOMAINS.size + CDN_DEV_DOMAINS.size + CLOUD_SAAS_DOMAINS.size +
            GAMING_MEDIA_DOMAINS.size + IRAN_LOCAL_DOMAINS.size

    fun protectActiveSocket(vpnService: VpnService?) {
        activeVpnServiceRef = vpnService?.let { java.lang.ref.WeakReference(it) }
    }

    fun cancelScan() {
        cancelFlag.set(true)
    }

    private val bugHostLenientFactory: SSLSocketFactory by lazy {
        val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(c: Array<java.security.cert.X509Certificate>?, a: String?) {}
            override fun checkServerTrusted(c: Array<java.security.cert.X509Certificate>?, a: String?) {}
            override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
        })
        SSLContext.getInstance("TLS").apply { init(null, trustAll, secureRandom) }.socketFactory
    }

    private fun buildDomainPool(opts: SniScanOptions): List<Pair<String, String>> {
        val list = mutableListOf<Pair<String, String>>()
        val customTokens = opts.customDomainsRaw
            .split(",", "\n", ";", " ", "\t")
            .map { it.trim().removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":").lowercase() }
            .filter { it.contains(".") && it.length in 4..120 }
            .distinct()
        customTokens.forEach { list.add(it to "CUSTOM") }

        val cats = opts.categories
        if (cats.contains("reality")) REALITY_TOP_DOMAINS.forEach { list.add(it to "REALITY") }
        if (cats.contains("cdn")) CDN_DEV_DOMAINS.forEach { list.add(it to "CDN") }
        if (cats.contains("cloud")) CLOUD_SAAS_DOMAINS.forEach { list.add(it to "CLOUD") }
        if (cats.contains("gaming")) GAMING_MEDIA_DOMAINS.forEach { list.add(it to "GAMING") }
        if (cats.contains("iran")) IRAN_LOCAL_DOMAINS.forEach { list.add(it to "IRAN") }

        if (list.isEmpty()) {
            REALITY_TOP_DOMAINS.forEach { list.add(it to "REALITY") }
        }
        return list.distinctBy { it.first }.take(200)
    }

    private fun probeSingleSni(
        domain: String,
        category: String,
        targetIpOverride: String,
        port: Int,
        checkEch: Boolean,
        timeoutMs: Int
    ): SniScanResult {
        val cleanOverride = targetIpOverride.trim().removeSurrounding("[", "]")
        val sysIp = if (cleanOverride.isEmpty()) DnsCleanResolver.resolveSystemIp(domain).orEmpty() else ""
        val isPoisoned = sysIp.startsWith("10.10.") || sysIp.startsWith("127.") || sysIp == "0.0.0.0"

        val connectIp = when {
            cleanOverride.isNotEmpty() -> {
                if (cleanOverride.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) || cleanOverride.contains(":")) cleanOverride
                else DnsCleanResolver.resolveDohIp(cleanOverride) ?: DnsCleanResolver.resolveSystemIp(cleanOverride) ?: cleanOverride
            }
            else -> {
                DnsCleanResolver.resolveDohIp(domain)
                    ?: sysIp.takeUnless { isPoisoned || it.isBlank() }
                    ?: ""
            }
        }

        if (connectIp.isBlank()) {
            return SniScanResult(
                domain = domain, category = category, resolvedIp = "---",
                isDnsPoisoned = isPoisoned, handshakeOk = false, rttMs = -1L,
                tlsVersion = "--", alpn = "--", cipherSuite = "", certCn = "",
                echSupported = false, isRealityIdeal = false, isDpiReset = false,
                score = 0, verdict = if (isPoisoned) "DNS POISONED" else "DNS FAIL",
                error = "Could not resolve IP"
            )
        }

        var rawSock: Socket? = null
        var sslSock: SSLSocket? = null
        return try {
            rawSock = Socket()
            rawSock.tcpNoDelay = true
            try { rawSock.bind(InetSocketAddress(0)) } catch (_: Throwable) {}
            activeVpnService?.let { svc -> try { svc.protect(rawSock) } catch (_: Throwable) {} }

            val t0 = System.nanoTime()
            rawSock.connect(InetSocketAddress(InetAddress.getByName(connectIp), port), timeoutMs)
            rawSock.soTimeout = timeoutMs

            // Direct Reality mode validates authentic HTTPS certificates (detects MITM/fake certs);
            // Server-IP Bug-Host mode tests TLS 1.3 + H2 SNI acceptance against a custom VPS/CDN IP.
            val isBugHostMode = cleanOverride.isNotEmpty()
            val factory = if (isBugHostMode) bugHostLenientFactory else SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSock = factory.createSocket(rawSock, domain, port, true) as SSLSocket
            val params = sslSock.sslParameters
            params.endpointIdentificationAlgorithm = if (isBugHostMode) "" else "HTTPS"
            params.applicationProtocols = arrayOf("h2", "http/1.1")
            try { params.serverNames = listOf(SNIHostName(domain)) } catch (_: Throwable) {}
            sslSock.sslParameters = params
            sslSock.startHandshake()

            val rtt = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
            val sess = sslSock.session
            val tlsVer = sess.protocol.orEmpty()
            val cipher = sess.cipherSuite.orEmpty()
            val alpnProto = try {
                if (Build.VERSION.SDK_INT >= 29) sslSock.applicationProtocol.orEmpty() else ""
            } catch (_: Throwable) { "" }.ifBlank { "http/1.1" }
            val cert = sess.peerCertificates.firstOrNull() as? java.security.cert.X509Certificate
            val subject = cert?.subjectX500Principal?.name.orEmpty()
            val cn = Regex("CN=([^,]+)").find(subject)?.groupValues?.get(1)?.trim().orEmpty().take(36)

            val echOk = if (checkEch && !cancelFlag.get()) {
                !AetherBridge.fetchEchConfigBase64(domain, 1200).isNullOrBlank()
            } else false

            val isTls13 = tlsVer.contains("1.3")
            val isH2 = alpnProto.contains("h2", ignoreCase = true)
            val isIdeal = isTls13 && isH2 && !isPoisoned

            var score = 40
            if (isTls13) score += 25
            if (isH2) score += 15
            if (!isPoisoned) score += 10
            score += when {
                rtt <= 120L -> 10
                rtt <= 250L -> 7
                rtt <= 450L -> 4
                else -> 1
            }
            if (echOk) score += 5
            score = score.coerceIn(0, 100)

            val verdict = when {
                isIdeal && rtt <= 260L -> "REALITY IDEAL"
                isIdeal -> "REALITY OK"
                isTls13 && isPoisoned -> "TLS1.3 (DNS POISON)"
                isTls13 -> "TLS1.3 (NO H2)"
                else -> "TLS1.2 ONLY"
            }

            SniScanResult(
                domain = domain,
                category = category,
                resolvedIp = connectIp,
                isDnsPoisoned = isPoisoned,
                handshakeOk = true,
                rttMs = rtt,
                tlsVersion = tlsVer,
                alpn = alpnProto,
                cipherSuite = cipher,
                certCn = cn,
                echSupported = echOk,
                isRealityIdeal = isIdeal,
                isDpiReset = false,
                score = score,
                verdict = verdict
            )
        } catch (e: Throwable) {
            val msg = e.message.orEmpty().lowercase()
            val isReset = e is EOFException ||
                (e is SocketException && (msg.contains("reset") || msg.contains("broken") || msg.contains("closed"))) ||
                (e is SSLException && (msg.contains("reset") || msg.contains("eof") || msg.contains("closed") || msg.contains("abort")))
            val isTimeout = e is SocketTimeoutException || msg.contains("timed out")
            val verdict = when {
                isReset -> "DPI RESET"
                isPoisoned -> "DNS POISONED"
                isTimeout -> "TIMEOUT"
                else -> "BLOCKED"
            }
            SniScanResult(
                domain = domain,
                category = category,
                resolvedIp = connectIp,
                isDnsPoisoned = isPoisoned,
                handshakeOk = false,
                rttMs = -1L,
                tlsVersion = "--",
                alpn = "--",
                cipherSuite = "",
                certCn = "",
                echSupported = false,
                isRealityIdeal = false,
                isDpiReset = isReset,
                score = 0,
                verdict = verdict,
                error = e.message?.take(60) ?: e.javaClass.simpleName
            )
        } finally {
            try { sslSock?.close() } catch (_: Throwable) {}
            try { rawSock?.close() } catch (_: Throwable) {}
        }
    }

    fun scanSniPool(
        options: SniScanOptions,
        onProgress: (tested: Int, total: Int, idealCount: Int, okCount: Int, partialTop: List<SniScanResult>) -> Unit = { _, _, _, _, _ -> }
    ): List<SniScanResult> {
        cancelFlag.set(false)
        val poolList = buildDomainPool(options)
        val total = poolList.size
        if (total == 0) return emptyList()

        val results = ConcurrentLinkedQueue<SniScanResult>()
        val tested = AtomicInteger(0)
        val idealCnt = AtomicInteger(0)
        val okCnt = AtomicInteger(0)
        val latch = CountDownLatch(total)
        val exec = Executors.newFixedThreadPool(options.maxConcurrency.coerceIn(4, 16))
        val portNum = options.port.coerceIn(1, 65535)
        val tOut = options.timeoutMs.coerceIn(900, 6000)

        for ((dom, cat) in poolList) {
            exec.execute {
                try {
                    if (cancelFlag.get()) return@execute
                    val r = probeSingleSni(dom, cat, options.targetServerIp, portNum, options.checkEch, tOut)
                    results.add(r)
                    if (r.handshakeOk) okCnt.incrementAndGet()
                    if (r.isRealityIdeal) idealCnt.incrementAndGet()
                } finally {
                    val d = tested.incrementAndGet()
                    if (d % 2 == 0 || d == total) {
                        val sortedNow = sortResults(results.toList())
                        onProgress(d, total, idealCnt.get(), okCnt.get(), sortedNow)
                    }
                    latch.countDown()
                }
            }
        }

        val maxWait = (total * 900L).coerceIn(8_000L, 45_000L)
        try { latch.await(maxWait, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        try { exec.shutdownNow() } catch (_: Throwable) {}

        val finalSorted = sortResults(results.toList())
        AppLogger.log("SNI SCANNER: Tested $total domains -> ${idealCnt.get()} Reality Ideal, ${okCnt.get()} Handshake OK")
        return finalSorted
    }

    private fun sortResults(list: List<SniScanResult>): List<SniScanResult> {
        return list.sortedWith(
            compareByDescending<SniScanResult> { it.isRealityIdeal }
                .thenByDescending { it.score }
                .thenByDescending { it.handshakeOk }
                .thenBy { if (it.rttMs > 0L) it.rttMs else Long.MAX_VALUE }
        )
    }
}