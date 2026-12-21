package com.example.vpnclient.core

import android.net.VpnService
import com.example.vpnclient.parser.ParsedConfig
import com.example.vpnclient.ui.AppTheme
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.math.abs

data class CleanIpNode(
    val ip: String,
    val port: Int,
    val provider: String,
    val colo: String,
    val sent: Int,
    val received: Int,
    val lossRate: Float,
    val avgRttMs: Long,
    val jitterMs: Long,
    val configRttMs: Long = -1L,
    val downloadMbps: Double = 0.0
) {
    fun formatChipLabel(): String {
        val coloPart = if (colo.isNotBlank()) " [$colo]" else ""
        val bestMs = if (configRttMs > 0L) configRttMs else avgRttMs
        val dlPart = if (downloadMbps > 0.05) " • ${String.format(java.util.Locale.US, "%.1f", downloadMbps)}Mbps" else ""
        val lossPart = if (lossRate > 0f) " (${(lossRate * 100).toInt()}% loss)" else ""
        return "$ip$coloPart • ${bestMs}ms$dlPart$lossPart"
    }
}

data class CleanIpScanConfig(
    val providers: Set<String> = setOf("cloudflare"),
    val customCidrsOrIps: String = "",
    val port: Int = 443,
    val pingRounds: Int = 2,
    val maxLatencyMs: Long = 650L,
    val minLatencyMs: Long = 5L,
    val maxLossRate: Float = 0.35f,
    val httpingEnabled: Boolean = true,
    val targetColoFilter: String = "",
    val testOnConfig: ParsedConfig? = null,
    val maxCandidates: Int = 96,
    val verifyDownloadSpeed: Boolean = false,
    val ipVersion: String = "IPv4"
)

data class CleanIpScanSummary(
    val nodes: List<CleanIpNode>,
    val fastestNode: CleanIpNode?,
    val summaryMessage: String
)

object CleanIpScannerEngine {
    @Volatile private var activeVpnServiceRef: java.lang.ref.WeakReference<VpnService>? = null
    private val activeVpnService: VpnService? get() = activeVpnServiceRef?.get()
    private val secureRandom = SecureRandom()
    private val cancelRequested = AtomicBoolean(false)

    fun cancelScan() {
        cancelRequested.set(true)
    }

    fun protectActiveSocket(vpnService: VpnService?) {
        activeVpnServiceRef = vpnService?.let { java.lang.ref.WeakReference(it) }
    }

    private val PROVIDER_CIDR_BLOCKS: Map<String, List<String>> = mapOf(
        "cloudflare" to listOf(
            "104.16.0.0/13", "104.24.0.0/14", "162.159.128.0/18", "162.159.192.0/21",
            "172.64.0.0/13", "188.114.96.0/22", "198.41.128.0/17", "141.101.64.0/18",
            "108.162.192.0/18", "190.93.240.0/20", "197.234.240.0/22", "103.21.244.0/22",
            "103.22.200.0/22", "103.31.4.0/22", "131.0.72.0/22", "173.245.48.0/20"
        ),
        "fastly" to listOf(
            "151.101.0.0/16", "199.232.0.0/16", "146.75.0.0/17", "23.235.32.0/20",
            "43.249.72.0/22", "103.244.50.0/24", "104.156.80.0/20", "157.52.64.0/18",
            "167.82.0.0/17", "172.111.64.0/18", "185.31.16.0/22", "199.27.72.0/21"
        ),
        "akamai" to listOf(
            "23.32.0.0/11", "23.64.0.0/14", "23.192.0.0/11", "104.64.0.0/10",
            "184.24.0.0/13", "184.50.0.0/15", "184.84.0.0/14", "2.16.0.0/13",
            "95.100.0.0/15", "96.16.0.0/15", "92.122.0.0/15", "173.222.0.0/15"
        ),
        "cloudfront" to listOf(
            "13.32.0.0/15", "13.224.0.0/14", "18.64.0.0/14", "52.84.0.0/15",
            "54.230.0.0/16", "54.239.128.0/18", "99.84.0.0/16", "108.156.0.0/14",
            "143.204.0.0/16", "204.246.164.0/22", "205.251.192.0/19", "65.8.0.0/16"
        ),
        "gcore" to listOf(
            "92.223.64.0/19", "92.223.96.0/20", "92.223.112.0/20", "185.158.112.0/22",
            "185.158.116.0/22", "5.188.248.0/22", "195.88.208.0/22", "146.185.208.0/22"
        ),
        "google" to listOf(
            "142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19", "172.253.0.0/16",
            "74.125.0.0/16", "34.117.0.0/16", "35.190.0.0/16"
        ),
        "azure" to listOf(
            "13.107.213.0/24", "13.107.246.0/24", "13.107.42.0/24", "147.243.0.0/16",
            "152.199.0.0/16", "204.79.197.0/24", "192.229.128.0/17"
        ),
        "bunny" to listOf(
            "185.93.0.0/22", "89.187.160.0/21", "169.150.246.0/23", "143.244.48.0/22",
            "138.199.0.0/18", "195.181.160.0/20"
        ),
        "vercel" to listOf("76.76.21.0/24", "64.29.17.0/24", "216.198.79.0/24"),
        "github" to listOf("140.82.112.0/20", "185.199.108.0/22", "192.30.252.0/22", "143.55.64.0/20"),
        "arvan" to listOf(
            "185.143.232.0/22", "185.143.236.0/22", "92.114.16.0/24",
            "2.146.0.0/22", "46.224.2.0/24", "188.229.116.0/24"
        )
    )

    private val PRIORITY_SUBNETS_24: Map<String, List<String>> = mapOf(
        "cloudflare" to listOf(
            "104.16.132", "104.16.184", "104.16.248", "104.17.64", "104.17.148",
            "104.18.2", "104.18.18", "104.18.32", "104.18.68", "104.19.144", "104.19.155",
            "104.21.14", "104.21.48", "104.21.80", "104.22.10", "104.24.112", "104.25.140",
            "104.26.8", "104.27.192", "104.27.200", "162.159.128", "162.159.135",
            "162.159.136", "162.159.137", "162.159.138", "162.159.152", "162.159.192",
            "162.159.193", "162.159.195", "162.159.197", "162.159.198", "162.159.199",
            "172.64.80", "172.64.148", "172.64.155", "172.67.54", "172.67.60",
            "172.67.74", "172.67.180", "188.114.96", "188.114.97", "188.114.98",
            "188.114.99", "198.41.200", "198.41.209", "141.101.64", "108.162.192"
        ),
        "fastly" to listOf(
            "151.101.0", "151.101.1", "151.101.2", "151.101.3", "151.101.64",
            "151.101.65", "151.101.66", "151.101.128", "151.101.129", "151.101.130",
            "151.101.192", "151.101.193", "151.101.194", "199.232.0", "199.232.16",
            "199.232.32", "199.232.64", "199.232.65", "199.232.128", "199.232.192",
            "146.75.0", "146.75.32", "146.75.64", "146.75.96", "146.75.120"
        ),
        "akamai" to listOf(
            "23.32.238", "23.36.48", "23.45.80", "23.52.16", "23.62.238",
            "23.74.20", "23.192.40", "23.200.88", "23.212.104", "104.64.20",
            "104.76.44", "104.86.110", "104.94.120", "104.108.60", "184.24.80",
            "184.26.100", "184.28.144", "184.51.120", "184.84.200", "2.16.100",
            "2.18.60", "2.20.180", "2.22.40", "95.100.128", "96.16.80"
        ),
        "cloudfront" to listOf(
            "13.32.10", "13.32.120", "13.224.20", "13.225.4", "18.64.10",
            "18.65.24", "52.84.10", "52.85.64", "54.230.10", "99.84.20",
            "108.156.10", "143.204.20", "65.8.12"
        ),
        "gcore" to listOf(
            "92.223.80", "92.223.84", "92.223.97", "92.223.112", "92.223.118",
            "185.158.112", "185.158.116", "5.188.248", "195.88.208"
        ),
        "google" to listOf(
            "142.250.180", "142.250.184", "142.250.185", "142.250.74", "142.251.32",
            "172.217.16", "172.217.22", "172.217.168", "216.58.206", "216.58.212"
        ),
        "azure" to listOf(
            "13.107.213", "13.107.246", "13.107.42", "204.79.197", "152.199.19", "147.243.4"
        ),
        "bunny" to listOf(
            "185.93.0", "185.93.1", "185.93.2", "89.187.162", "169.150.246", "143.244.48"
        ),
        "arvan" to listOf(
            "185.143.232", "185.143.233", "185.143.234", "185.143.235", "92.114.16", "2.146.0"
        )
    )

    fun defaultSniForProvider(provider: String): String = when (provider.lowercase()) {
        "fastly" -> "fastly.jsdelivr.net"
        "akamai" -> "www.akamai.com"
        "cloudfront" -> "d111111abcdef8.cloudfront.net"
        "gcore" -> "gcore.com"
        "google" -> "www.gstatic.com"
        "azure" -> "www.microsoft.com"
        "bunny" -> "bunny.net"
        "vercel" -> "vercel.com"
        "github" -> "github.githubassets.com"
        "arvan" -> "www.arvancloud.ir"
        else -> "speed.cloudflare.com"
    }

    private val PROVIDER_IPV6_PREFIXES_48: Map<String, List<String>> = mapOf(
        "cloudflare" to listOf(
            "2606:4700:3030", "2606:4700:3031", "2606:4700:3032", "2606:4700:3033",
            "2606:4700:3034", "2606:4700:3035", "2606:4700:3036", "2606:4700:3037",
            "2606:4700:3038", "2606:4700:10", "2606:4700:20", "2606:4700:d0", "2606:4700:103"
        ),
        "fastly" to listOf("2a04:4e42:0", "2a04:4e42:200", "2a04:4e42:400", "2a04:4e42:600", "2a04:4e42:800"),
        "akamai" to listOf("2600:1406:3a", "2600:1408:5400", "2a02:26f0:6c", "2a02:26f0:9100"),
        "cloudfront" to listOf("2600:9000:2000", "2600:9000:2100", "2600:9000:2400", "2600:9000:2500"),
        "gcore" to listOf("2a03:90c0:99", "2a03:90c0:56", "2a03:90c0:26"),
        "google" to listOf("2a00:1450:4001", "2a00:1450:4005", "2a00:1450:400e", "2607:f8b0:4004"),
        "azure" to listOf("2620:1ec:46", "2620:1ec:bdf", "2620:1ec:21"),
        "bunny" to listOf("2400:52e0:1a00", "2400:52e0:1e00", "2a02:6ea0:c000"),
        "vercel" to listOf("2606:4700:3030", "2600:1f18:2489"),
        "github" to listOf("2606:50c0:8000", "2606:50c0:8001", "2606:50c0:8002", "2606:50c0:8003"),
        "arvan" to listOf("2a07:6b40:0", "2a07:6b40:10")
    )

    private fun isValidIpv6Literal(value: String): Boolean {
        val clean = value.trim().removeSurrounding("[", "]")
        return clean.contains(":") && clean.matches(Regex("^[0-9a-fA-F:]+$"))
    }

    fun sampleRandomIpsFromCidr(cidr: String, sampleCount: Int): List<String> {
        val clean = cidr.trim().removeSurrounding("[", "]")
        if (clean.contains(":")) {
            if (!clean.contains("/")) {
                return if (isValidIpv6Literal(clean)) listOf(clean) else emptyList()
            }
            val basePrefix = clean.substringBefore("/").trim().trimEnd(':')
            val parts = basePrefix.split(":").filter { it.isNotEmpty() }
            if (parts.isEmpty() || parts.size > 7) return emptyList()
            val results = mutableSetOf<String>()
            repeat(sampleCount * 2) {
                if (results.size >= sampleCount) return@repeat
                val hA = (secureRandom.nextInt(0xFFEE) + 1).toString(16)
                val hB = (secureRandom.nextInt(0xFFEE) + 1).toString(16)
                results.add("${parts.take(3).joinToString(":")}::$hA:$hB")
            }
            return results.toList()
        }
        if (!clean.contains("/")) {
            return if (clean.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))) listOf(clean) else emptyList()
        }
        val ipPart = clean.substringBefore("/")
        val prefixLen = clean.substringAfter("/").toIntOrNull()?.coerceIn(8, 32) ?: 24
        val octets = ipPart.split(".").mapNotNull { it.toIntOrNull()?.coerceIn(0, 255) }
        if (octets.size != 4) return emptyList()

        val baseInt = (octets[0] shl 24) or (octets[1] shl 16) or (octets[2] shl 8) or octets[3]
        if (prefixLen >= 24) {
            val hostBits = (32 - prefixLen).coerceIn(1, 8)
            val maxHosts = (1 shl hostBits) - 2
            if (maxHosts <= 1) return listOf(ipPart)
            val netBase = baseInt and (-1 shl hostBits)
            val results = mutableSetOf<String>()
            repeat((sampleCount * 2).coerceAtMost(maxHosts)) {
                if (results.size >= sampleCount) return@repeat
                val hostOffset = secureRandom.nextInt(maxHosts) + 1
                val ipInt = netBase or hostOffset
                val a = (ipInt ushr 24) and 0xFF
                val b = (ipInt ushr 16) and 0xFF
                val c = (ipInt ushr 8) and 0xFF
                val d = ipInt and 0xFF
                if (d in 1..254) results.add("$a.$b.$c.$d")
            }
            return results.toList()
        }

        val numSubnets24 = 1 shl (24 - prefixLen)
        val netMask = -1 shl (32 - prefixLen)
        val blockBase = baseInt and netMask
        val results = mutableSetOf<String>()
        repeat(sampleCount * 3) {
            if (results.size >= sampleCount) return@repeat
            val subnetIdx = secureRandom.nextInt(numSubnets24)
            val hostOctet = secureRandom.nextInt(252) + 2
            val ipInt = blockBase or (subnetIdx shl 8) or hostOctet
            val a = (ipInt ushr 24) and 0xFF
            val b = (ipInt ushr 16) and 0xFF
            val c = (ipInt ushr 8) and 0xFF
            val d = ipInt and 0xFF
            results.add("$a.$b.$c.$d")
        }
        return results.toList()
    }

    fun generateCandidates(cfg: CleanIpScanConfig): List<Pair<String, String>> {
        val outV4 = mutableListOf<Pair<String, String>>()
        val outV6 = mutableListOf<Pair<String, String>>()
        val customTokens = cfg.customCidrsOrIps.split(",", "\n", ";", " ")
            .map { it.trim().removeSurrounding("[", "]") }
            .filter { it.isNotEmpty() }
        val maxTotal = cfg.maxCandidates.coerceIn(20, 520)
        val cidrCount = customTokens.count { it.contains("/") }.coerceAtLeast(1)
        val perCustomCidr = (maxTotal / cidrCount).coerceIn(24, maxTotal)
        for (token in customTokens) {
            if (token.contains("/")) {
                sampleRandomIpsFromCidr(token, perCustomCidr).forEach { ip ->
                    if (ip.contains(":")) outV6.add(ip to "custom") else outV4.add(ip to "custom")
                }
            } else if (token.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))) {
                outV4.add(token to "custom")
            } else if (isValidIpv6Literal(token)) {
                outV6.add(token to "custom")
            }
        }

        val hasCustomCandidates = outV4.isNotEmpty() || outV6.isNotEmpty()
        val useV4 = !cfg.ipVersion.equals("IPv6", true)
        val useV6 = cfg.ipVersion.equals("IPv6", true) || cfg.ipVersion.equals("IPv4/IPv6", true)
        // If user entered Custom CIDRs/IPs and unchecked all CDN providers, scan ONLY the custom range!
        val activeProviders = if (hasCustomCandidates && cfg.providers.isEmpty()) emptySet()
        else cfg.providers.ifEmpty { setOf("cloudflare") }
        val perProviderBudget = if (activeProviders.isEmpty()) 0
        else (maxTotal / activeProviders.size).coerceIn(15, 520)

        if (useV4) {
            for (prov in activeProviders) {
                val pKey = prov.lowercase()
                val prioSubnets = PRIORITY_SUBNETS_24[pKey].orEmpty().shuffled(secureRandom)
                val prioSamples = (perProviderBudget / 2).coerceAtLeast(12)
                for (sub24 in prioSubnets) {
                    if (outV4.size >= maxTotal) break
                    outV4.add("$sub24.${secureRandom.nextInt(250) + 2}" to pKey)
                    if (maxTotal > 120) {
                        outV4.add("$sub24.${secureRandom.nextInt(250) + 2}" to pKey)
                    }
                }
                val cidrs = PROVIDER_CIDR_BLOCKS[pKey].orEmpty().shuffled(secureRandom)
                val perCidr = ((perProviderBudget - prioSamples).coerceAtLeast(12) / cidrs.size.coerceAtLeast(1)).coerceIn(3, 18)
                for (cidr in cidrs) {
                    for (ip in sampleRandomIpsFromCidr(cidr, perCidr)) {
                        outV4.add(ip to pKey)
                    }
                }
            }
        }

        if (useV6) {
            for (prov in activeProviders) {
                val pKey = prov.lowercase()
                val prefixes = PROVIDER_IPV6_PREFIXES_48[pKey] ?: PROVIDER_IPV6_PREFIXES_48["cloudflare"].orEmpty()
                val perPref = ((perProviderBudget / prefixes.size.coerceAtLeast(1)) + 2).coerceIn(3, 24)
                for (pref in prefixes.shuffled(secureRandom)) {
                    repeat(perPref) {
                        val hA = (secureRandom.nextInt(0xFFEE) + 1).toString(16)
                        val hB = (secureRandom.nextInt(0xFFEE) + 1).toString(16)
                        outV6.add("$pref::$hA:$hB" to pKey)
                    }
                }
            }
        }

        val distV4 = outV4.distinctBy { it.first }
        val distV6 = outV6.distinctBy { it.first }
        return when {
            useV4 && useV6 -> {
                val v6Quota = (maxTotal * (if (AetherBridge.hasGlobalIpv6Connectivity()) 0.5 else 0.3)).toInt().coerceIn(8, maxTotal - 8)
                val v4Quota = (maxTotal - v6Quota).coerceAtLeast(8)
                val c4 = distV4.take(v4Quota)
                val c6 = distV6.take(v6Quota)
                val interleaved = mutableListOf<Pair<String, String>>()
                val mx = maxOf(c4.size, c6.size)
                for (i in 0 until mx) {
                    if (i < c4.size) interleaved.add(c4[i])
                    if (i < c6.size) interleaved.add(c6[i])
                }
                interleaved.take(maxTotal)
            }
            useV6 -> distV6.take(maxTotal)
            else -> distV4.take(maxTotal)
        }
    }

    private val TLS_CDN_PORTS = setOf(443, 8443, 2053, 2083, 2087, 2096)
    private val PLAIN_HTTP_CDN_PORTS = setOf(80, 8080, 8880, 2052, 2082, 2086, 2095)

    private fun measureEdgeDownloadMbps(ip: String, port: Int, provider: String, v6Network: android.net.Network? = null, timeoutMs: Int = 2600): Double {
        val isCf = provider.equals("cloudflare", true) || provider.equals("custom", true)
        if (!isCf || port !in TLS_CDN_PORTS) return 0.0
        var rawSock: Socket? = null
        var sslSock: SSLSocket? = null
        return try {
            rawSock = Socket()
            rawSock.tcpNoDelay = true
            activeVpnService?.let { svc -> try { svc.protect(rawSock) } catch (_: Throwable) {} }
            if (ip.contains(":") && v6Network != null) {
                try { v6Network.bindSocket(rawSock) } catch (_: Throwable) {}
            }
            rawSock.connect(InetSocketAddress(InetAddress.getByName(ip), port), 1600)
            rawSock.soTimeout = timeoutMs
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSock = factory.createSocket(rawSock, "speed.cloudflare.com", port, true) as SSLSocket
            sslSock.sslParameters = sslSock.sslParameters.apply {
                endpointIdentificationAlgorithm = "HTTPS"
                applicationProtocols = arrayOf("http/1.1")
                try { serverNames = listOf(SNIHostName("speed.cloudflare.com")) } catch (_: Throwable) {}
            }
            sslSock.startHandshake()
            val req = "GET /__down?bytes=262144 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nUser-Agent: KeepConnect/3.0\r\nConnection: close\r\n\r\n"
            val tStart = System.nanoTime()
            sslSock.outputStream.write(req.toByteArray(Charsets.US_ASCII))
            sslSock.outputStream.flush()
            val buf = ByteArray(16384)
            var total = 0L
            val inp = sslSock.inputStream
            while (!cancelRequested.get()) {
                val r = inp.read(buf)
                if (r <= 0) break
                total += r
                if (System.nanoTime() - tStart > 2_500_000_000L) break
            }
            val elapsedMs = ((System.nanoTime() - tStart) / 1_000_000L).coerceAtLeast(30L)
            if (total > 8192L) (total * 8.0) / (elapsedMs * 1000.0) else 0.0
        } catch (_: Throwable) {
            0.0
        } finally {
            try { sslSock?.close() } catch (_: Throwable) {}
            try { rawSock?.close() } catch (_: Throwable) {}
        }
    }

    fun probeCleanIpMultiRound(
        ip: String,
        port: Int,
        provider: String,
        rounds: Int = 2,
        httping: Boolean = true,
        timeoutMs: Int = 1000,
        v6Network: android.net.Network? = null,
        onError: ((String) -> Unit)? = null
    ): CleanIpNode? {
        if (ip.startsWith("10.10.") || ip.startsWith("127.")) return null
        val isIpv6 = ip.contains(":")
        val effTimeout = if (isIpv6) (timeoutMs + 550).coerceAtMost(2600) else timeoutMs
        val sni = defaultSniForProvider(provider)
        val rtts = mutableListOf<Long>()
        var detectedColo = ""
        val totalRounds = rounds.coerceIn(1, 5)

        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory

        for (roundIdx in 0 until totalRounds) {
            if (cancelRequested.get()) break
            var rawSock: Socket? = null
            var sslSock: SSLSocket? = null
            try {
                val isVpnUp = com.example.vpnclient.service.TunnelVpnService.isVpnActive
                val targetAddr = InetSocketAddress(InetAddress.getByName(ip), port)
                fun openSock(useExplicitBind: Boolean): Socket {
                    val s = Socket()
                    s.tcpNoDelay = true
                    if (isVpnUp) activeVpnService?.let { svc -> try { svc.protect(s) } catch (_: Throwable) {} }
                    if (useExplicitBind && isIpv6 && v6Network != null) {
                        try { v6Network.bindSocket(s) } catch (_: Throwable) {}
                    }
                    s.connect(targetAddr, effTimeout)
                    s.soTimeout = effTimeout
                    return s
                }
                val startNs = System.nanoTime()
                rawSock = try {
                    openSock(useExplicitBind = isVpnUp && v6Network != null)
                } catch (e1: Throwable) {
                    if (isIpv6 && v6Network != null && !isVpnUp) {
                        try { openSock(useExplicitBind = true) } catch (_: Throwable) { throw e1 }
                    } else throw e1
                }

                val isTlsPort = port in TLS_CDN_PORTS
                val isPlainHttpPort = port in PLAIN_HTTP_CDN_PORTS
                if (roundIdx == 0 && httping && isPlainHttpPort) {
                    val path = if (provider.equals("cloudflare", true)) "/cdn-cgi/trace" else "/"
                    val req = "GET $path HTTP/1.1\r\nHost: $sni\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                    rawSock.outputStream.write(req.toByteArray(Charsets.US_ASCII))
                    rawSock.outputStream.flush()
                    val buf = ByteArray(768)
                    val r = rawSock.inputStream.read(buf)
                    if (r <= 0) return null
                    val respText = String(buf, 0, r, Charsets.US_ASCII)
                    val statusLine = respText.lineSequence().firstOrNull().orEmpty()
                    if (!statusLine.startsWith("HTTP/")) return null
                    if (provider.equals("cloudflare", true) &&
                        !respText.contains("colo=", true) && !respText.contains("cf-ray:", true) && !respText.contains("cloudflare", true)
                    ) {
                        return null
                    }
                    val coloMatch = Regex("colo=([A-Z]{3})").find(respText)
                        ?: Regex("cf-ray:\\s*[0-9a-fA-F]+-([A-Z]{3})", RegexOption.IGNORE_CASE).find(respText)
                        ?: Regex("cache-([a-z]{3})\\d+", RegexOption.IGNORE_CASE).find(respText)
                    if (coloMatch != null) detectedColo = coloMatch.groupValues[1].uppercase()
                } else if (roundIdx == 0 && isTlsPort) {
                    sslSock = factory.createSocket(rawSock, sni, port, true) as SSLSocket
                    val params = sslSock.sslParameters
                    params.endpointIdentificationAlgorithm = if (provider.equals("custom", true)) "" else "HTTPS"
                    params.applicationProtocols = arrayOf("http/1.1", "h2")
                    try { params.serverNames = listOf(SNIHostName(sni)) } catch (_: Throwable) {}
                    sslSock.sslParameters = params
                    sslSock.startHandshake()
                    if (sslSock.session.peerCertificates.isEmpty()) continue

                    if (httping) {
                        val path = if (provider.equals("cloudflare", true)) "/cdn-cgi/trace" else "/"
                        val req = "GET $path HTTP/1.1\r\nHost: $sni\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                        sslSock.outputStream.write(req.toByteArray(Charsets.US_ASCII))
                        sslSock.outputStream.flush()
                        val buf = ByteArray(768)
                        val r = sslSock.inputStream.read(buf)
                        if (r <= 0) continue
                        val respText = String(buf, 0, r, Charsets.US_ASCII)
                        val statusLine = respText.lineSequence().firstOrNull().orEmpty()
                        if (!statusLine.startsWith("HTTP/")) return null
                        if (provider.equals("cloudflare", true)) {
                            if (!respText.contains("colo=", true) && !respText.contains("cf-ray:", true) && !respText.contains("cloudflare", true)) {
                                return null
                            }
                        } else if (!provider.equals("custom", true) &&
                            !statusLine.contains("200") && !statusLine.contains("204") &&
                            !statusLine.contains("301") && !statusLine.contains("302") && !statusLine.contains("403")
                        ) {
                            return null
                        }
                        val coloMatch = Regex("colo=([A-Z]{3})").find(respText)
                            ?: Regex("cf-ray:\\s*[0-9a-fA-F]+-([A-Z]{3})", RegexOption.IGNORE_CASE).find(respText)
                            ?: Regex("cache-([a-z]{3})\\d+", RegexOption.IGNORE_CASE).find(respText)
                        if (coloMatch != null) {
                            detectedColo = coloMatch.groupValues[1].uppercase()
                        }
                    }
                }

                val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                rtts.add(elapsedMs)
            } catch (e: Throwable) {
                if (roundIdx == 0) {
                    onError?.invoke("${e.javaClass.simpleName}: ${e.message?.take(60) ?: ""}")
                    return null
                }
            } finally {
                try { sslSock?.close() } catch (_: Throwable) {}
                try { rawSock?.close() } catch (_: Throwable) {}
            }
        }

        if (rtts.isEmpty()) return null
        val avgRtt = rtts.sum() / rtts.size
        val jitter = if (rtts.size > 1) {
            rtts.zipWithNext { a, b -> abs(a - b) }.average().toLong()
        } else 0L
        val lossRate = (totalRounds - rtts.size).toFloat() / totalRounds.toFloat()

        return CleanIpNode(
            ip = ip,
            port = port,
            provider = provider.uppercase(),
            colo = detectedColo,
            sent = totalRounds,
            received = rtts.size,
            lossRate = lossRate,
            avgRttMs = avgRtt,
            jitterMs = jitter
        )
    }

    fun scanCleanIps(
        cfg: CleanIpScanConfig,
        onProgress: (tested: Int, total: Int, found: Int, status: String) -> Unit = { _, _, _, _ -> },
        onPartialNodes: (List<CleanIpNode>) -> Unit = {}
    ): CleanIpScanSummary {
        cancelRequested.set(false)
        val isFa = AppTheme.isFa
        val candidates = generateCandidates(cfg)
        if (candidates.isEmpty()) {
            return CleanIpScanSummary(
                nodes = emptyList(),
                fastestNode = null,
                summaryMessage = if (isFa) "ERR: No IP ranges to scan" else "ERR: No candidate IP ranges to scan"
            )
        }

        val coloFilterSet = cfg.targetColoFilter.split(",", " ", ";")
            .map { it.trim().uppercase() }
            .filter { it.length == 3 }
            .toSet()

        val hits = ConcurrentLinkedQueue<CleanIpNode>()
        val testedCount = AtomicInteger(0)
        val total = candidates.size
        val latch = CountDownLatch(total)
        val targetHitsCap = if (total >= 200) 40 else if (total >= 100) 28 else 18
        val pool = Executors.newFixedThreadPool(20)

        val v6Net = AetherBridge.findActiveIpv6Network(preferPhysical = true)
        val probeTimeoutMs = (cfg.maxLatencyMs.toInt() + 250).coerceIn(900, 3500)
        val firstErr = java.util.concurrent.atomic.AtomicReference<String>("")
        for ((ip, prov) in candidates) {
            pool.execute {
                try {
                    if (cancelRequested.get() || hits.size >= targetHitsCap) return@execute
                    val node = probeCleanIpMultiRound(
                        ip = ip,
                        port = cfg.port,
                        provider = prov,
                        rounds = cfg.pingRounds,
                        httping = cfg.httpingEnabled,
                        timeoutMs = probeTimeoutMs,
                        v6Network = if (ip.contains(":")) v6Net else null,
                        onError = { err -> firstErr.compareAndSet("", err) }
                    ) ?: return@execute

                    if (node.avgRttMs < cfg.minLatencyMs || node.avgRttMs > cfg.maxLatencyMs) return@execute
                    if (node.lossRate > cfg.maxLossRate) return@execute
                    if (coloFilterSet.isNotEmpty() && !coloFilterSet.contains(node.colo)) return@execute

                    hits.add(node)
                } finally {
                    val done = testedCount.incrementAndGet()
                    if (done % 3 == 0 || done == total) {
                        onProgress(done, total, hits.size, "Scanning $done/$total (${hits.size} clean)...")
                        if (hits.isNotEmpty()) {
                            val liveSnap = hits.toList()
                                .distinctBy { it.ip }
                                .sortedWith(compareBy<CleanIpNode> { it.lossRate }.thenBy { it.avgRttMs + (it.jitterMs / 2) })
                                .take(24)
                            onPartialNodes(liveSnap)
                        }
                    }
                    latch.countDown()
                }
            }
        }

        val maxWaitMs = (total.toLong() * cfg.pingRounds.coerceIn(1, 5) * 55L).coerceIn(8_000L, 38_000L)
        try { latch.await(maxWaitMs, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        try { pool.shutdownNow() } catch (_: Throwable) {}

        var sorted = hits.toList()
            .distinctBy { it.ip }
            .sortedWith(compareBy<CleanIpNode> { it.lossRate }.thenBy { it.avgRttMs + (it.jitterMs / 2) })
            .take(24)

        if (sorted.isEmpty()) {
            val errSample = firstErr.get()
            val v6Diag = if (cfg.ipVersion.equals("IPv6", true)) AetherBridge.describeIpv6State() else ""
            val detail = listOfNotNull(v6Diag.takeIf { it.isNotBlank() }, errSample.takeIf { it.isNotBlank() }?.take(64)).joinToString(" • ")
            AppLogger.log("CLEAN-IP SCAN FAILED [${cfg.ipVersion} | $detail]")
            val isNetUnreach = errSample.contains("ENETUNREACH", true) || errSample.contains("EHOSTUNREACH", true) || errSample.contains("Network is unreachable", true)
            val emptyMsg = when {
                cfg.ipVersion.equals("IPv6", true) && isNetUnreach && isFa -> "✗ خطای مسیر IPv6 در شبکه فعلی [$detail]"
                cfg.ipVersion.equals("IPv6", true) && isNetUnreach -> "✗ IPv6 unreachable on current network [$detail]"
                isFa -> "✗ \u0622\u06cc\u200c\u067e\u06cc \u062a\u0645\u06cc\u0632\u06cc \u067e\u0627\u0633\u062e \u0646\u062f\u0627\u062f" + if (detail.isNotBlank()) " [$detail]" else ""
                else -> "✗ No Clean IPs matched" + if (detail.isNotBlank()) " [$detail]" else ""
            }
            return CleanIpScanSummary(
                nodes = emptyList(),
                fastestNode = null,
                summaryMessage = emptyMsg
            )
        }

        if (cfg.verifyDownloadSpeed && !cancelRequested.get()) {
            onProgress(total, total, sorted.size, if (isFa) "\u062a\u0633\u062a \u0633\u0631\u0639\u062a \u062f\u0627\u0646\u0644\u0648\u062f \u0631\u0648\u06cc \u06f6 \u0622\u06cc\u200c\u067e\u06cc \u0628\u0631\u062a\u0631..." else "Benchmarking real DL Mbps on top 6 IPs...")
            val updated = mutableListOf<CleanIpNode>()
            for ((idx, n) in sorted.withIndex()) {
                if (idx < 6 && !cancelRequested.get()) {
                    val mbps = measureEdgeDownloadMbps(n.ip, n.port, n.provider, if (n.ip.contains(":")) v6Net else null)
                    updated.add(n.copy(downloadMbps = mbps))
                } else {
                    updated.add(n)
                }
            }
            sorted = updated.sortedWith(
                compareByDescending<CleanIpNode> { if (it.downloadMbps > 0.5) 1 else 0 }
                    .thenBy { it.lossRate }
                    .thenByDescending { it.downloadMbps }
                    .thenBy { it.avgRttMs }
            )
        }

        val testCfg = cfg.testOnConfig
        if (testCfg != null && !cancelRequested.get()) {
            onProgress(total, total, sorted.size, if (isFa) "\u062a\u0633\u062a \u0645\u0633\u062a\u0642\u06cc\u0645 \u0631\u0648\u06cc \u06a9\u0627\u0646\u0641\u06cc\u06af \u0641\u0639\u0627\u0644..." else "Verifying top IPs on selected config...")
            val verifiedOnConfig = mutableListOf<CleanIpNode>()
            for ((idx, candidate) in sorted.withIndex()) {
                if (idx < 6 && !cancelRequested.get()) {
                    val copyCfg = testCfg.copy(server = candidate.ip, port = cfg.port)
                    val rawUri = copyCfg.toRawConfig()
                    val cfgRtt = if (rawUri.isNotBlank()) {
                        CoreBridge.measurePing(rawUri, "https://www.gstatic.com/generate_204", 2200)
                    } else -1L
                    verifiedOnConfig.add(if (cfgRtt > 0L) candidate.copy(configRttMs = cfgRtt) else candidate)
                } else {
                    verifiedOnConfig.add(candidate)
                }
            }
            sorted = verifiedOnConfig.sortedWith(
                compareBy<CleanIpNode> { if (it.configRttMs > 0L) 0 else 1 }
                    .thenBy { if (it.configRttMs > 0L) it.configRttMs else it.avgRttMs }
            )
        }

        val best = sorted.first()
        val coloBadge = if (best.colo.isNotBlank()) " [${best.colo}]" else ""
        val bestLatency = if (best.configRttMs > 0L) best.configRttMs else best.avgRttMs
        val dlNote = if (best.downloadMbps > 0.1) " • ${String.format(java.util.Locale.US, "%.1f", best.downloadMbps)} Mbps" else ""
        AppLogger.log("CLEAN-IP SCANNER: Tested $total, found ${sorted.size}; #1=${best.ip}:${best.port}$coloBadge (${bestLatency}ms$dlNote)")

        val msg = if (isFa) {
            "✓ ${sorted.size} \u0622\u06cc\u200c\u067e\u06cc \u062a\u0645\u06cc\u0632 \u0627\u0632 $total \u062a\u0633\u062a • #1: ${best.ip}$coloBadge (${bestLatency}ms$dlNote)"
        } else {
            "✓ Found ${sorted.size} Clean IPs ($total tested) • #1: ${best.ip}$coloBadge (${bestLatency}ms$dlNote)"
        }
        return CleanIpScanSummary(nodes = sorted, fastestNode = best, summaryMessage = msg)
    }
}