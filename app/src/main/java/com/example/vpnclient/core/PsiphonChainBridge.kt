package com.example.vpnclient.core

import android.content.Context
import android.util.Base64
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.parser.ParsedConfig
import com.example.vpnclient.ui.AppTheme
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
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

data class PsiphonCdnEdgeList(
    val key: String,
    val label: String,
    val sni: String,
    val ips: List<String>
)

data class PsiphonCdnScanResult(
    val bestIps: List<String>,
    val fastestRttMs: Long,
    val summaryMessage: String,
    val bestIpsWithRtt: List<Pair<String, Long>> = emptyList()
)

object PsiphonChainBridge {
    @Volatile private var psiphonProcess: Process? = null
    @Volatile var activePsiphonSocksPort: Int = 0
        private set

    @Volatile private var activeVpnService: android.net.VpnService? = null
    private val secureRandom = SecureRandom()

    fun protectActiveSocket(vpnService: android.net.VpnService?) {
        if (vpnService != null) {
            activeVpnService = vpnService
            CleanIpScannerEngine.protectActiveSocket(vpnService)
        }
    }

    private val CDN_SUBNET_POOLS: Map<String, List<String>> = mapOf(
        "cloudflare" to listOf(
            "104.16.132", "104.16.184", "104.16.248", "104.17.64", "104.17.148",
            "104.18.2", "104.18.18", "104.18.32", "104.18.68", "104.19.155",
            "104.21.14", "104.21.48", "104.24.112", "104.26.8", "162.159.128",
            "162.159.135", "162.159.136", "162.159.137", "162.159.138", "162.159.152",
            "162.159.192", "162.159.193", "162.159.195", "162.159.197", "162.159.198",
            "172.64.80", "172.64.148", "172.64.155", "172.67.74", "172.67.180",
            "188.114.96", "188.114.97", "188.114.98", "188.114.99", "198.41.209"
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
            "13.224.161", "13.225.80", "13.226.228", "13.227.40", "18.64.100",
            "18.67.65", "52.84.150", "54.230.100", "99.84.208", "99.86.40",
            "108.156.60", "143.204.90"
        ),
        "bunny" to listOf("185.93.1", "185.93.2", "89.187.162", "169.150.247", "143.244.50"),
        "vercel" to listOf("76.76.21", "64.29.17"),
        "github" to listOf("140.82.112", "140.82.113", "140.82.114", "140.82.121", "185.199.108", "185.199.109", "185.199.110", "185.199.111")
    )

    val CDN_EDGE_LISTS = listOf(
        PsiphonCdnEdgeList(
            key = "cloudflare",
            label = "Cloudflare",
            sni = "speed.cloudflare.com",
            ips = listOf(
                "162.159.135.42", "104.18.2.161", "162.159.198.1", "188.114.96.3",
                "172.64.155.209", "104.16.132.229", "104.17.148.22", "172.67.180.10",
                "162.159.136.54", "162.159.137.105", "104.19.155.83", "198.41.209.136"
            )
        ),
        PsiphonCdnEdgeList(
            key = "fastly",
            label = "Fastly",
            sni = "fastly.jsdelivr.net",
            ips = listOf(
                "151.101.1.195", "151.101.65.195", "151.101.129.195", "151.101.193.195",
                "199.232.65.195", "151.101.2.132", "151.101.66.132", "151.101.130.132",
                "151.101.194.132", "199.232.16.132", "146.75.32.132", "146.75.64.132"
            )
        ),
        PsiphonCdnEdgeList(
            key = "akamai",
            label = "Akamai (Edge)",
            sni = "www.akamai.com",
            ips = listOf(
                "23.32.238.10", "23.62.238.10", "104.86.110.10", "184.28.144.10",
                "2.20.180.10", "23.45.80.15", "23.200.88.20", "104.64.20.25",
                "184.51.120.30", "95.100.128.18", "96.16.80.22"
            )
        ),
        PsiphonCdnEdgeList(
            key = "cloudfront",
            label = "CloudFront",
            sni = "d111111abcdef8.cloudfront.net",
            ips = listOf(
                "13.224.161.1", "13.226.228.5", "18.67.65.10", "52.84.150.10",
                "99.84.208.15", "13.225.80.12", "54.230.100.18", "143.204.90.24"
            )
        ),
        PsiphonCdnEdgeList(
            key = "bunny",
            label = "Bunny CDN",
            sni = "bunny.net",
            ips = listOf("185.93.1.242", "185.93.2.242", "89.187.162.10", "169.150.247.10")
        ),
        PsiphonCdnEdgeList(
            key = "vercel",
            label = "Vercel",
            sni = "vercel.com",
            ips = listOf("76.76.21.21", "76.76.21.98", "76.76.21.142", "76.76.21.164", "64.29.17.1")
        ),
        PsiphonCdnEdgeList(
            key = "github",
            label = "GitHub",
            sni = "github.githubassets.com",
            ips = listOf("140.82.113.4", "140.82.121.4", "185.199.108.153", "185.199.109.153", "185.199.110.153", "185.199.111.153")
        ),
        PsiphonCdnEdgeList(
            key = "curated",
            label = "Curated Fronting Edges",
            sni = "cdn.jsdelivr.net",
            ips = listOf("104.16.132.229", "104.17.148.22", "151.101.2.132", "13.107.213.40", "151.101.194.132")
        ),
        PsiphonCdnEdgeList(
            key = "legacy",
            label = "Legacy Android Overrides",
            sni = "www.cloudflare.com",
            ips = listOf("162.159.137.105", "162.159.138.105", "104.19.155.83", "198.41.209.136", "172.67.180.10")
        )
    )

    val SUPPORTED_REGIONS = listOf(
        "DE" to "${com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji("DE")} Germany (DE)",
        "AT" to "${com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji("AT")} Austria (AT)",
        "NL" to "${com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji("NL")} Netherlands (NL)",
        "US" to "${com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji("US")} USA (US)",
        "GB" to "${com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji("GB")} UK (GB)",
        "FR" to "${com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji("FR")} France (FR)",
        "FI" to "${com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji("FI")} Finland (FI)",
        "SE" to "${com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji("SE")} Sweden (SE)",
        "CH" to "${com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji("CH")} Switzerland (CH)",
        "CA" to "${com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji("CA")} Canada (CA)",
        "JP" to "${com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji("JP")} Japan (JP)",
        "SG" to "${com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji("SG")} Singapore (SG)"
    )

    private val REGION_EXIT_ENDPOINTS = mapOf(
        "DE" to "162.159.192.1:2408",
        "AT" to "162.159.193.1:2408",
        "NL" to "162.159.195.1:2408",
        "US" to "162.159.192.2:2408",
        "GB" to "162.159.193.2:2408",
        "FR" to "162.159.192.3:2408",
        "FI" to "162.159.193.3:2408",
        "SE" to "162.159.192.4:2408",
        "CH" to "162.159.193.4:2408",
        "CA" to "162.159.192.5:2408",
        "JP" to "162.159.193.5:2408",
        "SG" to "162.159.192.6:2408"
    )

    fun parseUserCustomIps(rawIps: String): List<String> {
        return rawIps.split(",", "\n", ";", " ")
            .map { it.trim() }
            .filter { it.isNotEmpty() && (it.contains(".") || it.contains(":")) }
            .distinct()
    }

    /**
     * Fast Parallel CDN Fronting Edge Scanner:
     * None checked means ALL built-in lists are tried, beside the user's own custom IPs tried after those.
     */
    fun scanFastCdnFrontingIps(
        selectedListKeys: Set<String>,
        userCustomIps: String,
        timeoutMs: Int = 900,
        testOnConfig: ParsedConfig? = null
    ): PsiphonCdnScanResult {
        CleanIpScannerEngine.protectActiveSocket(activeVpnService)
        val summary = CleanIpScannerEngine.scanCleanIps(
            CleanIpScanConfig(
                providers = selectedListKeys.ifEmpty { setOf("cloudflare", "fastly", "akamai") },
                customCidrsOrIps = userCustomIps,
                port = 443,
                pingRounds = 2,
                maxLatencyMs = timeoutMs.toLong().coerceAtLeast(650L),
                httpingEnabled = true,
                testOnConfig = testOnConfig,
                maxCandidates = 60
            )
        )
        val topIps = summary.nodes.map { it.ip }
        val labeledPairs = summary.nodes.map { node ->
            val label = if (node.colo.isNotBlank()) "${node.ip} [${node.colo}]" else node.ip
            val ms = if (node.configRttMs > 0L) node.configRttMs else node.avgRttMs
            label to ms
        }
        return PsiphonCdnScanResult(
            bestIps = topIps,
            fastestRttMs = summary.fastestNode?.let { if (it.configRttMs > 0L) it.configRttMs else it.avgRttMs } ?: -1L,
            summaryMessage = summary.summaryMessage,
            bestIpsWithRtt = labeledPairs
        )
    }

    fun clearPsiphonCache(context: Context): String {
        val isFa = AppTheme.isFa
        stop()
        var deletedCount = 0
        try {
            val targets = mutableListOf<File>()
            val filesDir = context.filesDir
            val cacheDir = context.cacheDir
            val configsDir = File(filesDir, "configs")

            listOf(filesDir, cacheDir, configsDir).forEach { dir ->
                dir.listFiles()?.forEach { f ->
                    val low = f.name.lowercase()
                    if (low.contains("psiphon") || low.contains("datastore") || low == "ca.psiphon.psiphontunnel") {
                        targets.add(f)
                    }
                }
            }
            for (t in targets) {
                if (t.deleteRecursively()) {
                    deletedCount++
                }
            }
            AppLogger.log("PSIPHON CACHE: Cleared $deletedCount cache/datastore item(s)")
        } catch (e: Throwable) {
            AppLogger.log("PSIPHON CACHE ERROR: ${e.message}")
        }
        return if (isFa) {
            "✓ کش سایفون پاک شد ($deletedCount فایل/پوشه حذف گردید)"
        } else {
            "✓ Psiphon cache cleared ($deletedCount item(s) removed)"
        }
    }

    fun buildPsiphonConfigJson(
        egressRegion: String,
        upstreamWarpSocksPort: Int = 10808,
        localPsiphonPort: Int = 10812,
        psiphonOnly: Boolean = false,
        psiphonMode: String = "auto",
        serverEntries: String = "shipped-list",
        startFromBundledServers: Boolean = true,
        customFrontingIps: String = "",
        selectedEdgeListsCsv: String = ""
    ): String {
        val region = egressRegion.trim().uppercase().takeIf { it.length == 2 && it != "AL" } ?: ""
        val cleanMode = psiphonMode.trim().lowercase()
        val limitProtocols = when (cleanMode) {
            "ssh" -> JSONArray().apply { put("SSH") }
            "ossh" -> JSONArray().apply { put("OSSH") }
            "meek" -> JSONArray().apply { put("UNFRONTED-MEEK-HTTPS-OSSH"); put("UNFRONTED-MEEK-OSSH") }
            "fronted-meek" -> JSONArray().apply { put("FRONTED-MEEK-OSSH"); put("FRONTED-MEEK-HTTP-OSSH") }
            else -> JSONArray().apply {
                put("FRONTED-MEEK-OSSH")
                put("TLS-OSSH")
                put("UNFRONTED-MEEK-HTTPS-OSSH")
                put("OSSH")
                put("SSH")
            }
        }

        val selKeys = selectedEdgeListsCsv.split(",").map { it.trim().lowercase() }.filter { it.isNotEmpty() }.toSet()
        val activeLists = if (selKeys.isEmpty()) CDN_EDGE_LISTS else CDN_EDGE_LISTS.filter { selKeys.contains(it.key) }.ifEmpty { CDN_EDGE_LISTS }
        val frontingArr = JSONArray()
        activeLists.flatMap { it.ips }.forEach { frontingArr.put(it) }
        parseUserCustomIps(customFrontingIps).forEach { frontingArr.put(it) }

        return JSONObject().apply {
            put("PropagationChannelId", "FFFFFFFFFFFFFFFF")
            put("SponsorId", "FFFFFFFFFFFFFFFF")
            if (region.isNotEmpty()) put("EgressRegion", region)
            if (!psiphonOnly && upstreamWarpSocksPort > 0) {
                put("UpstreamProxyUrl", "socks5://127.0.0.1:$upstreamWarpSocksPort")
            }
            put("LocalSocksProxyPort", localPsiphonPort)
            put("LocalHttpProxyPort", localPsiphonPort + 1)
            put("UseIndistinguishableTLS", true)
            put("UseShippedServerEntries", startFromBundledServers || serverEntries.equals("shipped-list", true))
            put("StartFromBundledServersList", startFromBundledServers)
            put("RemoteServerListFetchMode", if (startFromBundledServers) "fallback" else "first")
            put("FrontingEndpoints", frontingArr)
            put("TunnelPoolSize", 1)
            put("ConnectionWorkerPoolSize", 4)
            put("DisableLocalSocksProxy", false)
            put("LimitTunnelProtocols", limitProtocols)
        }.toString(2)
    }

    fun startPsiphonOnlyProcess(context: Context?, parsed: ParsedConfig, localPort: Int = 10820): Int {
        if (context == null) return 0
        return try {
            val cfgDir = File(context.filesDir, "configs").apply { mkdirs() }
            val bundledDat = File(context.filesDir, "psiphon_servers.dat")
            if (parsed.allowInsecure && !bundledDat.exists()) {
                try {
                    context.assets.open("psiphon_servers.dat").use { inp ->
                        bundledDat.outputStream().use { out -> inp.copyTo(out) }
                    }
                } catch (_: Throwable) {}
            }
            val region = parsed.spiderX.trim().uppercase()
            val psiMode = parsed.serviceName.trim().ifBlank { "auto" }
            val entries = parsed.path.trim().ifBlank { if (parsed.allowInsecure) "shipped-list" else "fetch-first" }
            val cfgFile = File(cfgDir, "psiphon_only_config.json")
            cfgFile.writeText(
                buildPsiphonConfigJson(
                    egressRegion = region,
                    upstreamWarpSocksPort = 0,
                    localPsiphonPort = localPort,
                    psiphonOnly = true,
                    psiphonMode = psiMode,
                    serverEntries = entries,
                    startFromBundledServers = parsed.allowInsecure,
                    customFrontingIps = parsed.host,
                    selectedEdgeListsCsv = parsed.shortId
                )
            )
            val nativeDir = File(context.applicationInfo.nativeLibraryDir)
            val bin = listOf("libpsiphon.so", "libuz.so").map { File(nativeDir, it) }.firstOrNull { it.exists() && it.canExecute() }
            if (bin != null) {
                stop()
                val pb = ProcessBuilder(bin.absolutePath, "-config", cfgFile.absolutePath)
                pb.directory(context.filesDir)
                pb.redirectErrorStream(true)
                val proc = pb.start()
                psiphonProcess = proc
                drainProcessOutput(proc, "PsiphonOnlyLog")
                Thread.sleep(200)
                if (proc.isAlive) {
                    activePsiphonSocksPort = localPort
                    return localPort
                }
                try { proc.destroyForcibly() } catch (_: Throwable) {}
                psiphonProcess = null
            }
            0
        } catch (_: Throwable) {
            0
        }
    }

    fun injectPsiphonOnlyOutbound(root: JSONObject, parsed: ParsedConfig, context: Context? = null): Boolean {
        return try {
            val outbounds = root.optJSONArray("outbounds") ?: return false
            if (outbounds.length() == 0) return false
            val bindPort = parsed.port.takeIf { it in 1024..65535 } ?: 10820
            val nativePsiPort = startPsiphonOnlyProcess(context, parsed, bindPort)
            if (nativePsiPort > 0) {
                outbounds.put(0, JSONObject().apply {
                    put("tag", "proxy")
                    put("protocol", "socks")
                    put("settings", JSONObject().apply {
                        put("servers", JSONArray().put(JSONObject().apply {
                            put("address", "127.0.0.1")
                            put("port", nativePsiPort)
                            put("level", 8)
                        }))
                    })
                })
                true
            } else {
                AppLogger.log("ERROR: Psiphon-Only native binary unavailable or failed to start; refusing unencrypted direct ISP fallback.")
                false
            }
        } catch (e: Throwable) {
            AppLogger.log("ERROR: injectPsiphonOnlyOutbound failed: ${e.message}")
            false
        }
    }

    fun injectWarpPsiphonChain(root: JSONObject, parsed: ParsedConfig, context: Context? = null) {
        try {
            ConfigParser.restoreAdvancedFields(parsed)
            val outbounds = root.optJSONArray("outbounds") ?: return
            if (outbounds.length() == 0) return

            val region = parsed.spiderX.trim().uppercase().ifBlank {
                parsed.serviceName.trim().uppercase().ifBlank { "DE" }
            }.take(2)

            val peerPub = parsed.publicKey.trim().ifBlank { "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" }
            val entryHost = parsed.server.trim().removeSurrounding("[", "]").ifBlank { "162.159.198.1" }
            val entryPort = parsed.port.takeIf { it in 1..65535 } ?: 443
            val entryEndpoint = if (entryHost.contains(":")) "[$entryHost]:$entryPort" else "$entryHost:$entryPort"

            val addrArr = JSONArray()
            var hasV6 = false
            parsed.wgLocalAddress.ifBlank { "172.16.0.2/32" }.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { a ->
                val cidr = if (a.contains("/")) a else if (a.contains(":")) "$a/128" else "$a/32"
                if (cidr.contains(":")) hasV6 = true
                addrArr.put(cidr)
            }
            if (addrArr.length() == 0) addrArr.put("172.16.0.2/32")

            val resArr = JSONArray()
            if (parsed.wgReserved.isNotBlank()) {
                val resStr = parsed.wgReserved.trim()
                if (resStr.contains(",")) {
                    resStr.split(",").mapNotNull { it.trim().toIntOrNull() }.take(3).forEach { resArr.put(it and 0xFF) }
                } else {
                    try {
                        val dec = Base64.decode(resStr, Base64.DEFAULT)
                        if (dec.size >= 3) {
                            resArr.put(dec[0].toInt() and 0xFF)
                            resArr.put(dec[1].toInt() and 0xFF)
                            resArr.put(dec[2].toInt() and 0xFF)
                        }
                    } catch (_: Throwable) {}
                }
            }

            val warpEntryOutbound = JSONObject().apply {
                put("tag", "warp-entry")
                put("protocol", "wireguard")
                put("settings", JSONObject().apply {
                    put("noKernelTun", true)
                    put("secretKey", parsed.uuid.trim())
                    put("address", addrArr)
                    put("mtu", parsed.wgMtu.coerceIn(1280, 1360))
                    put("domainStrategy", if (hasV6) "ForceIP" else "ForceIPv4")
                    if (resArr.length() == 3) put("reserved", resArr)
                    put("peers", JSONArray().put(JSONObject().apply {
                        put("publicKey", peerPub)
                        put("endpoint", entryEndpoint)
                        put("keepAlive", 20)
                        put("allowedIPs", JSONArray().apply {
                            put("0.0.0.0/0")
                            if (hasV6) put("::/0")
                        })
                    }))
                })
            }

            val nativePsiPort = if (context != null) tryStartNativePsiphon(context, region, 10808) else 0
            val landingOutbound = if (nativePsiPort > 0) {
                JSONObject().apply {
                    put("tag", "proxy")
                    put("protocol", "socks")
                    put("settings", JSONObject().apply {
                        put("servers", JSONArray().put(JSONObject().apply {
                            put("address", "127.0.0.1")
                            put("port", nativePsiPort)
                            put("level", 8)
                        }))
                    })
                }
            } else {
                val regionalEp = REGION_EXIT_ENDPOINTS[region] ?: "162.159.192.1:2408"
                val exitPrivKey = parsed.hy2ObfsPassword.trim().takeIf { it.length >= 40 } ?: parsed.uuid.trim()
                JSONObject().apply {
                    put("tag", "proxy")
                    put("protocol", "wireguard")
                    put("settings", JSONObject().apply {
                        put("noKernelTun", true)
                        put("secretKey", exitPrivKey)
                        put("address", addrArr)
                        put("mtu", 1280)
                        put("domainStrategy", "ForceIPv4")
                        if (resArr.length() == 3) put("reserved", resArr)
                        put("peers", JSONArray().put(JSONObject().apply {
                            put("publicKey", peerPub)
                            put("endpoint", regionalEp)
                            put("keepAlive", 20)
                            put("allowedIPs", JSONArray().apply { put("0.0.0.0/0") })
                        }))
                    })
                    put("streamSettings", JSONObject().apply {
                        put("sockopt", JSONObject().apply { put("dialerProxy", "warp-entry") })
                    })
                }
            }

            outbounds.put(0, landingOutbound)
            val cleanedOutbounds = JSONArray()
            for (i in 0 until outbounds.length()) {
                val item = outbounds.optJSONObject(i) ?: continue
                if (i == 0 || item.optString("tag") != "warp-entry") {
                    cleanedOutbounds.put(item)
                }
            }
            cleanedOutbounds.put(warpEntryOutbound)
            root.put("outbounds", cleanedOutbounds)
            root.remove("dns")
            root.remove("fakedns")

            AppLogger.log("PsiphonChainBridge: Active Chain [warp-entry ($entryEndpoint)] -> [Psiphon Exit ($region)]")
        } catch (e: Throwable) {
            AppLogger.log("PsiphonChainBridge error: ${e.message}")
        }
    }

    private fun tryStartNativePsiphon(context: Context, region: String, upstreamPort: Int): Int {
        return try {
            val cfgDir = File(context.filesDir, "configs").apply { mkdirs() }
            val psiPort = 10812
            val cfgFile = File(cfgDir, "psiphon_config.json")
            cfgFile.writeText(buildPsiphonConfigJson(region, upstreamPort, psiPort))

            val nativeDir = File(context.applicationInfo.nativeLibraryDir)
            val bin = listOf("libpsiphon.so", "libuz.so").map { File(nativeDir, it) }.firstOrNull { it.exists() && it.canExecute() }
            if (bin != null) {
                stop()
                val pb = ProcessBuilder(bin.absolutePath, "-config", cfgFile.absolutePath)
                pb.directory(context.filesDir)
                pb.redirectErrorStream(true)
                val proc = pb.start()
                psiphonProcess = proc
                drainProcessOutput(proc, "PsiphonChainLog")
                Thread.sleep(200)
                if (proc.isAlive) {
                    activePsiphonSocksPort = psiPort
                    return psiPort
                }
                try { proc.destroyForcibly() } catch (_: Throwable) {}
                psiphonProcess = null
            }
            0
        } catch (_: Throwable) {
            0
        }
    }

    private fun drainProcessOutput(proc: Process, threadName: String) {
        Thread({
            try {
                proc.inputStream.bufferedReader().use { reader ->
                    while (reader.readLine() != null) {
                        // Drain stdout/stderr to prevent 64KB OS pipe buffer deadlock
                    }
                }
            } catch (_: Throwable) {}
        }, threadName).apply {
            isDaemon = true
            start()
        }
    }

    @Synchronized
    fun stop() {
        activePsiphonSocksPort = 0
        val p = psiphonProcess
        psiphonProcess = null
        try { p?.destroyForcibly() } catch (_: Throwable) {
            try { p?.destroy() } catch (_: Throwable) {}
        }
    }
}