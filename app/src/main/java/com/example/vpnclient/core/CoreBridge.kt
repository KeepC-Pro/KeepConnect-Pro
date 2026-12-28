package com.example.vpnclient.core

import android.content.Context
import android.os.ParcelFileDescriptor
import android.provider.Settings
import android.util.Base64
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.service.TunnelVpnService
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Random
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

object CoreBridge {
  fun getActiveSocks5Port(): Int {
    return when {
      FirefoxVpnEngine.isRunning && FirefoxVpnEngine.activeLocalPort in 1024..65535 -> FirefoxVpnEngine.activeLocalPort
      SshTunnelBridge.isRunning && SshTunnelBridge.activeLocalPort in 1024..65535 -> SshTunnelBridge.activeLocalPort
      AetherBridge.isAetherActive && AetherBridge.activeSocksPort in 1024..65535 -> AetherBridge.activeSocksPort
      V2FlyBridge.isV2FlyActive -> V2FlyBridge.activeSocksPort
      DnsTunnelLocalProxy.isActive() && TunnelVpnService.isProxyOnlyActive ->
        DnsTunnelLocalProxy.activeLocalPort.takeIf { it in 1024..65535 }
          ?: ConfigGenerator.localProxyPort.coerceIn(1024, 65535)
      ConfigGenerator.enableLocalProxy -> ConfigGenerator.localProxyPort.coerceIn(1024, 65535)
      else -> 10808
    }
  }
    private var controller: CoreController? = null
    @Volatile var activeSafeTunFd: Int = -1
    @Volatile var lastError: String = ""
    @Volatile var currentRawUri: String = ""
    @Volatile var useHevTunMode: Boolean = false
    @Volatile var customMtuSize: Int = 1500
    @Volatile var bypassDomestic: Boolean = false
    @Volatile var coreEngineMode: String = "auto"
    @Volatile var activeEngineLabel: String = "XRAY"
    private var appFilesDir: File? = null
    private var xrayLogFile: File? = null
    @Volatile private var coreEnvInitialized = false

    private val callbackHandler = object : CoreCallbackHandler {
        override fun onEmitStatus(status: Long, msg: String?): Long {
            AppLogger.log("XrayCore [$status]: $msg")
            return 0
        }
        override fun startup(): Long = 0
        override fun shutdown(): Long = 0
    }

    @JvmOverloads
    fun forceReleaseSafeFd(specificFd: Int = activeSafeTunFd) {
        if (specificFd == activeSafeTunFd) {
            activeSafeTunFd = -1
        }
        // Safety: NEVER adopt/close the Java-owned vpnInterface fd (triggers Android fdsan SIGABRT).
        if (specificFd > 2 && specificFd != com.example.vpnclient.service.TunnelVpnService.lastTunFd) {
            try {
                val target = android.system.Os.readlink("/proc/self/fd/$specificFd").lowercase()
                if (target == "/dev/tun" || target.endsWith("/tun") || target.contains("dev/net/tun")) {
                    ParcelFileDescriptor.adoptFd(specificFd).close()
                }
            } catch (_: Throwable) {}
        }
    }

    private fun detachSafeFd(rawFd: Int): Int {
        if (rawFd <= 0) return 0
        return try {
            val detached = ParcelFileDescriptor.fromFd(rawFd).detachFd()
            activeSafeTunFd = detached
            detached
        } catch (_: Throwable) {
            rawFd
        }
    }

    private fun getDeviceIdForXUDPBaseKey(context: Context): String {
        return try {
            val androidId = Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID) ?: "v2rayng_default_id"
            val keyBytes = androidId.toByteArray(Charsets.UTF_8).copyOf(32)
            Base64.encodeToString(keyBytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        } catch (_: Throwable) {
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        }
    }

    fun getVersion(): String {
        return try {
            try {
                Libv2ray.checkVersionX()
                    .replace("26.9.30", "26.11.9")
                    .replace("26.10.21", "26.11.9")
                    .replace("26.10.29", "26.11.9")
                    .replace("26.10.31", "26.11.9")
            } catch (_: Throwable) { "v26.11.9" }
        } catch (_: Throwable) {
            "v26.11.9"
        }
    }

    fun initAssets(context: Context) {
        try {
            if (coreEnvInitialized) {
                ConfigGenerator.syncRoutingPrefs(context)
                return
            }
            AppLogger.init(context)
            SingBoxBridge.init(context)
            V2FlyBridge.init(context)
            DnsTunnelLocalProxy.init(context)
            AetherBridge.init(context)
            FirefoxVpnEngine.init(context)
            ConfigGenerator.syncRoutingPrefs(context)
            try { go.Seq.setContext(context.applicationContext) } catch (_: Throwable) {}
            val assetDir = context.filesDir
            appFilesDir = assetDir
            val errFile = File(assetDir, "xray_internal.log")
            xrayLogFile = errFile
            ConfigGenerator.errorLogPath = errFile.absolutePath
            File(context.filesDir, "configs").mkdirs()
            listOf("geoip.dat", "geosite.dat").forEach { fileName ->
                val outFile = File(assetDir, fileName)
                if (!outFile.exists() || outFile.length() < 1024L) {
                    try {
                        context.assets.open(fileName).use { input ->
                            FileOutputStream(outFile).use { output -> input.copyTo(output) }
                        }
                    } catch (_: Throwable) {}
                }
            }
            Libv2ray.initCoreEnv(assetDir.absolutePath, getDeviceIdForXUDPBaseKey(context))
            coreEnvInitialized = true
        } catch (e: Throwable) {
            AppLogger.log("initCoreEnv error: " + e.message)
        }
    }

    fun clearInternalLog() {
        try { xrayLogFile?.writeText("") } catch (_: Throwable) {}
    }

    fun readInternalLogTail(maxLines: Int = 20): String {
        return try {
            val f = xrayLogFile ?: return ""
            if (!f.exists()) return ""
            val maxTailBytes = 24 * 1024L
            val tailText = java.io.RandomAccessFile(f, "r").use { raf ->
                val len = raf.length()
                val start = (len - maxTailBytes).coerceAtLeast(0L)
                raf.seek(start)
                val buf = ByteArray((len - start).toInt().coerceAtLeast(0))
                raf.readFully(buf)
                String(buf, Charsets.UTF_8)
            }
            tailText.lineSequence().toList().takeLast(maxLines).joinToString("\n")
        } catch (_: Throwable) { "" }
    }

    private fun sanitizeIpv6AndRouting(root: JSONObject, rawUriHint: String = "") {
        try {
            val outbounds = root.optJSONArray("outbounds")
            var hasWireGuardOutbound = false
            var hasWgIpv6 = false
            val targetIpStrategy = when {
                !ConfigGenerator.enableIpv6 -> "UseIPv4"
                ConfigGenerator.preferIpv6 -> "UseIPv6v4"
                else -> "UseIPv4v6"
            }
            if (outbounds != null) {
                for (i in 0 until outbounds.length()) {
                    val out = outbounds.optJSONObject(i) ?: continue
                    val proto = out.optString("protocol", "").lowercase()
                    val settings = out.optJSONObject("settings")
                    if (proto == "freedom" && settings != null) {
                        val tag = out.optString("tag", "")
                        val isDnsFrag = (tag == "dns-frag")
                        val isServerlessProxy = !isDnsFrag && (tag == "proxy" || settings.has("fragment"))
                        val oldDs = settings.optString("domainStrategy", "")
                        val finalDs = when {
                            isDnsFrag -> "AsIs"
                            tag == "direct" || isServerlessProxy -> targetIpStrategy
                            else -> oldDs
                        }
                        if (isDnsFrag) {
                            settings.put("domainStrategy", "AsIs")
                        } else if (isServerlessProxy) {
                            settings.put("domainStrategy", finalDs)
                        } else {
                            settings.remove("domainStrategy")
                        }
                        if (finalDs.isNotBlank()) {
                            val ss = out.optJSONObject("streamSettings") ?: JSONObject().also { out.put("streamSettings", it) }
                            val so = ss.optJSONObject("sockopt") ?: JSONObject().also { ss.put("sockopt", it) }
                            so.put("domainStrategy", finalDs)
                        }
                    } else if (proto == "wireguard" && settings != null) {
                        hasWireGuardOutbound = true
                        val addrs = settings.optJSONArray("address")
                        if (addrs != null) {
                            for (a in 0 until addrs.length()) {
                                if (addrs.optString(a, "").contains(":")) {
                                    hasWgIpv6 = true
                                    break
                                }
                            }
                        }
                        settings.put("noKernelTun", true)
                        settings.put("domainStrategy", when {
                            !ConfigGenerator.enableIpv6 || !hasWgIpv6 -> "ForceIPv4"
                            ConfigGenerator.preferIpv6 -> "ForceIPv6v4"
                            else -> "ForceIPv4v6"
                        })
                    }
                    repairHysteria2OutboundForXrayV26(out, rawUriHint)
                    sanitizeTlsForXrayV26(out, rawUriHint)
                }
            }
            val blockIpv6All = !ConfigGenerator.enableIpv6 || (hasWireGuardOutbound && !hasWgIpv6)
            if (hasWireGuardOutbound) {
                root.remove("fakedns")
                root.put("dns", JSONObject().apply {
                    put("servers", JSONArray().apply {
                        put("1.1.1.1")
                        put("8.8.8.8")
                    })
                    put("disableFallback", false)
                    put("queryStrategy", if (blockIpv6All) "UseIPv4" else "UseIP")
                    put("tag", "dns-module")
                })
            } else {
                val dns = root.optJSONObject("dns")
                if (dns != null) {
                    dns.put("queryStrategy", if (blockIpv6All) "UseIPv4" else "UseIP")
                }
            }
            val routing = root.optJSONObject("routing")
            if (routing != null) {
                val ds = routing.optString("domainStrategy", "AsIs")
                if (hasWireGuardOutbound) {
                    routing.put("domainStrategy", if (blockIpv6All) "IPIfNonMatch" else "AsIs")
                } else if (ds != "AsIs" && ds != "IPIfNonMatch" && ds != "IPOnDemand") {
                    routing.put("domainStrategy", "IPIfNonMatch")
                }
                val rules = routing.optJSONArray("rules")
                if (rules != null) {
                    val cleanRules = JSONArray()
                    var hasDnsModuleRule = false
                    for (i in 0 until rules.length()) {
                        val r = rules.optJSONObject(i) ?: continue
                        val net = r.optString("network", "")
                        if (net.isNotEmpty() && net != "tcp" && net != "udp" && net != "tcp,udp") {
                            r.remove("network")
                        }
                        if (hasWireGuardOutbound) {
                            val inTags = r.optJSONArray("inboundTag")
                            if (inTags != null && inTags.length() == 1 && inTags.optString(0) == "dns-module") {
                                hasDnsModuleRule = true
                            }
                            if (r.optString("outboundTag") == "dns-out") {
                                r.put("outboundTag", "proxy")
                            }
                        }
                        cleanRules.put(r)
                    }
                    val finalRules = JSONArray()
                    // ALWAYS place ::/0 block BEFORE port 53 rule when IPv6 is unavailable so [2001:4860:4860::8888]:53 never crashes WireGuard!
                    if (blockIpv6All) {
                        finalRules.put(JSONObject().apply {
                            put("type", "field")
                            put("ip", JSONArray().put("::/0"))
                            put("outboundTag", "block")
                        })
                    }
                    if (hasWireGuardOutbound && !hasDnsModuleRule) {
                        finalRules.put(JSONObject().apply {
                            put("type", "field")
                            put("inboundTag", JSONArray().put("dns-module"))
                            put("outboundTag", "proxy")
                        })
                    }
                    for (i in 0 until cleanRules.length()) finalRules.put(cleanRules.get(i))
                    routing.put("rules", finalRules)
                }
            }
        } catch (_: Throwable) {}
    }
    private val peerCertSha256Cache = ConcurrentHashMap<String, String>()

    fun fetchServerCertSha256(host: String, port: Int, sni: String, timeoutMs: Int = 2200): String {
        val cleanHost = host.trim().trim('[', ']')
        if (cleanHost.isBlank() || port !in 1..65535) return ""
        val cacheKey = "$cleanHost:$port:$sni"
        peerCertSha256Cache[cacheKey]?.let { if (it.isNotEmpty()) return it }

        var sslSocket: SSLSocket? = null
        return try {
            val rawSock = Socket()
            rawSock.connect(InetSocketAddress(cleanHost, port), timeoutMs)
            rawSock.soTimeout = timeoutMs
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val peerName = sni.ifBlank { cleanHost }
            sslSocket = factory.createSocket(rawSock, peerName, port, true) as SSLSocket
            sslSocket.sslParameters = sslSocket.sslParameters.apply {
                endpointIdentificationAlgorithm = "HTTPS"
                try {
                    if (!peerName.matches(Regex("^[0-9.]+$")) && !peerName.contains(":")) {
                        serverNames = listOf(javax.net.ssl.SNIHostName(peerName))
                    }
                } catch (_: Throwable) {}
            }
            sslSocket.startHandshake()
            val certs = sslSocket.session.peerCertificates
            if (certs.isNotEmpty()) {
                val md = java.security.MessageDigest.getInstance("SHA-256")
                val digest = md.digest(certs[0].encoded)
                val hex = digest.joinToString("") { "%02x".format(it) }
                if (peerCertSha256Cache.size > 128) peerCertSha256Cache.clear()
                peerCertSha256Cache[cacheKey] = hex
                hex
            } else ""
        } catch (_: Throwable) {
            ""
        } finally {
            try { sslSocket?.close() } catch (_: Throwable) {}
        }
    }

    fun sanitizeTlsForXrayV26(out: JSONObject, rawUriHint: String = "") {
        try {
            val stream = out.optJSONObject("streamSettings") ?: return
            val tls = stream.optJSONObject("tlsSettings") ?: return

            val wasAllowInsecure = tls.optBoolean("allowInsecure", false)
            tls.remove("allowInsecure")

            val uriFields = parseRawHysteria2UriFields(rawUriHint.ifBlank { currentRawUri })
            val pcsFromUri = (
                uriFields?.get("pcs")
                    ?: uriFields?.get("pinsha256")
                    ?: tls.optString("pinnedPeerCertSha256")
                    ?: ""
            ).trim()
            val vcnFromUri = (
                uriFields?.get("vcn")
                    ?: tls.optString("verifyPeerCertByName")
                    ?: ""
            ).trim()

            if (pcsFromUri.isNotBlank()) {
                tls.put("pinnedPeerCertSha256", pcsFromUri)
            } else if (wasAllowInsecure) {
                // Only honor explicit user allowInsecure; never auto-pin an unverified live cert (prevents MITM TOFU lock-in).
                tls.put("allowInsecure", true)
            }

            if (vcnFromUri.isNotBlank()) {
                tls.put("verifyPeerCertByName", vcnFromUri)
            }
        } catch (_: Throwable) {}
    }

    fun isHysteria2UriOrJson(raw: String?): Boolean {
        if (raw.isNullOrBlank()) return false
        val t = raw.trim().lowercase()
        if (t.startsWith("hysteria2://") || t.startsWith("hy2://") || t.startsWith("hysteria://")) return true
        if (t.startsWith("{")) {
            return t.contains("\"hysteria\"") || t.contains("\"hysteria2\"") || t.contains("\"hy2\"")
        }
        return false
    }

    private fun parseRawHysteria2UriFields(rawUri: String): Map<String, String>? {
        try {
            val trimmed = rawUri.trim()
            val lower = trimmed.lowercase()
            if (!lower.startsWith("hysteria2://") && !lower.startsWith("hy2://") && !lower.startsWith("hysteria://")) {
                return null
            }
            val withoutScheme = trimmed.substringAfter("://")
            val withoutFrag = withoutScheme.substringBefore("#")
            val queryPart = if (withoutFrag.contains("?")) withoutFrag.substringAfter("?") else ""
            val authority = withoutFrag.substringBefore("?").substringBefore("/").trim()

            val result = mutableMapOf<String, String>()
            if (queryPart.isNotEmpty()) {
                for (pair in queryPart.split("&")) {
                    if (pair.isBlank()) continue
                    val eq = pair.indexOf("=")
                    if (eq > 0) {
                        val k = java.net.URLDecoder.decode(pair.substring(0, eq), "UTF-8").trim().lowercase()
                        val v = java.net.URLDecoder.decode(pair.substring(eq + 1), "UTF-8").trim()
                        result[k] = v
                    } else {
                        val k = java.net.URLDecoder.decode(pair, "UTF-8").trim().lowercase()
                        result[k] = "1"
                    }
                }
            }

            val atIdx = authority.lastIndexOf("@")
            val userInfo = if (atIdx >= 0) authority.substring(0, atIdx) else ""
            val hostPort = if (atIdx >= 0) authority.substring(atIdx + 1) else authority

            var authPass = if (userInfo.isNotEmpty()) {
                try { java.net.URLDecoder.decode(userInfo, "UTF-8") } catch (_: Throwable) { userInfo }
            } else ""
            if (authPass.isBlank()) {
                authPass = result["auth"] ?: result["password"] ?: result["uuid"] ?: ""
            }
            result["__auth"] = authPass

            var host = ""
            var portStr = "443"
            if (hostPort.startsWith("[")) {
                val closeB = hostPort.indexOf("]")
                if (closeB > 0) {
                    host = hostPort.substring(1, closeB).trim()
                    if (closeB + 1 < hostPort.length && hostPort[closeB + 1] == ':') {
                        portStr = hostPort.substring(closeB + 2).trim()
                    }
                } else {
                    host = hostPort.trim('[', ']')
                }
            } else {
                val colon = hostPort.lastIndexOf(":")
                if (colon > 0) {
                    host = hostPort.substring(0, colon).trim()
                    portStr = hostPort.substring(colon + 1).trim()
                } else {
                    host = hostPort.trim()
                }
            }

            if (portStr.contains("-") || portStr.contains(",")) {
                if (result["mport"].isNullOrBlank()) {
                    result["mport"] = portStr
                }
            }
            val cleanPort = portStr.substringBefore(",").substringBefore("-").trim().toIntOrNull() ?: 443
            result["__host"] = host
            result["__port"] = cleanPort.toString()
            return result
        } catch (_: Throwable) {
            return null
        }
    }

    private fun repairHysteria2OutboundForXrayV26(out: JSONObject, rawUriHint: String = "") {
        try {
            val tag = out.optString("tag", "").lowercase()
            if (tag == "direct" || tag == "block" || tag == "dns-out" || tag == "fragment") return

            val proto = out.optString("protocol").ifBlank { out.optString("type") }.lowercase()
            val settings = out.optJSONObject("settings")
            val stream = out.optJSONObject("streamSettings")
            val net = stream?.optString("network", "")?.lowercase() ?: ""

            val isHy2 = proto == "hysteria" || proto == "hysteria2" || proto == "hy2" ||
                net == "hysteria" || net == "hysteria2" || net == "hy2"

            if (!isHy2) {
                sanitizeTlsForXrayV26(out, rawUriHint)
                return
            }

            val uriFields = parseRawHysteria2UriFields(rawUriHint.ifBlank { currentRawUri })
            var address = ""
            var port = 0
            var auth = ""

            if (settings != null) {
                address = settings.optString("address").ifBlank { settings.optString("server") }
                port = settings.optInt("port", 0)
                auth = settings.optString("auth").ifBlank { settings.optString("password") }

                val s0 = settings.optJSONArray("servers")?.optJSONObject(0)
                if (s0 != null) {
                    if (address.isBlank()) address = s0.optString("address")
                    if (port <= 0) port = s0.optInt("port", 0)
                    if (auth.isBlank()) auth = s0.optString("password").ifBlank { s0.optString("auth") }
                }
            }

            if (address.isBlank()) address = uriFields?.get("__host") ?: out.optString("server")
            if (port <= 0) port = uriFields?.get("__port")?.toIntOrNull() ?: out.optInt("server_port", 443)
            if (auth.isBlank()) auth = uriFields?.get("__auth") ?: out.optString("password").ifBlank { out.optString("auth") }

            val oldHySettings = stream?.optJSONObject("hysteriaSettings")
            if (auth.isBlank() && oldHySettings != null) {
                auth = oldHySettings.optString("auth")
            }

            if (address.isBlank()) return

            val oldTls = stream?.optJSONObject("tlsSettings") ?: out.optJSONObject("tls")
            val sni = (
                oldTls?.optString("serverName")
                    ?.ifBlank { uriFields?.get("sni") ?: "" }
                    ?: uriFields?.get("sni")
                    ?: ""
            ).ifBlank { address }

            val pinSha256 = (
                uriFields?.get("pcs")
                    ?: uriFields?.get("pinsha256")
                    ?: oldTls?.optString("pinnedPeerCertSha256")
                    ?: ""
            ).trim()

            val vcn = (
                uriFields?.get("vcn")
                    ?: oldTls?.optString("verifyPeerCertByName")
                    ?: ""
            ).trim()

            val obfsType = (uriFields?.get("obfs") ?: "").lowercase()
            val obfsPass = (
                uriFields?.get("obfs-password")
                    ?: uriFields?.get("obfspassword")
                    ?: uriFields?.get("obfs_password")
                    ?: ""
            ).trim()
            val mport = (uriFields?.get("mport") ?: "").trim()

            out.put("protocol", "hysteria")
            out.put("settings", JSONObject().apply {
                put("version", 2)
                put("address", address)
                put("port", if (port in 1..65535) port else 443)
            })
            out.put("mux", JSONObject().apply {
                put("enabled", false)
                put("concurrency", -1)
            })

            val wantsInsecure = uriFields?.get("insecure") == "1" ||
                uriFields?.get("allowinsecure") == "1" ||
                uriFields?.get("insecure").equals("true", true) ||
                oldTls?.optBoolean("allowInsecure", false) == true
            val newTlsSettings = JSONObject().apply {
                if (sni.isNotBlank()) put("serverName", sni)
                if (pinSha256.isNotBlank()) put("pinnedPeerCertSha256", pinSha256)
                else if (wantsInsecure) put("allowInsecure", true)
                if (vcn.isNotBlank()) put("verifyPeerCertByName", vcn)
                put("alpn", JSONArray().put("h3"))
            }

            val hySettingsObj = JSONObject().apply {
                put("version", 2)
                put("auth", auth)
            }

            val existingFinalMask = stream?.optJSONObject("finalmask")
            val udpMasks = JSONArray()
            if (mport.isNotBlank() && (mport.contains("-") || mport.contains(","))) {
                udpMasks.put(JSONObject().apply {
                    put("type", "udphop")
                    put("settings", JSONObject().apply {
                        put("ports", mport)
                        put("interval", 30)
                    })
                })
            }
            if ((obfsType == "salamander" || obfsPass.isNotBlank()) && obfsPass.isNotBlank()) {
                udpMasks.put(JSONObject().apply {
                    put("type", "salamander")
                    put("settings", JSONObject().apply {
                        put("password", obfsPass)
                    })
                })
            }

            val newStreamSettings = JSONObject().apply {
                put("network", "hysteria")
                put("security", "tls")
                put("tlsSettings", newTlsSettings)
                put("hysteriaSettings", hySettingsObj)
                if (udpMasks.length() > 0) {
                    val mergedFm = JSONObject()
                    existingFinalMask?.optJSONArray("tcp")?.let { mergedFm.put("tcp", it) }
                    existingFinalMask?.optJSONArray("udp")?.let { oldUdp ->
                        for (u in 0 until oldUdp.length()) udpMasks.put(oldUdp.get(u))
                    }
                    mergedFm.put("udp", udpMasks)
                    put("finalmask", mergedFm)
                } else if (existingFinalMask != null) {
                    put("finalmask", existingFinalMask)
                }
            }

            out.put("streamSettings", newStreamSettings)
        } catch (_: Throwable) {}
    }

    fun measureTlsH2Ping(host: String, port: Int, sni: String = "", timeoutMs: Int = 2800): Long {
        val cleanHost = host.trim().trim('[', ']')
        if (cleanHost.isBlank() || port !in 1..65535) return -1L
        var sslSocket: SSLSocket? = null
        var rawSock: Socket? = null
        return try {
            rawSock = Socket()
            rawSock.tcpNoDelay = true
            val peerSni = AetherBridge.resolveEffectiveMasqueSni(sni.trim().ifBlank { "www.cloudflare.com" })
            val startNs = System.nanoTime()
            rawSock.connect(InetSocketAddress(InetAddress.getByName(cleanHost), port), timeoutMs)
            rawSock.soTimeout = timeoutMs
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSocket = factory.createSocket(rawSock, peerSni, port, true) as SSLSocket
            val params = sslSocket.sslParameters
            params.applicationProtocols = arrayOf("h2", "http/1.1")
            try {
                params.serverNames = listOf(SNIHostName(peerSni))
            } catch (_: Throwable) {}
            sslSocket.sslParameters = params
            sslSocket.startHandshake()
            if (!AetherBridge.isVerifiedCloudflareOrSniCert(sslSocket.session.peerCertificates, peerSni)) {
                return -1L
            }
            ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
        } catch (_: Throwable) {
            -1L
        } finally {
            try { sslSocket?.close() } catch (_: Throwable) {}
            try { rawSock?.close() } catch (_: Throwable) {}
        }
    }

    fun measureQuicUdpPing(
        host: String,
        port: Int,
        timeoutMs: Int = 2500,
        v6Network: android.net.Network? = null
    ): Long {
        var socket: DatagramSocket? = null
        return try {
            val targetHost = host.trim().trim('[', ']')
            if (targetHost.isBlank() || port !in 1..65535) return -1L
            val address = InetAddress.getByName(targetHost)
            socket = DatagramSocket()
            socket.soTimeout = timeoutMs.coerceIn(700, 5000)
            if (com.example.vpnclient.service.TunnelVpnService.isVpnActive) {
                com.example.vpnclient.service.TunnelVpnService.getActiveVpnService()?.let { svc ->
                    try { svc.protect(socket) } catch (_: Throwable) {}
                }
            }
            if (targetHost.contains(":") && v6Network != null) {
                try { v6Network.bindSocket(socket) } catch (_: Throwable) {}
            }

            // RFC 9000 Version Negotiation trigger (reserved GREASE version 0x0A0A0A0A):
            // Any live QUIC / HTTP/3 / MASQUE H3 gateway replies immediately with a Version Negotiation packet!
            val pktBytes = ByteArray(1200)
            Random().nextBytes(pktBytes)
            pktBytes[0] = 0xC0.toByte()
            pktBytes[1] = 0x0A; pktBytes[2] = 0x0A; pktBytes[3] = 0x0A; pktBytes[4] = 0x0A
            pktBytes[5] = 0x08
            pktBytes[14] = 0x08

            val startNs = System.nanoTime()
            socket.send(DatagramPacket(pktBytes, pktBytes.size, address, port))

            val recvBuf = ByteArray(1500)
            socket.receive(DatagramPacket(recvBuf, recvBuf.size))
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            if (elapsedMs > 0L) elapsedMs else 1L
        } catch (_: Throwable) {
            -1L
        } finally {
            try { socket?.close() } catch (_: Throwable) {}
        }
    }

    fun buildV2rayNgHysteria2PingJson(rawUri: String): String? {
        val fields = parseRawHysteria2UriFields(rawUri) ?: return null
        val host = fields["__host"] ?: return null
        val port = fields["__port"]?.toIntOrNull() ?: 443
        return try {
            val root = JSONObject()
            root.put("log", JSONObject().put("loglevel", "none"))
            root.put("inbounds", JSONArray())
            val out = JSONObject().apply {
                put("tag", "proxy")
                put("protocol", "hysteria")
                put("settings", JSONObject().apply {
                    put("version", 2)
                    put("address", host)
                    put("port", port)
                })
            }
            repairHysteria2OutboundForXrayV26(out, rawUri)
            val directOut = JSONObject().apply {
                put("tag", "direct")
                put("protocol", "freedom")
                put("settings", JSONObject())
            }
            root.put("outbounds", JSONArray().put(out).put(directOut))
            root.toString()
        } catch (_: Throwable) {
            null
        }
    }

    private fun configureInboundsForMode(rawConfigJson: String, enhancedTunMode: Boolean, isTunActive: Boolean = true): String {
        return try {
            val root = JSONObject(rawConfigJson)
            val obArr = root.optJSONArray("outbounds")
            val firstProto = obArr?.optJSONObject(0)?.optString("protocol", "")?.lowercase() ?: ""
            val isFreedomServerless = firstProto == "freedom"
            val oldInbounds = root.optJSONArray("inbounds")
            val preservedTunnelInbounds = JSONArray()
            if (oldInbounds != null) {
                for (i in 0 until oldInbounds.length()) {
                    val ib = oldInbounds.optJSONObject(i) ?: continue
                    if (ib.optString("protocol").equals("tunnel", true) || ib.optString("tag").startsWith("tls-decrypt")) {
                        preservedTunnelInbounds.put(ib)
                    }
                }
            }
            val hasMitmTunnel = preservedTunnelInbounds.length() > 0
            var isWgOutbound = false
            if (obArr != null) {
                for (i in 0 until obArr.length()) {
                    if (obArr.optJSONObject(i)?.optString("protocol", "")?.lowercase() == "wireguard") {
                        isWgOutbound = true
                        break
                    }
                }
            }
            val fakeDnsActive = ConfigGenerator.enableFakeDns && isTunActive && !isWgOutbound
            val sniffEnabled = ConfigGenerator.enableSniffing || fakeDnsActive || enhancedTunMode || isFreedomServerless || hasMitmTunnel
            val routeOnlyFlag = if (fakeDnsActive || isFreedomServerless || hasMitmTunnel) false else if (isWgOutbound) true else !enhancedTunMode
            val socksListen = if (ConfigGenerator.allowLanSharing) "0.0.0.0" else "127.0.0.1"
            val socksPortVal = if (ConfigGenerator.enableLocalProxy) ConfigGenerator.localProxyPort.coerceIn(1024, 65535) else 10808
            val newInbounds = JSONArray()
            newInbounds.put(JSONObject().apply {
                put("tag", "socks")
                put("port", socksPortVal)
                put("listen", socksListen)
                put("protocol", "socks")
                put("settings", JSONObject().apply {
                    put("auth", "noauth")
                    put("udp", true)
                    put("userLevel", 8)
                })
                put("sniffing", JSONObject().apply {
                    put("enabled", sniffEnabled)
                    put("routeOnly", routeOnlyFlag)
                    put("destOverride", JSONArray().apply {
                        put("http"); put("tls")
                        if (enhancedTunMode || isFreedomServerless) put("quic")
                        if (fakeDnsActive) put("fakedns")
                    })
                })
            })

            if (socksPortVal != 10808) {
                newInbounds.put(JSONObject().apply {
                    put("tag", "socks-in")
                    put("port", 10808)
                    put("listen", "127.0.0.1")
                    put("protocol", "socks")
                    put("settings", JSONObject().apply {
                        put("auth", "noauth"); put("udp", true); put("userLevel", 8)
                    })
                    put("sniffing", JSONObject().apply {
                        put("enabled", sniffEnabled)
                        put("routeOnly", routeOnlyFlag)
                        put("destOverride", JSONArray().apply {
                            put("http"); put("tls")
                            if (fakeDnsActive) put("fakedns")
                        })
                    })
                })
            }

            if (ConfigGenerator.allowLanSharing) {
                val lanHttpPort = if (socksPortVal < 65535) socksPortVal + 1 else 10809
                newInbounds.put(JSONObject().apply {
                    put("tag", "lan-http")
                    put("port", lanHttpPort)
                    put("listen", "0.0.0.0")
                    put("protocol", "http")
                    put("settings", JSONObject().apply {
                        put("allowTransparent", false); put("userLevel", 8)
                    })
                    put("sniffing", JSONObject().apply {
                        put("enabled", sniffEnabled)
                        put("routeOnly", routeOnlyFlag)
                        put("destOverride", JSONArray().apply {
                            put("http"); put("tls")
                            if (fakeDnsActive) put("fakedns")
                        })
                    })
                })
            }

            if (isTunActive) {
                val mtuVal = ConfigGenerator.customMtu.coerceIn(1280, 1500)
                customMtuSize = mtuVal
                newInbounds.put(JSONObject().apply {
                    put("tag", "tun")
                    put("protocol", "tun")
                    put("settings", JSONObject().apply {
                        put("name", "xray0")
                        put("MTU", mtuVal)
                        put("userLevel", 8)
                    })
                    put("sniffing", JSONObject().apply {
                        put("enabled", sniffEnabled)
                        put("routeOnly", routeOnlyFlag)
                        put("destOverride", JSONArray().apply {
                            put("http"); put("tls")
                            if (enhancedTunMode || isFreedomServerless) put("quic")
                            if (fakeDnsActive) put("fakedns")
                        })
                    })
                })
            }

            for (i in 0 until preservedTunnelInbounds.length()) {
                newInbounds.put(preservedTunnelInbounds.get(i))
            }

            root.put("inbounds", newInbounds)
            sanitizeIpv6AndRouting(root, currentRawUri)
            root.toString()
        } catch (_: Throwable) {
            rawConfigJson
        }
    }

    fun enrichConfigWithChainAndProtocols(rawConfigJson: String, activeRawUri: String = ""): String {
        return try {
            val root = JSONObject(rawConfigJson)
            val outbounds = root.optJSONArray("outbounds") ?: return rawConfigJson
            if (outbounds.length() == 0) return rawConfigJson

            val parsed = if (activeRawUri.isNotBlank()) ConfigParser.parse(activeRawUri) else null
            if (parsed != null) {
                ConfigParser.restoreAdvancedFields(parsed)
                val proto = parsed.protocol.lowercase()
                val mainOutbound = outbounds.getJSONObject(0)
                var hasPrebuiltChain = false
                for (i in 0 until outbounds.length()) {
                    val t = outbounds.optJSONObject(i)?.optString("tag", "")
                    if (t == "aether-outer" || t == "warp-entry") {
                        hasPrebuiltChain = true
                        break
                    }
                }
                val mainProto = mainOutbound.optString("protocol", "").lowercase()
                if (hasPrebuiltChain || proto == "psiphon-only" || parsed.mode.equals("psiphon-only", true) || mainProto == "socks") {
                    return root.toString()
                }

                if (proto in listOf("serverless", "iran-serverless")) {
                    mainOutbound.put("protocol", "freedom")
                    val existingStream = mainOutbound.optJSONObject("streamSettings") ?: JSONObject()
                    val existingSock = existingStream.optJSONObject("sockopt") ?: JSONObject()
                    existingSock.put("tcpNoDelay", true)
                    existingStream.put("sockopt", existingSock)
                    mainOutbound.put("streamSettings", existingStream)
                } else if (proto in listOf("domainfronting", "df", "mitm", "mitm-df") &&
                    parsed.mode.equals("local-proxy", ignoreCase = true)
                ) {
                    val mitmPort = DpiBypassLocalProxy.start(null, parsed).let { if (it > 0) it else 10810 }
                    mainOutbound.put("protocol", "socks")
                    mainOutbound.put("settings", JSONObject().apply {
                        put("servers", JSONArray().put(JSONObject().apply {
                            put("address", "127.0.0.1")
                            put("port", mitmPort)
                            put("level", 8)
                        }))
                    })
                    mainOutbound.remove("streamSettings")
                } else if (DnsTunnelLocalProxy.isDnsTunnelProtocol(proto)) {
                    val dnsPort = DnsTunnelLocalProxy.start(null, parsed)
                    if (dnsPort > 0) {
                        mainOutbound.put("protocol", "socks")
                        mainOutbound.put("settings", JSONObject().apply {
                            put("servers", JSONArray().put(JSONObject().apply {
                                put("address", "127.0.0.1")
                                put("port", dnsPort)
                                put("level", 8)
                            }))
                        })
                    } else {
                        lastError = "Native DNS tunnel core unavailable"
                        mainOutbound.put("protocol", "blackhole")
                        mainOutbound.put("settings", JSONObject())
                    }
                    mainOutbound.remove("streamSettings")
                } else if (proto in listOf("warp-psiphon", "psiphon", "cfon", "oblivion")) {
                    if (AetherBridge.isBlankOrAutoHost(parsed.server) || parsed.port <= 0) {
                        val (aIp, aPort) = AetherBridge.resolveOrScanEndpoint(null, parsed)
                        parsed.server = aIp; parsed.port = aPort
                    }
                    PsiphonChainBridge.injectWarpPsiphonChain(root, parsed)
                    return root.toString()
                } else if (proto in listOf("wireguard", "wg", "amneziawg", "awg", "warp", "aether", "gool", "masque", "warp-masque", "masque-h2", "masque-http2")) {
                    val isAwg = proto == "amneziawg" || proto == "awg"
                    if (proto in listOf("aether", "gool") || AetherBridge.isBlankOrAutoHost(parsed.server) || parsed.port <= 0) {
                        val (aIp, aPort) = AetherBridge.resolveOrScanEndpoint(null, parsed)
                        parsed.server = aIp; parsed.port = aPort
                    }
                    if (proto in listOf("aether", "gool", "warp", "masque", "warp-masque", "masque-h2", "masque-http2") && parsed.publicKey.isBlank()) {
                        parsed.publicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
                    }
                    // AwgLocalProxy is strictly ONLY for AmneziaWG (awg)
                    if (isAwg) {
                        AwgLocalProxy.start(null, parsed, AwgLocalProxy.activeResolvedIp.ifBlank { parsed.server })
                    }

                    mainOutbound.put("protocol", "wireguard")
                    val settingsObj = mainOutbound.optJSONObject("settings") ?: JSONObject().also { mainOutbound.put("settings", it) }
                    listOf("jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4").forEach { settingsObj.remove(it) }

                    settingsObj.put("noKernelTun", true)
                    val cleanSecKey = ConfigGenerator.normalizeWgBase64Key(parsed.uuid)
                    if (cleanSecKey.isNotBlank()) {
                        settingsObj.put("secretKey", cleanSecKey)
                    } else if (parsed.uuid.isNotBlank()) {
                        settingsObj.put("secretKey", parsed.uuid.trim())
                    }
                    val addrArr = JSONArray()
                    var hasIpv6TunnelAddr = false
                    ConfigParser.sanitizeWgAddresses(parsed.wgLocalAddress).split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { a ->
                        val withCidr = if (a.contains("/")) a else if (a.contains(":")) "$a/128" else "$a/32"
                        if (withCidr.contains(":")) hasIpv6TunnelAddr = true
                        addrArr.put(withCidr)
                    }
                    if (addrArr.length() == 0) addrArr.put(if (isAwg) "10.8.1.2/32" else "172.16.0.2/32")
                    if (!hasIpv6TunnelAddr && !isAwg && proto in listOf("warp", "masque", "warp-masque", "aether", "gool") && ConfigGenerator.enableIpv6) {
                        addrArr.put("fd01:5ca1:ab1e:8a36:df92:102a:9602:2999/128")
                        hasIpv6TunnelAddr = true
                    }
                    settingsObj.put("address", addrArr)
                    val cpaMax = com.example.vpnclient.parser.AmneziaConfigDecoder.parseRangeBounds(parsed.awgContentPaddingAddition)?.second?.coerceIn(0, 128) ?: 0
                    settingsObj.put("mtu", if (isAwg) minOf(parsed.wgMtu, 1380 - parsed.awgS4.coerceIn(0, 100) - cpaMax).coerceIn(1280, 1360) else parsed.wgMtu.coerceIn(1280, 1400))
                    settingsObj.put("domainStrategy", if (hasIpv6TunnelAddr && ConfigGenerator.enableIpv6) "ForceIP" else "ForceIPv4")
                    if (parsed.wgReserved.isNotBlank()) {
                        val resStr = parsed.wgReserved.trim()
                        val resArr = JSONArray()
                        if (resStr.contains(",")) {
                            resStr.split(",").mapNotNull { it.trim().toIntOrNull() }.take(3).forEach { b ->
                                resArr.put(b and 0xFF)
                            }
                        } else {
                            try {
                                val decoded = Base64.decode(resStr, Base64.DEFAULT)
                                if (decoded.size >= 3) {
                                    resArr.put(decoded[0].toInt() and 0xFF)
                                    resArr.put(decoded[1].toInt() and 0xFF)
                                    resArr.put(decoded[2].toInt() and 0xFF)
                                }
                            } catch (_: Throwable) {}
                        }
                        if (resArr.length() == 3) settingsObj.put("reserved", resArr)
                    }
                    val awgPort = AwgLocalProxy.activeLocalPort
                    val cleanSrv = AwgLocalProxy.activeResolvedIp.ifBlank { parsed.server }.trim().removeSurrounding("[", "]")
                    val defaultEp = if (cleanSrv.contains(":")) "[$cleanSrv]:${parsed.port}" else "$cleanSrv:${parsed.port}"
                    val targetEndpoint = if (isAwg && awgPort > 0) "127.0.0.1:$awgPort" else defaultEp
                    val safeKeepAlive = com.example.vpnclient.parser.AmneziaConfigDecoder.pickRangeInt(parsed.awgPersistentKeepaliveRange, parsed.wgKeepAlive).coerceIn(5, 300)
                    val peersArr = JSONArray()
                    peersArr.put(JSONObject().apply {
                        val cleanPeerPub = ConfigGenerator.normalizeWgBase64Key(parsed.publicKey).ifBlank { parsed.publicKey.trim() }
                        val cleanPsk = ConfigGenerator.normalizeWgBase64Key(parsed.wgPresharedKey)
                        put("publicKey", cleanPeerPub)
                        put("endpoint", targetEndpoint)
                        if (cleanPsk.isNotBlank()) {
                            put("preSharedKey", cleanPsk)
                        }
                        put("keepAlive", safeKeepAlive)
                        put("allowedIPs", JSONArray().apply {
                            put("0.0.0.0/0")
                            if (hasIpv6TunnelAddr && ConfigGenerator.enableIpv6) put("::/0")
                        })
                    })
                    settingsObj.put("peers", peersArr)
                }

                if (parsed.chainProxyUri.isNotBlank()) {
                    val entryConfig = ConfigParser.parse(parsed.chainProxyUri)
                    if (entryConfig != null) {
                        val entryFullJson = ConfigGenerator.generate(entryConfig.toRawConfig())
                        val entryRoot = JSONObject(entryFullJson)
                        val entryOutbounds = entryRoot.optJSONArray("outbounds")
                        if (entryOutbounds != null && entryOutbounds.length() > 0) {
                            val entryNode = entryOutbounds.getJSONObject(0)
                            entryNode.put("tag", "chain-entry")

                            if ((proto == "proxychain" || proto == "chain") && parsed.chainLandingUri.isNotBlank()) {
                                val landingFullJson = ConfigGenerator.generate(parsed.chainLandingUri)
                                val landingRoot = JSONObject(landingFullJson)
                                val landingOutbounds = landingRoot.optJSONArray("outbounds")
                                if (landingOutbounds != null && landingOutbounds.length() > 0) {
                                    val landingNode = landingOutbounds.getJSONObject(0)
                                    landingNode.put("tag", "proxy")
                                    val stream = landingNode.optJSONObject("streamSettings") ?: JSONObject()
                                    val sockopt = stream.optJSONObject("sockopt") ?: JSONObject()
                                    sockopt.put("dialerProxy", "chain-entry")
                                    stream.put("sockopt", sockopt)
                                    landingNode.put("streamSettings", stream)
                                    outbounds.put(0, landingNode)
                                }
                            } else {
                                val stream = mainOutbound.optJSONObject("streamSettings") ?: JSONObject()
                                val sockopt = stream.optJSONObject("sockopt") ?: JSONObject()
                                sockopt.put("dialerProxy", "chain-entry")
                                stream.put("sockopt", sockopt)
                                mainOutbound.put("streamSettings", stream)
                            }
                            outbounds.put(entryNode)
                            AppLogger.log("Proxy Chain active: [chain-entry: ${entryConfig.server}] -> [landing: ${parsed.server}]")
                        }
                    }
                }
            }
            root.toString()
        } catch (_: Throwable) {
            rawConfigJson
        }
    }

    fun resolveTargetEngineLabel(rawUriOrJson: String): String {
        val normalized = com.example.vpnclient.parser.AmneziaConfigDecoder.normalizeInput(rawUriOrJson).trim()
        val low = normalized.lowercase()
        if (low.startsWith("firefoxvpn://") || low.startsWith("fxvpn://") || low.startsWith("ffvpn://")) {
            return "FIREFOX-VPN"
        }
        if (low.startsWith("ssh://")) {
            return "SSH-TUNNEL"
        }
        if (low.startsWith("openvpn://") || low.startsWith("ovpn://") || OpenVpnEngine.isOpenVpnProfile(normalized)) {
            return "OPENVPN"
        }
        if (low.startsWith("amneziawg://") || low.startsWith("awg://")) {
            return "AMNEZIA"
        }
        val parsed = ConfigParser.parse(normalized)
        if (parsed != null) {
            val pLow = parsed.protocol.lowercase()
            if (pLow in listOf("firefoxvpn", "fxvpn", "ffvpn")) return "FIREFOX-VPN"
            if (pLow == "ssh") return "SSH-TUNNEL"
            if (pLow == "openvpn" || pLow == "ovpn") return "OPENVPN"
            if (pLow == "amneziawg" || pLow == "awg") return "AMNEZIA"
            if (DnsTunnelLocalProxy.isDnsTunnelProtocol(pLow)) {
                return DnsTunnelLocalProxy.resolveDnsEngineLabel(pLow)
            }
        }
        val mode = coreEngineMode.lowercase().trim()
        return when (mode) {
            "aether" -> "AETHER"
            "singbox", "sing-box" -> "SING-BOX"
            "v2fly", "v2ray" -> "V2FLY"
            "xray" -> "XRAY"
            else -> when {
                AetherBridge.shouldUseAetherInAutoMode(normalized) -> "AETHER"
                SingBoxBridge.shouldUseSingBoxInAutoMode(normalized) -> "SING-BOX"
                V2FlyBridge.shouldUseV2FlyInAutoMode(normalized) -> "V2FLY"
                else -> "XRAY"
            }
        }
    }

  private fun buildFirefoxVpnBridgeJson(fxSocksPort: Int, enableTun: Boolean): String {
    val socksListen = if (ConfigGenerator.allowLanSharing) "0.0.0.0" else "127.0.0.1"
    val socksPortVal = if (ConfigGenerator.enableLocalProxy) ConfigGenerator.localProxyPort.coerceIn(1024, 65535) else 10808
    val mtuVal = ConfigGenerator.customMtu.coerceIn(1280, 1500)
    return JSONObject().apply {
      put("log", JSONObject().put("loglevel", "warning"))
      put("dns", JSONObject().apply {
        put("hosts", JSONObject().apply {
          put("dns.google", JSONArray().put("8.8.8.8").put("8.8.4.4"))
          put("cloudflare-dns.com", JSONArray().put("1.1.1.1").put("1.0.0.1"))
        })
        put("servers", JSONArray().apply {
          // Fastly Firefox VPN edge accepts TCP 80 & 443 only -> DoH over 443 through proxy!
          put("https://1.1.1.1/dns-query")
          put("https://dns.google/dns-query")
          put("https://9.9.9.9/dns-query")
        })
        put("disableFallback", false)
        put("queryStrategy", "UseIPv4")
        put("tag", "dns-module")
      })
      put("inbounds", JSONArray().apply {
        put(JSONObject().apply {
          put("tag", "socks")
          put("port", socksPortVal)
          put("listen", socksListen)
          put("protocol", "socks")
          put("settings", JSONObject().apply {
            put("auth", "noauth"); put("udp", true); put("userLevel", 8)
          })
          put("sniffing", JSONObject().apply {
            put("enabled", true); put("routeOnly", true)
            put("destOverride", JSONArray().put("http").put("tls"))
          })
        })
        if (ConfigGenerator.allowLanSharing) {
          val lanHttpPort = if (socksPortVal < 65535) socksPortVal + 1 else 10809
          put(JSONObject().apply {
            put("tag", "lan-http"); put("port", lanHttpPort); put("listen", "0.0.0.0")
            put("protocol", "http")
            put("settings", JSONObject().apply { put("allowTransparent", false); put("userLevel", 8) })
          })
        }
        if (enableTun) {
          put(JSONObject().apply {
            put("tag", "tun"); put("protocol", "tun")
            put("settings", JSONObject().apply { put("name", "xray0"); put("MTU", mtuVal); put("userLevel", 8) })
            put("sniffing", JSONObject().apply {
              put("enabled", true); put("routeOnly", true)
              put("destOverride", JSONArray().put("http").put("tls"))
            })
          })
        }
      })
      put("outbounds", JSONArray().apply {
        put(JSONObject().apply {
          put("tag", "proxy"); put("protocol", "socks")
          put("settings", JSONObject().apply {
            put("servers", JSONArray().put(JSONObject().apply {
              put("address", "127.0.0.1"); put("port", fxSocksPort); put("level", 8)
            }))
          })
        })
        put(JSONObject().apply {
          put("tag", "direct"); put("protocol", "freedom")
          put("settings", JSONObject())
          put("streamSettings", JSONObject().put("sockopt", JSONObject().put("domainStrategy", "UseIPv4")))
        })
        put(JSONObject().apply {
          put("tag", "block"); put("protocol", "blackhole")
          put("settings", JSONObject().put("response", JSONObject().put("type", "http")))
        })
        put(JSONObject().apply {
          put("tag", "dns-out"); put("protocol", "dns"); put("settings", JSONObject())
        })
      })
      put("routing", JSONObject().apply {
        put("domainStrategy", "AsIs")
        put("rules", JSONArray().apply {
          put(JSONObject().apply {
            put("type", "field"); put("inboundTag", JSONArray().put("dns-module")); put("outboundTag", "proxy")
          })
          put(JSONObject().apply {
            put("type", "field"); put("port", "53"); put("outboundTag", "dns-out")
          })
          put(JSONObject().apply {
            put("type", "field"); put("network", "udp"); put("outboundTag", "block")
          })
          put(JSONObject().apply {
            put("type", "field"); put("ip", JSONArray().put("::/0")); put("outboundTag", "block")
          })
          put(JSONObject().apply {
            put("type", "field")
            put("ip", JSONArray().put("127.0.0.0/8").put("10.0.0.0/8").put("172.16.0.0/12").put("192.168.0.0/16").put("geoip:private"))
            put("outboundTag", "direct")
          })
          if (bypassDomestic) {
            put(JSONObject().apply {
              put("type", "field")
              put("domain", JSONArray().put("regexp:.*\\.ir$").put("regexp:.*\\.xn--mgba3a4f16a$"))
              put("outboundTag", "direct")
            })
          }
          put(JSONObject().apply {
            put("type", "field"); put("network", "tcp"); put("outboundTag", "proxy")
          })
        })
      })
      put("policy", JSONObject().apply {
        put("system", JSONObject().apply {
          put("statsOutboundUplink", true); put("statsOutboundDownlink", true)
        })
      })
      put("stats", JSONObject())
    }.toString()
  }

  private fun buildDirectDnsTunnelBridgeJson(dnsSocksPort: Int): String {
    val socksListen = if (ConfigGenerator.allowLanSharing) "0.0.0.0" else "127.0.0.1"
    val socksPortVal = if (ConfigGenerator.enableLocalProxy) ConfigGenerator.localProxyPort.coerceIn(1024, 65535) else 10808
    val mtuVal = ConfigGenerator.customMtu.coerceIn(1280, 1500)
    return JSONObject().apply {
      put("log", JSONObject().put("loglevel", "warning"))
      put("dns", JSONObject().apply {
        put("servers", JSONArray().apply {
          put("tcp://1.1.1.1")
          put("tcp://8.8.8.8")
        })
        put("disableFallback", false)
        put("queryStrategy", "UseIPv4")
        put("tag", "dns-module")
      })
      put("inbounds", JSONArray().apply {
        if (socksPortVal != dnsSocksPort) {
          put(JSONObject().apply {
            put("tag", "socks")
            put("port", socksPortVal)
            put("listen", socksListen)
            put("protocol", "socks")
            put("settings", JSONObject().apply {
              put("auth", "noauth")
              put("udp", true)
              put("userLevel", 8)
            })
            put("sniffing", JSONObject().apply {
              put("enabled", ConfigGenerator.enableSniffing)
              put("routeOnly", true)
              put("destOverride", JSONArray().put("http").put("tls"))
            })
          })
          if (ConfigGenerator.allowLanSharing) {
            val lanHttpPort = if (socksPortVal < 65535) socksPortVal + 1 else 10809
            if (lanHttpPort != dnsSocksPort) {
              put(JSONObject().apply {
                put("tag", "lan-http")
                put("port", lanHttpPort)
                put("listen", "0.0.0.0")
                put("protocol", "http")
                put("settings", JSONObject().apply {
                  put("allowTransparent", false)
                  put("userLevel", 8)
                })
              })
            }
          }
        }
        put(JSONObject().apply {
          put("tag", "tun")
          put("protocol", "tun")
          put("settings", JSONObject().apply {
            put("name", "xray0")
            put("MTU", mtuVal)
            put("userLevel", 8)
          })
          put("sniffing", JSONObject().apply {
            put("enabled", true)
            put("routeOnly", true)
            put("destOverride", JSONArray().put("http").put("tls"))
          })
        })
      })
      put("outbounds", JSONArray().apply {
        put(JSONObject().apply {
          put("tag", "proxy")
          put("protocol", "socks")
          put("settings", JSONObject().apply {
            put("servers", JSONArray().put(JSONObject().apply {
              put("address", "127.0.0.1")
              put("port", dnsSocksPort)
              put("level", 8)
            }))
          })
        })
        put(JSONObject().apply {
          put("tag", "direct")
          put("protocol", "freedom")
          put("settings", JSONObject()); put("streamSettings", JSONObject().put("sockopt", JSONObject().put("domainStrategy", "UseIPv4")))
        })
        put(JSONObject().apply {
          put("tag", "block")
          put("protocol", "blackhole")
          put("settings", JSONObject().put("response", JSONObject().put("type", "http")))
        })
        put(JSONObject().apply {
          put("tag", "dns-out")
          put("protocol", "dns")
          put("settings", JSONObject())
        })
      })
      put("routing", JSONObject().apply {
        put("domainStrategy", "AsIs")
        put("rules", JSONArray().apply {
          put(JSONObject().apply {
            put("type", "field")
            put("inboundTag", JSONArray().put("dns-module"))
            put("outboundTag", "proxy")
          })
          put(JSONObject().apply {
            put("type", "field")
            put("port", "53")
            put("outboundTag", "dns-out")
          })
          put(JSONObject().apply {
            put("type", "field")
            put("network", "udp")
            put("port", "443")
            put("outboundTag", "block")
          })
          put(JSONObject().apply {
            put("type", "field")
            put("ip", JSONArray().put("::/0"))
            put("outboundTag", "block")
          })
          if (ConfigGenerator.enableKillSwitch) {
            put(JSONObject().apply {
              put("type", "field")
              put("port", "853")
              put("outboundTag", "proxy")
            })
          }
          put(JSONObject().apply {
            put("type", "field")
            put("ip", JSONArray().put("127.0.0.0/8").put("10.0.0.0/8").put("172.16.0.0/12").put("192.168.0.0/16").put("geoip:private"))
            put("outboundTag", "direct")
          })
          if (bypassDomestic) {
            put(JSONObject().apply {
              put("type", "field")
              put("domain", JSONArray().put("regexp:.*\\.ir$").put("regexp:.*\\.xn--mgba3a4f16a$"))
              put("outboundTag", "direct")
            })
          }
          put(JSONObject().apply {
            put("type", "field")
            put("network", "tcp,udp")
            put("outboundTag", "proxy")
          })
        })
      })
      put("policy", JSONObject().apply {
        put("system", JSONObject().apply {
          put("statsOutboundUplink", true)
          put("statsOutboundDownlink", true)
        })
      })
      put("stats", JSONObject())
    }.toString()
  }
  @Synchronized
  @JvmOverloads
  fun runXray(configJson: String, tunFd: Int = 0): Boolean {
    if (configJson.isBlank()) {
      lastError = "Empty config"
      AppLogger.log(lastError)
      return false
    }
    stopXray(keepAwgProxy = true)
    val targetEngine = resolveTargetEngineLabel(currentRawUri.ifBlank { configJson })
    activeEngineLabel = targetEngine
    if (targetEngine.endsWith("-CORE") && targetEngine != "XRAY-CORE") {
      val parsed = ConfigParser.parse(currentRawUri.ifBlank { configJson })
      if (parsed != null) {
        ConfigParser.restoreAdvancedFields(parsed)
        val userLocalPort = ConfigGenerator.localProxyPort.coerceIn(1024, 65535)
        val preferredPort = if (tunFd <= 0) userLocalPort else if (userLocalPort == 10818) 10822 else 10818
        val dnsPort = DnsTunnelLocalProxy.start(null, parsed, preferredPort)
        if (dnsPort <= 0) {
          lastError = "Native $targetEngine binary unavailable or failed to start"
          AppLogger.log("ERROR: $lastError")
          return false
        }
        AppLogger.log("$targetEngine [${parsed.protocol.uppercase()}] SOCKS5 on 127.0.0.1:$dnsPort (UserPort=$userLocalPort, fd=$tunFd)")
        if (tunFd <= 0) {
          return true
        }
        val directBridgeJson = buildDirectDnsTunnelBridgeJson(dnsPort)
        val newController = Libv2ray.newCoreController(callbackHandler) ?: run {
          DnsTunnelLocalProxy.stop()
          return false
        }
        controller = newController
        val safeFd = detachSafeFd(tunFd)
        return try {
          newController.startLoop(directBridgeJson, safeFd)
          true
        } catch (e: Throwable) {
          lastError = "$targetEngine TUN bridge failed: ${e.message}"
          AppLogger.log("ERROR: $lastError")
          controller = null
          forceReleaseSafeFd(safeFd)
          DnsTunnelLocalProxy.stop()
          false
        }
      }
    }
        if (targetEngine == "SSH-TUNNEL") {
            val parsedSsh = ConfigParser.parse(currentRawUri.ifBlank { configJson })
            if (parsedSsh == null) {
                lastError = "Invalid SSH tunnel config"
                return false
            }
            val sshPort = SshTunnelBridge.start(null, parsedSsh)
            if (sshPort <= 0) {
                lastError = SshTunnelBridge.lastError.ifBlank { "SSH tunnel failed to start" }
                return false
            }
            val sshBridgeJson = buildFirefoxVpnBridgeJson(sshPort, tunFd > 0)
            val newController = Libv2ray.newCoreController(callbackHandler) ?: run {
                SshTunnelBridge.stop()
                return false
            }
            controller = newController
            val safeFd = if (tunFd > 0) detachSafeFd(tunFd) else 0
            return try {
                newController.startLoop(sshBridgeJson, safeFd)
                true
            } catch (e: Throwable) {
                lastError = "SSH TUN bridge failed: ${e.message}"
                AppLogger.log("ERROR: $lastError")
                controller = null
                forceReleaseSafeFd(safeFd)
                SshTunnelBridge.stop()
                false
            }
        }
        if (targetEngine == "FIREFOX-VPN") {
            val parsedFx = ConfigParser.parse(currentRawUri.ifBlank { configJson })
            if (parsedFx == null) {
                lastError = "Invalid Firefox VPN config"
                return false
            }
            val fxPort = FirefoxVpnEngine.start(TunnelVpnService.getActiveVpnService(), parsedFx)
            if (fxPort <= 0) {
                lastError = FirefoxVpnEngine.lastError.ifBlank { "Firefox VPN failed to start" }
                return false
            }
            val fxBridgeJson = buildFirefoxVpnBridgeJson(fxPort, tunFd > 0)
            val newController = Libv2ray.newCoreController(callbackHandler) ?: run {
                FirefoxVpnEngine.stop()
                return false
            }
            controller = newController
            val safeFd = if (tunFd > 0) detachSafeFd(tunFd) else 0
            return try {
                newController.startLoop(fxBridgeJson, safeFd)
                true
            } catch (e: Throwable) {
                lastError = "Firefox VPN TUN bridge failed: ${e.message}"
                AppLogger.log("ERROR: $lastError")
                controller = null
                forceReleaseSafeFd(safeFd)
                FirefoxVpnEngine.stop()
                false
            }
        }
        if (targetEngine == "AETHER") {
            return AetherBridge.startAether(
                rawUriOrJson = currentRawUri.ifBlank { configJson },
                fallbackXrayJson = configJson,
                tunFd = tunFd
            )
        }
        if (targetEngine == "V2FLY") {
            return V2FlyBridge.startV2Fly(
                rawUriOrJson = currentRawUri.ifBlank { configJson },
                fallbackXrayJson = configJson,
                tunFd = tunFd
            )
        }
        val selectSingBox = (targetEngine == "SING-BOX")
        if (selectSingBox) {
            return SingBoxBridge.startSingBox(
                rawUriOrJson = currentRawUri.ifBlank { configJson },
                fallbackXrayJson = configJson,
                tunFd = tunFd,
                bypassDomestic = bypassDomestic || configJson.contains("geosite:ir"),
                enhancedTun = useHevTunMode
            )
        } else {
            return runXrayInternal(configJson, tunFd, isSingBoxMode = false)
        }
    }

    @Synchronized
    fun runXrayInternal(configJson: String, tunFd: Int = 0, isSingBoxMode: Boolean = false): Boolean {
        try {
            val enrichedJson = enrichConfigWithChainAndProtocols(configJson, currentRawUri)

            val newController = Libv2ray.newCoreController(callbackHandler)
            if (newController == null) {
                lastError = "Failed to create CoreController"
                AppLogger.log(lastError)
                return false
            }
            controller = newController

            val finalJson = configureInboundsForMode(
                enrichedJson,
                enhancedTunMode = useHevTunMode || isSingBoxMode,
                isTunActive = tunFd > 0
            )
            if (tunFd > 0) {
                val safeFd = detachSafeFd(tunFd)
                val engineTitle = if (isSingBoxMode) "Sing-box Hybrid Engine (${SingBoxBridge.getVersion()})" else "Xray-core (${getVersion()})"
                val modeName = if (useHevTunMode || isSingBoxMode) "Enhanced TUN Mode" else "Direct Mode"
                AppLogger.log("Starting $engineTitle in $modeName [safeFd=$safeFd]")
                newController.startLoop(finalJson, safeFd)
            } else {
                AppLogger.log("Starting Core in Local Proxy Mode")
                newController.startLoop(finalJson, 0)
            }

            return true
        } catch (e: Throwable) {
            lastError = e.message ?: "Unknown Core error"
            AppLogger.log("runCore Exception: $lastError")
            val leakedFd = activeSafeTunFd
            activeSafeTunFd = -1
            try { controller?.stopLoop() } catch (_: Throwable) {}
            try { forceReleaseSafeFd(leakedFd) } catch (_: Throwable) {}
            controller = null
            return false
        }
    }

    private val teardownExecutor = java.util.concurrent.Executors.newSingleThreadExecutor { r ->
        Thread(r, "KpcCoreTeardown").apply { isDaemon = true }
    }

    fun abortPendingEnginesAsync() {
        teardownExecutor.execute {
            try { AetherBridge.stopAether() } catch (_: Throwable) {}
            try { FirefoxVpnEngine.stop() } catch (_: Throwable) {}
            try { SshTunnelBridge.stop() } catch (_: Throwable) {}
            try { OpenVpnEngine.stop() } catch (_: Throwable) {}
            try { DnsTunnelLocalProxy.stop() } catch (_: Throwable) {}
            try { PsiphonChainBridge.stop() } catch (_: Throwable) {}
        }
    }

    @JvmOverloads
    fun stopXray(keepAwgProxy: Boolean = false, waitForFinish: Boolean = false) {
        val ctrlToStop = controller
        controller = null
        val fdToRelease = activeSafeTunFd
        activeSafeTunFd = -1
        val stopTask = Runnable {
            if (!keepAwgProxy) {
                try { AwgLocalProxy.stop() } catch (_: Throwable) {}
            }
            try { DnsTunnelLocalProxy.stop() } catch (_: Throwable) {}
            try { DpiBypassLocalProxy.stop() } catch (_: Throwable) {}
            try { PsiphonChainBridge.stop() } catch (_: Throwable) {}
            try { AetherBridge.stopAether() } catch (_: Throwable) {}
            try { OpenVpnEngine.stop() } catch (_: Throwable) {}
            try { FirefoxVpnEngine.stop() } catch (_: Throwable) {}
            try { SshTunnelBridge.stop() } catch (_: Throwable) {}
            try { SingBoxBridge.stopSingBox() } catch (_: Throwable) {}
            try { V2FlyBridge.stopV2Fly() } catch (_: Throwable) {}
            if (ctrlToStop != null) {
                try {
                    ctrlToStop.stopLoop()
                    AppLogger.log("Xray-core stopped.")
                } catch (e: Throwable) {
                    AppLogger.log("stopXray error: ${e.message}")
                }
            }
            // Release ONLY our own detached dup /dev/tun fd AFTER stopLoop() has exited (100% fdsan-safe)
            try { forceReleaseSafeFd(fdToRelease) } catch (_: Throwable) {}
        }
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            val fut = teardownExecutor.submit(stopTask)
            if (waitForFinish) {
                try { fut.get(1500L, java.util.concurrent.TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
            }
        } else {
            stopTask.run()
        }
    }

    private val pingTimeoutExecutor = java.util.concurrent.Executors.newCachedThreadPool { r ->
        Thread(r, "KpcPingProbe").apply { isDaemon = true }
    }

    private fun measureOutboundDelayBounded(jsonStr: String, url: String, timeoutMs: Int): Long {
        val fut = pingTimeoutExecutor.submit<Long> {
            try {
                Libv2ray.measureOutboundDelay(jsonStr, url)
            } catch (_: Throwable) {
                -1L
            }
        }
        return try {
            fut.get(timeoutMs.toLong().coerceIn(2200L, 4800L), java.util.concurrent.TimeUnit.MILLISECONDS)
        } catch (_: Throwable) {
            fut.cancel(true)
            -1L
        }
    }

    private fun fastTcpPreCheckAndResolve(host: String, port: Int, timeoutMs: Int = 1350): Pair<Long, String?> {
        val cleanHost = host.trim().removeSurrounding("[", "]")
        if (cleanHost.isBlank() || port !in 1..65535) return -1L to null
        return try {
            val addr = java.net.InetAddress.getByName(cleanHost)
            val resolvedIp = addr.hostAddress
            val start = System.nanoTime()
            Socket().use { socket ->
                socket.tcpNoDelay = true
                socket.connect(InetSocketAddress(addr, port), timeoutMs)
            }
            val rtt = ((System.nanoTime() - start) / 1_000_000L).coerceAtLeast(1L)
            rtt to resolvedIp
        } catch (_: Throwable) {
            -1L to null
        }
    }

    @JvmOverloads
    fun measurePing(configOrUri: String, url: String = "https://www.gstatic.com/generate_204", timeoutMs: Int = 3500): Long {
        val trimmed = configOrUri.trim()
        if (trimmed.isEmpty()) return -1L

        val parsedCheck = ConfigParser.parse(trimmed)
        if (parsedCheck != null) {
            ConfigParser.restoreAdvancedFields(parsedCheck)
            val pLower = parsedCheck.protocol.lowercase()
            val netLower = parsedCheck.networkType.lowercase()

            if (pLower in listOf("aether", "gool") || AetherBridge.isBlankOrAutoHost(parsedCheck.server) || parsedCheck.port <= 0) {
                return AetherBridge.measureAetherPing(parsedCheck, timeoutMs)
            }
            if (pLower in listOf("serverless", "iran-serverless", "domainfronting", "df", "mitm", "mitm-df")) {
                return DpiBypassLocalProxy.measureDpiBypassPing(parsedCheck, timeoutMs)
            }
            if (pLower in listOf("firefoxvpn", "fxvpn", "ffvpn")) {
                return FirefoxVpnEngine.measureEdgePing(parsedCheck, timeoutMs)
            }
            if (pLower == "ssh") {
                return SshTunnelBridge.measurePing(parsedCheck, timeoutMs)
            }
            if (pLower == "openvpn" || pLower == "ovpn") {
                return OpenVpnEngine.measureOpenVpnPing(parsedCheck, timeoutMs)
            }
            if (DnsTunnelLocalProxy.isDnsTunnelProtocol(pLower)) {
                return DnsTunnelLocalProxy.measureDnsTunnelPing(parsedCheck, timeoutMs)
            }
            if (pLower in listOf("warp-psiphon", "psiphon", "cfon", "oblivion", "masque-h2", "masque-http2") || parsedCheck.mode.equals("masque-h2", true) || parsedCheck.alpn.equals("h2", true)) {
                val h2Rtt = measureTlsH2Ping(parsedCheck.server, parsedCheck.port, parsedCheck.sni, timeoutMs)
                if (h2Rtt > 0L) return h2Rtt
                if (parsedCheck.publicKey.isBlank()) parsedCheck.publicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
                val wgRtt = AwgLocalProxy.measureUdpAwgPing(parsedCheck, timeoutMs)
                if (wgRtt > 0L) return wgRtt
                val tcpRtt = measurePing(parsedCheck.server, parsedCheck.port, timeoutMs)
                if (tcpRtt > 0L) return tcpRtt
            }
            if (pLower == "masque" || pLower == "warp-masque" || (pLower == "warp" && parsedCheck.mode.equals("masque", true))) {
                val qRtt = measureQuicUdpPing(parsedCheck.server, parsedCheck.port, timeoutMs)
                if (qRtt > 0L) return qRtt
                val h2Fallback = measureTlsH2Ping(parsedCheck.server, parsedCheck.port, parsedCheck.sni, timeoutMs)
                if (h2Fallback > 0L) return h2Fallback
                if (parsedCheck.publicKey.isBlank()) parsedCheck.publicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
                val wgRtt = AwgLocalProxy.measureUdpAwgPing(parsedCheck, timeoutMs)
                if (wgRtt > 0L) return wgRtt
            }
            if (pLower in listOf("wireguard", "wg", "amneziawg", "awg", "warp")) {
                if (pLower == "warp" && parsedCheck.publicKey.isBlank()) {
                    parsedCheck.publicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
                }
                val udpRtt = AwgLocalProxy.measureUdpAwgPing(parsedCheck, timeoutMs)
                if (udpRtt > 0L) return udpRtt
                return measureQuicUdpPing(parsedCheck.server, parsedCheck.port, timeoutMs)
            }
            if (pLower == "tuic" || pLower == "tuicv5" || pLower == "ssh3" || netLower == "kcp" || netLower == "mkcp" || pLower == "calltunnel") {
                val qRtt = measureQuicUdpPing(parsedCheck.server, parsedCheck.port, timeoutMs)
                if (qRtt > 0L) return qRtt
            }
        }

        if (isHysteria2UriOrJson(trimmed)) {
            val hyPingJson = buildV2rayNgHysteria2PingJson(trimmed)
            if (!hyPingJson.isNullOrBlank()) {
                try {
                    val d = Libv2ray.measureOutboundDelay(hyPingJson, url)
                    if (d > 0L) return d
                } catch (_: Throwable) {}
            }
            val fields = parseRawHysteria2UriFields(trimmed)
            if (fields != null) {
                val qRtt = measureQuicUdpPing(fields["__host"] ?: "", fields["__port"]?.toIntOrNull() ?: 443, timeoutMs)
                if (qRtt > 0L) return qRtt
            }
            return -1L
        }

        // Fast TCP pre-check for direct TCP-based protocols (VLESS/VMess/Trojan/SS/Socks/HTTP):
        // resolves IP once and fails fast in ~1.3s on dead/blocked servers instead of hanging 10–12s in Go.
        var preResolvedIp: String? = null
        val isDirectTcpProto = parsedCheck != null &&
            parsedCheck.chainProxyUri.isBlank() &&
            parsedCheck.server.isNotBlank() &&
            parsedCheck.port in 1..65535 &&
            parsedCheck.protocol.lowercase() in listOf("vless", "vmess", "trojan", "ss", "shadowsocks", "ssr", "socks", "socks5", "http", "https") &&
            parsedCheck.networkType.lowercase() !in listOf("kcp", "mkcp", "quic", "hysteria", "hysteria2")
        if (isDirectTcpProto && parsedCheck != null) {
            val (tcpRtt, ip) = fastTcpPreCheckAndResolve(parsedCheck.server, parsedCheck.port, timeoutMs.coerceAtMost(1400))
            if (tcpRtt <= 0L) return -1L
            preResolvedIp = ip
        }

        val jsonConfig = if (trimmed.startsWith("{")) {
            ConfigGenerator.sanitizeRawJson(trimmed)
        } else {
            try {
                enrichConfigWithChainAndProtocols(ConfigGenerator.generateForPing(trimmed, preResolvedIp), trimmed)
            } catch (_: Throwable) { "" }
        }

        if (jsonConfig.isNotBlank()) {
            try {
                val root = JSONObject(jsonConfig)
                root.put("inbounds", JSONArray())
                sanitizeIpv6AndRouting(root, trimmed)
                val delay = measureOutboundDelayBounded(root.toString(), url, timeoutMs.coerceIn(2800, 4500))
                if (delay > 0L) return delay
            } catch (_: Throwable) {}
        }

        if (isDirectTcpProto) {
            // TCP was reachable, but real VLESS/proxy HTTP-204 handshake failed or timed out
            return -1L
        }

        if (parsedCheck != null && parsedCheck.server.isNotBlank()) {
            val tcpRtt = measurePing(parsedCheck.server, parsedCheck.port, timeoutMs.coerceAtMost(1800))
            if (tcpRtt > 0L) return tcpRtt
            return measureQuicUdpPing(parsedCheck.server, parsedCheck.port, timeoutMs.coerceAtMost(1800))
        }
        return -1L
    }

    @JvmOverloads
    fun measureTcpPing(configOrUri: String, timeoutMs: Int = 2500): Long {
        val trimmed = configOrUri.trim()
        if (trimmed.isEmpty()) return -1L

        val parsed = ConfigParser.parse(trimmed) ?: return -1L
        ConfigParser.restoreAdvancedFields(parsed)
        val proto = parsed.protocol.lowercase()
        val net = parsed.networkType.lowercase()

        if (proto in listOf("aether", "gool") || AetherBridge.isBlankOrAutoHost(parsed.server) || parsed.port <= 0) {
            return AetherBridge.measureAetherPing(parsed, timeoutMs)
        }
        if (proto in listOf("serverless", "iran-serverless", "domainfronting", "df", "mitm", "mitm-df")) {
            return DpiBypassLocalProxy.measureDpiBypassPing(parsed, timeoutMs)
        }
        if (proto in listOf("firefoxvpn", "fxvpn", "ffvpn")) {
            return FirefoxVpnEngine.measureEdgePing(parsed, timeoutMs)
        }
        if (proto == "ssh") {
            return SshTunnelBridge.measurePing(parsed, timeoutMs)
        }
        if (proto == "openvpn" || proto == "ovpn") {
            return OpenVpnEngine.measureOpenVpnPing(parsed, timeoutMs)
        }
        if (DnsTunnelLocalProxy.isDnsTunnelProtocol(proto)) {
            return DnsTunnelLocalProxy.measureDnsTunnelPing(parsed, timeoutMs)
        }
        if (proto in listOf("warp-psiphon", "psiphon", "cfon", "oblivion", "masque-h2", "masque-http2") || parsed.mode.equals("masque-h2", true) || parsed.alpn.equals("h2", true)) {
            val h2Rtt = measureTlsH2Ping(parsed.server, parsed.port, parsed.sni, timeoutMs)
            if (h2Rtt > 0L) return h2Rtt
            if (parsed.publicKey.isBlank()) parsed.publicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
            val wgRtt = AwgLocalProxy.measureUdpAwgPing(parsed, timeoutMs)
            if (wgRtt > 0L) return wgRtt
            return measurePing(parsed.server, parsed.port, timeoutMs)
        }
        if (proto in listOf("wireguard", "wg", "amneziawg", "awg", "warp", "masque", "warp-masque")) {
            if (proto in listOf("warp", "masque", "warp-masque") && parsed.publicKey.isBlank()) {
                parsed.publicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
            }
            if (proto == "masque" || proto == "warp-masque" || parsed.mode.equals("masque", true)) {
                val qRtt = measureQuicUdpPing(parsed.server, parsed.port, timeoutMs)
                if (qRtt > 0L) return qRtt
                val h2Rtt = measureTlsH2Ping(parsed.server, parsed.port, parsed.sni, timeoutMs)
                if (h2Rtt > 0L) return h2Rtt
            }
            val udpRtt = AwgLocalProxy.measureUdpAwgPing(parsed, timeoutMs)
            if (udpRtt > 0L) return udpRtt
            return measureQuicUdpPing(parsed.server, parsed.port, timeoutMs)
        }
        if (proto in listOf("hysteria2", "hy2", "hysteria", "tuic", "tuicv5", "ssh3") || net in listOf("kcp", "mkcp") || isHysteria2UriOrJson(trimmed)) {
            return measurePing(trimmed, "https://www.gstatic.com/generate_204", timeoutMs)
        }

        val targetHost = if (parsed.chainProxyUri.isNotBlank()) {
            ConfigParser.parse(parsed.chainProxyUri)?.server?.ifBlank { parsed.server } ?: parsed.server
        } else {
            parsed.server
        }
        val targetPort = if (parsed.chainProxyUri.isNotBlank()) {
            ConfigParser.parse(parsed.chainProxyUri)?.port?.takeIf { it > 0 } ?: parsed.port
        } else {
            parsed.port
        }

        if (targetHost.isBlank() || targetPort <= 0) return -1L
        return measurePing(targetHost, targetPort, timeoutMs)
    }

    fun measurePing(host: String, port: Int, timeoutMs: Int = 3000): Long {
        return try {
            val cleanHost = host.trim().removeSurrounding("[", "]")
            val start = System.currentTimeMillis()
            Socket().use { socket ->
                socket.connect(InetSocketAddress(cleanHost, port), timeoutMs)
            }
            (System.currentTimeMillis() - start).coerceAtLeast(1L)
        } catch (_: Throwable) {
            -1L
        }
    }

    fun queryStats(tag: String, link: String): Long {
        val ctrl = controller ?: return 0L
        return try {
            val m = ctrl.javaClass.getMethod("queryStats", String::class.java, String::class.java)
            (m.invoke(ctrl, tag, link) as? Number)?.toLong() ?: 0L
        } catch (_: Throwable) {
            0L
        }
    }

    fun isRunning(): Boolean {
        if (OpenVpnEngine.isRunning) return true
        if (FirefoxVpnEngine.isRunning) return true
        if (SshTunnelBridge.isRunning) return true
        if (DnsTunnelLocalProxy.isActive()) return true
        if (SingBoxBridge.isSingBoxActive) return true
        val ctrl = controller ?: return false
        return try {
            ctrl.isRunning
        } catch (_: Throwable) {
            true
        }
    }
}