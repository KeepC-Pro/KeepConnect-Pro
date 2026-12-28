package com.example.vpnclient.parser

import android.content.Context
import android.util.Base64
import com.example.vpnclient.core.DnsCleanResolver
import org.json.JSONArray
import org.json.JSONObject

data class DnsSettings(val dnsServer: String = "8.8.8.8", val enableDoh: Boolean = true)
data class InboundSettings(val port: Int = 10808, val sniff: Boolean = true)

object ConfigGenerator {

    const val LOCAL_PROXY_PORT = 10808
    var errorLogPath: String = ""
    @Volatile var mitmCertPath: String = ""
    @Volatile var mitmKeyPath: String = ""
    @Volatile var routingDomainStrategy: String = "IPIfNonMatch"
    @Volatile var ruleBlockUdp443: Boolean = true
    @Volatile var ruleBlockAds: Boolean = false
    @Volatile var ruleGoogleGeosite: Boolean = true
    @Volatile var rulePrivateGeoip: Boolean = true
    @Volatile var rulePrivateGeosite: Boolean = true

    @Volatile var enableDohShield: Boolean = false
  @Volatile var enableKillSwitch: Boolean = true
    @Volatile var enableIpv6: Boolean = false
    @Volatile var preferIpv6: Boolean = false
    @Volatile var enableLocalDns: Boolean = false
    @Volatile var enableFakeDns: Boolean = false
    @Volatile var customMtu: Int = 1420
    @Volatile var enableSniffing: Boolean = false
    @Volatile var allowLanSharing: Boolean = false
    @Volatile var enableLocalProxy: Boolean = true
    @Volatile var localProxyPort: Int = 10808

    @Volatile var remoteDns: String = ""
    @Volatile var domesticDns: String = ""
    @Volatile var enableFragment: Boolean = false
    @Volatile var fragmentPackets: String = "tlshello"
    @Volatile var fragmentLength: String = "10-20"
    @Volatile var fragmentInterval: String = "10-20"
    @Volatile var fragmentMaxSplit: String = ""
    @Volatile var enableMux: Boolean = false
    @Volatile var muxConcurrency: Int = 8
    @Volatile var muxXudpConcurrency: Int = 16
    @Volatile var muxQuicHandling: String = "reject"

    fun syncRoutingPrefs(context: Context) {
        try {
            val prefs = context.applicationContext.getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE)
            routingDomainStrategy = prefs.getString("routing_domain_strategy", "IPIfNonMatch") ?: "IPIfNonMatch"
            ruleBlockUdp443 = prefs.getBoolean("routing_udp_443_block", true)
            ruleBlockAds = prefs.getBoolean("routing_block_ads", false)
            ruleGoogleGeosite = prefs.getBoolean("routing_geosite_google", true)
            rulePrivateGeoip = prefs.getBoolean("routing_geoip_private", true)
            rulePrivateGeosite = prefs.getBoolean("routing_geosite_private", true)

            enableDohShield = prefs.getBoolean("enable_doh", false)
      enableKillSwitch = prefs.getBoolean("kill_switch_enabled", true)
            enableIpv6 = prefs.getBoolean("enable_ipv6", false)
            preferIpv6 = prefs.getBoolean("prefer_ipv6", false)
            enableLocalDns = prefs.getBoolean("local_dns", false)
            enableFakeDns = prefs.getBoolean("fake_dns", false)
            customMtu = prefs.getInt("mtu_size", 1420).coerceIn(1280, 1500)
            enableSniffing = prefs.getBoolean("enable_sniffing", false)
            allowLanSharing = prefs.getBoolean("allow_lan_sharing", false)
            enableLocalProxy = prefs.getBoolean("enable_local_proxy", true)
            localProxyPort = prefs.getInt("local_proxy_port", 10808).coerceIn(1024, 65535)

            remoteDns = (prefs.getString("remote_dns", "") ?: "").trim()
            domesticDns = (prefs.getString("domestic_dns", "") ?: "").trim()
            enableFragment = prefs.getBoolean("enable_fragment", false)
            fragmentPackets = (prefs.getString("fragment_packets", "tlshello") ?: "tlshello").trim()
            fragmentLength = (prefs.getString("fragment_length", "10-20") ?: "10-20").trim()
            fragmentInterval = (prefs.getString("fragment_interval", "10-20") ?: "10-20").trim()
            fragmentMaxSplit = (prefs.getString("fragment_max_split", "") ?: "").trim()
            enableMux = prefs.getBoolean("enable_mux", false)
            muxConcurrency = prefs.getInt("mux_concurrency", 8).coerceIn(-1, 1024)
            muxXudpConcurrency = prefs.getInt("mux_xudp_concurrency", 16).coerceIn(1, 1024)
            muxQuicHandling = (prefs.getString("mux_quic_handling", "reject") ?: "reject").trim()
            mitmCertPath = com.example.vpnclient.core.MitmCertManager.getCertFile(context).absolutePath
            mitmKeyPath = com.example.vpnclient.core.MitmCertManager.getKeyFile(context).absolutePath
        } catch (_: Throwable) {}
    }

    private fun isValidPublicIp(ip: String): Boolean {
        val t = ip.trim()
        if (t.isEmpty()) return false
        if (t.startsWith("10.") || t.startsWith("127.") || t.startsWith("192.168.") || t.startsWith("0.")) return false
        if (t.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$"))) return true
        return t.contains(":") && !t.equals("::1", ignoreCase = true)
    }

    /**
     * Normalizes any WireGuard / AmneziaWG / Hydra key (URL-encoded, space-for-plus, URL-safe, unpadded, or 64-char hex)
     * into strict 44-char standard Base64 representing exactly 32 bytes for Xray-core. Returns "" if invalid.
     */
    fun normalizeWgBase64Key(raw: String?): String {
        if (raw.isNullOrBlank()) return ""
        var s = raw.trim()
        if (s.equals("entry", ignoreCase = true) || s.equals("auto", ignoreCase = true) || s.equals("none", ignoreCase = true)) {
            return ""
        }
        var decPass = 0
        while (s.contains("%") && decPass < 3) {
            val next = try { java.net.URLDecoder.decode(s.replace("+", "%2B"), "UTF-8").trim() } catch (_: Throwable) { break }
            if (next == s) break
            s = next
            decPass++
        }
        s = s.replace("\r", "").replace("\n", "").replace("\t", "")
        if (s.length == 64 && s.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
            val hexBytes = ByteArray(32) { i -> s.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
            return Base64.encodeToString(hexBytes, Base64.NO_WRAP)
        }
        s = s.replace(' ', '+').replace('-', '+').replace('_', '/').trimEnd('=')
        val padded = when (s.length % 4) {
            2 -> "$s=="
            3 -> "$s="
            0 -> s
            else -> return ""
        }
        return try {
            val decoded = Base64.decode(padded, Base64.NO_WRAP)
            if (decoded.size == 32) Base64.encodeToString(decoded, Base64.NO_WRAP) else ""
        } catch (_: Throwable) {
            ""
        }
    }

    fun stripJsonComments(input: String): String {
        val sb = StringBuilder(input.length)
        var inString = false
        var i = 0
        val n = input.length
        while (i < n) {
            val c = input[i]
            if (inString) {
                if (c == '\\' && i + 1 < n) {
                    sb.append(c).append(input[i + 1])
                    i += 2
                    continue
                }
                if (c == '"') inString = false
                sb.append(c)
                i++
            } else {
                if (c == '"') {
                    inString = true
                    sb.append(c)
                    i++
                } else if (c == '/' && i + 1 < n && input[i + 1] == '/') {
                    i += 2
                    while (i < n && input[i] != '\n') i++
                } else if (c == '/' && i + 1 < n && input[i + 1] == '*') {
                    i += 2
                    while (i + 1 < n && !(input[i] == '*' && input[i + 1] == '/')) i++
                    i += 2
                } else {
                    sb.append(c)
                    i++
                }
            }
        }
        return sb.toString().trim()
    }

    fun sanitizeRawJson(rawJson: String): String {
        val uncommented = stripJsonComments(rawJson)
            .replace("ext:geoip-only-cn-private.dat:private", "geoip:private")
            .replace("ext:geoip-only-cn-private.dat:cn", "geoip:cn")
        return try {
            val targetStr = if (uncommented.startsWith("[")) {
                val arr = JSONArray(uncommented)
                if (arr.length() > 0) arr.optJSONObject(0)?.toString() ?: uncommented else uncommented
            } else uncommented
            val root = JSONObject(targetStr)
            val inbounds = root.optJSONArray("inbounds")
            if (inbounds != null) {
                for (i in 0 until inbounds.length()) {
                    val ib = inbounds.optJSONObject(i) ?: continue
                    if (ib.optString("protocol").equals("mixed", ignoreCase = true)) {
                        ib.put("protocol", "socks")
                    }
                    val certs = ib.optJSONObject("streamSettings")?.optJSONObject("tlsSettings")?.optJSONArray("certificates")
                    if (certs != null) {
                        for (c in 0 until certs.length()) {
                            val certObj = certs.optJSONObject(c) ?: continue
                            if (certObj.optString("certificateFile") == "mycert.crt" && mitmCertPath.isNotBlank()) {
                                certObj.put("certificateFile", mitmCertPath)
                            }
                            if (certObj.optString("keyFile") == "mycert.key" && mitmKeyPath.isNotBlank()) {
                                certObj.put("keyFile", mitmKeyPath)
                            }
                        }
                    }
                }
            }
            val outbounds = root.optJSONArray("outbounds")
            if (outbounds != null) {
                for (i in 0 until outbounds.length()) {
                    val out = outbounds.optJSONObject(i) ?: continue
                    val p = out.optString("protocol", "").lowercase()
                    if (p == "direct") out.put("protocol", "freedom")
                    else if (p == "block") out.put("protocol", "blackhole")
                    out.optJSONObject("streamSettings")?.optJSONObject("tlsSettings")?.remove("allowInsecure")
                }
            }
            root.toString()
        } catch (_: Throwable) {
            uncommented
        }
    }

    @JvmOverloads
    fun generateForPing(rawConfig: String, serverResolvedIp: String? = null): String {
        val trimmed = AmneziaConfigDecoder.normalizeInput(rawConfig).trim()
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) return sanitizeRawJson(trimmed)
        val parsed = ConfigParser.parse(trimmed) ?: return ""
        ConfigParser.restoreAdvancedFields(parsed)
        return buildCoreJson(
            parsed = parsed,
            bypassIran = false,
            minimal = true,
            enableTun = false,
            forPingTest = true,
            serverResolvedIp = serverResolvedIp
        )
    }
    fun generate(rawConfig: String, dns: DnsSettings = DnsSettings(), inbound: InboundSettings = InboundSettings()): String {
        val trimmed = AmneziaConfigDecoder.normalizeInput(rawConfig).trim()
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) return sanitizeRawJson(trimmed)
        val parsed = ConfigParser.parse(trimmed) ?: return ""
        ConfigParser.restoreAdvancedFields(parsed)
        return buildCoreJson(parsed, bypassIran = true, minimal = false, enableTun = true, forPingTest = false)
    }

    fun buildCoreJson(
        parsed: ParsedConfig,
        bypassIran: Boolean = true,
        minimal: Boolean = false,
        enableTun: Boolean = true,
        forPingTest: Boolean = false,
        serverResolvedIp: String? = null
    ): String {
        ConfigParser.restoreAdvancedFields(parsed)
        val protoPre = parsed.protocol.lowercase().trim()
        val isPsiphonOnlyPre = protoPre == "psiphon-only" || parsed.mode.equals("psiphon-only", ignoreCase = true)
        if (!isPsiphonOnlyPre && (protoPre == "aether" || protoPre == "gool" ||
            (protoPre in listOf("warp", "masque", "masque-h2", "masque-http2", "warp-psiphon", "psiphon", "cfon", "oblivion") &&
                (com.example.vpnclient.core.AetherBridge.isBlankOrAutoHost(parsed.server) || parsed.port <= 0)))
        ) {
            val (resolvedHost, resolvedPort) = com.example.vpnclient.core.AetherBridge.resolveOrScanEndpoint(null, parsed)
            parsed.server = resolvedHost
            parsed.port = resolvedPort
        }
        val root = JSONObject()
        val serverHost = parsed.server.trim().removeSurrounding("[", "]")
        val candidateIp = (serverResolvedIp ?: DnsCleanResolver.resolveSystemIp(serverHost) ?: "").trim()
        val resolvedIp = if (isValidPublicIp(candidateIp)) candidateIp else ""

        val protoLower = parsed.protocol.lowercase().trim()
        val isPsiphonOnly = protoLower == "psiphon-only" || parsed.mode.equals("psiphon-only", ignoreCase = true)
        val isServerless = protoLower in listOf("serverless", "iran-serverless")
        val isDomainFronting = protoLower in listOf("domainfronting", "df", "mitm", "mitm-df")
        val hasMitmCertFiles = mitmCertPath.isNotBlank() && mitmKeyPath.isNotBlank() &&
            java.io.File(mitmCertPath).exists() && java.io.File(mitmKeyPath).exists()
        val isNativeXrayMitm = isDomainFronting && !forPingTest && !parsed.mode.equals("local-proxy", ignoreCase = true) && hasMitmCertFiles
        val isLocalMitmFronting = isDomainFronting && !isNativeXrayMitm && (parsed.uuid.isBlank() || parsed.uuid.lowercase() in listOf("mitm", "front", "auto", "serverless", "df", "domainfronting"))
        val isDnsTunnel = com.example.vpnclient.core.DnsTunnelLocalProxy.isDnsTunnelProtocol(protoLower)
        val isFirefoxVpn = protoLower in listOf("firefoxvpn", "fxvpn", "ffvpn")
        val isWarp = !isPsiphonOnly && protoLower in listOf("aether", "gool", "warp", "masque", "warp-masque", "masque-h2", "masque-http2", "warp-psiphon", "psiphon", "cfon", "oblivion")
        val isWireGuard = protoLower == "wireguard" || protoLower == "wg" || protoLower == "amneziawg" || protoLower == "awg" || isWarp
        val isTuic = protoLower == "tuic" || protoLower == "tuicv5"
        val isSsh3 = protoLower == "ssh3"
        val isTrustTunnel = protoLower == "trusttunnel" || protoLower == "tt"
        val isSudoku = protoLower == "sudoku"
        val isCallTunnel = protoLower == "calltunnel" || protoLower == "call"
        val isGooseRelay = protoLower == "gooserelay" || protoLower == "goose"
        val isHysteria2 = protoLower == "hysteria2" || protoLower == "hy2" || protoLower == "hysteria"
        val effectiveFakeDns = !forPingTest && enableFakeDns && enableTun && !isWireGuard
        val effectiveSniffing = enableSniffing || effectiveFakeDns || isServerless || isNativeXrayMitm
        val sniffRouteOnly = if (isServerless || isNativeXrayMitm) false else !effectiveFakeDns
        if (effectiveFakeDns) {
            root.put("fakedns", JSONArray().apply {
                put(JSONObject().apply {
                    put("ipPool", "198.18.0.0/15")
                    put("poolSize", 65535)
                })
                if (enableIpv6) {
                    put(JSONObject().apply {
                        put("ipPool", "fc00::/18")
                        put("poolSize", 65535)
                    })
                }
            })
        }

        if (!isWireGuard) {
            if (forPingTest && !isServerless && !isNativeXrayMitm && !isDnsTunnel) {
                // Ultra-fast lightweight DNS for real-delay ping: zero DoH blocking & zero geoip/geosite I/O
                root.put("dns", JSONObject().apply {
                    put("hosts", JSONObject().apply {
                        put("localhost", "127.0.0.1")
                        if (!serverHost.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$")) && !serverHost.contains(":") && resolvedIp.isNotBlank()) {
                            put(serverHost, resolvedIp)
                        }
                    })
                    put("servers", JSONArray().apply {
                        put("localhost")
                        put("1.1.1.1")
                        put("8.8.8.8")
                    })
                    put("queryStrategy", if (!enableIpv6) "UseIPv4" else "UseIP")
                    put("tag", "dns-module")
                })
            } else {
            root.put("dns", JSONObject().apply {
                put("hosts", JSONObject().apply {
                    put("domain:googleapis.cn", "googleapis.com")
                    put("localhost", "127.0.0.1")
                    put("127.0.0.1", "127.0.0.1")
                    put("dns.google", JSONArray().apply {
                        put("8.8.8.8")
                        put("8.8.4.4")
                        put("2001:4860:4860::8888")
                        put("2001:4860:4860::8844")
                    })
                    val cfDohIps = JSONArray().apply {
                        if (isServerless && isValidPublicIp(serverHost) && !serverHost.contains(":")) {
                            put(serverHost)
                        }
                        put("104.16.248.249")
                        put("104.16.249.249")
                        put("162.159.135.42")
                    }
                    put("cloudflare-dns.com", cfDohIps)
                    put("one.one.one.one", cfDohIps)
                    put("dns.adguard-dns.com", JSONArray().apply {
                        put("94.140.14.14")
                        put("94.140.15.15")
                    })
                    put("dns.quad9.net", JSONArray().apply { put("9.9.9.9") })
                    put("doh.opendns.com", JSONArray().apply { put("208.67.222.222") })
                    if (isNativeXrayMitm || isServerless) {
                        put("dns.redirect", JSONArray().apply { put("1.1.1.1"); put("1.0.0.1") })
                        put("google.redirect", "www.google.com")
                        put("fastly.redirect", "github.githubassets.com")
                        put("vercel.redirect", "nextjs.org")
                        put("cloudfront.redirect", "kubernetes.io")
                        put("netlify.redirect", "kubernetes.io")
                    }
                    if (!isServerless && !isNativeXrayMitm && !serverHost.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$")) && !serverHost.contains(":") && resolvedIp.isNotBlank()) {
                        put(serverHost, resolvedIp)
                    }
                })
                put("servers", JSONArray().apply {
                    if (effectiveFakeDns) {
                        put("fakedns")
                    }
                    if (isServerless) {
                        val userDoh = parsed.host.trim()
                        if (userDoh.startsWith("https://", true) &&
                            !userDoh.contains("://1.1.1.1/") &&
                            !userDoh.contains("://8.8.8.8/")
                        ) {
                            put(userDoh)
                        }
                        put("https://cloudflare-dns.com/dns-query")
                        put("https+local://cloudflare-dns.com/dns-query")
                        put("https://dns.adguard-dns.com/dns-query")
                        put("https+local://94.140.14.14/dns-query")
                        put("https://dns.google/dns-query")
                        put("tcp://8.8.8.8")
                        put("tcp://1.1.1.1")
                    } else {
                        if (remoteDns.isNotBlank()) {
                            put(remoteDns)
                        }
                        if (isDnsTunnel) {
                            put("tcp://1.1.1.1")
                            put("tcp://8.8.8.8")
                            put("https://1.1.1.1/dns-query")
                        } else {
                            if (isNativeXrayMitm || enableDohShield) {
                                put("https://cloudflare-dns.com/dns-query")
                                put("https://dns.google/dns-query")
                            }
                            put("1.1.1.1")
                            put("8.8.8.8")
                        }
                        if (enableIpv6) {
                            put("2001:4860:4860::8888")
                        }
                        if (!forPingTest && (domesticDns.isNotBlank() || bypassIran)) {
                            put(JSONObject().apply {
                                put("address", if (domesticDns.isNotBlank()) domesticDns else "1.1.1.1")
                                put("domains", JSONArray().apply {
                                    put("geosite:private")
                                    put("regexp:.*\\.ir$")
                                    put("regexp:.*\\.xn--mgba3a4f16a$")
                                })
                            })
                        }
                        if (!forPingTest && enableLocalDns) {
                            put("localhost")
                        }
                    }
                })
                put("disableFallback", false)
                put("disableFallbackIfMatch", false)
                put("queryStrategy", if (!enableIpv6) "UseIPv4" else "UseIP")
                put("tag", "dns-module")
            })
            }
        }
        val inbounds = JSONArray()
        if (!forPingTest) {
            val activeSocksPort = if (enableLocalProxy) localProxyPort.coerceIn(1024, 65535) else LOCAL_PROXY_PORT
            val listenAddr = if (allowLanSharing) "0.0.0.0" else "127.0.0.1"

            inbounds.put(JSONObject().apply {
                put("tag", "socks")
                put("listen", listenAddr)
                put("port", activeSocksPort)
                put("protocol", "socks")
                put("settings", JSONObject().apply {
                    put("auth", "noauth")
                    put("udp", true)
                    put("userLevel", 8)
                })
                put("sniffing", JSONObject().apply {
                    put("enabled", effectiveSniffing)
                    put("routeOnly", sniffRouteOnly)
                    put("destOverride", JSONArray().apply {
                        put("http")
                        put("tls")
                        if (isServerless) put("quic")
                        if (effectiveFakeDns) put("fakedns")
                    })
                })
            })
            if (allowLanSharing) {
                val lanHttpPort = when {
                    activeSocksPort != 10818 && activeSocksPort + 1 != 10809 && activeSocksPort < 65535 -> activeSocksPort + 1
                    activeSocksPort != 10818 -> 10818
                    else -> 10828
                }
                inbounds.put(JSONObject().apply {
                    put("tag", "lan-http")
                    put("listen", "0.0.0.0")
                    put("port", lanHttpPort)
                    put("protocol", "http")
                    put("settings", JSONObject().apply {
                        put("allowTransparent", false)
                        put("userLevel", 8)
                    })
                    put("sniffing", JSONObject().apply {
                        put("enabled", effectiveSniffing)
                        put("routeOnly", sniffRouteOnly)
                        put("destOverride", JSONArray().apply {
                            put("http")
                            put("tls")
                            if (isServerless) put("quic")
                            if (effectiveFakeDns) put("fakedns")
                        })
                    })
                })
            }
            if (isNativeXrayMitm && mitmCertPath.isNotBlank() && mitmKeyPath.isNotBlank() && java.io.File(mitmCertPath).exists() && java.io.File(mitmKeyPath).exists()) {
                inbounds.put(JSONObject().apply {
                    put("port", 11777)
                    put("listen", "127.0.0.1")
                    put("tag", "tls-decrypt-h211")
                    put("protocol", "tunnel")
                    put("settings", JSONObject().apply {
                        put("network", "tcp")
                        put("port", 443)
                        put("followRedirect", true)
                    })
                    put("streamSettings", JSONObject().apply {
                        put("security", "tls")
                        put("tlsSettings", JSONObject().apply {
                            put("alpn", JSONArray().apply { put("h2"); put("http/1.1") })
                            put("certificates", JSONArray().put(JSONObject().apply {
                                put("usage", "issue")
                                put("certificateFile", mitmCertPath)
                                put("keyFile", mitmKeyPath)
                            }))
                        })
                    })
                })
                inbounds.put(JSONObject().apply {
                    put("port", 11666)
                    put("listen", "127.0.0.1")
                    put("tag", "tls-decrypt-h11")
                    put("protocol", "tunnel")
                    put("settings", JSONObject().apply {
                        put("network", "tcp")
                        put("port", 443)
                        put("followRedirect", true)
                    })
                    put("streamSettings", JSONObject().apply {
                        put("security", "tls")
                        put("tlsSettings", JSONObject().apply {
                            put("alpn", JSONArray().apply { put("http/1.1") })
                            put("certificates", JSONArray().put(JSONObject().apply {
                                put("usage", "issue")
                                put("certificateFile", mitmCertPath)
                                put("keyFile", mitmKeyPath)
                            }))
                        })
                    })
                })
            }

            if (enableLocalDns && !isWireGuard) {
                inbounds.put(JSONObject().apply {
                    put("tag", "local-dns-in")
                    put("listen", "127.0.0.1")
                    put("port", 10853)
                    put("protocol", "dokodemo-door")
                    put("settings", JSONObject().apply {
                        put("address", if (domesticDns.isNotBlank()) domesticDns else "8.8.8.8")
                        put("network", "tcp,udp")
                        put("port", 53)
                    })
                })
            }
        }
        root.put("inbounds", inbounds)

        root.put("log", JSONObject().apply {
            put("loglevel", if (forPingTest) "none" else "info")
            if (!forPingTest && errorLogPath.isNotBlank()) {
                put("error", errorLogPath)
            }
        })

        val outbounds = JSONArray()
        val netLower = when {
            isHysteria2 -> "hysteria"
            isWireGuard -> "udp"
            else -> parsed.networkType.lowercase().trim().ifEmpty { "tcp" }
        }
        val secLower = when {
            isHysteria2 -> "tls"
            isWireGuard -> "none"
            else -> parsed.security.lowercase().trim().ifEmpty { "none" }
        }
        val effectiveHost = when {
            parsed.host.isNotBlank() -> parsed.host.trim()
            parsed.sni.isNotBlank() -> parsed.sni.trim()
            else -> serverHost
        }
        val effectiveSni = when {
            parsed.sni.isNotBlank() -> parsed.sni.trim()
            parsed.host.isNotBlank() -> parsed.host.trim()
            else -> serverHost
        }

        val hasCustomTcpMask = parsed.tcpMaskType.isNotBlank() && !parsed.tcpMaskType.equals("none", ignoreCase = true)
        val useFragment = (enableFragment || hasCustomTcpMask || (isDomainFronting && !isLocalMitmFronting && !isNativeXrayMitm)) && !isHysteria2 && !isWireGuard && !isServerless
        val dialAddress = if (resolvedIp.isNotBlank() && !serverHost.contains(":")) resolvedIp else serverHost

        val proxyOutbound = JSONObject().apply {
            put("tag", "proxy")

            when {
                isPsiphonOnly -> {
                    put("protocol", "socks")
                    put("settings", JSONObject().apply {
                        put("servers", JSONArray().put(JSONObject().apply {
                            put("address", "127.0.0.1")
                            put("port", parsed.port.takeIf { it in 1024..65535 } ?: 10820)
                            put("level", 8)
                        }))
                    })
                }
                isServerless || isNativeXrayMitm -> {
                    fun cleanFragRange(raw: String, fallback: String): String {
                        val t = raw.trim().removePrefix("/")
                        if (t.matches(Regex("^\\d{1,4}(-\\d{1,4})?$"))) return t
                        val nums = Regex("\\d+").findAll(t).mapNotNull { it.value.toIntOrNull() }.filter { it > 0 }.toList()
                        return when {
                            nums.size >= 2 -> "${minOf(nums[0], nums[1]).coerceIn(1, 500)}-${maxOf(nums[0], nums[1]).coerceIn(1, 1000)}"
                            nums.size == 1 -> "${nums[0].coerceIn(1, 500)}"
                            else -> fallback
                        }
                    }
                    val safePackets = parsed.mode.trim().lowercase().let {
                        if (it in listOf("tlshello", "1-1", "1-2", "1-3", "1-5")) it else "tlshello"
                    }
                    val safeLength = cleanFragRange(parsed.path, "10-20")
                    val safeInterval = cleanFragRange(parsed.serviceName, "10-20")
                    put("protocol", "freedom")
                    put("settings", JSONObject().apply {
                        put("domainStrategy", if (enableIpv6) "UseIP" else "UseIPv4")
                        if (!isNativeXrayMitm) {
                            put("fragment", JSONObject().apply {
                                put("packets", safePackets)
                                put("length", safeLength)
                                put("interval", safeInterval)
                                val msClean = parsed.shortId.trim().filter { it.isDigit() }
                                if (msClean.isNotEmpty() && (msClean.toIntOrNull() ?: 0) > 0) {
                                    put("maxSplit", msClean)
                                }
                            })
                            if (parsed.allowInsecure) {
                                put("noises", JSONArray().apply {
                                    put(JSONObject().apply {
                                        put("type", "rand")
                                        put("packet", "10-20")
                                        put("delay", "10-16")
                                    })
                                })
                            }
                        }
                    })
                    put("streamSettings", JSONObject().apply {
                        put("sockopt", JSONObject().apply {
                            put("tcpNoDelay", true)
                            put("tcpKeepAliveIdle", 100)
                            put("domainStrategy", if (enableIpv6) "UseIP" else "UseIPv4")
                        })
                    })
                }
                isLocalMitmFronting -> {
                    val mitmPort = com.example.vpnclient.core.DpiBypassLocalProxy.activeLocalPort.takeIf { it > 0 } ?: 10810
                    put("protocol", "socks")
                    put("settings", JSONObject().apply {
                        put("servers", JSONArray().put(JSONObject().apply {
                            put("address", "127.0.0.1")
                            put("port", mitmPort)
                            put("level", 8)
                        }))
                    })
                }
                isFirefoxVpn -> {
                    val fxPort = com.example.vpnclient.core.FirefoxVpnEngine.activeLocalPort.takeIf { it > 0 } ?: com.example.vpnclient.core.FirefoxVpnEngine.LOCAL_FX_SOCKS_PORT
                    put("protocol", "socks")
                    put("settings", JSONObject().apply {
                        put("servers", JSONArray().put(JSONObject().apply {
                            put("address", "127.0.0.1")
                            put("port", fxPort)
                            put("level", 8)
                        }))
                    })
                }
                isDnsTunnel -> {
                    val dnsPort = com.example.vpnclient.core.DnsTunnelLocalProxy.activeLocalPort.takeIf { it > 0 } ?: 10809
                    put("protocol", "socks")
                    put("settings", JSONObject().apply {
                        put("servers", JSONArray().put(JSONObject().apply {
                            put("address", "127.0.0.1")
                            put("port", dnsPort)
                            put("level", 8)
                        }))
                    })
                }
                isWireGuard -> {
                    put("protocol", "wireguard")
                    val addrArr = JSONArray()
                    var hasV6Addr = false
                    ConfigParser.sanitizeWgAddresses(parsed.wgLocalAddress).split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { a ->
                        val cidr = if (a.contains("/")) a else if (a.contains(":")) "$a/128" else "$a/32"
                        if (cidr.contains(":")) hasV6Addr = true
                        addrArr.put(cidr)
                    }
                    val isAwg = protoLower == "amneziawg" || protoLower == "awg"
                    if (addrArr.length() == 0) addrArr.put(if (isAwg) "10.8.1.2/32" else "172.16.0.2/32")
                    if (!hasV6Addr && isWarp && enableIpv6) {
                        addrArr.put("fd01:5ca1:ab1e:8a36:df92:102a:9602:2999/128")
                        hasV6Addr = true
                    }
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
                    val awgPort = com.example.vpnclient.core.AwgLocalProxy.activeLocalPort
                    val cleanEpHost = dialAddress.ifBlank { serverHost }.removeSurrounding("[", "]")
                    val targetPort = parsed.port.takeIf { it in 1..65535 } ?: if (isWarp) 443 else 51820
                    val defaultEp = if (cleanEpHost.contains(":")) "[$cleanEpHost]:$targetPort" else "$cleanEpHost:$targetPort"
                    val epStr = if (isAwg && awgPort > 0) "127.0.0.1:$awgPort" else defaultEp
                    val peerPub = normalizeWgBase64Key(parsed.publicKey).ifBlank {
                        if (isWarp) "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" else parsed.publicKey.trim()
                    }
                    val cleanSecretKey = normalizeWgBase64Key(parsed.uuid).ifBlank {
                        com.example.vpnclient.core.AetherBridge.generateKeyPairBase64().first
                    }
                    val cleanPsk = normalizeWgBase64Key(parsed.wgPresharedKey)
                    val cpaMax = AmneziaConfigDecoder.parseRangeBounds(parsed.awgContentPaddingAddition)?.second?.coerceIn(0, 128) ?: 0
                    val safeWgMtu = if (isAwg) minOf(parsed.wgMtu, 1380 - parsed.awgS4.coerceIn(0, 100) - cpaMax).coerceIn(1280, 1360) else parsed.wgMtu.coerceIn(1280, 1420)
                    val safeKeepAlive = AmneziaConfigDecoder.pickRangeInt(parsed.awgPersistentKeepaliveRange, parsed.wgKeepAlive).coerceIn(5, 300)
                    put("settings", JSONObject().apply {
                        put("noKernelTun", true)
                        put("secretKey", cleanSecretKey)
                        put("address", addrArr)
                        put("mtu", safeWgMtu)
                        put("domainStrategy", if (hasV6Addr && enableIpv6) "ForceIP" else "ForceIPv4")
                        if (resArr.length() == 3) put("reserved", resArr)
                        put("peers", JSONArray().put(JSONObject().apply {
                            put("publicKey", peerPub)
                            put("endpoint", epStr)
                            if (cleanPsk.isNotBlank()) {
                                put("preSharedKey", cleanPsk)
                            }
                            put("keepAlive", safeKeepAlive)
                            put("allowedIPs", JSONArray().apply {
                                put("0.0.0.0/0")
                                if (hasV6Addr && enableIpv6) put("::/0")
                            })
                        }))
                    })
                }
                isHysteria2 -> {
                    put("protocol", "hysteria")
                    put("settings", JSONObject().apply {
                        put("version", 2)
                        put("address", dialAddress)
                        put("port", parsed.port.takeIf { it in 1..65535 } ?: 443)
                    })
                    put("mux", JSONObject().apply {
                        put("enabled", false)
                        put("concurrency", -1)
                    })
                }
                protoLower == "vmess" -> {
                    put("protocol", "vmess")
                    put("settings", JSONObject().apply {
                        put("vnext", JSONArray().put(JSONObject().apply {
                            put("address", dialAddress)
                            put("port", parsed.port.takeIf { it in 1..65535 } ?: 443)
                            put("users", JSONArray().put(JSONObject().apply {
                                put("id", parsed.uuid.trim())
                                put("alterId", 0)
                                put("security", if (parsed.encryption.isNotBlank() && parsed.encryption != "none") parsed.encryption.trim() else "auto")
                                put("level", 8)
                            }))
                        }))
                    })
                }
                protoLower == "trojan" -> {
                    put("protocol", "trojan")
                    put("settings", JSONObject().apply {
                        put("servers", JSONArray().put(JSONObject().apply {
                            put("address", dialAddress)
                            put("port", parsed.port.takeIf { it in 1..65535 } ?: 443)
                            put("password", parsed.uuid.trim())
                            put("level", 8)
                        }))
                    })
                }
                protoLower == "shadowsocks" || protoLower == "ss" -> {
                    put("protocol", "shadowsocks")
                    put("settings", JSONObject().apply {
                        put("servers", JSONArray().put(JSONObject().apply {
                            put("address", dialAddress)
                            put("port", parsed.port.takeIf { it in 1..65535 } ?: 443)
                            put("method", if (parsed.encryption.isNotBlank() && parsed.encryption != "none") parsed.encryption.trim() else "chacha20-ietf-poly1305")
                            put("password", parsed.uuid.trim())
                            put("level", 8)
                        }))
                    })
                }
                protoLower == "socks" || protoLower == "socks5" || protoLower == "http" || protoLower == "https" -> {
                    put("protocol", if (protoLower.startsWith("http")) "http" else "socks")
                    put("settings", JSONObject().apply {
                        put("servers", JSONArray().put(JSONObject().apply {
                            put("address", dialAddress)
                            put("port", parsed.port.takeIf { it in 1..65535 } ?: 1080)
                            if (parsed.uuid.isNotBlank()) {
                                put("users", JSONArray().put(JSONObject().apply {
                                    put("user", parsed.uuid.trim())
                                    put("pass", if (parsed.encryption == "none") "" else parsed.encryption.trim())
                                    put("level", 8)
                                }))
                            }
                        }))
                    })
                }
                else -> {
                    put("protocol", "vless")
                    put("settings", JSONObject().apply {
                        put("vnext", JSONArray().put(JSONObject().apply {
                            put("address", dialAddress)
                            put("port", parsed.port.takeIf { it in 1..65535 } ?: 443)
                            put("users", JSONArray().put(JSONObject().apply {
                                put("id", parsed.uuid.trim().ifBlank { "00000000-0000-0000-0000-000000000000" })
                                put("encryption", parsed.encryption.trim().ifBlank { "none" })
                                if (parsed.flow.isNotBlank()) {
                                    put("flow", parsed.flow.trim())
                                }
                                put("level", 8)
                            }))
                        }))
                    })
                    if (enableMux && parsed.flow.isBlank()) {
                        put("mux", JSONObject().apply {
                            put("enabled", true)
                            put("concurrency", muxConcurrency)
                            put("xudpConcurrency", muxXudpConcurrency)
                            put("xudpProxyUDP443", muxQuicHandling)
                        })
                    }
                }
            }

            if (!isWireGuard && !isPsiphonOnly && !isDnsTunnel && !isFirefoxVpn && !isServerless && !isLocalMitmFronting && !isNativeXrayMitm) {
                val actualNet = when {
                    isHysteria2 -> "hysteria"
                    isSsh3 || isTrustTunnel || isSudoku || isGooseRelay -> if (netLower in listOf("ws", "grpc", "kcp", "mkcp", "httpupgrade")) netLower else "xhttp"
                    isCallTunnel -> if (netLower in listOf("xhttp", "ws", "grpc")) netLower else "kcp"
                    netLower == "mkcp" -> "kcp"
                    netLower == "xdrive" || netLower == "splithttp" -> "xhttp"
                    else -> netLower
                }

                val streamSettings = JSONObject().apply {
                    put("network", actualNet)
                    put("security", if (secLower == "reality" && parsed.publicKey.isBlank()) "tls" else secLower)

                    when (actualNet) {
                        "tcp" -> {
                            val isHttpObfs = parsed.tcpHeaderType.equals("http", ignoreCase = true) || parsed.mode.equals("http", ignoreCase = true)
                            if (parsed.acceptProxyProtocol || isHttpObfs) {
                                put("tcpSettings", JSONObject().apply {
                                    if (parsed.acceptProxyProtocol) {
                                        put("acceptProxyProtocol", true)
                                    }
                                    if (isHttpObfs) {
                                        val pathArr = JSONArray()
                                        val rawP = if (parsed.path.isNotBlank()) parsed.path else "/"
                                        rawP.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { p ->
                                            pathArr.put(if (p.startsWith("/")) p else "/$p")
                                        }
                                        if (pathArr.length() == 0) pathArr.put("/")

                                        val hostArr = JSONArray()
                                        if (effectiveHost.isNotBlank()) {
                                            effectiveHost.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { h -> hostArr.put(h) }
                                        } else {
                                            hostArr.put("www.cloudflare.com")
                                        }

                                        put("header", JSONObject().apply {
                                            put("type", "http")
                                            put("request", JSONObject().apply {
                                                put("version", "1.1")
                                                put("method", parsed.httpMethod.trim().ifBlank { "GET" }.uppercase())
                                                put("path", pathArr)
                                                put("headers", JSONObject().apply {
                                                    put("Host", hostArr)
                                                    put("User-Agent", JSONArray().apply {
                                                        put("Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36")
                                                        put("Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1")
                                                    })
                                                    put("Accept-Encoding", JSONArray().put("gzip, deflate"))
                                                    put("Connection", JSONArray().put("keep-alive"))
                                                    put("Pragma", "no-cache")
                                                })
                                            })
                                        })
                                    }
                                })
                            }
                        }
                        "hysteria" -> {
                            put("hysteriaSettings", JSONObject().apply {
                                put("version", 2)
                                put("auth", parsed.uuid.trim())
                            })
                        }
                        "kcp" -> {
                            val hdrType = parsed.mode.trim().lowercase().let {
                                if (it in listOf("none", "srtp", "utp", "wechat-video", "dtls", "wireguard")) it
                                else if (isCallTunnel) "wechat-video"
                                else "none"
                            }
                            val kcpSeed = parsed.serviceName.trim().ifBlank { parsed.path.trim().removePrefix("/") }
                            put("kcpSettings", JSONObject().apply {
                                put("mtu", 1350)
                                put("tti", if (isCallTunnel) 20 else 30)
                                put("uplinkCapacity", if (isCallTunnel) 20 else 12)
                                put("downlinkCapacity", 100)
                                put("congestion", true)
                                put("readBufferSize", 4)
                                put("writeBufferSize", 4)
                                put("header", JSONObject().apply {
                                    put("type", hdrType)
                                })
                                if (kcpSeed.isNotEmpty()) {
                                    put("seed", kcpSeed)
                                }
                            })
                        }
                        "ws" -> {
                            put("wsSettings", JSONObject().apply {
                                put("path", if (parsed.path.isNotBlank()) parsed.path else "/")
                                if (effectiveHost.isNotBlank()) {
                                    put("headers", JSONObject().apply { put("Host", effectiveHost) })
                                }
                            })
                        }
                        "grpc" -> {
                            put("grpcSettings", JSONObject().apply {
                                put("serviceName", if (parsed.serviceName.isNotBlank()) parsed.serviceName.trim() else parsed.path.removePrefix("/"))
                                put("multiMode", parsed.mode.equals("multi", ignoreCase = true))
                            })
                        }
                        "httpupgrade" -> {
                            put("httpupgradeSettings", JSONObject().apply {
                                if (effectiveHost.isNotBlank()) put("host", effectiveHost)
                                put("path", if (parsed.path.isNotBlank()) parsed.path else "/")
                            })
                        }
                        "xhttp" -> {
                            val isXDrive = netLower == "xdrive"
                            val defaultPath = when {
                                isXDrive -> "/xdrive/v1/sync"
                                isSsh3 -> "/ssh3"
                                isTrustTunnel -> "/trusttunnel"
                                isSudoku -> "/sudoku"
                                isGooseRelay -> "/goose-relay"
                                else -> "/"
                            }
                            val xMode = parsed.mode.trim().let {
                                if (it in listOf("auto", "packet-up", "stream-up", "stream-one")) it
                                else if (isSsh3) "stream-one"
                                else if (isXDrive || isSudoku) "packet-up"
                                else "auto"
                            }
                            put("xhttpSettings", JSONObject().apply {
                                if (effectiveHost.isNotBlank()) put("host", effectiveHost)
                                put("path", if (parsed.path.isNotBlank()) parsed.path else defaultPath)
                                if (parsed.mode.isNotBlank() || isSsh3 || isXDrive || isSudoku) {
                                    put("mode", xMode)
                                }
                            })
                        }
                    }

                    if (secLower == "tls" || (secLower == "reality" && parsed.publicKey.isBlank())) {
                        put("tlsSettings", JSONObject().apply {
                            put("serverName", effectiveSni)
                            val alpnArray = JSONArray()
                            if (isHysteria2) {
                                alpnArray.put("h3")
                            } else if (parsed.alpn.isNotBlank()) {
                                parsed.alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { alpnArray.put(it) }
                            } else {
                                alpnArray.put("h2")
                                alpnArray.put("http/1.1")
                            }
                            put("alpn", alpnArray)
                            if (!isHysteria2) {
                                val fpTrim = parsed.fingerPrint.trim()
                                if (!fpTrim.equals("none", ignoreCase = true)) {
                                    put("fingerprint", if (fpTrim.isNotBlank()) fpTrim else "chrome")
                                }
                            }
                            if (parsed.cipherSuites.isNotBlank()) {
                                val resolvedCs = if (parsed.cipherSuites.equals("semi-python", ignoreCase = true)) {
                                    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"
                                } else parsed.cipherSuites.trim()
                                put("cipherSuites", resolvedCs)
                            }
                            if (parsed.curvePreferences.isNotBlank()) {
                                val cpArr = JSONArray()
                                parsed.curvePreferences.split(":", ",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { cpArr.put(it) }
                                if (cpArr.length() > 0) put("curvePreferences", cpArr)
                            }
                            if (parsed.enableSessionResumption) {
                                put("enableSessionResumption", true)
                            }
                            if (parsed.ech.isNotBlank()) {
                                put("echConfigList", parsed.ech.trim())
                            }
                            if (parsed.allowInsecure) {
                                put("allowInsecure", true)
                            }
                        })
                    } else if (secLower == "reality") {
                        put("realitySettings", JSONObject().apply {
                            put("show", false)
                            put("serverName", effectiveSni)
                            put("fingerprint", if (parsed.fingerPrint.isNotBlank()) parsed.fingerPrint.trim() else "chrome")
                            put("publicKey", parsed.publicKey.trim())
                            put("shortId", parsed.shortId.trim())
                            put("spiderX", if (parsed.spiderX.isNotBlank()) parsed.spiderX.trim() else "/")
                        })
                    }

                    val hasSockoptCustom = useFragment ||
                        parsed.dialMode.isNotBlank() ||
                        (parsed.tcpUserTimeout > 0 && actualNet == "tcp") ||
                        !parsed.sockoptTcpNoDelay ||
                        parsed.sockoptTcpFastOpen ||
                        parsed.sockoptTcpMptcp ||
                        parsed.sockoptKeepAliveIdle > 0 ||
                        parsed.sockoptDomainStrategy.isNotBlank()

                    if (hasSockoptCustom) {
                        put("sockopt", JSONObject().apply {
                            if (useFragment) put("dialerProxy", "fragment")
                            put("tcpNoDelay", parsed.sockoptTcpNoDelay)
                            if (parsed.sockoptTcpFastOpen) put("tcpFastOpen", true)
                            if (parsed.sockoptTcpMptcp) put("tcpMptcp", true)
                            if (parsed.sockoptKeepAliveIdle > 0) put("tcpKeepAliveIdle", parsed.sockoptKeepAliveIdle)
                            if (parsed.sockoptDomainStrategy.isNotBlank()) put("domainStrategy", parsed.sockoptDomainStrategy.trim())
                            // dialMode omitted for official Xray-core v26 schema compatibility
                            if (parsed.tcpUserTimeout > 0 && actualNet == "tcp") put("tcpUserTimeout", parsed.tcpUserTimeout)
                        })
                    }
                }
                put("streamSettings", streamSettings)
            }
        }
        if (parsed.finalMaskJson.isNotBlank()) {
            try {
                val fmObj = JSONObject(parsed.finalMaskJson.trim())
                val ss = proxyOutbound.optJSONObject("streamSettings") ?: JSONObject().also {
                    proxyOutbound.put("streamSettings", it)
                }
                val existingFm = ss.optJSONObject("finalmask")
                if (existingFm != null) {
                    fmObj.optJSONArray("tcp")?.let { existingFm.put("tcp", it) }
                    fmObj.optJSONArray("udp")?.let { existingFm.put("udp", it) }
                    ss.put("finalmask", existingFm)
                } else {
                    ss.put("finalmask", fmObj)
                }
            } catch (_: Throwable) {}
        }
        outbounds.put(proxyOutbound)

        if (isServerless) {
            outbounds.put(JSONObject().apply {
                put("tag", "dns-frag")
                put("protocol", "freedom")
                put("settings", JSONObject().apply {
                    put("domainStrategy", "AsIs")
                    put("fragment", JSONObject().apply {
                        put("packets", "tlshello")
                        put("length", "10-20")
                        put("interval", "1-5")
                    })
                })
                put("streamSettings", JSONObject().apply {
                    put("sockopt", JSONObject().apply {
                        put("tcpNoDelay", true)
                        put("domainStrategy", "AsIs")
                    })
                })
            })
        }

        if (useFragment) {
            outbounds.put(JSONObject().apply {
                put("protocol", "freedom")
                put("tag", "fragment")
                put("settings", JSONObject().apply {
                    put("domainStrategy", "AsIs")
                    put("fragment", JSONObject().apply {
                        val usePkts = if (hasCustomTcpMask) parsed.tcpMaskType.trim() else fragmentPackets.ifEmpty { "tlshello" }
                        val useLen = if (hasCustomTcpMask) parsed.tcpMaskLength.trim().ifEmpty { "10-20" } else fragmentLength.ifEmpty { "10-20" }
                        val useInt = if (hasCustomTcpMask) parsed.tcpMaskInterval.trim().ifEmpty { "10-20" } else fragmentInterval.ifEmpty { "10-20" }
                        put("packets", usePkts)
                        put("length", useLen)
                        put("interval", useInt)
                        if (fragmentMaxSplit.isNotBlank()) {
                            put("maxSplit", fragmentMaxSplit)
                        }
                    })
                })
                put("streamSettings", JSONObject().apply {
                    put("sockopt", JSONObject().apply {
                        put("tcpNoDelay", true)
                    })
                })
            })
        }

        outbounds.put(JSONObject().apply {
            put("protocol", "freedom")
            put("tag", "direct")
            put("settings", JSONObject().apply {
                put("domainStrategy", when {
                    !enableIpv6 -> "UseIPv4"
                    preferIpv6 -> "UseIPv6v4"
                    else -> "UseIPv4v6"
                })
            })
        })

        outbounds.put(JSONObject().apply {
            put("protocol", "blackhole")
            put("tag", "block")
            put("settings", JSONObject().apply {
                put("response", JSONObject().apply { put("type", "http") })
            })
        })

        if (!isWireGuard) {
            outbounds.put(JSONObject().apply {
                put("protocol", "dns")
                put("tag", "dns-out")
                put("settings", JSONObject().apply {
                    // Xray v26: nonIPQuery migrated to routing rules
                })
            })
        }

        if (isNativeXrayMitm) {
            fun buildMitmRepackOutbound(tagName: String, redirectTarget: String, frontSni: String, verifyList: String): JSONObject {
                return JSONObject().apply {
                    put("tag", tagName)
                    put("protocol", "freedom")
                    put("settings", JSONObject().apply {
                        if (redirectTarget.isNotBlank()) put("redirect", redirectTarget)
                    })
                    put("streamSettings", JSONObject().apply {
                        put("security", "tls")
                        put("tlsSettings", JSONObject().apply {
                            put("serverName", frontSni)
                            put("verifyPeerCertByName", verifyList)
                            put("alpn", JSONArray().put("fromMitM"))
                            put("fingerprint", "chrome")
                        })
                        put("sockopt", JSONObject().apply {
                            put("domainStrategy", "ForceIP")
                            put("happyEyeballs", JSONObject().apply {
                                put("tryDelayMs", 300)
                                put("prioritizeIPv6", false)
                                put("interleave", 4)
                                put("maxConcurrentTry", 20)
                            })
                        })
                    })
                }
            }

            outbounds.put(JSONObject().apply {
                put("tag", "redirect-out-h211")
                put("protocol", "freedom")
                put("settings", JSONObject().apply { put("redirect", "127.0.0.1:11777") })
            })
            outbounds.put(JSONObject().apply {
                put("tag", "redirect-out-h11")
                put("protocol", "freedom")
                put("settings", JSONObject().apply { put("redirect", "127.0.0.1:11666") })
            })
            outbounds.put(buildMitmRepackOutbound("tls-repack-frommitm", "", "fromMitM", "fromMitM"))
            outbounds.put(buildMitmRepackOutbound(
                "tls-repack-dns", "1.1.1.1:443", "www.microsoft.com",
                "fromMitM,www.microsoft.com,www.google.com,dns.google,cloudflare-dns.com,one.one.one.one"
            ))
            outbounds.put(buildMitmRepackOutbound(
                "tls-repack-google", "www.google.com:443", "www.google.com",
                "fromMitM,www.google.com,*.google.com,youtube.com,*.youtube.com,googlevideo.com,*.googlevideo.com,dns.google"
            ))
            outbounds.put(buildMitmRepackOutbound(
                "tls-repack-meta", "www.google.com:443", "www.microsoft.com",
                "fromMitM,www.google.com,www.microsoft.com,www.whatsapp.com,www.facebook.com,www.ar.meta.com,www.fb.com,www.whatsapp.net,www.atlassolutions.com,www.secure.facebook.com,www.extern.facebook.com,www.internet.org,www.oculus.com,www.wit.ai,www.facebook-dns.com,www.instagram.com,www.meta.com,www.external-disputes.meta.com,www.fbe2e.com,www.cloud.x2p.facebook.net,www.secure.latest.facebook.com,*.facebook.com,*.instagram.com,*.whatsapp.com,*.whatsapp.net,*.fbcdn.net,*.cdninstagram.com"
            ))
            outbounds.put(buildMitmRepackOutbound(
                "tls-repack-fastly", "github.githubassets.com:443", "github.githubassets.com",
                "fromMitM,www.python.org,*.python.org,pypi.org,fastly.com,www.fastly.com,developer.fastly.com,*.fastly.net,reddit.com,*.reddit.com,redd.it,githubassets.com,github.com,github.io,githubusercontent.com,github.githubassets.com"
            ))
            outbounds.put(buildMitmRepackOutbound(
                "tls-repack-vercel", "nextjs.org:443", "nextjs.org",
                "fromMitM,nextjs.org,*.vercel.app,*.vercel.com"
            ))
            outbounds.put(buildMitmRepackOutbound(
                "tls-repack-cloudfront", "kubernetes.io:443", "kubernetes.io",
                "fromMitM,kubernetes.io,*.cloudfront.net,*.netlify.app"
            ))
            val customFrontSni = parsed.sni.trim().ifBlank { "www.google.com" }
            val customDialTarget = parsed.server.trim().ifBlank { customFrontSni } + ":${parsed.port.takeIf { it in 1..65535 } ?: 443}"
            val customVerify = listOf("fromMitM", customFrontSni, parsed.host.trim()).filter { it.isNotBlank() }.distinct().joinToString(",")
            outbounds.put(buildMitmRepackOutbound("tls-repack-custom", customDialTarget, customFrontSni, customVerify))
        }
        root.put("outbounds", outbounds)

        if (forPingTest) {
            // Minimal policy & routing for instant VLESS/VMess/Trojan/SS ping (skips loading 12MB geoip.dat/geosite.dat!)
            root.put("policy", JSONObject().apply {
                put("levels", JSONObject().apply {
                    put("8", JSONObject().apply {
                        put("connIdle", 10)
                        put("downlinkOnly", 1)
                        put("handshake", 3)
                        put("uplinkOnly", 1)
                    })
                })
            })
            root.put("routing", JSONObject().apply {
                put("domainStrategy", "AsIs")
                put("rules", JSONArray().apply {
                    put(JSONObject().apply {
                        put("type", "field")
                        put("network", "tcp,udp")
                        put("outboundTag", "proxy")
                    })
                })
            })
            return root.toString()
        }

        root.put("policy", JSONObject().apply {
            put("levels", JSONObject().apply {
                put("8", JSONObject().apply {
                    put("connIdle", 300)
                    put("downlinkOnly", 1)
                    put("handshake", 4)
                    put("uplinkOnly", 1)
                })
            })
            put("system", JSONObject().apply {
                put("statsOutboundUplink", true)
                put("statsOutboundDownlink", true)
            })
        })

        root.put("routing", JSONObject().apply {
            put("domainStrategy", if (isWireGuard) "AsIs" else routingDomainStrategy)
            val rules = JSONArray()

            if (!isWireGuard) {
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("inboundTag", JSONArray().put("dns-module"))
                    put("outboundTag", when { isNativeXrayMitm -> "redirect-out-h211"; isServerless -> "dns-frag"; else -> "proxy" })
                })
            }

            if (isServerless || isNativeXrayMitm) {
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("ip", JSONArray().apply {
                        put("10.10.34.0/24")
                        put("2001:4188:2:600::/64")
                    })
                    put("outboundTag", "block")
                })
            }

            if (isNativeXrayMitm) {
                val preset = parsed.spiderX.trim().lowercase().ifBlank { "all" }
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("inboundTag", JSONArray().apply { put("tls-decrypt-h211"); put("tls-decrypt-h11") })
                    put("domain", JSONArray().put("domain:khanacademy.org"))
                    put("outboundTag", "direct")
                })
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("inboundTag", JSONArray().put("tls-decrypt-h11"))
                    put("outboundTag", "tls-repack-google")
                })
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("inboundTag", JSONArray().put("tls-decrypt-h211"))
                    put("ip", JSONArray().apply {
                        put("8.8.8.8"); put("8.8.4.4")
                        put("2001:4860:4860::8888"); put("2001:4860:4860::8844")
                        put("1.1.1.1"); put("1.0.0.1")
                        put("2606:4700:4700::1111"); put("2606:4700:4700::1001")
                    })
                    put("outboundTag", "tls-repack-dns")
                })
                if (preset == "all" || preset == "google") {
                    rules.put(JSONObject().apply {
                        put("type", "field")
                        put("inboundTag", JSONArray().apply { put("tls-decrypt-h211"); put("tls-decrypt-h11") })
                        put("domain", JSONArray().apply { put("geosite:youtube"); put("geosite:google") })
                        put("outboundTag", "tls-repack-google")
                    })
                }
                if (preset == "all" || preset == "meta") {
                    rules.put(JSONObject().apply {
                        put("type", "field")
                        put("inboundTag", JSONArray().apply { put("tls-decrypt-h211"); put("tls-decrypt-h11") })
                        put("domain", JSONArray().apply {
                            put("domain:instagram.com"); put("domain:cdninstagram.com")
                            put("domain:facebook.com"); put("domain:fbcdn.net")
                            put("domain:whatsapp.com"); put("domain:whatsapp.net"); put("geosite:meta")
                        })
                        put("outboundTag", "tls-repack-meta")
                    })
                }
                if (preset == "all" || preset == "fastly") {
                    rules.put(JSONObject().apply {
                        put("type", "field")
                        put("inboundTag", JSONArray().apply { put("tls-decrypt-h211"); put("tls-decrypt-h11") })
                        put("domain", JSONArray().apply {
                            put("geosite:fastly"); put("geosite:reddit")
                            put("domain:reddit.com"); put("domain:redd.it")
                            put("domain:cnn.com"); put("domain:buzzfeed.com")
                        })
                        put("outboundTag", "tls-repack-fastly")
                    })
                    rules.put(JSONObject().apply {
                        put("type", "field")
                        put("inboundTag", JSONArray().put("tls-decrypt-h211"))
                        put("ip", JSONArray().put("geoip:fastly"))
                        put("outboundTag", "tls-repack-fastly")
                    })
                }
                if (preset == "all" || preset == "vercel") {
                    rules.put(JSONObject().apply {
                        put("type", "field")
                        put("inboundTag", JSONArray().apply { put("tls-decrypt-h211"); put("tls-decrypt-h11") })
                        put("domain", JSONArray().apply { put("domain:vercel.app"); put("domain:vercel.com") })
                        put("outboundTag", "tls-repack-vercel")
                    })
                }
                if (preset == "all" || preset == "cloudfront") {
                    rules.put(JSONObject().apply {
                        put("type", "field")
                        put("inboundTag", JSONArray().apply { put("tls-decrypt-h211"); put("tls-decrypt-h11") })
                        put("domain", JSONArray().apply { put("domain:netlify.app"); put("domain:netlify.com") })
                        put("outboundTag", "tls-repack-cloudfront")
                    })
                }
                if (parsed.host.isNotBlank()) {
                    rules.put(JSONObject().apply {
                        put("type", "field")
                        put("inboundTag", JSONArray().apply { put("tls-decrypt-h211"); put("tls-decrypt-h11") })
                        put("domain", JSONArray().put(parsed.host.trim()))
                        put("outboundTag", "tls-repack-custom")
                    })
                }
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("inboundTag", JSONArray().apply { put("tls-decrypt-h211"); put("tls-decrypt-h11") })
                    put("outboundTag", "tls-repack-frommitm")
                })

                if (preset == "all" || preset == "google") {
                    rules.put(JSONObject().apply {
                        put("type", "field")
                        put("inboundTag", JSONArray().apply { if (enableTun) put("tun"); put("socks"); put("socks-in") })
                        put("network", "tcp")
                        put("port", "443")
                        put("domain", JSONArray().put("domain:googlevideo.com"))
                        put("outboundTag", "redirect-out-h11")
                    })
                }

                val mitmDomains = JSONArray().apply {
                    if (preset == "all" || preset == "google") { put("geosite:youtube"); put("geosite:google") }
                    if (preset == "all" || preset == "meta") {
                        put("domain:instagram.com"); put("domain:cdninstagram.com")
                        put("domain:facebook.com"); put("domain:fbcdn.net")
                        put("domain:whatsapp.com"); put("domain:whatsapp.net"); put("geosite:meta")
                    }
                    if (preset == "all" || preset == "fastly") {
                        put("geosite:fastly"); put("geosite:reddit")
                        put("domain:reddit.com"); put("domain:redd.it")
                        put("domain:cnn.com"); put("domain:buzzfeed.com")
                    }
                    if (preset == "all" || preset == "vercel") { put("domain:vercel.app"); put("domain:vercel.com") }
                    if (preset == "all" || preset == "cloudfront") { put("domain:netlify.app"); put("domain:netlify.com") }
                    if (parsed.host.isNotBlank()) put(parsed.host.trim())
                }
                if (mitmDomains.length() > 0) {
                    rules.put(JSONObject().apply {
                        put("type", "field")
                        put("inboundTag", JSONArray().apply { if (enableTun) put("tun"); put("socks"); put("socks-in") })
                        put("network", "tcp")
                        put("port", "443")
                        put("domain", mitmDomains)
                        put("outboundTag", "redirect-out-h211")
                    })
                }
                if (preset == "all" || preset == "fastly") {
                    rules.put(JSONObject().apply {
                        put("type", "field")
                        put("inboundTag", JSONArray().apply { if (enableTun) put("tun"); put("socks"); put("socks-in") })
                        put("network", "tcp")
                        put("port", "443")
                        put("ip", JSONArray().put("geoip:fastly"))
                        put("outboundTag", "redirect-out-h211")
                    })
                }
            }

            if (!forPingTest) {
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("inboundTag", JSONArray().apply {
                        if (enableTun) put("tun")
                        put("socks")
                        put("socks-in")
                        if (allowLanSharing) put("lan-http")
                        if (enableLocalDns && !isWireGuard) put("local-dns-in")
                    })
                    put("port", "53")
                    put("outboundTag", if (isWireGuard || (!isDnsTunnel && !isServerless && !isNativeXrayMitm && !enableLocalDns && !enableFakeDns)) "proxy" else "dns-out")
                })
            }

                  if (!enableIpv6 && !forPingTest) {
        rules.put(JSONObject().apply {
          put("type", "field")
          put("ip", JSONArray().put("::/0"))
          put("outboundTag", "block")
        })
      }
      if (enableKillSwitch && !forPingTest && !isWireGuard) {
        rules.put(JSONObject().apply {
          put("type", "field")
          put("port", "853")
          put("outboundTag", "proxy")
        })
      }
      if ((ruleBlockUdp443 || (isServerless && !parsed.allowInsecure)) && !isHysteria2 && !isWireGuard) {
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("network", "udp")
                    put("port", "443")
                    put("outboundTag", "block")
                })
            }
            if (ruleBlockAds && !forPingTest) {
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("domain", JSONArray().put("geosite:category-ads-all"))
                    put("outboundTag", "block")
                })
            }
            if (ruleGoogleGeosite) {
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("domain", JSONArray().put("geosite:google"))
                    put("outboundTag", "proxy")
                })
            }

            if (rulePrivateGeoip || bypassIran) {
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("ip", JSONArray().apply {
                        put("127.0.0.0/8")
                        put("192.168.0.0/16")
                        put("169.254.0.0/16")
                        if (!isWireGuard) {
                            put("geoip:private")
                            put("10.0.0.0/8")
                            put("172.16.0.0/12")
                        }
                    })
                    put("outboundTag", "direct")
                })
            }

            if (rulePrivateGeosite) {
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("domain", JSONArray().put("geosite:private"))
                    put("outboundTag", "direct")
                })
            }

            if (bypassIran) {
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("domain", JSONArray().apply {
                        put("regexp:.*\\.ir$")
                        put("regexp:.*\\.xn--mgba3a4f16a$")
                        put("domain:digikala.com")
                        put("domain:aparat.com")
                        put("domain:varzesh3.com")
                        put("domain:telewebion.com")
                        put("domain:torob.com")
                        put("domain:filimo.com")
                    })
                    put("outboundTag", "direct")
                })
            }

            rules.put(JSONObject().apply {
                put("type", "field")
                put("network", "tcp,udp")
                put("outboundTag", "proxy")
            })

            put("rules", rules)
        })
        root.put("stats", JSONObject())
        return root.toString()
    }
}