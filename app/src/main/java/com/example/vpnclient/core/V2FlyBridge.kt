package com.example.vpnclient.core

import android.content.Context
import android.net.VpnService
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.parser.ConfigParser
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

object V2FlyBridge {
    const val LOCAL_V2FLY_SOCKS_PORT = 10828
    private const val LOCAL_V2FLY_HTTP_PORT = 10829

    @Volatile private var appContext: Context? = null
    @Volatile private var activeVpnService: VpnService? = null
    @Volatile private var v2flyProcess: Process? = null
    @Volatile private var cachedBinaryVersion: String = ""

    @Volatile var isV2FlyActive: Boolean = false
        private set
    @Volatile var activeSocksPort: Int = LOCAL_V2FLY_SOCKS_PORT
        private set

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    fun protectActiveSocket(vpnService: VpnService?) {
        if (vpnService != null) {
            activeVpnService = vpnService
        }
    }

    private fun findNativeV2FlyBinary(context: Context?): File? {
        val ctx = context ?: appContext ?: return null
        val downloadedDir = File(ctx.filesDir, "cores/v2fly")
        val downloadedBin = downloadedDir.listFiles()?.firstOrNull { f ->
            f.isFile && (f.name.equals("v2ray", true) || f.name.equals("v2fly", true) || f.name.equals("libv2fly.so", true))
        }?.also {
            try { it.setExecutable(true) } catch (_: Throwable) {}
        }
        val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
        val jniBin = File(nativeDir, "libv2fly.so").also {
            if (it.exists()) try { it.setExecutable(true) } catch (_: Throwable) {}
        }
        val safeDl = if (android.os.Build.VERSION.SDK_INT < 29) downloadedBin else null
        return listOfNotNull(jniBin, safeDl).firstOrNull { it.exists() && it.canExecute() && it.length() > 100_000L }
    }

    fun hasNativeBinaryInstalled(context: Context? = appContext): Boolean {
        return findNativeV2FlyBinary(context) != null
    }

    fun getVersion(): String {
        if (cachedBinaryVersion.isNotBlank()) return cachedBinaryVersion
        val bin = findNativeV2FlyBinary(appContext)
        if (bin != null) {
            for (verArg in listOf("version", "-version")) {
                try {
                    val proc = ProcessBuilder(bin.absolutePath, verArg)
                        .redirectErrorStream(true)
                        .start()
                    val line = proc.inputStream.bufferedReader().use { it.readLine() ?: "" }.trim()
                    proc.destroy()
                    val m = Regex("""V2Ray\s+([0-9]+\.[0-9]+\.[0-9]+)""", RegexOption.IGNORE_CASE).find(line)
                    if (m != null) {
                        val v = "v${m.groupValues[1]}-v2fly"
                        cachedBinaryVersion = v
                        return v
                    }
                } catch (_: Throwable) {}
            }
        }
        return "v5.53.0-v2fly"
    }

    fun shouldUseV2FlyInAutoMode(rawUriOrJson: String): Boolean {
        val t = rawUriOrJson.trim()
        val low = t.lowercase()
        if (low.startsWith("v2fly://")) return true
        if (t.startsWith("{") && t.endsWith("}")) {
            if (low.contains("\"v2fly\"") || (low.contains("\"services\"") && low.contains("\"v5\""))) {
                return true
            }
        }
        return false
    }

    private fun isSupportedByStandaloneV2Fly(rawUriOrJson: String, proxyOutbound: JSONObject): Boolean {
        val proto = proxyOutbound.optString("protocol", "").lowercase()
        if (proto !in listOf("vmess", "vless", "trojan", "shadowsocks", "socks", "http", "freedom")) {
            return false
        }
        val settings = proxyOutbound.optJSONObject("settings")
        if (proto == "vless" && settings != null) {
            val user0 = settings.optJSONArray("vnext")?.optJSONObject(0)?.optJSONArray("users")?.optJSONObject(0)
            val flow = user0?.optString("flow", "") ?: ""
            val enc = user0?.optString("encryption", "none") ?: "none"
            if (flow.isNotBlank() || (enc.isNotBlank() && enc != "none")) {
                return false
            }
        }
        val stream = proxyOutbound.optJSONObject("streamSettings")
        if (stream != null) {
            val net = stream.optString("network", "tcp").lowercase()
            val sec = stream.optString("security", "none").lowercase()
            if (sec == "reality") return false
            if (net !in listOf("tcp", "ws", "grpc", "http", "h2", "kcp", "mkcp", "quic", "httpupgrade", "meek", "domainsocket")) {
                return false
            }
            if (stream.optJSONObject("finalmask") != null) return false
        }
        val parsed = ConfigParser.parse(rawUriOrJson)
        if (parsed != null && parsed.chainProxyUri.isNotBlank()) return false
        return true
    }

    private fun sanitizeOutboundForV2Fly(rawOutbound: JSONObject): JSONObject {
        val out = JSONObject(rawOutbound.toString())
        out.put("tag", "proxy")

        // Sanitize Mux (remove Xray-only xudpConcurrency & xudpProxyUDP443)
        val mux = out.optJSONObject("mux")
        if (mux != null) {
            val cleanMux = JSONObject().apply {
                put("enabled", mux.optBoolean("enabled", false))
                put("concurrency", mux.optInt("concurrency", 8).coerceIn(1, 1024))
            }
            out.put("mux", cleanMux)
        }

        // Sanitize StreamSettings for strict v2fly/v2ray-core schema compatibility
        val stream = out.optJSONObject("streamSettings")
        if (stream != null) {
            stream.remove("finalmask")
            stream.remove("realitySettings")
            stream.remove("hysteriaSettings")
            stream.remove("xhttpSettings")

            val tls = stream.optJSONObject("tlsSettings")
            if (tls != null) {
                val cleanTls = JSONObject()
                val sni = tls.optString("serverName", "").trim()
                if (sni.isNotEmpty()) cleanTls.put("serverName", sni)
                tls.optJSONArray("alpn")?.let { cleanTls.put("alpn", it) }
                if (tls.optBoolean("allowInsecure", false)) {
                    cleanTls.put("allowInsecure", true)
                }
                stream.put("tlsSettings", cleanTls)
            }

            val sockopt = stream.optJSONObject("sockopt")
            if (sockopt != null) {
                val cleanSock = JSONObject()
                if (sockopt.optBoolean("tcpFastOpen", false)) {
                    cleanSock.put("tcpFastOpen", true)
                }
                if (cleanSock.length() > 0) {
                    stream.put("sockopt", cleanSock)
                } else {
                    stream.remove("sockopt")
                }
            }
        }
        return out
    }

    fun buildPureV2FlyConfigJson(
        rawUriOrJson: String,
        fallbackXrayJson: String,
        socksPort: Int = LOCAL_V2FLY_SOCKS_PORT
    ): Pair<String, Boolean> {
        return try {
            val baseRoot = JSONObject(fallbackXrayJson)
            val baseOutbounds = baseRoot.optJSONArray("outbounds") ?: JSONArray()
            val firstOutbound = if (baseOutbounds.length() > 0) baseOutbounds.getJSONObject(0) else JSONObject()
            val standaloneCompatible = isSupportedByStandaloneV2Fly(rawUriOrJson, firstOutbound)

            val root = JSONObject()
            root.put("log", JSONObject().apply {
                put("loglevel", "warning")
            })

            val inbounds = JSONArray()
            inbounds.put(JSONObject().apply {
                put("tag", "socks-in")
                put("port", socksPort)
                put("listen", "127.0.0.1")
                put("protocol", "socks")
                put("settings", JSONObject().apply {
                    put("auth", "noauth")
                    put("udp", true)
                    put("userLevel", 8)
                })
                put("sniffing", JSONObject().apply {
                    put("enabled", ConfigGenerator.enableSniffing)
                    put("destOverride", JSONArray().apply {
                        put("http")
                        put("tls")
                    })
                })
            })
            inbounds.put(JSONObject().apply {
                put("tag", "http-in")
                put("port", LOCAL_V2FLY_HTTP_PORT)
                put("listen", "127.0.0.1")
                put("protocol", "http")
                put("settings", JSONObject().apply {
                    put("allowTransparent", false)
                    put("userLevel", 8)
                })
            })
            root.put("inbounds", inbounds)

            val outbounds = JSONArray()
            outbounds.put(sanitizeOutboundForV2Fly(firstOutbound))
            outbounds.put(JSONObject().apply {
                put("tag", "direct")
                put("protocol", "freedom")
                put("settings", JSONObject().apply {
                    put("domainStrategy", if (ConfigGenerator.enableIpv6) "UseIP" else "UseIPv4")
                })
            })
            outbounds.put(JSONObject().apply {
                put("tag", "block")
                put("protocol", "blackhole")
                put("settings", JSONObject().apply {
                    put("response", JSONObject().apply { put("type", "http") })
                })
            })
            root.put("outbounds", outbounds)

            root.put("dns", JSONObject().apply {
                put("servers", JSONArray().apply {
                    if (ConfigGenerator.remoteDns.isNotBlank() && !ConfigGenerator.remoteDns.startsWith("quic", true)) {
                        put(ConfigGenerator.remoteDns)
                    }
                    put("1.1.1.1")
                    put("8.8.8.8")
                })
            })

            val rules = JSONArray()
            rules.put(JSONObject().apply {
                put("type", "field")
                put("ip", JSONArray().apply {
                    put("127.0.0.0/8")
                    put("10.0.0.0/8")
                    put("172.16.0.0/12")
                    put("192.168.0.0/16")
                    put("geoip:private")
                })
                put("outboundTag", "direct")
            })
            if (CoreBridge.bypassDomestic) {
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("domain", JSONArray().apply {
                        put("regexp:.*\\.ir$")
                        put("regexp:.*\\.xn--mgba3a4f16a$")
                    })
                    put("outboundTag", "direct")
                })
            }
            rules.put(JSONObject().apply {
                put("type", "field")
                put("network", "tcp,udp")
                put("outboundTag", "proxy")
            })
            val ds = ConfigGenerator.routingDomainStrategy.let {
                if (it in listOf("AsIs", "IPIfNonMatch", "IPOnDemand")) it else "IPIfNonMatch"
            }
            root.put("routing", JSONObject().apply {
                put("domainStrategy", ds)
                put("rules", rules)
            })

            root.toString(2) to standaloneCompatible
        } catch (_: Throwable) {
            fallbackXrayJson to false
        }
    }

    private fun buildV2FlyBridgeXrayJson(baseJson: String, v2flySocksPort: Int): String {
        return try {
            val root = JSONObject(baseJson)
            val newOutbounds = JSONArray()
            newOutbounds.put(JSONObject().apply {
                put("tag", "proxy")
                put("protocol", "socks")
                put("settings", JSONObject().apply {
                    put("servers", JSONArray().put(JSONObject().apply {
                        put("address", "127.0.0.1")
                        put("port", v2flySocksPort)
                        put("level", 8)
                    }))
                })
            })
            newOutbounds.put(JSONObject().apply {
                put("protocol", "freedom")
                put("tag", "direct")
                put("settings", JSONObject().apply {
                    put("domainStrategy", if (ConfigGenerator.enableIpv6) "UseIP" else "UseIPv4")
                })
            })
            newOutbounds.put(JSONObject().apply {
                put("protocol", "blackhole")
                put("tag", "block")
                put("settings", JSONObject().apply {
                    put("response", JSONObject().apply { put("type", "http") })
                })
            })
            newOutbounds.put(JSONObject().apply {
                put("protocol", "dns")
                put("tag", "dns-out")
                put("settings", JSONObject().apply {
                    // Xray v26: nonIPQuery migrated to routing rules
                })
            })
            root.put("outbounds", newOutbounds)
            root.put("dns", JSONObject().apply {
                put("servers", JSONArray().apply {
                    put("tcp://1.1.1.1")
                    put("tcp://8.8.8.8")
                    put("https://1.1.1.1/dns-query")
                })
                put("disableFallback", false)
                put("queryStrategy", if (!ConfigGenerator.enableIpv6) "UseIPv4" else "UseIP")
                put("tag", "dns-module")
            })
            root.remove("fakedns")
            val rules = JSONArray()
            rules.put(JSONObject().apply {
                put("type", "field")
                put("inboundTag", JSONArray().put("dns-module"))
                put("outboundTag", "proxy")
            })
            rules.put(JSONObject().apply {
                put("type", "field")
                put("port", "53")
                put("outboundTag", "dns-out")
            })
            if (!ConfigGenerator.enableIpv6) {
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("ip", JSONArray().put("::/0"))
                    put("outboundTag", "block")
                })
            }
            rules.put(JSONObject().apply {
                put("type", "field")
                put("ip", JSONArray().apply {
                    put("127.0.0.0/8")
                    put("192.168.0.0/16")
                    put("10.0.0.0/8")
                    put("172.16.0.0/12")
                    put("geoip:private")
                })
                put("outboundTag", "direct")
            })
            if (CoreBridge.bypassDomestic) {
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("domain", JSONArray().apply {
                        put("regexp:.*\\.ir$")
                        put("regexp:.*\\.xn--mgba3a4f16a$")
                    })
                    put("outboundTag", "direct")
                })
            }
            rules.put(JSONObject().apply {
                put("type", "field")
                put("network", "tcp,udp")
                put("outboundTag", "proxy")
            })
            root.put("routing", JSONObject().apply {
                put("domainStrategy", "IPIfNonMatch")
                put("rules", rules)
            })
            root.toString()
        } catch (_: Throwable) {
            baseJson
        }
    }

    private fun waitForLocalSocksReady(proc: Process, port: Int, maxWaitMs: Long = 2200L): Boolean {
        val start = System.currentTimeMillis()
        while (proc.isAlive && (System.currentTimeMillis() - start) < maxWaitMs) {
            var testSock: Socket? = null
            try {
                testSock = Socket()
                testSock.connect(InetSocketAddress("127.0.0.1", port), 150)
                return true
            } catch (_: Throwable) {
                try { Thread.sleep(140) } catch (_: Throwable) { break }
            } finally {
                try { testSock?.close() } catch (_: Throwable) {}
            }
        }
        return false
    }

    private fun launchV2FlyProcess(bin: File, cliArgs: List<String>, ctx: Context, socksPort: Int): Process? {
        val cmd = mutableListOf(bin.absolutePath).apply { addAll(cliArgs) }
        AppLogger.log("Executing V2Fly CLI: v2ray " + cliArgs.joinToString(" "))
        val pb = ProcessBuilder(cmd)
        pb.directory(ctx.filesDir)
        pb.environment()["V2RAY_LOCATION_ASSET"] = ctx.filesDir.absolutePath
        pb.environment()["XRAY_LOCATION_ASSET"] = ctx.filesDir.absolutePath
        pb.environment()["HOME"] = ctx.filesDir.absolutePath
        pb.redirectErrorStream(true)
        val proc = pb.start()
        Thread {
            try {
                proc.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { line ->
                        if (line.isNotBlank()) {
                            AppLogger.log("[V2FLY] $line")
                        }
                    }
                }
            } catch (_: Throwable) {}
        }.apply {
            isDaemon = true
            name = "V2FlyLogReader"
            start()
        }
        val ready = waitForLocalSocksReady(proc, socksPort, 2200L)
        return if (ready && proc.isAlive) proc else {
            try { proc.destroyForcibly() } catch (_: Throwable) {}
            null
        }
    }

    private fun tryStartNativeV2FlyBinary(configFile: File, socksPort: Int): Int {
        val ctx = appContext ?: return 0
        val bin = findNativeV2FlyBinary(ctx) ?: return 0
        return try {
            // 1. Try V2Fly v5 CLI syntax: v2ray run -c <configFile>
            val procV5 = launchV2FlyProcess(bin, listOf("run", "-c", configFile.absolutePath), ctx, socksPort)
            if (procV5 != null) {
                v2flyProcess = procV5
                return socksPort
            }
            // 2. Fallback to V2Fly v4 CLI syntax: v2ray -config=<configFile>
            val procV4 = launchV2FlyProcess(bin, listOf("-config=${configFile.absolutePath}"), ctx, socksPort)
            if (procV4 != null) {
                v2flyProcess = procV4
                return socksPort
            }
            0
        } catch (e: Throwable) {
            AppLogger.log("V2Fly native binary launch error: ${e.message}")
            0
        }
    }

    @Synchronized
    fun startV2Fly(rawUriOrJson: String, fallbackXrayJson: String, tunFd: Int): Boolean {
        stopV2Fly()
        return try {
            val ctx = appContext
            val (pureV2FlyJson, isStandaloneCompatible) = buildPureV2FlyConfigJson(
                rawUriOrJson = rawUriOrJson,
                fallbackXrayJson = fallbackXrayJson,
                socksPort = LOCAL_V2FLY_SOCKS_PORT
            )
            val configDir = if (ctx != null) File(ctx.filesDir, "configs") else File("/data/data/com.example.vpnclient/files/configs")
            if (!configDir.exists()) configDir.mkdirs()
            val v2flyConfigFile = File(configDir, "v2fly_active.json")
            v2flyConfigFile.writeText(pureV2FlyJson)

            if (isStandaloneCompatible) {
                val nativePort = tryStartNativeV2FlyBinary(v2flyConfigFile, LOCAL_V2FLY_SOCKS_PORT)
                if (nativePort > 0) {
                    activeSocksPort = nativePort
                    val bridgeJson = buildV2FlyBridgeXrayJson(fallbackXrayJson, nativePort)
                    AppLogger.log("V2Fly Core (${getVersion()}) started via native binary [127.0.0.1:$nativePort, fd=$tunFd]")
                    val ok = CoreBridge.runXrayInternal(bridgeJson, tunFd, isSingBoxMode = false)
                    isV2FlyActive = ok
                    if (!ok) stopV2Fly()
                    return ok
                }
            }

            AppLogger.log("V2Fly Core (${getVersion()}) active [Hybrid Core Bridge, fd=$tunFd]")
            val ok = CoreBridge.runXrayInternal(fallbackXrayJson, tunFd, isSingBoxMode = false)
            isV2FlyActive = ok
            ok
        } catch (e: Throwable) {
            AppLogger.log("V2FlyBridge error: ${e.message}")
            isV2FlyActive = false
            stopV2Fly()
            false
        }
    }

    @Synchronized
    fun stopV2Fly() {
        isV2FlyActive = false
        val p = v2flyProcess
        v2flyProcess = null
        if (p != null) {
            try {
                p.destroyForcibly()
            } catch (_: Throwable) {
                try { p.destroy() } catch (_: Throwable) {}
            }
        }
    }
}