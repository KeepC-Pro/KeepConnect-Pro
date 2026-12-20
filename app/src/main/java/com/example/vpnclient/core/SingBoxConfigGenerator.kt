package com.example.vpnclient.core

import android.net.Uri
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.parser.ParsedConfig
import org.json.JSONArray
import org.json.JSONObject

object SingBoxConfigGenerator {

    fun isRawSingBoxJson(raw: String): Boolean {
        val trimmed = raw.trim()
        if (!trimmed.startsWith("{")) return false
        return try {
            val root = JSONObject(trimmed)
            val outbounds = root.optJSONArray("outbounds") ?: return false
            if (outbounds.length() == 0) return false
            val first = outbounds.getJSONObject(0)
            // Sing-box uses "type" in outbounds, whereas Xray uses "protocol"
            first.has("type") && !first.has("protocol")
        } catch (_: Throwable) {
            false
        }
    }

    fun generate(
        rawUriOrJson: String,
        bypassDomestic: Boolean = false,
        enhancedTun: Boolean = false
    ): String {
        val trimmed = rawUriOrJson.trim()
        if (isRawSingBoxJson(trimmed)) {
            return normalizeRawSingBoxJson(trimmed, enhancedTun)
        }

        val root = JSONObject()

        // 1. Log
        root.put("log", JSONObject().apply {
            put("level", "warn")
            put("timestamp", true)
        })

        // 2. DNS
        root.put("dns", JSONObject().apply {
            put("servers", JSONArray().apply {
                put(JSONObject().apply {
                    put("tag", "dns-remote")
                    put("address", "tcp://1.1.1.1")
                    put("detour", "proxy")
                })
                put(JSONObject().apply {
                    put("tag", "dns-direct")
                    put("address", "8.8.8.8")
                    put("detour", "direct")
                })
            })
            put("final", "dns-remote")
            put("strategy", "prefer_ipv4")
        })

        // 3. Inbounds (TUN + Mixed SOCKS/HTTP on 127.0.0.1:10808)
        val inbounds = JSONArray()
        inbounds.put(JSONObject().apply {
            put("type", "tun")
            put("tag", "tun-in")
            put("interface_name", "sb-tun0")
            put("inet4_address", "172.19.0.1/30")
            put("inet6_address", "fdfe:dcba:9876::1/126")
            put("mtu", if (enhancedTun) 1400 else 1500)
            put("auto_route", false)
            put("strict_route", false)
            put("stack", if (enhancedTun) "gvisor" else "system")
            put("sniff", true)
            put("sniff_override_destination", true)
        })
        inbounds.put(JSONObject().apply {
            put("type", "mixed")
            put("tag", "mixed-in")
            put("listen", "127.0.0.1")
            put("listen_port", 10808)
            put("sniff", true)
        })
        root.put("inbounds", inbounds)

        // 4. Outbounds (Main Proxy + Optional Chain Entry + Direct + Block + DNS)
        val outbounds = JSONArray()
        val parsed = ConfigParser.parse(trimmed)

        if (parsed != null && (parsed.protocol.equals("proxychain", true) || parsed.protocol.equals("chain", true)) &&
            parsed.chainProxyUri.isNotBlank() && parsed.chainLandingUri.isNotBlank()
        ) {
            val landingOutbound = buildSingBoxOutbound(parsed.chainLandingUri, "proxy", detourTag = "chain-entry")
            val entryOutbound = buildSingBoxOutbound(parsed.chainProxyUri, "chain-entry", detourTag = null)
            outbounds.put(landingOutbound)
            outbounds.put(entryOutbound)
        } else if (parsed != null && parsed.chainProxyUri.isNotBlank()) {
            val mainOutbound = buildSingBoxOutbound(trimmed, "proxy", detourTag = "chain-entry")
            val entryOutbound = buildSingBoxOutbound(parsed.chainProxyUri, "chain-entry", detourTag = null)
            outbounds.put(mainOutbound)
            outbounds.put(entryOutbound)
        } else {
            val mainOutbound = buildSingBoxOutbound(trimmed, "proxy", detourTag = null)
            outbounds.put(mainOutbound)
        }

        outbounds.put(JSONObject().apply {
            put("type", "direct")
            put("tag", "direct")
        })
        outbounds.put(JSONObject().apply {
            put("type", "block")
            put("tag", "block")
        })
        outbounds.put(JSONObject().apply {
            put("type", "dns")
            put("tag", "dns-out")
        })
        root.put("outbounds", outbounds)

        // 5. Route
        val rules = JSONArray()
        rules.put(JSONObject().apply {
            put("protocol", "dns")
            put("outbound", "dns-out")
        })
        rules.put(JSONObject().apply {
            put("ip_is_private", true)
            put("outbound", "direct")
        })
        if (bypassDomestic) {
            rules.put(JSONObject().apply {
                put("domain_suffix", JSONArray().apply {
                    put(".ir")
                    put("ir")
                })
                put("outbound", "direct")
            })
        }

        root.put("route", JSONObject().apply {
            put("rules", rules)
            put("final", "proxy")
            put("auto_detect_interface", true)
        })

        return root.toString(2)
    }

    private fun normalizeRawSingBoxJson(rawJson: String, enhancedTun: Boolean): String {
        return try {
            val root = JSONObject(rawJson)
            val inbounds = root.optJSONArray("inbounds") ?: JSONArray()
            var hasTun = false
            for (i in 0 until inbounds.length()) {
                val item = inbounds.getJSONObject(i)
                if (item.optString("type").equals("tun", true)) {
                    hasTun = true
                    item.put("mtu", if (enhancedTun) 1400 else 1500)
                }
            }
            if (!hasTun) {
                inbounds.put(JSONObject().apply {
                    put("type", "tun")
                    put("tag", "tun-in")
                    put("interface_name", "sb-tun0")
                    put("inet4_address", "172.19.0.1/30")
            put("inet6_address", "fdfe:dcba:9876::1/126")
                    put("mtu", if (enhancedTun) 1400 else 1500)
                    put("auto_route", false)
                    put("sniff", true)
                })
                root.put("inbounds", inbounds)
            }
            root.toString()
        } catch (_: Throwable) {
            rawJson
        }
    }

    private fun buildSingBoxOutbound(rawUri: String, tag: String, detourTag: String?): JSONObject {
        val parsed = ConfigParser.parse(rawUri)
        val proto = parsed?.protocol?.lowercase() ?: ""
        val uri = try { Uri.parse(rawUri.trim()) } catch (_: Throwable) { null }

        // Handle Hysteria 2 (hy2 / hysteria2) natively in Sing-box format
        if (proto == "hysteria2" || proto == "hy2" || rawUri.startsWith("hysteria2://", true) || rawUri.startsWith("hy2://", true)) {
            return buildHysteria2Outbound(parsed, uri, tag, detourTag)
        }

        // Handle TUIC v5 natively in Sing-box format
        if (proto == "tuic" || rawUri.startsWith("tuic://", true)) {
            return buildTuicOutbound(parsed, uri, tag, detourTag)
        }

        // Handle WireGuard & AmneziaWG in Sing-box format
        if (proto == "wireguard" || proto == "wg" || proto == "amneziawg" || proto == "awg") {
            return buildWireGuardOutbound(parsed, tag, detourTag)
        }

        // Convert standard protocols (VLESS, VMess, Trojan, Shadowsocks) using Xray generator + URI metadata
        return convertXrayOutboundToSingBox(rawUri, parsed, uri, tag, detourTag)
    }

    private fun buildHysteria2Outbound(
        parsed: ParsedConfig?,
        uri: Uri?,
        tag: String,
        detourTag: String?
    ): JSONObject {
        val server = parsed?.server ?: uri?.host ?: "127.0.0.1"
        val port = parsed?.port ?: uri?.port?.takeIf { it > 0 } ?: 443
        val password = parsed?.uuid?.ifBlank { uri?.userInfo ?: "" } ?: (uri?.userInfo ?: "")
        val sni = uri?.getQueryParameter("sni")?.ifBlank { server } ?: server
        val insecure = uri?.getQueryParameter("insecure") == "1" || uri?.getQueryParameter("allowInsecure") == "1"
        val obfsType = uri?.getQueryParameter("obfs") ?: ""
        val obfsPass = uri?.getQueryParameter("obfs-password") ?: ""
        val upMbps = uri?.getQueryParameter("upmbps")?.toIntOrNull() ?: 100
        val downMbps = uri?.getQueryParameter("downmbps")?.toIntOrNull() ?: 100

        return JSONObject().apply {
            put("type", "hysteria2")
            put("tag", tag)
            put("server", server)
            put("server_port", port)
            put("password", password)
            put("up_mbps", upMbps)
            put("down_mbps", downMbps)
            if (obfsType.equals("salamander", true) && obfsPass.isNotBlank()) {
                put("obfs", JSONObject().apply {
                    put("type", "salamander")
                    put("password", obfsPass)
                })
            }
            put("tls", JSONObject().apply {
                put("enabled", true)
                put("server_name", sni)
                put("insecure", insecure)
                put("alpn", JSONArray().apply { put("h3") })
            })
            if (!detourTag.isNullOrBlank()) {
                put("detour", detourTag)
            }
        }
    }

    private fun buildTuicOutbound(
        parsed: ParsedConfig?,
        uri: Uri?,
        tag: String,
        detourTag: String?
    ): JSONObject {
        val server = parsed?.server ?: uri?.host ?: "127.0.0.1"
        val port = parsed?.port ?: uri?.port?.takeIf { it > 0 } ?: 443
        val rawUserInfo = uri?.userInfo ?: ""
        val parts = rawUserInfo.split(":", limit = 2)
        val uuid = parsed?.uuid?.ifBlank { parts.getOrNull(0) ?: "" } ?: (parts.getOrNull(0) ?: "")
        val pass = when {
            !parsed?.hy2ObfsPassword.isNullOrBlank() -> parsed?.hy2ObfsPassword ?: ""
            !parsed?.encryption.isNullOrBlank() && parsed?.encryption != "none" -> parsed?.encryption ?: ""
            parts.size > 1 -> parts[1]
            else -> uri?.getQueryParameter("password") ?: ""
        }
        val sni = parsed?.sni?.ifBlank { uri?.getQueryParameter("sni") ?: server } ?: server
        val cc = parsed?.mode?.ifBlank { uri?.getQueryParameter("congestion_control") ?: "bbr" } ?: "bbr"
        val udpRelay = parsed?.serviceName?.ifBlank { uri?.getQueryParameter("udp_relay_mode") ?: "native" } ?: "native"
        val insecure = parsed?.allowInsecure == true || uri?.getQueryParameter("allow_insecure") == "1" || uri?.getQueryParameter("insecure") == "1"

        return JSONObject().apply {
            put("type", "tuic")
            put("tag", tag)
            put("server", server)
            put("server_port", port)
            put("uuid", uuid)
            put("password", pass)
            put("congestion_control", if (cc in listOf("bbr", "cubic", "new_reno")) cc else "bbr")
            put("udp_relay_mode", if (udpRelay in listOf("native", "quic")) udpRelay else "native")
            put("zero_rtt_handshake", true)
            put("tls", JSONObject().apply {
                put("enabled", true)
                put("server_name", sni)
                put("insecure", insecure)
                put("alpn", JSONArray().apply { put("h3") })
            })
            if (!detourTag.isNullOrBlank()) {
                put("detour", detourTag)
            }
        }
    }

    private fun buildWireGuardOutbound(
        parsed: ParsedConfig?,
        tag: String,
        detourTag: String?
    ): JSONObject {
        val proto = parsed?.protocol?.lowercase() ?: ""
        val isAwg = proto == "amneziawg" || proto == "awg"
        val isWarp = proto == "warp" || proto == "masque" || proto == "warp-masque"
        val awgPort = AwgLocalProxy.activeLocalPort
        val serverHost = if (isAwg && awgPort > 0) "127.0.0.1" else (parsed?.server ?: if (isWarp) "162.159.192.1" else "127.0.0.1")
        val serverPort = if (isAwg && awgPort > 0) awgPort else (parsed?.port ?: if (isWarp) 2408 else 51820)

        val localAddresses = JSONArray()
        (parsed?.wgLocalAddress ?: "172.16.0.2/32").split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach {
            localAddresses.put(if (it.contains("/")) it else if (it.contains(":")) "$it/128" else "$it/32")
        }
        if (localAddresses.length() == 0) localAddresses.put("172.16.0.2/32")

        val peerPub = parsed?.publicKey?.trim()?.ifBlank {
            if (isWarp) "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" else ""
        } ?: ""

        return JSONObject().apply {
            put("type", "wireguard")
            put("tag", tag)
            put("server", serverHost)
            put("server_port", serverPort)
            put("local_address", localAddresses)
            put("private_key", parsed?.uuid?.trim() ?: "")
            put("peer_public_key", peerPub)
            if (!parsed?.wgPresharedKey.isNullOrBlank()) {
                put("pre_shared_key", parsed?.wgPresharedKey?.trim())
            }
            if (!parsed?.wgReserved.isNullOrBlank()) {
                val resArr = JSONArray()
                parsed?.wgReserved?.split(",")?.mapNotNull { it.trim().toIntOrNull() }?.take(3)?.forEach {
                    resArr.put(it and 0xFF)
                }
                if (resArr.length() == 3) put("reserved", resArr)
            }
            put("mtu", (parsed?.wgMtu ?: if (isWarp) 1280 else 1400).coerceIn(1280, 1420))
            if (!detourTag.isNullOrBlank()) {
                put("detour", detourTag)
            }
        }
    }
    private fun convertXrayOutboundToSingBox(
        rawUri: String,
        parsed: ParsedConfig?,
        uri: Uri?,
        tag: String,
        detourTag: String?
    ): JSONObject {
        return try {
            val xrayFull = JSONObject(ConfigGenerator.generate(rawUri))
            val xrayOut = xrayFull.optJSONArray("outbounds")?.optJSONObject(0) ?: JSONObject()
            val proto = xrayOut.optString("protocol", parsed?.protocol ?: "vless").lowercase()
            val settings = xrayOut.optJSONObject("settings") ?: JSONObject()
            val stream = xrayOut.optJSONObject("streamSettings") ?: JSONObject()

            val sbOut = JSONObject()
            sbOut.put("type", proto)
            sbOut.put("tag", tag)

            when (proto) {
                "vless", "vmess" -> {
                    val vnext = settings.optJSONArray("vnext")?.optJSONObject(0)
                    val user = vnext?.optJSONArray("users")?.optJSONObject(0)
                    sbOut.put("server", vnext?.optString("address") ?: parsed?.server ?: "")
                    sbOut.put("server_port", vnext?.optInt("port") ?: parsed?.port ?: 443)
                    sbOut.put("uuid", user?.optString("id") ?: parsed?.uuid ?: "")
                    if (proto == "vless") {
                        val flow = user?.optString("flow") ?: ""
                        if (flow.isNotBlank()) sbOut.put("flow", flow)
                        sbOut.put("packet_encoding", "xudp")
                    } else {
                        sbOut.put("security", user?.optString("security", "auto") ?: "auto")
                        sbOut.put("alter_id", user?.optInt("alterId", 0) ?: 0)
                    }
                }
                "trojan" -> {
                    val srv = settings.optJSONArray("servers")?.optJSONObject(0)
                    sbOut.put("server", srv?.optString("address") ?: parsed?.server ?: "")
                    sbOut.put("server_port", srv?.optInt("port") ?: parsed?.port ?: 443)
                    sbOut.put("password", srv?.optString("password") ?: parsed?.uuid ?: "")
                }
                "shadowsocks" -> {
                    val srv = settings.optJSONArray("servers")?.optJSONObject(0)
                    sbOut.put("server", srv?.optString("address") ?: parsed?.server ?: "")
                    sbOut.put("server_port", srv?.optInt("port") ?: parsed?.port ?: 443)
                    sbOut.put("method", srv?.optString("method", "aes-256-gcm") ?: "aes-256-gcm")
                    sbOut.put("password", srv?.optString("password") ?: parsed?.uuid ?: "")
                }
                else -> {
                    sbOut.put("server", parsed?.server ?: "127.0.0.1")
                    sbOut.put("server_port", parsed?.port ?: 443)
                }
            }

            // Transport mapping (ws, grpc, httpupgrade)
            val net = stream.optString("network", "tcp").lowercase()
            when (net) {
                "ws" -> {
                    val ws = stream.optJSONObject("wsSettings")
                    val path = ws?.optString("path", "/") ?: "/"
                    val host = ws?.optJSONObject("headers")?.optString("Host") ?: ""
                    sbOut.put("transport", JSONObject().apply {
                        put("type", "ws")
                        put("path", path)
                        if (host.isNotBlank()) {
                            put("headers", JSONObject().apply { put("Host", host) })
                        }
                    })
                }
                "grpc" -> {
                    val grpc = stream.optJSONObject("grpcSettings")
                    val serviceName = grpc?.optString("serviceName", "") ?: ""
                    sbOut.put("transport", JSONObject().apply {
                        put("type", "grpc")
                        put("service_name", serviceName)
                    })
                }
                "httpupgrade", "xhttp", "splithttp" -> {
                    val hu = stream.optJSONObject("httpupgradeSettings") ?: stream.optJSONObject("xhttpSettings")
                    val path = hu?.optString("path", "/") ?: "/"
                    val host = hu?.optString("host", "") ?: ""
                    sbOut.put("transport", JSONObject().apply {
                        put("type", "httpupgrade")
                        put("path", path)
                        if (host.isNotBlank()) put("host", host)
                    })
                }
            }

            // TLS / Reality mapping
            val sec = stream.optString("security", "none").lowercase()
            if (sec == "tls" || sec == "reality") {
                val tlsObj = JSONObject().apply {
                    put("enabled", true)
                }
                if (sec == "tls") {
                    val tlsSettings = stream.optJSONObject("tlsSettings")
                    val sni = tlsSettings?.optString("serverName") ?: uri?.getQueryParameter("sni") ?: parsed?.server ?: ""
                    val fp = tlsSettings?.optString("fingerprint", "chrome") ?: "chrome"
                    if (sni.isNotBlank()) tlsObj.put("server_name", sni)
                    tlsObj.put("utls", JSONObject().apply {
                        put("enabled", true)
                        put("fingerprint", fp.ifBlank { "chrome" })
                    })
                } else if (sec == "reality") {
                    val realitySettings = stream.optJSONObject("realitySettings")
                    val sni = realitySettings?.optString("serverName") ?: uri?.getQueryParameter("sni") ?: ""
                    val fp = realitySettings?.optString("fingerprint", "chrome") ?: "chrome"
                    val pbk = realitySettings?.optString("publicKey") ?: parsed?.publicKey ?: ""
                    val sid = realitySettings?.optString("shortId") ?: uri?.getQueryParameter("sid") ?: ""
                    if (sni.isNotBlank()) tlsObj.put("server_name", sni)
                    tlsObj.put("utls", JSONObject().apply {
                        put("enabled", true)
                        put("fingerprint", fp.ifBlank { "chrome" })
                    })
                    tlsObj.put("reality", JSONObject().apply {
                        put("enabled", true)
                        put("public_key", pbk)
                        put("short_id", sid)
                    })
                }
                sbOut.put("tls", tlsObj)
            }

            if (!detourTag.isNullOrBlank()) {
                sbOut.put("detour", detourTag)
            }
            sbOut
        } catch (_: Throwable) {
            JSONObject().apply {
                put("type", "vless")
                put("tag", tag)
                put("server", parsed?.server ?: "127.0.0.1")
                put("server_port", parsed?.port ?: 443)
                put("uuid", parsed?.uuid ?: "")
            }
        }
    }
}