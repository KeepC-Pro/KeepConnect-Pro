package com.example.vpnclient.parser

import android.net.Uri
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder
import java.net.URLEncoder
import java.util.concurrent.ConcurrentHashMap

data class ParsedConfig(
    var protocol: String = "vless",
    var name: String = "",
    var server: String = "",
    var port: Int = 443,
    var uuid: String = "",
    var encryption: String = "none",
    var flow: String = "",
    var networkType: String = "tcp",
    var security: String = "none",
    var path: String = "",
    var host: String = "",
    var sni: String = "",
    var alpn: String = "",
    var fingerPrint: String = "chrome",
    var allowInsecure: Boolean = false,
    var publicKey: String = "",
    var shortId: String = "",
    var spiderX: String = "",
    var serviceName: String = "",
    var mode: String = "",
    var ech: String = "",
    var wgLocalAddress: String = "172.16.0.2/32",
    var wgReserved: String = "",
    var wgPresharedKey: String = "",
    var wgMtu: Int = 1360,
    var wgKeepAlive: Int = 25,
    var awgJc: Int = 4,
    var awgJmin: Int = 40,
    var awgJmax: Int = 70,
    var awgS1: Int = 0,
    var awgS2: Int = 0,
    var awgS3: Int = 0,
    var awgS4: Int = 0,
    var awgH1: Long = 1L,
    var awgH2: Long = 2L,
    var awgH3: Long = 3L,
    var awgH4: Long = 4L,
    var awgH1Max: Long = 1L,
    var awgH2Max: Long = 2L,
    var awgH3Max: Long = 3L,
    var awgH4Max: Long = 4L,
    var awgI1: String = "",
    var awgI2: String = "",
    var awgI3: String = "",
    var awgI4: String = "",
    var awgI5: String = "",
    var awgHeaderProtectionKey: String = "",
    var awgRandomTrailers: Boolean = false,
    var awgContentPaddingAddition: String = "",
    var awgRekeyAfterTime: String = "",
    var awgRekeyTimeout: String = "",
    var awgRejectAfterTime: String = "",
    var awgKeepaliveTimeout: String = "",
    var awgMaxHandshakeAttempts: String = "",
    var awgPersistentKeepaliveRange: String = "",
    var awgDisableCookies: Boolean = false,
    var hy2Obfs: String = "",
    var hy2ObfsPassword: String = "",
    var hy2PortHopping: String = "",
    var hy2UpMbps: Int = 100,
    var hy2DownMbps: Int = 100,
    var chainProxyUri: String = "",
    var chainLandingUri: String = "",
    var finalMaskJson: String = "",
    var cipherSuites: String = "",
    var curvePreferences: String = "",
    var enableSessionResumption: Boolean = false,
    var dialMode: String = "",
    var tcpUserTimeout: Int = 0,
    var acceptProxyProtocol: Boolean = false,
    var tcpHeaderType: String = "none",
    var httpMethod: String = "GET",
    var sockoptTcpNoDelay: Boolean = true,
    var sockoptTcpFastOpen: Boolean = false,
    var sockoptTcpMptcp: Boolean = false,
    var sockoptKeepAliveIdle: Int = 0,
    var sockoptDomainStrategy: String = "",
    var tcpMaskType: String = "none",
    var tcpMaskLength: String = "10-20",
    var tcpMaskInterval: String = "10-20",
    var aetherTorMode: String = "off",
    var aetherTorBridgeMode: String = "auto",
    var aetherTorBridges: String = "",
    var aetherTorRelays: String = "auto",
    var aetherTorRelayPorts: String = "web",
    var aetherTorCountry: String = "",
    var aetherTorDirectSecs: Int = 0,
    var aetherIpVersion: String = "IPv4",
    var aetherScanMode: String = "Normal",
    var aetherObscurity: String = "Automatic",
    var aetherInnerKey: String = "",
    var aetherInnerEndpoint: String = "",
    var aetherFragment: Boolean = true,
    var aetherFragmentSize: String = "",
    var aetherFragmentDelay: String = "",
    var aetherEch: Boolean = false,
    var aetherEchDns: String = "",
    var aetherEchDomain: String = "",
    var aetherExitLoc: String = "",
    var aetherDns: String = "",
    var aetherCommand: String = "",
    var aetherOpener: String = "auto",
    var aetherHandshakeVia: String = "",
    var aetherNat64: String = "",
    var aetherTeamOrg: String = "",
    var aetherTeamToken: String = "",
    var aetherTeamId: String = "",
    var aetherTeamSecret: String = "",
    var aetherPsiphonMode: String = "off",
    var aetherPsiphonTransport: String = "auto",
    var aetherPsiphonTactics: String = "auto",
    var aetherPsiphonBundled: Boolean = true,
    var aetherPsiphonFrontingIps: String = "",
    var aetherPsiphonCdnLists: String = "",
    var aetherPsiphonCdnSni: String = "",
    var ovpnRawProfile: String = "",
    var ovpnUsername: String = "",
    var ovpnPassword: String = "",
    var ovpnProto: String = "udp",
    var ovpnCipher: String = "AES-256-GCM",
    var ovpnTlsMode: String = "tls-crypt",
    var ovpnKeyDirection: Int = 1
) {
    fun toRawConfig(): String {
        val proto = protocol.lowercase().trim()
        val hostPartCommon = if (server.contains(":") && !server.startsWith("[")) "[$server]" else server.trim()
        val remarkCommon = if (name.isNotBlank()) "#" + URLEncoder.encode(name.trim(), "UTF-8").replace("+", "%20") else ""
        if (proto in listOf("firefoxvpn", "fxvpn", "ffvpn")) {
            val params = mutableListOf<String>()
            if (spiderX.isNotBlank()) params.add("country=" + URLEncoder.encode(spiderX.trim().uppercase(), "UTF-8"))
            if (serviceName.isNotBlank()) params.add("city=" + URLEncoder.encode(serviceName.trim(), "UTF-8"))
            params.add("transport=" + URLEncoder.encode(mode.trim().ifBlank { "h2" }, "UTF-8"))
            if (host.isNotBlank()) params.add("edge=" + URLEncoder.encode(host.trim(), "UTF-8"))
            if (allowInsecure) params.add("frag=sni")
            val cc = spiderX.trim().uppercase().ifBlank { "REC" }
            val fxHost = hostPartCommon.ifBlank { "p.m1.fastly-masque.net" }
            val fxPort = port.takeIf { it in 1..65535 } ?: 2499
            return "firefoxvpn://$cc@$fxHost:$fxPort?${params.joinToString("&")}$remarkCommon"
        }
        if (proto == "operavpn") {
            val userPart = if (uuid.isNotBlank() && encryption.isNotBlank() && encryption != "none") {
                "${URLEncoder.encode(uuid.trim(), "UTF-8")}:${URLEncoder.encode(encryption.trim(), "UTF-8")}"
            } else {
                URLEncoder.encode(uuid.trim().ifBlank { "auto" }, "UTF-8")
            }
            val opHost = hostPartCommon.ifBlank { "auto" }
            val opPort = port.takeIf { it in 1..65535 } ?: 443
            val params = mutableListOf<String>()
            if (spiderX.isNotBlank()) params.add("region=" + URLEncoder.encode(spiderX.trim().uppercase(), "UTF-8"))
            if (sni.isNotBlank()) params.add("sni=" + URLEncoder.encode(sni.trim(), "UTF-8"))
            if (allowInsecure) params.add("frag=1")
            val q = if (params.isNotEmpty()) "?" + params.joinToString("&") else ""
            return "operavpn://$userPart@$opHost:$opPort$q$remarkCommon"
        }
        if (proto == "ssh") {
            val auth = if (encryption.isNotBlank() && encryption != "none") {
                "${URLEncoder.encode(uuid.trim().ifBlank { "root" }, "UTF-8")}:${URLEncoder.encode(encryption.trim(), "UTF-8")}"
            } else {
                URLEncoder.encode(uuid.trim().ifBlank { "root" }, "UTF-8")
            }
            val sshPort = port.takeIf { it in 1..65535 } ?: 22
            val params = mutableListOf<String>()
            if (publicKey.isNotBlank()) params.add("key=" + URLEncoder.encode(publicKey.trim(), "UTF-8"))
            val q = if (params.isNotEmpty()) "?" + params.joinToString("&") else ""
            return "ssh://$auth@$hostPartCommon:$sshPort$q$remarkCommon"
        }
        if (proto == "openvpn" || proto == "ovpn") {
            return com.example.vpnclient.core.OpenVpnEngine.encodeProfileToUri(this)
        }
        if (proto == "psiphon-only" || (proto == "psiphon" && mode.equals("psiphon-only", ignoreCase = true))) {
            val bindHost = server.trim().let { if (it.isBlank() || it == "1270.0.1" || it.equals("auto", true)) "127.0.0.1" else it }
            val bindPort = port.takeIf { it in 1024..65535 } ?: 10820
            val psiMode = serviceName.trim().lowercase().ifBlank { "auto" }
            val entries = if (allowInsecure) path.trim().removePrefix("/").ifBlank { "shipped-list" } else "fetch-first"
            val params = mutableListOf<String>()
            params.add("mode=psiphon-only")
            params.add("psiphon_mode=" + URLEncoder.encode(psiMode, "UTF-8"))
            params.add("server_entries=" + URLEncoder.encode(entries, "UTF-8"))
            params.add("bundled=${if (allowInsecure) "1" else "0"}")
            if (host.isNotBlank()) params.add("fronting_ips=" + URLEncoder.encode(host.trim(), "UTF-8"))
            if (shortId.isNotBlank()) params.add("cdn_lists=" + URLEncoder.encode(shortId.trim(), "UTF-8"))
            if (spiderX.isNotBlank()) params.add("country=" + URLEncoder.encode(spiderX.trim().uppercase(), "UTF-8"))
            if (finalMaskJson.isNotBlank()) params.add("fm=" + URLEncoder.encode(finalMaskJson.trim(), "UTF-8"))
            return "psiphon-only://psiphon@$bindHost:$bindPort?${params.joinToString("&")}$remarkCommon"
        }
        fun encQ(value: String): String = URLEncoder.encode(value, "UTF-8").replace("+", "%20")
        if (proto == "aether" || proto == "gool" || proto == "tor-only" || proto == "aether-tor" || proto == "warp-tor") {
            val encSecret = encQ(uuid.trim().ifBlank { "auto" })
            val rawSrvClean = server.trim().removeSurrounding("[", "]")
            val aetherHost = when {
                rawSrvClean.isBlank() || rawSrvClean.equals("auto", ignoreCase = true) -> "auto"
                rawSrvClean.contains(":") -> "[$rawSrvClean]"
                else -> rawSrvClean
            }
            val aetherPort = if (aetherHost == "auto" || port <= 0) 0 else port.coerceIn(1, 65535)
            val params = mutableListOf<String>()
            if (wgLocalAddress.isNotBlank()) params.add("address=" + encQ(wgLocalAddress.trim()))
            if (publicKey.isNotBlank()) params.add("publickey=" + encQ(publicKey.trim()))
            params.add("reserved=" + encQ(wgReserved.trim()))
            if (wgMtu in 1280..1500) params.add("mtu=$wgMtu")
            params.add("mode=" + encQ(mode.trim().ifBlank { "masque-h2" }))
            params.add("scan_mode=" + encQ(aetherScanMode.trim().ifBlank { "Normal" }))
            params.add("obscurity=" + encQ(aetherObscurity.trim().ifBlank { "Automatic" }))
            params.add("ip_ver=" + encQ(aetherIpVersion.trim().ifBlank { "IPv4" }))
            val innerK = aetherInnerKey.trim().ifBlank { hy2ObfsPassword.trim() }
            if (innerK.isNotBlank()) params.add("inner_key=" + encQ(innerK))
            if (aetherInnerEndpoint.isNotBlank()) params.add("inner=" + encQ(aetherInnerEndpoint.trim()))
            if (sni.isNotBlank()) params.add("sni=" + encQ(sni.trim()))
            if (alpn.isNotBlank()) params.add("alpn=" + encQ(alpn.trim()))
            if (fingerPrint.isNotBlank()) params.add("fp=" + encQ(fingerPrint.trim()))
            params.add("fragment=${if (aetherFragment) "1" else "0"}")
            if (aetherFragmentSize.isNotBlank()) params.add("fragment_size=" + encQ(aetherFragmentSize.trim()))
            if (aetherFragmentDelay.isNotBlank()) params.add("fragment_delay=" + encQ(aetherFragmentDelay.trim()))
            if (aetherEch) {
                params.add("ech=1")
                if (aetherEchDns.isNotBlank()) params.add("ech_dns=" + encQ(aetherEchDns.trim()))
                if (aetherEchDomain.isNotBlank()) params.add("ech_domain=" + encQ(aetherEchDomain.trim()))
            }
            if (aetherExitLoc.isNotBlank()) params.add("exit_loc=" + encQ(aetherExitLoc.trim().uppercase()))
            if (aetherDns.isNotBlank()) params.add("dns=" + encQ(aetherDns.trim()))
            if (aetherOpener.isNotBlank() && !aetherOpener.equals("auto", ignoreCase = true)) {
                params.add("opener=" + encQ(aetherOpener.trim().lowercase()))
            }
            if (aetherHandshakeVia.isNotBlank()) {
                params.add("handshake_via=" + encQ(aetherHandshakeVia.trim().uppercase()))
            }
            if (aetherNat64.isNotBlank() && !aetherNat64.equals("auto", ignoreCase = true)) {
                params.add("nat64=" + encQ(aetherNat64.trim()))
            }
            if (aetherTeamOrg.isNotBlank()) params.add("team_org=" + encQ(aetherTeamOrg.trim()))
            if (aetherTeamToken.isNotBlank()) params.add("team_token=" + encQ(aetherTeamToken.trim()))
            if (aetherTeamId.isNotBlank()) params.add("team_id=" + encQ(aetherTeamId.trim()))
            if (aetherTeamSecret.isNotBlank()) params.add("team_secret=" + encQ(aetherTeamSecret.trim()))
            if (aetherCommand.isNotBlank()) params.add("cmd=" + encQ(aetherCommand.trim()))
            if (spiderX.isNotBlank()) params.add("country=" + encQ(spiderX.trim().uppercase()))
            if (aetherPsiphonMode.isNotBlank() && !aetherPsiphonMode.equals("off", ignoreCase = true) || aetherHandshakeVia.isNotBlank()) {
                if (aetherPsiphonMode.isNotBlank() && !aetherPsiphonMode.equals("off", ignoreCase = true)) {
                    params.add("psiphon=" + encQ(aetherPsiphonMode.trim().lowercase()))
                }
                params.add("psiphon_mode=" + encQ(aetherPsiphonTransport.trim().ifBlank { "auto" }))
                if (aetherPsiphonTactics.isNotBlank() && !aetherPsiphonTactics.equals("auto", ignoreCase = true)) {
                    params.add("psiphon_tactics=" + encQ(aetherPsiphonTactics.trim().lowercase()))
                }
                params.add("bundled=${if (aetherPsiphonBundled) "1" else "0"}")
                if (aetherPsiphonFrontingIps.isNotBlank()) params.add("fronting_ips=" + encQ(aetherPsiphonFrontingIps.trim()))
                if (aetherPsiphonCdnLists.isNotBlank()) params.add("cdn_lists=" + encQ(aetherPsiphonCdnLists.trim()))
                if (aetherPsiphonCdnSni.isNotBlank()) params.add("cdn_sni=" + encQ(aetherPsiphonCdnSni.trim()))
            }
            if (aetherTorMode.isNotBlank() && !aetherTorMode.equals("off", ignoreCase = true)) {
                params.add("tor_mode=" + encQ(aetherTorMode.trim().lowercase()))
            }
            if (aetherTorBridgeMode.isNotBlank() && !aetherTorBridgeMode.equals("auto", ignoreCase = true)) {
                params.add("tor_bridges=" + encQ(aetherTorBridgeMode.trim().lowercase()))
            }
            if (aetherTorRelays.isNotBlank() && !aetherTorRelays.equals("auto", ignoreCase = true)) {
                params.add("tor_relays=" + encQ(aetherTorRelays.trim().lowercase()))
            }
            if (aetherTorRelayPorts.isNotBlank() && !aetherTorRelayPorts.equals("web", ignoreCase = true)) {
                params.add("tor_relay_ports=" + encQ(aetherTorRelayPorts.trim().lowercase()))
            }
            if (aetherTorCountry.isNotBlank()) {
                params.add("tor_country=" + encQ(aetherTorCountry.trim().lowercase()))
            }
            if (aetherTorDirectSecs > 0) {
                params.add("tor_direct_secs=$aetherTorDirectSecs")
            }
            if (aetherTorBridges.isNotBlank()) {
                params.add("tor_bridge_lines=" + encQ(aetherTorBridges.trim()))
            }
            if (finalMaskJson.isNotBlank()) params.add("fm=" + encQ(finalMaskJson.trim()))
            if (dialMode.isNotBlank()) params.add("dm=" + encQ(dialMode.trim()))
            if (tcpUserTimeout > 0) params.add("tut=$tcpUserTimeout")
            if (chainProxyUri.isNotBlank()) params.add("chain=" + encQ(chainProxyUri.trim()))
            val query = if (params.isNotEmpty()) "?" + params.joinToString("&") else ""
            return "aether://$encSecret@$aetherHost:$aetherPort$query$remarkCommon"
        }
        if (proto in listOf("serverless", "iran-serverless", "domainfronting", "df", "mitm", "mitm-df")) {
            val isDf = proto in listOf("domainfronting", "df", "mitm", "mitm-df")
            val scheme = if (isDf) "domainfronting" else "serverless"
            val userPart = URLEncoder.encode(uuid.trim().ifBlank { if (isDf) "mitm" else "serverless" }, "UTF-8")
            val hostVal = hostPartCommon.ifBlank { "162.159.135.42" }
            val params = mutableListOf<String>()
            if (sni.isNotBlank()) params.add("sni=" + URLEncoder.encode(sni.trim(), "UTF-8"))
            if (isDf) {
                if (host.isNotBlank()) params.add("host=" + URLEncoder.encode(host.trim(), "UTF-8"))
                params.add("mitm_mode=" + URLEncoder.encode(mode.trim().ifBlank { "xray-mitm" }, "UTF-8"))
                params.add("cdn_preset=" + URLEncoder.encode(spiderX.trim().ifBlank { "all" }, "UTF-8"))
            } else {
                params.add("mode=" + URLEncoder.encode(mode.trim().ifBlank { "tlshello" }, "UTF-8"))
                if (host.isNotBlank()) params.add("doh=" + URLEncoder.encode(host.trim(), "UTF-8"))
                params.add("udp_noise=" + if (allowInsecure) "1" else "0")
                if (spiderX.isNotBlank()) params.add("preset=" + URLEncoder.encode(spiderX.trim(), "UTF-8"))
            }
            params.add("length=" + URLEncoder.encode(path.trim().removePrefix("/").ifBlank { "10-20" }, "UTF-8"))
            params.add("interval=" + URLEncoder.encode(serviceName.trim().ifBlank { "10-20" }, "UTF-8"))
            if (shortId.isNotBlank()) params.add("maxsplit=" + URLEncoder.encode(shortId.trim(), "UTF-8"))
            if (finalMaskJson.isNotBlank()) params.add("fm=" + URLEncoder.encode(finalMaskJson.trim(), "UTF-8"))
            if (chainProxyUri.isNotBlank()) params.add("chain=" + URLEncoder.encode(chainProxyUri.trim(), "UTF-8"))
            return "$scheme://$userPart@$hostVal:$port?${params.joinToString("&")}$remarkCommon"
        }

        if (proto in listOf("stormdns", "storm", "sdns", "cottendns", "whitedns", "soar", "noizdns", "mdns", "dnst", "dnstt", "slowdns", "dns", "vaydns", "slipstream", "masterdns", "masterdnsvpn", "slipnet", "slipnet-enc")) {
            val scheme = when (proto) {
                "cottendns", "whitedns", "soar", "storm", "sdns" -> "stormdns"
                "masterdnsvpn", "mdns" -> "masterdns"
                "dnst", "noizdns", "slowdns", "dns" -> "dnstt"
                "slipnet", "slipnet-enc" -> "vaydns"
                else -> proto
            }
            val rawKey = publicKey.trim().ifBlank { uuid.trim() }
            val isDummyUser = rawKey.equals(scheme, true) || rawKey.equals(proto, true) || rawKey.equals("masterdns", true) || rawKey.equals("stormdns", true) || rawKey.equals("none", true)
            val pubOrKey = if (isDummyUser) "" else rawKey
            val safeUser = pubOrKey.ifBlank { "none" }
            val encCode = com.example.vpnclient.core.DnsTunnelLocalProxy.normalizeEncryptionCode(encryption).toString()
            val cleanDom = com.example.vpnclient.core.DnsTunnelLocalProxy.cleanTunnelDomain(server).ifBlank { server.trim() }
            val params = mutableListOf<String>()
            if (host.isNotBlank()) params.add("resolver=" + URLEncoder.encode(host.trim(), "UTF-8"))
            if (pubOrKey.isNotBlank()) {
                val keyParamName = if (scheme in listOf("masterdns", "stormdns")) "mkey" else "pubkey"
                params.add("$keyParamName=" + URLEncoder.encode(pubOrKey, "UTF-8"))
            }
            params.add("enc=" + encCode)
            if (mode.isNotBlank()) params.add("mode=" + URLEncoder.encode(mode.trim().lowercase(), "UTF-8"))
            val rtypeFinal = serviceName.trim().lowercase().ifBlank { if (scheme in listOf("stormdns", "masterdns")) "ns" else "txt" }
            params.add("rtype=" + URLEncoder.encode(rtypeFinal, "UTF-8"))
            if (finalMaskJson.isNotBlank()) params.add("fm=" + URLEncoder.encode(finalMaskJson.trim(), "UTF-8"))
            if (chainProxyUri.isNotBlank()) params.add("chain=" + URLEncoder.encode(chainProxyUri.trim(), "UTF-8"))
            val query = "?" + params.joinToString("&")
            val safePort = if (port in 1..65535) port else 53
            return "$scheme://${URLEncoder.encode(safeUser, "UTF-8")}@$cleanDom:$safePort$query$remarkCommon"
        }

        if (proto in listOf("warp", "masque", "warp-masque", "masque-h2", "masque-http2", "warp-psiphon", "psiphon", "cfon", "oblivion")) {
            val isPsiChain = proto in listOf("warp-psiphon", "psiphon", "cfon", "oblivion")
            val isMasqueH2 = !isPsiChain && (proto in listOf("masque-h2", "masque-http2") || mode.equals("masque-h2", true) || alpn.equals("h2", true))
            val isMasque = !isPsiChain && !isMasqueH2 && (proto in listOf("masque", "warp-masque") || mode.equals("masque", true))
            val scheme = when {
                isPsiChain -> "warp-psiphon"
                isMasqueH2 -> "masque-h2"
                isMasque -> "masque"
                else -> "warp"
            }
            val encSecret = URLEncoder.encode(uuid.trim().ifBlank { "auto" }, "UTF-8")
            val wHost = server.trim().let { if (it.isBlank()) "auto" else hostPartCommon }
            val wPort = if (wHost == "auto" || port <= 0) 0 else port
            val params = mutableListOf<String>()
            if (wgLocalAddress.isNotBlank()) params.add("address=" + URLEncoder.encode(wgLocalAddress.trim(), "UTF-8"))
            if (publicKey.isNotBlank()) params.add("publickey=" + URLEncoder.encode(publicKey.trim(), "UTF-8"))
            if (wgReserved.isNotBlank()) params.add("reserved=" + URLEncoder.encode(wgReserved.trim(), "UTF-8"))
            if (wgMtu in 1280..1500) params.add("mtu=$wgMtu")
            if (sni.isNotBlank()) params.add("sni=" + URLEncoder.encode(sni.trim(), "UTF-8"))
            if (alpn.isNotBlank()) params.add("alpn=" + URLEncoder.encode(alpn.trim(), "UTF-8"))
            if (fingerPrint.isNotBlank()) params.add("fp=" + URLEncoder.encode(fingerPrint.trim(), "UTF-8"))
            if (mode.isNotBlank()) params.add("mode=" + URLEncoder.encode(mode.trim(), "UTF-8"))
            if (isPsiChain) {
                val cCode = spiderX.ifBlank { serviceName }.trim().uppercase().ifBlank { "DE" }
                params.add("country=" + URLEncoder.encode(cCode, "UTF-8"))
            }
            if (finalMaskJson.isNotBlank()) params.add("fm=" + URLEncoder.encode(finalMaskJson.trim(), "UTF-8"))
            if (chainProxyUri.isNotBlank()) params.add("chain=" + URLEncoder.encode(chainProxyUri.trim(), "UTF-8"))
            val query = if (params.isNotEmpty()) "?" + params.joinToString("&") else ""
            return "$scheme://$encSecret@$wHost:$wPort$query$remarkCommon"
        }

        if (proto == "tuic" || proto == "tuicv5") {
            val tuicPass = hy2ObfsPassword.ifBlank { if (encryption != "none") encryption else "" }.trim()
            val userPart = "${URLEncoder.encode(uuid.trim(), "UTF-8")}:${URLEncoder.encode(tuicPass, "UTF-8")}"
            val params = mutableListOf<String>()
            if (sni.isNotBlank()) params.add("sni=" + URLEncoder.encode(sni.trim(), "UTF-8"))
            params.add("alpn=" + URLEncoder.encode(alpn.ifBlank { "h3" }.trim(), "UTF-8"))
            params.add("congestion_control=" + URLEncoder.encode(mode.ifBlank { "bbr" }.trim(), "UTF-8"))
            params.add("udp_relay_mode=" + URLEncoder.encode(serviceName.ifBlank { "native" }.trim(), "UTF-8"))
            if (allowInsecure) params.add("allow_insecure=1")
            if (finalMaskJson.isNotBlank()) params.add("fm=" + URLEncoder.encode(finalMaskJson.trim(), "UTF-8"))
            if (chainProxyUri.isNotBlank()) params.add("chain=" + URLEncoder.encode(chainProxyUri.trim(), "UTF-8"))
            return "tuic://$userPart@$hostPartCommon:$port?${params.joinToString("&")}$remarkCommon"
        }

        if (proto == "ssh3") {
            val authPart = if (encryption.isNotBlank() && encryption != "none") {
                "${URLEncoder.encode(uuid.trim(), "UTF-8")}:${URLEncoder.encode(encryption.trim(), "UTF-8")}"
            } else {
                URLEncoder.encode(uuid.trim().ifBlank { "root" }, "UTF-8")
            }
            val pathPart = if (path.isNotBlank()) (if (path.startsWith("/")) path else "/$path") else "/ssh3"
            val params = mutableListOf<String>()
            if (sni.isNotBlank()) params.add("sni=" + URLEncoder.encode(sni.trim(), "UTF-8"))
            params.add("alpn=" + URLEncoder.encode(alpn.ifBlank { "h3" }.trim(), "UTF-8"))
            if (fingerPrint.isNotBlank()) params.add("fp=" + URLEncoder.encode(fingerPrint.trim(), "UTF-8"))
            if (ech.isNotBlank()) params.add("ech=" + URLEncoder.encode(ech.trim(), "UTF-8"))
            if (finalMaskJson.isNotBlank()) params.add("fm=" + URLEncoder.encode(finalMaskJson.trim(), "UTF-8"))
            if (chainProxyUri.isNotBlank()) params.add("chain=" + URLEncoder.encode(chainProxyUri.trim(), "UTF-8"))
            val query = if (params.isNotEmpty()) "?" + params.joinToString("&") else ""
            return "ssh3://$authPart@$hostPartCommon:$port$pathPart$query$remarkCommon"
        }

        if (proto in listOf("trusttunnel", "tt", "sudoku", "calltunnel", "call", "gooserelay", "goose")) {
            val scheme = when (proto) {
                "tt" -> "trusttunnel"
                "call" -> "calltunnel"
                "goose" -> "gooserelay"
                else -> proto
            }
            val params = mutableListOf<String>()
            params.add("type=${networkType.ifBlank { if (scheme == "calltunnel") "kcp" else "xhttp" }}")
            params.add("security=${security.ifBlank { "tls" }}")
            if (path.isNotBlank()) params.add("path=" + URLEncoder.encode(path, "UTF-8"))
            if (host.isNotBlank()) params.add("host=" + URLEncoder.encode(host, "UTF-8"))
            if (sni.isNotBlank()) params.add("sni=" + URLEncoder.encode(sni, "UTF-8"))
            if (alpn.isNotBlank()) params.add("alpn=" + URLEncoder.encode(alpn, "UTF-8"))
            if (fingerPrint.isNotBlank()) params.add("fp=" + URLEncoder.encode(fingerPrint, "UTF-8"))
            if (mode.isNotBlank()) params.add("mode=" + URLEncoder.encode(mode, "UTF-8"))
            if (serviceName.isNotBlank()) params.add("seed=" + URLEncoder.encode(serviceName, "UTF-8"))
            if (publicKey.isNotBlank()) params.add("pbk=" + URLEncoder.encode(publicKey, "UTF-8"))
            if (shortId.isNotBlank()) params.add("sid=" + URLEncoder.encode(shortId, "UTF-8"))
            if (ech.isNotBlank()) params.add("ech=" + URLEncoder.encode(ech, "UTF-8"))
            if (finalMaskJson.isNotBlank()) params.add("fm=" + URLEncoder.encode(finalMaskJson.trim(), "UTF-8"))
            if (chainProxyUri.isNotBlank()) params.add("chain=" + URLEncoder.encode(chainProxyUri.trim(), "UTF-8"))
            return "$scheme://${URLEncoder.encode(uuid.trim(), "UTF-8")}@$hostPartCommon:$port?${params.joinToString("&")}$remarkCommon"
        }

        if (proto == "proxychain" || proto == "chain") {
            val entryB64 = Base64.encodeToString(chainProxyUri.trim().toByteArray(Charsets.UTF_8), Base64.NO_WRAP or Base64.URL_SAFE)
            val landingB64 = Base64.encodeToString(chainLandingUri.trim().toByteArray(Charsets.UTF_8), Base64.NO_WRAP or Base64.URL_SAFE)
            val remark = if (name.isNotBlank()) "#" + URLEncoder.encode(name.trim(), "UTF-8").replace("+", "%20") else "#ProxyChain"
            return "proxychain://chain@$hostPartCommon:$port?entry=${URLEncoder.encode(entryB64, "UTF-8")}&landing=${URLEncoder.encode(landingB64, "UTF-8")}$remark"
        }

        if (proto == "hysteria2" || proto == "hy2") {
            val params = mutableListOf<String>()
            if (sni.isNotBlank()) params.add("sni=" + URLEncoder.encode(sni.trim(), "UTF-8"))
            if (alpn.isNotBlank()) params.add("alpn=" + URLEncoder.encode(alpn.trim(), "UTF-8"))
            if (allowInsecure) { params.add("insecure=1"); params.add("allowInsecure=1") } else { params.add("insecure=0"); params.add("allowInsecure=0") }
            if (hy2Obfs.isNotBlank() && hy2Obfs != "none") {
                params.add("obfs=" + URLEncoder.encode(hy2Obfs.trim(), "UTF-8"))
                if (hy2ObfsPassword.isNotBlank()) {
                    params.add("obfs-password=" + URLEncoder.encode(hy2ObfsPassword.trim(), "UTF-8"))
                }
            }
            if (hy2PortHopping.isNotBlank()) {
                params.add("mport=" + URLEncoder.encode(hy2PortHopping.trim(), "UTF-8"))
            }
            if (hy2UpMbps > 0) params.add("upmbps=$hy2UpMbps")
            if (hy2DownMbps > 0) params.add("downmbps=$hy2DownMbps")
            if (finalMaskJson.isNotBlank()) params.add("fm=" + URLEncoder.encode(finalMaskJson.trim(), "UTF-8"))
            if (chainProxyUri.isNotBlank()) {
                params.add("chain=" + URLEncoder.encode(chainProxyUri.trim(), "UTF-8"))
            }
            val query = if (params.isNotEmpty()) "?" + params.joinToString("&") else ""
            val authPart = URLEncoder.encode(uuid.trim(), "UTF-8")
            return "hysteria2://$authPart@$hostPartCommon:$port$query$remarkCommon"
        }

            if (proto == "amneziawg" || proto == "awg") {
            val encSecret = URLEncoder.encode(uuid.trim().ifBlank { "entry" }, "UTF-8")
            val params = mutableListOf<String>()
            if (publicKey.isNotBlank()) params.add("publickey=" + URLEncoder.encode(publicKey.trim(), "UTF-8"))
            if (wgPresharedKey.isNotBlank()) params.add("presharedkey=" + URLEncoder.encode(wgPresharedKey.trim(), "UTF-8"))
            if (wgLocalAddress.isNotBlank()) params.add("address=" + URLEncoder.encode(wgLocalAddress.trim(), "UTF-8"))
            if (wgMtu in 1280..1500) params.add("mtu=$wgMtu")
            if (spiderX.isNotBlank()) params.add("location=" + URLEncoder.encode(spiderX.trim(), "UTF-8"))
            if (sni.isNotBlank()) params.add("datacenter=" + URLEncoder.encode(sni.trim(), "UTF-8"))
            if (awgJc > 0) params.add("jc=$awgJc")
            if (awgJmin > 0) params.add("jmin=$awgJmin")
            if (awgJmax > 0) params.add("jmax=$awgJmax")
            if (awgS1 > 0) params.add("s1=$awgS1")
            if (awgS2 > 0) params.add("s2=$awgS2")
            if (awgS3 > 0) params.add("s3=$awgS3")
            if (awgS4 > 0) params.add("s4=$awgS4")
            if (awgH1 != 1L || awgH1Max > awgH1) params.add("h1=" + if (awgH1Max > awgH1) "$awgH1-$awgH1Max" else "$awgH1")
            if (awgH2 != 2L || awgH2Max > awgH2) params.add("h2=" + if (awgH2Max > awgH2) "$awgH2-$awgH2Max" else "$awgH2")
            if (awgH3 != 3L || awgH3Max > awgH3) params.add("h3=" + if (awgH3Max > awgH3) "$awgH3-$awgH3Max" else "$awgH3")
            if (awgH4 != 4L || awgH4Max > awgH4) params.add("h4=" + if (awgH4Max > awgH4) "$awgH4-$awgH4Max" else "$awgH4")
            if (awgI1.isNotBlank()) params.add("i1=" + URLEncoder.encode(awgI1.trim(), "UTF-8"))
            if (awgI2.isNotBlank()) params.add("i2=" + URLEncoder.encode(awgI2.trim(), "UTF-8"))
            if (awgI3.isNotBlank()) params.add("i3=" + URLEncoder.encode(awgI3.trim(), "UTF-8"))
            if (awgI4.isNotBlank()) params.add("i4=" + URLEncoder.encode(awgI4.trim(), "UTF-8"))
            if (awgI5.isNotBlank()) params.add("i5=" + URLEncoder.encode(awgI5.trim(), "UTF-8"))
            if (awgHeaderProtectionKey.isNotBlank()) params.add("hpk=" + URLEncoder.encode(awgHeaderProtectionKey.trim(), "UTF-8"))
            if (awgRandomTrailers) params.add("rt=1")
            if (awgContentPaddingAddition.isNotBlank()) params.add("cpa=" + URLEncoder.encode(awgContentPaddingAddition.trim(), "UTF-8"))
            if (awgRekeyAfterTime.isNotBlank()) params.add("rat=" + URLEncoder.encode(awgRekeyAfterTime.trim(), "UTF-8"))
            if (awgRekeyTimeout.isNotBlank()) params.add("rto=" + URLEncoder.encode(awgRekeyTimeout.trim(), "UTF-8"))
            if (awgRejectAfterTime.isNotBlank()) params.add("rjt=" + URLEncoder.encode(awgRejectAfterTime.trim(), "UTF-8"))
            if (awgKeepaliveTimeout.isNotBlank()) params.add("kat=" + URLEncoder.encode(awgKeepaliveTimeout.trim(), "UTF-8"))
            if (awgMaxHandshakeAttempts.isNotBlank()) params.add("mha=" + URLEncoder.encode(awgMaxHandshakeAttempts.trim(), "UTF-8"))
            if (awgPersistentKeepaliveRange.isNotBlank()) params.add("keepalive=" + URLEncoder.encode(awgPersistentKeepaliveRange.trim(), "UTF-8"))
            else if (wgKeepAlive in 5..300) params.add("keepalive=$wgKeepAlive")
            if (awgDisableCookies) params.add("dc=1")
            if (finalMaskJson.isNotBlank()) params.add("fm=" + URLEncoder.encode(finalMaskJson.trim(), "UTF-8"))
            if (chainProxyUri.isNotBlank()) {
                params.add("chain=" + URLEncoder.encode(chainProxyUri.trim(), "UTF-8"))
            }
            val query = if (params.isNotEmpty()) "?" + params.joinToString("&") else ""
            return "awg://$encSecret@$hostPartCommon:$port$query$remarkCommon"
        }
        if (proto == "vmess") {
            val obj = JSONObject().apply {
                put("v", "2")
                put("ps", name.ifBlank { "VMess-$server" })
                put("add", server.trim())
                put("port", port.toString())
                put("id", uuid.trim())
                put("aid", "0")
                put("scy", if (encryption.isNotBlank() && encryption != "none") encryption.trim() else "auto")
                put("net", networkType.ifBlank { "tcp" })
                put("type", if (tcpHeaderType.equals("http", true)) "http" else "none")
                put("host", host.trim())
                put("path", path.trim())
                put("tls", if (security.equals("tls", ignoreCase = true)) "tls" else "")
                put("sni", sni.trim())
                put("alpn", alpn.trim())
                put("fp", fingerPrint.ifBlank { "chrome" })
                if (finalMaskJson.isNotBlank()) put("fm", finalMaskJson.trim())
                if (chainProxyUri.isNotBlank()) {
                    put("chain", chainProxyUri.trim())
                }
            }
            val b64 = Base64.encodeToString(obj.toString().toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
            return "vmess://$b64"
        }

        if (proto == "shadowsocks" || proto == "ss") {
            val method = if (encryption.isNotBlank() && encryption != "none") encryption.trim() else "chacha20-ietf-poly1305"
            val pass = uuid.trim()
            val rawUser = "$method:$pass"
            val b64User = Base64.encodeToString(rawUser.toByteArray(Charsets.UTF_8), Base64.NO_WRAP or Base64.URL_SAFE)
            val params = mutableListOf<String>()
            if (finalMaskJson.isNotBlank()) params.add("fm=" + URLEncoder.encode(finalMaskJson.trim(), "UTF-8"))
            if (chainProxyUri.isNotBlank()) params.add("chain=" + URLEncoder.encode(chainProxyUri.trim(), "UTF-8"))
            val query = if (params.isNotEmpty()) "?" + params.joinToString("&") else ""
            return "ss://$b64User@$hostPartCommon:$port$query$remarkCommon"
        }

        if (proto == "socks" || proto == "socks5" || proto == "http") {
            val scheme = if (proto == "http") "http" else "socks"
            val user = uuid.trim()
            val pass = if (encryption == "none") "" else encryption.trim()
            val authPart = if (user.isNotBlank()) {
                "${URLEncoder.encode(user, "UTF-8")}:${URLEncoder.encode(pass, "UTF-8")}@"
            } else {
                ""
            }
            val params = mutableListOf<String>()
            if (security.equals("tls", ignoreCase = true)) params.add("security=tls")
            if (sni.isNotBlank()) params.add("sni=" + URLEncoder.encode(sni.trim(), "UTF-8"))
            if (allowInsecure) params.add("allowInsecure=1")
            if (finalMaskJson.isNotBlank()) params.add("fm=" + URLEncoder.encode(finalMaskJson.trim(), "UTF-8"))
            if (chainProxyUri.isNotBlank()) params.add("chain=" + URLEncoder.encode(chainProxyUri.trim(), "UTF-8"))
            val query = if (params.isNotEmpty()) "?" + params.joinToString("&") else ""
            return "$scheme://$authPart$hostPartCommon:$port$query$remarkCommon"
        }

        if (proto == "wireguard" || proto == "wg") {
            val encSecret = URLEncoder.encode(uuid.trim(), "UTF-8")
            val params = mutableListOf<String>()
            if (wgLocalAddress.isNotBlank()) {
                params.add("address=" + URLEncoder.encode(wgLocalAddress.trim(), "UTF-8"))
            }
            if (publicKey.isNotBlank()) {
                params.add("publickey=" + URLEncoder.encode(publicKey.trim(), "UTF-8"))
            }
            if (wgReserved.isNotBlank()) {
                params.add("reserved=" + URLEncoder.encode(wgReserved.trim(), "UTF-8"))
            }
            if (wgPresharedKey.isNotBlank()) {
                params.add("presharedkey=" + URLEncoder.encode(wgPresharedKey.trim(), "UTF-8"))
            }
            if (wgMtu in 1280..1500) {
                params.add("mtu=$wgMtu")
            }
            if (finalMaskJson.isNotBlank()) params.add("fm=" + URLEncoder.encode(finalMaskJson.trim(), "UTF-8"))
            if (chainProxyUri.isNotBlank()) {
                params.add("chain=" + URLEncoder.encode(chainProxyUri.trim(), "UTF-8"))
            }
            val query = if (params.isNotEmpty()) "?" + params.joinToString("&") else ""
            return "wireguard://$encSecret@$hostPartCommon:$port$query$remarkCommon"
        }

        if (proto == "vless" || proto == "trojan") {
            val params = mutableListOf<String>()
            params.add("type=${networkType.ifBlank { "tcp" }}")
            params.add("security=${security.ifBlank { "none" }}")
            if (encryption.isNotBlank() && proto == "vless") {
                params.add("encryption=" + URLEncoder.encode(encryption, "UTF-8"))
            }
            if (path.isNotBlank()) params.add("path=" + URLEncoder.encode(path, "UTF-8"))
            if (host.isNotBlank()) params.add("host=" + URLEncoder.encode(host, "UTF-8"))
            if (sni.isNotBlank()) params.add("sni=" + URLEncoder.encode(sni, "UTF-8"))
            if (alpn.isNotBlank()) params.add("alpn=" + URLEncoder.encode(alpn, "UTF-8"))
            if (fingerPrint.isNotBlank()) params.add("fp=" + URLEncoder.encode(fingerPrint, "UTF-8"))
            if (flow.isNotBlank()) params.add("flow=" + URLEncoder.encode(flow, "UTF-8"))
            if (publicKey.isNotBlank()) params.add("pbk=" + URLEncoder.encode(publicKey, "UTF-8"))
            if (shortId.isNotBlank()) params.add("sid=" + URLEncoder.encode(shortId, "UTF-8"))
            if (spiderX.isNotBlank()) params.add("spx=" + URLEncoder.encode(spiderX, "UTF-8"))
            if (serviceName.isNotBlank()) params.add("serviceName=" + URLEncoder.encode(serviceName, "UTF-8"))
            if (mode.isNotBlank()) params.add("mode=" + URLEncoder.encode(mode, "UTF-8"))
            if (ech.isNotBlank()) params.add("ech=" + URLEncoder.encode(ech, "UTF-8"))
            if (allowInsecure) params.add("allowInsecure=1")
            if (finalMaskJson.isNotBlank()) params.add("fm=" + URLEncoder.encode(finalMaskJson.trim(), "UTF-8"))
            if (cipherSuites.isNotBlank()) params.add("cs=" + URLEncoder.encode(cipherSuites.trim(), "UTF-8"))
            if (curvePreferences.isNotBlank()) params.add("cp=" + URLEncoder.encode(curvePreferences.trim(), "UTF-8"))
            if (enableSessionResumption) params.add("sr=1")
            if (dialMode.isNotBlank()) params.add("dm=" + URLEncoder.encode(dialMode.trim(), "UTF-8"))
            if (tcpUserTimeout > 0) params.add("tut=$tcpUserTimeout")
            if (acceptProxyProtocol) params.add("proxyProtocol=1")
            if (tcpHeaderType.equals("http", ignoreCase = true)) {
                params.add("headerType=http")
                if (httpMethod.isNotBlank() && !httpMethod.equals("GET", ignoreCase = true)) {
                    params.add("httpMethod=" + URLEncoder.encode(httpMethod.trim().uppercase(), "UTF-8"))
                }
            }
            if (!sockoptTcpNoDelay) params.add("tnd=0")
            if (sockoptTcpFastOpen) params.add("tfo=1")
            if (sockoptTcpMptcp) params.add("mptcp=1")
            if (sockoptKeepAliveIdle > 0) params.add("kai=$sockoptKeepAliveIdle")
            if (sockoptDomainStrategy.isNotBlank()) params.add("sds=" + URLEncoder.encode(sockoptDomainStrategy.trim(), "UTF-8"))
            if (tcpMaskType.isNotBlank() && !tcpMaskType.equals("none", ignoreCase = true)) {
                params.add("tcpmask=" + URLEncoder.encode(tcpMaskType.trim(), "UTF-8"))
                if (tcpMaskLength.isNotBlank()) params.add("tmlen=" + URLEncoder.encode(tcpMaskLength.trim(), "UTF-8"))
                if (tcpMaskInterval.isNotBlank()) params.add("tmint=" + URLEncoder.encode(tcpMaskInterval.trim(), "UTF-8"))
            }
            if (chainProxyUri.isNotBlank()) params.add("chain=" + URLEncoder.encode(chainProxyUri.trim(), "UTF-8"))
            return "$proto://${URLEncoder.encode(uuid.trim(), "UTF-8")}@$hostPartCommon:$port?${params.joinToString("&")}$remarkCommon"
        }
        return ""
    }
}

object ConfigParser {

    private val vaultByUuid = ConcurrentHashMap<String, ParsedConfig>()
    private val vaultByHostPort = ConcurrentHashMap<String, ParsedConfig>()

    private fun cacheConfig(cfg: ParsedConfig) {
        val u = cfg.uuid.trim()
        val isPlaceholder = u.isEmpty() || u.lowercase() in setOf(
            "stormdns", "masterdns", "dnstt", "vaydns", "slipstream",
            "serverless", "mitm", "psiphon", "auto", "none", "00000000-0000-0000-0000-000000000000"
        )
        if (!isPlaceholder) {
            vaultByUuid[u] = cfg.copy()
        }
        if (cfg.server.isNotBlank() && !cfg.server.equals("auto", ignoreCase = true)) {
            vaultByHostPort["${cfg.server.trim().lowercase()}:${cfg.port}"] = cfg.copy()
        }
    }
    fun sanitizeWgAddresses(raw: String): String {
        val ipv4Cidr = Regex("^\\d{1,3}(\\.\\d{1,3}){3}(/\\d{1,2})?$")
        val ipv6Cidr = Regex("^[0-9a-fA-F:]+(/\\d{1,3})?$")
        val valid = raw.split(",")
            .map { it.trim() }
            .filter { item ->
                item.isNotEmpty() && (ipv4Cidr.matches(item) || (item.contains(":") && ipv6Cidr.matches(item)))
            }
        return if (valid.isEmpty()) "172.16.0.2/32" else valid.joinToString(", ")
    }

    const val FM_TLSHELLO_0_LEN = """{"tcp":[{"type":"merge","settings":{"times":100,"delayMs":30,"maxBytes":16384}},{"type":"fragment","settings":{"packets":"tlshello","lengths":["0","105","1"],"delays":["0"],"maxSplit":"0"}},{"type":"fragment","settings":{"packets":"1-1","lengths":["115","1"],"delays":["1"],"maxSplit":"11"}}]}"""
    const val FM_TLSHELLO_6_98 = """{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["6","98","1"],"delays":["0"],"maxSplit":"0"}},{"type":"fragment","settings":{"packets":"1-1","lengths":["114","1"],"delays":["1"],"maxSplit":"11"}}]}"""
    const val FM_OOB_MERGE = """{"tcp":[{"type":"merge","settings":{"times":100,"delayMs":30,"maxBytes":16384}},{"type":"fragment","settings":{"packets":"1-1","lengths":["76"],"delays":["30"],"maxSplit":"2"}}]}"""
    const val FM_UDP_NOISE = """{"udp":[{"type":"noise","settings":{"reset":"28","noise":[{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"}]}}]}"""

    fun expandFinalMaskParam(rawFm: String): String {
        val t = rawFm.trim()
        if (t.isEmpty() || t.equals("default", true) || t.equals("none", true)) return ""
        return when (t.lowercase()) {
            "tlshello-0-len", "0-104-1-0-0-114-1-1-11", "fragb" -> FM_TLSHELLO_0_LEN
            "tlshello-6-98", "6-98-1-0-0-114-1-1-11", "fraga" -> FM_TLSHELLO_6_98
            "oob", "oob-merge" -> FM_OOB_MERGE
            "udp-noise", "rnd-24-1200-1230" -> FM_UDP_NOISE
            "merge" -> mergeFinalMaskJson(FM_TLSHELLO_0_LEN, FM_UDP_NOISE)
            else -> t
        }
    }

    fun mergeFinalMaskJson(baseJson: String, addJson: String): String {
        return try {
            val res = if (baseJson.trim().startsWith("{")) JSONObject(baseJson.trim()) else JSONObject()
            val add = if (addJson.trim().startsWith("{")) JSONObject(addJson.trim()) else return res.toString()
            add.optJSONArray("tcp")?.let { newTcp ->
                val curTcp = res.optJSONArray("tcp") ?: JSONArray()
                for (i in 0 until newTcp.length()) curTcp.put(newTcp.get(i))
                res.put("tcp", curTcp)
            }
            add.optJSONArray("udp")?.let { newUdp ->
                val curUdp = res.optJSONArray("udp") ?: JSONArray()
                for (i in 0 until newUdp.length()) curUdp.put(newUdp.get(i))
                res.put("udp", curUdp)
            }
            res.toString()
        } catch (_: Throwable) {
            addJson.ifBlank { baseJson }
        }
    }

    private fun splitHostAndPort(hostPort: String, defaultPort: Int): Pair<String, Int> {
        val hp = hostPort.trim().substringBefore("/")
        if (hp.isEmpty()) return "" to defaultPort
        if (hp.startsWith("[")) {
            val cb = hp.indexOf(']')
            if (cb > 0) {
                val h = hp.substring(1, cb).trim()
                val p = if (cb + 2 <= hp.length && hp[cb + 1] == ':') {
                    hp.substring(cb + 2).trim().toIntOrNull() ?: defaultPort
                } else defaultPort
                return h to p
            }
            return hp.trim('[', ']') to defaultPort
        }
        if (hp.count { it == ':' } > 1) return hp to defaultPort
        val cIdx = hp.lastIndexOf(':')
        return if (cIdx > 0) {
            hp.substring(0, cIdx).trim() to (hp.substring(cIdx + 1).trim().toIntOrNull() ?: defaultPort)
        } else {
            hp to defaultPort
        }
    }

    fun restoreAdvancedFields(cfg: ParsedConfig) {
        cfg.wgLocalAddress = sanitizeWgAddresses(cfg.wgLocalAddress)
        // Aether & FirefoxVPN store 100% of fields explicitly in their URI -> never overwrite with stale vault cache!
        if (cfg.protocol.lowercase() in listOf("aether", "gool", "tor-only", "psiphon-only", "firefoxvpn", "fxvpn", "ffvpn")) {
            return
        }
        val cached = vaultByUuid[cfg.uuid.trim()]
            ?: vaultByHostPort["${cfg.server.trim().lowercase()}:${cfg.port}"]
            ?: return

        if (cfg.encryption.isBlank() || (cfg.encryption == "none" && !com.example.vpnclient.core.DnsTunnelLocalProxy.isDnsTunnelProtocol(cfg.protocol))) {
            cfg.encryption = cached.encryption
        }
        if (cfg.ech.isBlank()) cfg.ech = cached.ech
        if (cfg.path.isBlank()) cfg.path = cached.path
        if (cfg.host.isBlank()) cfg.host = cached.host
        if (cfg.sni.isBlank()) cfg.sni = cached.sni
        if (cfg.alpn.isBlank()) cfg.alpn = cached.alpn
        if (cfg.publicKey.isBlank()) cfg.publicKey = cached.publicKey
        if (cfg.wgReserved.isBlank()) cfg.wgReserved = cached.wgReserved
        if (cfg.wgPresharedKey.isBlank()) cfg.wgPresharedKey = cached.wgPresharedKey
        if (cfg.wgLocalAddress.isBlank()) cfg.wgLocalAddress = cached.wgLocalAddress
        if (cfg.chainProxyUri.isBlank()) cfg.chainProxyUri = cached.chainProxyUri
        if (cfg.chainLandingUri.isBlank()) cfg.chainLandingUri = cached.chainLandingUri
        if (cfg.hy2Obfs.isBlank()) cfg.hy2Obfs = cached.hy2Obfs
        if (cfg.hy2ObfsPassword.isBlank()) cfg.hy2ObfsPassword = cached.hy2ObfsPassword
        if (cfg.hy2PortHopping.isBlank()) cfg.hy2PortHopping = cached.hy2PortHopping
        if (cfg.finalMaskJson.isBlank()) cfg.finalMaskJson = cached.finalMaskJson
        if (cfg.cipherSuites.isBlank()) cfg.cipherSuites = cached.cipherSuites
        if (cfg.curvePreferences.isBlank()) cfg.curvePreferences = cached.curvePreferences
        if (!cfg.enableSessionResumption) cfg.enableSessionResumption = cached.enableSessionResumption
        if (cfg.dialMode.isBlank()) cfg.dialMode = cached.dialMode
        if (cfg.aetherTorMode == "off" && cached.aetherTorMode != "off") cfg.aetherTorMode = cached.aetherTorMode
        if (cfg.aetherTorBridgeMode == "auto" && cached.aetherTorBridgeMode != "auto") cfg.aetherTorBridgeMode = cached.aetherTorBridgeMode
        if (cfg.aetherTorBridges.isBlank()) cfg.aetherTorBridges = cached.aetherTorBridges
        if (cfg.tcpUserTimeout <= 0) cfg.tcpUserTimeout = cached.tcpUserTimeout
        if (!cfg.acceptProxyProtocol) cfg.acceptProxyProtocol = cached.acceptProxyProtocol
        if (cfg.tcpHeaderType == "none" && cached.tcpHeaderType != "none") cfg.tcpHeaderType = cached.tcpHeaderType
        if (cfg.httpMethod == "GET" && cached.httpMethod != "GET") cfg.httpMethod = cached.httpMethod
        if (!cfg.sockoptTcpFastOpen) cfg.sockoptTcpFastOpen = cached.sockoptTcpFastOpen
        if (!cfg.sockoptTcpMptcp) cfg.sockoptTcpMptcp = cached.sockoptTcpMptcp
        if (cfg.sockoptKeepAliveIdle <= 0) cfg.sockoptKeepAliveIdle = cached.sockoptKeepAliveIdle
        if (cfg.sockoptDomainStrategy.isBlank()) cfg.sockoptDomainStrategy = cached.sockoptDomainStrategy
        if (cfg.tcpMaskType == "none" && cached.tcpMaskType != "none") {
            cfg.tcpMaskType = cached.tcpMaskType
            cfg.tcpMaskLength = cached.tcpMaskLength
            cfg.tcpMaskInterval = cached.tcpMaskInterval
        }
        if (cached.protocol.equals("amneziawg", true) || cached.protocol.equals("awg", true)) {
            cfg.protocol = "amneziawg"
            cfg.awgJc = cached.awgJc
            cfg.awgJmin = cached.awgJmin
            cfg.awgJmax = cached.awgJmax
            cfg.awgS1 = cached.awgS1
            cfg.awgS2 = cached.awgS2
            cfg.awgS3 = cached.awgS3
            cfg.awgS4 = cached.awgS4
            cfg.awgH1 = cached.awgH1
            cfg.awgH2 = cached.awgH2
            cfg.awgH3 = cached.awgH3
            cfg.awgH4 = cached.awgH4
            cfg.awgH1Max = cached.awgH1Max
            cfg.awgH2Max = cached.awgH2Max
            cfg.awgH3Max = cached.awgH3Max
            cfg.awgH4Max = cached.awgH4Max
            if (cfg.awgI1.isBlank()) cfg.awgI1 = cached.awgI1
            if (cfg.awgI2.isBlank()) cfg.awgI2 = cached.awgI2
            if (cfg.awgI3.isBlank()) cfg.awgI3 = cached.awgI3
            if (cfg.awgI4.isBlank()) cfg.awgI4 = cached.awgI4
            if (cfg.awgI5.isBlank()) cfg.awgI5 = cached.awgI5
            if (cfg.awgHeaderProtectionKey.isBlank()) cfg.awgHeaderProtectionKey = cached.awgHeaderProtectionKey
            if (!cfg.awgRandomTrailers) cfg.awgRandomTrailers = cached.awgRandomTrailers
            if (cfg.awgContentPaddingAddition.isBlank()) cfg.awgContentPaddingAddition = cached.awgContentPaddingAddition
            if (cfg.awgRekeyAfterTime.isBlank()) cfg.awgRekeyAfterTime = cached.awgRekeyAfterTime
            if (cfg.awgRekeyTimeout.isBlank()) cfg.awgRekeyTimeout = cached.awgRekeyTimeout
            if (cfg.awgRejectAfterTime.isBlank()) cfg.awgRejectAfterTime = cached.awgRejectAfterTime
            if (cfg.awgKeepaliveTimeout.isBlank()) cfg.awgKeepaliveTimeout = cached.awgKeepaliveTimeout
            if (cfg.awgMaxHandshakeAttempts.isBlank()) cfg.awgMaxHandshakeAttempts = cached.awgMaxHandshakeAttempts
            if (cfg.awgPersistentKeepaliveRange.isBlank()) cfg.awgPersistentKeepaliveRange = cached.awgPersistentKeepaliveRange
            if (!cfg.awgDisableCookies) cfg.awgDisableCookies = cached.awgDisableCookies
        }
    }
    private fun decodeUrlParam(value: String?): String {
        if (value.isNullOrEmpty()) return ""
        return try {
            URLDecoder.decode(value.replace("+", "%2B"), "UTF-8")
        } catch (_: Exception) {
            value
        }
    }

    private fun tryDecompressBytes(rawBytes: ByteArray): String? {
        if (rawBytes.isEmpty()) return null
        if (rawBytes.size > 2 && rawBytes[0] == 0x1F.toByte() && rawBytes[1] == 0x8B.toByte()) {
            try {
                java.util.zip.GZIPInputStream(java.io.ByteArrayInputStream(rawBytes)).use { gis ->
                    val s = gis.bufferedReader(Charsets.UTF_8).readText().trim()
                    if (s.isNotEmpty()) return s
                }
            } catch (_: Throwable) {}
        }
        // Check if rawBytes is ALREADY plain UTF-8 JSON, INI, TOML, or URI BEFORE running Inflater
        val direct = String(rawBytes, Charsets.UTF_8).trim()
        if (direct.isNotEmpty()) {
            val isPlainStructured = (direct.startsWith("{") && direct.endsWith("}")) ||
                (direct.startsWith("[") && direct.contains("]")) ||
                direct.contains("://") ||
                direct.contains("whitedns.profile") ||
                direct.contains("encryption_key") ||
                direct.contains("DOMAINS")
            val nonPrintableCount = direct.count { it.code < 9 || (it.code in 14..31) || it == '\uFFFD' }
            if (isPlainStructured || nonPrintableCount == 0) {
                return direct
            }
        }
        for (offset in intArrayOf(0, 4)) {
            if (rawBytes.size > offset + 2) {
                for (nowrap in booleanArrayOf(false, true)) {
                    val inf = java.util.zip.Inflater(nowrap)
                    try {
                        inf.setInput(rawBytes, offset, rawBytes.size - offset)
                        val bos = java.io.ByteArrayOutputStream()
                        val buf = ByteArray(4096)
                        var loops = 0
                        while (!inf.finished() && loops < 128) {
                            val n = inf.inflate(buf)
                            if (n > 0) bos.write(buf, 0, n)
                            else if (inf.needsInput() || inf.needsDictionary()) break
                            loops++
                        }
                        val outBytes = bos.toByteArray()
                        if (outBytes.size >= 8) {
                            val s = String(outBytes, Charsets.UTF_8).trim()
                            if (s.isNotEmpty() && s.count { it.code in 32..126 || it == '\n' || it == '\r' } > s.length * 0.85) {
                                return s
                            }
                        }
                    } catch (_: Throwable) {
                    } finally {
                        inf.end()
                    }
                }
            }
        }
        if (direct.isNotEmpty() && direct.count { it.code < 9 || (it.code in 14..31) || it == '\uFFFD' } <= direct.length * 0.15) {
            return direct
        }
        return null
    }

    fun decodeBase64Safe(input: String): String? {
        val raw = decodeUrlParam(input.trim())
            .replace("\r", "")
            .replace("\n", "")
            .replace("\t", "")
            .replace(" ", "")
        if (raw.isEmpty()) return null
        val standardB64 = raw.replace('-', '+').replace('_', '/').trimEnd('=')
        val padded = when (standardB64.length % 4) {
            2 -> "$standardB64=="
            3 -> "$standardB64="
            else -> standardB64
        }
        for (flag in intArrayOf(Base64.NO_WRAP, Base64.DEFAULT, Base64.URL_SAFE or Base64.NO_WRAP)) {
            try {
                val bytes = Base64.decode(if (flag == (Base64.URL_SAFE or Base64.NO_WRAP)) raw else padded, flag)
                tryDecompressBytes(bytes)?.let { return it }
            } catch (_: Exception) {}
        }
        return null
    }

    private fun extractRawQueryParams(rawUri: String): Map<String, String> {
        val map = mutableMapOf<String, String>()
        val qStart = rawUri.indexOf('?')
        if (qStart == -1) return map
        val hashStart = rawUri.indexOf('#', qStart)
        val queryPart = if (hashStart == -1) rawUri.substring(qStart + 1) else rawUri.substring(qStart + 1, hashStart)
        for (pair in queryPart.split("&")) {
            val eq = pair.indexOf('=')
            if (eq > 0) {
                val rawKey = pair.substring(0, eq).trim().lowercase()
                val rawVal = pair.substring(eq + 1).trim()
                val decoded = decodeUrlParam(rawVal)
                map[rawKey] = decoded
                val unprefixed = rawKey.removePrefix("t.").removePrefix("b.")
                if (unprefixed != rawKey && !map.containsKey(unprefixed)) {
                    map[unprefixed] = decoded
                }
                val noSep = unprefixed.replace("-", "").replace("_", "")
                if (noSep != unprefixed && !map.containsKey(noSep)) {
                    map[noSep] = decoded
                }
            }
        }
        return map
    }

    fun isWireGuardIniConfig(text: String): Boolean {
        val lower = text.lowercase()
        return lower.contains("[interface]") && lower.contains("[peer]") && lower.contains("privatekey")
    }

    fun isDnsTunnelTomlOrJson(text: String): Boolean {
        val t = text.trim()
        val low = t.lowercase()
        if (t.startsWith("{") && t.endsWith("}")) {
            if (low.contains("\"outbounds\"") && !low.contains("\"masterdns\"") && !low.contains("\"stormdns\"") && !low.contains("\"vaydns\"") && !low.contains("\"slipstream\"") && !low.contains("\"dnstt\"") && !low.contains("\"slowdns\"")) {
                return false
            }
            return low.contains("\"masterdns\"") || low.contains("\"stormdns\"") ||
                low.contains("\"whitedns.profile\"") || low.contains("\"stormsettings\"") ||
                low.contains("\"cottensettings\"") || low.contains("\"mastersettings\"") ||
                low.contains("\"vaydns\"") || low.contains("\"slipstream\"") ||
                low.contains("\"dnstt\"") || low.contains("\"slowdns\"") || low.contains("\"noizdns\"") ||
                low.contains("\"soar\"") || low.contains("\"cottendns\"") ||
                low.contains("\"whitedns\"") || low.contains("\"ns_domain\"") ||
                low.contains("\"tunnel_domain\"") || low.contains("\"tunneldomain\"") ||
                low.contains("\"dnstt_compat\"") || low.contains("\"data_encryption_method\"") ||
                low.contains("\"dataencryptionmethod\"") || low.contains("\"encryption_key\"") ||
                low.contains("\"encryptionkey\"") ||
                ((low.contains("\"domains\"") || low.contains("\"domain\"") || low.contains("\"ns\"") || low.contains("\"nameserver\"")) &&
                    (low.contains("\"key\"") || low.contains("\"mkey\"") || low.contains("\"pubkey\"") || low.contains("\"public_key\"") || low.contains("\"publickey\"") || low.contains("\"resolvers\"") || low.contains("\"resolver\"") || low.contains("\"dns\"") || low.contains("\"protocol_type\"")))
        }
        return (low.contains("domains") || low.contains("domain") || low.contains("ns_domain") || low.contains("nameserver")) &&
            (low.contains("encryption_key") || low.contains("data_encryption_method") || low.contains("protocol_type") || low.contains("pubkey") || low.contains("public_key") || low.contains("resolvers") || low.contains("resolver") || low.contains("dnstt") || low.contains("slowdns") || low.contains("vaydns") || low.contains("slipstream") || low.contains("stormdns") || low.contains("masterdns"))
    }

    private fun extractTomlPairsIncludingMultiline(rawText: String): Map<String, String> {
        val map = linkedMapOf<String, String>()
        val lines = rawText.lines()
        var i = 0
        while (i < lines.size) {
            val line = lines[i].trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("[")) {
                i++
                continue
            }
            val eqIdx = line.indexOf('=')
            if (eqIdx > 0) {
                val k = line.substring(0, eqIdx).trim().lowercase()
                var rawVal = line.substring(eqIdx + 1).trim()
                if (rawVal.startsWith("[") && !rawVal.contains("]")) {
                    val sb = StringBuilder(rawVal)
                    while (i + 1 < lines.size) {
                        i++
                        val nextLine = lines[i].substringBefore("#").trim()
                        sb.append(" ").append(nextLine)
                        if (nextLine.contains("]")) break
                    }
                    rawVal = sb.toString()
                } else {
                    var inQuotes = false
                    var qChar = '"'
                    var cutAt = rawVal.length
                    for (cIdx in rawVal.indices) {
                        val ch = rawVal[cIdx]
                        if (inQuotes) {
                            if (ch == qChar) inQuotes = false
                        } else {
                            if (ch == '"' || ch == '\'') {
                                inQuotes = true
                                qChar = ch
                            } else if (ch == '#') {
                                cutAt = cIdx
                                break
                            }
                        }
                    }
                    rawVal = rawVal.substring(0, cutAt).trim()
                }
                map[k] = rawVal.trim('[', ']', '"', '\'', ' ')
            }
            i++
        }
        return map
    }

    fun parse(raw: String): ParsedConfig? {
        val normalizedInput = AmneziaConfigDecoder.normalizeInput(raw)
        var trimmed = normalizedInput.trim()
        if (trimmed.isEmpty()) return null
        if (!trimmed.contains("://") && !trimmed.startsWith("{") && !isWireGuardIniConfig(trimmed) && !isDnsTunnelTomlOrJson(trimmed)) {
            val decodedB64 = decodeBase64Safe(trimmed)
            if (!decodedB64.isNullOrBlank() && (decodedB64.contains("://") || decodedB64.startsWith("{") || isWireGuardIniConfig(decodedB64) || isDnsTunnelTomlOrJson(decodedB64))) {
                val firstLine = decodedB64.lines().map { it.trim() }.firstOrNull { it.isNotEmpty() } ?: decodedB64
                trimmed = if (decodedB64.startsWith("{") || isWireGuardIniConfig(decodedB64) || isDnsTunnelTomlOrJson(decodedB64)) decodedB64 else firstLine
            }
        }
        if (com.example.vpnclient.core.OpenVpnEngine.isOpenVpnProfile(trimmed)) {
            parseOpenVpnInput(trimmed)?.let { return it }
        }
        if (isWireGuardIniConfig(trimmed)) {
            return parseWireGuardOrAwgIni(trimmed)
        }
        if (isDnsTunnelTomlOrJson(trimmed)) {
            val defaultP = when {
                trimmed.contains("vaydns", true) -> "vaydns"
                trimmed.contains("slipstream", true) -> "slipstream"
                trimmed.contains("masterdns", true) -> "masterdns"
                trimmed.contains("dnstt", true) || trimmed.contains("slowdns", true) || trimmed.contains("noizdns", true) -> "dnstt"
                else -> "stormdns"
            }
            parseDnsTunnelTomlOrJson(trimmed, defaultP)?.let { return it }
        }
        return when {
            trimmed.startsWith("firefoxvpn://", ignoreCase = true) ||
            trimmed.startsWith("fxvpn://", ignoreCase = true) ||
            trimmed.startsWith("ffvpn://", ignoreCase = true) -> parseFirefoxVpnUri(trimmed)
            trimmed.startsWith("operavpn://", ignoreCase = true) -> parseOperaVpnUri(trimmed)
            trimmed.startsWith("ssh://", ignoreCase = true) -> parseSshUri(trimmed)
            trimmed.startsWith("aether://", ignoreCase = true) ||
            trimmed.startsWith("gool://", ignoreCase = true) ||
            trimmed.startsWith("tor-only://", ignoreCase = true) ||
            trimmed.startsWith("aether-tor://", ignoreCase = true) ||
            trimmed.startsWith("warp-tor://", ignoreCase = true) -> parseAetherUri(trimmed)
            trimmed.startsWith("serverless://", ignoreCase = true) ||
            trimmed.startsWith("iran-serverless://", ignoreCase = true) ||
            trimmed.startsWith("domainfronting://", ignoreCase = true) ||
            trimmed.startsWith("df://", ignoreCase = true) ||
            trimmed.startsWith("mitm://", ignoreCase = true) ||
            trimmed.startsWith("mitm-df://", ignoreCase = true) -> parseServerlessOrDomainFronting(trimmed)
            trimmed.startsWith("stormdns://", ignoreCase = true) ||
            trimmed.startsWith("storm://", ignoreCase = true) ||
            trimmed.startsWith("sdns://", ignoreCase = true) ||
            trimmed.startsWith("cottendns://", ignoreCase = true) ||
            trimmed.startsWith("whitedns://", ignoreCase = true) ||
            trimmed.startsWith("soar://", ignoreCase = true) ||
            trimmed.startsWith("noizdns://", ignoreCase = true) ||
            trimmed.startsWith("mdns://", ignoreCase = true) ||
            trimmed.startsWith("dnst://", ignoreCase = true) ||
            trimmed.startsWith("dnstt://", ignoreCase = true) ||
            trimmed.startsWith("slowdns://", ignoreCase = true) ||
            trimmed.startsWith("dns://", ignoreCase = true) ||
            trimmed.startsWith("vaydns://", ignoreCase = true) ||
            trimmed.startsWith("slipstream://", ignoreCase = true) ||
            trimmed.startsWith("masterdns://", ignoreCase = true) ||
            trimmed.startsWith("masterdnsvpn://", ignoreCase = true) ||
            trimmed.startsWith("slipnet://", ignoreCase = true) ||
            trimmed.startsWith("slipnet-enc://", ignoreCase = true) -> parseDnsTunnelUri(trimmed)
            trimmed.startsWith("proxychain://", ignoreCase = true) ||
            trimmed.startsWith("chain://", ignoreCase = true) -> parseProxyChainUri(trimmed)
            trimmed.startsWith("tuic://", ignoreCase = true) ||
            trimmed.startsWith("tuicv5://", ignoreCase = true) -> parseTuic(trimmed)
            trimmed.startsWith("psiphon-only://", ignoreCase = true) -> parsePsiphonOnlyUri(trimmed)
            trimmed.startsWith("warp-psiphon://", ignoreCase = true) ||
            trimmed.startsWith("psiphon://", ignoreCase = true) ||
            trimmed.startsWith("cfon://", ignoreCase = true) ||
            trimmed.startsWith("oblivion://", ignoreCase = true) ||
            trimmed.startsWith("warp://", ignoreCase = true) ||
            trimmed.startsWith("masque://", ignoreCase = true) ||
            trimmed.startsWith("masque-h2://", ignoreCase = true) ||
            trimmed.startsWith("masque-http2://", ignoreCase = true) ||
            trimmed.startsWith("masque2://", ignoreCase = true) ||
            trimmed.startsWith("warp-masque://", ignoreCase = true) -> parseWarpOrMasque(trimmed)
            trimmed.startsWith("ssh3://", ignoreCase = true) -> parseSsh3(trimmed)
            trimmed.startsWith("trusttunnel://", ignoreCase = true) ||
            trimmed.startsWith("tt://", ignoreCase = true) -> parseAdvancedCustomUri(trimmed, "trusttunnel")
            trimmed.startsWith("sudoku://", ignoreCase = true) -> parseAdvancedCustomUri(trimmed, "sudoku")
            trimmed.startsWith("calltunnel://", ignoreCase = true) ||
            trimmed.startsWith("call://", ignoreCase = true) -> parseAdvancedCustomUri(trimmed, "calltunnel")
            trimmed.startsWith("gooserelay://", ignoreCase = true) ||
            trimmed.startsWith("goose://", ignoreCase = true) -> parseAdvancedCustomUri(trimmed, "gooserelay")
            trimmed.startsWith("xdrive://", ignoreCase = true) -> parseAdvancedCustomUri(trimmed, "vless", forcedNet = "xdrive")
            trimmed.startsWith("mkcp://", ignoreCase = true) ||
            trimmed.startsWith("kcp://", ignoreCase = true) -> parseAdvancedCustomUri(trimmed, "vless", forcedNet = "kcp")
            trimmed.startsWith("hysteria2://", ignoreCase = true) ||
            trimmed.startsWith("hy2://", ignoreCase = true) -> parseHysteria2(trimmed)
            trimmed.startsWith("awg://", ignoreCase = true) ||
            trimmed.startsWith("amneziawg://", ignoreCase = true) -> parseWireGuardOrAwgUri(trimmed, isAwg = true)
            trimmed.startsWith("wireguard://", ignoreCase = true) ||
            trimmed.startsWith("wg://", ignoreCase = true) -> parseWireGuardOrAwgUri(trimmed, isAwg = false)
            trimmed.startsWith("ss://", ignoreCase = true) -> parseShadowsocks(trimmed)
            trimmed.startsWith("socks://", ignoreCase = true) ||
            trimmed.startsWith("socks5://", ignoreCase = true) -> parseSocksOrHttp(trimmed, "socks")
            trimmed.startsWith("http://", ignoreCase = true) ||
            trimmed.startsWith("https://", ignoreCase = true) -> parseSocksOrHttp(trimmed, "http")
            trimmed.startsWith("vless://", ignoreCase = true) -> parseVlessOrTrojan(trimmed, "vless")
            trimmed.startsWith("trojan://", ignoreCase = true) -> parseVlessOrTrojan(trimmed, "trojan")
            trimmed.startsWith("vmess://", ignoreCase = true) -> parseVmess(trimmed)
            else -> null
        }
    }

    private fun parseOpenVpnInput(raw: String): ParsedConfig? {
        return try {
            val trimmed = raw.trim()
            if (trimmed.startsWith("openvpn://", ignoreCase = true) || trimmed.startsWith("ovpn://", ignoreCase = true)) {
                val hashIdx = trimmed.indexOf('#')
                val remark = if (hashIdx != -1 && hashIdx + 1 < trimmed.length) decodeUrlParam(trimmed.substring(hashIdx + 1)).trim() else ""
                val withoutHash = if (hashIdx != -1) trimmed.substring(0, hashIdx) else trimmed
                val qMap = extractRawQueryParams("vless://" + trimmed.substringAfter("://"))
                val hostPortPart = withoutHash.substringAfter("://").substringBefore("?").substringAfterLast("@").trim('/')
                val rawOvpn = com.example.vpnclient.core.OpenVpnEngine.decodeCompressedOvpn(qMap["ovpn"] ?: "")
                val userVal = qMap["user"] ?: qMap["username"] ?: ""
                val passVal = qMap["pass"] ?: qMap["password"] ?: ""
                val prof = if (rawOvpn.isNotBlank()) com.example.vpnclient.core.OpenVpnEngine.parseOvpnText(rawOvpn, userVal, passVal) else null
                val host = prof?.host?.ifBlank { null } ?: hostPortPart.substringBefore(":").removeSurrounding("[", "]").trim()
                val port = prof?.port ?: hostPortPart.substringAfter(":", "1194").toIntOrNull()?.takeIf { it in 1..65535 } ?: 1194
                if (host.isBlank()) return null
                val protoVal = (prof?.proto ?: qMap["proto"] ?: "udp").lowercase()
                val cipherVal = (prof?.cipher ?: qMap["cipher"] ?: "AES-256-GCM").uppercase()
                val tlsModeVal = (prof?.tlsMode ?: qMap["tls"] ?: "none").lowercase()
                val kdVal = prof?.keyDirection ?: (qMap["kd"]?.toIntOrNull() ?: 1)
                return ParsedConfig(
                    protocol = "openvpn",
                    name = remark.ifBlank { "OpenVPN-$host" },
                    server = host,
                    port = port,
                    uuid = userVal.ifBlank { "ovpn" },
                    networkType = protoVal,
                    security = if (tlsModeVal == "none") "tls" else tlsModeVal,
                    ovpnRawProfile = rawOvpn,
                    ovpnUsername = userVal,
                    ovpnPassword = passVal,
                    ovpnProto = protoVal,
                    ovpnCipher = cipherVal,
                    ovpnTlsMode = tlsModeVal,
                    ovpnKeyDirection = kdVal
                ).also { cacheConfig(it) }
            }
            val prof = com.example.vpnclient.core.OpenVpnEngine.parseOvpnText(trimmed) ?: return null
            val firstComment = trimmed.lines().firstOrNull { it.trim().startsWith("#") && it.trim().length > 2 }
                ?.trim()?.removePrefix("#")?.trim().orEmpty()
            ParsedConfig(
                protocol = "openvpn",
                name = firstComment.ifBlank { "OpenVPN-${prof.host}" },
                server = prof.host,
                port = prof.port,
                uuid = prof.username.ifBlank { "ovpn" },
                networkType = prof.proto,
                security = if (prof.tlsMode == "none") "tls" else prof.tlsMode,
                ovpnRawProfile = prof.rawOvpn,
                ovpnUsername = prof.username,
                ovpnPassword = prof.password,
                ovpnProto = prof.proto,
                ovpnCipher = prof.cipher,
                ovpnTlsMode = prof.tlsMode,
                ovpnKeyDirection = prof.keyDirection
            ).also { cacheConfig(it) }
        } catch (_: Throwable) {
            null
        }
    }

    private fun parseFirefoxVpnUri(rawUri: String): ParsedConfig? {
        return try {
            val trimmed = rawUri.trim()
            val hashIdx = trimmed.indexOf('#')
            val remark = if (hashIdx != -1 && hashIdx + 1 < trimmed.length) decodeUrlParam(trimmed.substring(hashIdx + 1)).trim() else ""
            val normalized = "vless://" + trimmed.substringAfter("://")
            val qMap = extractRawQueryParams(normalized)
            val bodyBeforeQuery = (if (hashIdx != -1) trimmed.substring(0, hashIdx) else trimmed).substringAfter("://").substringBefore("?").trim('/')
            var cc = (qMap["country"] ?: "REC").trim().uppercase()
            var hostPort = bodyBeforeQuery
            if (bodyBeforeQuery.contains("@")) {
                val u = decodeUrlParam(bodyBeforeQuery.substringBeforeLast("@")).trim().uppercase()
                if (u.length in 2..3) cc = u
                hostPort = bodyBeforeQuery.substringAfterLast("@").trim()
            }
            val host = hostPort.substringBefore(":").removeSurrounding("[", "]").trim().ifBlank { "p.m1.fastly-masque.net" }
            val port = hostPort.substringAfter(":", "2499").toIntOrNull()?.takeIf { it in 1..65535 } ?: 2499
            val city = (qMap["city"] ?: "").trim()
            val transport = (qMap["transport"] ?: "h2").trim().lowercase()
            val pinnedEdge = (qMap["edge"] ?: "").trim()
            val frag = (qMap["frag"] ?: "off").trim().lowercase()
            ParsedConfig(
                protocol = "firefoxvpn",
                name = remark.ifBlank { "FirefoxVPN ($cc)" },
                server = host,
                port = port,
                uuid = cc,
                networkType = transport,
                security = "tls",
                host = pinnedEdge,
                mode = transport,
                serviceName = city,
                spiderX = cc,
                allowInsecure = (frag == "sni" || frag == "first-byte" || frag == "1")
            ).also { cacheConfig(it) }
        } catch (_: Throwable) {
            null
        }
    }

    private fun parseOperaVpnUri(rawUri: String): ParsedConfig? {
        return try {
            val trimmed = rawUri.trim()
            val hashIdx = trimmed.indexOf('#')
            val hashRemark = if (hashIdx != -1 && hashIdx + 1 < trimmed.length) decodeUrlParam(trimmed.substring(hashIdx + 1)).trim() else ""
            val normalized = "vless://" + trimmed.substringAfter("://")
            val qMap = extractRawQueryParams(normalized)
            val bodyBeforeQuery = (if (hashIdx != -1) trimmed.substring(0, hashIdx) else trimmed).substringAfter("://").substringBefore("?").trim('/')
            var devId = ""
            var devPass = ""
            var hostPort = bodyBeforeQuery
            if (bodyBeforeQuery.contains("@")) {
                val authPart = bodyBeforeQuery.substringBeforeLast("@")
                hostPort = bodyBeforeQuery.substringAfterLast("@")
                if (authPart.contains(":")) {
                    devId = decodeUrlParam(authPart.substringBefore(":")).trim()
                    devPass = decodeUrlParam(authPart.substringAfter(":")).trim()
                } else {
                    devId = decodeUrlParam(authPart).trim()
                }
            }
            if (devId.equals("auto", true)) devId = ""
            val (h, p) = splitHostAndPort(hostPort, 443)
            val region = (qMap["region"] ?: "EU").trim().uppercase().ifBlank { "EU" }
            val sni = (qMap["sni"] ?: "").trim()
            val frag = qMap["frag"] == "1" || qMap["frag"].equals("true", true)
            ParsedConfig(
                protocol = "operavpn",
                name = hashRemark.ifBlank { "Opera VPN • $region" },
                server = h.ifBlank { "auto" },
                port = p.takeIf { it in 1..65535 } ?: 443,
                uuid = devId,
                encryption = devPass.ifBlank { "none" },
                sni = sni,
                spiderX = region,
                allowInsecure = frag
            )
        } catch (_: Throwable) {
            null
        }
    }

    private fun parseSshUri(rawUri: String): ParsedConfig? {
        return try {
            val trimmed = rawUri.trim()
            val hashIdx = trimmed.indexOf('#')
            val hashRemark = if (hashIdx != -1 && hashIdx + 1 < trimmed.length) decodeUrlParam(trimmed.substring(hashIdx + 1)).trim() else ""
            val normalized = "vless://" + trimmed.substringAfter("://")
            val qMap = extractRawQueryParams(normalized)
            val bodyBeforeQuery = (if (hashIdx != -1) trimmed.substring(0, hashIdx) else trimmed).substringAfter("://").substringBefore("?").trim('/')
            var user = "root"
            var pass = ""
            var hostPort = bodyBeforeQuery
            if (bodyBeforeQuery.contains("@")) {
                val authPart = bodyBeforeQuery.substringBeforeLast("@")
                hostPort = bodyBeforeQuery.substringAfterLast("@")
                if (authPart.contains(":")) {
                    user = decodeUrlParam(authPart.substringBefore(":")).trim().ifBlank { "root" }
                    pass = decodeUrlParam(authPart.substringAfter(":")).trim()
                } else {
                    user = decodeUrlParam(authPart).trim().ifBlank { "root" }
                }
            }
            val (h, p) = splitHostAndPort(hostPort, 22)
            if (h.isBlank()) return null
            val keyPem = (qMap["key"] ?: "").trim()
            ParsedConfig(
                protocol = "ssh",
                name = hashRemark.ifBlank { "SSH • $h:$p" },
                server = h,
                port = p.takeIf { it in 1..65535 } ?: 22,
                uuid = user,
                encryption = pass.ifBlank { "none" },
                publicKey = keyPem
            )
        } catch (_: Throwable) {
            null
        }
    }

    private fun parseAetherUri(rawUri: String): ParsedConfig? {
        return try {
            val trimmed = rawUri.trim()
            val hashIdx = trimmed.indexOf('#')
            val hashRemark = if (hashIdx != -1 && hashIdx + 1 < trimmed.length) decodeUrlParam(trimmed.substring(hashIdx + 1)).trim() else ""
            val normalized = "vless://" + trimmed.substringAfter("://")
            val qMap = extractRawQueryParams(normalized)
            val bodyBeforeQuery = (if (hashIdx != -1) trimmed.substring(0, hashIdx) else trimmed).substringAfter("://").substringBefore("?").trim('/')
            var privKey = qMap["privatekey"] ?: qMap["secretkey"] ?: qMap["key"] ?: ""
            var hostPortPart = bodyBeforeQuery
            if (bodyBeforeQuery.contains("@")) {
                privKey = decodeUrlParam(bodyBeforeQuery.substringBeforeLast("@")).trim()
                hostPortPart = bodyBeforeQuery.substringAfterLast("@").trim()
            }
            if (privKey.isBlank() || privKey.equals("auto", true)) {
                privKey = ""
            }
            val (parsedHost, parsedPort) = splitHostAndPort(hostPortPart, 0)
            var host = parsedHost.trim()
            var port = parsedPort
            if (host.isBlank() || host.equals("auto", true) || host == "0") {
                host = "auto"
                port = 0
            }
            val pubKey = (qMap["publickey"] ?: qMap["pbk"] ?: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=").trim()
            val localAddr = sanitizeWgAddresses((qMap["address"] ?: "172.16.0.2/32").trim())
            val reserved = (if (qMap.containsKey("reserved")) qMap["reserved"].orEmpty() else "").trim()
            val mtu = (qMap["mtu"] ?: "1280").toIntOrNull()?.coerceIn(1280, 1420) ?: 1280
            // Support both KeepConnect Pro (`mode=`) and PattNG (`protocol=` + `transport=`) Aether URI parameters
            val pattProto = (qMap["protocol"] ?: "").trim().lowercase()
            val pattTransport = (qMap["transport"] ?: "").trim().lowercase()
            val mode = (qMap["mode"] ?: when (pattProto) {
                "wg", "wireguard", "warp" -> "wg"
                "gool", "wiw", "warp-in-warp" -> "wiw"
                "mim", "masque-in-masque" -> "mim"
                "wg-over-masque" -> "gool"
                "masque" -> if (pattTransport == "h3" || pattTransport == "quic") "masque" else "masque-h2"
                else -> "masque-h2"
            }).trim()
            if (host == "auto" && !qMap["outer"].isNullOrBlank()) {
                val (oHost, oPort) = splitHostAndPort(qMap["outer"].orEmpty().trim(), if (mode == "wg" || mode == "wiw") 2408 else 443)
                if (oHost.isNotBlank()) {
                    host = oHost
                    port = oPort
                }
            }
            val rawScan = (qMap["scan_mode"] ?: qMap["scan"] ?: "Normal").trim()
            val scanMode = when (rawScan.lowercase()) {
                "fast", "turbo" -> "Fast"
                "thorough" -> "Thorough"
                "validated", "verified" -> "Validated"
                "ultra", "ironclad" -> "Ironclad"
                else -> "Normal"
            }
            val rawObs = (qMap["obscurity"] ?: qMap["noize"] ?: "Automatic").trim()
            val obscurity = when (rawObs.lowercase()) {
                "off", "none" -> "Off"
                "light" -> "Light"
                "firewall" -> "Firewall"
                "balanced", "normal" -> "Normal"
                "gfw", "goshit" -> "GFW"
                "aggressive" -> "Aggressive"
                else -> "Automatic"
            }
            val rawIpVer = (qMap["ip_ver"] ?: qMap["ip"] ?: if (host.contains(":")) "IPv6" else "IPv4").trim()
            val ipVer = when {
                rawIpVer.equals("ipv6", true) || rawIpVer == "6" -> "IPv6"
                rawIpVer.equals("ipv4/ipv6", true) || rawIpVer.equals("both", true) || rawIpVer.equals("dual", true) -> "IPv4/IPv6"
                else -> "IPv4"
            }
            val innerKey = (qMap["inner_key"] ?: "").trim()
            val innerEndpoint = (qMap["inner"] ?: qMap["inner_endpoint"] ?: "").trim()
            val sni = (qMap["sni"] ?: "www.cloudflare.com").trim()
            val alpn = (qMap["alpn"] ?: if (mode == "wg" || mode == "wiw") "" else if (mode == "masque") "h3" else "h2").trim()
            val fp = (qMap["fp"] ?: qMap["fingerprint"] ?: "chrome").trim()
            val fragEnabled = if (qMap.containsKey("fragment")) qMap["fragment"] != "0" else true
            val fragSize = (qMap["fragment_size"] ?: "").trim()
            val fragDelay = (qMap["fragment_delay"] ?: "").trim()
            val echEnabled = qMap["ech"] == "1" || qMap["ech"].equals("true", true) || qMap["ech"].equals("auto", true)
            val echDns = (qMap["ech_dns"] ?: "").trim()
            val echDomain = (qMap["ech_domain"] ?: "").trim()
            val exitLoc = (qMap["exit_loc"] ?: "").trim().uppercase()
            val aetherDns = (qMap["dns"] ?: "").trim()
            val aetherOpener = (qMap["opener"] ?: "auto").trim().lowercase().let {
                if (it in listOf("auto", "stun", "quic-v2", "off")) it else "auto"
            }
            val aetherHandshakeVia = (qMap["handshake_via"] ?: "").trim().uppercase().takeIf { Regex("^[A-Z]{2}$").matches(it) }.orEmpty()
            val aetherNat64 = (qMap["nat64"] ?: "").trim()
            val aetherTeamOrg = (qMap["team_org"] ?: qMap["organization"] ?: "").trim()
            val aetherTeamToken = (qMap["team_token"] ?: qMap["access_token"] ?: "").trim()
            val aetherTeamId = (qMap["team_id"] ?: qMap["access_id"] ?: "").trim()
            val aetherTeamSecret = (qMap["team_secret"] ?: qMap["access_secret"] ?: "").trim()
            val aetherCmd = (qMap["cmd"] ?: qMap["command"] ?: "").trim()
            val country = (qMap["country"] ?: qMap["region"] ?: "DE").trim().uppercase().take(2)
            val psiMode = (qMap["psiphon"] ?: "off").trim().lowercase().let {
                when (it) {
                    "chain", "masque-psiphon" -> "masque-psiphon"
                    "warp-psiphon" -> "warp-psiphon"
                    "reverse", "psiphon-reverse" -> "psiphon-reverse"
                    "only", "psiphon-only" -> "psiphon-only"
                    else -> "off"
                }
            }
            val psiTransport = (qMap["psiphon_mode"] ?: "auto").trim().lowercase()
            val psiTactics = (qMap["psiphon_tactics"] ?: "auto").trim().lowercase().let {
                if (it in listOf("auto", "off", "on")) it else "auto"
            }
            val psiBundled = (qMap["bundled"] ?: qMap["psiphon_bundled"] ?: "1") != "0"
            val psiFronting = (qMap["fronting_ips"] ?: qMap["cdn_ips"] ?: "").trim()
            val psiCdnLists = (qMap["cdn_lists"] ?: qMap["cdn_sets"] ?: "").trim()
            val psiCdnSni = (qMap["cdn_sni"] ?: "").trim()
            val schemeLow = trimmed.substringBefore("://").lowercase().trim()
            val defaultTorMode = when (schemeLow) {
                "tor-only" -> "tor-only"
                "aether-tor", "warp-tor" -> "tor"
                else -> "off"
            }
            val torMode = (qMap["tor_mode"] ?: qMap["tor"] ?: defaultTorMode).trim().lowercase().let {
                when (it) {
                    "1", "true", "on", "tor", "chain" -> "tor"
                    "reverse", "tor-reverse" -> "tor-reverse"
                    "only", "tor-only" -> "tor-only"
                    else -> "off"
                }
            }
            val torBridgeMode = (qMap["tor_bridges"] ?: "auto").trim().lowercase().let {
                when (it) {
                    "always", "first" -> "always"
                    "off", "never" -> "off"
                    "custom", "own" -> "custom"
                    else -> "auto"
                }
            }
            val torRelays = (qMap["tor_relays"] ?: "auto").trim().lowercase().let {
                if (it in listOf("auto", "only", "off")) it else "auto"
            }
            val torRelayPorts = (qMap["tor_relay_ports"] ?: "web").trim().lowercase().let {
                if (it in listOf("web", "any")) it else "web"
            }
            val torCountry = (qMap["tor_country"] ?: "").trim().lowercase().takeIf { Regex("^[a-z]{2}$").matches(it) }.orEmpty()
            val torDirectSecs = (qMap["tor_direct_secs"] ?: "0").toIntOrNull()?.coerceIn(0, 300) ?: 0
            val torBridgeLines = (qMap["tor_bridge_lines"] ?: qMap["tor_bridge"] ?: qMap["bridge"] ?: qMap["bridges"]?.replace(";", "\n") ?: "").trim()
            val fmVal = expandFinalMaskParam(qMap["fm"] ?: qMap["finalmask"] ?: "")
            val dmVal = (qMap["dm"] ?: qMap["dialmode"] ?: qMap["dialMode"] ?: "").trim()
            val tutVal = (qMap["tut"] ?: "0").toIntOrNull()?.coerceAtLeast(0) ?: 0
            val chainUri = qMap["chain"] ?: ""
            val defaultLabel = when {
                psiMode == "psiphon-only" -> "Aether (Psiphon-Only)"
                psiMode == "psiphon-reverse" -> "Aether (Psiphon ➔ MASQUE)"
                psiMode != "off" -> "Aether (Psiphon $country)"
                torMode == "tor-only" -> "Aether (Tor-Only)"
                torMode == "tor-reverse" -> "Aether (Tor ➔ MASQUE)"
                torMode == "tor" -> "Aether (MASQUE ➔ Tor)"
                host == "auto" -> "Aether ($ipVer Auto)"
                else -> "Aether-$host"
            }
            ParsedConfig(
                protocol = "aether",
                name = hashRemark.ifBlank { defaultLabel },
                server = host,
                port = port,
                uuid = privKey,
                hy2ObfsPassword = innerKey,
                networkType = if (mode == "wg" || mode == "wiw") "udp" else "xhttp",
                security = if (mode == "wg" || mode == "wiw") "none" else "tls",
                path = scanMode,
                shortId = obscurity,
                host = ipVer,
                sni = sni,
                alpn = alpn,
                fingerPrint = fp,
                mode = mode,
                spiderX = country,
                publicKey = pubKey,
                wgLocalAddress = localAddr,
                wgReserved = reserved,
                wgMtu = mtu,
                finalMaskJson = fmVal,
                dialMode = dmVal,
                tcpUserTimeout = tutVal,
                aetherTorMode = torMode,
                aetherTorBridgeMode = torBridgeMode,
                aetherTorBridges = torBridgeLines,
                aetherTorRelays = torRelays,
                aetherTorRelayPorts = torRelayPorts,
                aetherTorCountry = torCountry,
                aetherTorDirectSecs = torDirectSecs,
                aetherIpVersion = ipVer,
                aetherScanMode = scanMode,
                aetherObscurity = obscurity,
                aetherInnerKey = innerKey,
                aetherInnerEndpoint = innerEndpoint,
                aetherFragment = fragEnabled,
                aetherFragmentSize = fragSize,
                aetherFragmentDelay = fragDelay,
                aetherEch = echEnabled,
                aetherEchDns = echDns,
                aetherEchDomain = echDomain,
                aetherExitLoc = exitLoc,
                aetherDns = aetherDns,
                aetherOpener = aetherOpener,
                aetherHandshakeVia = aetherHandshakeVia,
                aetherNat64 = aetherNat64,
                aetherTeamOrg = aetherTeamOrg,
                aetherTeamToken = aetherTeamToken,
                aetherTeamId = aetherTeamId,
                aetherTeamSecret = aetherTeamSecret,
                aetherCommand = aetherCmd,
                aetherPsiphonMode = psiMode,
                aetherPsiphonTransport = psiTransport,
                aetherPsiphonTactics = psiTactics,
                aetherPsiphonBundled = psiBundled,
                aetherPsiphonFrontingIps = psiFronting,
                aetherPsiphonCdnLists = psiCdnLists,
                aetherPsiphonCdnSni = psiCdnSni,
                chainProxyUri = chainUri
            )
        } catch (_: Exception) {
            null
        }
    }
    private fun parsePsiphonOnlyUri(rawUri: String): ParsedConfig? {
        return try {
            val trimmed = rawUri.trim()
            val hashIdx = trimmed.indexOf('#')
            val hashRemark = if (hashIdx != -1 && hashIdx + 1 < trimmed.length) decodeUrlParam(trimmed.substring(hashIdx + 1)).trim() else ""
            val normalized = "vless://" + trimmed.substringAfter("://")
            val qMap = extractRawQueryParams(normalized)
            val bodyBeforeQuery = (if (hashIdx != -1) trimmed.substring(0, hashIdx) else trimmed).substringAfter("://").substringBefore("?").trim('/')
            val hostPortPart = if (bodyBeforeQuery.contains("@")) bodyBeforeQuery.substringAfterLast("@") else bodyBeforeQuery
            val bindHost = hostPortPart.substringBefore(":").removeSurrounding("[", "]").trim().let {
                if (it.isBlank() || it == "1270.0.1" || it.equals("auto", true)) "127.0.0.1" else it
            }
            val bindPort = hostPortPart.substringAfter(":", "10820").toIntOrNull()?.takeIf { it in 1024..65535 } ?: 10820
            val psiMode = (qMap["psiphon_mode"] ?: qMap["psi_mode"] ?: "auto").trim()
            val entries = (qMap["server_entries"] ?: "shipped-list").trim()
            val bundled = (qMap["bundled"] ?: "1") != "0"
            val frontingIps = (qMap["fronting_ips"] ?: "").trim()
            val cdnLists = (qMap["cdn_lists"] ?: "").trim()
            val country = (qMap["country"] ?: "").trim().uppercase()
            val fmVal = expandFinalMaskParam(qMap["fm"] ?: qMap["finalmask"] ?: "")
            ParsedConfig(
                protocol = "psiphon-only",
                name = hashRemark.ifBlank { "Psiphon-Only ($bindHost:$bindPort)" },
                server = bindHost,
                port = bindPort,
                uuid = "psiphon",
                mode = "psiphon-only",
                serviceName = psiMode,
                path = entries,
                allowInsecure = bundled,
                host = frontingIps,
                shortId = cdnLists,
                spiderX = country,
                finalMaskJson = fmVal
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }
    private fun parseWarpOrMasque(rawUri: String): ParsedConfig? {
        return try {
            val trimmed = rawUri.trim()
            val low = trimmed.lowercase()
            val hashIdx = trimmed.indexOf('#')
            val remark = if (hashIdx != -1 && hashIdx + 1 < trimmed.length) decodeUrlParam(trimmed.substring(hashIdx + 1)).trim() else ""
            val normalized = "vless://" + trimmed.substringAfter("://")
            val qMap = extractRawQueryParams(normalized)
            val bodyBeforeQuery = (if (hashIdx != -1) trimmed.substring(0, hashIdx) else trimmed).substringAfter("://").substringBefore("?").trim('/')
            val isPsiChain = low.startsWith("warp-psiphon://") || low.startsWith("psiphon://") || low.startsWith("cfon://") || low.startsWith("oblivion://") || (qMap["mode"] ?: "").contains("psiphon", true)
            val isMasqueH2 = !isPsiChain && (low.startsWith("masque-h2://") || low.startsWith("masque-http2://") || (qMap["mode"] ?: "").equals("masque-h2", true) || (qMap["alpn"] ?: "").equals("h2", true))
            val isMasque = !isPsiChain && !isMasqueH2 && (low.startsWith("masque://") || low.startsWith("masque2://") || low.startsWith("warp-masque://") || (qMap["mode"] ?: "").equals("masque", true))
            var privKey = qMap["privatekey"] ?: qMap["secretkey"] ?: qMap["key"] ?: ""
            var hostPortPart = bodyBeforeQuery
            if (bodyBeforeQuery.contains("@")) {
                privKey = decodeUrlParam(bodyBeforeQuery.substringBeforeLast("@")).trim()
                hostPortPart = bodyBeforeQuery.substringAfterLast("@").trim()
            }
            if (privKey.isBlank() || privKey.equals("auto", true)) {
                privKey = ""
            }
            val defWPort = if (isMasque || isMasqueH2 || isPsiChain) 443 else 2408
            val (wParsedHost, wParsedPort) = splitHostAndPort(hostPortPart, defWPort)
            var host = wParsedHost.trim()
            var port = wParsedPort
            if (host.isBlank() || host.equals("auto", true) || host == "0") {
                host = "auto"
                port = 0
            }
            val pubKey = (qMap["publickey"] ?: qMap["pbk"] ?: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=").trim()
            val localAddr = sanitizeWgAddresses((qMap["address"] ?: qMap["ip"] ?: "172.16.0.2/32").trim())
            val reserved = (if (qMap.containsKey("reserved")) qMap["reserved"].orEmpty() else "142,88,21").trim()
            val mtu = (qMap["mtu"] ?: "1280").toIntOrNull()?.coerceIn(1280, 1420) ?: 1280
            val sni = (qMap["sni"] ?: "consumer-masque.cloudflareclient.com").trim()
            val fp = (qMap["fp"] ?: qMap["fingerprint"] ?: if (isMasqueH2 || isPsiChain) "firefox" else "chrome").trim()
            val country = (qMap["country"] ?: qMap["region"] ?: "DE").trim().uppercase().take(2)
            val fmVal = expandFinalMaskParam(qMap["fm"] ?: qMap["finalmask"] ?: "")
            val chainUri = qMap["chain"] ?: ""
            val defaultLabel = when {
                isPsiChain -> "WARP➔Psiphon ($country)"
                isMasqueH2 -> "MASQUE-H2-$host"
                isMasque -> "WARP-MASQUE-$host"
                else -> "WARP-$host"
            }
            ParsedConfig(
                protocol = when {
                    isPsiChain -> "warp-psiphon"
                    isMasqueH2 -> "masque-h2"
                    isMasque -> "masque"
                    else -> "warp"
                },
                name = remark.ifBlank { defaultLabel },
                server = host,
                port = port,
                uuid = privKey,
                networkType = if (isMasqueH2) "xhttp" else if (isMasque) "quic" else "udp",
                security = if (isMasque || isMasqueH2) "tls" else "none",
                sni = sni,
                alpn = if (isMasqueH2) "h2" else if (isMasque) "h3" else "",
                fingerPrint = fp,
                mode = if (isMasqueH2) "masque-h2" else if (isMasque) "masque" else "wg",
                spiderX = country,
                serviceName = country,
                publicKey = pubKey,
                wgLocalAddress = localAddr,
                wgReserved = reserved,
                wgMtu = mtu,
                finalMaskJson = fmVal,
                chainProxyUri = chainUri
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }
    private fun parseServerlessOrDomainFronting(rawUri: String): ParsedConfig? {
        return try {
            val trimmed = rawUri.trim()
            val low = trimmed.lowercase()
            val isDf = low.startsWith("domainfronting://") || low.startsWith("df://") || low.startsWith("mitm://") || low.startsWith("mitm-df://")
            val hashIdx = trimmed.indexOf('#')
            val remark = if (hashIdx != -1 && hashIdx + 1 < trimmed.length) decodeUrlParam(trimmed.substring(hashIdx + 1)).trim() else ""
            val normalized = "vless://" + trimmed.substringAfter("://")
            val qMap = extractRawQueryParams(normalized)
            val bodyBeforeQuery = (if (hashIdx != -1) trimmed.substring(0, hashIdx) else trimmed).substringAfter("://").substringBefore("?").trim('/')
            var userId = if (isDf) "mitm" else "serverless"
            var hostPortPart = bodyBeforeQuery
            if (bodyBeforeQuery.contains("@")) {
                userId = decodeUrlParam(bodyBeforeQuery.substringBeforeLast("@")).trim().ifBlank { userId }
                hostPortPart = bodyBeforeQuery.substringAfterLast("@").trim()
            }
            val host = hostPortPart.substringBefore(":").removeSurrounding("[", "]").trim().ifBlank { if (isDf) "www.google.com" else "162.159.135.42" }
            val port = hostPortPart.substringAfter(":", "443").toIntOrNull()?.takeIf { it in 1..65535 } ?: 443
            val sni = (qMap["sni"] ?: if (isDf) "www.google.com" else "speed.cloudflare.com").trim()
            val hostHeaderOrDoh = (qMap["doh"] ?: qMap["host"] ?: if (isDf) "" else "https://8.8.8.8/dns-query").trim()
            val fragMode = (qMap["mitm_mode"] ?: qMap["mode"] ?: if (isDf) "xray-mitm" else "tlshello").trim()
            val fragLen = (qMap["length"] ?: qMap["len"] ?: "10-20").trim()
            val fragInt = (qMap["interval"] ?: qMap["delay"] ?: "10-20").trim()
            val maxSplit = (qMap["maxsplit"] ?: "").trim()
            val cdnPreset = (qMap["cdn_preset"] ?: qMap["preset"] ?: if (isDf) "all" else "fragA").trim()
            val udpNoise = (qMap["udp_noise"] ?: "0") == "1" || (qMap["udp_noise"] ?: "").equals("true", true)
            val fmVal = expandFinalMaskParam(qMap["fm"] ?: qMap["finalmask"] ?: "")
            val chainUri = qMap["chain"] ?: ""
            val defaultName = if (isDf) "MitM-DomainFronting ($cdnPreset)" else "Serverless ($cdnPreset)"
            ParsedConfig(
                protocol = if (isDf) "domainfronting" else "serverless",
                name = remark.ifBlank { defaultName },
                server = host,
                port = port,
                uuid = userId,
                sni = sni,
                host = hostHeaderOrDoh,
                mode = fragMode,
                path = fragLen,
                serviceName = fragInt,
                shortId = maxSplit,
                spiderX = cdnPreset,
                allowInsecure = udpNoise,
                finalMaskJson = fmVal,
                chainProxyUri = chainUri
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }

    private val RESOLVER_ARRAY_KEYS = setOf(
        "resolvers", "resolver", "client_resolvers", "clientresolvers",
        "dns_servers", "dnsservers", "dns_list", "dnslist", "nameservers"
    )

    private fun collectAllJsonObjects(root: JSONObject): List<JSONObject> {
        val result = mutableListOf<JSONObject>()
        val queue = java.util.ArrayDeque<JSONObject>()
        queue.add(root)
        while (!queue.isEmpty() && result.size < 64) {
            val cur = queue.removeFirst()
            result.add(cur)
            val it = cur.keys()
            while (it.hasNext()) {
                val key = it.next()
                if (RESOLVER_ARRAY_KEYS.contains(key.lowercase())) continue
                when (val v = cur.opt(key)) {
                    is JSONObject -> queue.add(v)
                    is JSONArray -> {
                        for (i in 0 until v.length().coerceAtMost(16)) {
                            (v.opt(i) as? JSONObject)?.let { queue.add(it) }
                        }
                    }
                }
            }
        }
        return result
    }

    private fun findJsonValueIgnoreCase(obj: JSONObject, candidateKeys: List<String>): String {
        val objectsToSearch = collectAllJsonObjects(obj)
        for (targetKey in candidateKeys) {
            for (cur in objectsToSearch) {
                val keysIt = cur.keys()
                while (keysIt.hasNext()) {
                    val k = keysIt.next()
                    if (k.equals(targetKey, ignoreCase = true)) {
                        val rawVal = cur.opt(k)
                        if (rawVal != null && rawVal != JSONObject.NULL) {
                            when (rawVal) {
                                is JSONArray -> {
                                    if (rawVal.length() > 0) {
                                        val items = (0 until rawVal.length()).mapNotNull { idx ->
                                            val elem = rawVal.opt(idx)
                                            when (elem) {
                                                is JSONObject -> {
                                                    val h = elem.optString("address")
                                                        .ifBlank { elem.optString("ip") }
                                                        .ifBlank { elem.optString("host") }
                                                        .ifBlank { elem.optString("domain") }
                                                        .trim()
                                                    val p = elem.optInt("port", 0)
                                                    if (h.isNotEmpty() && p in 1..65535 && !h.contains(":")) "$h:$p" else h
                                                }
                                                else -> elem?.toString()?.trim()
                                            }?.takeIf { it.isNotBlank() && it != "null" }
                                        }
                                        if (items.isNotEmpty()) return items.joinToString(",")
                                    }
                                }
                                is JSONObject -> Unit
                                else -> {
                                    val s = rawVal.toString().trim()
                                    if (s.isNotEmpty() && s != "null") return s
                                }
                            }
                        }
                    }
                }
            }
        }
        return ""
    }

    private fun normalizeDnsRecordType(raw: String, defaultType: String = "ns"): String {
        val firstToken = raw.split(",", ";", " ", "[", "]", "\"", "'")
            .map { it.trim().lowercase() }
            .firstOrNull { it.isNotEmpty() } ?: return defaultType
        return when (firstToken) {
            "2", "ns", "ns_record", "nsrecord" -> "ns"
            "16", "txt" -> "txt"
            "5", "cname" -> "cname"
            "1", "a" -> "a"
            "28", "aaaa" -> "aaaa"
            "33", "srv" -> "srv"
            "10", "null" -> "null"
            "auto", "random" -> firstToken
            else -> if (firstToken in listOf("ns", "txt", "cname", "a", "aaaa", "srv", "null", "auto", "random")) firstToken else defaultType
        }
    }

    private fun normalizeDnsEncryptionParam(raw: String, defaultProto: String): String {
        val clean = raw.substringBefore("#").substringBefore("//").trim().lowercase()
        if (clean.isEmpty()) {
            return if (defaultProto in listOf("stormdns", "masterdns", "cottendns", "vaydns")) "1" else "5"
        }
        return com.example.vpnclient.core.DnsTunnelLocalProxy.normalizeEncryptionCode(clean).toString()
    }

    private fun parseDnsTunnelTomlOrJson(rawText: String, defaultProto: String = "stormdns", fallbackRemark: String = ""): ParsedConfig? {
        return try {
            val trimmed = rawText.trim()
            if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
                val obj = JSONObject(trimmed)
                val protoRaw = findJsonValueIgnoreCase(obj, listOf("protocol", "engine", "core", "backend", "tunnel_type", "tunnelType", "type")).lowercase().trim()
                val proto = when (protoRaw) {
                    "cottendns", "whitedns", "soar", "storm", "sdns", "stormdns" -> "stormdns"
                    "dnst", "slowdns", "noizdns", "dns", "dnstt" -> "dnstt"
                    "masterdnsvpn", "mdns", "masterdns" -> "masterdns"
                    "slipnet", "slipnet-enc", "vaydns" -> "vaydns"
                    "slipstream" -> "slipstream"
                    else -> defaultProto
                }
                val domainRaw = findJsonValueIgnoreCase(
                    obj,
                    listOf(
                        "domains", "domain", "tunnelDomain", "tunnel_domain", "nsDomain", "ns_domain",
                        "nsRecord", "ns_record", "nsHost", "ns_host", "serverDomain", "server_domain",
                        "dnsDomain", "dns_domain", "zone", "hostname", "hostName",
                        "ns", "nameserver", "server", "host", "addr", "address", "target", "endpoint"
                    )
                )
                val domain = domainRaw.split(",")
                    .map { com.example.vpnclient.core.DnsTunnelLocalProxy.cleanTunnelDomain(it) }
                    .firstOrNull { it.contains(".") && !it.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) }
                    ?: domainRaw.split(",").map { com.example.vpnclient.core.DnsTunnelLocalProxy.cleanTunnelDomain(it) }.firstOrNull { it.isNotBlank() }
                    ?: ""

                val resolversRaw = findJsonValueIgnoreCase(
                    obj,
                    listOf("resolvers", "resolver", "client_resolvers", "clientResolvers", "dnsServers", "dns_servers", "dns_list", "dnsList", "nameservers", "dns", "doh", "dot", "ns_ip", "resolver_ip")
                )
                val resolversStr = if (resolversRaw.isBlank()) "8.8.8.8:53,1.1.1.1:53"
                else com.example.vpnclient.core.DnsTunnelLocalProxy.formatResolversForDnsTunnel(resolversRaw)

                val key = findJsonValueIgnoreCase(
                    obj,
                    listOf(
                        "encryptionKey", "encryption_key", "encryptKey", "encrypt_key",
                        "dataEncryptionKey", "data_encryption_key", "mkey", "m_key",
                        "sharedKey", "shared_key", "secretKey", "secret_key",
                        "authKey", "auth_key", "psk", "pubkey", "publicKey", "public_key", "pbk", "pk",
                        "key", "secret", "password", "pass", "token", "uuid"
                    )
                ).trim()

                val xorBool = findJsonValueIgnoreCase(obj, listOf("xor")).equals("true", ignoreCase = true)
                val encRaw = if (xorBool) "1" else findJsonValueIgnoreCase(
                    obj,
                    listOf(
                        "data_encryption_method", "dataEncryptionMethod", "encryption_method", "encryptionMethod",
                        "encryption_type", "encryptionType", "encryption_mode", "encryptionMode",
                        "encryption_level", "encryptionLevel", "cipher", "crypto", "alg", "algorithm",
                        "method", "enc", "encryption"
                    )
                )
                val encMethod = normalizeDnsEncryptionParam(encRaw, proto)

                val rTypeRaw = findJsonValueIgnoreCase(
                    obj,
                    listOf("query_types", "queryTypes", "query_type", "queryType", "record_types", "recordTypes", "record_type", "recordType", "rtype", "qtype", "record", "dns_type", "dnsType", "carrier")
                )
                val defaultRType = if (proto in listOf("stormdns", "masterdns")) "ns" else "txt"
                val rType = normalizeDnsRecordType(rTypeRaw, defaultRType)

                val dnsMode = findJsonValueIgnoreCase(obj, listOf("mode", "transport"))
                    .lowercase()
                    .ifBlank { if (resolversStr.startsWith("https://", true)) "doh" else if (resolversStr.startsWith("tls://", true)) "dot" else "udp" }

                val jsonRemark = findJsonValueIgnoreCase(
                    obj,
                    listOf(
                        "profileName", "profile_name", "configName", "config_name",
                        "remarks", "remark", "name", "ps", "title", "label",
                        "description", "tag", "alias", "serverName", "server_name", "displayName", "display_name"
                    )
                ).trim()
                val remark = when {
                    fallbackRemark.isNotBlank() -> fallbackRemark
                    jsonRemark.isNotBlank() && !jsonRemark.equals("whitedns.profile", true) -> jsonRemark
                    domain.isNotBlank() -> "${proto.uppercase()}-$domain"
                    else -> proto.uppercase()
                }
                val portVal = findJsonValueIgnoreCase(obj, listOf("port", "server_port", "serverPort")).toIntOrNull()?.takeIf { it in 1..65535 } ?: 53
                if (domain.isBlank()) return null
                return ParsedConfig(
                    protocol = proto,
                    name = remark,
                    server = domain,
                    port = portVal,
                    uuid = key.ifBlank { "none" },
                    publicKey = key,
                    host = resolversStr,
                    encryption = encMethod,
                    serviceName = rType,
                    mode = dnsMode.trim()
                ).also { cacheConfig(it) }
            }
            var domain = ""
            var resolvers = "8.8.8.8:53,1.1.1.1:53"
            var key = ""
            var enc = if (defaultProto in listOf("stormdns", "masterdns")) "1" else "5"
            var rtype = if (defaultProto in listOf("stormdns", "masterdns")) "ns" else "txt"
            var mode = "udp"
            var name = fallbackRemark
            val firstComment = trimmed.lines().firstOrNull { it.trim().startsWith("#") && it.trim().length > 1 }
            if (name.isEmpty() && firstComment != null) {
                name = firstComment.trim().removePrefix("#").trim()
            }
            val tomlPairs = extractTomlPairsIncludingMultiline(trimmed)
            for ((k, rawV) in tomlPairs) {
                val v = rawV.replace("\"", "").replace("'", "").trim()
                when (k) {
                    "domains", "domain", "ns_domain", "tunnel_domain", "ns_record", "server_domain", "dns_domain", "zone", "ns", "nameserver", "server", "host" -> {
                        val cand = v.split(",").map { com.example.vpnclient.core.DnsTunnelLocalProxy.cleanTunnelDomain(it) }.firstOrNull { it.contains(".") } ?: ""
                        if (cand.isNotEmpty()) domain = cand
                    }
                    "resolvers", "resolver", "client_resolvers", "dns_servers", "dns", "doh" -> {
                        if (v.isNotBlank()) resolvers = com.example.vpnclient.core.DnsTunnelLocalProxy.formatResolversForDnsTunnel(v)
                    }
                    "encryption_key", "encrypt_key", "data_encryption_key", "mkey", "key", "pubkey", "public_key", "publickey", "secret_key", "shared_key", "secret", "password" -> key = v
                    "data_encryption_method", "encryption_method", "encryption_type", "encryption_mode", "encryption", "enc", "cipher", "method" -> {
                        enc = normalizeDnsEncryptionParam(v, defaultProto)
                    }
                    "query_types", "query_type", "record_types", "record_type", "rtype", "qtype", "record" -> {
                        rtype = normalizeDnsRecordType(v, rtype)
                    }
                    "mode", "transport" -> mode = v.lowercase()
                    "name", "profile_name", "config_name", "remarks", "remark", "title", "label", "tag", "ps" -> if (v.isNotBlank() && fallbackRemark.isBlank()) name = v
                }
            }
            if (domain.isBlank()) return null
            ParsedConfig(
                protocol = defaultProto,
                name = name.ifBlank { "${defaultProto.uppercase()}-$domain" },
                server = domain,
                port = 53,
                uuid = key.ifBlank { "none" },
                publicKey = key,
                host = resolvers,
                encryption = enc,
                serviceName = rtype,
                mode = mode
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseDnsTunnelUri(rawUri: String): ParsedConfig? {
        return try {
            val trimmed = rawUri.trim()
            val schemeRaw = trimmed.substringBefore("://").lowercase().trim()
            var proto = when (schemeRaw) {
                "cottendns", "whitedns", "soar", "storm", "sdns" -> "stormdns"
                "masterdnsvpn", "mdns" -> "masterdns"
                "dnst", "noizdns", "slowdns", "dns" -> "dnstt"
                "slipnet", "slipnet-enc" -> "vaydns"
                else -> schemeRaw
            }
            val hashIdx = trimmed.indexOf('#')
            val hashRemark = if (hashIdx != -1 && hashIdx + 1 < trimmed.length) decodeUrlParam(trimmed.substring(hashIdx + 1)).trim() else ""
            val withoutHash = if (hashIdx != -1) trimmed.substring(0, hashIdx) else trimmed
            val afterScheme = withoutHash.substringAfter("://").trim()
            val normalized = "vless://$afterScheme"
            val qMap = extractRawQueryParams(normalized)
            val bodyBeforeQuery = afterScheme.substringBefore("?").trim().trim('/')

            val embeddedData = qMap["data"] ?: qMap["config"] ?: qMap["profile"] ?: qMap["payload"]
            if (!embeddedData.isNullOrBlank()) {
                val decEmbedded = decodeBase64Safe(embeddedData) ?: embeddedData
                if (decEmbedded.trim().startsWith("{")) {
                    parseDnsTunnelTomlOrJson(decEmbedded, proto, hashRemark)?.let { return it }
                }
            }

            if (!bodyBeforeQuery.contains("@") && bodyBeforeQuery.isNotEmpty()) {
                val decodedBody = decodeBase64Safe(bodyBeforeQuery)
                if (!decodedBody.isNullOrBlank()) {
                    val decTrim = decodedBody.trim()
                    if (decTrim.startsWith("{") && decTrim.endsWith("}")) {
                        parseDnsTunnelTomlOrJson(decTrim, proto, hashRemark)?.let { return it }
                    }
                    if (isDnsTunnelTomlOrJson(decTrim)) {
                        parseDnsTunnelTomlOrJson(decTrim, proto, hashRemark)?.let { return it }
                    }
                    if (decTrim.contains("://")) {
                        parse(decTrim)?.let {
                            if (hashRemark.isNotBlank()) it.name = hashRemark
                            return it
                        }
                    }
                    if (decTrim.contains("&") && decTrim.contains("=")) {
                        val synthetic = "$proto://?$decTrim" + (if (hashRemark.isNotBlank()) "#$hashRemark" else "")
                        parseDnsTunnelUri(synthetic)?.let { return it }
                    }
                    if (decTrim.contains("|")) {
                        val parts = decTrim.split("|").map { it.trim() }
                        val domPart = parts.firstOrNull { it.contains(".") && !it.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+(:\\d+)?$")) }.orEmpty()
                        val ipPart = parts.firstOrNull { it.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+(:\\d+)?$")) || it.startsWith("https://", true) } ?: "8.8.8.8:53,1.1.1.1:53"
                        val keyPart = parts.firstOrNull { it != domPart && it != ipPart && it.length >= 6 }.orEmpty()
                        if (domPart.isNotEmpty()) {
                            return ParsedConfig(
                                protocol = proto,
                                name = hashRemark.ifBlank { "${proto.uppercase()}-$domPart" },
                                server = com.example.vpnclient.core.DnsTunnelLocalProxy.cleanTunnelDomain(domPart),
                                port = 53,
                                uuid = keyPart.ifBlank { "none" },
                                publicKey = keyPart,
                                host = com.example.vpnclient.core.DnsTunnelLocalProxy.formatResolversForDnsTunnel(ipPart),
                                encryption = if (proto in listOf("stormdns", "masterdns")) "1" else "5",
                                mode = if (ipPart.startsWith("https://", true)) "doh" else "udp",
                                serviceName = if (proto in listOf("stormdns", "masterdns")) "ns" else "txt"
                            ).also { cacheConfig(it) }
                        }
                    }
                    if (decTrim.contains("@")) {
                        parseDnsTunnelUri("$proto://$decTrim" + (if (hashRemark.isNotBlank()) "#$hashRemark" else ""))?.let { return it }
                    }
                }
            }

            var userPart = ""
            var hostPortPart = bodyBeforeQuery
            if (bodyBeforeQuery.contains("@")) {
                userPart = decodeUrlParam(bodyBeforeQuery.substringBeforeLast("@")).trim()
                hostPortPart = bodyBeforeQuery.substringAfterLast("@").trim()
            } else if (bodyBeforeQuery.contains("/")) {
                val firstSeg = bodyBeforeQuery.substringBefore("/").trim()
                val restSeg = bodyBeforeQuery.substringAfter("/").trim()
                if (firstSeg.contains(".")) {
                    hostPortPart = firstSeg
                    val subAfterHost = restSeg.lowercase()
                    when {
                        subAfterHost.startsWith("masterdns") -> proto = "masterdns"
                        subAfterHost.startsWith("stormdns") -> proto = "stormdns"
                        subAfterHost.startsWith("cottendns") -> proto = "stormdns"
                        subAfterHost.startsWith("vaydns") -> proto = "vaydns"
                        subAfterHost.startsWith("dnstt") -> proto = "dnstt"
                        subAfterHost.startsWith("slipstream") -> proto = "slipstream"
                        else -> userPart = decodeUrlParam(restSeg)
                    }
                } else if (restSeg.contains(".")) {
                    userPart = decodeUrlParam(firstSeg)
                    hostPortPart = restSeg
                }
            }

            val dummyHosts = setOf("profile", "config", "import", "connect", "tunnel", "default", "auto", "stormdns", "masterdns", "cottendns", "whitedns", "dnstt", "vaydns", "slipstream")
            val rawHostCand = hostPortPart.substringBefore("/").substringBefore(":").removeSurrounding("[", "]").trim()
            val validHostCand = if (rawHostCand.lowercase() in dummyHosts || !rawHostCand.contains(".")) "" else rawHostCand

            val rawDomain = (
                qMap["domain"]
                    ?: qMap["domains"]
                    ?: qMap["tunnel_domain"]
                    ?: qMap["tunneldomain"]
                    ?: qMap["ns_domain"]
                    ?: qMap["nsdomain"]
                    ?: qMap["ns_record"]
                    ?: qMap["nsrecord"]
                    ?: qMap["server_domain"]
                    ?: qMap["serverdomain"]
                    ?: qMap["dns_domain"]
                    ?: qMap["dnsdomain"]
                    ?: qMap["zone"]
                    ?: qMap["hostname"]
                    ?: qMap["ns"]
                    ?: qMap["nameserver"]
                    ?: qMap["server"]
                    ?: qMap["host"]
                    ?: qMap["sni"]
                    ?: qMap["addr"]
                    ?: qMap["d"]
                    ?: validHostCand
            )
            val domain = com.example.vpnclient.core.DnsTunnelLocalProxy.cleanTunnelDomain(
                rawDomain.split(",").firstOrNull().orEmpty()
            )

            val port = (
                qMap["port"]?.toIntOrNull()
                    ?: hostPortPart.substringBefore("/").substringAfter(":", "53").toIntOrNull()
            )?.takeIf { it in 1..65535 } ?: 53

            if (domain.isEmpty()) return null

            val explicitKey = (
                qMap["encryption_key"]
                    ?: qMap["encryptionkey"]
                    ?: qMap["encrypt_key"]
                    ?: qMap["encryptkey"]
                    ?: qMap["data_encryption_key"]
                    ?: qMap["dataencryptionkey"]
                    ?: qMap["mkey"]
                    ?: qMap["m_key"]
                    ?: qMap["key"]
                    ?: qMap["shared_key"]
                    ?: qMap["sharedkey"]
                    ?: qMap["secret_key"]
                    ?: qMap["secretkey"]
                    ?: qMap["secret"]
                    ?: qMap["psk"]
                    ?: qMap["auth"]
                    ?: qMap["password"]
                    ?: qMap["pass"]
                    ?: qMap["token"]
                    ?: qMap["pubkey"]
                    ?: qMap["publickey"]
                    ?: qMap["public_key"]
                    ?: qMap["pbk"]
                    ?: qMap["pk"]
                    ?: qMap["uuid"]
                    ?: qMap["k"]
                    ?: ""
            ).trim()

            val isUserPlaceholder = userPart.lowercase() in setOf("none", "null", "profile", "config", "stormdns", "masterdns", "dnstt", "vaydns", "slipstream", "user")
            val pubOrMkey = when {
                explicitKey.isNotEmpty() -> explicitKey
                !isUserPlaceholder && userPart.isNotEmpty() -> userPart
                else -> ""
            }

            val resolverRaw = (
                qMap["resolver"]
                    ?: qMap["resolvers"]
                    ?: qMap["client_resolvers"]
                    ?: qMap["clientresolvers"]
                    ?: qMap["dns_servers"]
                    ?: qMap["dnsservers"]
                    ?: qMap["dns"]
                    ?: qMap["doh"]
                    ?: qMap["dot"]
                    ?: qMap["ns_ip"]
                    ?: "8.8.8.8:53,1.1.1.1:53"
            ).trim()
            val resolver = com.example.vpnclient.core.DnsTunnelLocalProxy.formatResolversForDnsTunnel(resolverRaw)

            val encRaw = when {
                qMap["xor"] == "1" || qMap["xor"].equals("true", true) -> "1"
                else -> (
                    qMap["enc"]
                        ?: qMap["encryption"]
                        ?: qMap["encryption_method"]
                        ?: qMap["encryptionmethod"]
                        ?: qMap["data_encryption_method"]
                        ?: qMap["dataencryptionmethod"]
                        ?: qMap["encryption_type"]
                        ?: qMap["encryptiontype"]
                        ?: qMap["encryption_mode"]
                        ?: qMap["encryptionmode"]
                        ?: qMap["cipher"]
                        ?: qMap["method"]
                        ?: qMap["crypto"]
                        ?: qMap["alg"]
                        ?: qMap["algorithm"]
                        ?: qMap["e"]
                        ?: ""
                )
            }
            val enc = normalizeDnsEncryptionParam(encRaw, proto)

            val rawTypeParam = qMap["type"]?.trim()?.lowercase()
            val dnsRecordValues = setOf("ns", "txt", "cname", "a", "aaaa", "srv", "null", "auto", "random", "2", "16", "5", "1", "28", "33", "10")
            val rTypeRaw = (
                qMap["rtype"]
                    ?: qMap["record"]
                    ?: qMap["record_type"]
                    ?: qMap["recordtype"]
                    ?: qMap["qtype"]
                    ?: qMap["query_type"]
                    ?: qMap["querytype"]
                    ?: qMap["query_types"]
                    ?: qMap["querytypes"]
                    ?: qMap["dns_type"]
                    ?: qMap["carrier"]
                    ?: (rawTypeParam?.takeIf { dnsRecordValues.contains(it) })
                    ?: ""
            )
            val defaultRType = if (proto in listOf("stormdns", "masterdns") || qMap.containsKey("ns") || qMap.containsKey("ns_domain")) "ns" else "txt"
            val rType = normalizeDnsRecordType(rTypeRaw, defaultRType)

            val defaultMode = if (resolver.startsWith("https://", true)) "doh" else if (resolver.startsWith("tls://", true)) "dot" else "udp"
            val modeCandidate = (qMap["mode"] ?: qMap["transport"] ?: rawTypeParam?.takeUnless { dnsRecordValues.contains(it) } ?: defaultMode).trim().lowercase()
            val mode = if (modeCandidate in listOf("udp", "doh", "dot", "tcp")) modeCandidate else defaultMode
            val fmVal = expandFinalMaskParam(qMap["fm"] ?: qMap["finalmask"] ?: "")
            val chainUri = qMap["chain"] ?: ""

            val queryRemark = (
                qMap["profilename"]
                    ?: qMap["profile_name"]
                    ?: qMap["configname"]
                    ?: qMap["config_name"]
                    ?: qMap["remarks"]
                    ?: qMap["remark"]
                    ?: qMap["name"]
                    ?: qMap["ps"]
                    ?: qMap["title"]
                    ?: qMap["label"]
                    ?: qMap["tag"]
                    ?: ""
            ).trim()
            val resolvedName = when {
                hashRemark.isNotBlank() -> hashRemark
                queryRemark.isNotBlank() -> queryRemark
                explicitKey.isNotBlank() && !isUserPlaceholder && userPart.isNotBlank() -> userPart
                else -> "${proto.uppercase()}-$domain"
            }

            ParsedConfig(
                protocol = proto,
                name = resolvedName,
                server = domain,
                port = port,
                uuid = pubOrMkey.ifBlank { "none" },
                publicKey = pubOrMkey,
                host = resolver,
                encryption = enc,
                mode = mode,
                serviceName = rType,
                finalMaskJson = fmVal,
                chainProxyUri = chainUri
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }
    private fun parseTuic(rawUri: String): ParsedConfig? {
        return try {
            val normalized = "vless://" + rawUri.trim().substringAfter("://")
            val uri = Uri.parse(normalized)
            val host = (uri.host ?: "").removeSurrounding("[", "]").trim()
            val port = if (uri.port > 0) uri.port else 443
            if (host.isEmpty()) return null

            val rawUser = decodeUrlParam(uri.userInfo ?: "")
            val uuid = rawUser.substringBefore(":").trim()
            val pass = if (rawUser.contains(":")) rawUser.substringAfter(":").trim() else ""

            val qMap = extractRawQueryParams(normalized)
            val sni = qMap["sni"] ?: host
            val alpn = qMap["alpn"] ?: "h3"
            val cc = qMap["congestion_control"] ?: qMap["cc"] ?: "bbr"
            val udpMode = qMap["udp_relay_mode"] ?: "native"
            val insecure = qMap["allow_insecure"] == "1" || qMap["insecure"] == "1" || qMap["allowinsecure"] == "1"
            val fmVal = expandFinalMaskParam(qMap["fm"] ?: qMap["finalmask"] ?: "")
            val chainUri = qMap["chain"] ?: ""

            val hashIdx = rawUri.indexOf('#')
            val remark = if (hashIdx != -1 && hashIdx + 1 < rawUri.length) {
                decodeUrlParam(rawUri.substring(hashIdx + 1))
            } else "TUIC-$host"

            ParsedConfig(
                protocol = "tuic",
                name = remark.ifBlank { "TUIC-$host" },
                server = host,
                port = port,
                uuid = uuid,
                encryption = pass.ifBlank { "none" },
                hy2ObfsPassword = pass,
                networkType = "quic",
                security = "tls",
                sni = sni,
                alpn = alpn,
                mode = cc,
                serviceName = udpMode,
                allowInsecure = insecure,
                finalMaskJson = fmVal,
                chainProxyUri = chainUri
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseSsh3(rawUri: String): ParsedConfig? {
        return try {
            val uri = Uri.parse(rawUri)
            val host = (uri.host ?: "").removeSurrounding("[", "]").trim()
            val port = if (uri.port > 0) uri.port else 443
            if (host.isEmpty()) return null

            val rawUser = decodeUrlParam(uri.userInfo ?: "root")
            val user = rawUser.substringBefore(":").trim().ifBlank { "root" }
            val pass = if (rawUser.contains(":")) rawUser.substringAfter(":").trim() else ""

            val qMap = extractRawQueryParams(rawUri)
            val path = qMap["path"] ?: uri.path?.takeIf { it.isNotBlank() } ?: "/ssh3"
            val sni = qMap["sni"] ?: host
            val alpn = qMap["alpn"] ?: "h3"
            val fp = qMap["fp"] ?: "chrome"
            val ech = qMap["ech"] ?: ""
            val fmVal = expandFinalMaskParam(qMap["fm"] ?: qMap["finalmask"] ?: "")
            val chainUri = qMap["chain"] ?: ""

            val hashIdx = rawUri.indexOf('#')
            val remark = if (hashIdx != -1 && hashIdx + 1 < rawUri.length) {
                decodeUrlParam(rawUri.substring(hashIdx + 1))
            } else "SSH3-$host"

            ParsedConfig(
                protocol = "ssh3",
                name = remark.ifBlank { "SSH3-$host" },
                server = host,
                port = port,
                uuid = user,
                encryption = pass.ifBlank { "none" },
                networkType = "xhttp",
                security = "tls",
                path = path,
                host = sni,
                sni = sni,
                alpn = alpn,
                fingerPrint = fp,
                mode = "stream-one",
                ech = ech,
                finalMaskJson = fmVal,
                chainProxyUri = chainUri
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseAdvancedCustomUri(rawUri: String, protoName: String, forcedNet: String = ""): ParsedConfig? {
        return try {
            val normalized = "vless://" + rawUri.substringAfter("://")
            val uri = Uri.parse(normalized)
            val host = (uri.host ?: "").removeSurrounding("[", "]").trim()
            val port = if (uri.port > 0) uri.port else 443
            val uuid = decodeUrlParam(uri.userInfo ?: "").trim().ifBlank { "00000000-0000-0000-0000-000000000000" }
            if (host.isEmpty()) return null

            val qMap = extractRawQueryParams(normalized)
            val defaultNet = when {
                forcedNet.isNotBlank() -> forcedNet
                protoName == "calltunnel" -> "kcp"
                protoName == "trusttunnel" -> "xhttp"
                protoName == "sudoku" -> "xhttp"
                protoName == "gooserelay" -> "xhttp"
                else -> "tcp"
            }
            val net = (forcedNet.ifBlank { qMap["type"] ?: qMap["network"] ?: defaultNet }).lowercase()
            val sec = (qMap["security"] ?: if (protoName == "calltunnel" && net == "kcp") "none" else "tls").lowercase()
            val path = qMap["path"] ?: if (net == "xdrive") "/xdrive/v1/sync" else "/"
            val hostHeader = qMap["host"] ?: host
            val sni = qMap["sni"] ?: host
            val alpn = qMap["alpn"] ?: if (protoName == "trusttunnel") "h3,h2" else "h2,http/1.1"
            val fp = qMap["fp"] ?: "chrome"
            val mode = qMap["mode"] ?: qMap["headerType"] ?: when {
                protoName == "calltunnel" || net == "kcp" || net == "mkcp" -> "wechat-video"
                net == "xdrive" || net == "xhttp" -> "packet-up"
                else -> ""
            }
            val seed = qMap["seed"] ?: qMap["servicename"] ?: ""
            val enc = qMap["encryption"] ?: "none"
            val pbk = qMap["pbk"] ?: qMap["publickey"] ?: ""
            val sid = qMap["sid"] ?: qMap["shortid"] ?: ""
            val ech = qMap["ech"] ?: ""
            val fmVal = expandFinalMaskParam(qMap["fm"] ?: qMap["finalmask"] ?: "")
            val chainUri = qMap["chain"] ?: qMap["relay"] ?: ""

            val hashIdx = rawUri.indexOf('#')
            val remark = if (hashIdx != -1 && hashIdx + 1 < rawUri.length) {
                decodeUrlParam(rawUri.substring(hashIdx + 1))
            } else "${protoName.uppercase()}-$host"

            ParsedConfig(
                protocol = protoName,
                name = remark.ifBlank { "${protoName.uppercase()}-$host" },
                server = host,
                port = port,
                uuid = uuid,
                encryption = enc,
                networkType = net,
                security = sec,
                path = path,
                host = hostHeader,
                sni = sni,
                alpn = alpn,
                fingerPrint = fp,
                publicKey = pbk,
                shortId = sid,
                serviceName = seed,
                mode = mode,
                ech = ech,
                finalMaskJson = fmVal,
                chainProxyUri = chainUri
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseProxyChainUri(rawUri: String): ParsedConfig? {
        return try {
            val qMap = extractRawQueryParams(rawUri)
            val entryRaw = decodeBase64Safe(qMap["entry"] ?: "") ?: (qMap["entry"] ?: "")
            val landingRaw = decodeBase64Safe(qMap["landing"] ?: "") ?: (qMap["landing"] ?: "")

            val landingParsed = if (landingRaw.isNotBlank()) parse(landingRaw) else null
            val entryParsed = if (entryRaw.isNotBlank()) parse(entryRaw) else null

            val uri = Uri.parse(rawUri)
            val host = landingParsed?.server?.ifBlank { null }
                ?: entryParsed?.server?.ifBlank { null }
                ?: (uri.host ?: "127.0.0.1").removeSurrounding("[", "]")
            val port = landingParsed?.port ?: entryParsed?.port ?: if (uri.port > 0) uri.port else 443

            val hashIdx = rawUri.indexOf('#')
            val remark = if (hashIdx != -1 && hashIdx + 1 < rawUri.length) {
                decodeUrlParam(rawUri.substring(hashIdx + 1))
            } else {
                "Chain-${landingParsed?.name ?: host}"
            }

            ParsedConfig(
                protocol = "proxychain",
                name = remark.ifBlank { "Chain-$host" },
                server = host,
                port = port,
                uuid = landingParsed?.uuid ?: "chain",
                networkType = landingParsed?.networkType ?: "tcp",
                security = landingParsed?.security ?: "none",
                chainProxyUri = entryRaw,
                chainLandingUri = landingRaw
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseHysteria2(rawUri: String): ParsedConfig? {
        return try {
            val normalized = when {
                rawUri.startsWith("hy2://", ignoreCase = true) -> "hysteria2://" + rawUri.substring(6)
                else -> rawUri
            }
            val uri = Uri.parse(normalized)
            val password = decodeUrlParam(uri.userInfo ?: "").trim()
            val host = (uri.host ?: "").removeSurrounding("[", "]").trim()
            val port = if (uri.port > 0) uri.port else 443
            if (host.isEmpty()) return null

            val qMap = extractRawQueryParams(normalized)
            val sni = qMap["sni"] ?: qMap["peer"] ?: ""
            val alpn = qMap["alpn"] ?: "h3"
            val obfs = qMap["obfs"] ?: ""
            val obfsPass = qMap["obfs-password"] ?: qMap["obfs_password"] ?: ""
            val mport = qMap["mport"] ?: qMap["ports"] ?: ""
            val upMbps = (qMap["upmbps"] ?: qMap["up"] ?: "100").toIntOrNull() ?: 100
            val downMbps = (qMap["downmbps"] ?: qMap["down"] ?: "100").toIntOrNull() ?: 100
            val insecure = qMap["insecure"] == "1" || qMap["allowinsecure"] == "1" ||
                qMap["insecure"].equals("true", ignoreCase = true) ||
                qMap["allowinsecure"].equals("true", ignoreCase = true)
            val fp = qMap["pinsha256"] ?: qMap["fp"] ?: "chrome"
            val fmVal = expandFinalMaskParam(qMap["fm"] ?: qMap["finalmask"] ?: "")
            val chainUri = qMap["chain"] ?: ""

            val hashIdx = normalized.indexOf('#')
            val remark = if (hashIdx != -1 && hashIdx + 1 < normalized.length) {
                decodeUrlParam(normalized.substring(hashIdx + 1))
            } else {
                "HY2-$host"
            }

            ParsedConfig(
                protocol = "hysteria2",
                name = remark.ifBlank { "HY2-$host" },
                server = host,
                port = port,
                uuid = password,
                networkType = "quic",
                security = "tls",
                sni = sni,
                alpn = alpn,
                fingerPrint = fp,
                allowInsecure = insecure,
                hy2Obfs = obfs,
                hy2ObfsPassword = obfsPass,
                hy2PortHopping = mport,
                hy2UpMbps = upMbps,
                hy2DownMbps = downMbps,
                finalMaskJson = fmVal,
                chainProxyUri = chainUri
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseSocksOrHttp(rawUri: String, proto: String): ParsedConfig? {
        return try {
            val uri = Uri.parse(rawUri)
            val host = (uri.host ?: "").removeSurrounding("[", "]").trim()
            val port = if (uri.port > 0) uri.port else if (proto == "http") 8080 else 1080
            if (host.isEmpty()) return null

            var user = ""
            var pass = ""
            val rawUserInfo = uri.userInfo ?: ""
            if (rawUserInfo.isNotEmpty()) {
                val decoded = if (rawUserInfo.contains(":")) {
                    decodeUrlParam(rawUserInfo)
                } else {
                    decodeBase64Safe(rawUserInfo) ?: decodeUrlParam(rawUserInfo)
                }
                val colon = decoded.indexOf(':')
                if (colon >= 0) {
                    user = decoded.substring(0, colon).trim()
                    pass = decoded.substring(colon + 1).trim()
                } else {
                    user = decoded.trim()
                }
            }

            val qMap = extractRawQueryParams(rawUri)
            val isHttps = rawUri.startsWith("https://", ignoreCase = true) || qMap["security"].equals("tls", ignoreCase = true)
            val sni = qMap["sni"] ?: ""
            val insecure = qMap["allowinsecure"] == "1" || qMap["allowinsecure"].equals("true", ignoreCase = true)
            val fmVal = expandFinalMaskParam(qMap["fm"] ?: qMap["finalmask"] ?: "")
            val chainUri = qMap["chain"] ?: ""
            val hashIdx = rawUri.indexOf('#')
            val remark = if (hashIdx != -1 && hashIdx + 1 < rawUri.length) {
                decodeUrlParam(rawUri.substring(hashIdx + 1))
            } else {
                "${proto.uppercase()}-$host"
            }

            ParsedConfig(
                protocol = proto,
                name = remark.ifBlank { "${proto.uppercase()}-$host" },
                server = host,
                port = port,
                uuid = user,
                encryption = pass.ifEmpty { "none" },
                networkType = "tcp",
                security = if (isHttps) "tls" else "none",
                sni = sni,
                allowInsecure = insecure,
                finalMaskJson = fmVal,
                chainProxyUri = chainUri
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseShadowsocks(rawUri: String): ParsedConfig? {
        return try {
            val withoutScheme = rawUri.substring(5).trim()
            val hashIdx = withoutScheme.indexOf('#')
            val remark = if (hashIdx != -1 && hashIdx + 1 < withoutScheme.length) {
                decodeUrlParam(withoutScheme.substring(hashIdx + 1))
            } else {
                ""
            }

            val beforeHash = if (hashIdx != -1) withoutScheme.substring(0, hashIdx) else withoutScheme
            val qIdx = beforeHash.indexOf('?')
            var mainPart = (if (qIdx != -1) beforeHash.substring(0, qIdx) else beforeHash).trim()
            val qMap = extractRawQueryParams(rawUri)

            if (!mainPart.contains("@")) {
                val decodedAll = decodeBase64Safe(mainPart) ?: return null
                mainPart = decodedAll
            }

            val atIdx = mainPart.lastIndexOf('@')
            if (atIdx <= 0) return null

            val rawUserInfo = mainPart.substring(0, atIdx).trim()
            val hostPortPart = mainPart.substring(atIdx + 1).substringBefore("/").trim()

            val decodedUser = decodeUrlParam(rawUserInfo)
            val methodAndPass = if (decodedUser.contains(":")) {
                decodedUser
            } else {
                decodeBase64Safe(rawUserInfo) ?: return null
            }

            val colonIdx = methodAndPass.indexOf(':')
            if (colonIdx <= 0) return null
            val method = methodAndPass.substring(0, colonIdx).trim().lowercase()
            val password = methodAndPass.substring(colonIdx + 1).trim()

            val lastColon = hostPortPart.lastIndexOf(':')
            if (lastColon <= 0) return null
            val host = hostPortPart.substring(0, lastColon).removeSurrounding("[", "]").trim()
            val port = hostPortPart.substring(lastColon + 1).trim().toIntOrNull() ?: return null
            if (host.isEmpty() || password.isEmpty()) return null

            val net = (qMap["type"] ?: qMap["network"] ?: "tcp").lowercase()
            val sec = (qMap["security"] ?: "none").lowercase()
            val path = qMap["path"] ?: ""
            val hostHeader = qMap["host"] ?: ""
            val sni = qMap["sni"] ?: ""
            val fmVal = expandFinalMaskParam(qMap["fm"] ?: qMap["finalmask"] ?: "")
            val chainUri = qMap["chain"] ?: ""

            ParsedConfig(
                protocol = "shadowsocks",
                name = remark.ifBlank { "SS-$host" },
                server = host,
                port = port,
                uuid = password,
                encryption = method,
                networkType = net,
                security = sec,
                path = path,
                host = hostHeader,
                sni = sni,
                finalMaskJson = fmVal,
                chainProxyUri = chainUri
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseWireGuardOrAwgUri(rawUri: String, isAwg: Boolean): ParsedConfig? {
        return try {
            val normalized = when {
                rawUri.startsWith("wg://", ignoreCase = true) -> "wireguard://" + rawUri.substring(5)
                rawUri.startsWith("awg://", ignoreCase = true) -> "wireguard://" + rawUri.substring(6)
                rawUri.startsWith("amneziawg://", ignoreCase = true) -> "wireguard://" + rawUri.substring(12)
                else -> rawUri
            }
            val withoutScheme = normalized.substringAfter("://")
            val beforeQueryAndHash = withoutScheme.substringBefore("?").substringBefore("#").trim()
            val atIdx = beforeQueryAndHash.lastIndexOf('@')
            if (atIdx <= 0) return null

            val secretKey = decodeUrlParam(beforeQueryAndHash.substring(0, atIdx)).trim()
            val hostPortPart = beforeQueryAndHash.substring(atIdx + 1).substringBefore("/").trim()
            var host = ""
            var port = 51820
            if (hostPortPart.startsWith("[")) {
                val closeB = hostPortPart.indexOf(']')
                if (closeB > 0) {
                    host = hostPortPart.substring(1, closeB).trim()
                    if (closeB + 1 < hostPortPart.length && hostPortPart[closeB + 1] == ':') {
                        port = hostPortPart.substring(closeB + 2).trim().toIntOrNull() ?: 51820
                    }
                }
            } else {
                val colonIdx = hostPortPart.lastIndexOf(':')
                if (colonIdx > 0) {
                    host = hostPortPart.substring(0, colonIdx).trim()
                    port = hostPortPart.substring(colonIdx + 1).trim().toIntOrNull() ?: 51820
                } else {
                    host = hostPortPart
                }
            }
            if (host.isEmpty() || secretKey.isEmpty()) return null
            val qMap = extractRawQueryParams(normalized)
            val peerPubKey = qMap["publickey"] ?: qMap["pbk"] ?: qMap["peerpublickey"] ?: ""
            val localAddr = (qMap["address"] ?: qMap["ip"] ?: "10.8.1.2/32").trim()
            val reserved = (qMap["reserved"] ?: "").trim()
            val psk = (qMap["presharedkey"] ?: qMap["psk"] ?: "").trim()
            val mtu = (qMap["mtu"] ?: "1360").toIntOrNull()?.coerceIn(1280, 1420) ?: 1360
            val rawKeepAlive = (qMap["keepalive"] ?: qMap["persistentkeepalive"] ?: "25").trim()
            val keepAlive = AmneziaConfigDecoder.pickRangeInt(rawKeepAlive, 25).coerceIn(5, 300)
            val pkaRangeVal = if (rawKeepAlive.contains("-")) rawKeepAlive else ""
            val fmVal = expandFinalMaskParam(qMap["fm"] ?: qMap["finalmask"] ?: "")
            val chainUri = qMap["chain"] ?: ""

            val hasAwgParams = isAwg || listOf(
                "jc", "jmin", "s1", "s2", "s3", "s4", "h1", "i1",
                "hpk", "headerprotectionkey", "rt", "randomtrailers",
                "cpa", "contentpaddingaddition", "dc", "disablecookies",
                "rat", "rekeyaftertime", "kat", "keepalivetimeout"
            ).any { qMap.containsKey(it) }
            val jc = (qMap["jc"] ?: if (hasAwgParams) "4" else "0").toIntOrNull() ?: 0
            val jmin = (qMap["jmin"] ?: if (hasAwgParams) "40" else "0").toIntOrNull() ?: 0
            val jmax = (qMap["jmax"] ?: if (hasAwgParams) "70" else "0").toIntOrNull() ?: 0
            val s1 = (qMap["s1"] ?: "0").toIntOrNull() ?: 0
            val s2 = (qMap["s2"] ?: "0").toIntOrNull() ?: 0
            val s3 = (qMap["s3"] ?: "0").toIntOrNull() ?: 0
            val s4 = (qMap["s4"] ?: "0").toIntOrNull() ?: 0

            val h1 = AmneziaConfigDecoder.parseHeaderLong(qMap["h1"], 1L)
            val h2 = AmneziaConfigDecoder.parseHeaderLong(qMap["h2"], 2L)
            val h3 = AmneziaConfigDecoder.parseHeaderLong(qMap["h3"], 3L)
            val h4 = AmneziaConfigDecoder.parseHeaderLong(qMap["h4"], 4L)
            val h1Max = AmneziaConfigDecoder.parseHeaderMaxLong(qMap["h1"], h1)
            val h2Max = AmneziaConfigDecoder.parseHeaderMaxLong(qMap["h2"], h2)
            val h3Max = AmneziaConfigDecoder.parseHeaderMaxLong(qMap["h3"], h3)
            val h4Max = AmneziaConfigDecoder.parseHeaderMaxLong(qMap["h4"], h4)
            val i1Val = (qMap["i1"] ?: "").trim()
            val i2Val = (qMap["i2"] ?: "").trim()
            val i3Val = (qMap["i3"] ?: "").trim()
            val i4Val = (qMap["i4"] ?: "").trim()
            val i5Val = (qMap["i5"] ?: "").trim()
            val hpkVal = (qMap["hpk"] ?: qMap["headerprotectionkey"] ?: qMap["header_protection_key"] ?: "").trim()
            val rtRaw = (qMap["rt"] ?: qMap["randomtrailers"] ?: qMap["random_trailers"] ?: "").trim().lowercase()
            val rtVal = rtRaw == "1" || rtRaw == "on" || rtRaw == "true"
            val cpaVal = (qMap["cpa"] ?: qMap["contentpaddingaddition"] ?: qMap["content_padding_addition"] ?: "").trim()
            val ratVal = (qMap["rat"] ?: qMap["rekeyaftertime"] ?: qMap["rekey_after_time"] ?: "").trim()
            val rtoVal = (qMap["rto"] ?: qMap["rekeytimeout"] ?: qMap["rekey_timeout"] ?: "").trim()
            val rjtVal = (qMap["rjt"] ?: qMap["rejectaftertime"] ?: qMap["reject_after_time"] ?: "").trim()
            val katVal = (qMap["kat"] ?: qMap["keepalivetimeout"] ?: qMap["keepalive_timeout"] ?: "").trim()
            val mhaVal = (qMap["mha"] ?: qMap["maxhandshakeattempts"] ?: qMap["max_handshake_attempts"] ?: "").trim()
            val dcRaw = (qMap["dc"] ?: qMap["disablecookies"] ?: qMap["disable_cookies"] ?: "").trim().lowercase()
            val dcVal = dcRaw == "1" || dcRaw == "on" || dcRaw == "true"
            val isAwgFinal = hasAwgParams || hpkVal.isNotEmpty() || rtVal || cpaVal.isNotEmpty() || dcVal
            val protoName = if (isAwgFinal) "amneziawg" else "wireguard"
            val defaultPrefix = if (isAwgFinal) "AWG" else "WireGuard"

            val hashIdx = normalized.indexOf('#')
            val remark = if (hashIdx != -1 && hashIdx + 1 < normalized.length) {
                try { URLDecoder.decode(normalized.substring(hashIdx + 1), "UTF-8") } catch (_: Exception) { normalized.substring(hashIdx + 1) }
            } else {
                "$defaultPrefix-$host"
            }

            ParsedConfig(
                protocol = protoName,
                name = remark.ifBlank { "$defaultPrefix-$host" },
                server = host,
                port = port,
                uuid = secretKey,
                networkType = "udp",
                security = "none",
                publicKey = peerPubKey,
                wgLocalAddress = localAddr,
                wgReserved = reserved,
                wgPresharedKey = psk,
                wgMtu = mtu,
                wgKeepAlive = keepAlive,
                awgJc = jc,
                awgJmin = jmin,
                awgJmax = jmax,
                awgS1 = s1,
                awgS2 = s2,
                awgS3 = s3,
                awgS4 = s4,
                awgH1 = h1,
                awgH2 = h2,
                awgH3 = h3,
                awgH4 = h4,
                awgH1Max = h1Max,
                awgH2Max = h2Max,
                awgH3Max = h3Max,
                awgH4Max = h4Max,
                awgI1 = i1Val,
                awgI2 = i2Val,
                awgI3 = i3Val,
                awgI4 = i4Val,
                awgI5 = i5Val,
                awgHeaderProtectionKey = hpkVal,
                awgRandomTrailers = rtVal,
                awgContentPaddingAddition = cpaVal,
                awgRekeyAfterTime = ratVal,
                awgRekeyTimeout = rtoVal,
                awgRejectAfterTime = rjtVal,
                awgKeepaliveTimeout = katVal,
                awgMaxHandshakeAttempts = mhaVal,
                awgPersistentKeepaliveRange = pkaRangeVal,
                awgDisableCookies = dcVal,
                finalMaskJson = fmVal,
                chainProxyUri = chainUri
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseWireGuardOrAwgIni(iniText: String): ParsedConfig? {
        return try {
            var secretKey = ""
            var localAddr = "10.8.1.2/32"
            var mtu = 1360
            var publicKey = ""
            var psk = ""
            var endpointHost = ""
            var endpointPort = 51820
            var reserved = ""
            var keepAlive = 25
            var pkaRangeVal = ""
            var customName = ""
            var isAwg = false
            var jc = 0
            var jmin = 0
            var jmax = 0
            var s1 = 0
            var s2 = 0
            var s3 = 0
            var s4 = 0
            var h1 = 1L
            var h2 = 2L
            var h3 = 3L
            var h4 = 4L
            var h1Max = 1L
            var h2Max = 2L
            var h3Max = 3L
            var h4Max = 4L
            var i1Val = ""
            var i2Val = ""
            var i3Val = ""
            var i4Val = ""
            var i5Val = ""
            var hpkVal = ""
            var rtVal = false
            var cpaVal = ""
            var ratVal = ""
            var rtoVal = ""
            var rjtVal = ""
            var katVal = ""
            var mhaVal = ""
            var dcVal = false
            iniText.lines().forEach { rawLine ->
                val line = rawLine.trim()
                if (line.startsWith("#") && customName.isEmpty() && line.length > 2) {
                    customName = line.removePrefix("#").trim()
                }
                if (line.isNotEmpty() && !line.startsWith("#") && !line.startsWith("[") && line.contains("=")) {
                    val eqIdx = line.indexOf('=')
                    val key = line.substring(0, eqIdx).trim().lowercase()
                    val value = line.substring(eqIdx + 1).trim()
                    when (key) {
                        "privatekey", "secretkey" -> secretKey = value
                        "address" -> localAddr = value
                        "mtu" -> mtu = value.toIntOrNull()?.coerceIn(1280, 1420) ?: 1360
                        "publickey" -> publicKey = value
                        "presharedkey", "psk" -> psk = value
                        "reserved" -> reserved = value.removeSurrounding("[", "]").replace(" ", "")
                        "persistentkeepalive", "keepalive" -> {
                            keepAlive = AmneziaConfigDecoder.pickRangeInt(value, 25).coerceIn(5, 300)
                            if (value.contains("-")) pkaRangeVal = value.trim()
                        }
                        "jc" -> { isAwg = true; jc = value.toIntOrNull() ?: 4 }
                        "jmin" -> { isAwg = true; jmin = value.toIntOrNull() ?: 40 }
                        "jmax" -> { isAwg = true; jmax = value.toIntOrNull() ?: 70 }
                        "s1" -> { isAwg = true; s1 = value.toIntOrNull() ?: 0 }
                        "s2" -> { isAwg = true; s2 = value.toIntOrNull() ?: 0 }
                        "s3" -> { isAwg = true; s3 = value.toIntOrNull() ?: 0 }
                        "s4" -> { isAwg = true; s4 = value.toIntOrNull() ?: 0 }
                        "h1" -> { isAwg = true; h1 = AmneziaConfigDecoder.parseHeaderLong(value, 1L); h1Max = AmneziaConfigDecoder.parseHeaderMaxLong(value, h1) }
                        "h2" -> { isAwg = true; h2 = AmneziaConfigDecoder.parseHeaderLong(value, 2L); h2Max = AmneziaConfigDecoder.parseHeaderMaxLong(value, h2) }
                        "h3" -> { isAwg = true; h3 = AmneziaConfigDecoder.parseHeaderLong(value, 3L); h3Max = AmneziaConfigDecoder.parseHeaderMaxLong(value, h3) }
                        "h4" -> { isAwg = true; h4 = AmneziaConfigDecoder.parseHeaderLong(value, 4L); h4Max = AmneziaConfigDecoder.parseHeaderMaxLong(value, h4) }
                        "i1" -> { isAwg = true; i1Val = value }
                        "i2" -> { isAwg = true; i2Val = value }
                        "i3" -> { isAwg = true; i3Val = value }
                        "i4" -> { isAwg = true; i4Val = value }
                        "i5" -> { isAwg = true; i5Val = value }
                        "headerprotectionkey", "header_protection_key", "hpk" -> { isAwg = true; hpkVal = value }
                        "randomtrailers", "random_trailers", "rt" -> {
                            isAwg = true
                            rtVal = value.equals("on", true) || value == "1" || value.equals("true", true)
                        }
                        "contentpaddingaddition", "content_padding_addition", "cpa" -> { isAwg = true; cpaVal = value }
                        "rekeyaftertime", "rekey_after_time", "rat" -> { isAwg = true; ratVal = value }
                        "rekeytimeout", "rekey_timeout", "rto" -> { isAwg = true; rtoVal = value }
                        "rejectaftertime", "reject_after_time", "rjt" -> { isAwg = true; rjtVal = value }
                        "keepalivetimeout", "keepalive_timeout", "kat" -> { isAwg = true; katVal = value }
                        "maxhandshakeattempts", "max_handshake_attempts", "mha" -> { isAwg = true; mhaVal = value }
                        "disablecookies", "disable_cookies", "dc" -> {
                            isAwg = true
                            dcVal = value.equals("on", true) || value == "1" || value.equals("true", true)
                        }
                        "endpoint" -> {
                            val lastColon = value.lastIndexOf(':')
                            if (lastColon > 0) {
                                endpointHost = value.substring(0, lastColon).removeSurrounding("[", "]").trim()
                                endpointPort = value.substring(lastColon + 1).trim().toIntOrNull() ?: 51820
                            } else {
                                endpointHost = value
                            }
                        }
                    }
                }
            }

            if (secretKey.isEmpty() || endpointHost.isEmpty() || publicKey.isEmpty()) return null

            val protoName = if (isAwg) "amneziawg" else "wireguard"
            val prefix = if (isAwg) "AWG" else "WG"

            ParsedConfig(
                protocol = protoName,
                name = customName.ifBlank { "$prefix-$endpointHost" },
                server = endpointHost,
                port = endpointPort,
                uuid = secretKey,
                networkType = "udp",
                security = "none",
                publicKey = publicKey,
                wgLocalAddress = localAddr,
                wgReserved = reserved,
                wgPresharedKey = psk,
                wgMtu = mtu,
                wgKeepAlive = keepAlive,
                awgJc = jc,
                awgJmin = jmin,
                awgJmax = jmax,
                awgS1 = s1,
                awgS2 = s2,
                awgS3 = s3,
                awgS4 = s4,
                awgH1 = h1,
                awgH2 = h2,
                awgH3 = h3,
                awgH4 = h4,
                awgH1Max = h1Max,
                awgH2Max = h2Max,
                awgH3Max = h3Max,
                awgH4Max = h4Max,
                awgI1 = i1Val,
                awgI2 = i2Val,
                awgI3 = i3Val,
                awgI4 = i4Val,
                awgI5 = i5Val,
                awgHeaderProtectionKey = hpkVal,
                awgRandomTrailers = rtVal,
                awgContentPaddingAddition = cpaVal,
                awgRekeyAfterTime = ratVal,
                awgRekeyTimeout = rtoVal,
                awgRejectAfterTime = rjtVal,
                awgKeepaliveTimeout = katVal,
                awgMaxHandshakeAttempts = mhaVal,
                awgPersistentKeepaliveRange = pkaRangeVal,
                awgDisableCookies = dcVal
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseVlessOrTrojan(rawUri: String, proto: String): ParsedConfig? {
        return try {
            val uri = Uri.parse(rawUri)
            var uuid = (uri.userInfo ?: "").trim()
            var host = (uri.host ?: "").removeSurrounding("[", "]").trim()
            var port = if (uri.port > 0) uri.port else 443
            if (host.isEmpty() || uuid.isEmpty()) {
                val authority = rawUri.substringAfter("://").substringBefore("#").substringBefore("?").substringBefore("/").trim()
                val atIdx = authority.lastIndexOf('@')
                if (atIdx > 0) {
                    if (uuid.isEmpty()) uuid = decodeUrlParam(authority.substring(0, atIdx)).trim()
                    val hp = authority.substring(atIdx + 1).trim()
                    if (hp.startsWith("[")) {
                        val cb = hp.indexOf(']')
                        if (cb > 0) {
                            host = hp.substring(1, cb).trim()
                            if (cb + 2 < hp.length && hp[cb + 1] == ':') {
                                port = hp.substring(cb + 2).toIntOrNull()?.takeIf { it in 1..65535 } ?: port
                            }
                        }
                    } else {
                        val cIdx = hp.lastIndexOf(':')
                        if (cIdx > 0) {
                            host = hp.substring(0, cIdx).trim()
                            port = hp.substring(cIdx + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: port
                        } else {
                            host = hp
                        }
                    }
                }
            }
            if (host.isEmpty() || uuid.isEmpty()) return null

            val qMap = extractRawQueryParams(rawUri)
            val net = (qMap["type"] ?: qMap["network"] ?: "tcp").lowercase()
            val sec = (qMap["security"] ?: if (proto == "trojan") "tls" else "none").lowercase()
            val enc = qMap["encryption"] ?: "none"
            val flow = qMap["flow"] ?: ""
            val path = qMap["path"] ?: qMap["servicename"] ?: ""
            val hostHeader = qMap["host"] ?: ""
            val sni = qMap["sni"] ?: qMap["peer"] ?: ""
            val alpn = qMap["alpn"] ?: ""
            val fp = qMap["fp"] ?: qMap["fingerprint"] ?: "chrome"
            val pbk = qMap["pbk"] ?: qMap["publickey"] ?: ""
            val sid = qMap["sid"] ?: qMap["shortid"] ?: ""
            val spx = qMap["spx"] ?: qMap["spiderx"] ?: ""
            val svcName = qMap["servicename"] ?: ""
            val mode = qMap["mode"] ?: ""
            val ech = qMap["ech"] ?: ""
            val insecure = qMap["allowinsecure"] == "1" || qMap["allowinsecure"].equals("true", ignoreCase = true)
            val fmVal = expandFinalMaskParam(qMap["fm"] ?: qMap["finalmask"] ?: "")
            val csVal = (qMap["cs"] ?: qMap["ciphersuites"] ?: "").trim()
            val cpVal = (qMap["cp"] ?: qMap["curvepreferences"] ?: "").trim()
            val srVal = qMap["sr"] == "1" || qMap["sr"].equals("true", true) || qMap["enablesessionresumption"].equals("true", true)
            val dmVal = (qMap["dm"] ?: qMap["dialmode"] ?: "").trim()
            val tutVal = (qMap["tut"] ?: qMap["tcpusertimeout"] ?: "0").toIntOrNull() ?: 0
            val proxyProtoVal = qMap["proxyprotocol"] == "1" || qMap["proxyprotocol"].equals("true", true) || qMap["acceptproxyprotocol"].equals("true", true)
            val hdrTypeVal = (qMap["headertype"] ?: "none").trim().lowercase()
            val httpMethodVal = (qMap["httpmethod"] ?: "GET").trim().uppercase()
            val tndVal = (qMap["tnd"] ?: "1") != "0"
            val tfoVal = qMap["tfo"] == "1" || qMap["tfo"].equals("true", true)
            val mptcpVal = qMap["mptcp"] == "1" || qMap["mptcp"].equals("true", true)
            val kaiVal = (qMap["kai"] ?: "0").toIntOrNull() ?: 0
            val sdsVal = (qMap["sds"] ?: "").trim()
            val tcpMaskVal = (qMap["tcpmask"] ?: "none").trim()
            val tmLenVal = (qMap["tmlen"] ?: "10-20").trim()
            val tmIntVal = (qMap["tmint"] ?: "10-20").trim()
            val chainUri = qMap["chain"] ?: ""

            val hashIdx = rawUri.indexOf('#')
            val remark = if (hashIdx != -1 && hashIdx + 1 < rawUri.length) {
                try { URLDecoder.decode(rawUri.substring(hashIdx + 1), "UTF-8") } catch (_: Exception) { rawUri.substring(hashIdx + 1) }
            } else {
                host
            }

            ParsedConfig(
                protocol = proto,
                name = remark.ifBlank { host },
                server = host,
                port = port,
                uuid = uuid,
                encryption = enc,
                flow = flow,
                networkType = net,
                security = sec,
                path = path,
                host = hostHeader,
                sni = sni,
                alpn = alpn,
                fingerPrint = fp,
                allowInsecure = insecure,
                publicKey = pbk,
                shortId = sid,
                spiderX = spx,
                serviceName = svcName,
                mode = mode,
                ech = ech,
                finalMaskJson = fmVal,
                cipherSuites = csVal,
                curvePreferences = cpVal,
                enableSessionResumption = srVal,
                dialMode = dmVal,
                tcpUserTimeout = tutVal,
                acceptProxyProtocol = proxyProtoVal,
                tcpHeaderType = hdrTypeVal,
                httpMethod = httpMethodVal,
                sockoptTcpNoDelay = tndVal,
                sockoptTcpFastOpen = tfoVal,
                sockoptTcpMptcp = mptcpVal,
                sockoptKeepAliveIdle = kaiVal,
                sockoptDomainStrategy = sdsVal,
                tcpMaskType = tcpMaskVal,
                tcpMaskLength = tmLenVal,
                tcpMaskInterval = tmIntVal,
                chainProxyUri = chainUri
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseVmess(rawUri: String): ParsedConfig? {
        return try {
            val b64 = rawUri.substring(8).trim()
            val jsonStr = decodeBase64Safe(b64) ?: return null
            val obj = JSONObject(jsonStr)
            val host = obj.optString("add", "").trim()
            val port = obj.optString("port", "443").toIntOrNull() ?: 443
            val uuid = obj.optString("id", "").trim()
            if (host.isEmpty() || uuid.isEmpty()) return null

            ParsedConfig(
                protocol = "vmess",
                name = obj.optString("ps", host).ifBlank { host },
                server = host,
                port = port,
                uuid = uuid,
                encryption = obj.optString("scy", "auto"),
                networkType = obj.optString("net", "tcp").lowercase(),
                security = obj.optString("tls", "none").lowercase().ifBlank { "none" },
                path = obj.optString("path", ""),
                host = obj.optString("host", ""),
                sni = obj.optString("sni", ""),
                alpn = obj.optString("alpn", ""),
                fingerPrint = obj.optString("fp", "chrome"),
                tcpHeaderType = if (obj.optString("type").equals("http", true)) "http" else "none",
                finalMaskJson = expandFinalMaskParam(obj.optString("fm", "")),
                chainProxyUri = obj.optString("chain", "")
            ).also { cacheConfig(it) }
        } catch (_: Exception) {
            null
        }
    }
}