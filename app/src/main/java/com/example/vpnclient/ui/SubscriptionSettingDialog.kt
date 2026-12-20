package com.example.vpnclient.ui

import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.vpnclient.core.AppLogger
import com.example.vpnclient.core.CoreBridge
import com.example.vpnclient.core.DnsCleanResolver
import com.example.vpnclient.parser.AmneziaConfigDecoder
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.parser.ParsedConfig
import com.example.vpnclient.service.TunnelVpnService
import com.example.vpnclient.utils.GeoIpHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

data class SubscriptionItem(
    val id: String,
    val remarks: String,
    val url: String,
    val lastUpdated: String = "Never"
)

object SubscriptionManager {
    private const val PREFS_NAME = "ngozar_settings_prefs"
    private const val KEY_SUBS_JSON = "saved_subscriptions_json"
    private const val MAX_SUB_BYTES = 4 * 1024 * 1024

    @Volatile var lastFetchError: String = ""
        private set
    @Volatile var lastUserInfoSummary: String = ""
        private set

    private val PROXY_URI_REGEX = Regex(
        """(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|hysteria|tuic|tuicv5|wireguard|wg|amneziawg|awg|vpn|openvpn|ovpn|socks|socks5|stormdns|storm|sdns|cottendns|whitedns|soar|masterdns|masterdnsvpn|mdns|dnstt|dnst|slowdns|noizdns|vaydns|slipnet|slipnet-enc|slipstream|aether|gool|warp|masque|masque-h2|warp-masque|warp-psiphon|psiphon|psiphon-only|firefoxvpn|fxvpn|ssh3|trusttunnel|sudoku|calltunnel|gooserelay)://[^\s"'<>`]+""",
        RegexOption.IGNORE_CASE
    )

    fun loadSubscriptions(context: Context): MutableList<SubscriptionItem> {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val jsonStr = prefs.getString(KEY_SUBS_JSON, null) ?: return mutableListOf()
        val list = mutableListOf<SubscriptionItem>()
        try {
            val arr = JSONArray(jsonStr)
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                list.add(
                    SubscriptionItem(
                        id = obj.optString("id", System.currentTimeMillis().toString()),
                        remarks = obj.optString("remarks", "Subscription"),
                        url = obj.optString("url", ""),
                        lastUpdated = obj.optString("lastUpdated", "Never")
                    )
                )
            }
        } catch (_: Exception) {}
        return list
    }

    fun saveSubscriptions(context: Context, list: List<SubscriptionItem>) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val arr = JSONArray()
        for (item in list) {
            arr.put(JSONObject().apply {
                put("id", item.id)
                put("remarks", item.remarks)
                put("url", item.url)
                put("lastUpdated", item.lastUpdated)
            })
        }
        prefs.edit().putString(KEY_SUBS_JSON, arr.toString()).apply()
    }

    private fun formatUserInfoHeader(rawHdr: String?): String {
        if (rawHdr.isNullOrBlank()) return ""
        val kv = rawHdr.split(";").mapNotNull { seg ->
            val eq = seg.indexOf('=')
            if (eq > 0) seg.substring(0, eq).trim().lowercase() to (seg.substring(eq + 1).trim().toLongOrNull() ?: 0L)
            else null
        }.toMap()
        val used = (kv["upload"] ?: 0L) + (kv["download"] ?: 0L)
        val total = kv["total"] ?: 0L
        val exp = kv["expire"] ?: 0L
        val parts = mutableListOf<String>()
        if (total > 0L) {
            val rem = (total - used).coerceAtLeast(0L)
            parts.add("${TunnelVpnService.formatBytes(rem)} / ${TunnelVpnService.formatBytes(total)}")
        } else if (used > 0L) {
            parts.add("Used ${TunnelVpnService.formatBytes(used)}")
        }
        if (exp > 0L) {
            parts.add("Exp ${SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date(exp * 1000L))}")
        }
        return parts.joinToString(" • ")
    }

    private val sharedBaseSubClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(14, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }

    private fun isBlockedSsrfAddress(addr: InetAddress): Boolean {
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress
        ) return true
        val bytes = addr.address
        if (bytes.size == 4) {
            val b0 = bytes[0].toInt() and 0xFF
            val b1 = bytes[1].toInt() and 0xFF
            if (b0 == 0 || b0 == 127) return true
            if (b0 == 100 && b1 in 64..127) return true // CGNAT 100.64.0.0/10
            if (b0 == 169 && b1 == 254) return true
            if (b0 == 192 && b1 == 168) return true
            if (b0 == 172 && b1 in 16..31) return true
            if (b0 == 10) return true
        } else if (bytes.size == 16) {
            val b0 = bytes[0].toInt() and 0xFF
            if ((b0 and 0xFE) == 0xFC) return true // IPv6 ULA fc00::/7
        }
        return false
    }

    private fun filterSafeAddresses(hostname: String, list: List<InetAddress>): List<InetAddress> {
        val safe = list.filterNot { isBlockedSsrfAddress(it) }
        if (safe.isEmpty()) {
            throw java.net.UnknownHostException("Blocked local/private subscription target: $hostname")
        }
        return safe
    }

    private fun buildSubClient(proxy: Proxy): OkHttpClient {
        val dohDns = object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                val hLow = hostname.trim().lowercase().removeSurrounding("[", "]")
                if (hLow == "localhost" || hLow.endsWith(".localhost")) {
                    throw java.net.UnknownHostException("Blocked localhost subscription target")
                }
                val isIr = hLow.endsWith(".ir")
                if (!isIr) {
                    DnsCleanResolver.resolveDohIp(hostname)?.let { ip ->
                        try { return filterSafeAddresses(hostname, listOf(InetAddress.getByName(ip))) } catch (_: Throwable) {}
                    }
                }
                val resolved = try {
                    Dns.SYSTEM.lookup(hostname)
                } catch (e: Throwable) {
                    DnsCleanResolver.resolveDohIp(hostname)?.let { ip ->
                        return filterSafeAddresses(hostname, listOf(InetAddress.getByName(ip)))
                    }
                    throw e
                }
                return filterSafeAddresses(hostname, resolved)
            }
        }
        val b = sharedBaseSubClient.newBuilder()
            .dns(dohDns)
            .addInterceptor { chain ->
                val req = chain.request()
                val host = req.url.host.trim().lowercase().removeSurrounding("[", "]")
                if (host.isEmpty() || host == "localhost" || host.endsWith(".localhost") ||
                    host.startsWith("127.") || host == "0.0.0.0" || host == "::1" || host.startsWith("169.254.")
                ) {
                    throw java.io.IOException("Blocked local/private redirect target: $host")
                }
                chain.proceed(req)
            }
        if (proxy != Proxy.NO_PROXY) b.proxy(proxy)
        return b.build()
    }

    private fun parseJsonOutboundNode(obj: JSONObject, idx: Int): ServerNode? {
        val outbounds = obj.optJSONArray("outbounds") ?: return null
        if (outbounds.length() == 0) return null
        var mainOut = outbounds.getJSONObject(0)
        for (i in 0 until outbounds.length()) {
            val cand = outbounds.optJSONObject(i) ?: continue
            val tag = cand.optString("tag", "").lowercase()
            val p = (cand.optString("protocol").ifBlank { cand.optString("type") }).lowercase()
            if (tag != "direct" && tag != "block" && tag != "dns-out" && p != "freedom" && p != "blackhole" && p != "dns" && p != "direct" && p != "block") {
                mainOut = cand
                break
            }
        }
        val proto = mainOut.optString("protocol").ifBlank { mainOut.optString("type", "JSON") }.uppercase()
        val settings = mainOut.optJSONObject("settings")
        val vnext0 = settings?.optJSONArray("vnext")?.optJSONObject(0)
        val srv0 = settings?.optJSONArray("servers")?.optJSONObject(0)
        val peer0 = settings?.optJSONArray("peers")?.optJSONObject(0)
        val ep = peer0?.optString("endpoint", "") ?: ""
        val host = when {
            vnext0 != null && vnext0.optString("address").isNotBlank() -> vnext0.optString("address")
            srv0 != null && srv0.optString("address").isNotBlank() -> srv0.optString("address")
            settings != null && settings.optString("address").isNotBlank() -> settings.optString("address")
            ep.isNotBlank() -> ep.substringBeforeLast(":").removeSurrounding("[", "]")
            mainOut.optString("server").isNotBlank() -> mainOut.optString("server")
            else -> "127.0.0.1"
        }.trim()
        val port = when {
            vnext0 != null && vnext0.optInt("port", 0) > 0 -> vnext0.optInt("port", 443)
            srv0 != null && srv0.optInt("port", 0) > 0 -> srv0.optInt("port", 443)
            settings != null && settings.optInt("port", 0) > 0 -> settings.optInt("port", 443)
            ep.contains(":") -> ep.substringAfterLast(":").toIntOrNull() ?: 51820
            mainOut.optInt("server_port", 0) > 0 -> mainOut.optInt("server_port", 443)
            else -> 443
        }
        val remark = obj.optString("remarks").ifBlank { obj.optString("ps") }.ifBlank { mainOut.optString("tag") }.ifBlank { "Sub-$proto-${idx + 1}" }
        val rawStr = obj.toString()
        return ServerNode(
            id = "${System.currentTimeMillis()}_${idx}_${rawStr.hashCode()}",
            name = remark,
            address = host,
            port = port,
            protocol = proto,
            rawConfig = rawStr,
            countryFlag = GeoIpHelper.detectFlagFast(host, remark, rawStr)
        )
    }

    private fun parseClashYamlProxies(yamlText: String): List<ServerNode> {
        if (!yamlText.contains("proxies:", ignoreCase = true)) return emptyList()
        val results = mutableListOf<ServerNode>()
        val entries = mutableListOf<Map<String, String>>()

        // 1. Inline YAML map items: - {name: "...", type: vless, server: ..., port: 443, ...}
        val inlineRx = Regex("""-\s*\{([^}]+)\}""")
        for (m in inlineRx.findAll(yamlText)) {
            val map = linkedMapOf<String, String>()
            for (part in m.groupValues[1].split(",")) {
                val c = part.indexOf(':')
                if (c > 0) {
                    val k = part.substring(0, c).trim().lowercase().trim('"', '\'')
                    val v = part.substring(c + 1).trim().trim('"', '\'')
                    if (k.isNotEmpty() && v.isNotEmpty()) map[k] = v
                }
            }
            if (map.containsKey("server") && map.containsKey("type")) entries.add(map)
        }

        // 2. Block-style YAML items under proxies:
        if (entries.isEmpty()) {
            var inProxies = false
            var curMap: MutableMap<String, String>? = null
            for (rawLine in yamlText.lines()) {
                val trimmed = rawLine.trim()
                if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
                if (!rawLine.startsWith(" ") && !rawLine.startsWith("\t") && !trimmed.startsWith("-")) {
                    if (trimmed.equals("proxies:", true)) {
                        inProxies = true
                        continue
                    } else if (inProxies) {
                        break
                    }
                }
                if (!inProxies) continue
                if (trimmed.startsWith("- ")) {
                    curMap?.let { if (it.containsKey("server") && it.containsKey("type")) entries.add(it) }
                    curMap = linkedMapOf()
                    val rest = trimmed.removePrefix("- ").trim()
                    val c = rest.indexOf(':')
                    if (c > 0) curMap[rest.substring(0, c).trim().lowercase()] = rest.substring(c + 1).trim().trim('"', '\'')
                } else if (curMap != null) {
                    val c = trimmed.indexOf(':')
                    if (c > 0) {
                        val k = trimmed.substring(0, c).trim().lowercase()
                        val v = trimmed.substring(c + 1).trim().trim('"', '\'')
                        if (v.isNotEmpty()) curMap[k] = v
                    }
                }
            }
            curMap?.let { if (it.containsKey("server") && it.containsKey("type")) entries.add(it) }
        }

        for ((idx, m) in entries.withIndex()) {
            val t = (m["type"] ?: "").lowercase()
            val srv = m["server"].orEmpty()
            val port = m["port"]?.toIntOrNull()?.takeIf { it in 1..65535 } ?: 443
            if (srv.isBlank()) continue
            val name = m["name"]?.ifBlank { null } ?: "${t.uppercase()}-$srv"
            val sec = when {
                m.containsKey("public-key") -> "reality"
                m["tls"].equals("true", true) || t in listOf("trojan", "hysteria2", "tuic") -> "tls"
                else -> "none"
            }
            val parsed = when (t) {
                "vless", "vmess", "trojan", "ss", "hysteria2", "tuic", "wireguard" -> ParsedConfig(
                    protocol = if (t == "ss") "shadowsocks" else t,
                    name = name,
                    server = srv,
                    port = port,
                    uuid = m["uuid"] ?: m["password"] ?: m["private-key"] ?: "",
                    encryption = m["cipher"] ?: if (t == "vmess") "auto" else "none",
                    flow = m["flow"] ?: "",
                    networkType = (m["network"] ?: "tcp").lowercase(),
                    security = sec,
                    sni = m["servername"] ?: m["sni"] ?: "",
                    host = m["host"] ?: "",
                    path = m["path"] ?: "",
                    serviceName = m["grpc-service-name"] ?: "",
                    fingerPrint = m["client-fingerprint"] ?: "chrome",
                    publicKey = m["public-key"] ?: "",
                    shortId = m["short-id"] ?: "",
                    allowInsecure = m["skip-cert-verify"].equals("true", true)
                )
                else -> null
            } ?: continue
            val rawUri = parsed.toRawConfig()
            if (rawUri.isNotBlank()) {
                results.add(
                    ServerNode(
                        id = "${System.currentTimeMillis()}_yaml_${idx}_${rawUri.hashCode()}",
                        name = parsed.name,
                        address = parsed.server,
                        port = parsed.port,
                        protocol = parsed.protocol.uppercase(),
                        rawConfig = rawUri,
                        countryFlag = GeoIpHelper.detectFlagFast(parsed.server, parsed.name, rawUri)
                    )
                )
            }
        }
        return results
    }

    private fun decodeSubscriptionCandidates(rawBody: String, depth: Int = 0): List<String> {
        if (depth > 2) return emptyList()
        val cleaned = rawBody.trimStart('\uFEFF').trim()
        if (cleaned.isEmpty()) return emptyList()

        // Strip subscription metadata comment lines (#profile-title, #profile-web-page-url: https://..., //...)
        val dataLines = cleaned.lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith("//") }
        if (dataLines.isEmpty()) return emptyList()

        val joinedData = dataLines.joinToString("\n")
        val hasDirectProxyUri = PROXY_URI_REGEX.containsMatchIn(joinedData)
        if (!hasDirectProxyUri) {
            // Try decoding whole non-comment body as Base64 (handles URL-safe, missing padding, multiline Base64)
            val decodedWhole = ConfigParser.decodeBase64Safe(joinedData)
            if (!decodedWhole.isNullOrBlank() && decodedWhole != joinedData) {
                val sub = decodeSubscriptionCandidates(decodedWhole, depth + 1)
                if (sub.isNotEmpty()) return sub
            }
        }

        val out = mutableListOf<String>()
        for (line in dataLines) {
            if (PROXY_URI_REGEX.containsMatchIn(line)) {
                val trimmedLine = line.trim()
                if (ConfigParser.parse(trimmedLine) != null) {
                    out.add(trimmedLine)
                } else {
                    for (m in PROXY_URI_REGEX.findAll(trimmedLine)) {
                        out.add(m.value.trim())
                    }
                }
            } else if (line.length >= 24 && !line.contains(" ")) {
                val decLine = ConfigParser.decodeBase64Safe(line)
                if (!decLine.isNullOrBlank() && PROXY_URI_REGEX.containsMatchIn(decLine)) {
                    out.addAll(decodeSubscriptionCandidates(decLine, depth + 1))
                }
            }
        }
        return out.distinct()
    }

    private fun parseResponseBodyToNodes(rawBody: String): List<ServerNode> {
        val result = mutableListOf<ServerNode>()
        val cleaned = rawBody.trimStart('\uFEFF').trim()
        if (cleaned.isEmpty()) return emptyList()

        // 1. JSON array or single Xray/Sing-box JSON object
        val uncommented = ConfigGenerator.stripJsonComments(cleaned)
        if (uncommented.startsWith("[")) {
            try {
                val arr = JSONArray(uncommented)
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: continue
                    parseJsonOutboundNode(obj, i)?.let(result::add)
                }
                if (result.isNotEmpty()) return result
            } catch (_: Throwable) {}
        } else if (uncommented.startsWith("{") && uncommented.endsWith("}")) {
            try {
                val obj = JSONObject(uncommented)
                if (obj.has("outbounds")) {
                    parseJsonOutboundNode(obj, 0)?.let { return listOf(it) }
                }
                // Some bots wrap configs inside {"links":[...]} or {"configs":[...]} or {"data":"base64..."}
                val unescaped = uncommented.replace("\\/", "/")
                for (m in PROXY_URI_REGEX.findAll(unescaped)) {
                    val uri = m.value.trim().trimEnd('"', '\\', ',')
                    val parsed = ConfigParser.parse(uri) ?: continue
                    result.add(
                        ServerNode(
                            id = "${System.currentTimeMillis()}_${result.size}_${uri.hashCode()}",
                            name = parsed.name.ifBlank { "${parsed.protocol.uppercase()}-${parsed.server}" },
                            address = parsed.server,
                            port = parsed.port,
                            protocol = parsed.protocol.uppercase(),
                            rawConfig = uri,
                            countryFlag = GeoIpHelper.detectFlagFast(parsed.server, parsed.name, uri)
                        )
                    )
                }
                if (result.isNotEmpty()) return result
            } catch (_: Throwable) {}
        }

        // 2. Single WireGuard INI or OpenVPN .ovpn
        if (ConfigParser.isWireGuardIniConfig(cleaned) || com.example.vpnclient.core.OpenVpnEngine.isOpenVpnProfile(cleaned)) {
            ConfigParser.parse(cleaned)?.let { parsed ->
                val raw = parsed.toRawConfig().ifBlank { cleaned }
                return listOf(
                    ServerNode(
                        id = "${System.currentTimeMillis()}_${raw.hashCode()}",
                        name = parsed.name,
                        address = parsed.server,
                        port = parsed.port,
                        protocol = parsed.protocol.uppercase(),
                        rawConfig = raw,
                        countryFlag = GeoIpHelper.detectFlagFast(parsed.server, parsed.name, raw)
                    )
                )
            }
        }

        // 3. Standard / Base64 / Multi-line URI subscription
        val candidates = decodeSubscriptionCandidates(cleaned)
        for ((idx, line) in candidates.withIndex()) {
            val norm = AmneziaConfigDecoder.normalizeInput(line)
            val parsed = ConfigParser.parse(norm) ?: continue
            val rawFinal = if (norm.startsWith("vpn://", true) || ConfigParser.isWireGuardIniConfig(norm)) {
                parsed.toRawConfig().ifBlank { norm }
            } else norm
            result.add(
                ServerNode(
                    id = "${System.currentTimeMillis()}_${idx}_${rawFinal.hashCode()}",
                    name = parsed.name.ifBlank { "${parsed.protocol.uppercase()}-${parsed.server}" },
                    address = parsed.server,
                    port = parsed.port,
                    protocol = parsed.protocol.uppercase(),
                    rawConfig = rawFinal,
                    countryFlag = GeoIpHelper.detectFlagFast(parsed.server, parsed.name, rawFinal)
                )
            )
        }
        if (result.isNotEmpty()) return result

        // 4. Clash / Mihomo YAML fallback
        val yamlNodes = parseClashYamlProxies(cleaned)
        if (yamlNodes.isNotEmpty()) return yamlNodes

        // 5. Last-resort HTML/text embedded proxy URI scan
        val htmlClean = cleaned.replace("&amp;", "&").replace("\\/", "/")
        for ((idx, m) in PROXY_URI_REGEX.findAll(htmlClean).withIndex()) {
            val uri = m.value.trim().trimEnd('.', ',', ';', ')')
            val parsed = ConfigParser.parse(uri) ?: continue
            result.add(
                ServerNode(
                    id = "${System.currentTimeMillis()}_emb_${idx}_${uri.hashCode()}",
                    name = parsed.name.ifBlank { "${parsed.protocol.uppercase()}-${parsed.server}" },
                    address = parsed.server,
                    port = parsed.port,
                    protocol = parsed.protocol.uppercase(),
                    rawConfig = uri,
                    countryFlag = GeoIpHelper.detectFlagFast(parsed.server, parsed.name, uri)
                )
            )
        }
        return result.distinctBy { it.rawConfig }
    }

    fun sanitizeSubscriptionUrl(raw: String): String {
        val stripped = raw
            .replace(Regex("[\u200B-\u200F\u202A-\u202E\uFEFF\u00A0]"), "")
            .replace("\"", "")
            .replace("'", "")
            .replace("`", "")
            .replace("\u00AB", "")
            .replace("\u00BB", "")
            .replace("\u201C", "")
            .replace("\u201D", "")
            .trim()
        val match = Regex("""https?://[^\s"'<>]+""", RegexOption.IGNORE_CASE).find(stripped)
        return (match?.value ?: stripped)
            .substringBefore("#")
            .trimEnd('.', ',', ';', ')', ']')
            .trim()
    }

    suspend fun fetchConfigsFromUrl(urlStr: String): List<ServerNode> = withContext(Dispatchers.IO) {
        lastFetchError = ""
        lastUserInfoSummary = ""
        val cleanUrl = sanitizeSubscriptionUrl(urlStr)
        val targetUrl = try { URL(cleanUrl) } catch (e: Throwable) {
            lastFetchError = "Invalid URL"
            return@withContext emptyList()
        }
        if (!targetUrl.protocol.equals("http", true) && !targetUrl.protocol.equals("https", true)) {
            lastFetchError = "Unsupported protocol"
            return@withContext emptyList()
        }
        val subHostLow = targetUrl.host.trim().lowercase().removeSurrounding("[", "]")
        if (subHostLow.isEmpty() || subHostLow == "localhost" || subHostLow.endsWith(".localhost") ||
            subHostLow.startsWith("127.") || subHostLow == "0.0.0.0" || subHostLow == "::1" || subHostLow.startsWith("169.254.")
        ) {
            lastFetchError = "Blocked local host"
            return@withContext emptyList()
        }

        val isTunnelUp = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
        val socksProxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", CoreBridge.getActiveSocks5Port()))
        val isIrDomain = subHostLow.endsWith(".ir")

        // Smart route order: Iranian .ir panels often block foreign VPN IPs -> try Direct FIRST, then Tunnel!
        val proxyAttempts = when {
            isIrDomain && isTunnelUp -> listOf(Proxy.NO_PROXY, socksProxy)
            isTunnelUp -> listOf(socksProxy, Proxy.NO_PROXY)
            else -> listOf(Proxy.NO_PROXY)
        }

        // Probe with standard V2Ray + NapsternetV (NPV) + Hiddify User-Agents
        val userAgents = listOf(
            "v2rayNG/1.9.16",
            "NapsternetV/65.0",
            "HiddifyNext/2.5.7"
        )

        var lastHttpInfo = ""
        for (proxy in proxyAttempts) {
            val client = buildSubClient(proxy)
            for (ua in userAgents) {
                try {
                    val req = Request.Builder()
                        .url(cleanUrl)
                        .header("User-Agent", ua)
                        .header("Accept", "*/*")
                        .header("Cache-Control", "no-cache")
                        .build()
                    client.newCall(req).execute().use { resp ->
                        val code = resp.code
                        val bodyBytes = resp.body?.byteStream()?.use { inp ->
                            val bos = ByteArrayOutputStream()
                            val buf = ByteArray(8192)
                            var total = 0
                            while (total < MAX_SUB_BYTES) {
                                val r = inp.read(buf, 0, minOf(buf.size, MAX_SUB_BYTES - total))
                                if (r <= 0) break
                                bos.write(buf, 0, r)
                                total += r
                            }
                            bos.toByteArray()
                        } ?: ByteArray(0)
                        val rawBody = String(bodyBytes, Charsets.UTF_8)
                        val userInfoHdr = resp.header("Subscription-Userinfo") ?: resp.header("subscription-userinfo")
                        if (!userInfoHdr.isNullOrBlank()) {
                            lastUserInfoSummary = formatUserInfoHeader(userInfoHdr)
                        }

                        if (code !in 200..299) {
                            lastHttpInfo = "HTTP $code ($ua)"
                            AppLogger.log("SUB FETCH [$subHostLow | $ua | proxy=${proxy != Proxy.NO_PROXY}]: HTTP $code")
                            return@use
                        }

                        val nodes = parseResponseBodyToNodes(rawBody)
                        if (nodes.isNotEmpty()) {
                            lastFetchError = ""
                            AppLogger.log("SUB FETCH OK [$subHostLow | $ua | proxy=${proxy != Proxy.NO_PROXY}]: ${nodes.size} config(s)")
                            return@withContext nodes
                        } else {
                            val preview = rawBody.trim().take(80).replace("\n", " ")
                            lastHttpInfo = if (rawBody.contains("npvt://", true)) {
                                "Proprietary encrypted npvt:// format (NapsternetV-only)"
                            } else if (rawBody.trimStart().startsWith("<!DOCTYPE", true) || rawBody.trimStart().startsWith("<html", true)) {
                                "HTML page returned ($ua)"
                            } else {
                                "0 parseable configs (${bodyBytes.size}B)"
                            }
                            AppLogger.log("SUB PARSE 0 [$subHostLow | $ua]: $lastHttpInfo | head='$preview'")
                        }
                    }
                } catch (e: javax.net.ssl.SSLException) {
                    lastHttpInfo = "SSL: ${e.message}"
                    AppLogger.log("SUB SSL ERR [$subHostLow]: ${e.message}")
                    break
                } catch (e: Throwable) {
                    lastHttpInfo = e.message ?: e.javaClass.simpleName
                    AppLogger.log("SUB NET ERR [$subHostLow | proxy=${proxy != Proxy.NO_PROXY}]: $lastHttpInfo")
                    break
                }
            }
        }
        lastFetchError = lastHttpInfo.ifBlank { "No configs found or connection failed" }
        emptyList()
    }
}

@Composable
fun SubscriptionSettingDialog(
    onDismiss: () -> Unit,
    onConfigsImported: (List<ServerNode>) -> Unit
) {
    val context = LocalContext.current
    val isFa = AppTheme.isFa
    val scope = rememberCoroutineScope()
    val subs = remember { mutableStateListOf<SubscriptionItem>().apply { addAll(SubscriptionManager.loadSubscriptions(context)) } }

    var showAddOrEditDialog by remember { mutableStateOf(false) }
    var editingSub by remember { mutableStateOf<SubscriptionItem?>(null) }
    var inputRemarks by remember { mutableStateOf("") }
    var inputUrl by remember { mutableStateOf("") }
    var isUpdating by remember { mutableStateOf(false) }

    fun updateTargetSubscriptions(targets: List<SubscriptionItem>) {
        if (targets.isEmpty() || isUpdating) return
        isUpdating = true
        scope.launch {
            val allFetched = mutableListOf<ServerNode>()
            val timeStr = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date())
            var lastErr = ""
            for (sub in targets) {
                try {
                    val nodes = SubscriptionManager.fetchConfigsFromUrl(sub.url)
                    val idx = subs.indexOfFirst { it.id == sub.id }
                    if (nodes.isNotEmpty()) {
                        allFetched.addAll(nodes)
                        val infoSuffix = SubscriptionManager.lastUserInfoSummary.let { if (it.isNotBlank()) " • $it" else "" }
                        if (idx != -1) {
                            subs[idx] = subs[idx].copy(lastUpdated = "$timeStr (${nodes.size} configs)$infoSuffix")
                        }
                    } else {
                        lastErr = SubscriptionManager.lastFetchError
                        if (idx != -1 && lastErr.isNotBlank()) {
                            subs[idx] = subs[idx].copy(lastUpdated = "Error: $lastErr")
                        }
                    }
                } catch (e: Exception) {
                    lastErr = e.message ?: "Error"
                    AppLogger.log("SUB UPDATE ERR: $lastErr")
                }
            }
            SubscriptionManager.saveSubscriptions(context, subs)
            isUpdating = false
            if (allFetched.isNotEmpty()) {
                onConfigsImported(allFetched)
                com.example.vpnclient.core.KpcToast.makeText(
                    context,
                    if (isFa) "بروزرسانی شد: ${allFetched.size} کانفیگ اضافه شد" else "Updated: ${allFetched.size} configs imported",
                    Toast.LENGTH_SHORT
                ).show()
            } else {
                val detail = if (lastErr.isNotBlank()) " ($lastErr)" else ""
                com.example.vpnclient.core.KpcToast.makeText(
                    context,
                    if (isFa) "کانفیگی دریافت نشد$detail" else "Update failed$detail",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            shape = RoundedCornerShape(0.dp),
            color = AppTheme.SurfaceCard,
            border = androidx.compose.foundation.BorderStroke(1.dp, AppTheme.BorderSubtle)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(16.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (isFa) "مدیریت گروه اشتراک‌ها (Subscription)" else "Subscription Group Setting",
                        color = AppTheme.GrayLight,
                        fontWeight = FontWeight.Bold,
                        fontSize = 15.5.sp
                    )
                    IconButton(onClick = onDismiss, modifier = Modifier.size(28.dp)) {
                        Icon(Icons.Default.Close, contentDescription = "Close", tint = AppTheme.GrayMuted)
                    }
                }

                Spacer(modifier = Modifier.height(12.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = {
                            editingSub = null
                            inputRemarks = ""
                            inputUrl = ""
                            showAddOrEditDialog = true
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Default.Add, contentDescription = null, tint = Color.White, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (isFa) "افزودن" else "Add", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    }

                    Button(
                        onClick = { updateTargetSubscriptions(subs.toList()) },
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.weight(1f),
                        enabled = !isUpdating && subs.isNotEmpty()
                    ) {
                        if (isUpdating) {
                            CircularProgressIndicator(modifier = Modifier.size(15.dp), color = Color.White, strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Default.Refresh, contentDescription = null, tint = Color.White, modifier = Modifier.size(16.dp))
                        }
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (isFa) "بروزرسانی" else "Update", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    }
                }

                HorizontalDivider(color = AppTheme.BorderSubtle, modifier = Modifier.padding(vertical = 12.dp))

                if (subs.isEmpty()) {
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth(),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = if (isFa) "هنوز اشتراکی اضافه نشده است.\nبرای ساخت، دکمه «افزودن» بالا را بزنید." else "No subscription groups added yet.\nTap 'Add' above to create one.",
                            color = AppTheme.GrayMuted,
                            fontSize = 12.sp,
                            textAlign = androidx.compose.ui.text.style.TextAlign.Center
                        )
                    }
                } else {
                    LazyColumn(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        items(subs, key = { it.id }) { sub ->
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(AppTheme.SurfaceDark)
                                    .border(1.dp, AppTheme.BorderSubtle, RoundedCornerShape(10.dp))
                                    .padding(12.dp)
                            ) {
                                Text(
                                    text = sub.remarks.ifBlank { "Subscription" },
                                    color = AppTheme.GrayLight,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 13.5.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = sub.url,
                                    color = Color(0xFF2DD4BF),
                                    fontSize = 11.sp,
                                    fontFamily = FontFamily.Monospace,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = (if (isFa) "وضعیت: " else "Status: ") + sub.lastUpdated,
                                    color = if (sub.lastUpdated.startsWith("Error:")) Color(0xFFFCA5A5) else AppTheme.GrayMuted,
                                    fontSize = 10.sp
                                )
                                Spacer(modifier = Modifier.height(10.dp))

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Surface(
                                        color = Color(0x44024F4D),
                                        shape = RoundedCornerShape(6.dp),
                                        border = androidx.compose.foundation.BorderStroke(0.8.dp, Color(0xFF024F4D)),
                                        modifier = Modifier
                                            .weight(1f)
                                            .clickable { updateTargetSubscriptions(listOf(sub)) }
                                    ) {
                                        Text(
                                            text = if (isFa) "بروزرسانی" else "Update",
                                            color = Color(0xFF2DD4BF),
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.Bold,
                                            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                                            modifier = Modifier.padding(vertical = 7.dp)
                                        )
                                    }

                                    Surface(
                                        color = Color(0x44024F4D),
                                        shape = RoundedCornerShape(6.dp),
                                        border = androidx.compose.foundation.BorderStroke(0.8.dp, Color(0xFF024F4D)),
                                        modifier = Modifier
                                            .weight(1f)
                                            .clickable {
                                                editingSub = sub
                                                inputRemarks = sub.remarks
                                                inputUrl = sub.url
                                                showAddOrEditDialog = true
                                            }
                                    ) {
                                        Text(
                                            text = if (isFa) "ویرایش" else "Edit",
                                            color = Color(0xFF14B8A6),
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.Bold,
                                            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                                            modifier = Modifier.padding(vertical = 7.dp)
                                        )
                                    }

                                    Surface(
                                        color = Color(0x1FFF5252),
                                        shape = RoundedCornerShape(6.dp),
                                        border = androidx.compose.foundation.BorderStroke(0.8.dp, Color(0xFFFF5252)),
                                        modifier = Modifier
                                            .weight(1f)
                                            .clickable {
                                                subs.remove(sub)
                                                SubscriptionManager.saveSubscriptions(context, subs)
                                                com.example.vpnclient.core.KpcToast.makeText(context, if (isFa) "حذف شد ✓" else "Deleted", Toast.LENGTH_SHORT).show()
                                            }
                                    ) {
                                        Text(
                                            text = if (isFa) "حذف" else "Delete",
                                            color = Color(0xFFFF5252),
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.Bold,
                                            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                                            modifier = Modifier.padding(vertical = 7.dp)
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showAddOrEditDialog) {
        AlertDialog(
            onDismissRequest = { showAddOrEditDialog = false },
            containerColor = AppTheme.SurfaceCard,
            title = {
                Text(
                    text = if (editingSub == null) (if (isFa) "افزودن اشتراک" else "Add Subscription") else (if (isFa) "ویرایش اشتراک" else "Edit Subscription"),
                    color = AppTheme.GrayLight,
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = inputRemarks,
                        onValueChange = { inputRemarks = it },
                        label = { Text(if (isFa) "نام گروه اشتراک" else "Remarks (Group Name)", color = AppTheme.GrayMuted, fontSize = 11.sp) },
                        modifier = Modifier.fillMaxWidth(),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedTextColor = AppTheme.GrayLight,
                            unfocusedTextColor = AppTheme.GrayLight,
                            focusedBorderColor = Color(0xFF024F4D),
                            unfocusedBorderColor = AppTheme.BorderSubtle
                        )
                    )
                    OutlinedTextField(
                        value = inputUrl,
                        onValueChange = { inputUrl = it },
                        label = { Text(if (isFa) "لینک اشتراک (https://...)" else "Subscription URL (https://...)", color = AppTheme.GrayMuted, fontSize = 11.sp) },
                        modifier = Modifier.fillMaxWidth(),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedTextColor = AppTheme.GrayLight,
                            unfocusedTextColor = AppTheme.GrayLight,
                            focusedBorderColor = Color(0xFF024F4D),
                            unfocusedBorderColor = AppTheme.BorderSubtle
                        )
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val cleanUrl = SubscriptionManager.sanitizeSubscriptionUrl(inputUrl)
                        if (cleanUrl.isNotEmpty()) {
                            val cleanName = inputRemarks.trim().ifEmpty { "Subscription " + (subs.size + 1) }
                            val existing = editingSub
                            if (existing == null) {
                                subs.add(
                                    SubscriptionItem(
                                        id = System.currentTimeMillis().toString(),
                                        remarks = cleanName,
                                        url = cleanUrl
                                    )
                                )
                            } else {
                                val idx = subs.indexOfFirst { it.id == existing.id }
                                if (idx != -1) {
                                    subs[idx] = existing.copy(remarks = cleanName, url = cleanUrl)
                                }
                            }
                            SubscriptionManager.saveSubscriptions(context, subs)
                            showAddOrEditDialog = false
                        }
                    }
                ) {
                    Text(if (isFa) "ذخیره" else "Save", color = Color(0xFF14B8A6), fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showAddOrEditDialog = false }) {
                    Text(if (isFa) "انصراف" else "Cancel", color = AppTheme.GrayMuted)
                }
            }
        )
    }
}