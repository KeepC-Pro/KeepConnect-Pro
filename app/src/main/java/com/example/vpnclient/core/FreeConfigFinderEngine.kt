package com.example.vpnclient.core

import android.content.Context
import android.util.Base64
import com.example.vpnclient.parser.AmneziaConfigDecoder
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.parser.ParsedConfig
import com.example.vpnclient.service.TunnelVpnService
import com.example.vpnclient.ui.AppTheme
import com.example.vpnclient.ui.ServerNode
import com.example.vpnclient.utils.GeoIpHelper
import com.example.vpnclient.utils.PingHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import libv2ray.CoreCallbackHandler
import libv2ray.Libv2ray
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.net.URLEncoder
import java.util.Locale
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

enum class FinderProtocol(val key: String, val label: String, val searchTerm: String) {
    VLESS("vless", "VLESS", "vless"),
    VMESS("vmess", "VMess", "vmess"),
    TROJAN("trojan", "Trojan", "trojan"),
    HYSTERIA2("hysteria2", "Hysteria2", "hysteria2"),
    TUIC("tuic", "TUIC", "tuic"),
    SHADOWSOCKS("shadowsocks", "Shadowsocks", "shadowsocks"),
    OPENVPN("openvpn", "OpenVPN", "openvpn ovpn"),
    AMNEZIAWG("amneziawg", "AmneziaWG", "amneziawg awg"),
    WIREGUARD("wireguard", "WireGuard", "wireguard"),
    STORMDNS("stormdns", "StormDNS/Soar", "stormdns soar cottendns"),
    SLIPNET("slipnet", "Slipnet/VayDNS", "slipnet vaydns"),
    MASTERDNS("masterdns", "MasterDNS", "masterdns"),
    DNSTT("dnstt", "DNSTT", "dnstt slowdns"),
    SLIPSTREAM("slipstream", "Slipstream", "slipstream"),
    WARP_AETHER("aether", "WARP/Aether", "warp aether masque")
}

data class SavedFinderPreset(
    val id: String,
    val title: String,
    val query: String,
    val protocols: Set<String>,
    val country: String = "ALL"
)

data class FreeConfigSearchOptions(
    val selectedProtocols: Set<String> = emptySet(),
    val searchQuery: String = "",
    val targetCountryCode: String = "ALL",
    val onlyVerifiedConnected: Boolean = true,
    val maxTestCount: Int = 80,
    val maxPingMs: Int = 2800,
    val enableGithubLiveSearch: Boolean = true,
    val enableGistsSearch: Boolean = true,
    val enableTelegramChannels: Boolean = true,
    val enableVpnGate: Boolean = true,
    val enableCdnMirrors: Boolean = true,
    val autoCleanIpPatch: Boolean = true,
    val autoDnsResolverPatch: Boolean = true,
    val verifyRealSpeedAndExit: Boolean = true
)

data class DiscoveredConfigItem(
    val id: String,
    val name: String,
    val address: String,
    val port: Int,
    val protocol: String,
    val normalizedCategory: String,
    val securityTag: String,
    val countryCode: String,
    val countryFlag: String,
    val pingMs: Int,
    val speedMbps: Double = 0.0,
    val qualityScore: Int = 50,
    val isCleanIpPatched: Boolean = false,
    val isDnsPatched: Boolean = false,
    val sourceLabel: String,
    val rawConfig: String
) {
    fun toServerNode(): ServerNode = ServerNode(
        id = id,
        name = name,
        address = address,
        port = port,
        protocol = protocol,
        rawConfig = rawConfig,
        countryFlag = countryFlag,
        pingMs = pingMs,
        isVipLocked = false
    )
}

object FreeConfigFinderEngine {
    private const val PREFS_FINDER = "kpc_free_finder_prefs"
    private const val KEY_CUSTOM_SOURCES = "finder_custom_sources_json"
    private const val KEY_SAVED_PRESETS = "finder_saved_presets_json"
    private const val KEY_AUTOPILOT_ENABLED = "finder_autopilot_enabled"
    private const val KEY_AUTOPILOT_POOL = "finder_autopilot_pool_json"
    private const val MAX_FEED_BYTES = 1_800_000
    private const val PROBE_SOCKS_PORT = 10839

    private val cancelFlag = AtomicBoolean(false)
    @Volatile private var cachedCleanIp: String = ""
    @Volatile private var cachedCleanIpMs: Long = 0L
    @Volatile private var cachedDnsResolvers: String = ""
    @Volatile private var cachedDnsResolversMs: Long = 0L

    private val SCHEME_EXTRACT_REGEX = Regex(
        """(?:vless|vmess|trojan|hysteria2|hy2|hysteria|tuic|tuicv5|ss|openvpn|ovpn|amneziawg|awg|vpn|wireguard|wg|stormdns|storm|sdns|cottendns|whitedns|soar|masterdns|masterdnsvpn|mdns|slipnet|slipnet-enc|vaydns|dnstt|dnst|slowdns|noizdns|slipstream|aether|warp|masque|masque-h2)://[^\s"'<>`\\]+""",
        RegexOption.IGNORE_CASE
    )

    // 60+ LIVE-VERIFIED (HTTP 200) auto-updated open-source feeds across ALL major protocols
    private val CURATED_PUBLIC_FEEDS: List<Pair<String, Set<String>>> = listOf(
        // === Tier 1: Traffic-Verified & High-Frequency Multi-Protocol Aggregators ===
        "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"),
        "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/all_valid_proxies.txt" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"),
        "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/Best-Results/proxies.txt" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"),
        "https://raw.githubusercontent.com/Surfboardv2ray/Proxy-sorter/main/submerge/converted.txt" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"),
        "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"),
        "https://raw.githubusercontent.com/matinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"),
        "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"),
        "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/all.txt" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"),
        "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/us/all.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/de/all.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/Eternity" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/mixed" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"),
        "https://raw.githubusercontent.com/Kwinshadow/TelegramV2rayCollector/main/sublinks/mix.txt" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2"),
        "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/mix/sub.html" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"),
        "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector_Py/main/sub/Mix/mix.txt" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"),
        "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/mix" to setOf("vless", "vmess", "trojan", "shadowsocks", "tuic"),
        "https://raw.githubusercontent.com/mheidari98/.proxy/main/all" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/MrPooyaX/VpnsFucking/main/Shenzo.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/LalatinaHub/Mineral/master/result/nodes" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/server.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/wuqb2i4f/xray-config-toolkit/main/output/base64/mix-uri" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/coldwater-10/V2ray-Config-Lite/main/All_Configs_Sub.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/nyeinkokoaung404/V2ray-Configs/main/All_Configs_Sub.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/freefq/free/master/v2" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/v2ray-links/v2ray-free/master/v2ray" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/yitong2333/proxy-minging/main/v2ray.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/acymz/AutoVPN/main/data/V2.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/ts-sf/fly/main/v2" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription_num" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/LonUp/NodeList/main/V2RAY/Latest.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/vxiaov/free_proxies/main/links.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "https://raw.githubusercontent.com/AzadNetCH/Clash/main/AzadNet_iOS.txt" to setOf("vless", "vmess", "trojan", "shadowsocks"),

        // === Tier 2: Dedicated VLESS & Reality / Fragment Feeds ===
        "https://raw.githubusercontent.com/Mosifree/-FREE2CONFIG/refs/heads/main/Reality" to setOf("vless"),
        "https://raw.githubusercontent.com/Mosifree/-FREE2CONFIG/refs/heads/main/Vless" to setOf("vless"),
        "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime" to setOf("vless"),
        "https://raw.githubusercontent.com/NiREvil/vless/main/sub/fragment" to setOf("vless"),
        "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt" to setOf("vless"),
        "https://raw.githubusercontent.com/matinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt" to setOf("vless"),
        "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vless.txt" to setOf("vless"),
        "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/splitted-by-protocol/vless.txt" to setOf("vless"),
        "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/vless" to setOf("vless"),
        "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/Vless.txt" to setOf("vless"),
        "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Protocol/vless.txt" to setOf("vless"),
        "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/vless.html" to setOf("vless"),
        "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/vl.txt" to setOf("vless"),
        "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/vless" to setOf("vless"),
        "https://raw.githubusercontent.com/mheidari98/.proxy/main/vless" to setOf("vless"),
        "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/vless.txt" to setOf("vless"),
        "https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/vless.txt" to setOf("vless"),
        "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless" to setOf("vless"),

        // === Tier 3: Dedicated Hysteria2 & TUIC Feeds ===
        "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/hysteria2" to setOf("hysteria2"),
        "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/hy2" to setOf("hysteria2"),
        "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/Hysteria2.txt" to setOf("hysteria2"),
        "https://raw.githubusercontent.com/matinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/hysteria2.txt" to setOf("hysteria2"),
        "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Protocol/hy2.txt" to setOf("hysteria2"),
        "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/hy2.html" to setOf("hysteria2"),
        "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/tuic" to setOf("tuic"),
        "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/Tuic.txt" to setOf("tuic"),
        "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/tuic.html" to setOf("tuic"),
        "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/tuic" to setOf("tuic"),

        // === Tier 4: Dedicated VMess, Trojan & Shadowsocks Feeds ===
        "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vmess.txt" to setOf("vmess"),
        "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt" to setOf("trojan"),
        "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/ss.txt" to setOf("shadowsocks"),
        "https://raw.githubusercontent.com/matinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vmess.txt" to setOf("vmess"),
        "https://raw.githubusercontent.com/matinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt" to setOf("trojan"),
        "https://raw.githubusercontent.com/matinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/ss.txt" to setOf("shadowsocks"),
        "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vmess.txt" to setOf("vmess"),
        "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/trojan.txt" to setOf("trojan"),
        "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/ss.txt" to setOf("shadowsocks"),
        "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/splitted-by-protocol/vmess.txt" to setOf("vmess"),
        "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/splitted-by-protocol/trojan.txt" to setOf("trojan"),
        "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/splitted-by-protocol/shadowsocks.txt" to setOf("shadowsocks"),
        "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/vmess" to setOf("vmess"),
        "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/trojan" to setOf("trojan"),
        "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/ss" to setOf("shadowsocks"),
        "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/Vmess.txt" to setOf("vmess"),
        "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/Trojan.txt" to setOf("trojan"),
        "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/trojan.txt" to setOf("trojan"),
        "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vmess.txt" to setOf("vmess"),
        "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/ss.txt" to setOf("shadowsocks"),
        "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/vm.txt" to setOf("vmess"),
        "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/tr.txt" to setOf("trojan"),
        "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/ss.txt" to setOf("shadowsocks"),
        "https://raw.githubusercontent.com/mheidari98/.proxy/main/vmess" to setOf("vmess"),
        "https://raw.githubusercontent.com/mheidari98/.proxy/main/trojan" to setOf("trojan"),
        "https://raw.githubusercontent.com/mheidari98/.proxy/main/ss" to setOf("shadowsocks"),
        "https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/vmess.txt" to setOf("vmess"),
        "https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/trojan.txt" to setOf("trojan"),
        "https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/ss.txt" to setOf("shadowsocks"),
        "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/v2" to setOf("vmess"),
        "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/tr" to setOf("trojan"),
        "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/ss" to setOf("shadowsocks"),

        // === Tier 5: WARP / WireGuard / Aether ===
        "https://raw.githubusercontent.com/ircfspace/warpsub/main/export/warp" to setOf("aether", "wireguard", "amneziawg")
    )

    // Live-verified public Telegram config channels (t.me/s/<channel>) crawled when Telegram Channels is enabled
    private val CURATED_TELEGRAM_CHANNELS: List<Pair<String, Set<String>>> = listOf(
        "v2ray_free_conf" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2"),
        "PrivateVPNs" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"),
        "DirectVPN" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "V2rayNGn" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2"),
        "free4allVPN" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"),
        "ConfigsHUB" to setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"),
        "meli_proxyy" to setOf("vless", "vmess", "trojan", "shadowsocks"),
        "v2ray_outlineir" to setOf("shadowsocks", "vless", "vmess"),
        "Outline_Vpn" to setOf("shadowsocks", "vless"),
        "WireGuard_Configs" to setOf("wireguard", "amneziawg", "aether")
    )

    val curatedFeedCount: Int get() = CURATED_PUBLIC_FEEDS.size
    val curatedTelegramCount: Int get() = CURATED_TELEGRAM_CHANNELS.size

    private val DEFAULT_STARTER_PRESETS = listOf(
        SavedFinderPreset("preset_reality", "Reality Fast", "reality", setOf("vless"), "ALL"),
        SavedFinderPreset("preset_ovpn", "OpenVPN Global", "", setOf("openvpn"), "ALL"),
        SavedFinderPreset("preset_dns", "Storm/Slipnet/Soar", "", setOf("stormdns", "slipnet", "masterdns", "dnstt"), "ALL"),
        SavedFinderPreset("preset_hy2", "Hysteria2 / TUIC", "", setOf("hysteria2", "tuic"), "ALL")
    )

    fun cancelSearch() {
        cancelFlag.set(true)
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_FINDER, Context.MODE_PRIVATE)

    // === Feature 6: Auto-Pilot Pool & Settings ===
    fun isAutoPilotEnabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_AUTOPILOT_ENABLED, false)

    fun setAutoPilotEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_AUTOPILOT_ENABLED, enabled).apply()
    }

    fun saveAutoPilotPool(context: Context, items: List<DiscoveredConfigItem>) {
        val top5 = items.filter { it.pingMs > 0 }.take(5)
        if (top5.isEmpty()) return
        val arr = JSONArray()
        for (it in top5) {
            arr.put(JSONObject().apply {
                put("id", it.id); put("name", it.name); put("address", it.address)
                put("port", it.port); put("protocol", it.protocol); put("flag", it.countryFlag)
                put("ping", it.pingMs); put("raw", it.rawConfig)
            })
        }
        prefs(context).edit().putString(KEY_AUTOPILOT_POOL, arr.toString()).apply()
    }

    fun loadAutoPilotPool(context: Context): List<ServerNode> {
        val raw = prefs(context).getString(KEY_AUTOPILOT_POOL, "[]") ?: "[]"
        val out = mutableListOf<ServerNode>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val rc = o.optString("raw", "")
                if (rc.isBlank()) continue
                out.add(
                    ServerNode(
                        id = o.optString("id", "ap_$i"),
                        name = o.optString("name", "AutoPilot #$i"),
                        address = o.optString("address", ""),
                        port = o.optInt("port", 443),
                        protocol = o.optString("protocol", "VLESS"),
                        rawConfig = rc,
                        countryFlag = o.optString("flag", GeoIpHelper.GLOBE_EMOJI),
                        pingMs = o.optInt("ping", -1)
                    )
                )
            }
        } catch (_: Throwable) {}
        return out
    }

    // === Feature 5: User Custom Sources (@Channel / URLs) ===
    fun loadCustomSources(context: Context): List<String> {
        val raw = prefs(context).getString(KEY_CUSTOM_SOURCES, "[]") ?: "[]"
        val list = mutableListOf<String>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                arr.optString(i, "").trim().takeIf { it.isNotEmpty() }?.let(list::add)
            }
        } catch (_: Throwable) {}
        return list
    }

    fun saveCustomSources(context: Context, list: List<String>) {
        val arr = JSONArray()
        list.map { it.trim() }.filter { it.isNotEmpty() }.distinct().forEach { arr.put(it) }
        prefs(context).edit().putString(KEY_CUSTOM_SOURCES, arr.toString()).apply()
    }

    // === Feature 7: Saved Search Profiles ===
    fun loadSavedPresets(context: Context): List<SavedFinderPreset> {
        val raw = prefs(context).getString(KEY_SAVED_PRESETS, "") ?: ""
        if (raw.isBlank()) return DEFAULT_STARTER_PRESETS
        val out = mutableListOf<SavedFinderPreset>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val pArr = o.optJSONArray("protocols")
                val pSet = mutableSetOf<String>()
                if (pArr != null) {
                    for (j in 0 until pArr.length()) {
                        pArr.optString(j, "").takeIf { it.isNotBlank() }?.let(pSet::add)
                    }
                }
                out.add(
                    SavedFinderPreset(
                        id = o.optString("id", "p_$i"),
                        title = o.optString("title", "Preset"),
                        query = o.optString("query", ""),
                        protocols = pSet,
                        country = o.optString("country", "ALL")
                    )
                )
            }
        } catch (_: Throwable) {}
        return out.ifEmpty { DEFAULT_STARTER_PRESETS }
    }

    fun savePresets(context: Context, list: List<SavedFinderPreset>) {
        val arr = JSONArray()
        for (p in list) {
            arr.put(JSONObject().apply {
                put("id", p.id); put("title", p.title); put("query", p.query); put("country", p.country)
                put("protocols", JSONArray().apply { p.protocols.forEach { put(it) } })
            })
        }
        prefs(context).edit().putString(KEY_SAVED_PRESETS, arr.toString()).apply()
    }

    private val sharedBaseHttpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }

    private fun isBlockedAddress(a: InetAddress): Boolean {
        if (a.isLoopbackAddress || a.isAnyLocalAddress || a.isLinkLocalAddress || a.isSiteLocalAddress || a.isMulticastAddress) return true
        val bytes = a.address
        if (bytes.size == 4) {
            val b0 = bytes[0].toInt() and 0xFF
            val b1 = bytes[1].toInt() and 0xFF
            if (b0 == 0 || b0 == 127 || b0 == 10) return true
            if (b0 == 100 && b1 in 64..127) return true
            if (b0 == 169 && b1 == 254) return true
            if (b0 == 192 && b1 == 168) return true
            if (b0 == 172 && b1 in 16..31) return true
        } else if (bytes.size == 16) {
            val b0 = bytes[0].toInt() and 0xFF
            if ((b0 and 0xFE) == 0xFC) return true
        }
        return false
    }

    private fun isLocalOrBlockedHost(host: String): Boolean {
        val h = host.trim().lowercase().removeSurrounding("[", "]")
        if (h.isEmpty() || h == "localhost" || h == "0.0.0.0" || h == "::1" || h.endsWith(".localhost")) return true
        return try {
            InetAddress.getAllByName(h).any { isBlockedAddress(it) }
        } catch (_: Throwable) { false }
    }

    private fun buildHttpClient(timeoutSec: Long = 8L): OkHttpClient {
        val useTunnel = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
        val dohDns = object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                val hLow = hostname.trim().lowercase().removeSurrounding("[", "]")
                if (hLow == "localhost" || hLow.endsWith(".localhost")) {
                    throw java.net.UnknownHostException("Blocked local target: $hostname")
                }
                val resolved = DnsCleanResolver.resolveDohIp(hostname)?.let { ip ->
                    try { listOf(InetAddress.getByName(ip)) } catch (_: Throwable) { null }
                } ?: Dns.SYSTEM.lookup(hostname)
                val safe = resolved.filterNot { isBlockedAddress(it) }
                if (safe.isEmpty()) throw java.net.UnknownHostException("Blocked private/local IP for $hostname")
                return safe
            }
        }
        val b = sharedBaseHttpClient.newBuilder()
            .connectTimeout(timeoutSec, TimeUnit.SECONDS)
            .readTimeout(timeoutSec + 4L, TimeUnit.SECONDS)
            .dns(dohDns)
            .addInterceptor { chain ->
                val req = chain.request()
                val h = req.url.host.trim().lowercase().removeSurrounding("[", "]")
                if (h.isEmpty() || h == "localhost" || h.endsWith(".localhost") || h.startsWith("127.") || h == "0.0.0.0" || h == "::1" || h.startsWith("169.254.")) {
                    throw java.io.IOException("Blocked redirect to local host: $h")
                }
                chain.proceed(req)
            }
        if (useTunnel) {
            b.proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", CoreBridge.getActiveSocks5Port())))
        }
        return b.build()
    }

    private fun toJsDelivrMirror(rawGithubUrl: String): String? {
        if (!rawGithubUrl.startsWith("https://raw.githubusercontent.com/", ignoreCase = true)) return null
        val rest = rawGithubUrl.removePrefix("https://raw.githubusercontent.com/").removePrefix("HTTPS://raw.githubusercontent.com/")
        val cleaned = rest.replace("/refs/heads/", "/")
        val parts = cleaned.split("/")
        if (parts.size < 4) return null
        val user = parts[0]
        val repo = parts[1]
        val branch = parts[2]
        val filePath = parts.drop(3).joinToString("/")
        return "https://cdn.jsdelivr.net/gh/$user/$repo@$branch/$filePath"
    }

    private fun fetchTextWithCdnFallback(client: OkHttpClient, urlStr: String, enableCdnMirrors: Boolean): String? {
        val primary = fetchTextBounded(client, urlStr)
        if (!primary.isNullOrBlank()) return primary
        if (enableCdnMirrors && !cancelFlag.get()) {
            val mirror = toJsDelivrMirror(urlStr)
            if (!mirror.isNullOrBlank()) {
                return fetchTextBounded(client, mirror)
            }
        }
        return null
    }

    private fun fetchTextBounded(client: OkHttpClient, urlStr: String, accept: String = "*/*"): String? {
        if (cancelFlag.get()) return null
        val u = try { URL(urlStr) } catch (_: Throwable) { return null }
        if (!u.protocol.equals("https", true) && !u.protocol.equals("http", true)) return null
        if (isLocalOrBlockedHost(u.host)) return null
        return try {
            val req = Request.Builder()
                .url(urlStr)
                .header("User-Agent", "KeepConnect-Finder/3.0")
                .header("Accept", accept)
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val body = resp.body ?: return null
                val bytes = body.byteStream().use { inp ->
                    val buf = ByteArray(8192)
                    val bos = java.io.ByteArrayOutputStream()
                    var total = 0
                    while (total < MAX_FEED_BYTES && !cancelFlag.get()) {
                        val r = inp.read(buf, 0, minOf(buf.size, MAX_FEED_BYTES - total))
                        if (r <= 0) break
                        bos.write(buf, 0, r)
                        total += r
                    }
                    bos.toByteArray()
                }
                String(bytes, Charsets.UTF_8)
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun normalizeProtocolKey(rawProto: String): String {
        return when (rawProto.trim().lowercase()) {
            "vless" -> "vless"
            "vmess" -> "vmess"
            "trojan" -> "trojan"
            "hysteria2", "hy2", "hysteria" -> "hysteria2"
            "tuic", "tuicv5" -> "tuic"
            "shadowsocks", "ss" -> "shadowsocks"
            "openvpn", "ovpn" -> "openvpn"
            "amneziawg", "awg" -> "amneziawg"
            "wireguard", "wg" -> "wireguard"
            "stormdns", "storm", "sdns", "cottendns", "whitedns", "soar" -> "stormdns"
            "slipnet", "slipnet-enc", "vaydns" -> "slipnet"
            "masterdns", "masterdnsvpn", "mdns" -> "masterdns"
            "dnstt", "dnst", "slowdns", "noizdns", "dns" -> "dnstt"
            "slipstream" -> "slipstream"
            "aether", "gool", "warp", "masque", "masque-h2", "masque-http2", "warp-masque", "warp-psiphon", "psiphon", "cfon", "oblivion" -> "aether"
            else -> rawProto.trim().lowercase()
        }
    }

    // === Feature 1: VPNGate Live OpenVPN CSV Feed ===
    private fun fetchVpnGateOpenVpnServers(client: OkHttpClient, queryTrim: String): List<Triple<ParsedConfig, String, Pair<String, Double>>> {
        val out = mutableListOf<Triple<ParsedConfig, String, Pair<String, Double>>>()
        val csv = fetchTextBounded(client, "https://www.vpngate.net/api/iphone/") ?: return out
        val qLow = queryTrim.lowercase()
        for (line in csv.lines()) {
            if (cancelFlag.get()) break
            if (line.isBlank() || line.startsWith("*") || line.startsWith("#")) continue
            val cols = line.split(",")
            if (cols.size < 15) continue
            val hostName = cols[0].trim()
            val ip = cols[1].trim()
            val speedBps = cols[4].trim().toDoubleOrNull() ?: 0.0
            val countryLong = cols[5].trim()
            val countryShort = cols[6].trim().uppercase()
            val ovpnB64 = cols[14].trim()
            if (ip.isBlank() || ovpnB64.isBlank()) continue
            if (qLow.isNotEmpty() && !qLow.startsWith("http") && !qLow.startsWith("@") &&
                !qLow.contains("openvpn") && !qLow.contains("ovpn")
            ) {
                val hay = "$hostName $ip $countryLong $countryShort".lowercase()
                if (!hay.contains(qLow)) continue
            }
            try {
                val ovpnText = String(Base64.decode(ovpnB64, Base64.DEFAULT), Charsets.UTF_8)
                val prof = OpenVpnEngine.parseOvpnText(ovpnText) ?: continue
                val mbps = (speedBps / 1_000_000.0)
                val label = "VPNGate-$countryShort-$hostName"
                val parsed = ParsedConfig(
                    protocol = "openvpn",
                    name = label,
                    server = prof.host,
                    port = prof.port,
                    uuid = "vpn",
                    networkType = prof.proto,
                    security = if (prof.tlsMode == "none") "tls" else prof.tlsMode,
                    ovpnRawProfile = prof.rawOvpn,
                    ovpnUsername = "vpn",
                    ovpnPassword = "vpn",
                    ovpnProto = prof.proto,
                    ovpnCipher = prof.cipher,
                    ovpnTlsMode = prof.tlsMode,
                    ovpnKeyDirection = prof.keyDirection
                )
                val uri = OpenVpnEngine.encodeProfileToUri(parsed)
                out.add(Triple(parsed, uri, "VPNGate" to mbps))
                if (out.size >= 24) break
            } catch (_: Throwable) {}
        }
        return out
    }

    // === Feature 5: GitHub Public Gists Crawler ===
    private fun discoverPublicGistUrls(client: OkHttpClient): List<Pair<String, String>> {
        val out = mutableListOf<Pair<String, String>>()
        val body = fetchTextBounded(client, "https://api.github.com/gists/public?per_page=30", "application/vnd.github+json") ?: return out
        try {
            val arr = JSONArray(body)
            for (i in 0 until arr.length()) {
                val g = arr.optJSONObject(i) ?: continue
                val desc = g.optString("description", "").lowercase()
                val files = g.optJSONObject("files") ?: continue
                val keys = files.keys()
                while (keys.hasNext()) {
                    val fName = keys.next()
                    val fLow = fName.lowercase()
                    val fObj = files.optJSONObject(fName) ?: continue
                    val rawUrl = fObj.optString("raw_url", "")
                    val size = fObj.optLong("size", 0L)
                    if (rawUrl.isNotBlank() && size in 40L..600_000L &&
                        (desc.contains("v2ray") || desc.contains("vless") || desc.contains("vpn") || desc.contains("warp") || desc.contains("awg") ||
                         fLow.contains("vless") || fLow.contains("v2ray") || fLow.contains("sub") || fLow.endsWith(".ovpn") || fLow.endsWith(".conf"))
                    ) {
                        out.add(rawUrl to "Gist:$fName")
                    }
                }
            }
        } catch (_: Throwable) {}
        return out.take(6)
    }

    private fun discoverDynamicGithubUrls(client: OkHttpClient, opts: FreeConfigSearchOptions): List<Pair<String, String>> {
        val discovered = mutableListOf<Pair<String, String>>()
        val queries = mutableListOf<String>()
        val userQ = opts.searchQuery.trim()
        val selectedProtos = opts.selectedProtocols

        if (userQ.isNotEmpty() && !userQ.startsWith("http", true) && !userQ.startsWith("@")) {
            val protoHint = if (selectedProtos.isNotEmpty()) {
                FinderProtocol.values().filter { selectedProtos.contains(it.key) }.take(2).joinToString(" ") { it.searchTerm }
            } else "vpn config"
            queries.add("$userQ $protoHint")
        }

        if (selectedProtos.isEmpty()) {
            queries.add("v2ray free config subscription")
            queries.add("hysteria2 vless reality free")
            queries.add("wireguard amneziawg openvpn free config")
        } else {
            val specialNeeds = selectedProtos.filter {
                it in listOf("openvpn", "amneziawg", "wireguard", "stormdns", "slipnet", "masterdns", "dnstt", "slipstream", "hysteria2", "tuic", "aether")
            }
            if (specialNeeds.isNotEmpty()) {
                specialNeeds.take(4).forEach { pk ->
                    val term = FinderProtocol.values().firstOrNull { it.key == pk }?.searchTerm ?: pk
                    queries.add("$term free config")
                }
            } else {
                val pTerm = FinderProtocol.values().filter { selectedProtos.contains(it.key) }.take(2).joinToString(" ") { it.searchTerm }
                queries.add("$pTerm free subscription")
                queries.add("$pTerm reality configs")
            }
        }

        for (q in queries.distinct().take(4)) {
            if (cancelFlag.get()) break
            val apiUrl = "https://api.github.com/search/repositories?q=${URLEncoder.encode(q, "UTF-8")}&sort=updated&order=desc&per_page=8"
            val body = fetchTextBounded(client, apiUrl, "application/vnd.github+json") ?: continue
            try {
                val items = JSONObject(body).optJSONArray("items") ?: continue
                for (i in 0 until items.length().coerceAtMost(8)) {
                    if (cancelFlag.get()) break
                    val repo = items.optJSONObject(i) ?: continue
                    val fullName = repo.optString("full_name", "").trim()
                    val branch = repo.optString("default_branch", "main").ifBlank { "main" }
                    if (fullName.isEmpty()) continue

                    val treeUrl = "https://api.github.com/repos/$fullName/git/trees/$branch?recursive=1"
                    val treeBody = fetchTextBounded(client, treeUrl, "application/vnd.github+json")
                    if (!treeBody.isNullOrBlank()) {
                        val treeArr = JSONObject(treeBody).optJSONArray("tree")
                        if (treeArr != null) {
                            var picked = 0
                            for (t in 0 until treeArr.length()) {
                                val node = treeArr.optJSONObject(t) ?: continue
                                if (node.optString("type") != "blob") continue
                                val sz = node.optLong("size", 0L)
                                if (sz <= 40L || sz > 1_200_000L) continue
                                val path = node.optString("path", "")
                                val low = path.lowercase()
                                val looksUseful = low.endsWith(".txt") || low.endsWith(".ovpn") || low.endsWith(".conf") ||
                                    low.endsWith(".sub") || low.contains("sub") || low.contains("config") ||
                                    low.contains("vless") || low.contains("vmess") || low.contains("hy2") ||
                                    low.contains("hysteria") || low.contains("tuic") || low.contains("reality") ||
                                    low.contains("wireguard") || low.contains("warp") || low.contains("awg") ||
                                    low.contains("storm") || low.contains("slip") || low.contains("soar") ||
                                    low.contains("dnstt") || low.contains("masterdns") || low == "readme.md"
                                if (looksUseful) {
                                    discovered.add("https://raw.githubusercontent.com/$fullName/$branch/$path" to "GH:$fullName")
                                    picked++
                                    if (picked >= 4) break
                                }
                            }
                        }
                    } else {
                        discovered.add("https://raw.githubusercontent.com/$fullName/$branch/README.md" to "GH:$fullName")
                    }
                }
            } catch (_: Throwable) {}
        }
        return discovered.distinctBy { it.first }
    }

    private fun extractCandidateConfigsFromText(rawText: String, sourceLabel: String): List<Pair<String, String>> {
        val results = mutableListOf<Pair<String, String>>()
        var text = rawText.trim()
        if (text.isEmpty()) return results

        if (text.contains("<div", true) && text.contains("tgme_widget_message")) {
            text = text.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("<br/>", "\n").replace("<br>", "\n")
        }

        if (!text.contains("://") && !text.contains("[Interface]") && !OpenVpnEngine.isOpenVpnProfile(text)) {
            ConfigParser.decodeBase64Safe(text)?.let { decoded ->
                if (decoded.contains("://") || decoded.contains("[Interface]") || OpenVpnEngine.isOpenVpnProfile(decoded)) {
                    text = decoded
                }
            }
        }

        if (OpenVpnEngine.isOpenVpnProfile(text) || ConfigParser.isWireGuardIniConfig(text)) {
            results.add(text to sourceLabel)
        }

        for (m in SCHEME_EXTRACT_REGEX.findAll(text)) {
            val uri = m.value.trim().trimEnd('.', ',', ';', ')')
            if (uri.length > 10) results.add(uri to sourceLabel)
        }

        if (results.isEmpty()) {
            for (line in text.lines()) {
                val clean = line.trim()
                if (clean.length in 24..4096 && !clean.contains(" ")) {
                    val dec = ConfigParser.decodeBase64Safe(clean)
                    if (!dec.isNullOrBlank() && dec.contains("://")) {
                        for (m in SCHEME_EXTRACT_REGEX.findAll(dec)) {
                            results.add(m.value.trim() to sourceLabel)
                        }
                    }
                }
            }
        }
        return results
    }

    // === Feature 2 Helper: Fast Clean Cloudflare IP Cache ===
    private fun getOrScanFastCleanIp(): String {
        val now = System.currentTimeMillis()
        if (cachedCleanIp.isNotBlank() && (now - cachedCleanIpMs) < 300_000L) {
            return cachedCleanIp
        }
        val res = CleanIpScannerEngine.scanCleanIps(
            CleanIpScanConfig(providers = setOf("cloudflare"), port = 443, pingRounds = 1, maxCandidates = 36, httpingEnabled = true)
        )
        val bestIp = res.fastestNode?.ip.orEmpty()
        if (bestIp.isNotBlank()) {
            cachedCleanIp = bestIp
            cachedCleanIpMs = now
        }
        return bestIp
    }

    // === Feature 3 Helper: Fast Working Local DNS Resolvers Cache ===
    private fun getOrScanFastDnsResolvers(): String {
        val now = System.currentTimeMillis()
        if (cachedDnsResolvers.isNotBlank() && (now - cachedDnsResolversMs) < 300_000L) {
            return cachedDnsResolvers
        }
        val res = DnsTunnelLocalProxy.scanDeepDnsTunnelResolvers(
            config = ParsedConfig(protocol = "stormdns", server = "cloudflare.com", serviceName = "ns"),
            scanScope = "Fast",
            maxCandidates = 40
        )
        if (res.nodes.isNotEmpty()) {
            cachedDnsResolvers = res.formattedResolvers
            cachedDnsResolversMs = now
            return cachedDnsResolvers
        }
        return ""
    }

    // === Feature 4 Helper: Isolated SOCKS5 Real Throughput & Exit-Country Check (when VPN is idle) ===
    private fun measureRealSpeedAndExitCountry(context: Context, rawConfig: String): Pair<Double, String> {
        if (TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive) return 0.0 to ""
        var ctrl: libv2ray.CoreController? = null
        return try {
            CoreBridge.initAssets(context)
            val baseJson = ConfigGenerator.generate(rawConfig)
            if (baseJson.isBlank()) return 0.0 to ""
            val root = JSONObject(baseJson)
            root.put("log", JSONObject().put("loglevel", "none"))
            root.put("inbounds", JSONArray().put(JSONObject().apply {
                put("tag", "socks")
                put("listen", "127.0.0.1")
                put("port", PROBE_SOCKS_PORT)
                put("protocol", "socks")
                put("settings", JSONObject().apply { put("auth", "noauth"); put("udp", true) })
            }))
            ctrl = Libv2ray.newCoreController(object : CoreCallbackHandler {
                override fun onEmitStatus(p0: Long, p1: String?): Long = 0
                override fun startup(): Long = 0
                override fun shutdown(): Long = 0
            }) ?: return 0.0 to ""
            ctrl.startLoop(root.toString(), 0)
            Thread.sleep(260)

            val prx = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", PROBE_SOCKS_PORT))
            var mbps = 0.0
            var exitCc = ""
            var conn: HttpURLConnection? = null
            try {
                conn = (URL("https://speed.cloudflare.com/__down?bytes=262144").openConnection(prx) as HttpURLConnection).apply {
                    connectTimeout = 2800; readTimeout = 3500
                    setRequestProperty("User-Agent", "KeepConnect/3.0")
                }
                val t0 = System.nanoTime()
                if (conn.responseCode in 200..299) {
                    val buf = ByteArray(16384)
                    var total = 0L
                    conn.inputStream.use { inp ->
                        while (!cancelFlag.get()) {
                            val r = inp.read(buf)
                            if (r <= 0) break
                            total += r
                            if (System.nanoTime() - t0 > 2_600_000_000L) break
                        }
                    }
                    val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(30L)
                    if (total > 8192L) mbps = (total * 8.0) / (ms * 1000.0)
                }
            } catch (_: Throwable) {
            } finally {
                try { conn?.disconnect() } catch (_: Throwable) {}
            }

            if (mbps > 0.05) {
                var geoConn: HttpURLConnection? = null
                try {
                    geoConn = (URL("https://ipwho.is/?fields=success,country_code").openConnection(prx) as HttpURLConnection).apply {
                        connectTimeout = 2200; readTimeout = 2200
                    }
                    if (geoConn.responseCode in 200..299) {
                        val j = JSONObject(geoConn.inputStream.bufferedReader().use { it.readText() })
                        if (j.optBoolean("success", false)) {
                            exitCc = j.optString("country_code", "").trim().uppercase()
                        }
                    }
                } catch (_: Throwable) {
                } finally {
                    try { geoConn?.disconnect() } catch (_: Throwable) {}
                }
            }
            mbps to exitCc
        } catch (_: Throwable) {
            0.0 to ""
        } finally {
            try { ctrl?.stopLoop() } catch (_: Throwable) {}
        }
    }

    private fun computeQualityScore(parsed: ParsedConfig, pingMs: Int, speedMbps: Double): Int {
        var score = when {
            parsed.security.equals("reality", true) || parsed.flow.contains("vision", true) -> 35
            parsed.protocol.lowercase() in listOf("hysteria2", "hy2", "tuic", "amneziawg", "awg", "openvpn") -> 32
            parsed.security.equals("tls", true) || parsed.protocol.lowercase() in listOf("wireguard", "stormdns", "masterdns") -> 25
            else -> 14
        }
        score += when {
            pingMs in 1..120 -> 35
            pingMs in 121..250 -> 28
            pingMs in 251..500 -> 20
            pingMs in 501..1200 -> 12
            pingMs > 1200 -> 6
            else -> 0
        }
        score += when {
            speedMbps >= 10.0 -> 25
            speedMbps >= 3.0 -> 18
            speedMbps >= 0.4 -> 12
            else -> 5
        }
        if (!parsed.allowInsecure) score += 5
        return score.coerceIn(0, 100)
    }

    suspend fun searchAndVerifyFreeConfigs(
        context: Context,
        options: FreeConfigSearchOptions,
        onStatus: (phaseText: String, discoveredTotal: Int, testedCount: Int, validItems: List<DiscoveredConfigItem>) -> Unit
    ): List<DiscoveredConfigItem> = withContext(Dispatchers.IO) {
        cancelFlag.set(false)
        val isFa = AppTheme.isFa
        val client = buildHttpClient(8L)
        val feedQueue = mutableListOf<Pair<String, String>>()
        val qTrim = options.searchQuery.trim()
        val selProtos = options.selectedProtocols

        // 1. User Custom Saved Sources + Direct URL / @Telegram Channel
        loadCustomSources(context).forEach { src ->
            if (src.startsWith("@")) {
                val ch = src.removePrefix("@").trim()
                feedQueue.add("https://t.me/s/$ch" to "TG:@$ch")
            } else if (src.startsWith("http", true)) {
                feedQueue.add(src to "SavedFeed")
            }
        }
        if (qTrim.startsWith("https://", true) || qTrim.startsWith("http://", true)) {
            feedQueue.add(qTrim to "Custom URL")
        } else if (qTrim.startsWith("@") && qTrim.length > 2) {
            val ch = qTrim.removePrefix("@").trim()
            feedQueue.add("https://t.me/s/$ch" to "TG:@$ch")
        }

        // 2. Curated open-internet feeds (prioritize protocol-specific feeds + diverse mix!)
        val matchedCurated = CURATED_PUBLIC_FEEDS
            .filter { (_, tags) -> selProtos.isEmpty() || tags.any { selProtos.contains(it) } }
            .sortedBy { (_, tags) -> if (selProtos.isNotEmpty() && tags.size == 1) 0 else 1 }
        val curatedBatch = if (matchedCurated.size > 26) {
            matchedCurated.take(14) + matchedCurated.drop(14).shuffled().take(14)
        } else matchedCurated
        for ((feedUrl, _) in curatedBatch) {
            val repoTag = feedUrl.substringAfter("githubusercontent.com/").substringBefore("/")
            feedQueue.add(feedUrl to "Feed:$repoTag")
        }

        // 2B. Live Public Telegram Channels Crawler (t.me/s/...)
        if (options.enableTelegramChannels && !cancelFlag.get()) {
            val matchedTg = CURATED_TELEGRAM_CHANNELS
                .filter { (_, tags) -> selProtos.isEmpty() || tags.any { selProtos.contains(it) } }
                .shuffled()
                .take(6)
            for ((ch, _) in matchedTg) {
                feedQueue.add("https://t.me/s/$ch" to "TG:@$ch")
            }
        }

        // 3. Live GitHub Repos + Public Gists
        if (options.enableGithubLiveSearch && !cancelFlag.get()) {
            withContext(Dispatchers.Main) {
                onStatus(
                    if (isFa) "\u062f\u0631 \u062d\u0627\u0644 \u062e\u0632\u0634 \u0639\u0645\u06cc\u0642 GitHub\u060c Telegram\u060c Gists \u0648 VPNGate..." else "Deep-crawling GitHub, Telegram, Gists & VPNGate...",
                    0, 0, emptyList()
                )
            }
            feedQueue.addAll(discoverDynamicGithubUrls(client, options))
            if (options.enableGistsSearch && !cancelFlag.get()) {
                feedQueue.addAll(discoverPublicGistUrls(client))
            }
        }

        val uniqueFeeds = feedQueue.distinctBy { it.first }.take(44)
        val rawCandidates = ConcurrentLinkedQueue<Pair<String, String>>()
        val vpnGateList = ConcurrentLinkedQueue<Triple<ParsedConfig, String, Pair<String, Double>>>()

        // Parallel fetch: 40+ Feeds + Telegram + VPNGate API with jsDelivr CDN fallback
        val includeVpnGate = options.enableVpnGate && (selProtos.isEmpty() || selProtos.contains("openvpn"))
        val feedLatch = CountDownLatch(uniqueFeeds.size + if (includeVpnGate) 1 else 0)
        val feedPool = Executors.newFixedThreadPool(12)

        if (includeVpnGate) {
            feedPool.execute {
                try {
                    fetchVpnGateOpenVpnServers(client, qTrim).forEach { vpnGateList.add(it) }
                } finally {
                    feedLatch.countDown()
                }
            }
        }

        for ((fUrl, fSrc) in uniqueFeeds) {
            feedPool.execute {
                try {
                    if (cancelFlag.get()) return@execute
                    val txt = fetchTextWithCdnFallback(client, fUrl, options.enableCdnMirrors)
                    if (!txt.isNullOrBlank()) {
                        extractCandidateConfigsFromText(txt, fSrc).forEach { rawCandidates.add(it) }
                    }
                } finally {
                    feedLatch.countDown()
                }
            }
        }
        try { feedLatch.await(16_000L, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        try { feedPool.shutdownNow() } catch (_: Throwable) {}
        if (cancelFlag.get()) return@withContext emptyList()

        val keywords = if (qTrim.isNotEmpty() && !qTrim.startsWith("http", true) && !qTrim.startsWith("@")) {
            qTrim.lowercase().split(Regex("\\s+")).filter { it.isNotBlank() }
        } else emptyList()

        // Deduplicate & store (parsed, raw, srcLabel, hintMbps)
        val dedupMap = LinkedHashMap<String, Pair<Pair<ParsedConfig, String>, Pair<String, Double>>>()
        for ((parsedVg, uriVg, metaVg) in vpnGateList) {
            val dk = "openvpn|${parsedVg.server.lowercase()}|${parsedVg.port}|vpn"
            if (!dedupMap.containsKey(dk)) dedupMap[dk] = (parsedVg to uriVg) to metaVg
        }

        for ((rawCfg, srcLabel) in rawCandidates) {
            val norm = AmneziaConfigDecoder.normalizeInput(rawCfg)
            val parsed = ConfigParser.parse(norm) ?: continue
            if (parsed.server.isBlank()) continue
            val normProto = normalizeProtocolKey(parsed.protocol)
            if (selProtos.isNotEmpty() && !selProtos.contains(normProto)) continue

            if (keywords.isNotEmpty()) {
                val haystack = "${parsed.name} ${parsed.server} ${parsed.protocol} $normProto ${parsed.networkType} ${parsed.security} $srcLabel".lowercase()
                val protoWords = FinderProtocol.values().map { it.key }.toSet()
                val nonProtoKeywords = keywords.filter { kw -> !protoWords.contains(kw) && kw != "ovpn" && kw != "soar" && kw != "awg" }
                if (nonProtoKeywords.isNotEmpty() && !nonProtoKeywords.all { haystack.contains(it) }) {
                    continue
                }
            }

            val dedupKey = "$normProto|${parsed.server.lowercase()}|${parsed.port}|${parsed.uuid.take(16)}"
            if (!dedupMap.containsKey(dedupKey)) {
                dedupMap[dedupKey] = (parsed to norm) to (srcLabel to 0.0)
            }
        }

        val totalDiscovered = dedupMap.size
        val targetSlice = dedupMap.values.take(options.maxTestCount.coerceIn(20, 240))
        if (targetSlice.isEmpty()) {
            withContext(Dispatchers.Main) {
                onStatus(
                    if (isFa) "\u06a9\u0627\u0646\u0641\u06cc\u06af\u06cc \u0628\u0627 \u0627\u06cc\u0646 \u0641\u06cc\u0644\u062a\u0631 \u06cc\u0627\u0641\u062a \u0646\u0634\u062f" else "No matching configs found",
                    0, 0, emptyList()
                )
            }
            return@withContext emptyList()
        }

        // Pre-scan local Clean IP (if any CDN candidates) & local DNS resolvers (if any DNS tunnel candidates)
        val hasCdnCandidates = options.autoCleanIpPatch && targetSlice.any { (pair, _) ->
            val p = pair.first
            p.protocol.lowercase() in listOf("vless", "vmess", "trojan") &&
                p.networkType.lowercase() in listOf("ws", "xhttp", "httpupgrade", "grpc", "splithttp") &&
                p.security.equals("tls", true)
        }
        val hasDnsCandidates = options.autoDnsResolverPatch && targetSlice.any { (pair, _) ->
            DnsTunnelLocalProxy.isDnsTunnelProtocol(pair.first.protocol)
        }

        var localCleanIp = ""
        if (hasCdnCandidates && !cancelFlag.get()) {
            withContext(Dispatchers.Main) {
                onStatus(if (isFa) "\u062f\u0631 \u062d\u0627\u0644 \u0627\u0633\u06a9\u0646 Clean IP \u0628\u0631\u0627\u06cc \u062a\u0631\u0645\u06cc\u0645 \u06a9\u0627\u0646\u0641\u06cc\u06af\u200c\u0647\u0627\u06cc CDN..." else "Scanning local Clean IP to patch CDN configs...", totalDiscovered, 0, emptyList())
            }
            localCleanIp = getOrScanFastCleanIp()
        }

        var localWorkingDns = ""
        if (hasDnsCandidates && !cancelFlag.get()) {
            withContext(Dispatchers.Main) {
                onStatus(if (isFa) "\u062f\u0631 \u062d\u0627\u0644 \u0627\u0633\u06a9\u0646 DNS \u0633\u0627\u0644\u0645 \u0628\u0631\u0627\u06cc \u062a\u0627\u0646\u0644\u200c\u0647\u0627\u06cc DNS..." else "Scanning healthy ISP DNS resolvers for DNS Tunnels...", totalDiscovered, 0, emptyList())
            }
            localWorkingDns = getOrScanFastDnsResolvers()
        }

        // Parallel Patching + GeoIP + Live Connectivity Verification
        val testedCounter = AtomicInteger(0)
        val verifiedQueue = ConcurrentLinkedQueue<DiscoveredConfigItem>()
        val testLatch = CountDownLatch(targetSlice.size)
        val testPool = Executors.newFixedThreadPool(8)

        for ((pair, meta) in targetSlice) {
            testPool.execute {
                try {
                    if (cancelFlag.get()) return@execute
                    var parsed = pair.first
                    var rawNorm = pair.second
                    val srcLabel = meta.first
                    val hintMbps = meta.second
                    val normProto = normalizeProtocolKey(parsed.protocol)
                    var cfPatched = false
                    var dnsPatched = false

                    // Feature 2: Auto Clean-IP Patch ONLY for verified Cloudflare CDN configs (never break direct VPS)
                    val isLikelyCloudflare = GeoIpHelper.isCloudflareAnycastIp(parsed.server) ||
                        parsed.host.endsWith(".workers.dev", true) ||
                        parsed.host.endsWith(".pages.dev", true) ||
                        parsed.host.endsWith(".trycloudflare.com", true) ||
                        parsed.sni.endsWith(".workers.dev", true) ||
                        parsed.sni.endsWith(".pages.dev", true) ||
                        (parsed.server.isNotBlank() && DnsCleanResolver.resolveDohIp(parsed.server)?.let { ip -> GeoIpHelper.isCloudflareAnycastIp(ip) } == true)
                    if (localCleanIp.isNotBlank() &&
                        isLikelyCloudflare &&
                        parsed.protocol.lowercase() in listOf("vless", "vmess", "trojan") &&
                        parsed.networkType.lowercase() in listOf("ws", "xhttp", "httpupgrade", "grpc", "splithttp") &&
                        parsed.security.equals("tls", true) &&
                        !parsed.server.equals(localCleanIp, true)
                    ) {
                        val patchedSni = parsed.sni.ifBlank { parsed.host.ifBlank { parsed.server } }
                        val patchedHost = parsed.host.ifBlank { parsed.server }
                        val patchedCfg = parsed.copy(server = localCleanIp, sni = patchedSni, host = patchedHost)
                        val rebuilt = patchedCfg.toRawConfig()
                        if (rebuilt.isNotBlank()) {
                            parsed = patchedCfg
                            rawNorm = rebuilt
                            cfPatched = true
                        }
                    }

                    // Feature 3: Auto Local DNS Resolver Injection for DNS Tunnels
                    if (localWorkingDns.isNotBlank() && DnsTunnelLocalProxy.isDnsTunnelProtocol(parsed.protocol)) {
                        val patchedCfg = parsed.copy(host = localWorkingDns)
                        val rebuilt = patchedCfg.toRawConfig()
                        if (rebuilt.isNotBlank()) {
                            parsed = patchedCfg
                            rawNorm = rebuilt
                            dnsPatched = true
                        }
                    }

                    val flag = GeoIpHelper.detectFlagFast(parsed.server, parsed.name, rawNorm).let { fast ->
                        if (fast != GeoIpHelper.GLOBE_EMOJI) fast
                        else {
                            val targetIp = if (parsed.server.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) || parsed.server.contains(":")) {
                                parsed.server
                            } else {
                                DnsCleanResolver.resolveDohIp(parsed.server) ?: DnsCleanResolver.resolveSystemIp(parsed.server) ?: ""
                            }
                            val iso = if (targetIp.isNotBlank()) GeoIpHelper.queryGeoIpCodeSync(targetIp) else null
                            if (!iso.isNullOrBlank()) GeoIpHelper.countryCodeToEmoji(iso) else GeoIpHelper.GLOBE_EMOJI
                        }
                    }
                    val cc = GeoIpHelper.emojiToCountryCode(flag) ?: "UN"
                    val desiredCc = options.targetCountryCode.trim().uppercase()
                    if (desiredCc.isNotBlank() && desiredCc != "ALL" && !cc.equals(desiredCc, ignoreCase = true)) {
                        return@execute
                    }

                    val timeoutBound = options.maxPingMs.coerceIn(1200, 4000)
                    val rtt = if (options.onlyVerifiedConnected) {
                        val pLow = parsed.protocol.lowercase()
                        when {
                            pLow == "openvpn" || pLow == "ovpn" -> OpenVpnEngine.measureOpenVpnPing(parsed, timeoutBound).toInt()
                            DnsTunnelLocalProxy.isDnsTunnelProtocol(pLow) -> DnsTunnelLocalProxy.measureDnsTunnelPing(parsed, timeoutBound).toInt()
                            pLow in listOf("amneziawg", "awg", "wireguard", "wg") -> AwgLocalProxy.measureUdpAwgPing(parsed, timeoutBound).toInt()
                            else -> CoreBridge.measurePing(rawNorm, "https://www.gstatic.com/generate_204", timeoutBound).toInt()
                        }
                    } else {
                        PingHelper.measureTcpHandshake(parsed.server, parsed.port, 1500)
                    }

                    if (options.onlyVerifiedConnected && (rtt <= 0 || rtt > options.maxPingMs)) {
                        return@execute
                    }

                    val secTag = buildString {
                        if (parsed.security.isNotBlank() && parsed.security != "none") append(parsed.security.uppercase())
                        if (parsed.networkType.isNotBlank() && parsed.networkType != "tcp") {
                            if (isNotEmpty()) append("•")
                            append(parsed.networkType.uppercase())
                        }
                    }.ifBlank { parsed.protocol.uppercase() }

                    val score = computeQualityScore(parsed, rtt, hintMbps)

                    verifiedQueue.add(
                        DiscoveredConfigItem(
                            id = "free_${System.currentTimeMillis()}_${rawNorm.hashCode()}",
                            name = parsed.name.ifBlank { "${parsed.protocol.uppercase()}-${parsed.server}" },
                            address = parsed.server,
                            port = parsed.port,
                            protocol = parsed.protocol.uppercase(),
                            normalizedCategory = normProto,
                            securityTag = secTag,
                            countryCode = cc,
                            countryFlag = flag,
                            pingMs = rtt,
                            speedMbps = hintMbps,
                            qualityScore = score,
                            isCleanIpPatched = cfPatched,
                            isDnsPatched = dnsPatched,
                            sourceLabel = srcLabel,
                            rawConfig = rawNorm
                        )
                    )
                } finally {
                    val d = testedCounter.incrementAndGet()
                    if (d % 4 == 0 || d == targetSlice.size) {
                        val snapshot = sortDiscovered(verifiedQueue.toList())
                        val stText = if (isFa) {
                            "\u062a\u0633\u062a $d/${targetSlice.size} • \u0645\u062a\u0635\u0644 \u0648 \u0633\u0627\u0644\u0645: ${snapshot.size}"
                        } else {
                            "Tested $d/${targetSlice.size} • Connected & Ready: ${snapshot.size}"
                        }
                        android.os.Handler(android.os.Looper.getMainLooper()).post {
                            onStatus(stText, totalDiscovered, d, snapshot)
                        }
                    }
                    testLatch.countDown()
                }
            }
        }

        try { testLatch.await(32_000L, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        try { testPool.shutdownNow() } catch (_: Throwable) {}

        var finalList = sortDiscovered(verifiedQueue.toList())

        // Feature 4: Real 256KB Throughput + Real Exit IP Verification on top 5 Xray configs
        if (options.verifyRealSpeedAndExit &&
            !cancelFlag.get() &&
            !TunnelVpnService.isVpnActive &&
            !TunnelVpnService.isProxyOnlyActive &&
            finalList.isNotEmpty()
        ) {
            val topProbes = finalList.filter {
                it.normalizedCategory in listOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2")
            }.take(5)
            if (topProbes.isNotEmpty()) {
                withContext(Dispatchers.Main) {
                    onStatus(
                        if (isFa) "\u062a\u0633\u062a \u0633\u0631\u0639\u062a \u0648\u0627\u0642\u0639\u06cc \u0648 Exit IP \u0631\u0648\u06cc \u06f5 \u0633\u0631\u0648\u0631 \u0628\u0631\u062a\u0631..." else "Verifying real Mbps & Exit IP on top 5 nodes...",
                        totalDiscovered, targetSlice.size, finalList
                    )
                }
                val probedMap = HashMap<String, Pair<Double, String>>()
                for (item in topProbes) {
                    if (cancelFlag.get()) break
                    val (mbps, exitCc) = measureRealSpeedAndExitCountry(context, item.rawConfig)
                    if (mbps > 0.0 || exitCc.isNotBlank()) {
                        probedMap[item.id] = mbps to exitCc
                    }
                }
                if (probedMap.isNotEmpty()) {
                    finalList = finalList.map { item ->
                        val res = probedMap[item.id]
                        if (res == null) item
                        else {
                            val newCc = res.second.takeIf { it.length == 2 } ?: item.countryCode
                            val newFlag = if (res.second.length == 2) GeoIpHelper.countryCodeToEmoji(res.second) else item.countryFlag
                            val parsed = ConfigParser.parse(item.rawConfig)
                            val newScore = if (parsed != null) computeQualityScore(parsed, item.pingMs, res.first) else item.qualityScore
                            item.copy(
                                speedMbps = if (res.first > 0.0) res.first else item.speedMbps,
                                countryCode = newCc,
                                countryFlag = newFlag,
                                qualityScore = newScore
                            )
                        }
                    }.let { sortDiscovered(it) }
                }
            }
        }

        // Feature 6: Update Auto-Pilot Pool if enabled
        if (isAutoPilotEnabled(context) && finalList.isNotEmpty()) {
            saveAutoPilotPool(context, finalList)
        }

        AppLogger.log("FREE-CONFIG CORE: Discovered $totalDiscovered, verified ${finalList.size} working config(s)")
        finalList
    }

    // Feature 6: Background harvester called by Auto-Failover when user's own servers are down
    fun refreshAutoPilotPoolSync(context: Context): List<ServerNode> {
        return try {
            val client = buildHttpClient(6L)
            val rawCandidates = mutableListOf<Pair<String, String>>()
            for ((feedUrl, _) in CURATED_PUBLIC_FEEDS.take(3)) {
                val txt = fetchTextBounded(client, feedUrl)
                if (!txt.isNullOrBlank()) rawCandidates.addAll(extractCandidateConfigsFromText(txt, "AutoPilot"))
            }
            val cleanIp = getOrScanFastCleanIp()
            val found = mutableListOf<DiscoveredConfigItem>()
            for ((rawCfg, src) in rawCandidates.take(40)) {
                val parsed = ConfigParser.parse(rawCfg) ?: continue
                var finalCfg = parsed
                var finalRaw = rawCfg
                if (cleanIp.isNotBlank() && parsed.networkType.lowercase() in listOf("ws", "xhttp", "grpc") && parsed.security.equals("tls", true)) {
                    finalCfg = parsed.copy(server = cleanIp, sni = parsed.sni.ifBlank { parsed.server }, host = parsed.host.ifBlank { parsed.server })
                    finalRaw = finalCfg.toRawConfig().ifBlank { rawCfg }
                }
                val rtt = CoreBridge.measurePing(finalRaw, "https://www.gstatic.com/generate_204", 2200).toInt()
                if (rtt > 0) {
                    val flag = GeoIpHelper.detectFlagFast(finalCfg.server, finalCfg.name, finalRaw)
                    found.add(
                        DiscoveredConfigItem(
                            id = "ap_${System.currentTimeMillis()}_${finalRaw.hashCode()}",
                            name = finalCfg.name.ifBlank { "AutoPilot-${finalCfg.server}" },
                            address = finalCfg.server,
                            port = finalCfg.port,
                            protocol = finalCfg.protocol.uppercase(),
                            normalizedCategory = normalizeProtocolKey(finalCfg.protocol),
                            securityTag = finalCfg.security.uppercase(),
                            countryCode = GeoIpHelper.emojiToCountryCode(flag) ?: "UN",
                            countryFlag = flag,
                            pingMs = rtt,
                            qualityScore = computeQualityScore(finalCfg, rtt, 0.0),
                            sourceLabel = src,
                            rawConfig = finalRaw
                        )
                    )
                    if (found.size >= 5) break
                }
            }
            if (found.isNotEmpty()) saveAutoPilotPool(context, found)
            found.map { it.toServerNode() }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun sortDiscovered(list: List<DiscoveredConfigItem>): List<DiscoveredConfigItem> {
        return list.sortedWith(
            compareByDescending<DiscoveredConfigItem> { it.qualityScore }
                .thenBy { if (it.pingMs > 0) it.pingMs else Int.MAX_VALUE }
        )
    }
}