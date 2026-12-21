package com.example.vpnclient.core

import android.content.Context
import android.net.VpnService
import android.util.Base64
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.parser.ParsedConfig
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FilterOutputStream
import java.io.OutputStream
import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URLEncoder
import java.security.SecureRandom
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

enum class AetherKeyIdentity(val id: String, val label: String, val registerFlag: String) {
    ALL("all", "All Keys", "all"),
    MASQUE("masque", "MASQUE", "masque"),
    WIREGUARD("wg", "WireGuard", "wg"),
    WARP_IN_WARP("wiw", "WARP-in-WARP", "gool-classic"),
    MASQUE_IN_MASQUE("mim", "MASQUE-in-MASQUE", "mim"),
    WG_OVER_MASQUE("gool", "WG / MASQUE", "gool")
}

data class AetherIdentityStatus(
    val id: String,
    val label: String,
    val fileName: String,
    val present: Boolean,
    val deviceId: String = "",
    val ipv4: String = "",
    val ipv6: String = ""
)

data class AetherNativeRegisterResult(
    val success: Boolean,
    val summary: String,
    val logTail: String = ""
)

data class AetherNativeScanResult(
    val success: Boolean,
    val outerEndpoint: String = "",
    val innerEndpoint: String = "",
    val switchedSni: String = "",
    val message: String = ""
)

data class AetherWarpKeyRequest(
    val identity: AetherKeyIdentity = AetherKeyIdentity.ALL,
    val apiAddress: String = "Default",
    val apiSni: String = "Default",
    val apiHost: String = "Default",
    val fragmentClientHello: Boolean = true,
    val fragmentSize: String = "2-5",
    val fragmentDelay: String = "5-15",
    val echEnabled: Boolean = false,
    val echDns: String = "",
    val echDomain: String = "cloudflare-ech.com",
    val fingerprint: String = "chrome",
    val useActiveProxyUpstream: Boolean = true
)

data class AetherScanOptions(
    val scanMode: String = "Normal",
    val obscurity: String = "Automatic",
    val ipVersion: String = "IPv4"
)

data class AetherWarpAccount(
    val privateKey: String,
    val innerPrivateKey: String = "",
    val peerPublicKey: String,
    val tunnelAddresses: String,
    val reservedBytes: String,
    val endpointHost: String,
    val endpointPort: Int,
    val isOnlineRegistered: Boolean,
    val statusMessage: String = ""
)

data class AetherScanResult(
    val ip: String,
    val port: Int,
    val rttMs: Long,
    val validated: Boolean,
    val message: String,
    val topEndpoints: List<Pair<String, Long>> = emptyList()
)

object AetherBridge {
    private const val PREFS_AETHER = "aether_core_scanner_prefs"
    private const val KEY_LAST_IP = "last_working_ip"
    private const val KEY_LAST_PORT = "last_working_port"
    private const val KEY_SCAN_MODE = "aether_scan_mode"
    private const val KEY_OBSCURITY = "aether_obscurity"
    private const val KEY_IP_VERSION = "aether_ip_version"
    private const val KEY_SAVED_WARP_KEYS = "aether_saved_warp_keys_json"
    private val IPV4_REGEX = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    val API_ADDRESS_OPTIONS = listOf("Default", "api.devices.cloudflare.com", "api.cloudflareclient.com")
    val API_SNI_OPTIONS = listOf("Default", "api.devices.cloudflare.com", "api.cloudflareclient.com")
    val API_HOST_OPTIONS = listOf("Default", "api.devices.cloudflare.com", "api.cloudflareclient.com")
    val ECH_DOMAIN_OPTIONS = listOf(
        "cloudflare-ech.com",
        "crypto.cloudflare.com",
        "ip.gs",
        "api.cloudflareclient.com",
        "consumer.masque.cloudflare.com"
    )
    val SCAN_MODES = listOf("Fast", "Normal", "Thorough", "Validated", "Ironclad")
    val OBSCURITY_MODES = listOf("Automatic", "Off", "Light", "Firewall", "Normal", "GFW", "Aggressive")
    val IP_VERSIONS = listOf("IPv4", "IPv6", "IPv4/IPv6")
    val FINGERPRINT_PRESETS = listOf("chrome", "chrome-120", "firefox", "semi-python", "go")
    val TOR_RELAY_MODES = listOf("auto", "only", "off")
    val OPENER_MODES = listOf("auto", "stun", "quic-v2", "off")
    val PSIPHON_TACTICS_MODES = listOf("auto", "off", "on")
    val NAT64_PRESETS = listOf("", "off", "NL", "GB", "FI", "US")

    private const val PSIPHON_LIST_SIGNING_KEY =
        "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH" +
            "5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5" +
            "OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42Kcot" +
            "LFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6" +
            "/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7G" +
            "stZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1O" +
            "geF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8" +
            "u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz" +
            "31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xal" +
            "KxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="

    /**
     * Unpacks and cryptographically verifies the signed `assets/psiphon_servers.dat` list
     * into `aether-data/psiphon-servers.txt` for `--psiphon-server-entries` (PattNG parity).
     */
    fun unpackBundledPsiphonServerList(context: Context? = appContext): File? {
        val ctx = context ?: appContext ?: return null
        val workDir = getAetherDataDir(ctx) ?: return null
        val outFile = File(workDir, "psiphon-servers.txt")
        val markFile = File(workDir, "psiphon-servers.stamp")
        return try {
            val packed = ctx.assets.open("psiphon_servers.dat").use { it.readBytes() }
            val stamp = "${packed.size}"
            if (outFile.isFile && outFile.length() > 1000L && markFile.isFile &&
                runCatching { markFile.readText().trim() }.getOrNull() == stamp
            ) {
                return outFile
            }
            val inflated = java.util.zip.InflaterInputStream(java.io.ByteArrayInputStream(packed)).use { it.readBytes() }
            val json = JSONObject(String(inflated, Charsets.UTF_8))
            val data = json.optString("data", "")
            val keyDigest = json.optString("signingPublicKeyDigest", "")
            val signature = json.optString("signature", "")
            if (data.isBlank() || keyDigest.isBlank() || signature.isBlank()) return outFile.takeIf { it.isFile }
            val expectedDigest = java.security.MessageDigest.getInstance("SHA-256")
                .digest(PSIPHON_LIST_SIGNING_KEY.toByteArray(Charsets.US_ASCII))
            if (!Base64.decode(keyDigest, Base64.DEFAULT).contentEquals(expectedDigest)) {
                AppLogger.log("AETHER PSIPHON: Bundled server list key digest mismatch")
                return outFile.takeIf { it.isFile }
            }
            val pubKey = java.security.KeyFactory.getInstance("RSA")
                .generatePublic(java.security.spec.X509EncodedKeySpec(Base64.decode(PSIPHON_LIST_SIGNING_KEY, Base64.DEFAULT)))
            val verifier = java.security.Signature.getInstance("SHA256withRSA")
            verifier.initVerify(pubKey)
            verifier.update(data.toByteArray(Charsets.UTF_8))
            if (!verifier.verify(Base64.decode(signature, Base64.DEFAULT))) {
                AppLogger.log("AETHER PSIPHON: Bundled server list RSA signature invalid")
                return outFile.takeIf { it.isFile }
            }
            val tmp = File(workDir, "psiphon-servers.txt.tmp")
            tmp.writeText(data, Charsets.UTF_8)
            if (!tmp.renameTo(outFile)) {
                tmp.copyTo(outFile, overwrite = true)
                tmp.delete()
            }
            markFile.writeText(stamp)
            AppLogger.log("AETHER PSIPHON: Verified & unpacked bundled server list (${data.lineSequence().count { it.isNotBlank() }} servers)")
            outFile
        } catch (e: Throwable) {
            AppLogger.log("AETHER PSIPHON: Could not unpack bundled list: ${e.message}")
            outFile.takeIf { it.isFile }
        }
    }

    private const val AETHER_EXIT_SOCKS_PORT = 10829
    private const val CHROME_EIGHT_SIGALGS = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:" +
        "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512"
    private const val CHROME_TRUST_ANCHORS = "44947.2.1:44947.2.6:44947.2.13:44947.2.14:44947.2.15:44947.2.18:44947.2.19:" +
        "44947.2.20:52580.200109.1.7:52580.200109.1.8:52580.200109.1.9:52580.200109.1.10:52580.200109.1.11:" +
        "52580.200109.1.12:52580.200109.1.13:52580.200109.1.18:52580.200109.1.19:11129.9.1:11129.9.4:11129.9.5:" +
        "11129.9.6:11129.9.7:11129.9.8:11129.9.10:11129.9.11:11129.9.12:11129.9.13:11129.9.15"
    private const val PSIPHON_OVERLAY_JSON = """{"DNSResolverAlternateServers":["1.1.1.1","1.0.0.1","8.8.8.8","8.8.4.4"]}"""
    private val ANDROID_CERT_DIRS = listOf("/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts")
    private val TOR_PT_PROTOCOLS = listOf("obfs4", "snowflake", "webtunnel", "meek_lite", "obfs3", "obfs2", "scramblesuit")
    val TOR_COUNTRIES = listOf("" to "Auto", "ir" to "IR", "ru" to "RU", "cn" to "CN", "tm" to "TM", "by" to "BY")
    val TOR_DIRECT_SECS_OPTIONS = listOf(0 to "75s", 20 to "20s", 10 to "10s")

    /** Official Tor Project built-in Snowflake bridges (domain-fronted broker, works with bundled liblyrebird.so). */
    val BUILTIN_SNOWFLAKE_BRIDGES = listOf(
        "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478 utls-imitate=hellorandomizedalpn",
        "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.net:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478 utls-imitate=hellorandomizedalpn"
    )

    @Volatile var activeTorStatus: String = ""
        private set

    data class TorBridgeParseSummary(
        val cleanLines: List<String>,
        val countsByType: Map<String, Int>
    ) {
        val total: Int get() = cleanLines.size
        fun badgeText(isFa: Boolean): String {
            if (cleanLines.isEmpty()) return if (isFa) "بدون پل سفارشی" else "No bridges"
            val parts = countsByType.entries.joinToString(", ") { "${it.value} ${it.key}" }
            return if (isFa) "✓ ${cleanLines.size} پل ($parts)" else "✓ ${cleanLines.size} bridge(s) ($parts)"
        }
    }

    fun parseAndValidateTorBridges(rawText: String?): TorBridgeParseSummary {
        val clean = mutableListOf<String>()
        val counts = linkedMapOf<String, Int>()
        val knownPts = setOf("obfs4", "snowflake", "webtunnel", "meek_lite", "obfs3", "obfs2", "scramblesuit")
        rawText.orEmpty().lines().forEach { rawLine ->
            var line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) return@forEach
            if (line.startsWith("Bridge ", ignoreCase = true)) {
                line = line.substring(7).trim()
            }
            if (line.isEmpty()) return@forEach
            val firstTok = line.substringBefore(' ').lowercase()
            val kind = when {
                firstTok in knownPts -> firstTok
                firstTok.contains(":") -> "plain"
                else -> return@forEach
            }
            if (line !in clean) {
                clean.add(line)
                counts[kind] = (counts[kind] ?: 0) + 1
            }
        }
        return TorBridgeParseSummary(clean, counts)
    }

    /**
     * Fetches fresh Tor circumvention bridges from Tor Project's Moat API
     * (https://bridges.torproject.org/moat/circumvention/settings), supporting active SOCKS5 proxy
     * or direct DoH lookup, tailored to [countryCode] (e.g. "ir").
     */
    fun fetchTorMoatBridges(countryCode: String = "ir"): Pair<List<String>, String> {
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        val cc = countryCode.trim().lowercase().takeIf { Regex("^[a-z]{2}$").matches(it) } ?: "ir"
        val bodyJson = JSONObject().apply {
            put("country", cc)
            put("transports", JSONArray().apply {
                put("webtunnel"); put("obfs4"); put("snowflake")
            })
        }.toString()
        val mediaType = "application/vnd.api+json; charset=utf-8".toMediaType()
        val isProxyUp = com.example.vpnclient.service.TunnelVpnService.isVpnActive || com.example.vpnclient.service.TunnelVpnService.isProxyOnlyActive
        val proxies = if (isProxyUp) {
            listOf(java.net.Proxy(java.net.Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", CoreBridge.getActiveSocks5Port())), java.net.Proxy.NO_PROXY)
        } else listOf(java.net.Proxy.NO_PROXY)
        val dohDns = object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                val ip = DnsCleanResolver.resolveDohIp(hostname)
                if (!ip.isNullOrBlank()) {
                    try { return listOf(InetAddress.getByName(ip)) } catch (_: Throwable) {}
                }
                return Dns.SYSTEM.lookup(hostname)
            }
        }
        val urls = listOf(
            "https://bridges.torproject.org/moat/circumvention/settings",
            "https://bridges.torproject.org/moat/circumvention/defaults"
        )
        var lastErr = ""
        for (prx in proxies) {
            val client = sharedWarpRegHttpClient.newBuilder()
                .connectTimeout(7, TimeUnit.SECONDS)
                .readTimeout(10, TimeUnit.SECONDS)
                .dns(dohDns)
                .apply { if (prx != java.net.Proxy.NO_PROXY) proxy(prx) }
                .build()
            for (u in urls) {
                try {
                    val reqBuilder = Request.Builder()
                        .url(u)
                        .header("User-Agent", "Mozilla/5.0 (Android 14; Mobile; rv:128.0) Gecko/128.0 Firefox/128.0")
                        .header("Accept", "application/vnd.api+json, application/json")
                    val req = if (u.endsWith("/defaults")) reqBuilder.get().build() else reqBuilder.post(bodyJson.toRequestBody(mediaType)).build()
                    client.newCall(req).execute().use { resp ->
                        if (!resp.isSuccessful) {
                            lastErr = "HTTP ${resp.code}"
                            return@use
                        }
                        val txt = resp.body?.string().orEmpty()
                        val root = JSONObject(txt)
                        val settings = root.optJSONArray("settings") ?: return@use
                        val collected = mutableListOf<String>()
                        for (i in 0 until settings.length()) {
                            val item = settings.optJSONObject(i) ?: continue
                            val bridgesObj = item.optJSONObject("bridges") ?: continue
                            val strs = bridgesObj.optJSONArray("bridge_strings") ?: continue
                            for (j in 0 until strs.length()) {
                                val line = strs.optString(j, "").trim()
                                if (line.isNotEmpty() && line !in collected) collected.add(line)
                            }
                        }
                        if (collected.isNotEmpty()) {
                            val summary = parseAndValidateTorBridges(collected.joinToString("\n"))
                            val via = if (prx != java.net.Proxy.NO_PROXY) "Proxy" else "Direct"
                            val msg = if (isFa) {
                                "✓ ${summary.total} پل تازه از Tor Moat ($cc • $via) دریافت شد"
                            } else {
                                "✓ Fetched ${summary.total} fresh bridge(s) from Tor Moat ($cc • $via)"
                            }
                            AppLogger.log("AETHER TOR MOAT: $msg")
                            return summary.cleanLines to msg
                        }
                    }
                } catch (e: Throwable) {
                    lastErr = e.message?.take(60) ?: e.javaClass.simpleName
                }
            }
        }
        val errMsg = if (isFa) {
            "✗ دریافت پل از Tor Moat ناموفق بود (${lastErr.ifBlank { "فیلتر/تایم‌اوت" }})؛ می‌توانید از دکمه + Snowflake استفاده کنید"
        } else {
            "✗ Tor Moat fetch failed (${lastErr.ifBlank { "blocked/timeout" }}); try built-in + Snowflake bridges"
        }
        return emptyList<String>() to errMsg
    }

    @Volatile private var activeScanProcess: Process? = null

    fun hasBundledPsiphonBinary(context: Context? = appContext): Boolean {
        val ctx = context ?: appContext ?: return false
        val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
        return listOf(
            File(nativeDir, "libpsiphon-tunnel-core.so"),
            File(nativeDir, "libpsiphon.so"),
            File(ctx.filesDir, "cores/psiphon/psiphon-tunnel-core")
        ).any { it.exists() && it.canExecute() }
    }

    fun hasBundledTorPtBinary(context: Context? = appContext): Boolean {
        val ctx = context ?: appContext ?: return false
        val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
        return listOf(
            File(nativeDir, "liblyrebird.so"),
            File(nativeDir, "libobfs4proxy.so"),
            File(ctx.filesDir, "cores/aether/pt/lyrebird"),
            File(ctx.filesDir, "cores/aether/lyrebird")
        ).any { it.exists() && it.canExecute() }
    }

    fun getAetherDataDir(context: Context? = appContext): File? {
        val ctx = context ?: appContext ?: return null
        return File(ctx.filesDir, "aether-data").apply { mkdirs() }
    }

    private fun parseTomlStringValue(text: String, key: String): String {
        val m = Regex("""(?m)^\s*${Regex.escape(key)}\s*=\s*"([^"]*)"""").find(text)
        return m?.groupValues?.getOrNull(1)?.trim().orEmpty()
    }

    fun readAetherIdentityStatuses(context: Context? = appContext): List<AetherIdentityStatus> {
        val dir = getAetherDataDir(context)
        val specs = listOf(
            Triple("masque", "MASQUE", "aether-masque.toml"),
            Triple("wg", "WireGuard", "aether-wg.toml"),
            Triple("wiw", "WIW Hop 2", "aether-wg-secondary.toml"),
            Triple("mim", "MIM Hop 2", "aether-masque-secondary.toml"),
            Triple("gool", "WG/MASQUE", "aether-masque-gool.toml")
        )
        return specs.map { (id, label, fileName) ->
            val f = dir?.let { File(it, fileName) }
            if (f != null && f.isFile && f.length() > 40L) {
                val txt = try { f.readText() } catch (_: Throwable) { "" }
                AetherIdentityStatus(
                    id = id,
                    label = label,
                    fileName = fileName,
                    present = true,
                    deviceId = parseTomlStringValue(txt, "device_id"),
                    ipv4 = parseTomlStringValue(txt, "ipv4"),
                    ipv6 = parseTomlStringValue(txt, "ipv6")
                )
            } else {
                AetherIdentityStatus(id = id, label = label, fileName = fileName, present = false)
            }
        }
    }

    fun clearAetherIdentities(context: Context? = appContext): String {
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        val dir = getAetherDataDir(context) ?: return if (isFa) "✗ مسیر داده‌های Aether در دسترس نیست" else "✗ Aether data dir unavailable"
        stopAether()
        var deleted = 0
        try {
            dir.listFiles()?.forEach { f ->
                if (f.isFile && f.name.endsWith(".toml", true)) {
                    if (f.delete()) deleted++
                }
            }
            AppLogger.log("AETHER: Cleared $deleted identity/cache .toml file(s)")
        } catch (e: Throwable) {
            AppLogger.log("AETHER CLEAR IDENTITIES ERROR: ${e.message}")
        }
        return if (isFa) "✓ $deleted فایل هویت/کش Aether پاک شد" else "✓ Cleared $deleted Aether identity/cache file(s)"
    }

    private fun appendFingerprintFlags(args: MutableList<String>, rawFingerprint: String) {
        when (rawFingerprint.trim().lowercase()) {
            "chrome-120" -> {
                args.addAll(listOf(
                    "--tls-ciphers", "ALL:!aPSK:!ECDSA+SHA1:!3DES",
                    "--tls-groups", "X25519:P-256:P-384",
                    "--tls-sigalgs", CHROME_EIGHT_SIGALGS,
                    "--tls-cert-compression", "brotli",
                    "--tls-alps", "old",
                    "--enable-ech-grease"
                ))
            }
            "firefox" -> {
                args.addAll(listOf(
                    "--tls-ciphers", "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
                    "--tls13-ciphers", "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384",
                    "--tls-groups", "X25519MLKEM768:X25519:P-256:P-384:P-521",
                    "--tls-key-shares", "X25519MLKEM768:X25519:P-256",
                    "--tls-sigalgs", "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_sha1:rsa_pkcs1_sha1",
                    "--tls-cert-compression", "zlib:brotli:zstd",
                    "--disable-grease",
                    "--enable-ech-grease",
                    "--disable-session-ticket",
                    "--disable-extension-permutation"
                ))
            }
            "semi-python" -> {
                args.addAll(listOf(
                    "--tls-ciphers", "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256",
                    "--tls13-ciphers", "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
                    "--tls-groups", "X25519MLKEM768:X25519:P-256:P-384:P-521",
                    "--tls-sigalgs", "mldsa65:mldsa87:mldsa44:ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ed25519:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512",
                    "--disable-grease",
                    "--disable-ocsp-stapling",
                    "--disable-sct",
                    "--disable-extension-permutation"
                ))
            }
            "go" -> {
                args.addAll(listOf(
                    "--tls-ciphers", "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA",
                    "--tls-groups", "X25519MLKEM768:X25519:P-256:P-384:P-521",
                    "--tls-sigalgs", "mldsa44:mldsa65:mldsa87:rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256:ed25519:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512",
                    "--disable-grease",
                    "--disable-session-ticket",
                    "--disable-extension-permutation"
                ))
            }
            else -> {
                // Default: modern Chrome (BoringSSL ML-DSA + X25519MLKEM768 + ALPS new + trust anchors + server padding)
                args.addAll(listOf(
                    "--tls-ciphers", "ALL:!aPSK:!ECDSA+SHA1:!3DES",
                    "--tls-groups", "X25519MLKEM768:X25519:P-256:P-384",
                    "--tls-sigalgs", "mldsa44:mldsa65:mldsa87:$CHROME_EIGHT_SIGALGS",
                    "--tls-cert-compression", "brotli",
                    "--tls-alps", "new",
                    "--tls-trust-anchors", CHROME_TRUST_ANCHORS,
                    "--tls-server-padding", "6000",
                    "--enable-grease-sigalgs",
                    "--enable-ech-grease"
                ))
            }
        }
    }

    private fun tokenizeCustomCommand(command: String): List<String> {
        val out = mutableListOf<String>()
        val cur = StringBuilder()
        var quote: Char? = null
        var i = 0
        while (i < command.length) {
            val c = command[i]
            when {
                quote != null -> {
                    if (c == quote) {
                        quote = null
                    } else if (c == '\\' && quote == '"' && i + 1 < command.length) {
                        cur.append(command[++i])
                    } else {
                        cur.append(c)
                    }
                }
                c == '\'' || c == '"' -> quote = c
                c.isWhitespace() -> {
                    if (cur.isNotEmpty()) {
                        out.add(cur.toString())
                        cur.clear()
                    }
                }
                else -> cur.append(c)
            }
            i++
        }
        if (cur.isNotEmpty()) out.add(cur.toString())
        return if (out.firstOrNull()?.equals("aether", true) == true) out.drop(1) else out
    }

    private fun configureAetherEnvironment(
        pb: ProcessBuilder,
        ctx: Context,
        aetherDataDir: File,
        nativeDir: File,
        keysDir: File = aetherDataDir,
        parsed: ParsedConfig? = null
    ) {
        val psiBin = listOf(
            File(nativeDir, "libpsiphon-tunnel-core.so"),
            File(nativeDir, "libpsiphon.so"),
            File(ctx.filesDir, "cores/psiphon/psiphon-tunnel-core")
        ).firstOrNull { it.exists() && it.canExecute() }
        val psiDir = File(ctx.filesDir, "psiphon-engine").apply { mkdirs() }
        val torDir = File(ctx.filesDir, "aether-tor").apply { mkdirs() }
        val lyrebirdBin = listOf(
            File(nativeDir, "liblyrebird.so"),
            File(nativeDir, "libobfs4proxy.so"),
            File(ctx.filesDir, "cores/aether/pt/lyrebird"),
            File(ctx.filesDir, "cores/aether/lyrebird")
        ).firstOrNull { it.exists() && it.canExecute() }

        // PattNG fix for Android 14-17: Go helpers (Psiphon / lyrebird) need /apex/com.android.conscrypt/cacerts
        // and Android has no /etc/resolv.conf, so Psiphon needs DNSResolverAlternateServers via AETHER_PSIPHON_CONFIG.
        val certDirs = ANDROID_CERT_DIRS.filter { File(it).isDirectory }.joinToString(":")
        val psiOverlay = try {
            File(aetherDataDir, "psiphon-overlay.json").apply {
                if (!isFile || readText() != PSIPHON_OVERLAY_JSON) writeText(PSIPHON_OVERLAY_JSON)
            }
        } catch (_: Throwable) { null }

        pb.directory(aetherDataDir)
        val env = pb.environment()
        env["HOME"] = aetherDataDir.absolutePath
        env["TMPDIR"] = ctx.cacheDir.absolutePath
        env["XDG_CONFIG_HOME"] = aetherDataDir.absolutePath
        env["XDG_CACHE_HOME"] = aetherDataDir.absolutePath
        env["RUST_LOG"] = "info"
        env["AETHER_CONFIG"] = File(aetherDataDir, "aether.toml").absolutePath
        env["AETHER_MASQUE_CONFIG"] = File(keysDir, "aether-masque.toml").absolutePath
        env["AETHER_WG_CONFIG"] = File(keysDir, "aether-wg.toml").absolutePath
        if (certDirs.isNotEmpty()) env["SSL_CERT_DIR"] = certDirs
        if (psiOverlay != null) env["AETHER_PSIPHON_CONFIG"] = psiOverlay.absolutePath
        if (psiBin != null) env["AETHER_PSIPHON_BIN"] = psiBin.absolutePath
        env["AETHER_PSIPHON_DIR"] = psiDir.absolutePath
        env["AETHER_TOR_DIR"] = torDir.absolutePath
        if (lyrebirdBin != null) {
            env["AETHER_TOR_PT"] = TOR_PT_PROTOCOLS.joinToString(";") { "$it=${lyrebirdBin.absolutePath}" }
        }
        // Tor v2.5.3 circumvention tuning (country for Moat BridgeDB + faster direct->bridge fallback)
        parsed?.aetherTorCountry?.trim()?.lowercase()?.takeIf { Regex("^[a-z]{2}$").matches(it) }?.let {
            env["AETHER_TOR_COUNTRY"] = it
        }
        parsed?.aetherTorDirectSecs?.takeIf { it in 5..300 }?.let {
            env["AETHER_TOR_DIRECT_SECS"] = it.toString()
        }
    }

    private fun resolveAetherBinary(ctx: Context): File? {
        val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
        val jniBin = File(nativeDir, "libaether.so").also {
            if (it.exists()) try { it.setExecutable(true) } catch (_: Throwable) {}
        }
        if (jniBin.exists() && jniBin.length() > 100_000L) return jniBin
        if (android.os.Build.VERSION.SDK_INT < 29) {
            val downloadedDir = File(ctx.filesDir, "cores/aether")
            return downloadedDir.listFiles()?.firstOrNull {
                it.isFile && !it.name.endsWith(".zip", true) && !it.name.endsWith(".tar.gz", true) && !it.name.endsWith(".dat", true) && it.length() > 100_000L
            }?.also { try { it.setExecutable(true) } catch (_: Throwable) {} }
        }
        return null
    }

    @Volatile private var appContext: Context? = null
    @Volatile private var activeVpnService: VpnService? = null
    @Volatile private var aetherProcess: Process? = null

    @Volatile var isAetherActive: Boolean = false
        private set
    @Volatile var activeSocksPort: Int = 10819
        private set
    @Volatile var activeEndpointText: String = ""
        private set
    private val secureRandom = SecureRandom()

    private val WARP_UDP_SUBNETS = listOf(
        "162.159.192", "162.159.193", "162.159.195",
        "188.114.96", "188.114.97", "188.114.98", "188.114.99"
    )

    // Verified REAL Cloudflare MASQUE gateway IPv4 /24 subnets (CN=masque.cloudflareclient.com, extracted from libaether.so & live-probed).
    // NEVER mix WireGuard-only / Web-CDN ranges (162.159.192/193/195/196, 188.114.96..99, 162.159.36/46) here!
    private val MASQUE_IPV4_SUBNETS = listOf(
        "162.159.198", "162.159.197", "162.159.204", "162.159.199"
    )

    val MASQUE_SNI_PRESETS = listOf(
        "auto",
        "www.cloudflare.com",
        "cdn.jsdelivr.net",
        "www.microsoft.com",
        "www.apple.com",
        "www.samsung.com",
        "aws.amazon.com",
        "www.speedtest.net",
        "masque.cloudflareclient.com",
        "consumer-masque.cloudflareclient.com"
    )

    private val recentlyPickedIps = java.util.Collections.synchronizedList(mutableListOf<String>())

    fun parseExtraMasqueSnis(rawSni: String): List<String> {
        return rawSni.split(",", "\n", ";", " ")
            .map { it.trim().removePrefix("https://").removePrefix("http://").substringBefore("/").lowercase() }
            .filter { it.contains(".") && it.length >= 4 }
            .distinct()
    }

    fun resolveEffectiveMasqueSni(rawSni: String): String {
        val trimmed = rawSni.trim()
        if (trimmed.equals("auto", true)) return "www.cloudflare.com"
        val list = parseExtraMasqueSnis(trimmed)
        if (list.isEmpty()) return "www.cloudflare.com"
        val nonLegacy = list.filterNot { it.equals("consumer-masque.cloudflareclient.com", true) }
        val pool = if (nonLegacy.isNotEmpty()) nonLegacy else list
        return pool[secureRandom.nextInt(pool.size)]
    }

    private val WARP_UDP_PORTS = listOf(
        2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 891, 894,
        903, 908, 928, 934, 939, 942, 943, 945, 946, 955, 968, 987, 988,
        1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371, 2506,
        3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 7103, 7152,
        7156, 7281, 7559, 8319, 8742, 8854, 8886
    )

    private val MASQUE_TLS_PORTS = listOf(443, 4443)
    private val MASQUE_H3_UDP_PORTS = listOf(443, 4443, 500, 1701, 4500, 2408)

    private val CANDIDATE_IPV6_MASQUE_GATEWAYS = listOf(
        "2606:4700:103::1", "2606:4700:103::2", "2606:4700:103::3", "2606:4700:103::4",
        "2606:4700:102::1", "2606:4700:102::2",
        "2606:4700:100::1", "2606:4700:100::2",
        "2606:4700:d0::a29f:c601", "2606:4700:d0::a29f:c602",
        "2606:4700:d0::a29f:c501", "2606:4700:d0::a29f:c502",
        "2606:4700:d0::a29f:cc01", "2606:4700:d0::a29f:cc02",
        "2606:4700:d0::a29f:c701", "2606:4700:d0::a29f:c702",
        "2606:4700:d1::a29f:c601", "2606:4700:d1::a29f:c602",
        "2606:4700:d1::a29f:c501", "2606:4700:d1::a29f:c701"
    )

    private val CANDIDATE_IPV6_WARP_GATEWAYS = listOf(
        "2606:4700:d0::a29f:c001", "2606:4700:d0::a29f:c002",
        "2606:4700:d0::a29f:c101", "2606:4700:d0::a29f:c301",
        "2606:4700:d0::bc72:6001", "2606:4700:d1::a29f:c001",
        "2606:4700:d1::a29f:c101", "2606:4700:d0::1", "2606:4700:d1::1"
    )

    private val activeScanSockets = java.util.concurrent.ConcurrentHashMap.newKeySet<java.io.Closeable>()

    private fun isGlobalUnicastV6(addr: InetAddress?): Boolean {
        if (addr !is java.net.Inet6Address) return false
        if (addr.isLoopbackAddress || addr.isLinkLocalAddress || addr.isSiteLocalAddress || addr.isMulticastAddress) return false
        val bytes = addr.address
        if (bytes.size != 16) return false
        val b0 = bytes[0].toInt() and 0xFF
        return (b0 and 0xE0) == 0x20
    }

    /**
     * Android 8..17 safe IPv6 network finder using ConnectivityManager.getLinkProperties()
     * (unlike NetworkInterface.getNetworkInterfaces(), ConnectivityManager is not blocked by SELinux on Android 11-17).
     */
    fun findActiveIpv6Network(context: Context? = appContext, preferPhysical: Boolean = true): android.net.Network? {
        val ctx = context ?: appContext ?: return null
        return try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager ?: return null
            val ordered = mutableListOf<android.net.Network>()
            cm.activeNetwork?.let { ordered.add(it) }
            try {
                @Suppress("DEPRECATION")
                cm.allNetworks.forEach { n -> if (n !in ordered) ordered.add(n) }
            } catch (_: Throwable) {}

            fun hasV6OnNetwork(net: android.net.Network): Boolean {
                val lp = cm.getLinkProperties(net) ?: return false
                if (lp.linkAddresses.any { isGlobalUnicastV6(it.address) }) return true
                if (lp.routes.any { r ->
                        val dst = r.destination
                        dst.address is java.net.Inet6Address && dst.prefixLength == 0
                    }) return true
                if (android.os.Build.VERSION.SDK_INT >= 30 && lp.nat64Prefix != null) return true
                return false
            }

            val ourVpnBlocksV6 = com.example.vpnclient.service.TunnelVpnService.isVpnActive && !ConfigGenerator.enableIpv6
            var vpnFallback: android.net.Network? = null
            for (net in ordered) {
                val caps = cm.getNetworkCapabilities(net) ?: continue
                val isVpn = caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)
                if (isVpn && ourVpnBlocksV6) continue
                if (!isVpn && !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                if (hasV6OnNetwork(net)) {
                    if (!isVpn || !preferPhysical) return net
                    if (vpnFallback == null) vpnFallback = net
                }
            }
            vpnFallback
        } catch (_: Throwable) {
            null
        }
    }

    fun describeIpv6State(context: Context? = appContext): String {
        val ctx = context ?: appContext
        val sdk = android.os.Build.VERSION.SDK_INT
        if (ctx == null) return "API$sdk ctx=null"
        return try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
                ?: return "API$sdk cm=null"
            val act = cm.activeNetwork
            val caps = act?.let { cm.getNetworkCapabilities(it) }
            val lp = act?.let { cm.getLinkProperties(it) }
            val tr = when {
                caps == null -> "none"
                caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
                caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> "WiFi"
                caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> "Cell"
                else -> "Other"
            }
            val v6Addrs = lp?.linkAddresses?.count { isGlobalUnicastV6(it.address) } ?: 0
            val v6Routes = lp?.routes?.count { it.destination.address is java.net.Inet6Address && it.destination.prefixLength == 0 } ?: 0
            "API$sdk $tr v6Addr=$v6Addrs v6Rt=$v6Routes"
        } catch (e: Throwable) {
            "API$sdk err=${e.javaClass.simpleName}"
        }
    }

    fun hasGlobalIpv6Connectivity(context: Context? = appContext): Boolean {
        // 1. Official Android ConnectivityManager API (works reliably on Android 11-17)
        if (findActiveIpv6Network(context, preferPhysical = true) != null) return true
        // 2. Kernel UDP routing table probe (zero packets sent; catches 464XLAT / cellular IPv6)
        try {
            DatagramSocket().use { ds ->
                if (com.example.vpnclient.service.TunnelVpnService.isVpnActive) {
                    activeVpnService?.let { svc -> try { svc.protect(ds) } catch (_: Throwable) {} }
                }
                ds.connect(InetAddress.getByName("2606:4700:4700::1111"), 443)
                if (isGlobalUnicastV6(ds.localAddress)) return true
            }
        } catch (_: Throwable) {}
        // 3. Legacy NetworkInterface fallback
        return try {
            val ifaces = java.net.NetworkInterface.getNetworkInterfaces() ?: return false
            while (ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                if (!iface.isUp || iface.isLoopback) continue
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    if (isGlobalUnicastV6(addrs.nextElement())) return true
                }
            }
            false
        } catch (_: Throwable) {
            false
        }
    }

    /**
     * Strictly verifies that a TLS certificate is Cloudflare's REAL MASQUE gateway certificate:
     *   Subject/SAN: masque.cloudflareclient.com / *.cloudflareclient.com
     *   Issuer:      O="Cloudflare, Inc." (Cloudflare's internal Self-Signed MASQUE Root CA)
     * Rejects non-MASQUE web IPs (www.cloudflare.com) AND rejects fake ISP MITM / block-page certs!
     */
    internal fun isRealCloudflareMasqueCert(certs: Array<out java.security.cert.Certificate>?): Boolean {
        val leaf = certs?.firstOrNull() as? java.security.cert.X509Certificate ?: return false
        try { leaf.checkValidity() } catch (_: Throwable) { return false }
        val issuerDn = try { leaf.issuerX500Principal?.name.orEmpty().lowercase() } catch (_: Throwable) { "" }
        val subjectDn = try { leaf.subjectX500Principal?.name.orEmpty().lowercase() } catch (_: Throwable) { "" }
        val isCfIssuer = issuerDn.contains("cloudflare") || issuerDn.contains("self-signed root")
        fun isMasqueName(raw: String): Boolean {
            val n = raw.trim().lowercase().removePrefix("*.")
            return n == "masque.cloudflareclient.com" ||
                n == "consumer-masque.cloudflareclient.com" ||
                n == "cloudflareclient.com" ||
                n.endsWith(".cloudflareclient.com") ||
                n.contains("masque.cloudflare")
        }
        var hasMasqueSan = false
        try {
            leaf.subjectAlternativeNames?.forEach { entry ->
                val type = (entry.getOrNull(0) as? Number)?.toInt() ?: -1
                val value = entry.getOrNull(1)?.toString().orEmpty()
                if (type == 2 && isMasqueName(value)) hasMasqueSan = true
            }
        } catch (_: Throwable) {}
        val cn = Regex("cn=([^,]+)", RegexOption.IGNORE_CASE).find(subjectDn)?.groupValues?.getOrNull(1)?.trim().orEmpty()
        return (hasMasqueSan || isMasqueName(cn)) && isCfIssuer
    }

    /**
     * Android 8..17 Conscrypt-compatible SSLSocketFactory for scanning real Cloudflare MASQUE gateways.
     * Real Cloudflare MASQUE edges (162.159.197/198/204.x & 2606:4700:103/102/d0::a29f:c5/c6/cc) sign their
     * leaf cert (CN=masque.cloudflareclient.com) with Cloudflare's internal "2024-02-27 Self-Signed Root",
     * which causes SSLSocketFactory.getDefault() to throw CertPathValidatorException on every real MASQUE IP!
     * This X509ExtendedTrustManager accepts standard WebPKI OR strictly verified Cloudflare MASQUE certs only.
     */
    private val masqueScannerSslFactory: SSLSocketFactory by lazy {
        val sysTmf = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(null as java.security.KeyStore?)
        }
        val sysTm = sysTmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        val masqueTm = object : javax.net.ssl.X509ExtendedTrustManager() {
            private fun verifyServer(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {
                if (chain.isNullOrEmpty()) throw java.security.cert.CertificateException("Empty server certificate chain")
                try {
                    sysTm.checkServerTrusted(chain, authType)
                } catch (pkixErr: Exception) {
                    if (!isRealCloudflareMasqueCert(chain)) {
                        throw pkixErr
                    }
                }
            }
            override fun checkClientTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {
                sysTm.checkClientTrusted(chain, authType)
            }
            override fun checkClientTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?, socket: Socket?) {
                sysTm.checkClientTrusted(chain, authType)
            }
            override fun checkClientTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?, engine: javax.net.ssl.SSLEngine?) {
                sysTm.checkClientTrusted(chain, authType)
            }
            override fun checkServerTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {
                verifyServer(chain, authType)
            }
            override fun checkServerTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?, socket: Socket?) {
                verifyServer(chain, authType)
            }
            override fun checkServerTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?, engine: javax.net.ssl.SSLEngine?) {
                verifyServer(chain, authType)
            }
            override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = sysTm.acceptedIssuers
        }
        SSLContext.getInstance("TLS").apply { init(null, arrayOf<TrustManager>(masqueTm), null) }.socketFactory
    }

    internal fun isVerifiedCloudflareOrSniCert(certs: Array<java.security.cert.Certificate>?, peerSni: String): Boolean {
        val leaf = certs?.firstOrNull() as? java.security.cert.X509Certificate ?: return false
        val trustedSuffixes = listOf(
            "cloudflareclient.com",
            "cloudflare.com",
            "cloudflare.net",
            "cloudflare-dns.com",
            "cloudflaressl.com",
            "cloudflare-ech.com",
            "cloudflareaccess.com",
            "cloudflare-gateway.com",
            "cloudflarewarp.com",
            "argotunnel.com",
            "workers.dev",
            "pages.dev",
            "r2.dev",
            "warp.plus"
        )
        val sniLow = peerSni.trim().lowercase()
        fun hostMatches(nameRaw: String): Boolean {
            val n = nameRaw.trim().lowercase().removePrefix("*.")
            if (n.isEmpty()) return false
            if (sniLow.isNotEmpty() && (sniLow == n || sniLow.endsWith(".$n"))) return true
            if (n.contains("cloudflare")) return true
            return trustedSuffixes.any { suf -> n == suf || n.endsWith(".$suf") }
        }
        try {
            leaf.subjectAlternativeNames?.forEach { entry ->
                val type = (entry.getOrNull(0) as? Number)?.toInt() ?: -1
                val value = entry.getOrNull(1)?.toString().orEmpty()
                if (type == 2 && hostMatches(value)) return true
            }
        } catch (_: Throwable) {}
        val dn = try { leaf.subjectX500Principal?.name.orEmpty() } catch (_: Throwable) { "" }
        val cnMatch = Regex("CN=([^,]+)", RegexOption.IGNORE_CASE).find(dn)
        val cn = cnMatch?.groupValues?.getOrNull(1)?.trim().orEmpty()
        return cn.isNotEmpty() && hostMatches(cn)
    }


    fun init(context: Context) {
        appContext = context.applicationContext
    }

    fun protectActiveSocket(vpnService: VpnService?) {
        activeVpnService = vpnService
    }

    fun getVersion(): String = "v2.5.3-aether"

    fun saveScanOptions(context: Context?, opts: AetherScanOptions) {
        val ctx = context ?: appContext ?: return
        ctx.getSharedPreferences(PREFS_AETHER, Context.MODE_PRIVATE).edit()
            .putString(KEY_SCAN_MODE, opts.scanMode)
            .putString(KEY_OBSCURITY, opts.obscurity)
            .putString(KEY_IP_VERSION, opts.ipVersion)
            .apply()
    }

    fun getSavedScanOptions(context: Context?): AetherScanOptions {
        val ctx = context ?: appContext
        val prefs = ctx?.getSharedPreferences(PREFS_AETHER, Context.MODE_PRIVATE)
        return AetherScanOptions(
            scanMode = prefs?.getString(KEY_SCAN_MODE, "Normal") ?: "Normal",
            obscurity = prefs?.getString(KEY_OBSCURITY, "Automatic") ?: "Automatic",
            ipVersion = prefs?.getString(KEY_IP_VERSION, "IPv4") ?: "IPv4"
        )
    }

    fun isBlankOrAutoHost(host: String?): Boolean {
        val h = host?.trim()?.lowercase() ?: return true
        return h.isEmpty() || h == "auto" || h == "0.0.0.0" || h == "scan" || h == "aether"
    }

    fun isMasqueOnlyIp(host: String): Boolean {
        val h = host.trim().lowercase().removeSurrounding("[", "]")
        return h.startsWith("162.159.197.") || h.startsWith("162.159.198.") || h.startsWith("162.159.199.") ||
            h.startsWith("162.159.204.") ||
            h.startsWith("2606:4700:103:") || h.startsWith("2606:4700:102:") || h.startsWith("2606:4700:100:") ||
            h.contains(":a29f:c5") || h.contains(":a29f:c6") || h.contains(":a29f:c7") || h.contains(":a29f:cc") ||
            h.startsWith("104.") || h.startsWith("172.64.") || h.startsWith("172.67.") || h.startsWith("162.159.135.")
    }

    /** True only for dedicated Cloudflare MASQUE gateway ranges (IPv4 & IPv6). */
    fun isDedicatedMasqueGatewayIp(host: String): Boolean {
        val h = host.trim().lowercase().removeSurrounding("[", "]")
        if (h.isEmpty()) return false
        return h.startsWith("162.159.197.") || h.startsWith("162.159.198.") ||
            h.startsWith("162.159.199.") || h.startsWith("162.159.204.") ||
            h.startsWith("2606:4700:103:") || h.startsWith("2606:4700:102:") || h.startsWith("2606:4700:100:") ||
            h.contains(":a29f:c5") || h.contains(":a29f:c6") || h.contains(":a29f:c7") || h.contains(":a29f:cc")
    }

    fun isPsiphonOnlyConfig(parsed: ParsedConfig?): Boolean {
        if (parsed == null) return false
        val p = parsed.protocol.lowercase().trim()
        return p == "psiphon-only" ||
            parsed.mode.equals("psiphon-only", ignoreCase = true) ||
            parsed.aetherPsiphonMode.equals("psiphon-only", ignoreCase = true)
    }
    fun isTorOnlyConfig(parsed: ParsedConfig?): Boolean {
        if (parsed == null) return false
        val p = parsed.protocol.lowercase().trim()
        return p == "tor-only" || parsed.aetherTorMode.equals("tor-only", ignoreCase = true) || parsed.mode.equals("tor-only", ignoreCase = true)
    }
    fun clearTorCache(context: Context?): String {
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        val ctx = context ?: appContext ?: return if (isFa) "✗ خطا در دسترسی به حافظه" else "✗ Context unavailable"
        stopAether()
        var deletedCount = 0
        try {
            val torDir = File(ctx.filesDir, "aether-tor")
            if (torDir.exists() && torDir.deleteRecursively()) deletedCount++
            val aetherDataDir = File(ctx.filesDir, "aether-data")
            aetherDataDir.listFiles()?.forEach { f ->
                if (f.name.contains("tor", ignoreCase = true) || f.name.contains("arti", ignoreCase = true) || f.name.contains("bridge", ignoreCase = true)) {
                    if (f.deleteRecursively()) deletedCount++
                }
            }
            AppLogger.log("AETHER TOR: Cleared $deletedCount Tor cache/bridge state item(s)")
        } catch (e: Throwable) {
            AppLogger.log("AETHER TOR CACHE ERROR: ${e.message}")
        }
        return if (isFa) {
            "✓ کش و وضعیت پل‌های Tor پاک‌سازی شد ($deletedCount مورد)"
        } else {
            "✓ Tor directory & bridge cache cleared ($deletedCount item(s))"
        }
    }
    fun shouldUseAetherInAutoMode(rawUriOrJson: String): Boolean {
        val t = rawUriOrJson.trim()
        val low = t.lowercase()
        if (low.startsWith("aether://") ||
            low.startsWith("gool://") ||
            low.startsWith("tor-only://") ||
            low.startsWith("aether-tor://") ||
            low.startsWith("warp-tor://") ||
            low.startsWith("masque://") ||
            low.startsWith("masque-h2://") ||
            low.startsWith("masque-http2://") ||
            low.startsWith("warp-masque://") ||
            low.startsWith("warp-psiphon://") ||
            low.startsWith("psiphon-only://")
        ) return true
        val parsed = ConfigParser.parse(t) ?: return false
        val p = parsed.protocol.lowercase()
        if (p in listOf("aether", "gool", "tor-only", "aether-tor", "warp-tor", "masque", "masque-h2", "masque-http2", "warp-masque", "warp-psiphon", "psiphon", "cfon", "oblivion") || isPsiphonOnlyConfig(parsed) || isTorOnlyConfig(parsed)) {
            return true
        }
        if (p == "warp" && (isBlankOrAutoHost(parsed.server) || parsed.port <= 0 || parsed.mode.contains("masque", true) || parsed.mode.contains("h2", true))) {
            return true
        }
        return false
    }

    fun saveLastGoodEndpoint(context: Context?, ip: String, port: Int) {
        if (isBlankOrAutoHost(ip) || port !in 1..65535) return
        val pair = ip.trim() to port
        val ctx = context ?: appContext ?: return
        try {
            ctx.getSharedPreferences(PREFS_AETHER, Context.MODE_PRIVATE).edit()
                .putString(KEY_LAST_IP, pair.first)
                .putInt(KEY_LAST_PORT, pair.second)
                .apply()
        } catch (_: Throwable) {}
    }

    fun getLastGoodEndpoint(context: Context?): Pair<String, Int>? {
        val ctx = context ?: appContext ?: return null
        return try {
            val prefs = ctx.getSharedPreferences(PREFS_AETHER, Context.MODE_PRIVATE)
            val ip = prefs.getString(KEY_LAST_IP, "")?.trim().orEmpty()
            val port = prefs.getInt(KEY_LAST_PORT, 0)
            if (ip.isNotEmpty() && !isBlankOrAutoHost(ip) && port in 1..65535) ip to port else null
        } catch (_: Throwable) {
            null
        }
    }

    fun buildAetherCommandArgs(
        parsed: ParsedConfig,
        scanOpts: AetherScanOptions,
        keyReq: AetherWarpKeyRequest = AetherWarpKeyRequest(),
        socksPort: Int = 10819,
        registerAll: Boolean = false
    ): List<String> {
        return buildPattNgCommandArgs(parsed, scanOpts, socksPort)
    }

    private fun mapPsiphonModeForAether(raw: String): String = when (raw.trim().lowercase()) {
        "cdn", "meek", "fronted-meek" -> "cdn"
        "direct", "ssh", "ossh" -> "direct"
        else -> "auto"
    }

    private fun resolveTargetSocksPort(parsed: ParsedConfig): Int {
        if (parsed.aetherCommand.isNotBlank()) {
            val tokens = tokenizeCustomCommand(parsed.aetherCommand)
            fun portAfter(flag: String): Int? =
                tokens.lastIndexOf(flag).takeIf { it >= 0 }?.let { tokens.getOrNull(it + 1) }?.substringAfterLast(':')?.toIntOrNull()
            return portAfter("--psiphon-bind") ?: portAfter("--tor-bind") ?: portAfter("--bind") ?: 10819
        }
        if (isTorOnlyConfig(parsed)) return 10819
        if (isPsiphonOnlyConfig(parsed)) {
            return parsed.port.takeIf { it in 1024..65535 } ?: 10820
        }
        val modeLow = parsed.mode.lowercase()
        val isPsiphonReverse = parsed.aetherPsiphonMode.equals("psiphon-reverse", ignoreCase = true)
        val isPsiphonChain = !isPsiphonReverse && (
            parsed.protocol.lowercase() in listOf("warp-psiphon", "psiphon", "cfon", "oblivion") ||
                modeLow.contains("psiphon") ||
                parsed.aetherPsiphonMode.lowercase() in listOf("masque-psiphon", "warp-psiphon")
            )
        // Nested support (PattNG parity):
        // Tor -> MASQUE -> Psiphon dials Psiphon (10822); Psiphon -> MASQUE -> Tor dials Tor (10821).
        if (isPsiphonChain) return 10822
        val torMode = parsed.aetherTorMode.trim().lowercase()
        if (torMode == "tor") return 10821
        return 10819
    }

    private fun appendTorCliFlags(args: MutableList<String>, parsed: ParsedConfig, torBindPort: Int = 10821) {
        val torMode = parsed.aetherTorMode.trim().lowercase()
        if (torMode == "off" || torMode.isEmpty()) return
        when (torMode) {
            "tor-only" -> args.add("--tor-only")
            "tor-reverse" -> args.add("--tor-reverse")
            "tor" -> {
                args.add("--tor")
                args.add("--tor-bind"); args.add("127.0.0.1:$torBindPort")
            }
        }
        // PattNG exact bridge & relay flag rules (prevents leaking stale custom bridges when switched to auto/off)
        val bridgeMode = parsed.aetherTorBridgeMode.trim().lowercase()
        when (bridgeMode) {
            "always", "first" -> args.add("--tor-bridges")
            "off", "never" -> args.add("--no-tor-bridges")
            "custom", "own" -> {
                val parsedBridges = parseAndValidateTorBridges(parsed.aetherTorBridges)
                parsedBridges.cleanLines.forEach { bridgeLine ->
                    args.add("--tor-bridge")
                    args.add(bridgeLine)
                }
            }
        }
        if (bridgeMode == "auto" || bridgeMode == "always" || bridgeMode == "first") {
            val relays = parsed.aetherTorRelays.trim().lowercase()
            if (relays in listOf("only", "off")) {
                args.add("--tor-relays"); args.add(relays)
            }
            val relayPorts = parsed.aetherTorRelayPorts.trim().lowercase()
            if (relayPorts == "any") {
                args.add("--tor-relay-ports"); args.add("any")
            }
        }
    }

    private fun appendPsiphonCommonFlags(args: MutableList<String>, parsed: ParsedConfig, includeRegion: Boolean = true) {
        val psiMode = mapPsiphonModeForAether(parsed.aetherPsiphonTransport.ifBlank { parsed.serviceName })
        args.add("--psiphon-mode"); args.add(psiMode)
        when (parsed.aetherPsiphonTactics.trim().lowercase()) {
            "off" -> { args.add("--psiphon-tactics"); args.add("0") }
            "on" -> { args.add("--psiphon-tactics"); args.add("1") }
        }
        val validCdnSets = setOf(
            "cloudflare", "fastly", "cloudfront", "psiphon-akamai", "psiphon-bunny",
            "vercel", "github", "curated-fronting", "legacy-android-overrides"
        )
        val rawCdnLists = parsed.aetherPsiphonCdnLists.ifBlank {
            parsed.shortId.takeUnless { it in OBSCURITY_MODES }.orEmpty()
        }.trim()
        val filteredSets = rawCdnLists.split(",", " ", ";")
            .map { it.trim().lowercase() }
            .filter { it in validCdnSets }
            .distinct()
        if (filteredSets.isNotEmpty()) {
            args.add("--psiphon-cdn-sets"); args.add(filteredSets.joinToString(","))
        }
        val fronting = parsed.aetherPsiphonFrontingIps.ifBlank {
            parsed.host.takeUnless { it in IP_VERSIONS }.orEmpty()
        }.trim()
        if (fronting.isNotBlank()) {
            args.add("--psiphon-cdn-ips"); args.add(fronting)
        }
        val cdnSni = parsed.aetherPsiphonCdnSni.trim()
        if (cdnSni.isNotBlank()) {
            args.add("--psiphon-cdn-sni"); args.add(cdnSni)
        }
        if (includeRegion) {
            val cc = parsed.spiderX.trim().uppercase()
            if (cc.length == 2 && cc != "AL") {
                args.add("--psiphon-region"); args.add(cc)
            }
        }
        if (parsed.aetherPsiphonBundled) {
            unpackBundledPsiphonServerList(appContext)?.let { listFile ->
                args.add("--psiphon-server-entries"); args.add(listFile.absolutePath)
            }
        }
    }

    private fun pickFastestReachableWarpApiAddress(effectiveIpFlag: String): String {
        val v6Candidates = listOf("2606:4700:7::a29f:8969", "2606:4700:7::a29f:8a69")
        val v4Candidates = listOf("162.159.137.105", "162.159.138.105", "162.159.135.42", "104.18.2.161", "172.64.155.209")
        val candidates = when (effectiveIpFlag) {
            "-6" -> v6Candidates + v4Candidates
            "-4" -> v4Candidates
            else -> v4Candidates + v6Candidates
        }
        val winner = java.util.concurrent.atomic.AtomicReference<String>("")
        val latch = CountDownLatch(candidates.size)
        val pool = Executors.newFixedThreadPool(candidates.size.coerceAtMost(6))
        for (ip in candidates) {
            pool.execute {
                var raw: Socket? = null
                var ssl: SSLSocket? = null
                try {
                    if (winner.get().isNotEmpty()) return@execute
                    raw = Socket()
                    raw.tcpNoDelay = true
                    raw.connect(InetSocketAddress(InetAddress.getByName(ip), 443), 900)
                    raw.soTimeout = 1100
                    // Test fragmented ClientHello against api.devices.cloudflare.com to guarantee this IP bypasses DPI!
                    val fragSock = object : Socket() {
                        override fun getInputStream() = raw.getInputStream()
                        override fun getOutputStream() = FragmentedOutputStream(raw.getOutputStream())
                        override fun close() = raw.close()
                        override fun isConnected() = raw.isConnected
                        override fun isClosed() = raw.isClosed
                        override fun getInetAddress() = raw.inetAddress
                        override fun getPort() = raw.port
                        override fun getLocalAddress() = raw.localAddress
                        override fun getLocalPort() = raw.localPort
                        override fun getRemoteSocketAddress() = raw.remoteSocketAddress
                        override fun getLocalSocketAddress() = raw.localSocketAddress
                        override fun setSoTimeout(timeout: Int) { raw.soTimeout = timeout }
                        override fun getSoTimeout() = raw.soTimeout
                        override fun setTcpNoDelay(on: Boolean) { raw.tcpNoDelay = on }
                        override fun getTcpNoDelay() = raw.tcpNoDelay
                    }
                    val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                    ssl = factory.createSocket(fragSock, "api.devices.cloudflare.com", 443, true) as SSLSocket
                    val params = ssl.sslParameters
                    params.applicationProtocols = arrayOf("http/1.1")
                    try { params.serverNames = listOf(SNIHostName("api.devices.cloudflare.com")) } catch (_: Throwable) {}
                    ssl.sslParameters = params
                    ssl.startHandshake()
                    val formatted = if (ip.contains(":")) "[$ip]:443" else "$ip:443"
                    winner.compareAndSet("", formatted)
                } catch (_: Throwable) {
                } finally {
                    try { ssl?.close() } catch (_: Throwable) {}
                    try { raw?.close() } catch (_: Throwable) {}
                    latch.countDown()
                }
            }
        }
        try { latch.await(1600L, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        try { pool.shutdownNow() } catch (_: Throwable) {}
        val picked = winner.get()
        if (picked.isNotEmpty()) {
            AppLogger.log("AETHER: Selected unblocked WARP API edge via fragmented TLS -> $picked")
            return picked
        }
        return if (effectiveIpFlag == "-6") "[2606:4700:7::a29f:8969]:443" else "162.159.137.105:443"
    }

    private fun hasExistingIdentityForMode(aetherDataDir: File?, protoFlag: String): Boolean {
        if (aetherDataDir == null || !aetherDataDir.exists()) return false
        val requiredFiles = when (protoFlag) {
            "--wg" -> listOf("aether-wg.toml")
            "--gool-classic" -> listOf("aether-wg.toml", "aether-wg-secondary.toml")
            "--mim" -> listOf("aether-masque.toml", "aether-masque-secondary.toml")
            "--gool" -> listOf("aether-masque.toml", "aether-masque-gool.toml")
            else -> listOf("aether-masque.toml")
        }
        return try {
            requiredFiles.all { fname ->
                val f = File(aetherDataDir, fname)
                f.isFile && f.length() > 80L
            }
        } catch (_: Throwable) {
            false
        }
    }

    private fun formatEndpointArg(raw: String, defaultPort: Int): String? {
        val t = raw.trim()
        if (t.isEmpty() || isBlankOrAutoHost(t)) return null
        if (t.startsWith("[")) {
            return if (t.contains("]:")) t else "$t:$defaultPort"
        }
        val colons = t.count { it == ':' }
        return when {
            colons == 0 -> "$t:$defaultPort"
            colons == 1 -> t
            else -> "[$t]:$defaultPort"
        }
    }

    fun previewAetherCliCommand(parsed: ParsedConfig, context: Context? = appContext): String {
        val scanOpts = getSavedScanOptions(context)
        val isPsiOnly = isPsiphonOnlyConfig(parsed)
        val bindPort = if (isPsiOnly) (parsed.port.takeIf { it in 1024..65535 } ?: 10820) else 10819
        val upstreamPort = if (needsXrayExitNode(parsed)) AETHER_EXIT_SOCKS_PORT else 0
        val args = buildPattNgCommandArgs(parsed, scanOpts, bindPort, resolvedApiAddr = "", upstreamPort = upstreamPort)
        return "aether " + args.joinToString(" ")
    }

    private fun buildPattNgCommandArgs(
        parsed: ParsedConfig,
        scanOpts: AetherScanOptions,
        socksPort: Int,
        resolvedApiAddr: String = "",
        upstreamPort: Int = 0
    ): List<String> {
        // Custom CLI command override (PattNG parity)
        if (parsed.aetherCommand.isNotBlank()) {
            val custom = tokenizeCustomCommand(parsed.aetherCommand).toMutableList()
            if ("--bind" !in custom) {
                custom.addAll(0, listOf("--bind", "127.0.0.1:$socksPort"))
            }
            if (upstreamPort in 1024..65535 && "--upstream" !in custom) {
                custom.add("--upstream"); custom.add("socks5://127.0.0.1:$upstreamPort")
            }
            return custom
        }

        if (isPsiphonOnlyConfig(parsed)) {
            val bindHost = "127.0.0.1"
            val bindPort = parsed.port.takeIf { it in 1024..65535 } ?: if (socksPort > 0) socksPort else 10820
            val args = mutableListOf(
                "--bind", "$bindHost:$bindPort",
                "--psiphon-only"
            )
            appendPsiphonCommonFlags(args, parsed)
            if (upstreamPort in 1024..65535) {
                args.add("--upstream"); args.add("socks5://127.0.0.1:$upstreamPort")
            }
            return args
        }
        if (isTorOnlyConfig(parsed)) {
            val bindPort = if (socksPort > 0) socksPort else 10819
            val args = mutableListOf(
                "--bind", "127.0.0.1:$bindPort"
            )
            appendTorCliFlags(args, parsed.copy(aetherTorMode = "tor-only"))
            if (upstreamPort in 1024..65535) {
                args.add("--upstream"); args.add("socks5://127.0.0.1:$upstreamPort")
            }
            return args
        }
        val modeLow = parsed.mode.lowercase()
        val isTorReverse = parsed.aetherTorMode.equals("tor-reverse", ignoreCase = true)
        val isPsiphonReverse = parsed.aetherPsiphonMode.equals("psiphon-reverse", ignoreCase = true)
        val needsTcpCarrier = isTorReverse || isPsiphonReverse
        val protoFlag = when {
            needsTcpCarrier && (modeLow == "wg" || modeLow == "wireguard" || modeLow == "wiw" || modeLow == "warp-in-warp") -> "--masque"
            modeLow == "wg" || modeLow == "wireguard" -> "--wg"
            modeLow == "wiw" || modeLow == "warp-in-warp" -> "--gool-classic"
            modeLow == "mim" || modeLow == "masque-in-masque" -> "--mim"
            modeLow == "gool" || modeLow == "wg-over-masque" -> "--gool"
            else -> "--masque"
        }
        val effectiveScan = parsed.aetherScanMode.takeIf { it in SCAN_MODES || it.equals("Ultra", true) } ?: scanOpts.scanMode
        val effectiveIpVer = parsed.aetherIpVersion.takeIf { it in IP_VERSIONS } ?: scanOpts.ipVersion
        val effectiveObs = parsed.aetherObscurity.takeIf { it in OBSCURITY_MODES || it.equals("GosHit", true) } ?: scanOpts.obscurity
        val scanFlag = when (effectiveScan.lowercase()) {
            "fast", "turbo" -> "turbo"
            "thorough" -> "thorough"
            "validated", "verified" -> "verified"
            "ultra", "ironclad" -> "ironclad"
            else -> "balanced"
        }
        val masqueSni = resolveEffectiveMasqueSni(parsed.sni)
        val args = mutableListOf(
            "--bind", "127.0.0.1:$socksPort",
            protoFlag,
            "--scan", scanFlag
        )
        val isMasqueCarrier = protoFlag != "--wg" && protoFlag != "--gool-classic"
        val hasExplicitPeer = !isBlankOrAutoHost(parsed.server)
        val cleanHostRaw = parsed.server.trim().removeSurrounding("[", "]")
        val isBadMasquePeer = isMasqueCarrier && (isNonMasqueCloudflareWebIp(cleanHostRaw) || !isDedicatedMasqueGatewayIp(cleanHostRaw))
        val useExplicitPeer = hasExplicitPeer && !isBadMasquePeer
        if (hasExplicitPeer && isBadMasquePeer) {
            AppLogger.log("AETHER: Ignoring non-MASQUE peer ($cleanHostRaw); letting libaether.so auto-scan a real MASQUE gateway")
        }
        val effectiveIpFlag = when {
            useExplicitPeer && cleanHostRaw.contains(":") -> "-6"
            useExplicitPeer && IPV4_REGEX.matches(cleanHostRaw) -> "-4"
            effectiveIpVer.equals("ipv4", true) -> "-4"
            effectiveIpVer.equals("ipv6", true) -> "-6"
            else -> "--dual"
        }
        args.add(effectiveIpFlag)

        val wantH2 = needsTcpCarrier ||
            modeLow.contains("h2") ||
            parsed.protocol.equals("masque-h2", true) ||
            parsed.protocol.equals("masque-http2", true) ||
            modeLow == "mim" ||
            modeLow == "gool" ||
            (parsed.protocol.equals("aether", true) && modeLow.isEmpty())

        // PattNG rule: --noize is for UDP (WireGuard, WIW, MASQUE H3) only; NEVER emit for MASQUE HTTP/2!
        val isOverHttp2 = isMasqueCarrier && wantH2
        if (!isOverHttp2) {
            when (effectiveObs.lowercase()) {
                "off", "none" -> { args.add("--noize"); args.add("off") }
                "light" -> { args.add("--noize"); args.add("light") }
                "firewall" -> { args.add("--noize"); args.add("firewall") }
                "normal", "balanced" -> { args.add("--noize"); args.add("balanced") }
                "gfw", "goshit" -> { args.add("--noize"); args.add("gfw") }
                "aggressive" -> { args.add("--noize"); args.add("aggressive") }
            }
        }

        // ClientHello fragmentation (protects WARP API registration & MASQUE H2 against DPI)
        if (parsed.aetherFragment) {
            args.add("--fragment")
            args.add("--fragment-size"); args.add(parsed.aetherFragmentSize.trim().ifBlank { "2-5" })
            args.add("--fragment-delay"); args.add(parsed.aetherFragmentDelay.trim().ifBlank { "5-15" })
        }
        if (resolvedApiAddr.isNotBlank()) {
            args.add("--api-address"); args.add(resolvedApiAddr)
        }
        if (isMasqueCarrier) {
            val sniList = parseExtraMasqueSnis(parsed.sni)
            val sniArg = if (parsed.sni.trim().equals("auto", true)) "auto" else if (sniList.size > 1) sniList.joinToString(",") else masqueSni
            args.add("--masque-sni"); args.add(sniArg)
            if (wantH2) {
                args.add("--h2")
            } else {
                args.add("--h3")
                // Aether v2.5.3 HTTP/3 QUIC Opener & Psiphon Handshake Handoff
                val openerVal = parsed.aetherOpener.trim().lowercase()
                if (openerVal in listOf("stun", "quic-v2", "off")) {
                    args.add("--opener"); args.add(openerVal)
                }
                val hVia = parsed.aetherHandshakeVia.trim().uppercase()
                if (Regex("^[A-Z]{2}$").matches(hVia)) {
                    args.add("--handshake-via"); args.add(hVia)
                }
            }
            if (protoFlag == "--gool" && parsed.aetherNat64.isNotBlank() && !parsed.aetherNat64.equals("auto", true)) {
                args.add("--nat64"); args.add(parsed.aetherNat64.trim())
            }
            if (parsed.aetherEch) {
                args.add("--ech"); args.add("auto")
                if (parsed.aetherEchDns.isNotBlank()) {
                    args.add("--ech-dns"); args.add(parsed.aetherEchDns.trim())
                }
                if (parsed.aetherEchDomain.isNotBlank()) {
                    args.add("--ech-domain"); args.add(parsed.aetherEchDomain.trim())
                }
            }
            appendFingerprintFlags(args, parsed.fingerPrint)
        }

        // WARP Zero Trust / Team support (libaether.so v2.5.3)
        if (parsed.aetherTeamOrg.isNotBlank() || parsed.aetherTeamToken.isNotBlank() || parsed.aetherTeamId.isNotBlank()) {
            args.add("--team")
            if (parsed.aetherTeamOrg.isNotBlank()) {
                args.add("--organization"); args.add(parsed.aetherTeamOrg.trim())
            }
            if (parsed.aetherTeamToken.isNotBlank()) {
                args.add("--access-token"); args.add(parsed.aetherTeamToken.trim())
            }
            if (parsed.aetherTeamId.isNotBlank()) {
                args.add("--access-id"); args.add(parsed.aetherTeamId.trim())
            }
            if (parsed.aetherTeamSecret.isNotBlank()) {
                args.add("--access-secret"); args.add(parsed.aetherTeamSecret.trim())
            }
        }
        // Tunnel DNS & Exit Location (PattNG parity)
        if (parsed.aetherDns.isNotBlank()) {
            val dnsClean = parsed.aetherDns.split(Regex("[,;\\s]+")).map { it.trim() }.filter { it.isNotEmpty() }.joinToString(",")
            if (dnsClean.isNotEmpty()) {
                args.add("--dns"); args.add(dnsClean)
            }
        }
        if (parsed.aetherExitLoc.isNotBlank()) {
            args.add("--exit-loc"); args.add(parsed.aetherExitLoc.trim().uppercase())
        }

        // Psiphon Overlay (Chain, Reverse, or HTTP/3 Handshake-Via)
        val isPsiphonOverlay = !isPsiphonReverse && (
            parsed.protocol.lowercase() in listOf("warp-psiphon", "psiphon", "cfon", "oblivion") ||
                modeLow.contains("psiphon") ||
                parsed.aetherPsiphonMode.lowercase() in listOf("masque-psiphon", "warp-psiphon")
            )
        val usesHandshakeVia = isMasqueCarrier && !wantH2 && Regex("^[A-Z]{2}$").matches(parsed.aetherHandshakeVia.trim().uppercase())
        if (isPsiphonReverse) {
            args.add("--psiphon-reverse")
            appendPsiphonCommonFlags(args, parsed, includeRegion = true)
        } else if (isPsiphonOverlay) {
            args.add("--psiphon")
            args.add("--psiphon-bind"); args.add("127.0.0.1:10822")
            appendPsiphonCommonFlags(args, parsed, includeRegion = true)
        } else if (usesHandshakeVia) {
            appendPsiphonCommonFlags(args, parsed, includeRegion = false)
        }
        appendTorCliFlags(args, parsed, torBindPort = 10821)

        // Endpoints (Single-hop & 2-hop outer + inner)
        val innerEpFormatted = formatEndpointArg(
            parsed.aetherInnerEndpoint,
            if (protoFlag == "--gool-classic" || protoFlag == "--gool") 2408 else 443
        )
        if (useExplicitPeer) {
            val rawPort = parsed.port.takeIf { it in 1..65535 } ?: if (protoFlag == "--wg" || protoFlag == "--gool-classic") 2408 else 443
            val safePort = if (isMasqueCarrier && wantH2 && rawPort !in listOf(443, 4443)) 443 else rawPort
            val peerEp = if (cleanHostRaw.contains(":")) "[$cleanHostRaw]:$safePort" else "$cleanHostRaw:$safePort"
            val peerFlag = when {
                protoFlag == "--wg" -> "--wg-peer"
                protoFlag == "--gool-classic" -> "--wiw-outer"
                protoFlag == "--mim" -> "--mim-outer"
                isMasqueCarrier && wantH2 -> "--h2-peer"
                else -> "--peer"
            }
            args.add(peerFlag); args.add(peerEp)
        }
        if (innerEpFormatted != null) {
            when (protoFlag) {
                "--gool-classic" -> { args.add("--wiw-inner"); args.add(innerEpFormatted) }
                "--mim" -> { args.add("--mim-inner"); args.add(innerEpFormatted) }
                "--gool" -> { args.add("--gool-peer"); args.add(innerEpFormatted) }
            }
        }
        if (useExplicitPeer || innerEpFormatted != null) {
            args.add("--no-quick-reconnect")
        } else {
            args.add("--quick-reconnect")
        }
        if (upstreamPort in 1024..65535) {
            args.add("--upstream"); args.add("socks5://127.0.0.1:$upstreamPort")
        }
        return args
    }
    private fun buildUpstreamAetherCommandArgs(
        parsed: ParsedConfig,
        scanOpts: AetherScanOptions,
        socksPort: Int,
        resolvedApiAddr: String = "",
        upstreamPort: Int = 0
    ): List<String> {
        if (isTorOnlyConfig(parsed)) {
            val args = mutableListOf("--bind", "127.0.0.1:$socksPort")
            appendTorCliFlags(args, parsed.copy(aetherTorMode = "tor-only"))
            if (upstreamPort in 1024..65535) { args.add("--upstream"); args.add("socks5://127.0.0.1:$upstreamPort") }
            return args
        }
        val modeLow = parsed.mode.lowercase()
        val isTorReverse = parsed.aetherTorMode.equals("tor-reverse", ignoreCase = true)
        val isPsiphonReverse = parsed.aetherPsiphonMode.equals("psiphon-reverse", ignoreCase = true)
        val protoFlag = when {
            (isTorReverse || isPsiphonReverse) && (modeLow == "wg" || modeLow == "wireguard" || modeLow == "wiw" || modeLow == "warp-in-warp") -> "--masque"
            modeLow == "wg" || modeLow == "wireguard" -> "--wg"
            modeLow == "wiw" || modeLow == "warp-in-warp" -> "--gool-classic"
            modeLow == "mim" || modeLow == "masque-in-masque" -> "--mim"
            modeLow == "gool" || modeLow == "wg-over-masque" -> "--gool"
            else -> "--masque"
        }
        val effectiveScan = parsed.aetherScanMode.takeIf { it in SCAN_MODES } ?: scanOpts.scanMode
        val effectiveIpVer = parsed.aetherIpVersion.takeIf { it in IP_VERSIONS } ?: scanOpts.ipVersion
        val scanFlag = when (effectiveScan.lowercase()) {
            "fast", "turbo" -> "turbo"
            "thorough" -> "thorough"
            "validated", "verified" -> "verified"
            "ironclad", "ultra" -> "ironclad"
            else -> "balanced"
        }
        val masqueSni = resolveEffectiveMasqueSni(parsed.sni)
        val args = mutableListOf(
            "--bind", "127.0.0.1:$socksPort",
            protoFlag,
            "--scan", scanFlag
        )
        val isMasqueCarrier = protoFlag != "--wg" && protoFlag != "--gool-classic"
        val hasExplicitPeer = !isBlankOrAutoHost(parsed.server)
        val cleanHostRaw = parsed.server.trim().removeSurrounding("[", "]")
        val isBadMasquePeer = isMasqueCarrier && (isNonMasqueCloudflareWebIp(cleanHostRaw) || !isDedicatedMasqueGatewayIp(cleanHostRaw))
        val useExplicitPeer = hasExplicitPeer && !isBadMasquePeer
        val effectiveIpFlag = when {
            useExplicitPeer && cleanHostRaw.contains(":") -> "-6"
            useExplicitPeer && IPV4_REGEX.matches(cleanHostRaw) -> "-4"
            effectiveIpVer.equals("ipv4", true) -> "-4"
            effectiveIpVer.equals("ipv6", true) -> "-6"
            else -> "--dual"
        }
        args.add(effectiveIpFlag)
        val wantH2 = isTorReverse || isPsiphonReverse || modeLow.isEmpty() || modeLow.contains("h2") || modeLow == "mim" || modeLow == "gool" || parsed.alpn.contains("h2", true)
        if (parsed.aetherFragment) {
            args.add("--fragment")
            args.add("--fragment-size"); args.add(parsed.aetherFragmentSize.trim().ifBlank { "2-5" })
            args.add("--fragment-delay"); args.add(parsed.aetherFragmentDelay.trim().ifBlank { "5-15" })
        }
        if (resolvedApiAddr.isNotBlank()) {
            args.add("--api-address"); args.add(resolvedApiAddr)
        }
        if (isMasqueCarrier) {
            val sniArg = if (parsed.sni.trim().equals("auto", true)) "auto" else masqueSni
            args.add("--masque-sni"); args.add(sniArg)
            if (wantH2) args.add("--h2") else args.add("--h3")
        }
        val isPsiphonOverlay = !isPsiphonReverse && (
            parsed.protocol.lowercase() in listOf("warp-psiphon", "psiphon", "cfon", "oblivion") ||
                modeLow.contains("psiphon") ||
                parsed.aetherPsiphonMode.lowercase() in listOf("masque-psiphon", "warp-psiphon")
            )
        if (isPsiphonReverse) {
            args.add("--psiphon-reverse")
            appendPsiphonCommonFlags(args, parsed)
        } else if (isPsiphonOverlay) {
            args.add("--psiphon")
            args.add("--psiphon-bind"); args.add("127.0.0.1:10822")
            appendPsiphonCommonFlags(args, parsed)
        }
        appendTorCliFlags(args, parsed, torBindPort = 10821)
        if (useExplicitPeer) {
            val rawP = parsed.port.takeIf { it in 1..65535 } ?: if (protoFlag == "--wg" || protoFlag == "--gool-classic") 2408 else 443
            val safeP = if (isMasqueCarrier && wantH2 && rawP !in listOf(443, 4443)) 443 else rawP
            val peerEp = if (cleanHostRaw.contains(":")) "[$cleanHostRaw]:$safeP" else "$cleanHostRaw:$safeP"
            val peerFlag = when {
                protoFlag == "--wg" -> "--wg-peer"
                protoFlag == "--gool-classic" -> "--wiw-outer"
                protoFlag == "--mim" -> "--mim-outer"
                isMasqueCarrier && wantH2 -> "--h2-peer"
                else -> "--peer"
            }
            args.add(peerFlag); args.add(peerEp)
            args.add("--no-quick-reconnect")
        } else {
            args.add("--quick-reconnect")
        }
        if (upstreamPort in 1024..65535) {
            args.add("--upstream"); args.add("socks5://127.0.0.1:$upstreamPort")
        }
        return args
    }
    fun fetchEchConfigBase64(echDomain: String, timeoutMs: Int = 2200): String? {
        val domain = echDomain.trim().trim('.').ifBlank { "cloudflare-ech.com" }
        var sock: DatagramSocket? = null
        try {
            val out = ByteArrayOutputStream(256)
            val txId = secureRandom.nextInt(0xFFFF).coerceAtLeast(1)
            out.write((txId ushr 8) and 0xFF); out.write(txId and 0xFF)
            out.write(0x01); out.write(0x00)
            out.write(0x00); out.write(0x01)
            out.write(0x00); out.write(0x00)
            out.write(0x00); out.write(0x00)
            out.write(0x00); out.write(0x00)
            for (part in domain.split(".")) {
                if (part.isNotEmpty()) {
                    val b = part.toByteArray(Charsets.US_ASCII)
                    out.write(b.size); out.write(b)
                }
            }
            out.write(0x00)
            out.write(0x00); out.write(65)
            out.write(0x00); out.write(1)
            val pktBytes = out.toByteArray()

            sock = DatagramSocket()
            sock.soTimeout = timeoutMs
            activeVpnService?.let { svc -> try { svc.protect(sock) } catch (_: Throwable) {} }
            sock.send(DatagramPacket(pktBytes, pktBytes.size, InetAddress.getByName("1.1.1.1"), 53))
            val recv = ByteArray(2048)
            val respPkt = DatagramPacket(recv, recv.size)
            sock.receive(respPkt)
            if (respPkt.length > 24) {
                val anCount = ((recv[6].toInt() and 0xFF) shl 8) or (recv[7].toInt() and 0xFF)
                if (anCount > 0) {
                    val b64 = Base64.encodeToString(recv.copyOfRange(0, respPkt.length), Base64.NO_WRAP)
                    if (b64.isNotEmpty()) return b64
                }
            }
        } catch (_: Throwable) {
        } finally {
            try { sock?.close() } catch (_: Throwable) {}
        }

        val encodedDom = URLEncoder.encode(domain, "UTF-8")
        val dohUrls = listOf(
            "https://1.1.1.1/dns-query?name=$encodedDom&type=65" to null,
            "https://104.16.248.249/dns-query?name=$encodedDom&type=65" to "cloudflare-dns.com",
            "https://8.8.8.8/resolve?name=$encodedDom&type=65" to null
        )
        for ((urlStr, hostHdr) in dohUrls) {
            var conn: HttpsURLConnection? = null
            try {
                val url = java.net.URL(urlStr)
                conn = url.openConnection() as HttpsURLConnection
                conn.connectTimeout = timeoutMs
                conn.readTimeout = timeoutMs
                if (hostHdr != null) conn.setRequestProperty("Host", hostHdr)
                conn.setRequestProperty("Accept", "application/dns-json")
                if (conn.responseCode in 200..299) {
                    val body = conn.inputStream.bufferedReader().use { it.readText() }
                    val hasAnswer = body.contains("\"Answer\"", true) && (body.contains("\"type\":65") || body.contains("\"type\": 65"))
                    if (body.contains("ech=", ignoreCase = true) || hasAnswer) {
                        val afterEch = body.substringAfter("ech=", "").substringBefore("\"").substringBefore(" ").trim()
                        return afterEch.ifBlank { "ech-verified-$domain" }
                    }
                }
            } catch (_: Throwable) {
            } finally {
                try { conn?.disconnect() } catch (_: Throwable) {}
            }
        }
        return null
    }

    private fun probeSingleEndpoint(
        ip: String,
        port: Int,
        isH2OrTls: Boolean,
        sni: String,
        scanMode: String = "Normal",
        timeoutMs: Int = 950,
        cachedWarpAcc: AetherWarpAccount? = null,
        v6Network: android.net.Network? = null,
        isMasqueH3: Boolean = false,
        onError: ((String) -> Unit)? = null
    ): Long {
        val validatedMode = scanMode.equals("Validated", true) || scanMode.equals("Ultra", true) || scanMode.equals("Ironclad", true)
        val cleanIp = ip.trim().removeSurrounding("[", "]")
        val isIpv6 = cleanIp.contains(":")
        val effTimeout = if (isIpv6) (timeoutMs + 650).coerceAtMost(2800) else timeoutMs
        if (!isH2OrTls) {
            val savedAcc = cachedWarpAcc ?: getSavedRegisteredWarpKeys(appContext).firstOrNull()
            if (savedAcc != null) {
                val wgProbeCfg = ParsedConfig(
                    protocol = "warp",
                    server = cleanIp,
                    port = port,
                    uuid = savedAcc.privateKey,
                    publicKey = savedAcc.peerPublicKey.ifBlank { "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" },
                    wgReserved = savedAcc.reservedBytes,
                    awgJc = 0, awgJmin = 40, awgJmax = 70,
                    awgS1 = 0, awgS2 = 0, awgH1 = 1L, awgH2 = 2L, awgH3 = 3L, awgH4 = 4L
                )
                if (com.example.vpnclient.service.TunnelVpnService.isVpnActive) {
                    AwgLocalProxy.protectActiveSocket(activeVpnService)
                }
                val udpRtt = AwgLocalProxy.measureUdpAwgPing(wgProbeCfg, effTimeout)
                if (udpRtt > 0L) return udpRtt
            }
            val quicRtt = CoreBridge.measureQuicUdpPing(cleanIp, port, effTimeout, v6Network)
            if (quicRtt > 0L) return quicRtt
            return -1L
        }

        // For MASQUE HTTP/3 (QUIC over UDP), try real QUIC Version Negotiation UDP probe first!
        if (isMasqueH3) {
            val quicRtt = CoreBridge.measureQuicUdpPing(cleanIp, port, effTimeout, v6Network)
            if (quicRtt > 0L) return quicRtt
            // If local ISP blocks UDP QUIC probes or port is 443/4443, fall through ONLY when port is TLS-capable
            // so users using --opener / --handshake-via still discover reachable real MASQUE gateways.
            if (port !in MASQUE_TLS_PORTS) return -1L
        }

        val isVpnUp = com.example.vpnclient.service.TunnelVpnService.isVpnActive
        val targetAddr = try { InetSocketAddress(InetAddress.getByName(cleanIp), port) } catch (e: Throwable) {
            onError?.invoke("${e.javaClass.simpleName}: ${e.message?.take(50)}")
            return -1L
        }
        val peerSni = resolveEffectiveMasqueSni(sni)

        fun runTlsProbe(useFragment: Boolean): Pair<Long, String> {
            var sslSocket: SSLSocket? = null
            var rawSock: Socket? = null
            try {
                fun openConnectedSocket(useExplicitBind: Boolean): Socket {
                    val s = Socket()
                    activeScanSockets.add(s)
                    s.tcpNoDelay = true
                    if (isVpnUp) {
                        val svc = activeVpnService ?: com.example.vpnclient.service.TunnelVpnService.getActiveVpnService()
                        if (svc != null) {
                            try { s.bind(InetSocketAddress(0)) } catch (_: Throwable) {}
                            try { svc.protect(s) } catch (_: Throwable) {}
                        }
                    }
                    if (useExplicitBind && isIpv6 && v6Network != null) {
                        try { v6Network.bindSocket(s) } catch (_: Throwable) {}
                    }
                    s.connect(targetAddr, effTimeout)
                    s.soTimeout = effTimeout
                    return s
                }

                val startNs = System.nanoTime()
                rawSock = try {
                    openConnectedSocket(useExplicitBind = isVpnUp && v6Network != null)
                } catch (firstConnectErr: Throwable) {
                    if (isIpv6 && v6Network != null && !isVpnUp) {
                        try { openConnectedSocket(useExplicitBind = true) } catch (_: Throwable) { throw firstConnectErr }
                    } else {
                        throw firstConnectErr
                    }
                }

                val baseSock: Socket = if (useFragment) {
                    object : Socket() {
                        override fun getInputStream() = rawSock.getInputStream()
                        override fun getOutputStream() = FragmentedOutputStream(rawSock.getOutputStream())
                        override fun close() = rawSock.close()
                        override fun isConnected() = rawSock.isConnected
                        override fun isClosed() = rawSock.isClosed
                        override fun getInetAddress() = rawSock.inetAddress
                        override fun getPort() = rawSock.port
                        override fun getLocalAddress() = rawSock.localAddress
                        override fun getLocalPort() = rawSock.localPort
                        override fun getRemoteSocketAddress() = rawSock.remoteSocketAddress
                        override fun getLocalSocketAddress() = rawSock.localSocketAddress
                        override fun setSoTimeout(timeout: Int) { rawSock.soTimeout = timeout }
                        override fun getSoTimeout() = rawSock.soTimeout
                        override fun setTcpNoDelay(on: Boolean) { rawSock.tcpNoDelay = on }
                        override fun getTcpNoDelay() = rawSock.tcpNoDelay
                    }
                } else rawSock

                // Use Cloudflare-MASQUE-aware X509ExtendedTrustManager so real Cloudflare MASQUE gateways
                // (CN=masque.cloudflareclient.com signed by Cloudflare's 2024-02-27 Self-Signed Root)
                // verify cleanly on Android 8-17 without CertPathValidatorException, while still rejecting fake/MITM certs!
                sslSocket = masqueScannerSslFactory.createSocket(baseSock, peerSni, port, true) as SSLSocket
                activeScanSockets.add(sslSocket)
                val params = sslSocket.sslParameters
                params.applicationProtocols = if (validatedMode) arrayOf("http/1.1", "h2") else arrayOf("h2", "http/1.1")
                try { params.serverNames = listOf(SNIHostName(peerSni)) } catch (_: Throwable) {}
                sslSocket.sslParameters = params
                sslSocket.startHandshake()

                val peerCerts = sslSocket.session.peerCertificates
                // Strictly require real Cloudflare MASQUE gateway cert (CN=masque.cloudflareclient.com)!
                if (!isRealCloudflareMasqueCert(peerCerts)) {
                    return -1L to "Non-MASQUE cert (skipped)"
                }

                if (validatedMode) {
                    val req = "HEAD / HTTP/1.1\r\nHost: $peerSni\r\nUser-Agent: KeepConnect/3.0\r\nConnection: close\r\n\r\n"
                    sslSocket.outputStream.write(req.toByteArray(Charsets.US_ASCII))
                    sslSocket.outputStream.flush()
                    val buf = ByteArray(128)
                    val r = sslSocket.inputStream.read(buf)
                    if (r <= 0) return -1L to "Empty HTTP response"
                    val respHead = String(buf, 0, r, Charsets.US_ASCII)
                    if (!respHead.startsWith("HTTP/")) return -1L to "Non-HTTP response"
                }
                return ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L) to ""
            } catch (e: Throwable) {
                val msg = e.message?.take(60) ?: e.javaClass.simpleName
                return -1L to "${e.javaClass.simpleName}: $msg"
            } finally {
                sslSocket?.let { activeScanSockets.remove(it); try { it.close() } catch (_: Throwable) {} }
                rawSock?.let { activeScanSockets.remove(it); try { it.close() } catch (_: Throwable) {} }
            }
        }

        // 1st pass: Direct fast TLS handshake against real MASQUE gateway
        val (rtt1, err1) = runTlsProbe(useFragment = false)
        if (rtt1 > 0L) return rtt1

        // 2nd pass: If SNI DPI reset/EOF'd/timed out the handshake, retry with fragmented ClientHello!
        val looksLikeDpi = err1.contains("EOF", true) ||
            err1.contains("reset", true) ||
            err1.contains("timed out", true) ||
            err1.contains("SocketTimeout", true) ||
            err1.contains("Handshake", true)
        if (looksLikeDpi && !endpointScanCancel.get()) {
            val (rtt2, err2) = runTlsProbe(useFragment = true)
            if (rtt2 > 0L) return rtt2
            if (err2.isNotBlank()) onError?.invoke(err2)
        } else if (err1.isNotBlank()) {
            onError?.invoke(err1)
        }
        return -1L
    }

    private val endpointScanCancel = AtomicBoolean(false)

    fun cancelEndpointScan() {
        endpointScanCancel.set(true)
        val snap = activeScanSockets.toList()
        activeScanSockets.clear()
        snap.forEach { s -> try { s.close() } catch (_: Throwable) {} }
        activeScanProcess?.let { p ->
            activeScanProcess = null
            try { p.destroyForcibly() } catch (_: Throwable) {}
        }
    }

    /**
     * PattNG-style native `libaether.so --register <kind>` identity registration.
     * Registers real MASQUE / WireGuard / WIW / MIM / Gool identities directly into `aether-data/`
     * (where `libaether.so` actually reads them on connect!), supporting `--api-address`, `--api-sni`,
     * `--api-host`, `--fragment`, `--ech auto`, PattNG TLS fingerprints, and `--upstream` via active proxy.
     */
    fun registerAetherIdentityNative(
        context: Context?,
        req: AetherWarpKeyRequest,
        onLogLine: (String) -> Unit = {}
    ): AetherNativeRegisterResult {
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        val ctx = context ?: appContext ?: return AetherNativeRegisterResult(
            false,
            if (isFa) "✗ دسترسی به Context ممکن نیست" else "✗ Context unavailable"
        )
        init(ctx)
        val bin = resolveAetherBinary(ctx) ?: return AetherNativeRegisterResult(
            false,
            if (isFa) "✗ باینری libaether.so یافت نشد" else "✗ libaether.so binary not found"
        )
        val aetherDataDir = getAetherDataDir(ctx) ?: return AetherNativeRegisterResult(false, "✗ Data dir unavailable")
        val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
        val stageDir = File(ctx.cacheDir, "aether-reg-stage-${System.currentTimeMillis()}").apply { mkdirs() }

        return try {
            val args = mutableListOf(bin.absolutePath, "--register", req.identity.registerFlag)
            val apiAddr = req.apiAddress.takeUnless { it.equals("Default", true) }?.trim().orEmpty()
            val apiSni = req.apiSni.takeUnless { it.equals("Default", true) }?.trim().orEmpty()
            val apiHost = req.apiHost.takeUnless { it.equals("Default", true) }?.trim().orEmpty()
            val isProxyUp = com.example.vpnclient.service.TunnelVpnService.isVpnActive || com.example.vpnclient.service.TunnelVpnService.isProxyOnlyActive
            val upstreamPort = if (req.useActiveProxyUpstream && isProxyUp) {
                CoreBridge.getActiveSocks5Port().takeIf { it in 1024..65535 } ?: 0
            } else 0

            if (apiAddr.isNotEmpty()) {
                args.add("--api-address"); args.add(if (apiAddr.contains(":")) apiAddr else "$apiAddr:443")
            } else if (upstreamPort == 0) {
                val probed = pickFastestReachableWarpApiAddress("--dual")
                if (probed.isNotBlank()) {
                    args.add("--api-address"); args.add(probed)
                }
            }
            if (apiSni.isNotEmpty()) {
                args.add("--api-sni"); args.add(apiSni)
            }
            if (apiHost.isNotEmpty()) {
                args.add("--api-host"); args.add(apiHost)
            }
            if (req.fragmentClientHello) {
                args.add("--fragment")
                args.add("--fragment-size"); args.add(req.fragmentSize.trim().ifBlank { "2-5" })
                args.add("--fragment-delay"); args.add(req.fragmentDelay.trim().ifBlank { "5-15" })
            }
            if (req.echEnabled) {
                args.add("--ech"); args.add("auto")
                if (req.echDns.isNotBlank()) {
                    args.add("--ech-dns"); args.add(req.echDns.trim())
                }
                if (req.echDomain.isNotBlank()) {
                    args.add("--ech-domain"); args.add(req.echDomain.trim())
                }
            }
            appendFingerprintFlags(args, req.fingerprint)
            if (upstreamPort > 0) {
                args.add("--upstream"); args.add("socks5://127.0.0.1:$upstreamPort")
            }

            AppLogger.log("AETHER REGISTER CLI: aether " + args.drop(1).joinToString(" "))
            val pb = ProcessBuilder(args)
            configureAetherEnvironment(pb, ctx, aetherDataDir, nativeDir, keysDir = stageDir)
            pb.redirectErrorStream(true)

            val proc = pb.start()
            val readySeen = AtomicBoolean(false)
            val linesBuf = java.util.Collections.synchronizedList(mutableListOf<String>())
            val readerThread = Thread {
                try {
                    proc.inputStream.bufferedReader().useLines { seq ->
                        seq.forEach { raw ->
                            val line = raw.trim()
                            if (line.isNotEmpty()) {
                                AppLogger.log("[AETHER-REG] $line")
                                linesBuf.add(line)
                                if (linesBuf.size > 30) linesBuf.removeAt(0)
                                onLogLine(line)
                                if (line.contains("identities ready:", ignoreCase = true)) {
                                    readySeen.set(true)
                                }
                            }
                        }
                    }
                } catch (_: Throwable) {}
            }.apply { isDaemon = true; start() }

            val finished = proc.waitFor(45L, TimeUnit.SECONDS)
            if (!finished) {
                try { proc.destroyForcibly() } catch (_: Throwable) {}
            }
            try { readerThread.join(1000L) } catch (_: Throwable) {}

            val stagedTomls = stageDir.listFiles()?.filter { it.isFile && it.name.endsWith(".toml", true) && it.length() > 40L }.orEmpty()
            val exitOk = finished && proc.exitValue() == 0
            if ((readySeen.get() || exitOk) && stagedTomls.isNotEmpty()) {
                var moved = 0
                for (src in stagedTomls) {
                    val dst = File(aetherDataDir, src.name)
                    try {
                        src.copyTo(dst, overwrite = true)
                        moved++
                    } catch (_: Throwable) {}
                }
                val viaTag = if (upstreamPort > 0) "Proxy:$upstreamPort" else "Direct+Frag"
                val okMsg = if (isFa) {
                    "✓ هویت واقعی ${req.identity.label} در هسته Aether ثبت شد ($moved فایل • $viaTag)"
                } else {
                    "✓ Registered real ${req.identity.label} identity in Aether core ($moved file(s) • $viaTag)"
                }
                AetherNativeRegisterResult(true, okMsg, linesBuf.takeLast(4).joinToString("\n"))
            } else {
                val errLine = linesBuf.lastOrNull {
                    it.contains("ERROR", true) || it.contains("WARN", true) || it.contains("failed", true) || it.contains("ECH", true)
                } ?: linesBuf.lastOrNull().orEmpty()
                val failMsg = if (isFa) {
                    "✗ ثبت کلید ${req.identity.label} ناموفق بود${if (errLine.isNotBlank()) ": ${errLine.take(90)}" else ""}"
                } else {
                    "✗ ${req.identity.label} registration failed${if (errLine.isNotBlank()) ": ${errLine.take(90)}" else ""}"
                }
                AetherNativeRegisterResult(false, failMsg, linesBuf.takeLast(6).joinToString("\n"))
            }
        } catch (e: Throwable) {
            AetherNativeRegisterResult(
                false,
                if (isFa) "✗ خطا در اجرای --register: ${e.message}" else "✗ --register error: ${e.message}"
            )
        } finally {
            try { stageDir.deleteRecursively() } catch (_: Throwable) {}
        }
    }

    /**
     * PattNG-style native `libaether.so` deep scanner: runs the real Aether binary with `--no-quick-reconnect`
     * and extracts verified gateway / 2-hop outer+inner endpoints and auto-switched SNI directly from stdout.
     */
    fun scanWithNativeAetherCore(
        context: Context?,
        parsed: ParsedConfig,
        timeoutSeconds: Long = 55L,
        onLogLine: (String) -> Unit = {}
    ): AetherNativeScanResult {
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        val ctx = context ?: appContext ?: return AetherNativeScanResult(false, message = "✗ Context unavailable")
        init(ctx)
        endpointScanCancel.set(false)
        val bin = resolveAetherBinary(ctx) ?: return AetherNativeScanResult(
            false,
            message = if (isFa) "✗ باینری libaether.so یافت نشد" else "✗ libaether.so not found"
        )
        val aetherDataDir = getAetherDataDir(ctx) ?: return AetherNativeScanResult(false, message = "✗ Data dir unavailable")
        val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
        val scanOpts = getSavedScanOptions(ctx)
        val cleanForScan = parsed.copy(server = "auto", port = 0, aetherInnerEndpoint = "", aetherTorMode = "off", aetherPsiphonMode = "off", aetherCommand = "")
        val scanBindPort = 10831
        val cliArgs = buildPattNgCommandArgs(cleanForScan, scanOpts, scanBindPort, resolvedApiAddr = "").toMutableList()
        cliArgs.removeAll { it == "--quick-reconnect" }
        if ("--no-quick-reconnect" !in cliArgs) cliArgs.add("--no-quick-reconnect")

        val reMasque = Regex("""selected MASQUE gateway (\S+)""")
        val reWg = Regex("""selected WireGuard endpoint (\S+)""")
        val reWiw = Regex("""using cloudflare edge (\S+) \(outer\) and (\S+) \(inner\)""")
        val reMim = Regex("""masque-in-masque ready: (\S+) \(outer\) and (\S+) \(inner\)""")
        val reGool = Regex("""gool ready: masque (\S+) carries wireguard (\S+)""")
        val reSniSwitch = Regex("""the scan reached gateways only with the server name ([^\s;]+); switching to it""")

        var foundOuter = ""
        var foundInner = ""
        var switchedSni = ""
        val tailLogs = mutableListOf<String>()
        var proc: Process? = null
        return try {
            val fullCmd = listOf(bin.absolutePath) + cliArgs
            AppLogger.log("AETHER NATIVE SCAN: aether " + cliArgs.joinToString(" "))
            val pb = ProcessBuilder(fullCmd)
            configureAetherEnvironment(pb, ctx, aetherDataDir, nativeDir)
            pb.redirectErrorStream(true)
            proc = pb.start()
            activeScanProcess = proc

            val deadlineMs = System.currentTimeMillis() + (timeoutSeconds * 1000L)
            val reader = proc.inputStream.bufferedReader()
            while (!endpointScanCancel.get() && System.currentTimeMillis() < deadlineMs) {
                val line = try { reader.readLine() } catch (_: Throwable) { null } ?: break
                val trimmed = line.trim()
                if (trimmed.isEmpty()) continue
                AppLogger.log("[AETHER-SCAN] $trimmed")
                tailLogs.add(trimmed)
                if (tailLogs.size > 20) tailLogs.removeAt(0)
                onLogLine(trimmed)

                reSniSwitch.find(trimmed)?.let { switchedSni = it.groupValues[1] }
                val mMasque = reMasque.find(trimmed)
                val mWg = if (mMasque == null) reWg.find(trimmed) else null
                val mWiw = if (mMasque == null && mWg == null) reWiw.find(trimmed) else null
                val mMim = if (mMasque == null && mWg == null && mWiw == null) reMim.find(trimmed) else null
                val mGool = if (mMasque == null && mWg == null && mWiw == null && mMim == null) reGool.find(trimmed) else null
                when {
                    mMasque != null -> { foundOuter = mMasque.groupValues[1]; break }
                    mWg != null -> { foundOuter = mWg.groupValues[1]; break }
                    mWiw != null -> { foundOuter = mWiw.groupValues[1]; foundInner = mWiw.groupValues[2]; break }
                    mMim != null -> { foundOuter = mMim.groupValues[1]; foundInner = mMim.groupValues[2]; break }
                    mGool != null -> { foundOuter = mGool.groupValues[1]; foundInner = mGool.groupValues[2]; break }
                }
            }
            if (foundOuter.isNotBlank()) {
                val cleanHost = foundOuter.substringBeforeLast(":").removeSurrounding("[", "]")
                val cleanPort = foundOuter.substringAfterLast(":").toIntOrNull() ?: 443
                saveLastGoodEndpoint(ctx, cleanHost, cleanPort)
                val sniNote = if (switchedSni.isNotBlank()) " • SNI: $switchedSni" else ""
                val innerNote = if (foundInner.isNotBlank()) " + Inner: $foundInner" else ""
                val msg = if (isFa) {
                    "✓ اسکن عمیق Aether موفق: $foundOuter$innerNote$sniNote"
                } else {
                    "✓ Aether Deep Scan found: $foundOuter$innerNote$sniNote"
                }
                AetherNativeScanResult(true, foundOuter, foundInner, switchedSni, msg)
            } else {
                val errHint = tailLogs.lastOrNull { it.contains("ERROR", true) || it.contains("WARN", true) || it.contains("no ", true) }.orEmpty()
                val msg = if (endpointScanCancel.get()) {
                    if (isFa) "اسکن متوقف شد" else "Scan cancelled"
                } else if (isFa) {
                    "✗ اسکن عمیق Aether گیت‌وی فعالی پیدا نکرد${if (errHint.isNotBlank()) " (${errHint.take(80)})" else ""}"
                } else {
                    "✗ Aether Deep Scan found no active gateway${if (errHint.isNotBlank()) " (${errHint.take(80)})" else ""}"
                }
                AetherNativeScanResult(false, message = msg)
            }
        } catch (e: Throwable) {
            AetherNativeScanResult(false, message = "✗ Native scan error: ${e.message}")
        } finally {
            activeScanProcess = null
            try { proc?.destroyForcibly() } catch (_: Throwable) {}
        }
    }

    private fun isNonMasqueCloudflareWebIp(host: String): Boolean {
        val h = host.trim().lowercase().removeSurrounding("[", "]")
        if (h.isEmpty()) return false
        if (h.startsWith("104.") || h.startsWith("172.64.") || h.startsWith("172.67.") ||
            h.startsWith("1.1.1.") || h.startsWith("1.0.0.") ||
            h.startsWith("162.159.192.") || h.startsWith("162.159.193.") || h.startsWith("162.159.195.") ||
            h.startsWith("162.159.196.") || h.startsWith("162.159.36.") || h.startsWith("162.159.46.") ||
            h.startsWith("188.114.")
        ) return true
        if (h.startsWith("2606:4700:4700:") || h.startsWith("2606:4700:303") ||
            h.startsWith("2606:4700:10:") || h.startsWith("2606:4700:20:") || h.startsWith("2606:4700:7:") ||
            h.contains(":a29f:c0") || h.contains(":a29f:c1") || h.contains(":a29f:c3") || h.contains(":bc72:")
        ) return true
        return false
    }

    private fun resolveLiveCloudflareIpv6Seeds(): List<String> {
        val out = mutableListOf<String>()
        for (host in listOf("masque.cloudflareclient.com", "consumer-masque.cloudflareclient.com", "engage.cloudflareclient.com")) {
            try {
                InetAddress.getAllByName(host).forEach { addr ->
                    if (addr is java.net.Inet6Address) {
                        val ip = addr.hostAddress?.substringBefore("%").orEmpty()
                        if (ip.isNotEmpty() && !isNonMasqueCloudflareWebIp(ip)) out.add(ip)
                    }
                }
            } catch (_: Throwable) {}
        }
        return out.distinct()
    }

    private fun buildCandidateEndpointPairs(
        ipVersion: String,
        isH2OrMasque: Boolean,
        scanMode: String,
        customMax: Int = 0,
        isMasqueH3: Boolean = false
    ): List<Pair<String, Int>> {
        val v4Pairs = mutableListOf<Pair<String, Int>>()
        val v6Pairs = mutableListOf<Pair<String, Int>>()
        val useV4 = !ipVersion.equals("IPv6", true)
        val useV6 = ipVersion.equals("IPv6", true) || ipVersion.equals("IPv4/IPv6", true)
        val maxLimit = if (customMax > 0) customMax.coerceIn(20, 200) else when (scanMode.lowercase()) {
            "fast" -> 36
            "validated" -> 84
            "ultra", "ironclad" -> 150
            else -> 64
        }

        val recentSet = synchronized(recentlyPickedIps) { recentlyPickedIps.toSet() }
        if (useV4) {
            if (isH2OrMasque) {
                val rounds = ((maxLimit / MASQUE_IPV4_SUBNETS.size.coerceAtLeast(1)) + 4).coerceIn(6, 20)
                repeat(rounds) {
                    for (sub in MASQUE_IPV4_SUBNETS.shuffled(secureRandom)) {
                        val o1 = secureRandom.nextInt(250) + 2
                        val o2 = secureRandom.nextInt(250) + 2
                        val p1 = if (isMasqueH3) {
                            MASQUE_H3_UDP_PORTS[secureRandom.nextInt(MASQUE_H3_UDP_PORTS.size)]
                        } else if (secureRandom.nextInt(5) == 0) 4443 else 443
                        v4Pairs.add("$sub.$o1" to p1)
                        v4Pairs.add("$sub.$o2" to 443)
                    }
                }
            } else {
                val rounds = ((maxLimit / WARP_UDP_SUBNETS.size.coerceAtLeast(1)) + 4).coerceIn(6, 26)
                repeat(rounds) {
                    for (sub in WARP_UDP_SUBNETS.shuffled(secureRandom)) {
                        val hostOctet = secureRandom.nextInt(252) + 1
                        val port = WARP_UDP_PORTS[secureRandom.nextInt(WARP_UDP_PORTS.size)]
                        v4Pairs.add("$sub.$hostOctet" to port)
                    }
                }
            }
        }

        if (useV6) {
            val v6Ports = when {
                isMasqueH3 -> MASQUE_H3_UDP_PORTS
                isH2OrMasque -> listOf(443, 443, 443, 443, 4443)
                else -> listOf(2408, 500, 1701, 4500, 854, 878, 942, 4198)
            }
            val baseSeeds = if (isH2OrMasque) CANDIDATE_IPV6_MASQUE_GATEWAYS else CANDIDATE_IPV6_WARP_GATEWAYS
            if (isH2OrMasque) {
                for (v6 in resolveLiveCloudflareIpv6Seeds()) {
                    v6Pairs.add(v6 to 443)
                }
            }
            for (v6 in baseSeeds.shuffled(secureRandom)) {
                v6Pairs.add(v6 to if (isH2OrMasque) 443 else 2408)
            }
            val v6TargetCount = (maxLimit + 28).coerceAtLeast(56)
            val masqueMappedBlocks = listOf("a29f:c6", "a29f:c5", "a29f:cc", "a29f:c7")
            val warpMappedBlocks = listOf("a29f:c0", "a29f:c1", "a29f:c3", "bc72:60", "bc72:61", "bc72:62", "bc72:63")
            val mappedBlocks = if (isH2OrMasque) masqueMappedBlocks else warpMappedBlocks
            val prefixes = if (isH2OrMasque) {
                listOf("2606:4700:103", "2606:4700:102", "2606:4700:100", "2606:4700:d0", "2606:4700:d1")
            } else {
                listOf("2606:4700:d0", "2606:4700:d1")
            }
            for (i in 0 until v6TargetCount) {
                val pref = prefixes[i % prefixes.size]
                val port = v6Ports[secureRandom.nextInt(v6Ports.size)]
                val hostAddr = when (pref) {
                    "2606:4700:d0", "2606:4700:d1" -> {
                        val blk = mappedBlocks[secureRandom.nextInt(mappedBlocks.size)]
                        val lo = (secureRandom.nextInt(250) + 2).toString(16).padStart(2, '0')
                        "$pref::$blk$lo"
                    }
                    else -> {
                        val lowId = (secureRandom.nextInt(250) + 1).toString(16)
                        "$pref::$lowId"
                    }
                }
                v6Pairs.add(hostAddr to port)
            }
        }

        fun pickFresh(pool: List<Pair<String, Int>>, limit: Int): List<Pair<String, Int>> {
            val dist = pool.distinct()
            val fresh = dist.filterNot { recentSet.contains(it.first) }.shuffled(secureRandom)
            return (if (fresh.size >= limit) fresh else dist.shuffled(secureRandom)).take(limit)
        }

        return when {
            useV4 && useV6 -> {
                val v6Ratio = if (hasGlobalIpv6Connectivity()) 0.50 else 0.30
                val v6Quota = (maxLimit * v6Ratio).toInt().coerceIn(8, maxLimit - 8)
                val v4Quota = (maxLimit - v6Quota).coerceAtLeast(8)
                val chosenV4 = pickFresh(v4Pairs, v4Quota)
                val chosenV6 = pickFresh(v6Pairs, v6Quota)
                val interleaved = mutableListOf<Pair<String, Int>>()
                val maxIdx = maxOf(chosenV4.size, chosenV6.size)
                for (i in 0 until maxIdx) {
                    if (i < chosenV4.size) interleaved.add(chosenV4[i])
                    if (i < chosenV6.size) interleaved.add(chosenV6[i])
                }
                interleaved.take(maxLimit)
            }
            useV6 -> pickFresh(v6Pairs, maxLimit)
            else -> pickFresh(v4Pairs, maxLimit)
        }
    }

    fun scanCloudflareEndpoints(
        context: Context?,
        options: AetherScanOptions,
        isH2OrMasque: Boolean = true,
        sni: String = "www.cloudflare.com",
        maxCandidates: Int = 0,
        isMasqueH3: Boolean = false,
        onProgress: (tested: Int, total: Int, found: Int) -> Unit = { _, _, _ -> }
    ): AetherScanResult {
        endpointScanCancel.set(false)
        if (context != null) init(context)
        saveScanOptions(context, options)

        val probeTimeout = when (options.scanMode.lowercase()) {
            "fast" -> 950
            "validated", "ultra", "ironclad" -> 1650
            else -> 1200
        }
        var cachedWarpAcc: AetherWarpAccount? = null
        if (!isH2OrMasque) {
            cachedWarpAcc = getSavedRegisteredWarpKeys(context).firstOrNull()
            if (cachedWarpAcc == null) {
                try {
                    val reg = fetchWarpCredentialsAdvanced(AetherWarpKeyRequest(identity = AetherKeyIdentity.WIREGUARD))
                    if (reg.isOnlineRegistered && reg.privateKey.isNotBlank()) cachedWarpAcc = reg
                } catch (_: Throwable) {}
            }
        }
        val v6Net = findActiveIpv6Network(context ?: appContext, preferPhysical = true)
        val hasV6Route = (v6Net != null) || hasGlobalIpv6Connectivity(context ?: appContext)
        val pairs = buildCandidateEndpointPairs(options.ipVersion, isH2OrMasque, options.scanMode, maxCandidates, isMasqueH3 = isMasqueH3)
        val total = pairs.size
        val targetMinHits = if (total >= 100) 36 else if (total >= 60) 26 else 18

        val hits = ConcurrentLinkedQueue<Triple<String, Int, Long>>()
        val tested = java.util.concurrent.atomic.AtomicInteger(0)
        val firstErr = java.util.concurrent.atomic.AtomicReference<String>("")
        val latch = CountDownLatch(total)
        val pool = Executors.newFixedThreadPool(16)

        for ((ip, port) in pairs) {
            pool.execute {
                try {
                    if (endpointScanCancel.get() || hits.size >= targetMinHits) return@execute
                    val rtt = probeSingleEndpoint(
                        ip = ip,
                        port = port,
                        isH2OrTls = isH2OrMasque,
                        sni = sni,
                        scanMode = options.scanMode,
                        timeoutMs = probeTimeout,
                        cachedWarpAcc = cachedWarpAcc,
                        v6Network = if (ip.contains(":")) v6Net else null,
                        isMasqueH3 = isMasqueH3,
                        onError = { err -> firstErr.compareAndSet("", err) }
                    )
                    if (rtt > 0L) hits.add(Triple(ip, port, rtt))
                } finally {
                    val d = tested.incrementAndGet()
                    if (d % 2 == 0 || d == total) onProgress(d, total, hits.size)
                    latch.countDown()
                }
            }
        }
        val waitLimit = (total * 150L).coerceIn(5000L, 24000L)
        try { latch.await(waitLimit, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        try { pool.shutdownNow() } catch (_: Throwable) {}
        activeScanSockets.toList().forEach { s -> try { s.close() } catch (_: Throwable) {} }
        activeScanSockets.clear()

        val sortedHits = hits.toList()
            .distinctBy { it.first }
            .sortedBy { it.third }

        val win = sortedHits.firstOrNull()
        return if (win != null) {
            synchronized(recentlyPickedIps) {
                recentlyPickedIps.add(win.first)
                if (recentlyPickedIps.size > 16) recentlyPickedIps.removeAt(0)
            }
            saveLastGoodEndpoint(context, win.first, win.second)
            val winDisplay = formatEndpointDisplay(win.first, win.second)
            activeEndpointText = winDisplay
            val isVal = options.scanMode.equals("Validated", true) || options.scanMode.equals("Ultra", true)
            val topList = sortedHits.take(24).map { (ipStr, pNum, ms) ->
                formatEndpointDisplay(ipStr, pNum) to ms
            }
            val v4Hits = sortedHits.count { !it.first.contains(":") }
            val v6Hits = sortedHits.count { it.first.contains(":") }
            val protoTag = when {
                isMasqueH3 -> "MASQUE-H3"
                isH2OrMasque -> "MASQUE-H2"
                else -> "WARP-UDP"
            }
            val famNote = if (options.ipVersion.equals("IPv4/IPv6", true)) " [v4:$v4Hits / v6:$v6Hits]" else ""
            AppLogger.log("CLF SCAN [$protoTag | ${options.scanMode} | ${options.ipVersion}]: Tested $total, found ${sortedHits.size}$famNote, best=$winDisplay (${win.third}ms)")
            AetherScanResult(
                ip = win.first,
                port = win.second,
                rttMs = win.third,
                validated = isVal,
                message = if (com.example.vpnclient.ui.AppTheme.isFa) {
                    "✓ ${sortedHits.size} \u0627\u0646\u062f\u067e\u0648\u06cc\u0646\u062a $protoTag$famNote \u0627\u0632 $total \u062a\u0633\u062a • #1: $winDisplay (${win.third}ms)"
                } else {
                    "✓ Found ${sortedHits.size} $protoTag endpoints$famNote ($total tested) • #1: $winDisplay (${win.third}ms)"
                },
                topEndpoints = topList
            )
        } else {
            val errSample = firstErr.get()
            val v6Diag = describeIpv6State(context ?: appContext)
            AppLogger.log("CLF SCAN FAILED [${options.ipVersion} | hasV6Route=$hasV6Route | $v6Diag]: $errSample")
            val isV6Only = options.ipVersion.equals("IPv6", true)
            val fbIp = if (isV6Only) (if (isH2OrMasque) "2606:4700:103::1" else "2606:4700:d0::a29f:c001") else if (isH2OrMasque) "162.159.198.74" else "162.159.192.1"
            val fbPort = if (isH2OrMasque) 443 else 2408
            val isNetUnreach = errSample.contains("ENETUNREACH", true) || errSample.contains("EHOSTUNREACH", true) || errSample.contains("Network is unreachable", true) || errSample.contains("No route to host", true)
            val detailTag = listOfNotNull(
                if (isV6Only) v6Diag else null,
                errSample.takeIf { it.isNotBlank() }?.take(64)
            ).joinToString(" • ")
            val failMsg = when {
                isV6Only && isNetUnreach -> if (com.example.vpnclient.ui.AppTheme.isFa) {
                    "✗ خطای مسیر IPv6 در شبکه فعلی [$detailTag]"
                } else {
                    "✗ IPv6 unreachable on current network [$detailTag]"
                }
                !isH2OrMasque && cachedWarpAcc == null -> if (com.example.vpnclient.ui.AppTheme.isFa) {
                    "✗ اسکن WARP UDP پاسخی نگرفت (ابتدا در تب کلیدها یک کلید WARP ثبت کنید یا MASQUE H2 را انتخاب کنید)"
                } else {
                    "✗ WARP UDP scan got no reply (register a WARP key in Keys tab or switch to MASQUE H2)"
                }
                else -> {
                    val hint = if (detailTag.isNotBlank()) " [$detailTag]" else ""
                    if (com.example.vpnclient.ui.AppTheme.isFa) {
                        "✗ \u0627\u0633\u06a9\u0646 \u067e\u0627\u0633\u062e\u06cc \u0646\u06af\u0631\u0641\u062a$hint"
                    } else {
                        "✗ Scan got 0 hits$hint"
                    }
                }
            }
            AetherScanResult(
                ip = fbIp,
                port = fbPort,
                rttMs = -1L,
                validated = false,
                message = failMsg,
                topEndpoints = emptyList()
            )
        }
    }
    private fun formatEndpointDisplay(ip: String, port: Int): String {
        val clean = ip.trim().removeSurrounding("[", "]")
        return if (clean.contains(":")) "[$clean]:$port" else "$clean:$port"
    }

    fun resolveOrScanEndpoint(context: Context?, parsed: ParsedConfig): Pair<String, Int> {
        if (context != null) init(context)
        val srvClean = parsed.server.trim().removeSurrounding("[", "]")
        val modeLow = parsed.mode.lowercase()
        val isWgUdp = modeLow == "wg" || modeLow == "wireguard" || modeLow == "wiw" || modeLow == "warp-in-warp"
        val isMasqueMode = !isWgUdp
        val isH2Mode = isMasqueMode && modeLow != "masque" && (modeLow.contains("h2") || modeLow == "mim" || modeLow == "gool" || parsed.protocol.equals("masque-h2", true) || parsed.protocol.equals("aether", true))
        val wantV6Only = parsed.aetherIpVersion.equals("IPv6", true)
        val validExplicit = !isBlankOrAutoHost(srvClean) && (!isMasqueMode || isDedicatedMasqueGatewayIp(srvClean))
        if (validExplicit) {
            val rawP = parsed.port.takeIf { it in 1..65535 } ?: if (isWgUdp) 2408 else 443
            val safeP = if (isH2Mode && rawP !in listOf(443, 4443)) 443 else rawP
            activeEndpointText = formatEndpointDisplay(srvClean, safeP)
            return srvClean to safeP
        }
        val lastGood = getLastGoodEndpoint(context)
        if (lastGood != null &&
            (!wantV6Only || lastGood.first.contains(":")) &&
            (!isMasqueMode || isDedicatedMasqueGatewayIp(lastGood.first)) &&
            (!isH2Mode || lastGood.second in listOf(443, 4443))
        ) {
            activeEndpointText = formatEndpointDisplay(lastGood.first, lastGood.second)
            return lastGood
        }
        val defIp = when {
            wantV6Only && isWgUdp -> "2606:4700:d0::a29f:c001"
            wantV6Only -> "2606:4700:103::1"
            isWgUdp -> "162.159.192.1"
            else -> "162.159.198.2"
        }
        val defPort = if (isWgUdp) 2408 else 443
        activeEndpointText = formatEndpointDisplay(defIp, defPort)
        return defIp to defPort
    }

    /**
     * Real end-to-end tunnel RTT test over local SOCKS5 (measures actual remote HTTP 204 round-trip, never loopback).
     */
  private fun readExactFromStream(inp: java.io.InputStream, len: Int): ByteArray? {
    if (len <= 0 || len > 512) return null
    val buf = ByteArray(len)
    var off = 0
    while (off < len) {
      val r = inp.read(buf, off, len - off)
      if (r <= 0) return null
      off += r
    }
    return buf
  }
  private fun readHttpHeaderBlock(inp: java.io.InputStream): String? {
    val sb = StringBuilder(256)
    var state = 0
    var count = 0
    while (count < 4096) {
      val b = inp.read()
      if (b < 0) return if (sb.isNotEmpty()) sb.toString() else null
      sb.append(b.toChar())
      count++
      state = when (state) {
        0 -> if (b == 13) 1 else 0
        1 -> if (b == 10) 2 else if (b == 13) 1 else 0
        2 -> if (b == 13) 3 else 0
        3 -> if (b == 10) 4 else if (b == 13) 1 else 0
        else -> 4
      }
      if (state == 4) return sb.toString()
    }
    return sb.toString()
  }
  fun measureRealSocks5HttpPing(socksPort: Int, timeoutMs: Int = 3800): Long {
    if (socksPort !in 1024..65535) return -1L
    val targets = listOf("www.gstatic.com", "cp.cloudflare.com")
    for (targetHost in targets) {
      var sock: Socket? = null
      try {
        sock = Socket()
        sock.soTimeout = timeoutMs
        sock.tcpNoDelay = true
        sock.connect(InetSocketAddress("127.0.0.1", socksPort), 600)
        val out = sock.getOutputStream()
        val inp = sock.getInputStream()
        // 1. SOCKS5 No-Auth greeting
        out.write(byteArrayOf(0x05, 0x01, 0x00))
        out.flush()
        val greet = readExactFromStream(inp, 2) ?: continue
        if (greet[0] != 0x05.toByte() || greet[1] != 0x00.toByte()) continue
        // 2. SOCKS5 CONNECT ATYP=0x03 (targetHost:80)
        val hBytes = targetHost.toByteArray(Charsets.US_ASCII)
        val req = ByteArray(4 + 1 + hBytes.size + 2)
        req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03
        req[4] = hBytes.size.toByte()
        System.arraycopy(hBytes, 0, req, 5, hBytes.size)
        req[5 + hBytes.size] = 0x00
        req[6 + hBytes.size] = 80.toByte()
        out.write(req)
        out.flush()
        val repHdr = readExactFromStream(inp, 4) ?: continue
        if (repHdr[0] != 0x05.toByte() || repHdr[1] != 0x00.toByte()) continue
        when (repHdr[3].toInt() and 0xFF) {
          0x01 -> readExactFromStream(inp, 6) ?: continue
          0x04 -> readExactFromStream(inp, 18) ?: continue
          0x03 -> {
            val dLen = inp.read()
            if (dLen <= 0) continue
            readExactFromStream(inp, dLen + 2) ?: continue
          }
          else -> continue
        }
        // 3. Request #1 (Warm-up: finishes Xray lazy-dial DNS + TCP/TLS/Reality/WS/XHTTP handshake)
        val warmReq = "GET /generate_204 HTTP/1.1\r\nHost: $targetHost\r\nUser-Agent: KeepConnect/3.0\r\nConnection: keep-alive\r\n\r\n"
        val tColdStart = System.nanoTime()
        out.write(warmReq.toByteArray(Charsets.US_ASCII))
        out.flush()
        val resp1 = readHttpHeaderBlock(inp) ?: continue
        val coldMs = ((System.nanoTime() - tColdStart) / 1_000_000L).coerceAtLeast(1L)
        val firstLine1 = resp1.lineSequence().firstOrNull().orEmpty()
        if (!firstLine1.startsWith("HTTP/1.")) continue
        val is204 = firstLine1.contains(" 204")
        val serverWantsClose = resp1.lowercase().contains("connection: close")
        if (is204 && !serverWantsClose) {
          // 4. Request #2 (Measures pure live end-to-end 1-RTT over the established VLESS/tunnel stream)
          val pingReq = "GET /generate_204 HTTP/1.1\r\nHost: $targetHost\r\nUser-Agent: KeepConnect/3.0\r\nConnection: close\r\n\r\n"
          val tWarmStart = System.nanoTime()
          out.write(pingReq.toByteArray(Charsets.US_ASCII))
          out.flush()
          val resp2 = readHttpHeaderBlock(inp)
          if (resp2 != null && resp2.startsWith("HTTP/1.") && (resp2.contains(" 204") || resp2.contains(" 200"))) {
            return ((System.nanoTime() - tWarmStart) / 1_000_000L).coerceAtLeast(1L)
          }
        }
        if (firstLine1.contains(" 204") || firstLine1.contains(" 200") || firstLine1.contains(" 301") || firstLine1.contains(" 302")) {
          return coldMs
        }
      } catch (_: Throwable) {
      } finally {
        try { sock?.close() } catch (_: Throwable) {}
      }
    }
    return -1L
  }
    /**
     * PattNG AetherDelayTester parity: measures real end-to-end HTTP 204 latency THROUGH an Aether tunnel.
     * - If an Aether session is already active, measures directly over `activeSocksPort`.
     * - Otherwise spawns an isolated temporary `libaether.so` process on port 10832 for up to [budgetMs],
     *   waits for a genuine SOCKS5 greeting (and `psiphon is ready` if Psiphon is used), sends a real
     *   HTTP 204 probe through the tunnel, and cleans up the test process & any helpers immediately.
     */
    fun measureRealAetherTunnelPing(
        context: Context?,
        parsed: ParsedConfig,
        budgetMs: Long = 14_000L
    ): Pair<Long, String> {
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        if (isAetherActive && activeSocksPort in 1024..65535) {
            val ms = measureRealSocks5HttpPing(activeSocksPort, 4000)
            return if (ms > 0L) {
                ms to (if (isFa) "✓ پینگ واقعی تونل فعال: ${ms}ms" else "✓ Active tunnel real delay: ${ms}ms")
            } else {
                -1L to (if (isFa) "✗ تونل فعال به تست HTTP 204 پاسخ نداد" else "✗ Active tunnel did not answer HTTP 204")
            }
        }
        val ctx = context ?: appContext ?: return -1L to "✗ Context unavailable"
        init(ctx)
        val bin = resolveAetherBinary(ctx) ?: return -1L to "✗ libaether.so not found"
        val aetherDataDir = getAetherDataDir(ctx) ?: return -1L to "✗ Data dir unavailable"
        val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
        val scanOpts = getSavedScanOptions(ctx)
        val testBindPort = 10832
        val cliArgs = buildPattNgCommandArgs(parsed, scanOpts, testBindPort, resolvedApiAddr = "")
        val targetPort = when {
            parsed.aetherPsiphonMode in listOf("masque-psiphon", "warp-psiphon") -> 10822
            parsed.aetherTorMode == "tor" -> 10821
            else -> testBindPort
        }
        val needsPsiphonWord = "--psiphon" in cliArgs || "--psiphon-only" in cliArgs
        val wordSeen = AtomicBoolean(!needsPsiphonWord)
        var proc: Process? = null
        return try {
            val pb = ProcessBuilder(listOf(bin.absolutePath) + cliArgs)
            configureAetherEnvironment(pb, ctx, aetherDataDir, nativeDir, parsed = parsed)
            pb.redirectErrorStream(true)
            proc = pb.start()
            Thread {
                try {
                    proc.inputStream.bufferedReader().useLines { lines ->
                        lines.forEach { line ->
                            if (line.contains("psiphon is ready", true)) wordSeen.set(true)
                        }
                    }
                } catch (_: Throwable) {}
            }.apply { isDaemon = true; start() }

            val startMs = System.currentTimeMillis()
            val ready = waitForLocalSocksReady(proc, targetPort, (budgetMs - 3000L).coerceAtLeast(4000L), needsPsiphonWord, wordSeen)
            if (!ready) {
                return -1L to (if (isFa) "✗ تونل تستی در مهلت ${budgetMs / 1000}s بالا نیامد" else "✗ Test tunnel did not come up within ${budgetMs / 1000}s")
            }
            val rem = (budgetMs - (System.currentTimeMillis() - startMs)).coerceIn(1500L, 4500L).toInt()
            val rtt = measureRealSocks5HttpPing(targetPort, rem)
            if (rtt > 0L) {
                rtt to (if (isFa) "✓ پینگ واقعی داخل تونل Aether: ${rtt}ms" else "✓ Real Aether tunnel delay: ${rtt}ms")
            } else {
                -1L to (if (isFa) "✗ تونل بالا آمد اما ترافیک HTTP 204 عبور نکرد" else "✗ Tunnel came up but HTTP 204 probe failed")
            }
        } catch (e: Throwable) {
            -1L to "✗ Tunnel test error: ${e.message}"
        } finally {
            try { proc?.destroyForcibly() } catch (_: Throwable) {}
            reapOrphanHelperProcesses()
        }
    }

    fun measureAetherPing(parsed: ParsedConfig, timeoutMs: Int = 2800): Long {
        if (isPsiphonOnlyConfig(parsed)) {
            val bindPort = parsed.port.takeIf { it in 1024..65535 } ?: 10820
            val realPsiPing = measureRealSocks5HttpPing(bindPort, timeoutMs)
            if (realPsiPing > 0L) return realPsiPing
            val firstCustomIp = PsiphonChainBridge.parseUserCustomIps(parsed.host).firstOrNull()
            if (!firstCustomIp.isNullOrBlank()) {
                val customRtt = CoreBridge.measureTlsH2Ping(firstCustomIp, 443, "www.cloudflare.com", timeoutMs)
                if (customRtt > 0L) return customRtt
            }
            return CoreBridge.measureTlsH2Ping("162.159.135.42", 443, "www.cloudflare.com", timeoutMs)
        }
        if (isAetherActive) {
            val realRtt = measureRealSocks5HttpPing(activeSocksPort, timeoutMs.coerceIn(1200, 3000))
            if (realRtt > 0L) return realRtt
        }
        val (ip, port) = resolveOrScanEndpoint(appContext, parsed)
        val modeLow = parsed.mode.lowercase()
        val isTlsMode = modeLow != "wg" && modeLow != "wireguard" && modeLow != "wiw" && modeLow != "warp-in-warp"
        val sni = parsed.sni.trim().ifBlank { "www.cloudflare.com" }
        return probeSingleEndpoint(ip, port, isTlsMode, sni, "Validated", timeoutMs.coerceIn(900, 2800))
    }

    private fun needsXrayExitNode(parsed: ParsedConfig?): Boolean {
        if (parsed == null) return false
        return parsed.finalMaskJson.isNotBlank() ||
            parsed.tcpUserTimeout > 0 ||
            parsed.chainProxyUri.isNotBlank()
    }

    private fun buildExitNodeOutboundJson(parsed: ParsedConfig): JSONObject {
        // 1. If user specified a Relay / Entry Proxy URI, build its real Xray outbound and tag it "exit-node"
        if (parsed.chainProxyUri.isNotBlank()) {
            try {
                val relayCfg = ConfigParser.parse(parsed.chainProxyUri.trim())
                if (relayCfg != null && relayCfg.protocol.lowercase() !in listOf("aether", "gool", "tor-only", "psiphon-only")) {
                    val relayJsonStr = ConfigGenerator.buildCoreJson(
                        parsed = relayCfg,
                        bypassIran = false,
                        minimal = true,
                        enableTun = false,
                        forPingTest = false
                    )
                    val relayRoot = JSONObject(relayJsonStr)
                    val relayOuts = relayRoot.optJSONArray("outbounds")
                    if (relayOuts != null) {
                        for (i in 0 until relayOuts.length()) {
                            val ob = relayOuts.optJSONObject(i) ?: continue
                            if (ob.optString("tag") == "proxy") {
                                ob.put("tag", "exit-node")
                                AppLogger.log("AETHER EXIT-NODE: Routing Aether upstream through relay (${relayCfg.protocol}://${relayCfg.server}:${relayCfg.port})")
                                return ob
                            }
                        }
                    }
                }
            } catch (e: Throwable) {
                AppLogger.log("AETHER EXIT-NODE WARN: Could not build relay outbound (${e.message}); falling back to freedom")
            }
        }

        // 2. Otherwise build a freedom outbound carrying FinalMask and/or tcpUserTimeout (PattNG architecture)
        val exitOb = JSONObject().apply {
            put("tag", "exit-node")
            put("protocol", "freedom")
            put("settings", JSONObject().apply {
                put("domainStrategy", if (ConfigGenerator.enableIpv6) "UseIP" else "UseIPv4")
            })
        }
        val hasFm = parsed.finalMaskJson.isNotBlank()
        val hasTut = parsed.tcpUserTimeout > 0
        if (hasFm || hasTut) {
            val ss = JSONObject()
            if (hasFm) {
                try {
                    ss.put("finalmask", JSONObject(parsed.finalMaskJson.trim()))
                } catch (e: Throwable) {
                    AppLogger.log("AETHER EXIT-NODE WARN: Invalid FinalMask JSON ignored: ${e.message}")
                }
            }
            if (hasTut) {
                ss.put("sockopt", JSONObject().apply {
                    put("tcpUserTimeout", parsed.tcpUserTimeout)
                })
            }
            if (ss.length() > 0) {
                exitOb.put("streamSettings", ss)
            }
        }
        return exitOb
    }

    private fun buildAetherBridgeXrayJson(
        baseJson: String,
        socksPort: Int,
        parsed: ParsedConfig? = null,
        exitSocksPort: Int = 0
    ): String {
        return try {
            val root = JSONObject(baseJson)
            val newOutbounds = JSONArray()
            newOutbounds.put(JSONObject().apply {
                put("tag", "proxy")
                put("protocol", "socks")
                put("settings", JSONObject().apply {
                    put("servers", JSONArray().put(JSONObject().apply {
                        put("address", "127.0.0.1")
                        put("port", socksPort)
                        put("level", 8)
                    }))
                })
            })
            val attachExit = exitSocksPort in 1024..65535 && parsed != null
            if (attachExit && parsed != null) {
                val inbounds = root.optJSONArray("inbounds") ?: JSONArray().also { root.put("inbounds", it) }
                inbounds.put(JSONObject().apply {
                    put("tag", "aether-exit-in")
                    put("listen", "127.0.0.1")
                    put("port", exitSocksPort)
                    put("protocol", "socks")
                    put("settings", JSONObject().apply {
                        put("auth", "noauth")
                        put("udp", true)
                    })
                })
                newOutbounds.put(buildExitNodeOutboundJson(parsed))
            }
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

            // TCP/UDP DNS over SOCKS5 (avoids slow DoH TLS-inside-SOCKS deadline issues during Aether startup)
            root.put("dns", JSONObject().apply {
                put("servers", JSONArray().apply {
                    put("tcp://1.1.1.1")
                    put("tcp://8.8.8.8")
                    put("1.1.1.1")
                })
                put("disableFallback", false)
                put("queryStrategy", if (!ConfigGenerator.enableIpv6) "UseIPv4" else "UseIP")
                put("tag", "dns-module")
            })
            root.remove("fakedns")

            val rules = JSONArray()
            if (attachExit) {
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("inboundTag", JSONArray().put("aether-exit-in"))
                    put("outboundTag", "exit-node")
                })
            }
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
            if (ConfigGenerator.ruleBlockAds) {
                rules.put(JSONObject().apply {
                    put("type", "field")
                    put("domain", JSONArray().put("geosite:category-ads-all"))
                    put("outboundTag", "block")
                })
            }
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

    private fun waitForLoopbackTcpListen(port: Int, maxWaitMs: Long = 1000L): Boolean {
        val start = System.currentTimeMillis()
        while (System.currentTimeMillis() - start < maxWaitMs) {
            var s: Socket? = null
            try {
                s = Socket()
                s.connect(InetSocketAddress("127.0.0.1", port), 120)
                return true
            } catch (_: Throwable) {
                try { Thread.sleep(60) } catch (_: Throwable) { break }
            } finally {
                try { s?.close() } catch (_: Throwable) {}
            }
        }
        return false
    }

    @Synchronized
    fun startAether(rawUriOrJson: String, fallbackXrayJson: String, tunFd: Int): Boolean {
        stopAether()
        return try {
            val parsed = ConfigParser.parse(rawUriOrJson.trim())
            var updatedJson = fallbackXrayJson
            var usingNativeAether = false
            var targetNativePort = 10819
            if (parsed != null) {
                ConfigParser.restoreAdvancedFields(parsed)
                val scanOpts = getSavedScanOptions(appContext)
                val useExitUpstream = needsXrayExitNode(parsed)
                val expectedPort = resolveTargetSocksPort(parsed)

                // PattNG architecture: when FinalMask / tcpUserTimeout / Chain Relay is set,
                // start Xray FIRST so its secondary-socks (127.0.0.1:10829 -> exit-node) is listening
                // before libaether.so launches with `--upstream socks5://127.0.0.1:10829`!
                if (useExitUpstream) {
                    val bridgeJson = buildAetherBridgeXrayJson(
                        baseJson = fallbackXrayJson,
                        socksPort = expectedPort,
                        parsed = parsed,
                        exitSocksPort = AETHER_EXIT_SOCKS_PORT
                    )
                    AppLogger.log("Aether Engine (${getVersion()}) starting Xray exit-node bridge on 127.0.0.1:$AETHER_EXIT_SOCKS_PORT [fd=$tunFd]")
                    val xrayOk = CoreBridge.runXrayInternal(bridgeJson, tunFd, isSingBoxMode = false)
                    if (!xrayOk) {
                        stopAether()
                        return false
                    }
                    waitForLoopbackTcpListen(AETHER_EXIT_SOCKS_PORT, 900L)
                    val nativeBinaryPort = tryStartNativeAetherBinary(parsed, scanOpts, upstreamPort = AETHER_EXIT_SOCKS_PORT)
                    if (nativeBinaryPort > 0) {
                        val overlayTag = when {
                            isPsiphonOnlyConfig(parsed) -> "Psiphon-Only + Exit"
                            parsed.aetherTorMode == "tor-only" -> "Tor-Only + Exit"
                            parsed.aetherPsiphonMode == "psiphon-reverse" && parsed.aetherTorMode == "tor" -> "Psiphon➔MASQUE➔Tor + Exit"
                            parsed.aetherTorMode == "tor-reverse" && parsed.aetherPsiphonMode in listOf("masque-psiphon", "warp-psiphon") -> "Tor➔MASQUE➔Psiphon + Exit"
                            parsed.aetherTorMode == "tor-reverse" -> "Tor➔MASQUE + Exit"
                            parsed.aetherTorMode == "tor" -> "Aether➔Tor + Exit"
                            parsed.aetherPsiphonMode == "psiphon-reverse" -> "Psiphon➔MASQUE + Exit"
                            parsed.aetherPsiphonMode in listOf("masque-psiphon", "warp-psiphon") -> "Aether➔Psiphon + Exit"
                            else -> "Exit-Node (${if (parsed.chainProxyUri.isNotBlank()) "Relay" else "FinalMask"})"
                        }
                        activeEndpointText = "127.0.0.1:$nativeBinaryPort ($overlayTag)"
                        activeSocksPort = nativeBinaryPort
                        isAetherActive = true
                        return true
                    }
                    CoreBridge.lastError = "Aether binary failed to start through Xray exit-node"
                    stopAether()
                    return false
                }

                if (isPsiphonOnlyConfig(parsed)) {
                    val bindPort = parsed.port.takeIf { it in 1024..65535 } ?: 10820
                    val nativeBinaryPort = tryStartNativeAetherBinary(parsed, scanOpts)
                    if (nativeBinaryPort > 0) {
                        usingNativeAether = true
                        targetNativePort = nativeBinaryPort
                        updatedJson = buildAetherBridgeXrayJson(fallbackXrayJson, nativeBinaryPort, parsed)
                    } else {
                        val root = JSONObject(fallbackXrayJson)
                        val injected = PsiphonChainBridge.injectPsiphonOnlyOutbound(root, parsed, appContext)
                        if (!injected) {
                            CoreBridge.lastError = "Psiphon-Only core failed to start (blocked direct fallback)"
                            AppLogger.log("ERROR: ${CoreBridge.lastError}")
                            isAetherActive = false
                            stopAether()
                            return false
                        }
                        updatedJson = root.toString()
                    }
                    activeEndpointText = "127.0.0.1:$bindPort (Psiphon-Only)"
                } else {
                    val (peerIp, peerPort) = resolveOrScanEndpoint(appContext, parsed)
                    val nativeBinaryPort = tryStartNativeAetherBinary(parsed, scanOpts)

                    if (nativeBinaryPort > 0) {
                        usingNativeAether = true
                        targetNativePort = nativeBinaryPort
                        updatedJson = buildAetherBridgeXrayJson(fallbackXrayJson, nativeBinaryPort, parsed)
                        val overlayTag = when {
                            parsed.aetherTorMode == "tor-only" -> "Tor-Only"
                            parsed.aetherPsiphonMode == "psiphon-reverse" && parsed.aetherTorMode == "tor" -> "Psiphon➔MASQUE➔Tor"
                            parsed.aetherTorMode == "tor-reverse" && parsed.aetherPsiphonMode in listOf("masque-psiphon", "warp-psiphon") -> "Tor➔MASQUE➔Psiphon"
                            parsed.aetherTorMode == "tor-reverse" -> "Tor➔MASQUE"
                            parsed.aetherTorMode == "tor" -> "Aether➔Tor"
                            parsed.aetherPsiphonMode == "psiphon-reverse" -> "Psiphon➔MASQUE"
                            parsed.aetherPsiphonMode in listOf("masque-psiphon", "warp-psiphon") -> "Aether➔Psiphon"
                            else -> formatEndpointDisplay(peerIp, peerPort)
                        }
                        activeEndpointText = "127.0.0.1:$nativeBinaryPort ($overlayTag)"
                    } else {
                        AppLogger.log("WARN: libaether.so binary not available; using Xray WireGuard fallback")
                        val fallbackCfg = parsed.copy(
                            server = if (isMasqueOnlyIp(peerIp)) "162.159.192.1" else peerIp,
                            port = if (isMasqueOnlyIp(peerIp) || peerPort == 443) 2408 else peerPort
                        )
                        updatedJson = ConfigGenerator.buildCoreJson(
                            parsed = fallbackCfg,
                            bypassIran = CoreBridge.bypassDomestic,
                            minimal = false,
                            enableTun = tunFd > 0,
                            forPingTest = false,
                            serverResolvedIp = fallbackCfg.server
                        )
                        activeEndpointText = formatEndpointDisplay(fallbackCfg.server, fallbackCfg.port)
                    }
                }
            }
            AppLogger.log("Aether Engine (${getVersion()}) starting [Endpoint=$activeEndpointText, fd=$tunFd]")
            val ok = CoreBridge.runXrayInternal(updatedJson, tunFd, isSingBoxMode = false)
            activeSocksPort = if (ok && usingNativeAether) targetNativePort else 0
            isAetherActive = ok && usingNativeAether
            if (!ok) stopAether()
            ok
        } catch (e: Throwable) {
            AppLogger.log("AetherBridge error: ${e.message}")
            isAetherActive = false
            stopAether()
            false
        }
    }

    private fun clearBadLastConnFiles(aetherDataDir: File, clearAll: Boolean = false) {
        try {
            aetherDataDir.listFiles()?.forEach { f ->
                if (f.isFile && f.name.contains("lastconn", ignoreCase = true) && f.name.endsWith(".toml", ignoreCase = true)) {
                    val txt = try { f.readText() } catch (_: Throwable) { "" }
                    if (clearAll || txt.contains(":8443") || txt.contains(":2053") || txt.contains(":2083") || txt.contains(":2087") || txt.contains(":2096")) {
                        f.delete()
                        AppLogger.log("AETHER: Cleared stale gateway cache ${f.name}")
                    }
                }
            }
        } catch (_: Throwable) {}
    }

    /**
     * PattNG-style readiness probe: verifies the loopback listener actually answers a real SOCKS5
     * no-auth greeting ([0x05, 0x01, 0x00] -> [0x05, 0x00]) rather than merely sitting in TCP backlog.
     */
    private fun answersSocks5Greeting(port: Int): Boolean {
        var testSock: Socket? = null
        return try {
            testSock = Socket()
            testSock.connect(InetSocketAddress("127.0.0.1", port), 180)
            testSock.soTimeout = 250
            testSock.getOutputStream().apply {
                write(byteArrayOf(0x05, 0x01, 0x00))
                flush()
            }
            val resp = ByteArray(2)
            val inp = testSock.getInputStream()
            val r1 = inp.read(resp, 0, 2)
            r1 == 2 && resp[0] == 0x05.toByte() && resp[1] == 0x00.toByte()
        } catch (_: Throwable) {
            false
        } finally {
            try { testSock?.close() } catch (_: Throwable) {}
        }
    }

    private fun waitForLocalSocksReady(
        proc: Process,
        port: Int,
        maxWaitMs: Long = 7500L,
        needsPsiphonWord: Boolean = false,
        psiphonWordSeen: AtomicBoolean = AtomicBoolean(true)
    ): Boolean {
        val start = System.currentTimeMillis()
        while (proc.isAlive && (System.currentTimeMillis() - start) < maxWaitMs) {
            if ((!needsPsiphonWord || psiphonWordSeen.get()) && answersSocks5Greeting(port)) {
                return true
            }
            try { Thread.sleep(180) } catch (_: Throwable) { break }
        }
        return false
    }

    private fun launchAetherBinaryWithArgs(
        bin: File,
        cliArgs: List<String>,
        ctx: Context,
        aetherDataDir: File,
        nativeDir: File,
        socksPort: Int,
        parsed: ParsedConfig? = null
    ): Pair<Process?, String> {
        val args = mutableListOf(bin.absolutePath)
        args.addAll(cliArgs)
        AppLogger.log("Executing Aether CLI: aether " + cliArgs.joinToString(" "))

        val pb = ProcessBuilder(args)
        configureAetherEnvironment(pb, ctx, aetherDataDir, nativeDir, parsed = parsed)
        pb.redirectErrorStream(true)

        val needsPsiphonWord = "--psiphon" in cliArgs || "--psiphon-only" in cliArgs
        val psiphonWordSeen = AtomicBoolean(!needsPsiphonWord)
        val noEchKeySeen = AtomicBoolean(false)
        activeTorStatus = ""

        val proc = pb.start()
        val firstOutput = StringBuffer()
        Thread {
            try {
                proc.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { line ->
                        if (line.isNotBlank()) {
                            if (firstOutput.length < 1536) firstOutput.append(line).append('\n')
                            if (line.contains("psiphon is ready", ignoreCase = true)) {
                                psiphonWordSeen.set(true)
                            }
                            if (line.contains("ECH is on but there is no ECH key", ignoreCase = true)) {
                                noEchKeySeen.set(true)
                            }
                            if (line.contains("tor", ignoreCase = true)) {
                                val cleanMsg = line.substringAfter("]").trim().ifBlank { line.trim() }
                                if (cleanMsg.contains("bootstrap", true) ||
                                    cleanMsg.contains("bridge", true) ||
                                    cleanMsg.contains("ready", true) ||
                                    cleanMsg.contains("relay", true) ||
                                    cleanMsg.contains("circuit", true)
                                ) {
                                    activeTorStatus = cleanMsg.take(120)
                                }
                            }
                            if (line.contains("connect-ip status 400", true) || line.contains("no longer accepts", true)) {
                                clearBadLastConnFiles(aetherDataDir, clearAll = true)
                            }
                            if (line.contains("connect-ip status 401", true) || line.contains("connect-ip status 403", true) || line.contains("invalid masque", true)) {
                                clearBadLastConnFiles(aetherDataDir, clearAll = true)
                                try {
                                    val mFile = File(aetherDataDir, "aether-masque.toml")
                                    if (mFile.isFile) {
                                        mFile.delete()
                                        AppLogger.log("AETHER: Cleared rejected aether-masque.toml so next connect registers fresh identity")
                                    }
                                } catch (_: Throwable) {}
                            }
                            AppLogger.log("[AETHER] $line")
                        }
                    }
                }
            } catch (_: Throwable) {}
        }.apply {
            isDaemon = true
            name = "AetherLogReader"
            start()
        }

        val socksReady = waitForLocalSocksReady(proc, socksPort, 7500L, needsPsiphonWord, psiphonWordSeen)
        val outSnap = firstOutput.toString()
        val hasCliError = outSnap.contains("unexpected argument", true) ||
            outSnap.contains("unrecognized", true) ||
            outSnap.contains("unknown option", true) ||
            outSnap.contains("invalid value", true)
        if (noEchKeySeen.get()) {
            CoreBridge.lastError = "Aether stopped: ECH enabled but no ECH key could be fetched"
        }
        return when {
            proc.isAlive && !hasCliError && !noEchKeySeen.get() -> {
                if (!socksReady) {
                    AppLogger.log("AETHER: Process running & validating tunnel in background (port $socksPort will open once validated)")
                } else {
                    AppLogger.log("AETHER: SOCKS5 listener verified ready on 127.0.0.1:$socksPort")
                }
                proc to ""
            }
            else -> {
                try { proc.destroyForcibly() } catch (_: Throwable) {}
                null to outSnap
            }
        }
    }

    private fun tryStartNativeAetherBinary(
        parsed: ParsedConfig,
        scanOpts: AetherScanOptions,
        upstreamPort: Int = 0
    ): Int {
        val ctx = appContext ?: return 0
        return try {
            val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
            val jniBin = File(nativeDir, "libaether.so").also {
                if (it.exists()) try { it.setExecutable(true) } catch (_: Throwable) {}
            }
            val downloadedDir = File(ctx.filesDir, "cores/aether")
            // Android 10+ (API 29+) SELinux W^X blocks execve() inside app filesDir -> prefer jniLibs/libaether.so
            val downloadedBin = if (android.os.Build.VERSION.SDK_INT < 29) {
                downloadedDir.listFiles()?.firstOrNull {
                    it.isFile && !it.name.endsWith(".zip", true) && !it.name.endsWith(".tar.gz", true) && !it.name.endsWith(".dat", true)
                }?.also { try { it.setExecutable(true) } catch (_: Throwable) {} }
            } else {
                try { if (downloadedDir.exists()) downloadedDir.deleteRecursively() } catch (_: Throwable) {}
                null
            }
            val candidates = listOfNotNull(jniBin, downloadedBin).filter { it.exists() && it.length() > 100_000L }
            if (candidates.isEmpty()) {
                AppLogger.log("AETHER: libaether.so not found in ${nativeDir.absolutePath}")
                return 0
            }

            val aetherDataDir = File(ctx.filesDir, "aether-data").apply { mkdirs() }
            clearBadLastConnFiles(aetherDataDir, clearAll = !isBlankOrAutoHost(parsed.server))
            val isPsiOnly = isPsiphonOnlyConfig(parsed)
            val baseBindPort = if (isPsiOnly) (parsed.port.takeIf { it in 1024..65535 } ?: 10820) else 10819
            val targetSocksPort = resolveTargetSocksPort(parsed)
            val resolvedApiAddr = if (!isPsiOnly && !isTorOnlyConfig(parsed) && parsed.aetherCommand.isBlank() && upstreamPort == 0) {
                val effIp = parsed.aetherIpVersion.takeIf { it in IP_VERSIONS } ?: scanOpts.ipVersion
                val ipFlagHint = when {
                    parsed.server.contains(":") -> "-6"
                    effIp.equals("IPv6", true) -> "-6"
                    effIp.equals("IPv4", true) -> "-4"
                    else -> "--dual"
                }
                val modeLow = parsed.mode.lowercase()
                val reqProtoFlag = when (modeLow) {
                    "wg", "wireguard" -> "--wg"
                    "wiw", "warp-in-warp" -> "--gool-classic"
                    "mim", "masque-in-masque" -> "--mim"
                    "gool", "wg-over-masque" -> "--gool"
                    else -> "--masque"
                }
                if (!hasExistingIdentityForMode(aetherDataDir, reqProtoFlag)) {
                    pickFastestReachableWarpApiAddress(ipFlagHint)
                } else {
                    if (ipFlagHint == "-6") "[2606:4700:7::a29f:8969]:443" else "162.159.137.105:443"
                }
            } else ""

            val primaryArgs = buildPattNgCommandArgs(parsed, scanOpts, baseBindPort, resolvedApiAddr, upstreamPort)
            for (bin in candidates) {
                try {
                    val (proc1, err1) = launchAetherBinaryWithArgs(bin, primaryArgs, ctx, aetherDataDir, nativeDir, targetSocksPort, parsed)
                    if (proc1 != null) {
                        aetherProcess = proc1
                        return targetSocksPort
                    }
                    if (!isPsiOnly && parsed.aetherCommand.isBlank() && (err1.contains("unexpected argument", true) || err1.contains("unrecognized", true) || err1.contains("unknown option", true) || err1.contains("invalid value", true) || err1.isBlank())) {
                        AppLogger.log("AETHER: Retrying ${bin.name} with minimal Aether CLI flags...")
                        val upstreamArgs = buildUpstreamAetherCommandArgs(parsed, scanOpts, baseBindPort, resolvedApiAddr, upstreamPort)
                        val (proc2, _) = launchAetherBinaryWithArgs(bin, upstreamArgs, ctx, aetherDataDir, nativeDir, targetSocksPort, parsed)
                        if (proc2 != null) {
                            aetherProcess = proc2
                            return targetSocksPort
                        }
                    }
                } catch (binErr: Throwable) {
                    AppLogger.log("AETHER: Failed launching ${bin.absolutePath}: ${binErr.message}")
                }
            }
            0
        } catch (e: Throwable) {
            AppLogger.log("Aether process launch error: ${e.message}")
            0
        }
    }

    /**
     * PattNG-style orphan reaper: libaether.so spawns liblyrebird.so (Tor PT) and libpsiphon-tunnel-core.so
     * as child processes; killing libaether.so alone can leave those helpers holding sockets or datastore locks.
     */
    private fun reapOrphanHelperProcesses() {
        val ctx = appContext ?: return
        try {
            val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
            val helperPaths = setOf(
                File(nativeDir, "liblyrebird.so").absolutePath,
                File(nativeDir, "libpsiphon-tunnel-core.so").absolutePath
            )
            val entries = File("/proc").listFiles() ?: return
            for (entry in entries) {
                val pid = entry.name.toIntOrNull() ?: continue
                val cmdFile = File(entry, "cmdline")
                val argv0 = try {
                    cmdFile.readBytes().toString(Charsets.UTF_8).substringBefore('\u0000')
                } catch (_: Throwable) { "" }
                if (argv0 in helperPaths) {
                    try {
                        android.os.Process.killProcess(pid)
                        AppLogger.log("AETHER: Reaped helper process pid=$pid (${File(argv0).name})")
                    } catch (_: Throwable) {}
                }
            }
        } catch (_: Throwable) {}
    }

    @Synchronized
    fun stopAether() {
        isAetherActive = false
        activeSocksPort = 0
        activeTorStatus = ""
        val p = aetherProcess
        aetherProcess = null
        if (p != null) {
            try {
                p.destroy()
                if (!p.waitFor(400L, TimeUnit.MILLISECONDS)) {
                    p.destroyForcibly()
                }
            } catch (_: Throwable) {
                try { p.destroyForcibly() } catch (_: Throwable) {}
            }
        }
        reapOrphanHelperProcesses()
    }

    private fun deriveX25519Pub(priv32: ByteArray): ByteArray {
        val p = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
        val a24 = BigInteger.valueOf(121665)
        val k = priv32.copyOf(32)
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = ((k[31].toInt() and 127) or 64).toByte()
        val rev = ByteArray(33)
        for (i in 0 until 32) rev[32 - i] = k[i]
        val scalar = BigInteger(rev)
        var x1 = BigInteger.valueOf(9)
        var x2 = BigInteger.ONE; var z2 = BigInteger.ZERO
        var x3 = x1; var z3 = BigInteger.ONE; var swap = 0
        for (t in 254 downTo 0) {
            val kt = if (scalar.testBit(t)) 1 else 0
            if ((swap xor kt) == 1) { val tx = x2; x2 = x3; x3 = tx; val tz = z2; z2 = z3; z3 = tz }
            swap = kt
            val a = x2.add(z2).mod(p); val aa = a.multiply(a).mod(p)
            val b = x2.subtract(z2).add(p).mod(p); val bb = b.multiply(b).mod(p)
            val e = aa.subtract(bb).add(p).mod(p)
            val c = x3.add(z3).mod(p); val d = x3.subtract(z3).add(p)
            val da = d.multiply(a).mod(p); val cb = c.multiply(b).mod(p)
            x3 = da.add(cb).mod(p).let { it.multiply(it).mod(p) }
            z3 = x1.multiply(da.subtract(cb).add(p).mod(p).let { it.multiply(it).mod(p) }).mod(p)
            x2 = aa.multiply(bb).mod(p)
            z2 = e.multiply(aa.add(a24.multiply(e)).mod(p)).mod(p)
        }
        if (swap == 1) { val tx = x2; x2 = x3; x3 = tx; val tz = z2; z2 = z3; z3 = tz }
        val uOut = x2.multiply(z2.modPow(p.subtract(BigInteger.valueOf(2)), p)).mod(p)
        val be = uOut.toByteArray(); val outLe = ByteArray(32)
        for (i in be.indices) { val idx = be.size - 1 - i; if (idx in 0..31) outLe[idx] = be[i] }
        return outLe
    }

    fun generateKeyPairBase64(): Pair<String, String> {
        val priv = ByteArray(32).also { secureRandom.nextBytes(it) }
        priv[0] = (priv[0].toInt() and 248).toByte()
        priv[31] = ((priv[31].toInt() and 127) or 64).toByte()
        val pub = deriveX25519Pub(priv)
        return Base64.encodeToString(priv, Base64.NO_WRAP) to Base64.encodeToString(pub, Base64.NO_WRAP)
    }

    /**
     * TLS Record-Layer + TCP ClientHello Fragmenter (Android 15-17 Post-Quantum ClientHello safe!).
     * Splits the ENTIRE first TLS Handshake record into 24-byte valid TLS handshake records flushed separately.
     */
    private class FragmentedOutputStream(out: OutputStream) : FilterOutputStream(out) {
        private var fragmentedFirstRecord = false
        private val recBuf = ByteArrayOutputStream()

        override fun write(b: ByteArray, off: Int, len: Int) {
            if (len <= 0) return
            if (!fragmentedFirstRecord) {
                recBuf.write(b, off, len)
                val acc = recBuf.toByteArray()
                if (acc.size >= 5) {
                    val recType = acc[0].toInt() and 0xFF
                    val recMajor = acc[1].toInt() and 0xFF
                    val recMinor = acc[2].toInt() and 0xFF
                    val recLen = ((acc[3].toInt() and 0xFF) shl 8) or (acc[4].toInt() and 0xFF)
                    if (recType == 0x16 && recMajor == 0x03 && recLen in 40..16384) {
                        if (acc.size < 5 + recLen) return
                        fragmentedFirstRecord = true
                        val payloadEnd = 5 + recLen
                        var pos = 5
                        while (pos < payloadEnd) {
                            val chunkLen = minOf(24, payloadEnd - pos)
                            val rec = ByteArray(5 + chunkLen)
                            rec[0] = 0x16
                            rec[1] = 0x03
                            rec[2] = recMinor.toByte()
                            rec[3] = ((chunkLen shr 8) and 0xFF).toByte()
                            rec[4] = (chunkLen and 0xFF).toByte()
                            System.arraycopy(acc, pos, rec, 5, chunkLen)
                            out.write(rec)
                            out.flush()
                            pos += chunkLen
                            if (pos < payloadEnd) try { Thread.sleep(2) } catch (_: Throwable) {}
                        }
                        if (acc.size > payloadEnd) {
                            out.write(acc, payloadEnd, acc.size - payloadEnd)
                            out.flush()
                        }
                        recBuf.reset()
                        return
                    } else {
                        fragmentedFirstRecord = true
                        var pos = 0
                        while (pos < acc.size) {
                            val step = minOf(16, acc.size - pos)
                            out.write(acc, pos, step)
                            out.flush()
                            pos += step
                            if (pos < acc.size) try { Thread.sleep(2) } catch (_: Throwable) {}
                        }
                        recBuf.reset()
                        return
                    }
                }
                return
            }
            out.write(b, off, len)
        }

        override fun flush() {
            if (!fragmentedFirstRecord && recBuf.size() > 0) {
                val acc = recBuf.toByteArray()
                if (acc.size != 5 || (acc[0].toInt() and 0xFF) != 0x16) {
                    fragmentedFirstRecord = true
                    out.write(acc)
                    recBuf.reset()
                }
            }
            out.flush()
        }
    }

    private fun findBytes(haystack: ByteArray, needle: ByteArray, startIdx: Int = 0): Int {
        if (needle.isEmpty() || haystack.size < needle.size) return -1
        outer@ for (i in startIdx..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }

    private fun decodeHttpResponseBytes(rawBytes: ByteArray): Pair<Int, String> {
        val sepBytes = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte(), '\r'.code.toByte(), '\n'.code.toByte())
        val crlf = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte())
        val headerEnd = findBytes(rawBytes, sepBytes, 0)
        if (headerEnd < 0) return 0 to ""
        val headersPart = String(rawBytes, 0, headerEnd, Charsets.ISO_8859_1)
        val statusCode = headersPart.lineSequence().firstOrNull().orEmpty().split(" ").getOrNull(1)?.toIntOrNull() ?: 0
        val bodyStart = headerEnd + 4
        if (!headersPart.lowercase().contains("transfer-encoding: chunked")) {
            return statusCode to String(rawBytes, bodyStart, rawBytes.size - bodyStart, Charsets.UTF_8).trim()
        }
        val out = java.io.ByteArrayOutputStream()
        var pos = bodyStart
        while (pos < rawBytes.size) {
            val lineEnd = findBytes(rawBytes, crlf, pos)
            if (lineEnd < 0) break
            val sizeHex = String(rawBytes, pos, lineEnd - pos, Charsets.ISO_8859_1).substringBefore(";").trim()
            val chunkSize = sizeHex.toIntOrNull(16) ?: break
            if (chunkSize == 0) break
            val dataStart = lineEnd + 2
            val take = chunkSize.coerceAtMost((rawBytes.size - dataStart).coerceAtLeast(0))
            out.write(rawBytes, dataStart, take)
            pos = (dataStart + take + 2).coerceAtMost(rawBytes.size)
        }
        return statusCode to String(out.toByteArray(), Charsets.UTF_8).trim()
    }

    private fun parseWarpRegResponseJson(cleanBody: String, connectHint: String): AetherWarpAccount? {
        return try {
            val jsonStart = cleanBody.indexOf('{')
            val jsonEnd = cleanBody.lastIndexOf('}')
            if (jsonStart < 0 || jsonEnd <= jsonStart) return null
            val root = JSONObject(cleanBody.substring(jsonStart, jsonEnd + 1))
            val cfgObj = root.optJSONObject("config") ?: root
            val iface = cfgObj.optJSONObject("interface")?.optJSONObject("addresses")
            val rawV4 = iface?.optString("v4", "")?.trim().orEmpty().substringBefore("/")
            val cleanV4 = if (IPV4_REGEX.matches(rawV4)) rawV4 else ""
            if (cleanV4.isEmpty() && !cfgObj.has("client_id")) return null
            val v4Final = cleanV4.ifBlank { "172.16.0.2" }
            val rawV6 = iface?.optString("v6", "")?.trim().orEmpty().substringBefore("/")
            val cleanV6 = if (rawV6.contains(":") && !rawV6.contains("v6")) rawV6 else ""
            val addrs = if (cleanV6.isNotBlank()) "$v4Final/32, $cleanV6/128" else "$v4Final/32"
            val peerObj = cfgObj.optJSONArray("peers")?.optJSONObject(0)
            val peerPub = peerObj?.optString("public_key", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")?.trim().orEmpty()
            val clientIdB64 = cfgObj.optString("client_id", "").trim()
            val reservedStr = if (clientIdB64.isNotBlank()) {
                val b = Base64.decode(clientIdB64, Base64.DEFAULT)
                if (b.size >= 3) "${b[0].toInt() and 0xFF},${b[1].toInt() and 0xFF},${b[2].toInt() and 0xFF}" else "0,0,0"
            } else "0,0,0"
            AetherWarpAccount(
                privateKey = "",
                peerPublicKey = peerPub.ifBlank { "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" },
                tunnelAddresses = addrs,
                reservedBytes = reservedStr,
                endpointHost = connectHint,
                endpointPort = 443,
                isOnlineRegistered = true
            )
        } catch (_: Throwable) {
            null
        }
    }

    private fun buildWarpRegPayload(pubB64: String): String {
        val isoFmt = java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", java.util.Locale.US).apply {
            timeZone = java.util.TimeZone.getTimeZone("UTC")
        }
        val tosNow = isoFmt.format(java.util.Date(System.currentTimeMillis() - 60_000L))
        val fcmId = ByteArray(11).also { secureRandom.nextBytes(it) }.let {
            Base64.encodeToString(it, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        }
        return JSONObject().apply {
            put("key", pubB64)
            put("install_id", fcmId)
            put("fcm_token", "$fcmId:APA91b" + Base64.encodeToString(ByteArray(24).also { secureRandom.nextBytes(it) }, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP))
            put("tos", tosNow)
            put("model", "Pixel 8")
            put("serial_number", fcmId)
            put("type", "Android")
            put("os_version", "14")
            put("locale", "en_US")
            put("warp_enabled", true)
        }.toString()
    }

    private val sharedWarpRegHttpClient: OkHttpClient by lazy {
        OkHttpClient.Builder().build()
    }

    private fun registerWarpViaOkHttp(apiHost: String, pubB64: String, viaSocks: Boolean): AetherWarpAccount? {
        val bodyJson = buildWarpRegPayload(pubB64)
        val mediaType = "application/json; charset=UTF-8".toMediaType()
        val dohDns = object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                val dohIp = DnsCleanResolver.resolveDohIp(hostname)
                if (!dohIp.isNullOrBlank()) {
                    try { return listOf(InetAddress.getByName(dohIp)) } catch (_: Throwable) {}
                }
                return Dns.SYSTEM.lookup(hostname)
            }
        }
        val builder = sharedWarpRegHttpClient.newBuilder()
            .connectTimeout(5, TimeUnit.SECONDS)
            .readTimeout(6, TimeUnit.SECONDS)
            .dns(dohDns)
        if (viaSocks) {
            builder.proxy(java.net.Proxy(java.net.Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", CoreBridge.getActiveSocks5Port())))
        }
        val client = builder.build()
        for (apiPath in listOf("/v0a4005/reg", "/v0a2158/reg", "/v0/reg")) {
            try {
                val req = Request.Builder()
                    .url("https://$apiHost$apiPath")
                    .post(bodyJson.toRequestBody(mediaType))
                    .header("User-Agent", "okhttp/3.12.1")
                    .header("CF-Client-Version", "a-6.30-4005")
                    .header("Accept", "application/json")
                    .build()
                client.newCall(req).execute().use { resp ->
                    if (resp.isSuccessful) {
                        val txt = resp.body?.string().orEmpty()
                        parseWarpRegResponseJson(txt, apiHost)?.let { return it }
                    }
                }
            } catch (_: Throwable) {}
        }
        return null
    }

    private fun registerWarpApiCall(
        connectIp: String,
        sniName: String,
        httpHost: String,
        pubB64: String,
        fragmentHello: Boolean
    ): AetherWarpAccount? {
        val apiPaths = listOf("/v0a4005/reg", "/v0a2158/reg", "/v0/reg")
        val bodyBytes = buildWarpRegPayload(pubB64).toByteArray(Charsets.UTF_8)

        for (apiPath in apiPaths) {
            var rawSock: Socket? = null
            var sslSock: SSLSocket? = null
            try {
                rawSock = Socket()
                rawSock.tcpNoDelay = true
                activeVpnService?.let { svc -> try { svc.protect(rawSock) } catch (_: Throwable) {} }
                rawSock.connect(InetSocketAddress(InetAddress.getByName(connectIp), 443), 2600)
                rawSock.soTimeout = 3500

                val baseSock = if (fragmentHello) {
                    object : Socket() {
                        override fun getInputStream() = rawSock.getInputStream()
                        override fun getOutputStream() = FragmentedOutputStream(rawSock.getOutputStream())
                        override fun close() = rawSock.close()
                        override fun isConnected() = rawSock.isConnected
                        override fun isClosed() = rawSock.isClosed
                        override fun getInetAddress() = rawSock.inetAddress
                        override fun getPort() = rawSock.port
                        override fun getLocalAddress() = rawSock.localAddress
                        override fun getLocalPort() = rawSock.localPort
                        override fun getRemoteSocketAddress() = rawSock.remoteSocketAddress
                        override fun getLocalSocketAddress() = rawSock.localSocketAddress
                        override fun setSoTimeout(timeout: Int) { rawSock.soTimeout = timeout }
                        override fun getSoTimeout() = rawSock.soTimeout
                        override fun setTcpNoDelay(on: Boolean) { rawSock.tcpNoDelay = on }
                        override fun getTcpNoDelay() = rawSock.tcpNoDelay
                    }
                } else rawSock

                val factory = SSLContext.getDefault().socketFactory as SSLSocketFactory
                sslSock = factory.createSocket(baseSock, sniName, 443, true) as SSLSocket
                val params = sslSock.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                params.applicationProtocols = arrayOf("http/1.1")
                try { params.serverNames = listOf(SNIHostName(sniName)) } catch (_: Throwable) {}
                sslSock.sslParameters = params
                sslSock.startHandshake()

                val req = "POST $apiPath HTTP/1.1\r\n" +
                    "Host: $httpHost\r\n" +
                    "User-Agent: okhttp/3.12.1\r\n" +
                    "CF-Client-Version: a-6.30-4005\r\n" +
                    "Content-Type: application/json; charset=UTF-8\r\n" +
                    "Accept: application/json\r\n" +
                    "Content-Length: ${bodyBytes.size}\r\n" +
                    "Connection: close\r\n\r\n"
                val out = sslSock.getOutputStream()
                out.write(req.toByteArray(Charsets.UTF_8))
                out.write(bodyBytes)
                out.flush()

                val bos = java.io.ByteArrayOutputStream()
                val rBuf = ByteArray(4096)
                val maxRead = 128 * 1024
                var totalRead = 0
                sslSock.getInputStream().use { inp ->
                    while (totalRead < maxRead) {
                        val r = inp.read(rBuf, 0, minOf(rBuf.size, maxRead - totalRead))
                        if (r <= 0) break
                        bos.write(rBuf, 0, r)
                        totalRead += r
                    }
                }
                val (statusCode, cleanBody) = decodeHttpResponseBytes(bos.toByteArray())
                if (statusCode in 200..299) {
                    parseWarpRegResponseJson(cleanBody, connectIp)?.let { return it }
                }
            } catch (_: Throwable) {
            } finally {
                try { sslSock?.close() } catch (_: Throwable) {}
                try { rawSock?.close() } catch (_: Throwable) {}
            }
        }
        return null
    }

    fun fetchWarpCredentialsAdvanced(req: AetherWarpKeyRequest): AetherWarpAccount {
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        val isTwoHop = req.identity in listOf(
            AetherKeyIdentity.WARP_IN_WARP,
            AetherKeyIdentity.MASQUE_IN_MASQUE,
            AetherKeyIdentity.WG_OVER_MASQUE
        )
        val isMasqueTransport = req.identity != AetherKeyIdentity.WIREGUARD
        val defaultHost = if (isMasqueTransport) "162.159.198.74" else "162.159.192.1"
        val defaultPort = if (isMasqueTransport) 443 else 2408
        val defaultPeerPub = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

        val (privB64, pubB64) = generateKeyPairBase64()
        val (innerPrivB64, innerPubB64) = if (isTwoHop) generateKeyPairBase64() else ("" to "")

        if (req.echEnabled) {
            val echDomain = req.echDomain.trim().ifBlank { "cloudflare-ech.com" }
            val echKey = fetchEchConfigBase64(echDomain, 2200)
            if (echKey.isNullOrBlank()) {
                AppLogger.log("AETHER ECH: No usable ECH key retrieved for $echDomain. Aborting WARP API key request.")
                return AetherWarpAccount(
                    privateKey = "", innerPrivateKey = "", peerPublicKey = defaultPeerPub,
                    tunnelAddresses = "172.16.0.2/32", reservedBytes = "",
                    endpointHost = defaultHost, endpointPort = defaultPort,
                    isOnlineRegistered = false,
                    statusMessage = if (isFa) "\u2717 \u06a9\u0644\u06cc\u062f ECH \u0645\u0639\u062a\u0628\u0631 \u0628\u0631\u0627\u06cc $echDomain \u06cc\u0627\u0641\u062a \u0646\u0634\u062f" else "\u2717 No valid ECH key found for $echDomain"
                )
            }
        }

        val targetApiHost = req.apiHost.takeUnless { it.equals("Default", true) }?.trim().orEmpty().ifBlank { "api.cloudflareclient.com" }
        val isTunnelUp = com.example.vpnclient.service.TunnelVpnService.isVpnActive || com.example.vpnclient.service.TunnelVpnService.isProxyOnlyActive

        fun registerSinglePublicKey(targetPub: String): Pair<AetherWarpAccount?, String> {
            if (isTunnelUp) {
                registerWarpViaOkHttp(targetApiHost, targetPub, viaSocks = true)?.let { return it to "SOCKS5" }
            }
            registerWarpViaOkHttp(targetApiHost, targetPub, viaSocks = false)?.let { return it to "DoH" }

            val explicitAddr = req.apiAddress.takeUnless { it.equals("Default", true) }?.trim()
            val sni = req.apiSni.takeUnless { it.equals("Default", true) }?.trim().orEmpty().ifBlank { targetApiHost }
            val apiIps = mutableListOf<String>()
            DnsCleanResolver.resolveDohIp(explicitAddr ?: targetApiHost)?.let { apiIps.add(it) }
            apiIps.addAll(listOf("162.159.137.105", "162.159.138.105", "162.159.135.42", "104.18.2.161", "172.64.155.209", "188.114.96.3"))
            for (ip in apiIps.distinct()) {
                registerWarpApiCall(ip, sni, targetApiHost, targetPub, req.fragmentClientHello)?.let { return it to "Frag/$ip" }
            }
            return null to ""
        }

        val (outerReg, viaTag) = registerSinglePublicKey(pubB64)
        if (outerReg != null) {
            var innerOk = !isTwoHop
            if (isTwoHop && innerPubB64.isNotBlank()) {
                val (innerReg, _) = registerSinglePublicKey(innerPubB64)
                innerOk = (innerReg != null)
            }
            if (isTwoHop && !innerOk) {
                return AetherWarpAccount(
                    privateKey = privB64, innerPrivateKey = "", peerPublicKey = outerReg.peerPublicKey,
                    tunnelAddresses = outerReg.tunnelAddresses, reservedBytes = outerReg.reservedBytes,
                    endpointHost = defaultHost, endpointPort = defaultPort,
                    isOnlineRegistered = false,
                    statusMessage = if (isFa) "\u2717 \u06a9\u0644\u06cc\u062f \u0627\u0648\u0644 \u062b\u0628\u062a \u0634\u062f \u0627\u0645\u0627 \u062b\u0628\u062a \u06a9\u0644\u06cc\u062f \u062f\u0648\u0645 (Hop 2) \u0646\u0627\u0645\u0648\u0641\u0642 \u0628\u0648\u062f\u061b \u062f\u0648\u0628\u0627\u0631\u0647 \u062a\u0644\u0627\u0634 \u06a9\u0646\u06cc\u062f" else "\u2717 Outer key registered, but Inner (Hop 2) registration failed; please retry"
                )
            }
            val hopLabel = if (isTwoHop) " (Outer + Inner)" else ""
            AppLogger.log("AETHER KEY-GEN [${req.identity.label}$hopLabel]: REAL Online Registered via $viaTag (Reserved=${outerReg.reservedBytes}, IP=${outerReg.tunnelAddresses})")
            val completed = outerReg.copy(
                privateKey = privB64,
                innerPrivateKey = if (isTwoHop) innerPrivB64 else "",
                endpointHost = defaultHost,
                endpointPort = defaultPort,
                isOnlineRegistered = true,
                statusMessage = if (isFa) {
                    "\u2713 \u06a9\u0644\u06cc\u062f \u0648\u0627\u0642\u0639\u06cc ${req.identity.label}$hopLabel \u062b\u0628\u062a \u0634\u062f ($viaTag) • Reserved: [${outerReg.reservedBytes}]"
                } else {
                    "\u2713 REAL ${req.identity.label}$hopLabel registered ($viaTag) • Reserved: [${outerReg.reservedBytes}]"
                }
            )
            saveRegisteredWarpKey(appContext, "${req.identity.label} [${outerReg.reservedBytes}]", completed)
            return completed
        }

        AppLogger.log("AETHER KEY-GEN [${req.identity.label}]: All real Cloudflare API registration attempts failed")
        return AetherWarpAccount(
            privateKey = "", innerPrivateKey = "", peerPublicKey = defaultPeerPub,
            tunnelAddresses = "172.16.0.2/32", reservedBytes = "",
            endpointHost = defaultHost, endpointPort = defaultPort,
            isOnlineRegistered = false,
            statusMessage = if (isFa) {
                "\u2717 \u0627\u062a\u0635\u0627\u0644 \u0628\u0647 API \u06a9\u0644\u0648\u062f\u0641\u0644\u0631 \u0628\u0631\u0627\u06cc \u062b\u0628\u062a \u06a9\u0644\u06cc\u062f \u0648\u0627\u0642\u0639\u06cc ${req.identity.label} \u0646\u0627\u0645\u0648\u0641\u0642 \u0628\u0648\u062f\u061b \u0628\u0627 VPN \u06cc\u0627 \u062a\u063a\u06cc\u06cc\u0631 \u0627\u06cc\u0646\u062a\u0631\u0646\u062a \u062f\u0648\u0628\u0627\u0631\u0647 \u062a\u0644\u0627\u0634 \u06a9\u0646\u06cc\u062f"
            } else {
                "\u2717 Could not reach Cloudflare API to register real ${req.identity.label} key; retry or connect VPN first"
            }
        )
    }
    @Volatile private var cachedWarpKeyPrefs: android.content.SharedPreferences? = null

    private fun getSecureWarpKeyPrefs(ctx: Context): android.content.SharedPreferences? {
        cachedWarpKeyPrefs?.let { return it }
        synchronized(this) {
            cachedWarpKeyPrefs?.let { return it }
            return try {
                val appCtx = ctx.applicationContext
                val masterKeyAlias = androidx.security.crypto.MasterKeys.getOrCreate(androidx.security.crypto.MasterKeys.AES256_GCM_SPEC)
                val enc = androidx.security.crypto.EncryptedSharedPreferences.create(
                    "aether_warp_keys_secure_v1",
                    masterKeyAlias,
                    appCtx,
                    androidx.security.crypto.EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    androidx.security.crypto.EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
                )
                // One-time migration from legacy plaintext prefs if present
                val legacyPrefs = appCtx.getSharedPreferences(PREFS_AETHER, Context.MODE_PRIVATE)
                val legacyJson = legacyPrefs.getString(KEY_SAVED_WARP_KEYS, null)
                if (!legacyJson.isNullOrBlank() && enc.getString(KEY_SAVED_WARP_KEYS, null).isNullOrBlank()) {
                    enc.edit().putString(KEY_SAVED_WARP_KEYS, legacyJson).apply()
                    legacyPrefs.edit().remove(KEY_SAVED_WARP_KEYS).apply()
                }
                cachedWarpKeyPrefs = enc
                enc
            } catch (e: Throwable) {
                AppLogger.log("AetherBridge: EncryptedSharedPreferences unavailable for WARP keys: ${e.message}")
                null
            }
        }
    }

    fun saveRegisteredWarpKey(context: Context?, label: String, account: AetherWarpAccount) {
        val ctx = context ?: appContext ?: return
        try {
            val prefs = getSecureWarpKeyPrefs(ctx) ?: return
            val arr = try { JSONArray(prefs.getString(KEY_SAVED_WARP_KEYS, "[]") ?: "[]") } catch (_: Throwable) { JSONArray() }
            val entry = JSONObject().apply {
                put("label", label)
                put("priv", account.privateKey)
                put("innerPriv", account.innerPrivateKey)
                put("pub", account.peerPublicKey)
                put("addrs", account.tunnelAddresses)
                put("res", account.reservedBytes)
            }
            val next = JSONArray().apply { put(entry) }
            for (i in 0 until arr.length().coerceAtMost(7)) {
                val old = arr.optJSONObject(i) ?: continue
                if (old.optString("priv") != account.privateKey) next.put(old)
            }
            prefs.edit().putString(KEY_SAVED_WARP_KEYS, next.toString()).apply()
        } catch (_: Throwable) {}
    }

    fun getSavedRegisteredWarpKeys(context: Context?): List<AetherWarpAccount> {
        val ctx = context ?: appContext ?: return emptyList()
        return try {
            val prefs = getSecureWarpKeyPrefs(ctx) ?: return emptyList()
            val arr = JSONArray(prefs.getString(KEY_SAVED_WARP_KEYS, "[]") ?: "[]")
            val out = mutableListOf<AetherWarpAccount>()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val priv = o.optString("priv", "")
                if (priv.isBlank()) continue
                out.add(
                    AetherWarpAccount(
                        privateKey = priv,
                        innerPrivateKey = o.optString("innerPriv", ""),
                        peerPublicKey = o.optString("pub", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="),
                        tunnelAddresses = o.optString("addrs", "172.16.0.2/32"),
                        reservedBytes = o.optString("res", "142,88,21"),
                        endpointHost = "162.159.198.74",
                        endpointPort = 443,
                        isOnlineRegistered = true,
                        statusMessage = o.optString("label", "Saved WARP Key #${i + 1}")
                    )
                )
            }
            out
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun fetchWarpCredentialsAntiFilter(isMasqueMode: Boolean): AetherWarpAccount {
        return fetchWarpCredentialsAdvanced(
            AetherWarpKeyRequest(
                identity = if (isMasqueMode) AetherKeyIdentity.MASQUE else AetherKeyIdentity.WIREGUARD,
                fragmentClientHello = true,
                echEnabled = false
            )
        )
    }
}