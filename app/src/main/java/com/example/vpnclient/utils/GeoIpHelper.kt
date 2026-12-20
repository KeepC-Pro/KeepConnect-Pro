package com.example.vpnclient.utils
import android.content.Context
import com.example.vpnclient.core.DnsCleanResolver
import com.example.vpnclient.parser.ConfigParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.net.URLDecoder
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

object GeoIpHelper {
  val GLOBE_EMOJI: String = String(Character.toChars(0x1F310))
  private const val PREFS_GEO_CACHE = "kpc_geoip_flag_cache"
  private const val DOMAIN_REFRESH_TTL_MS = 30L * 60_000L

  private val hostCountryCache = ConcurrentHashMap<String, String>()
  private val liveVerifiedHosts = ConcurrentHashMap<String, Boolean>()
  private val domainResolvedIpCache = ConcurrentHashMap<String, String>()
  private val domainLastCheckedMs = ConcurrentHashMap<String, Long>()
  private val hostIsIpv6Map = ConcurrentHashMap<String, Boolean>()
  private val serverEndpointCache = ConcurrentHashMap<String, String>()
  @Volatile private var appContext: Context? = null

  private val VALID_ISO_COUNTRIES = setOf(
    "DE", "NL", "US", "GB", "FR", "TR", "FI", "SE", "CA", "AE", "SG", "JP",
    "CH", "AT", "PL", "IT", "ES", "RU", "IN", "IR", "KR", "AU", "BR", "HK",
    "TW", "UA", "BG", "RO", "CZ", "HU", "IE", "NO", "DK", "BE", "PT", "GR",
    "CY", "GE", "AM", "AZ", "KZ", "IQ", "OM", "QA", "BH", "KW", "SA", "IL",
    "ZA", "MX", "AR", "CL", "MY", "TH", "VN", "ID", "PH", "PK", "EG", "EE",
    "LV", "LT", "SK", "SI", "HR", "RS", "MD", "AL", "IS", "LU", "MT", "NZ",
    "CO", "PE", "CR", "UY", "PA", "EC", "NG", "MA", "KE", "BA", "MK", "ME",
    "BY", "UZ", "BD", "LK", "NP", "KH", "TN", "DZ", "JO", "LB", "VE", "DO",
    "GT", "PR", "BO", "PY", "GH", "MU", "LI", "MC", "GI"
  )
  private val GENERIC_TLDS = setOf(
    "com", "net", "org", "io", "co", "me", "tv", "cc", "ws", "dev", "app",
    "xyz", "info", "biz", "top", "icu", "site", "online", "club", "live",
    "pro", "tech", "cloud", "store", "fun", "link", "work", "cfd", "sbs",
    "pw", "tk", "ml", "ga", "cf", "gq", "ovh", "host", "space", "website",
    "shop", "vip", "lol", "buzz", "monster", "click", "help", "pages", "workers"
  )
  private val COLO_TO_COUNTRY = mapOf(
    "FRA" to "DE", "MUC" to "DE", "BER" to "DE", "DUS" to "DE", "HAM" to "DE", "STR" to "DE",
    "AMS" to "NL", "RTM" to "NL",
    "LHR" to "GB", "MAN" to "GB", "EDI" to "GB",
    "CDG" to "FR", "MRS" to "FR", "LYS" to "FR",
    "IST" to "TR", "ADB" to "TR", "ESB" to "TR",
    "HEL" to "FI", "ARN" to "SE", "GOT" to "SE", "OSL" to "NO", "CPH" to "DK",
    "ZRH" to "CH", "GVA" to "CH", "VIE" to "AT",
    "WAW" to "PL", "PRG" to "CZ", "BUD" to "HU", "OTP" to "RO", "SOF" to "BG",
    "MXP" to "IT", "FCO" to "IT", "PMO" to "IT", "MAD" to "ES", "BCN" to "ES",
    "LIS" to "PT", "DUB" to "IE", "BRU" to "BE", "LUX" to "LU", "ATH" to "GR", "SKG" to "GR",
    "KBP" to "UA", "DME" to "RU", "LED" to "RU", "RIX" to "LV", "TLL" to "EE", "VNO" to "LT",
    "TBS" to "GE", "EVN" to "AM", "GYD" to "AZ", "ALA" to "KZ", "NQZ" to "KZ",
    "DXB" to "AE", "DOH" to "QA", "BAH" to "BH", "MCT" to "OM", "KWI" to "KW", "RUH" to "SA", "JED" to "SA",
    "BGW" to "IQ", "EBL" to "IQ", "LCA" to "CY", "TLV" to "IL", "CAI" to "EG",
    "SIN" to "SG", "NRT" to "JP", "KIX" to "JP", "ICN" to "KR", "HKG" to "HK", "TPE" to "TW",
    "KUL" to "MY", "BKK" to "TH", "CGK" to "ID", "MNL" to "PH", "SGN" to "VN", "HAN" to "VN",
    "BOM" to "IN", "DEL" to "IN", "MAA" to "IN", "BLR" to "IN", "KHI" to "PK", "LHE" to "PK",
    "SYD" to "AU", "MEL" to "AU", "BNE" to "AU", "PER" to "AU", "AKL" to "NZ",
    "YYZ" to "CA", "YVR" to "CA", "YUL" to "CA", "YYC" to "CA",
    "GRU" to "BR", "GIG" to "BR", "EZE" to "AR", "SCL" to "CL", "MEX" to "MX", "JNB" to "ZA", "CPT" to "ZA",
    "IAD" to "US", "EWR" to "US", "JFK" to "US", "LGA" to "US", "ORD" to "US", "ATL" to "US",
    "DFW" to "US", "MIA" to "US", "LAX" to "US", "SJC" to "US", "SFO" to "US", "SEA" to "US",
    "DEN" to "US", "BOS" to "US", "PHX" to "US", "IAH" to "US", "DTW" to "US", "LAS" to "US"
  )

  fun init(context: Context) {
    val ctx = context.applicationContext
    appContext = ctx
    try {
      val prefs = ctx.getSharedPreferences(PREFS_GEO_CACHE, Context.MODE_PRIVATE)
      for ((k, v) in prefs.all) {
        val strVal = (v as? String)?.trim() ?: continue
        if (k.startsWith("srv_ep_")) {
          serverEndpointCache[k.removePrefix("srv_ep_")] = strVal
        } else if (isDirectIpLiteral(k)) {
          // Only load persistent IP -> country entries; domains always re-check their live DNS IP online!
          val code = strVal.uppercase()
          if (code.length == 2 && VALID_ISO_COUNTRIES.contains(code)) {
            hostCountryCache[k.lowercase()] = code
          }
        }
      }
    } catch (_: Throwable) {}
  }

  fun clearCache(context: Context? = null) {
    hostCountryCache.clear()
    liveVerifiedHosts.clear()
    domainResolvedIpCache.clear()
    domainLastCheckedMs.clear()
    hostIsIpv6Map.clear()
    serverEndpointCache.clear()
    val ctx = context ?: appContext ?: return
    try {
      ctx.getSharedPreferences(PREFS_GEO_CACHE, Context.MODE_PRIVATE).edit().clear().apply()
    } catch (_: Throwable) {}
  }

  fun isHostIpv6(host: String): Boolean {
    val clean = host.trim().lowercase().removeSurrounding("[", "]")
    if (clean.isEmpty()) return false
    if (clean.contains(":")) return true
    return hostIsIpv6Map[clean] == true
  }

  fun needsOnlineDomainRefresh(host: String): Boolean {
    val clean = host.trim().lowercase().removeSurrounding("[", "]")
    if (clean.isEmpty() || clean == "auto" || clean == "127.0.0.1" || clean == "0.0.0.0" || clean == "::1" || clean.endsWith("fastly-masque.net")) {
      return false
    }
    if (isDirectIpLiteral(clean)) {
      return !liveVerifiedHosts.containsKey(clean) && !hostCountryCache.containsKey(clean)
    }
    val lastMs = domainLastCheckedMs[clean] ?: return true
    return (System.currentTimeMillis() - lastMs) > DOMAIN_REFRESH_TTL_MS
  }

  @JvmOverloads
  fun cacheHostCountry(host: String, countryCode: String, isLiveVerified: Boolean = true) {
    val cleanHost = host.trim().lowercase().removeSurrounding("[", "]").substringBefore("%")
    val cleanCode = countryCode.trim().uppercase().let { if (it == "UK") "GB" else it }
    if (cleanHost.isEmpty() || !VALID_ISO_COUNTRIES.contains(cleanCode)) return
    hostCountryCache[cleanHost] = cleanCode
    if (isLiveVerified) {
      liveVerifiedHosts[cleanHost] = true
    }
    if (isDirectIpLiteral(cleanHost)) {
      try {
        appContext?.getSharedPreferences(PREFS_GEO_CACHE, Context.MODE_PRIVATE)
          ?.edit()?.putString(cleanHost, cleanCode)?.apply()
      } catch (_: Throwable) {}
    }
  }

  fun needsServerFlagRefresh(serverId: String, host: String, port: Int, currentFlag: String): Boolean {
    val cleanHost = host.trim().lowercase().removeSurrounding("[", "]")
    if (cleanHost.endsWith("fastly-masque.net")) return false
    if (cleanHost.isEmpty() || cleanHost == "auto" || cleanHost == "127.0.0.1" || cleanHost == "0.0.0.0") {
      return currentFlag == GLOBE_EMOJI
    }
    if (needsOnlineDomainRefresh(cleanHost)) return true
    val epKey = "$cleanHost:$port"
    val prevEp = serverEndpointCache[serverId]
    if (prevEp == null || prevEp != epKey) return true
    return !isValidFlagEmoji(currentFlag)
  }

  fun markServerResolvedEndpoint(serverId: String, host: String, port: Int) {
    val cleanHost = host.trim().lowercase().removeSurrounding("[", "]")
    if (serverId.isBlank() || cleanHost.isEmpty()) return
    val epKey = "$cleanHost:$port"
    serverEndpointCache[serverId] = epKey
    try {
      appContext?.getSharedPreferences(PREFS_GEO_CACHE, Context.MODE_PRIVATE)
        ?.edit()?.putString("srv_ep_$serverId", epKey)?.apply()
    } catch (_: Throwable) {}
  }

  fun countryCodeToEmoji(code: String): String {
    val clean = code.trim().uppercase().let { if (it == "UK") "GB" else it }
    if (clean.length != 2 || !VALID_ISO_COUNTRIES.contains(clean)) return GLOBE_EMOJI
    val c0 = clean[0]
    val c1 = clean[1]
    if (c0 !in 'A'..'Z' || c1 !in 'A'..'Z') return GLOBE_EMOJI
    val firstChar = (c0.code - 0x41) + 0x1F1E6
    val secondChar = (c1.code - 0x41) + 0x1F1E6
    return String(Character.toChars(firstChar)) + String(Character.toChars(secondChar))
  }

  fun emojiToCountryCode(flag: String): String? {
    val trimmed = flag.trim()
    if (trimmed.isEmpty()) return null
    val cp1 = Character.codePointAt(trimmed, 0)
    val len1 = Character.charCount(cp1)
    if (cp1 !in 0x1F1E6..0x1F1FF || trimmed.length < len1 + 2) return null
    val cp2 = Character.codePointAt(trimmed, len1)
    val len2 = Character.charCount(cp2)
    if (cp2 !in 0x1F1E6..0x1F1FF || trimmed.length != len1 + len2) return null
    val c0 = ((cp1 - 0x1F1E6) + 0x41).toChar()
    val c1 = ((cp2 - 0x1F1E6) + 0x41).toChar()
    val code = "$c0$c1"
    return if (VALID_ISO_COUNTRIES.contains(code)) code else null
  }

  fun isValidFlagEmoji(flag: String): Boolean = emojiToCountryCode(flag) != null

  private fun extractExistingFlagEmoji(text: String): String? {
    if (text.isBlank()) return null
    val decoded = try {
      if (text.contains("%")) URLDecoder.decode(text, "UTF-8") else text
    } catch (_: Throwable) { text }
    var i = 0
    while (i < decoded.length) {
      val cp1 = Character.codePointAt(decoded, i)
      val len1 = Character.charCount(cp1)
      if (cp1 in 0x1F1E6..0x1F1FF && (i + len1) < decoded.length) {
        val cp2 = Character.codePointAt(decoded, i + len1)
        val len2 = Character.charCount(cp2)
        if (cp2 in 0x1F1E6..0x1F1FF) {
          val candidate = decoded.substring(i, i + len1 + len2)
          if (isValidFlagEmoji(candidate)) return candidate
        }
      }
      i += len1
    }
    return null
  }

  private fun stripTechnicalWords(input: String): String {
    return input
      .replace(Regex("warp-in-warp|masque-in-masque|wg-over-masque|built-in|plug-in|log-in|sign-in|all-in-one", RegexOption.IGNORE_CASE), " ")
      .replace(Regex("ca\\s*cert(ificate)?|root\\s*ca|mitm-domainfronting|domain\\s*fronting|auto-scan|psiphon-only|keepconnect", RegexOption.IGNORE_CASE), " ")
      .replace(Regex("\\b(vless|vmess|trojan|hysteria2?|hy2|tuic|tuicv5|shadowsocks|wireguard|amneziawg|awg|masque|warp|aether|stormdns|masterdns|dnstt|vaydns|slipstream|xhttp|httpupgrade|grpc|ws|tcp|udp|quic|tls|reality|ech|utls|chrome|firefox|safari|random|auto|none|custom|server|node|config|vip|pro|fast|normal|validated)\\b", RegexOption.IGNORE_CASE), " ")
  }

  private val FULL_NAME_PATTERNS: List<Pair<Regex, String>> = listOf(
    Pair(Regex("\\b(germany|frankfurt|falkenstein|nuremberg|nbg\\d*|fsn\\d*|hetzner|munich|berlin|dusseldorf)\\b|آلمان|المان|فرانکفورت", RegexOption.IGNORE_CASE), "DE"),
    Pair(Regex("\\b(netherlands|holland|amsterdam|rotterdam|meppel)\\b|هلند|آمستردام", RegexOption.IGNORE_CASE), "NL"),
    Pair(Regex("\\b(united\\s*states|america|usa|new\\s*york|los\\s*angeles|dallas|chicago|miami|seattle|atlanta|silicon\\s*valley|ashburn|virginia|california)\\b|آمریکا|امریکا", RegexOption.IGNORE_CASE), "US"),
    Pair(Regex("\\b(united\\s*kingdom|britain|england|london|manchester)\\b|انگلیس|انگلستان|بریتانیا|لندن", RegexOption.IGNORE_CASE), "GB"),
    Pair(Regex("\\b(france|paris|marseille|strasbourg|roubaix|gravelines)\\b|فرانسه|پاریس", RegexOption.IGNORE_CASE), "FR"),
    Pair(Regex("\\b(turkey|turkiye|istanbul|ankara|izmir|bursa)\\b|ترکیه|استانبول|آنکارا", RegexOption.IGNORE_CASE), "TR"),
    Pair(Regex("\\b(finland|helsinki|hel\\d*)\\b|فنلاند|هلسینکی", RegexOption.IGNORE_CASE), "FI"),
    Pair(Regex("\\b(sweden|stockholm|gothenburg)\\b|سوئد|استکهلم", RegexOption.IGNORE_CASE), "SE"),
    Pair(Regex("\\b(switzerland|zurich|geneva|basel)\\b|سوئیس|سوییس|زوریخ", RegexOption.IGNORE_CASE), "CH"),
    Pair(Regex("\\b(austria|vienna|wien)\\b|اتریش|وین", RegexOption.IGNORE_CASE), "AT"),
    Pair(Regex("\\b(canada|toronto|montreal|vancouver)\\b|کانادا|تورنتو", RegexOption.IGNORE_CASE), "CA"),
    Pair(Regex("\\b(emirates|uae|dubai|abu\\s*dhabi|fujairah)\\b|امارات|دبی|دوبی", RegexOption.IGNORE_CASE), "AE"),
    Pair(Regex("\\b(singapore|sgp\\d*)\\b|سنگاپور", RegexOption.IGNORE_CASE), "SG"),
    Pair(Regex("\\b(japan|tokyo|osaka)\\b|ژاپن|توکیو", RegexOption.IGNORE_CASE), "JP"),
    Pair(Regex("\\b(south\\s*korea|korea|seoul)\\b|کره جنوبی|سئول", RegexOption.IGNORE_CASE), "KR"),
    Pair(Regex("\\b(australia|sydney|melbourne)\\b|استرالیا|سیدنی", RegexOption.IGNORE_CASE), "AU"),
    Pair(Regex("\\b(poland|warsaw)\\b|لهستان|ورشو", RegexOption.IGNORE_CASE), "PL"),
    Pair(Regex("\\b(italy|milan|rome|italia)\\b|ایتالیا|میلان|رم", RegexOption.IGNORE_CASE), "IT"),
    Pair(Regex("\\b(spain|madrid|barcelona)\\b|اسپانیا|مادرید", RegexOption.IGNORE_CASE), "ES"),
    Pair(Regex("\\b(russia|moscow|petersburg)\\b|روسیه|مسکو", RegexOption.IGNORE_CASE), "RU"),
    Pair(Regex("\\b(india|mumbai|delhi|bangalore|chennai)\\b|هند|بمبئی", RegexOption.IGNORE_CASE), "IN"),
    Pair(Regex("\\b(iran|tehran|shiraz|isfahan|tabriz|mashhad|karaj)\\b|ایران|تهران", RegexOption.IGNORE_CASE), "IR"),
    Pair(Regex("\\b(ireland|dublin)\\b|ایرلند|دوبلین", RegexOption.IGNORE_CASE), "IE"),
    Pair(Regex("\\b(norway|oslo)\\b|نروژ|اسلو", RegexOption.IGNORE_CASE), "NO"),
    Pair(Regex("\\b(denmark|copenhagen)\\b|دانمارک", RegexOption.IGNORE_CASE), "DK"),
    Pair(Regex("\\b(belgium|brussels)\\b|بلژیک", RegexOption.IGNORE_CASE), "BE"),
    Pair(Regex("\\b(portugal|lisbon)\\b|پرتغال", RegexOption.IGNORE_CASE), "PT"),
    Pair(Regex("\\b(czech|prague)\\b|جمهوری چک|پراگ", RegexOption.IGNORE_CASE), "CZ"),
    Pair(Regex("\\b(hungary|budapest)\\b|مجارستان", RegexOption.IGNORE_CASE), "HU"),
    Pair(Regex("\\b(romania|bucharest)\\b|رومانی", RegexOption.IGNORE_CASE), "RO"),
    Pair(Regex("\\b(bulgaria|sofia)\\b|بلغارستان", RegexOption.IGNORE_CASE), "BG"),
    Pair(Regex("\\b(ukraine|kyiv|kiev)\\b|اوکراین", RegexOption.IGNORE_CASE), "UA"),
    Pair(Regex("\\b(hong\\s*kong|hk\\d+)\\b|هنگ کنگ", RegexOption.IGNORE_CASE), "HK"),
    Pair(Regex("\\b(taiwan|taipei)\\b|تایوان", RegexOption.IGNORE_CASE), "TW"),
    Pair(Regex("\\b(brazil|sao\\s*paulo)\\b|برزیل", RegexOption.IGNORE_CASE), "BR"),
    Pair(Regex("\\b(georgia|tbilisi)\\b|گرجستان|تفلیس", RegexOption.IGNORE_CASE), "GE"),
    Pair(Regex("\\b(armenia|yerevan)\\b|ارمنستان|ایروان", RegexOption.IGNORE_CASE), "AM"),
    Pair(Regex("\\b(azerbaijan|baku)\\b|آذربایجان|باکو", RegexOption.IGNORE_CASE), "AZ"),
    Pair(Regex("\\b(kazakhstan|almaty|astana)\\b|قزاقستان", RegexOption.IGNORE_CASE), "KZ"),
    Pair(Regex("\\b(iraq|baghdad|erbil)\\b|عراق", RegexOption.IGNORE_CASE), "IQ"),
    Pair(Regex("\\b(oman|muscat)\\b|عمان|مسقط", RegexOption.IGNORE_CASE), "OM"),
    Pair(Regex("\\b(qatar|doha)\\b|قطر|دوحه", RegexOption.IGNORE_CASE), "QA"),
    Pair(Regex("\\b(bahrain|manama)\\b|بحرین", RegexOption.IGNORE_CASE), "BH"),
    Pair(Regex("\\b(kuwait)\\b|کویت", RegexOption.IGNORE_CASE), "KW"),
    Pair(Regex("\\b(saudi|riyadh|jeddah)\\b|عربستان", RegexOption.IGNORE_CASE), "SA"),
    Pair(Regex("\\b(cyprus|limassol|nicosia)\\b|قبرس", RegexOption.IGNORE_CASE), "CY"),
    Pair(Regex("\\b(greece|athens)\\b|یونان", RegexOption.IGNORE_CASE), "GR"),
    Pair(Regex("\\b(estonia|tallinn)\\b|استونی", RegexOption.IGNORE_CASE), "EE"),
    Pair(Regex("\\b(latvia|riga)\\b|لتونی", RegexOption.IGNORE_CASE), "LV"),
    Pair(Regex("\\b(lithuania|vilnius)\\b|لیتوانی", RegexOption.IGNORE_CASE), "LT")
  )

  private fun detectIsoCodeInRemark(cleanedRemark: String): String? {
    if (cleanedRemark.isBlank()) return null
    val tokenRegex = Regex("(?:^|[\\s\\[\\(\\{_\\-•|/])([A-Za-z]{2})(\\d{0,2})(?=$|[\\s\\]\\)\\}_\\-•|/:])")
    for (m in tokenRegex.findAll(cleanedRemark)) {
      val rawLetters = m.groupValues[1]
      val digits = m.groupValues[2]
      val upper = rawLetters.uppercase().let { if (it == "UK") "GB" else it }
      if (!VALID_ISO_COUNTRIES.contains(upper)) continue
      val isAmbiguousWord = upper in setOf("IN", "AT", "IT", "US", "IS", "NO", "BE", "AM", "ID", "MY", "PL", "ES", "CA", "DE", "SE", "FR", "TR")
      if (isAmbiguousWord && rawLetters != rawLetters.uppercase() && digits.isEmpty()) {
        continue
      }
      return upper
    }
    return null
  }

  private fun detectFromHostTldOrPrefix(host: String): String? {
    val clean = host.trim().lowercase().removeSurrounding("[", "]")
    if (clean.isEmpty() || clean == "auto" || clean == "127.0.0.1" || clean == "0.0.0.0") return null
    if (clean.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))) {
      return detectFromIpv4Prefix(clean)
    }
    val parts = clean.split(".").filter { it.isNotBlank() }
    if (parts.size >= 2) {
      val tld = parts.last()
      if (tld.length == 2 && !GENERIC_TLDS.contains(tld)) {
        val code = tld.uppercase().let { if (it == "UK") "GB" else it }
        if (VALID_ISO_COUNTRIES.contains(code)) return code
      }
    }
    return null
  }

  fun isCloudflareAnycastIp(ip: String): Boolean {
    val t = ip.trim()
    return t.startsWith("104.16.") || t.startsWith("104.17.") || t.startsWith("104.18.") ||
      t.startsWith("104.19.") || t.startsWith("104.20.") || t.startsWith("104.21.") ||
      t.startsWith("104.22.") || t.startsWith("104.24.") || t.startsWith("104.25.") ||
      t.startsWith("104.26.") || t.startsWith("104.27.") || t.startsWith("162.159.") ||
      t.startsWith("172.64.") || t.startsWith("172.65.") || t.startsWith("172.66.") ||
      t.startsWith("172.67.") || t.startsWith("188.114.96.") || t.startsWith("188.114.97.") ||
      t.startsWith("188.114.98.") || t.startsWith("188.114.99.") || t.startsWith("198.41.")
  }

  private fun isDirectIpLiteral(host: String): Boolean {
    val clean = host.trim().removeSurrounding("[", "]").substringBefore("%")
    return clean.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) || clean.contains(":")
  }

  private fun detectFromIpv4Prefix(ip: String): String? {
    if (isCloudflareAnycastIp(ip)) return null
    return when {
      ip.startsWith("2.144.") || ip.startsWith("5.52.") || ip.startsWith("5.160.") ||
      ip.startsWith("5.200.") || ip.startsWith("31.2.") || ip.startsWith("37.98.") ||
      ip.startsWith("37.156.") || ip.startsWith("46.100.") || ip.startsWith("78.38.") ||
      ip.startsWith("78.39.") || ip.startsWith("80.191.") || ip.startsWith("85.15.") ||
      ip.startsWith("91.98.") || ip.startsWith("91.99.") || ip.startsWith("178.131.") ||
      ip.startsWith("185.88.") || ip.startsWith("188.158.") || ip.startsWith("217.218.") ||
      ip.startsWith("217.219.") -> "IR"
      ip.startsWith("65.108.") || ip.startsWith("65.109.") || ip.startsWith("95.216.") ||
      ip.startsWith("95.217.") || ip.startsWith("135.181.") -> "FI"
      ip.startsWith("49.12.") || ip.startsWith("49.13.") || ip.startsWith("78.46.") ||
      ip.startsWith("78.47.") || ip.startsWith("88.99.") || ip.startsWith("88.198.") ||
      ip.startsWith("91.107.") || ip.startsWith("116.202.") || ip.startsWith("116.203.") ||
      ip.startsWith("128.140.") || ip.startsWith("136.243.") || ip.startsWith("138.201.") ||
      ip.startsWith("142.132.") || ip.startsWith("144.76.") || ip.startsWith("148.251.") ||
      ip.startsWith("157.90.") || ip.startsWith("159.69.") || ip.startsWith("162.55.") ||
      ip.startsWith("167.235.") || ip.startsWith("168.119.") || ip.startsWith("176.9.") ||
      ip.startsWith("178.63.") || ip.startsWith("188.40.") || ip.startsWith("195.201.") ||
      ip.startsWith("213.133.") || ip.startsWith("213.239.") -> "DE"
      else -> null
    }
  }

  private fun extractFirefoxVpnCountryFlag(host: String, rawConfig: String): String? {
    val rawLow = rawConfig.trim().lowercase()
    val hostLow = host.trim().lowercase().removeSurrounding("[", "]")
    val isFx = rawLow.startsWith("firefoxvpn://") || rawLow.startsWith("fxvpn://") || rawLow.startsWith("ffvpn://") ||
      hostLow.endsWith("fastly-masque.net")
    if (!isFx) return null
    if (rawConfig.isNotBlank()) {
      val qCountry = Regex("[?&]country=([a-zA-Z]{2,3})(?:&|#|$)", RegexOption.IGNORE_CASE)
        .find(rawConfig)?.groupValues?.get(1)?.uppercase()
      if (qCountry == "REC") return GLOBE_EMOJI
      if (qCountry != null && qCountry.length == 2) {
        val emoji = countryCodeToEmoji(qCountry)
        if (emoji != GLOBE_EMOJI) return emoji
      }
      val uCountry = Regex("^(?:firefoxvpn|fxvpn|ffvpn)://([a-zA-Z]{2,3})@", RegexOption.IGNORE_CASE)
        .find(rawConfig.trim())?.groupValues?.get(1)?.uppercase()
      if (uCountry == "REC") return GLOBE_EMOJI
      if (uCountry != null && uCountry.length == 2) {
        val emoji = countryCodeToEmoji(uCountry)
        if (emoji != GLOBE_EMOJI) return emoji
      }
    }
    if (hostLow.endsWith("fastly-masque.net")) {
      val firstLabel = hostLow.substringBefore(".").uppercase()
      if (firstLabel == "P" || firstLabel == "REC") return GLOBE_EMOJI
      if (firstLabel.length == 2 && VALID_ISO_COUNTRIES.contains(firstLabel)) {
        return countryCodeToEmoji(firstLabel)
      }
      val segs = hostLow.removeSuffix(".fastly-masque.net").split(".", "-")
      for (seg in segs) {
        val up = seg.uppercase()
        if (up.length == 2 && up != "M1" && VALID_ISO_COUNTRIES.contains(up)) {
          return countryCodeToEmoji(up)
        }
      }
    }
    return null
  }

  @JvmOverloads
  fun detectFlagFast(host: String, remarks: String = "", rawConfig: String = ""): String {
    extractFirefoxVpnCountryFlag(host, rawConfig)?.let { return it }
    val cleanHostKey = host.trim().lowercase().removeSurrounding("[", "]")
    // 1. Live online-resolved GeoIP for this host/IP ALWAYS wins over static remarks!
    if (cleanHostKey.isNotEmpty() && liveVerifiedHosts[cleanHostKey] == true) {
      hostCountryCache[cleanHostKey]?.let { return countryCodeToEmoji(it) }
    }
    // 2. Cached IP lookup or known IPv4 prefix
    if (cleanHostKey.isNotEmpty() && cleanHostKey != "auto" && cleanHostKey != "127.0.0.1" && cleanHostKey != "0.0.0.0") {
      hostCountryCache[cleanHostKey]?.let { return countryCodeToEmoji(it) }
      detectFromHostTldOrPrefix(cleanHostKey)?.let { return countryCodeToEmoji(it) }
    }
    val isRealIpLiteral = isDirectIpLiteral(cleanHostKey) && !isCloudflareAnycastIp(cleanHostKey) && cleanHostKey != "127.0.0.1" && cleanHostKey != "0.0.0.0"
    if (rawConfig.isNotBlank()) {
      val rawLow = rawConfig.trim().lowercase()
      if (rawLow.startsWith("serverless://") || rawLow.startsWith("iran-serverless://")) {
        return countryCodeToEmoji("IR")
      }
      val countryParam = Regex("[?&](?:country|region)=([a-zA-Z]{2})(?:&|#|$)").find(rawConfig)?.groupValues?.get(1)?.uppercase()
      if (countryParam != null && VALID_ISO_COUNTRIES.contains(countryParam)) {
        return countryCodeToEmoji(countryParam)
      }
    }
    if (!isRealIpLiteral) {
      extractExistingFlagEmoji(remarks)?.let { return it }
      if (rawConfig.isNotBlank()) {
        val hashIdx = rawConfig.indexOf('#')
        if (hashIdx != -1 && hashIdx + 1 < rawConfig.length) {
          extractExistingFlagEmoji(rawConfig.substring(hashIdx + 1))?.let { return it }
        }
      }
      if (remarks.startsWith("Serverless-v", ignoreCase = true) || remarks.startsWith("Serverless •", ignoreCase = true)) {
        return countryCodeToEmoji("IR")
      }
      val cleanedRemark = stripTechnicalWords(remarks)
      for ((regex, code) in FULL_NAME_PATTERNS) {
        if (regex.containsMatchIn(cleanedRemark)) {
          return countryCodeToEmoji(code)
        }
      }
      detectIsoCodeInRemark(cleanedRemark)?.let { return countryCodeToEmoji(it) }
    }
    return GLOBE_EMOJI
  }

  @JvmOverloads
  fun ensureValidFlag(currentFlag: String, host: String, remarks: String, rawConfig: String = ""): String {
    extractFirefoxVpnCountryFlag(host, rawConfig)?.let { return it }
    val cleanHost = host.trim().lowercase().removeSurrounding("[", "]")
    // Live online-verified flag ALWAYS overrides any stale saved flag or static remark!
    if (cleanHost.isNotEmpty() && liveVerifiedHosts[cleanHost] == true) {
      hostCountryCache[cleanHost]?.let { return countryCodeToEmoji(it) }
    }
    val trimmed = currentFlag.trim()
    if (isValidFlagEmoji(trimmed)) {
      return trimmed
    }
    val fast = detectFlagFast(host, remarks, rawConfig)
    if (fast != GLOBE_EMOJI) {
      return fast
    }
    return GLOBE_EMOJI
  }

  private fun probeCloudflareEdgeCountry(cfIp: String, port: Int = 443): String? {
    var rawSock: Socket? = null
    var sslSock: SSLSocket? = null
    return try {
      rawSock = Socket()
      rawSock.tcpNoDelay = true
      val p = if (port in listOf(443, 8443, 2053, 2083, 2087, 2096)) port else 443
      rawSock.connect(InetSocketAddress(InetAddress.getByName(cfIp), p), 1400)
      rawSock.soTimeout = 1400
      val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
      sslSock = factory.createSocket(rawSock, "cp.cloudflare.com", p, true) as SSLSocket
      sslSock.sslParameters = sslSock.sslParameters.apply {
        endpointIdentificationAlgorithm = "HTTPS"
        applicationProtocols = arrayOf("http/1.1")
        try { serverNames = listOf(SNIHostName("cp.cloudflare.com")) } catch (_: Throwable) {}
      }
      sslSock.startHandshake()
      sslSock.outputStream.write("GET /cdn-cgi/trace HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n".toByteArray())
      sslSock.outputStream.flush()
      val buf = ByteArray(512)
      val r = sslSock.inputStream.read(buf)
      if (r > 0) {
        val txt = String(buf, 0, r, Charsets.US_ASCII)
        val colo = Regex("colo=([A-Z]{3})").find(txt)?.groupValues?.get(1)?.uppercase()
        if (colo != null) return COLO_TO_COUNTRY[colo]
      }
      null
    } catch (_: Throwable) {
      null
    } finally {
      try { sslSock?.close() } catch (_: Throwable) {}
      try { rawSock?.close() } catch (_: Throwable) {}
    }
  }

  fun queryGeoIpCodeSync(rawIp: String): String? {
    val cleanIp = rawIp.trim().removeSurrounding("[", "]").substringBefore("%")
    if (cleanIp.isEmpty()) return null
    hostCountryCache[cleanIp.lowercase()]?.let { return it }
    val cc = queryGeoIpCodeParallelRace(cleanIp)
    if (cc != null) {
      cacheHostCountry(cleanIp, cc, isLiveVerified = true)
    }
    return cc
  }

  private fun queryGeoIpCodeParallelRace(rawIp: String): String? {
    val targetIp = rawIp.trim().removeSurrounding("[", "]").substringBefore("%")
    if (targetIp.isBlank() || targetIp.startsWith("127.") || targetIp.startsWith("10.") || targetIp.startsWith("192.168.") || targetIp == "0.0.0.0" || targetIp == "::1") {
      return null
    }
    if (!targetIp.contains(":")) {
      detectFromIpv4Prefix(targetIp)?.let { return it }
      if (isCloudflareAnycastIp(targetIp)) {
        return probeCloudflareEdgeCountry(targetIp, 443)
      }
    }
    val winner = AtomicReference<String?>(null)
    val latch = CountDownLatch(1)
    val remaining = java.util.concurrent.atomic.AtomicInteger(4)
    fun tryApi(block: () -> String?) {
      geoRaceExecutor.execute {
        try {
          if (winner.get() != null) return@execute
          val code = block()?.trim()?.uppercase()?.let { if (it == "UK") "GB" else it }
          if (code != null && code.length == 2 && VALID_ISO_COUNTRIES.contains(code)) {
            if (winner.compareAndSet(null, code)) {
              latch.countDown()
            }
          }
        } catch (_: Throwable) {
        } finally {
          if (remaining.decrementAndGet() <= 0) {
            latch.countDown()
          }
        }
      }
    }
    tryApi {
      val conn = (URL("https://api.country.is/$targetIp").openConnection() as HttpURLConnection).apply {
        connectTimeout = 1800; readTimeout = 1800
        setRequestProperty("User-Agent", "KeepConnect/3.0")
      }
      try {
        if (conn.responseCode in 200..299) {
          JSONObject(conn.inputStream.bufferedReader().use { it.readText() }).optString("country")
        } else null
      } finally { try { conn.disconnect() } catch (_: Throwable) {} }
    }
    tryApi {
      val conn = (URL("https://ipwho.is/$targetIp?fields=success,country_code").openConnection() as HttpURLConnection).apply {
        connectTimeout = 1800; readTimeout = 1800
        setRequestProperty("User-Agent", "KeepConnect/3.0")
      }
      try {
        if (conn.responseCode in 200..299) {
          val j = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
          if (j.optBoolean("success", false)) j.optString("country_code") else null
        } else null
      } finally { try { conn.disconnect() } catch (_: Throwable) {} }
    }
    tryApi {
      val conn = (URL("https://ipinfo.io/$targetIp/json").openConnection() as HttpURLConnection).apply {
        connectTimeout = 1800; readTimeout = 1800
        setRequestProperty("User-Agent", "KeepConnect/3.0")
      }
      try {
        if (conn.responseCode in 200..299) {
          JSONObject(conn.inputStream.bufferedReader().use { it.readText() }).optString("country")
        } else null
      } finally { try { conn.disconnect() } catch (_: Throwable) {} }
    }
    tryApi {
      val conn = (URL("https://freeipapi.com/api/json/$targetIp").openConnection() as HttpURLConnection).apply {
        connectTimeout = 1800; readTimeout = 1800
        setRequestProperty("User-Agent", "KeepConnect/3.0")
      }
      try {
        if (conn.responseCode in 200..299) {
          JSONObject(conn.inputStream.bufferedReader().use { it.readText() }).optString("countryCode")
        } else null
      } finally { try { conn.disconnect() } catch (_: Throwable) {} }
    }
    try { latch.await(2000L, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
    return winner.get()
  }

  private val geoRaceExecutor = Executors.newFixedThreadPool(8) { r ->
    Thread(r, "KpcGeoRace").apply { isDaemon = true }
  }

  @JvmOverloads
  suspend fun resolveCountryFlag(
    host: String,
    remarks: String = "",
    rawConfig: String = "",
    port: Int = 443,
    forceOnline: Boolean = false
  ): String = withContext(Dispatchers.IO) {
    extractFirefoxVpnCountryFlag(host, rawConfig)?.let { return@withContext it }
    val cleanHost = host.trim().removeSurrounding("[", "]")
    val hostKey = cleanHost.lowercase()
    if (cleanHost.isEmpty() || hostKey == "auto" || cleanHost == "127.0.0.1" || cleanHost == "0.0.0.0" || cleanHost == "::1") {
      return@withContext detectFlagFast(host, remarks, rawConfig)
    }

    // Direct IP literal (IPv4 or IPv6)
    if (isDirectIpLiteral(cleanHost)) {
      hostIsIpv6Map[hostKey] = cleanHost.contains(":")
      if (!forceOnline) {
        hostCountryCache[hostKey]?.let {
          liveVerifiedHosts[hostKey] = true
          return@withContext countryCodeToEmoji(it)
        }
      }
      val cc = if (!cleanHost.contains(":") && isCloudflareAnycastIp(cleanHost)) {
        probeCloudflareEdgeCountry(cleanHost, port)
      } else {
        queryGeoIpCodeParallelRace(cleanHost)
      }
      if (cc != null) {
        cacheHostCountry(cleanHost, cc, isLiveVerified = true)
        return@withContext countryCodeToEmoji(cc)
      }
      return@withContext detectFlagFast(host, remarks, rawConfig)
    }

    // Domain name: ALWAYS resolve the FRESH DNS IP behind the domain via DoH (A & AAAA)
    // so changing the IP behind your domain updates the country flag online!
    val shouldCheckDns = forceOnline || needsOnlineDomainRefresh(cleanHost)
    if (!shouldCheckDns && liveVerifiedHosts[hostKey] == true) {
      hostCountryCache[hostKey]?.let { return@withContext countryCodeToEmoji(it) }
    }

    val candidateHosts = mutableListOf(cleanHost)
    if (rawConfig.isNotBlank() && !rawConfig.trim().startsWith("{")) {
      ConfigParser.parse(rawConfig)?.let { p ->
        if (p.sni.isNotBlank() && !p.sni.contains("cloudflare", true) && !p.sni.contains("google", true)) candidateHosts.add(p.sni.trim())
        if (p.host.isNotBlank() && !p.host.startsWith("http", true) && !p.host.contains("cloudflare", true)) candidateHosts.add(p.host.trim())
      }
    }

    for (cand in candidateHosts.distinct()) {
      try {
        val dohRes = DnsCleanResolver.resolveDohIpWithIpv6(cand)
        val (targetIp, isV6) = if (dohRes != null) {
          dohRes
        } else {
          val sysIp = DnsCleanResolver.resolveSystemIp(cand)?.takeIf { !it.startsWith("10.") && !it.startsWith("127.") }
            ?: InetAddress.getByName(cand).hostAddress
            ?: ""
          sysIp to sysIp.contains(":")
        }
        if (targetIp.isNotBlank()) {
          val cleanTargetIp = targetIp.substringBefore("%")
          hostIsIpv6Map[hostKey] = isV6
          domainLastCheckedMs[hostKey] = System.currentTimeMillis()
          val prevIp = domainResolvedIpCache[hostKey]
          val ipChanged = prevIp != null && prevIp != cleanTargetIp
          domainResolvedIpCache[hostKey] = cleanTargetIp

          // If IP changed or forceOnline, query GeoIP fresh for the NEW IP (bypassing stale cache)
          val cc = if (!isV6 && isCloudflareAnycastIp(cleanTargetIp)) {
            probeCloudflareEdgeCountry(cleanTargetIp, port)
          } else if (ipChanged || forceOnline) {
            queryGeoIpCodeParallelRace(cleanTargetIp) ?: hostCountryCache[cleanTargetIp.lowercase()]
          } else {
            hostCountryCache[cleanTargetIp.lowercase()] ?: queryGeoIpCodeParallelRace(cleanTargetIp)
          }
          if (cc != null) {
            cacheHostCountry(cleanTargetIp, cc, isLiveVerified = true)
            cacheHostCountry(cand, cc, isLiveVerified = true)
            cacheHostCountry(cleanHost, cc, isLiveVerified = true)
            return@withContext countryCodeToEmoji(cc)
          }
        }
      } catch (_: Throwable) {}
    }

    detectFlagFast(host, remarks, rawConfig)
  }
}