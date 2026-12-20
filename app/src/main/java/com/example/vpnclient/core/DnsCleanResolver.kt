package com.example.vpnclient.core
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.net.URLEncoder

object DnsCleanResolver {
  private fun queryDohType(domain: String, dnsTypeName: String, dnsTypeCode: Int): String? {
    val host = domain.trim().removeSurrounding("[", "]")
    if (host.isEmpty()) return null
    val enc = try { URLEncoder.encode(host, "UTF-8") } catch (_: Throwable) { host }
    val dohUrls = listOf(
      "https://1.1.1.1/dns-query?name=$enc&type=$dnsTypeName",
      "https://104.16.248.249/dns-query?name=$enc&type=$dnsTypeName",
      "https://8.8.8.8/resolve?name=$enc&type=$dnsTypeName"
    )
    for (urlStr in dohUrls) {
      var conn: HttpURLConnection? = null
      try {
        conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
          useCaches = false
          setRequestProperty("Accept", "application/dns-json")
          setRequestProperty("Cache-Control", "no-cache, no-store")
          connectTimeout = 3000
          readTimeout = 3000
        }
        if (conn.responseCode == 200) {
          val body = conn.inputStream.bufferedReader().use { it.readText() }
          val json = JSONObject(body)
          val answers = json.optJSONArray("Answer")
          if (answers != null) {
            for (i in 0 until answers.length()) {
              val ans = answers.getJSONObject(i)
              if (ans.optInt("type") == dnsTypeCode) {
                val ip = ans.optString("data", "").trim()
                val isValid = if (dnsTypeCode == 28) {
                  ip.contains(":") && ip != "::1" && !ip.startsWith("fe80:", true)
                } else {
                  ip.contains(".") && !ip.startsWith("10.") && !ip.startsWith("127.") && ip != "0.0.0.0"
                }
                if (isValid) return ip
              }
            }
          }
        }
      } catch (_: Throwable) {
      } finally {
        try { conn?.disconnect() } catch (_: Throwable) {}
      }
    }
    return null
  }

  fun resolveDohIp(domain: String): String? = queryDohType(domain, "A", 1)

  fun resolveDohIpv6(domain: String): String? = queryDohType(domain, "AAAA", 28)

  fun resolveDohIpWithIpv6(domain: String): Pair<String, Boolean>? {
    val clean = domain.trim().removeSurrounding("[", "]")
    if (clean.isEmpty()) return null
    if (clean.contains(":")) return clean to true
    if (clean.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))) return clean to false
    resolveDohIp(clean)?.let { return it to false }
    resolveDohIpv6(clean)?.let { return it to true }
    return null
  }

  fun resolveSystemIp(domain: String): String? {
    return try {
      InetAddress.getAllByName(domain.trim()).firstOrNull()?.hostAddress
    } catch (_: Throwable) { null }
  }
}