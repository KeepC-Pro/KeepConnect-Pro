package com.example.vpnclient.core

import org.json.JSONObject
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL

object Socks5GeoProbe {

    data class GeoExitResult(
        val ipv4: String,
        val ipv6: String,
        val location: String
    )

    /**
     * Performs an HTTP GET over local SOCKS5 (127.0.0.1:10808) using ATYP=0x03 (remote domain resolution)
     */
    fun httpGetViaSocks5Domain(
        host: String,
        port: Int = 80,
        path: String = "/",
        socksPort: Int = 10808,
        timeoutMs: Int = 3500
    ): String? {
        return try {
            Socket().use { sock ->
                sock.soTimeout = timeoutMs
                sock.connect(InetSocketAddress("127.0.0.1", socksPort), timeoutMs)
                val out = sock.getOutputStream()
                val inp = sock.getInputStream()

                // 1. SOCKS5 Greeting
                out.write(byteArrayOf(0x05, 0x01, 0x00))
                out.flush()
                val greetResp = readExact(inp, 2) ?: return null
                if (greetResp[0] != 0x05.toByte() || greetResp[1] != 0x00.toByte()) return null

                // 2. SOCKS5 CONNECT with ATYP=0x03 (Domain Name)
                val hostBytes = host.toByteArray(Charsets.US_ASCII)
                if (hostBytes.isEmpty() || hostBytes.size > 255) return null
                val req = ByteArray(4 + 1 + hostBytes.size + 2)
                req[0] = 0x05
                req[1] = 0x01
                req[2] = 0x00
                req[3] = 0x03
                req[4] = hostBytes.size.toByte()
                System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
                req[5 + hostBytes.size] = ((port ushr 8) and 0xFF).toByte()
                req[6 + hostBytes.size] = (port and 0xFF).toByte()
                out.write(req)
                out.flush()

                val hdr = readExact(inp, 4) ?: return null
                if (hdr[1] != 0x00.toByte()) return null

                when (hdr[3].toInt() and 0xFF) {
                    0x01 -> readExact(inp, 4 + 2)
                    0x04 -> readExact(inp, 16 + 2)
                    0x03 -> {
                        val lenByte = readExact(inp, 1) ?: return null
                        readExact(inp, (lenByte[0].toInt() and 0xFF) + 2)
                    }
                }

                // 3. Send HTTP/1.1 GET Request
                val httpReq = "GET $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                out.write(httpReq.toByteArray(Charsets.UTF_8))
                out.flush()

                val bos = java.io.ByteArrayOutputStream()
                val buf = ByteArray(4096)
                val maxRead = 64 * 1024
                var total = 0
                while (total < maxRead) {
                    val r = inp.read(buf, 0, minOf(buf.size, maxRead - total))
                    if (r <= 0) break
                    bos.write(buf, 0, r)
                    total += r
                }
                val rawResp = String(bos.toByteArray(), Charsets.UTF_8)
                val body = rawResp.substringAfter("\r\n\r\n", rawResp).trim()
                body.ifEmpty { null }
            }
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Fetches Exit IPv4 + Geo Location through SOCKS5 (127.0.0.1:10808) with direct fallback.
     */
    fun detectExitIpv4AndLocation(socksPort: Int = 10808): Pair<String, String>? {
        // 1. Try ip-api.com over remote-DNS SOCKS5
        val jsonStr = httpGetViaSocks5Domain(
            host = "ip-api.com",
            port = 80,
            path = "/json/?fields=status,country,countryCode,regionName,city,query",
            socksPort = socksPort,
            timeoutMs = 3800
        )
        if (!jsonStr.isNullOrBlank() && jsonStr.contains("{")) {
            try {
                val cleanJson = "{" + jsonStr.substringAfter("{").substringBeforeLast("}") + "}"
                val obj = JSONObject(cleanJson)
                val ip = obj.optString("query", "").trim()
                val cc = obj.optString("countryCode", "").trim()
                val region = obj.optString("regionName", obj.optString("city", obj.optString("country", ""))).trim()
                if (ip.isNotEmpty()) {
                    val loc = if (cc.isNotEmpty() && region.isNotEmpty()) "$cc. $region" else cc.ifEmpty { region.ifEmpty { "Connected" } }
                    return ip to loc
                }
            } catch (_: Throwable) {}
        }

        // 2. Try HTTPS geo endpoints through Java SOCKS Proxy
        val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort))
        val endpoints = listOf("https://ipwho.is/", "https://ipinfo.io/json")
        for (ep in endpoints) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(ep).openConnection(proxy) as HttpURLConnection).apply {
                    connectTimeout = 3500
                    readTimeout = 3500
                    setRequestProperty("User-Agent", "curl/8.5.0")
                }
                if (conn.responseCode in 200..299) {
                    val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                    val obj = JSONObject(body)
                    val ip = obj.optString("ip", "").trim()
                    val cc = obj.optString("country_code", obj.optString("country", "")).trim()
                    val region = obj.optString("region", obj.optString("city", "")).trim()
                    if (ip.isNotEmpty()) {
                        val loc = if (cc.isNotEmpty() && region.isNotEmpty()) "$cc. $region" else cc.ifEmpty { "Connected" }
                        return ip to loc
                    }
                }
            } catch (_: Throwable) {
            } finally {
                try { conn?.disconnect() } catch (_: Throwable) {}
            }
        }

        // 3. Plain IP fallback
        val plainIp = httpGetViaSocks5Domain("api.ipify.org", 80, "/", socksPort, 3000)
            ?: httpGetViaSocks5Domain("v4.ident.me", 80, "/", socksPort, 3000)
        if (!plainIp.isNullOrBlank()) {
            val clean = plainIp.lines().lastOrNull { it.contains(".") && !it.contains("<") }?.trim() ?: ""
            if (clean.count { it == '.' } == 3) {
                return clean to ""
            }
        }
        return null
    }

    /**
     * Detects Exit IPv6 over SOCKS5 or synthesizes RFC 6052 tunnel IPv6 when IPv6 routing is active.
     */
  fun detectExitIpv6WithCountry(
    socksPort: Int = 10808,
    exitIpv4: String = "",
    exitCountryCode: String = "",
    ipv6Enabled: Boolean = true
  ): Pair<String, String> {
    val v6Endpoints = listOf(
      "v6.ident.me" to "/",
      "ipv6.icanhazip.com" to "/",
      "6.ipw.cn" to "/"
    )
    for ((host, path) in v6Endpoints) {
      val res = httpGetViaSocks5Domain(host = host, port = 80, path = path, socksPort = socksPort, timeoutMs = 2500)
      if (!res.isNullOrBlank()) {
        val candidate = res.lines().firstOrNull { it.contains(":") && !it.contains("<") && !it.contains(" ") }?.trim().orEmpty()
        if (candidate.count { it == ':' } >= 2) {
          val cc = com.example.vpnclient.utils.GeoIpHelper.queryGeoIpCodeSync(candidate)
            ?: exitCountryCode.trim().uppercase()
          return shortenIpv6ForDisplay(candidate) to cc
        }
      }
    }
    // Do not fabricate a synthetic NAT64 IPv6 address when real IPv6 probes fail.
    return "" to ""
  }

  fun detectExitIpv6(socksPort: Int = 10808, exitIpv4: String = "", ipv6Enabled: Boolean = true): String {
    return detectExitIpv6WithCountry(socksPort, exitIpv4, "", ipv6Enabled).first
  }
    fun shortenIpv6ForDisplay(fullIpv6: String): String {
        val clean = fullIpv6.trim().removeSurrounding("[", "]")
        if (clean.length <= 19) return clean
        val parts = clean.split(":").filter { it.isNotEmpty() }
        return if (parts.size >= 4) {
            "${parts[0]}:${parts[1]}::${parts.last()}"
        } else {
            clean.take(18)
        }
    }

    private fun readExact(inp: InputStream, count: Int): ByteArray? {
        val buf = ByteArray(count)
        var off = 0
        while (off < count) {
            val r = inp.read(buf, off, count - off)
            if (r <= 0) return null
            off += r
        }
        return buf
    }
}