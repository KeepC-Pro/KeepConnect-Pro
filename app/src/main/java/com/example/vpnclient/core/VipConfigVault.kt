package com.example.vpnclient.core
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.SharedPreferences
import android.provider.Settings
import android.util.Base64
import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKeys
import com.example.vpnclient.BuildConfig
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.parser.ParsedConfig
import com.example.vpnclient.service.TunnelVpnService
import com.example.vpnclient.ui.AppTheme
import com.example.vpnclient.ui.ServerNode
import com.example.vpnclient.utils.GeoIpHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.FilterOutputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class VipProtocolSpec(
  val key: String,
  val title: String,
  val badge: String
)

data class KeepConfigFetchResult(
  val success: Boolean,
  val nodes: List<ServerNode>,
  val userInfoText: String = "",
  val message: String = ""
)

object VipConfigVault {
  private const val SECURE_PREFS_NAME = "kpc_vip_secure_vault"
  private const val FALLBACK_PREFS_NAME = "kpc_vip_vault_fallback"
  private const val VIP_ENC_PREFIX = "vipenc://"
  private val VIP_MASTER_SALT: String = BuildConfig.KPC_VIP_MASTER_SALT
  private const val KEY_LICENSE_CODE = "kpc_license_code"
  private const val KEY_BOOTSTRAPPED_MIRROR = "kpc_dns_bootstrapped_mirror"
  private const val KEY_LAST_USERINFO = "kpc_last_userinfo"
  private const val MAX_SUB_BYTES = 2 * 1024 * 1024

  // Configured at build time via git-ignored local_private.properties (or CI env vars)
  private val DEFAULT_KEEPCONFIG_MIRRORS: List<String> = listOf(
    BuildConfig.KPC_VIP_MIRROR_1,
    BuildConfig.KPC_VIP_MIRROR_2
  ).map { it.trim().trimEnd('/') }.filter { it.isNotBlank() }
  private val CLOUDFLARE_CLEAN_IPS = listOf(
    "162.159.135.42",
    "104.18.2.161",
    "188.114.96.3",
    "172.64.155.209"
  )

  @Volatile var lastFetchError: String = ""
    private set

  val VIP_PROTOCOLS = listOf(
    VipProtocolSpec("vless", "VLESS", "VLESS"),
    VipProtocolSpec("stormdns", "StormDNS", "DNS"),
    VipProtocolSpec("amneziawg", "AmneziaWG", "AWG"),
    VipProtocolSpec("slipstream", "Slipstream", "QUIC"),
    VipProtocolSpec("hysteria2", "Hysteria2", "HY2"),
    VipProtocolSpec("openvpn", "OpenVPN", "OVPN")
  )
  @Volatile private var cachedSecurePrefs: SharedPreferences? = null

  private fun getSecurePrefs(context: Context): SharedPreferences {
    cachedSecurePrefs?.let { return it }
    synchronized(this) {
      cachedSecurePrefs?.let { return it }
      val prefs = try {
        val masterKeyAlias = MasterKeys.getOrCreate(MasterKeys.AES256_GCM_SPEC)
        EncryptedSharedPreferences.create(
          SECURE_PREFS_NAME,
          masterKeyAlias,
          context.applicationContext,
          EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
          EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
      } catch (_: Throwable) {
        context.applicationContext.getSharedPreferences(FALLBACK_PREFS_NAME, Context.MODE_PRIVATE)
      }
      cachedSecurePrefs = prefs
      return prefs
    }
  }

  private fun deriveAes256Key(): SecretKeySpec {
    val digest = MessageDigest.getInstance("SHA-256").digest(VIP_MASTER_SALT.toByteArray(Charsets.UTF_8))
    return SecretKeySpec(digest, "AES")
  }

  fun getDeviceIdHash(context: Context): String {
    val aid = try {
      Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID) ?: "kpc_dev"
    } catch (_: Throwable) { "kpc_dev" }
    val digest = MessageDigest.getInstance("SHA-256").digest("KeepConnect-Device:$aid".toByteArray(Charsets.UTF_8))
    return digest.take(16).joinToString("") { "%02x".format(it) }
  }

  private fun computeHmacSha256Hex(message: String): String {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(VIP_MASTER_SALT.toByteArray(Charsets.UTF_8), "HmacSHA256"))
    return mac.doFinal(message.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
  }

  fun saveLicenseCode(context: Context, rawCode: String) {
    val clean = rawCode.trim().uppercase()
    getSecurePrefs(context).edit().putString(KEY_LICENSE_CODE, clean).apply()
  }

  fun getLicenseCode(context: Context): String =
    getSecurePrefs(context).getString(KEY_LICENSE_CODE, "")?.trim().orEmpty()

  fun saveWorkerMirrors(context: Context, mirrorUrl: String) {
    val clean = mirrorUrl.trim().trimEnd('/')
    if (clean.startsWith("https://", true)) {
      getSecurePrefs(context).edit().putString(KEY_BOOTSTRAPPED_MIRROR, clean).apply()
    }
  }

  fun getWorkerMirrors(context: Context): List<String> {
    val bootstrapped = getSecurePrefs(context).getString(KEY_BOOTSTRAPPED_MIRROR, "")?.trim()?.trimEnd('/').orEmpty()
    val list = mutableListOf<String>()
    list.addAll(DEFAULT_KEEPCONFIG_MIRRORS)
    if (bootstrapped.startsWith("https://", true) && !list.contains(bootstrapped)) {
      list.add(bootstrapped)
    }
    return list.distinct()
  }

  fun getLastUserInfo(context: Context): String =
    getSecurePrefs(context).getString(KEY_LAST_USERINFO, "")?.trim().orEmpty()

  private fun saveLastUserInfo(context: Context, summary: String) {
    getSecurePrefs(context).edit().putString(KEY_LAST_USERINFO, summary).apply()
  }

  fun encryptVipPayload(plainText: String): String {
    val clean = plainText.trim()
    if (clean.isEmpty()) return ""
    return try {
      val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, deriveAes256Key(), GCMParameterSpec(128, iv))
      val encrypted = cipher.doFinal(clean.toByteArray(Charsets.UTF_8))
      val combined = iv + encrypted
      VIP_ENC_PREFIX + Base64.encodeToString(combined, Base64.URL_SAFE or Base64.NO_WRAP)
    } catch (_: Throwable) {
      clean
    }
  }

  fun decryptVipPayload(rawText: String): String {
    val trimmed = rawText.trim()
    if (!trimmed.startsWith(VIP_ENC_PREFIX, ignoreCase = true)) return trimmed
    return try {
      val b64 = trimmed.substring(VIP_ENC_PREFIX.length).trim()
      val rawBytes = Base64.decode(b64, Base64.URL_SAFE or Base64.NO_WRAP)
      if (rawBytes.size <= 12) return ""
      val iv = rawBytes.copyOfRange(0, 12)
      val ct = rawBytes.copyOfRange(12, rawBytes.size)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, deriveAes256Key(), GCMParameterSpec(128, iv))
      String(cipher.doFinal(ct), Charsets.UTF_8).trim()
    } catch (_: Throwable) {
      ""
    }
  }

  fun saveSourceForProtocol(context: Context, protoKey: String, rawOrSubUrl: String) {
    val clean = rawOrSubUrl.trim()
    val toStore = if (clean.startsWith(VIP_ENC_PREFIX, true)) clean else encryptVipPayload(clean)
    getSecurePrefs(context).edit()
      .putString("vip_src_${protoKey.lowercase()}", toStore)
      .apply()
  }

  fun getSourceForProtocol(context: Context, protoKey: String): String {
    val saved = getSecurePrefs(context).getString("vip_src_${protoKey.lowercase()}", "")?.trim().orEmpty()
    return decryptVipPayload(saved)
  }

  private class ClientHelloFragmentStream(out: OutputStream) : FilterOutputStream(out) {
    private var remaining = 512
    override fun write(b: ByteArray, off: Int, len: Int) {
      if (remaining > 0 && len > 0) {
        var pos = off
        val end = off + len
        while (pos < end) {
          val step = if (remaining > 0) (end - pos).coerceAtMost(7) else end - pos
          out.write(b, pos, step)
          out.flush()
          pos += step
          if (remaining > 0) {
            remaining = (remaining - step).coerceAtLeast(0)
            if (pos < end) try { Thread.sleep(5) } catch (_: Throwable) {}
          }
        }
      } else {
        out.write(b, off, len)
      }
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

  private fun decodeChunkedHttpBytes(rawBytes: ByteArray): Pair<Int, String> {
    val sepBytes = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte(), '\r'.code.toByte(), '\n'.code.toByte())
    val crlf = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte())
    val sep = findBytes(rawBytes, sepBytes, 0)
    if (sep < 0) return 0 to ""
    val hdrText = String(rawBytes, 0, sep, Charsets.ISO_8859_1)
    val code = hdrText.lineSequence().firstOrNull().orEmpty().split(" ").getOrNull(1)?.toIntOrNull() ?: 0
    val bodyStart = sep + 4
    if (!hdrText.lowercase().contains("transfer-encoding: chunked")) {
      return code to String(rawBytes, bodyStart, rawBytes.size - bodyStart, Charsets.UTF_8).trim()
    }
    val out = ByteArrayOutputStream()
    var pos = bodyStart
    while (pos < rawBytes.size) {
      val lineEnd = findBytes(rawBytes, crlf, pos)
      if (lineEnd < 0) break
      val sz = String(rawBytes, pos, lineEnd - pos, Charsets.ISO_8859_1).substringBefore(";").trim().toIntOrNull(16) ?: break
      if (sz == 0) break
      val chunkStart = lineEnd + 2
      val take = sz.coerceAtMost((rawBytes.size - chunkStart).coerceAtLeast(0))
      out.write(rawBytes, chunkStart, take)
      pos = (chunkStart + take + 2).coerceAtMost(rawBytes.size)
    }
    return code to String(out.toByteArray(), Charsets.UTF_8).trim()
  }

  private fun httpGetWithHeaders(urlStr: String, headers: Map<String, String>, viaSocks: Boolean): Pair<Int, String>? {
    var conn: HttpURLConnection? = null
    return try {
      val u = URL(urlStr)
      if (!viaSocks) {
        val sysIp = try { InetAddress.getByName(u.host).hostAddress.orEmpty() } catch (_: Throwable) { "" }
        if (sysIp.startsWith("10.10.") || sysIp.startsWith("127.")) return null
      }
      conn = if (viaSocks) {
        val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", CoreBridge.getActiveSocks5Port()))
        u.openConnection(proxy) as HttpURLConnection
      } else {
        u.openConnection() as HttpURLConnection
      }
      conn.connectTimeout = 5500
      conn.readTimeout = 6000
      conn.useCaches = false
      conn.setRequestProperty("User-Agent", "KeepConnect/3.0")
      conn.setRequestProperty("Accept", "application/json")
      headers.forEach { (k, v) -> conn.setRequestProperty(k, v) }
      val code = conn.responseCode
      val stream = if (code in 200..299) conn.inputStream else conn.errorStream
      val bos = ByteArrayOutputStream()
      val buf = ByteArray(8192)
      var total = 0
      stream?.use { inp ->
        while (total < MAX_SUB_BYTES) {
          val r = inp.read(buf, 0, minOf(buf.size, MAX_SUB_BYTES - total))
          if (r <= 0) break
          bos.write(buf, 0, r)
          total += r
        }
      }
      code to String(bos.toByteArray(), Charsets.UTF_8).trim()
    } catch (_: Throwable) {
      null
    } finally {
      try { conn?.disconnect() } catch (_: Throwable) {}
    }
  }

  private fun httpGetFragmentedCleanIp(urlStr: String, headers: Map<String, String>): Pair<Int, String>? {
    val u = try { URL(urlStr) } catch (_: Throwable) { return null }
    val host = u.host
    val pathQ = (u.path.ifBlank { "/" }) + (if (!u.query.isNullOrBlank()) "?${u.query}" else "")
    for (cleanIp in CLOUDFLARE_CLEAN_IPS) {
      var rawSock: Socket? = null
      var sslSock: SSLSocket? = null
      try {
        rawSock = Socket()
        rawSock.tcpNoDelay = true
        rawSock.connect(InetSocketAddress(InetAddress.getByName(cleanIp), 443), 3000)
        rawSock.soTimeout = 5000
        val fragSock = object : Socket() {
          override fun getInputStream() = rawSock.getInputStream()
          override fun getOutputStream() = ClientHelloFragmentStream(rawSock.getOutputStream())
          override fun close() = rawSock.close()
          override fun isConnected() = rawSock.isConnected
          override fun isClosed() = rawSock.isClosed
          override fun getInetAddress() = rawSock.inetAddress
          override fun getPort() = rawSock.port
          override fun getLocalAddress() = rawSock.localAddress
          override fun getLocalPort() = rawSock.localPort
          override fun getRemoteSocketAddress() = rawSock.remoteSocketAddress
          override fun getLocalSocketAddress() = rawSock.localSocketAddress
          override fun setSoTimeout(t: Int) { rawSock.soTimeout = t }
          override fun getSoTimeout() = rawSock.soTimeout
          override fun setTcpNoDelay(on: Boolean) { rawSock.tcpNoDelay = on }
          override fun getTcpNoDelay() = rawSock.tcpNoDelay
        }
        val factory = SSLContext.getDefault().socketFactory as SSLSocketFactory
        sslSock = factory.createSocket(fragSock, host, 443, true) as SSLSocket
        val params = sslSock.sslParameters
        params.endpointIdentificationAlgorithm = "HTTPS"
        params.applicationProtocols = arrayOf("http/1.1")
        try { params.serverNames = listOf(SNIHostName(host)) } catch (_: Throwable) {}
        sslSock.sslParameters = params
        sslSock.startHandshake()

        val reqSb = StringBuilder()
        reqSb.append("GET ").append(pathQ).append(" HTTP/1.1\r\n")
        reqSb.append("Host: ").append(host).append("\r\n")
        reqSb.append("User-Agent: KeepConnect/3.0\r\n")
        reqSb.append("Accept: application/json\r\n")
        headers.forEach { (k, v) -> reqSb.append(k).append(": ").append(v).append("\r\n") }
        reqSb.append("Connection: close\r\n\r\n")
        sslSock.outputStream.write(reqSb.toString().toByteArray(Charsets.UTF_8))
        sslSock.outputStream.flush()

        val bos = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        val maxRead = MAX_SUB_BYTES + 8192
        var total = 0
        sslSock.inputStream.use { inp ->
          while (total < maxRead) {
            val r = inp.read(buf, 0, minOf(buf.size, maxRead - total))
            if (r <= 0) break
            bos.write(buf, 0, r)
            total += r
          }
        }
        val (code, body) = decodeChunkedHttpBytes(bos.toByteArray())
        if (code <= 0) continue
        return code to body
      } catch (_: Throwable) {
      } finally {
        try { sslSock?.close() } catch (_: Throwable) {}
        try { rawSock?.close() } catch (_: Throwable) {}
      }
    }
    return null
  }

  private fun resolveMirrorFromDnsTxt(baseHost: String): String? {
    val cleanHost = baseHost.trim().removePrefix("https://").substringBefore("/").substringBefore(":")
    if (cleanHost.isBlank()) return null
    val txtDomain = "_kpc.$cleanHost"
    val dohUrls = listOf(
      "https://1.1.1.1/dns-query?name=${URLEncoder.encode(txtDomain, "UTF-8")}&type=16",
      "https://8.8.8.8/resolve?name=${URLEncoder.encode(txtDomain, "UTF-8")}&type=16"
    )
    for (u in dohUrls) {
      var conn: HttpURLConnection? = null
      try {
        conn = (URL(u).openConnection() as HttpURLConnection).apply {
          connectTimeout = 3000; readTimeout = 3000
          setRequestProperty("Accept", "application/dns-json")
        }
        if (conn.responseCode in 200..299) {
          val ans = JSONObject(conn.inputStream.bufferedReader().use { it.readText() }).optJSONArray("Answer") ?: continue
          for (i in 0 until ans.length()) {
            val data = ans.optJSONObject(i)?.optString("data", "")?.trim('"', ' ').orEmpty()
            val candidate = when {
              data.startsWith(VIP_ENC_PREFIX, true) -> decryptVipPayload(data)
              data.startsWith("kpc_url=", true) -> data.substringAfter("=").trim()
              data.startsWith("https://", true) -> data
              else -> ""
            }
            if (candidate.startsWith("https://", true)) return candidate.trimEnd('/')
          }
        }
      } catch (_: Throwable) {
      } finally {
        try { conn?.disconnect() } catch (_: Throwable) {}
      }
    }
    return null
  }

  private fun formatSubscriptionUserInfo(rawHeader: String, devUsed: Int, maxDev: Int): String {
    val isFa = AppTheme.isFa
    val parts = mutableListOf<String>()
    if (rawHeader.isNotBlank()) {
      val kv = rawHeader.split(";").mapNotNull { seg ->
        val eq = seg.indexOf('=')
        if (eq > 0) seg.substring(0, eq).trim().lowercase() to (seg.substring(eq + 1).trim().toLongOrNull() ?: 0L) else null
      }.toMap()
      val used = (kv["upload"] ?: 0L) + (kv["download"] ?: 0L)
      val total = kv["total"] ?: 0L
      val exp = kv["expire"] ?: 0L
      if (total > 0L) {
        val remain = (total - used).coerceAtLeast(0L)
        parts.add((if (isFa) "حجم باقی‌مانده: " else "Left: ") + TunnelVpnService.formatBytes(remain) + " / " + TunnelVpnService.formatBytes(total))
      } else if (used > 0L) {
        parts.add((if (isFa) "مصرف: " else "Used: ") + TunnelVpnService.formatBytes(used))
      }
      if (exp > 0L) {
        val dateStr = SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date(exp * 1000L))
        parts.add((if (isFa) "انقضا: " else "Exp: ") + dateStr)
      }
    }
    if (maxDev > 0) {
      parts.add((if (isFa) "دستگاه: " else "Devices: ") + "$devUsed/$maxDev")
    }
    return parts.joinToString(" • ")
  }

  fun fetchFromKeepConfigServer(
    context: Context,
    protoKey: String,
    licenseOverride: String = ""
  ): KeepConfigFetchResult {
    val isFa = AppTheme.isFa
    lastFetchError = ""
    val code = licenseOverride.trim().uppercase().ifBlank { getLicenseCode(context) }.ifBlank { "FREE-AUTO" }
    val devId = getDeviceIdHash(context)
    val ts = (System.currentTimeMillis() / 1000L).toString()
    val protoNorm = protoKey.trim().lowercase().ifBlank { "all" }
    val sig = computeHmacSha256Hex("$code|$devId|$ts|$protoNorm")
    val headers = mapOf(
      "X-Kpc-Code" to code,
      "X-Kpc-Dev" to devId,
      "X-Kpc-Ts" to ts,
      "X-Kpc-Sig" to sig
    )
    val isTunnelUp = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
    val mirrors = getWorkerMirrors(context)
    var respPair: Pair<Int, String>? = null

    fun tryMirror(baseUrl: String): Pair<Int, String>? {
      val fullUrl = "$baseUrl/v1/fetch?proto=${URLEncoder.encode(protoNorm, "UTF-8")}"
      if (isTunnelUp) {
        httpGetWithHeaders(fullUrl, headers, viaSocks = true)?.let { return it }
      }
      httpGetWithHeaders(fullUrl, headers, viaSocks = false)?.let { return it }
      return httpGetFragmentedCleanIp(fullUrl, headers)
    }

    for (m in mirrors) {
      val r = tryMirror(m)
      if (r != null) {
        respPair = r
        break
      }
    }

    if (respPair == null && mirrors.isNotEmpty()) {
      val bootstrapped = resolveMirrorFromDnsTxt(mirrors.first())
      if (!bootstrapped.isNullOrBlank() && !mirrors.contains(bootstrapped)) {
        val r = tryMirror(bootstrapped)
        if (r != null) {
          respPair = r
          saveWorkerMirrors(context, bootstrapped)
        }
      }
    }

    if (respPair == null) {
      lastFetchError = if (isFa) "✗ ارتباط با سرور KeepConfig برقرار نشد" else "✗ KeepConfig server unreachable"
      return KeepConfigFetchResult(false, emptyList(), "", lastFetchError)
    }

    val (httpCode, body) = respPair
    return try {
      val j = JSONObject(body)
      if (httpCode !in 200..299 || !j.optBoolean("ok", false)) {
        val err = j.optString("error", "HTTP $httpCode")
        lastFetchError = "✗ $err"
        return KeepConfigFetchResult(false, emptyList(), "", lastFetchError)
      }
      val payload = j.optString("payload", "").trim()
      val userInfoSummary = formatSubscriptionUserInfo(
        j.optString("userinfo", ""),
        j.optInt("devicesUsed", 1),
        j.optInt("maxDevices", 2)
      )
      if (userInfoSummary.isNotBlank()) saveLastUserInfo(context, userInfoSummary)

      val rawLines = unwrapVipBodyLines(payload)
      val nodes = buildLockedServerNodes(rawLines, protoNorm)
      if (nodes.isEmpty()) {
        lastFetchError = if (isFa) "✗ کانفیگی برای این پروتکل در اشتراک یافت نشد" else "✗ No matching $protoNorm config found"
        KeepConfigFetchResult(false, emptyList(), userInfoSummary, lastFetchError)
      } else {
        lastFetchError = ""
        AppLogger.log("KeepConfig: Delivered ${nodes.size} encrypted device-bound config(s)")
        KeepConfigFetchResult(
          success = true,
          nodes = nodes,
          userInfoText = userInfoSummary,
          message = if (isFa) "✓ ${nodes.size} کانفیگ قفل‌شده KeepConfig دریافت شد" else "✓ Received ${nodes.size} locked KeepConfig(s)"
        )
      }
    } catch (e: Throwable) {
      lastFetchError = "✗ ${e.message}"
      KeepConfigFetchResult(false, emptyList(), "", lastFetchError)
    }
  }

  private fun unwrapVipBodyLines(rawBody: String, depth: Int = 0): List<String> {
    if (depth > 3) return emptyList()
    var current = rawBody.trim()
    if (current.isEmpty()) return emptyList()
    if (current.startsWith(VIP_ENC_PREFIX, ignoreCase = true)) {
      current = decryptVipPayload(current)
      if (current.isEmpty()) return emptyList()
    }
    if (!current.contains("://") && !ConfigParser.isWireGuardIniConfig(current) && !ConfigParser.isDnsTunnelTomlOrJson(current)) {
      val b64Decoded = ConfigParser.decodeBase64Safe(current)
      if (!b64Decoded.isNullOrBlank()) {
        return unwrapVipBodyLines(b64Decoded, depth + 1)
      }
    }
    if (ConfigParser.isWireGuardIniConfig(current) || ConfigParser.isDnsTunnelTomlOrJson(current) || (current.startsWith("{") && current.endsWith("}"))) {
      return listOf(current)
    }
    val out = mutableListOf<String>()
    for (line in current.lines()) {
      val clean = line.trim()
      if (clean.isEmpty() || clean.startsWith("#") || clean.startsWith("//")) continue
      if (clean.startsWith(VIP_ENC_PREFIX, ignoreCase = true)) {
        out.addAll(unwrapVipBodyLines(clean, depth + 1))
      } else {
        out.add(clean)
      }
    }
    return out
  }

  private fun matchesRequestedProtocol(parsed: ParsedConfig, rawLine: String, targetProto: String): Boolean {
    val t = targetProto.lowercase().trim()
    if (t == "all" || t.isEmpty()) return true
    val p = parsed.protocol.lowercase().trim()
    val rawLow = rawLine.trim().lowercase()
    return when (t) {
      "vless" -> p == "vless"
      "stormdns" -> p in listOf("stormdns", "cottendns", "whitedns", "soar") || rawLow.startsWith("stormdns://")
      "amneziawg" -> p in listOf("amneziawg", "awg", "wireguard", "wg")
      "slipstream" -> p == "slipstream" || rawLow.startsWith("slipstream://")
      "hysteria2" -> p in listOf("hysteria2", "hy2", "hysteria")
      "openvpn" -> p in listOf("openvpn", "ovpn")
      else -> p == t
    }
  }
  private fun buildLockedServerNodes(rawConfigs: List<String>, targetProto: String): List<ServerNode> {
    val specTitle = VIP_PROTOCOLS.firstOrNull { it.key == targetProto.lowercase() }?.title ?: targetProto.uppercase()
    val resultNodes = mutableListOf<ServerNode>()
    var idx = 1
    for (candidate in rawConfigs) {
      val parsed = ConfigParser.parse(candidate) ?: continue
      if (!matchesRequestedProtocol(parsed, candidate, targetProto)) continue
      val flag = GeoIpHelper.detectFlagFast(parsed.server, parsed.name)
      val anonName = if (targetProto == "all") "KeepConfig • ${parsed.protocol.uppercase()} #$idx" else "KeepConfig • $specTitle #$idx"
      val trimmedCand = candidate.trim()
      val lowCand = trimmedCand.lowercase()
      val preserveOriginalUri = lowCand.startsWith("vless://") ||
        lowCand.startsWith("trojan://") ||
        lowCand.startsWith("hysteria2://") ||
        lowCand.startsWith("hy2://") ||
        lowCand.startsWith("tuic://") ||
        lowCand.startsWith("ss://")
      val cleanRaw = if (preserveOriginalUri) {
        trimmedCand.substringBefore("#") + "#" + URLEncoder.encode(anonName, "UTF-8").replace("+", "%20")
      } else {
        parsed.copy(name = anonName).toRawConfig().ifBlank { trimmedCand }
      }
      resultNodes.add(
        ServerNode(
          id = "vip_${targetProto}_${System.currentTimeMillis()}_${idx}_${cleanRaw.hashCode()}",
          name = anonName,
          address = parsed.server,
          port = parsed.port,
          protocol = parsed.protocol.uppercase(),
          rawConfig = cleanRaw,
          countryFlag = flag,
          isVipLocked = true
        )
      )
      idx++
    }
    return resultNodes
  }

  fun parseOfflineVipBlob(offlineBlob: String, protoKey: String): List<ServerNode> {
    val decrypted = decryptVipPayload(offlineBlob.trim())
    if (decrypted.isBlank()) return emptyList()
    val rawLines = unwrapVipBodyLines(decrypted)
    val nodes = buildLockedServerNodes(rawLines, protoKey)
    if (nodes.isNotEmpty()) {
      lastFetchError = ""
      AppLogger.log("KeepConfig: Imported ${nodes.size} offline encrypted config(s)")
    }
    return nodes
  }

  fun fetchVipConfigs(context: Context, protoKey: String): List<ServerNode> {
    lastFetchError = ""
    // 1. Direct 1-Tap Free / Locked Worker Fetch (zero setup)
    val res = fetchFromKeepConfigServer(context, protoKey)
    if (res.success && res.nodes.isNotEmpty()) return res.nodes
    if (res.message.isNotBlank()) lastFetchError = res.message
    // 2. Emergency Offline vipenc:// blob if saved
    val offlineDecrypted = getSourceForProtocol(context, protoKey)
    if (offlineDecrypted.isBlank()) return emptyList()
    val rawLines = unwrapVipBodyLines(offlineDecrypted)
    val nodes = buildLockedServerNodes(rawLines, protoKey)
    if (nodes.isNotEmpty()) {
      lastFetchError = ""
      AppLogger.log("KeepConfig: Delivered ${nodes.size} offline encrypted config(s)")
    }
    return nodes
  }
}

@Composable
fun VipSourceSettingsDialog(
  initialProtoKey: String = "all",
  initialErrorMessage: String = "",
  onDismiss: () -> Unit,
  onSavedAndFetch: (String) -> Unit = {},
  onNodesFetched: ((List<ServerNode>, String) -> Unit)? = null
) {
  val context = LocalContext.current
  val scope = rememberCoroutineScope()
  val isFa = AppTheme.isFa
  var activeProto by remember { mutableStateOf(if (initialProtoKey.isBlank()) "all" else initialProtoKey.lowercase()) }
  var licenseInput by remember { mutableStateOf(VipConfigVault.getLicenseCode(context)) }
  var showOfflineInput by remember { mutableStateOf(false) }
  var offlineBlobInput by remember { mutableStateOf("") }
  val deviceIdShort = remember { VipConfigVault.getDeviceIdHash(context).take(12).uppercase() }
  var liveUserInfo by remember { mutableStateOf(VipConfigVault.getLastUserInfo(context)) }
  var isFetching by remember { mutableStateOf(false) }
  var statusText by remember { mutableStateOf(initialErrorMessage) }
  var isStatusError by remember { mutableStateOf(initialErrorMessage.isNotBlank()) }

  Dialog(
    onDismissRequest = { if (!isFetching) onDismiss() },
    properties = DialogProperties(usePlatformDefaultWidth = false)
  ) {
    Surface(
      modifier = Modifier.fillMaxSize(),
      color = AppTheme.SurfaceCard
    ) {
      Column(
        modifier = Modifier
          .fillMaxSize()
          .padding(16.dp),
        verticalArrangement = Arrangement.SpaceBetween
      ) {
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically
        ) {
          Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(Icons.Default.Lock, contentDescription = null, tint = AppTheme.AccentTeal, modifier = Modifier.size(18.dp))
            Text(
              text = if (isFa) "فعال‌سازی اشتراک KeepConfig" else "KeepConfig Activation",
              color = AppTheme.GrayLight,
              fontWeight = FontWeight.ExtraBold,
              fontSize = 15.sp
            )
          }
          IconButton(onClick = { if (!isFetching) onDismiss() }, modifier = Modifier.size(28.dp)) {
            Icon(Icons.Default.Close, contentDescription = "Close", tint = AppTheme.GrayMuted)
          }
        }
        HorizontalDivider(color = AppTheme.BorderSubtle, modifier = Modifier.padding(vertical = 8.dp))

        Column(
          modifier = Modifier
            .weight(1f)
            .verticalScroll(rememberScrollState()),
          verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
          Text(
            text = if (isFa) "کد اشتراک اختصاصی خود را وارد کنید (مانند KPC-XXXX-XXXX) تا کانفیگ‌های پرسرعت به‌صورت امن و رمزنگاری‌شده دریافت شوند:" else "Enter your personal license code (e.g. KPC-XXXX-XXXX) to securely activate and fetch your encrypted configs:",
            color = AppTheme.GrayMuted,
            fontSize = 11.5.sp
          )
          OutlinedTextField(
            value = licenseInput,
            onValueChange = { licenseInput = it.uppercase() },
            label = { Text(if (isFa) "کد اشتراک (KPC-XXXX-XXXX)" else "License Code (KPC-XXXX-XXXX)", fontSize = 11.sp) },
            singleLine = true,
            enabled = !isFetching,
            textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontWeight = FontWeight.ExtraBold, fontSize = 15.sp),
            modifier = Modifier.fillMaxWidth(),
            colors = OutlinedTextFieldDefaults.colors(
              focusedTextColor = AppTheme.GrayLight,
              unfocusedTextColor = AppTheme.GrayLight,
              focusedBorderColor = AppTheme.AccentTeal,
              unfocusedBorderColor = AppTheme.BorderSubtle
            )
          )

          Surface(
            color = AppTheme.SurfaceDark,
            shape = RoundedCornerShape(10.dp),
            border = androidx.compose.foundation.BorderStroke(0.85.dp, AppTheme.BorderSubtle),
            modifier = Modifier.fillMaxWidth()
          ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
              Row(
                modifier = Modifier.fillMaxWidth().clickable {
                  val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                  cm.setPrimaryClip(ClipData.newPlainText("Device ID", deviceIdShort))
                  KpcToast.makeText(context, if (isFa) "شناسه دستگاه کپی شد ✓" else "Device ID copied ✓", Toast.LENGTH_SHORT).show()
                },
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
              ) {
                Text(
                  text = (if (isFa) "شناسه دستگاه: " else "Device ID: ") + deviceIdShort,
                  color = AppTheme.AccentTeal,
                  fontSize = 11.sp,
                  fontWeight = FontWeight.ExtraBold,
                  fontFamily = FontFamily.Monospace
                )
                Icon(Icons.Default.ContentCopy, contentDescription = "Copy ID", tint = AppTheme.GrayMuted, modifier = Modifier.size(15.dp))
              }
              if (liveUserInfo.isNotBlank()) {
                HorizontalDivider(color = AppTheme.BorderSubtle, thickness = 0.6.dp)
                Text(text = liveUserInfo, color = AppTheme.GrayLight, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
              }
            }
          }

          Text(
            text = if (isFa) "انتخاب پروتکل دریافتی:" else "Select Protocol:",
            color = AppTheme.GrayMuted,
            fontSize = 11.sp
          )
          Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
          ) {
            (listOf(VipProtocolSpec("all", if (isFa) "همه (All)" else "All", "ALL")) + VipConfigVault.VIP_PROTOCOLS).forEach { spec ->
              val isSel = activeProto == spec.key
              Surface(
                color = if (isSel) Color(0xFF1B4D3E) else AppTheme.SurfaceDark,
                shape = RoundedCornerShape(7.dp),
                border = androidx.compose.foundation.BorderStroke(0.9.dp, if (isSel) AppTheme.AccentTeal else AppTheme.BorderSubtle),
                modifier = Modifier.clickable(enabled = !isFetching) { activeProto = spec.key }
              ) {
                Text(
                  text = spec.title,
                  color = if (isSel) Color(0xFFF8F8FF) else AppTheme.GrayMuted,
                  fontSize = 11.sp,
                  fontWeight = FontWeight.Bold,
                  modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp)
                )
              }
            }
          }

          Text(
            text = if (isFa) "کد آفلاین اضطراری (vipenc://) دارید؟" else "Have an offline emergency code (vipenc://)?",
            color = AppTheme.GrayMuted,
            fontSize = 10.5.sp,
            modifier = Modifier.padding(top = 4.dp).clickable(enabled = !isFetching) { showOfflineInput = !showOfflineInput }
          )
          if (showOfflineInput) {
            OutlinedTextField(
              value = offlineBlobInput,
              onValueChange = { offlineBlobInput = it },
              label = { Text(if (isFa) "کد رمزنگاری‌شده vipenc://..." else "Paste vipenc://... code", fontSize = 10.5.sp) },
              minLines = 3,
              maxLines = 5,
              enabled = !isFetching,
              modifier = Modifier.fillMaxWidth(),
              colors = OutlinedTextFieldDefaults.colors(
                focusedTextColor = AppTheme.GrayLight,
                unfocusedTextColor = AppTheme.GrayLight,
                focusedBorderColor = AppTheme.AccentTeal,
                unfocusedBorderColor = AppTheme.BorderSubtle
              )
            )
          }

          if (statusText.isNotBlank()) {
            Surface(
              color = if (isStatusError) Color(0x22EF4444) else Color(0x2210B981),
              shape = RoundedCornerShape(9.dp),
              border = androidx.compose.foundation.BorderStroke(
                0.9.dp,
                if (isStatusError) Color(0xFFF87171) else Color(0xFF34D399)
              ),
              modifier = Modifier.fillMaxWidth()
            ) {
              Text(
                text = statusText,
                color = if (isStatusError) (if (AppTheme.isLight) Color(0xFFB91C1C) else Color(0xFFFCA5A5)) else (if (AppTheme.isLight) Color(0xFF047857) else Color(0xFF4ADE80)),
                fontSize = 11.5.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.padding(11.dp)
              )
            }
          }
        }

        Spacer(modifier = Modifier.height(10.dp))
        Button(
          enabled = !isFetching,
          onClick = {
            val trimmedOffline = offlineBlobInput.trim()
            val trimmedCode = licenseInput.trim().uppercase()
            if (showOfflineInput && trimmedOffline.startsWith("vipenc://", true)) {
              isFetching = true
              isStatusError = false
              statusText = if (isFa) "⏳ در حال رمزگشایی کد آفلاین..." else "⏳ Decrypting offline key..."
              scope.launch {
                try {
                  val nodes = withContext(Dispatchers.IO) {
                    VipConfigVault.saveSourceForProtocol(context, activeProto, trimmedOffline)
                    VipConfigVault.parseOfflineVipBlob(trimmedOffline, activeProto)
                  }
                  if (nodes.isNotEmpty()) {
                    val okMsg = if (isFa) "✓ ${nodes.size} کانفیگ آفلاین اضافه شد" else "✓ Imported ${nodes.size} offline config(s)"
                    if (onNodesFetched != null) onNodesFetched(nodes, okMsg) else onSavedAndFetch(activeProto)
                  } else {
                    isStatusError = true
                    statusText = if (isFa) "✗ کد vipenc:// نامعتبر است یا با این پروتکل همخوانی ندارد" else "✗ Invalid vipenc:// blob or protocol mismatch"
                  }
                } finally {
                  isFetching = false
                }
              }
              return@Button
            }
            if (trimmedCode.isBlank()) {
              isStatusError = true
              statusText = if (isFa) "✗ لطفاً کد اشتراک (KPC-XXXX-XXXX) را وارد کنید" else "✗ Please enter your license code (KPC-XXXX-XXXX)"
              return@Button
            }
            VipConfigVault.saveLicenseCode(context, trimmedCode)
            isFetching = true
            isStatusError = false
            statusText = if (isFa) "⏳ در حال اتصال امن به سرور KeepConfig..." else "⏳ Connecting securely to KeepConfig..."
            scope.launch {
              val res = withContext(Dispatchers.IO) {
                VipConfigVault.fetchFromKeepConfigServer(context, activeProto, trimmedCode)
              }
              isFetching = false
              if (res.userInfoText.isNotBlank()) liveUserInfo = res.userInfoText
              if (res.success && res.nodes.isNotEmpty()) {
                isStatusError = false
                statusText = res.message
                if (onNodesFetched != null) onNodesFetched(res.nodes, res.message) else onSavedAndFetch(activeProto)
              } else {
                isStatusError = true
                statusText = res.message.ifBlank {
                  if (isFa) "✗ دریافت ناموفق بود" else "✗ Fetch failed"
                }
              }
            }
          },
          colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF1B4D3E)),
          shape = RoundedCornerShape(10.dp),
          modifier = Modifier.fillMaxWidth().height(46.dp)
        ) {
          if (isFetching) {
            CircularProgressIndicator(modifier = Modifier.size(16.dp), color = Color(0xFFF8F8FF), strokeWidth = 2.dp)
            Spacer(modifier = Modifier.width(8.dp))
            Text(if (isFa) "در حال دریافت..." else "Fetching...", color = Color(0xFFF8F8FF), fontSize = 13.sp, fontWeight = FontWeight.ExtraBold)
          } else {
            Text(if (isFa) "فعال‌سازی و دریافت کانفیگ" else "Activate & Fetch Config", color = Color(0xFFF8F8FF), fontSize = 13.sp, fontWeight = FontWeight.ExtraBold)
          }
        }
      }
    }
  }
}