package com.example.vpnclient.core

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import com.example.vpnclient.BuildConfig
import com.example.vpnclient.service.TunnelVpnService
import com.example.vpnclient.ui.AppTheme
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.File
import java.io.FileOutputStream
import java.io.FilterOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import java.util.zip.ZipInputStream
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.TimeUnit

data class CoreUpdateResult(
  val coreKey: String,
  val displayName: String,
  val currentVersion: String,
  val latestVersion: String,
  val updated: Boolean,
  val message: String
)

data class AppUpdateCheckResult(
  val currentVersion: String,
  val latestVersion: String,
  val hasUpdate: Boolean,
  val downloadUrl: String,
  val releasePageUrl: String,
  val message: String,
  val versionCode: Long = 0L,
  val changelog: String = "",
  val sha256: String = "",
  val forceUpdate: Boolean = false,
  val targetAbi: String = ""
)

object CoreUpdaterManager {
  private const val PREFS_UPDATES = "kpc_core_updates_prefs"

  private val DEFAULT_VPS_UPDATE_URL: String = BuildConfig.KPC_UPDATE_URL
  private const val MAX_DOWNLOAD_BYTES = 200L * 1024L * 1024L

  fun getAppVersionName(context: Context): String {
    return try {
      val pInfo = context.packageManager.getPackageInfo(context.packageName, 0)
      val vName = pInfo.versionName?.trim().orEmpty().ifBlank { "1.0" }
      if (vName.startsWith("v", ignoreCase = true)) vName else "v$vName"
    } catch (_: Throwable) { "v1.0" }
  }

  fun getAppVersionCode(context: Context): Long {
    return try {
      val pInfo = context.packageManager.getPackageInfo(context.packageName, 0)
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pInfo.longVersionCode
      else @Suppress("DEPRECATION") pInfo.versionCode.toLong()
    } catch (_: Throwable) { 1L }
  }


  fun getVpsUpdateUrl(context: Context): String = DEFAULT_VPS_UPDATE_URL

  fun detectDeviceAbi(): String {
    val abis64 = Build.SUPPORTED_64_BIT_ABIS.map { it.lowercase() }
    val abisAll = Build.SUPPORTED_ABIS.map { it.lowercase() }
    return when {
      abis64.any { it.contains("arm64") || it.contains("aarch64") } ||
        abisAll.any { it.contains("arm64") || it.contains("aarch64") } -> "arm64-v8a"
      abisAll.any { it.contains("armeabi-v7a") || it.contains("armv7") || it.contains("armeabi") } -> "armeabi-v7a"
      else -> "universal"
    }
  }

  fun getInstalledVersion(context: Context, coreKey: String): String {
    val builtInVer = when (coreKey) {
      "xray" -> CoreBridge.getVersion()
      "v2fly" -> V2FlyBridge.getVersion()
      "masterdns" -> "v2026-masterdns"
      "stormdns" -> "v2026-stormdns"
      "singbox" -> SingBoxBridge.getVersion()
      "aether" -> AetherBridge.getVersion()
      else -> "v1.0.0"
    }
    val saved = context.getSharedPreferences(PREFS_UPDATES, Context.MODE_PRIVATE)
      .getString("ver_$coreKey", "")?.trim().orEmpty()
    return if (saved.isNotEmpty() && isNewerVersion(saved, builtInVer)) saved else builtInVer
  }

  private fun saveInstalledVersion(context: Context, coreKey: String, version: String) {
    context.getSharedPreferences(PREFS_UPDATES, Context.MODE_PRIVATE)
      .edit().putString("ver_$coreKey", version.trim()).apply()
  }

  private fun isAllowedGitHubUrl(urlStr: String): Boolean {
    return try {
      val u = URL(urlStr)
      val host = u.host.lowercase()
      u.protocol.equals("https", true) && (
        host == "api.github.com" || host == "github.com" ||
          host.endsWith(".github.com") || host.endsWith(".githubusercontent.com")
        )
    } catch (_: Throwable) { false }
  }

  private fun openGitHubConnection(urlStr: String, acceptHeader: String, timeoutMs: Int = 9000): HttpURLConnection? {
    val useSocks = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
    val proxies = if (useSocks) {
      listOf(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", CoreBridge.getActiveSocks5Port())), Proxy.NO_PROXY)
    } else listOf(Proxy.NO_PROXY)
    for (proxy in proxies) {
      var currentUrl = urlStr
      var conn: HttpURLConnection? = null
      try {
        for (hop in 0 until 5) {
          if (!isAllowedGitHubUrl(currentUrl)) break
          val url = URL(currentUrl)
          conn = (if (proxy == Proxy.NO_PROXY) url.openConnection() else url.openConnection(proxy)) as HttpURLConnection
          conn.instanceFollowRedirects = false
          conn.connectTimeout = timeoutMs
          conn.readTimeout = timeoutMs
          conn.setRequestProperty("User-Agent", "KeepConnect-Updater/3.0")
          conn.setRequestProperty("Accept", acceptHeader)
          val code = conn.responseCode
          if (code in 300..399) {
            val loc = conn.getHeaderField("Location")?.trim().orEmpty()
            conn.disconnect()
            conn = null
            if (loc.isEmpty()) break
            currentUrl = URL(url, loc).toString()
            continue
          }
          return conn
        }
      } catch (_: Throwable) {
        try { conn?.disconnect() } catch (_: Throwable) {}
      }
    }
    return null
  }

  private fun openFlexibleConnection(
    urlStr: String,
    acceptHeader: String,
    connectTimeoutMs: Int = 10000,
    readTimeoutMs: Int = 15000
  ): HttpURLConnection? {
    val useSocks = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
    val candidates = if (useSocks) {
      listOf(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", CoreBridge.getActiveSocks5Port())), Proxy.NO_PROXY)
    } else listOf(Proxy.NO_PROXY)
    for (proxy in candidates) {
      var currentUrl = urlStr
      var conn: HttpURLConnection? = null
      try {
        for (hop in 0 until 5) {
          val url = URL(currentUrl)
          if (!url.protocol.equals("https", true)) break
          if (proxy == Proxy.NO_PROXY) {
            val sysIp = try { InetAddress.getByName(url.host).hostAddress.orEmpty() } catch (_: Throwable) { "" }
            if (sysIp.startsWith("10.10.") || sysIp.startsWith("127.")) break
          }
          conn = (if (proxy == Proxy.NO_PROXY) url.openConnection() else url.openConnection(proxy)) as HttpURLConnection
          conn.instanceFollowRedirects = false
          conn.useCaches = false
          conn.connectTimeout = connectTimeoutMs
          conn.readTimeout = readTimeoutMs
          conn.setRequestProperty("User-Agent", "KeepConnect-VPS-Updater/3.0")
          conn.setRequestProperty("Accept", acceptHeader)
          conn.setRequestProperty("Cache-Control", "no-cache, no-store")
          val code = conn.responseCode
          if (code in 300..399) {
            val loc = conn.getHeaderField("Location")?.trim().orEmpty()
            conn.disconnect()
            conn = null
            if (loc.isEmpty()) break
            currentUrl = URL(url, loc).toString()
            continue
          }
          return conn
        }
      } catch (_: Throwable) {
        try { conn?.disconnect() } catch (_: Throwable) {}
      }
    }
    return null
  }

  private class HelloFragStream(out: OutputStream) : FilterOutputStream(out) {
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
            if (pos < end) try { Thread.sleep(4) } catch (_: Throwable) {}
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
    val out = java.io.ByteArrayOutputStream()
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

  private fun fetchJsonViaDohFragmented(urlStr: String): String? {
    val u = try { URL(urlStr) } catch (_: Throwable) { return null }
    if (!u.protocol.equals("https", true)) return null
    val host = u.host
    val port = if (u.port > 0) u.port else 443
    val pathQ = (u.path.ifBlank { "/update.json" }) + (if (!u.query.isNullOrBlank()) "?${u.query}" else "")
    val ips = mutableListOf<String>()
    DnsCleanResolver.resolveDohIp(host)?.let { ips.add(it) }
    ips.addAll(listOf("162.159.135.42", "104.18.2.161", "188.114.96.3"))
    for (ip in ips.distinct()) {
      var rawSock: Socket? = null
      var sslSock: SSLSocket? = null
      try {
        rawSock = Socket()
        rawSock.tcpNoDelay = true
        rawSock.connect(InetSocketAddress(InetAddress.getByName(ip), port), 3500)
        rawSock.soTimeout = 5000
        val fragSock = object : Socket() {
          override fun getInputStream() = rawSock.getInputStream()
          override fun getOutputStream() = HelloFragStream(rawSock.getOutputStream())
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
        sslSock = factory.createSocket(fragSock, host, port, true) as SSLSocket
        val params = sslSock.sslParameters
        params.endpointIdentificationAlgorithm = "HTTPS"
        params.applicationProtocols = arrayOf("http/1.1")
        try { params.serverNames = listOf(SNIHostName(host)) } catch (_: Throwable) {}
        sslSock.sslParameters = params
        sslSock.startHandshake()
        val req = "GET $pathQ HTTP/1.1\r\nHost: $host\r\nUser-Agent: KeepConnect/3.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        sslSock.outputStream.write(req.toByteArray(Charsets.UTF_8))
        sslSock.outputStream.flush()
        val bos = java.io.ByteArrayOutputStream()
        val buf = ByteArray(4096)
        val maxRead = 128 * 1024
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
        if (code in 200..299 && body.startsWith("{")) return body
      } catch (_: Throwable) {
      } finally {
        try { sslSock?.close() } catch (_: Throwable) {}
        try { rawSock?.close() } catch (_: Throwable) {}
      }
    }
    return null
  }

  private fun normalizeVer(v: String): String {
    val m = Regex("""\d+(?:\.\d+)+""").findAll(v.trim()).lastOrNull()?.value
    return m ?: v.trim().lowercase().removePrefix("v").substringBefore("-")
  }

  private fun isNewerVersion(latestTag: String, currentTag: String): Boolean {
    val lParts = normalizeVer(latestTag).split(".").map { it.filter { ch -> ch.isDigit() }.toIntOrNull() ?: 0 }
    val cParts = normalizeVer(currentTag).split(".").map { it.filter { ch -> ch.isDigit() }.toIntOrNull() ?: 0 }
    val maxLen = maxOf(lParts.size, cParts.size)
    for (i in 0 until maxLen) {
      val l = lParts.getOrElse(i) { 0 }
      val c = cParts.getOrElse(i) { 0 }
      if (l > c) return true
      if (l < c) return false
    }
    return false
  }

  fun checkAppUpdate(context: Context): AppUpdateCheckResult {
    val isFa = AppTheme.isFa
    val currentVer = getAppVersionName(context)
    val currentCode = getAppVersionCode(context)
    val feedUrl = DEFAULT_VPS_UPDATE_URL.trim()
    if (feedUrl.isBlank()) {
      return AppUpdateCheckResult(
        currentVersion = currentVer, latestVersion = currentVer, hasUpdate = false,
        downloadUrl = "", releasePageUrl = "https://github.com/KeepC-Pro/KeepConnect-Pro/releases",
        message = if (isFa) "بررسی آپدیت از طریق صفحه Releases گیت‌هاب در دسترس است" else "Check GitHub Releases for updates"
      )
    }
    var rawBody: String? = null
    val conn = openFlexibleConnection(feedUrl, "application/json", 8500, 10000)
    if (conn != null) {
      try {
        if (conn.responseCode in 200..299) {
          rawBody = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }.trim()
        }
      } catch (_: Throwable) {
      } finally {
        try { conn.disconnect() } catch (_: Throwable) {}
      }
    }
    if (rawBody.isNullOrBlank()) rawBody = fetchJsonViaDohFragmented(feedUrl)
    if (rawBody.isNullOrBlank()) {
      return AppUpdateCheckResult(
        currentVersion = currentVer, latestVersion = currentVer, hasUpdate = false,
        downloadUrl = "", releasePageUrl = feedUrl,
        message = if (isFa) "✗ سرور آپدیت در دسترس نیست؛ اتصال اینترنت یا فیلترشکن را بررسی کنید" else "✗ Update server unreachable; check connection"
      )
    }
    return try {
      val json = JSONObject(rawBody)
      val remoteCode = json.optLong("versionCode", 0L)
      val rawVerName = json.optString("versionName", "").ifBlank { json.optString("version", "") }.trim()
      val latestVer = when {
        rawVerName.isBlank() -> currentVer
        rawVerName.startsWith("v", true) -> rawVerName
        else -> "v$rawVerName"
      }
      val detectedAbi = detectDeviceAbi()
      val rawApkPath = when (detectedAbi) {
        "arm64-v8a" -> json.optString("apkUrlArm64", "").ifBlank { json.optString("apkUrlUniversal", "") }.ifBlank { json.optString("apkUrl", "") }.ifBlank { json.optString("url", "") }
        "armeabi-v7a" -> json.optString("apkUrlArmv7", "").ifBlank { json.optString("apkUrlUniversal", "") }.ifBlank { json.optString("apkUrl", "") }.ifBlank { json.optString("url", "") }
        else -> json.optString("apkUrlUniversal", "").ifBlank { json.optString("apkUrlArm64", "") }.ifBlank { json.optString("apkUrl", "") }.ifBlank { json.optString("url", "") }
      }.trim()
      val resolvedApkUrl = if (rawApkPath.isNotEmpty()) {
        try { URL(URL(feedUrl), rawApkPath).toString() } catch (_: Throwable) { rawApkPath }
      } else ""
      val changelog = if (isFa) {
        json.optString("changelog_fa", "").ifBlank { json.optString("changelog", "") }
      } else {
        json.optString("changelog_en", "").ifBlank { json.optString("changelog", "") }
      }.trim()
      val sha256 = when (detectedAbi) {
        "arm64-v8a" -> json.optString("sha256Arm64", "").ifBlank { json.optString("sha256", "") }
        "armeabi-v7a" -> json.optString("sha256Armv7", "").ifBlank { json.optString("sha256", "") }
        else -> json.optString("sha256Universal", "").ifBlank { json.optString("sha256", "") }
      }.trim().lowercase()
      val forceUpdate = json.optBoolean("forceUpdate", false)
      val hasNewer = when {
        remoteCode > currentCode -> true
        remoteCode in 1..currentCode -> false
        rawVerName.isNotBlank() -> isNewerVersion(latestVer, currentVer)
        else -> false
      }
      if (hasNewer && resolvedApkUrl.isNotBlank()) {
        AppUpdateCheckResult(
          currentVersion = currentVer, latestVersion = latestVer, hasUpdate = true,
          downloadUrl = resolvedApkUrl, releasePageUrl = feedUrl,
          message = if (isFa) "⬆ نسخه جدید ($latestVer) آماده دانلود و نصب است!" else "⬆ New update ($latestVer) is ready!",
          versionCode = remoteCode, changelog = changelog, sha256 = sha256, forceUpdate = forceUpdate, targetAbi = detectedAbi
        )
      } else {
        AppUpdateCheckResult(
          currentVersion = currentVer, latestVersion = latestVer, hasUpdate = false,
          downloadUrl = resolvedApkUrl, releasePageUrl = feedUrl,
          message = if (isFa) "✓ برنامه روی آخرین نسخه است ($currentVer)" else "✓ KeepConnect Pro is up to date ($currentVer)",
          versionCode = remoteCode, changelog = changelog
        )
      }
    } catch (e: Throwable) {
      AppUpdateCheckResult(
        currentVersion = currentVer, latestVersion = currentVer, hasUpdate = false,
        downloadUrl = "", releasePageUrl = feedUrl,
        message = if (isFa) "✗ خطا در بررسی فایل آپدیت" else "✗ Error parsing update manifest"
      )
    }
  }

  private val sharedUpdaterHttpClient: OkHttpClient by lazy {
    OkHttpClient.Builder()
      .connectTimeout(15, TimeUnit.SECONDS)
      .readTimeout(35, TimeUnit.SECONDS)
      .followRedirects(true)
      .followSslRedirects(true)
      .build()
  }

  private fun downloadWithOkHttpDoh(
    apkUrl: String,
    tmpFile: File,
    digest: MessageDigest,
    onProgress: (percent: Int, downloadedBytes: Long, totalBytes: Long) -> Unit
  ): Pair<Long, String?> {
    if (!apkUrl.startsWith("https://", ignoreCase = true)) {
      return 0L to "HTTPS required for APK updates"
    }
    val useSocks = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
    val proxyAttempts = if (useSocks) {
      listOf(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", CoreBridge.getActiveSocks5Port())), Proxy.NO_PROXY)
    } else listOf(Proxy.NO_PROXY)

    val dohDns = object : Dns {
      override fun lookup(hostname: String): List<InetAddress> {
        val dohIp = DnsCleanResolver.resolveDohIp(hostname)
        if (!dohIp.isNullOrBlank()) {
          try { return listOf(InetAddress.getByName(dohIp)) } catch (_: Throwable) {}
        }
        return Dns.SYSTEM.lookup(hostname)
      }
    }

    var lastErr: String? = null
    for (prx in proxyAttempts) {
      try {
        if (tmpFile.exists()) tmpFile.delete()
        digest.reset()
        val clientBuilder = sharedUpdaterHttpClient.newBuilder()
          .dns(dohDns)
        if (prx != Proxy.NO_PROXY) clientBuilder.proxy(prx)
        val req = Request.Builder()
          .url(apkUrl)
          .header("User-Agent", "KeepConnect-VPS-Updater/3.0")
          .header("Accept", "application/vnd.android.package-archive,*/*")
          .header("Cache-Control", "no-cache, no-store")
          .build()
        clientBuilder.build().newCall(req).execute().use { resp ->
          if (!resp.request.url.isHttps) {
            lastErr = "Blocked non-HTTPS redirect"
            return@use
          }
          if (!resp.isSuccessful) {
            lastErr = "HTTP ${resp.code}"
            return@use
          }
          val body = resp.body ?: run { lastErr = "Empty body"; return@use }
          val totalBytes = body.contentLength()
          var downloaded = 0L
          var lastEmitMs = 0L
          body.byteStream().use { inp ->
            FileOutputStream(tmpFile).use { fos ->
              val buf = ByteArray(16384)
              while (true) {
                val r = inp.read(buf)
                if (r <= 0) break
                downloaded += r
                if (downloaded > MAX_DOWNLOAD_BYTES) throw IllegalStateException("APK exceeds max size")
                fos.write(buf, 0, r)
                digest.update(buf, 0, r)
                val now = System.currentTimeMillis()
                if (now - lastEmitMs >= 100L) {
                  lastEmitMs = now
                  val pct = if (totalBytes > 0L) ((downloaded * 100L) / totalBytes).toInt().coerceIn(0, 99) else -1
                  onProgress(pct, downloaded, totalBytes)
                }
              }
              fos.flush()
            }
          }
          if (downloaded >= 500_000L && (totalBytes <= 0L || downloaded == totalBytes)) return downloaded to null
          lastErr = if (totalBytes > 0L && downloaded != totalBytes) "Truncated ($downloaded/$totalBytes)" else "Incomplete file ($downloaded bytes)"
        }
      } catch (e: Throwable) {
        lastErr = e.message ?: e.javaClass.simpleName
      }
    }
    return 0L to lastErr
  }

  fun downloadVpsApk(
    context: Context,
    apkUrl: String,
    expectedSha256: String = "",
    onProgress: (percent: Int, downloadedBytes: Long, totalBytes: Long) -> Unit = { _, _, _ -> }
  ): Pair<File?, String> {
    val isFa = AppTheme.isFa
    val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
    val tmpFile = File(updatesDir, "KeepConnectPro-update.apk.tmp")
    val outApk = File(updatesDir, "KeepConnectPro-update.apk")
    try { if (tmpFile.exists()) tmpFile.delete() } catch (_: Throwable) {}
    try { if (outApk.exists()) outApk.delete() } catch (_: Throwable) {}

    val expectedHash = expectedSha256.trim()
    if (expectedHash.length != 64 || !expectedHash.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
      return null to (if (isFa) "✗ خطای امنیتی: هش SHA-256 معتبر در مانیفست آپدیت وجود ندارد" else "✗ Security error: missing valid SHA-256 checksum in update manifest")
    }

    val digest = MessageDigest.getInstance("SHA-256")
    var (downloaded, errDetail) = downloadWithOkHttpDoh(apkUrl, tmpFile, digest, onProgress)
    var totalBytes = downloaded

    if (downloaded < 500_000L || (totalBytes > 0L && downloaded != totalBytes)) {
      val conn = openFlexibleConnection(apkUrl, "application/vnd.android.package-archive,*/*", 15000, 30000)
      if (conn != null) {
        try {
          if (conn.responseCode in 200..299) {
            if (tmpFile.exists()) tmpFile.delete()
            digest.reset()
            totalBytes = conn.contentLengthLong
            downloaded = 0L
            var lastEmitMs = 0L
            conn.inputStream.use { inp ->
              FileOutputStream(tmpFile).use { fos ->
                val buf = ByteArray(16384)
                while (true) {
                  val r = inp.read(buf)
                  if (r <= 0) break
                  downloaded += r
                  if (downloaded > MAX_DOWNLOAD_BYTES) throw IllegalStateException("APK exceeds max size")
                  fos.write(buf, 0, r)
                  digest.update(buf, 0, r)
                  val now = System.currentTimeMillis()
                  if (now - lastEmitMs >= 100L) {
                    lastEmitMs = now
                    val pct = if (totalBytes > 0L) ((downloaded * 100L) / totalBytes).toInt().coerceIn(0, 99) else -1
                    onProgress(pct, downloaded, totalBytes)
                  }
                }
                fos.flush()
              }
            }
            if (totalBytes > 0L && downloaded != totalBytes) {
              errDetail = "Truncated APK ($downloaded/$totalBytes)"
              downloaded = 0L
            }
          } else {
            errDetail = "HTTP ${conn.responseCode}"
            downloaded = 0L
          }
        } catch (e: Throwable) {
          errDetail = e.message ?: errDetail
          downloaded = 0L
        } finally {
          try { conn.disconnect() } catch (_: Throwable) {}
        }
      }
    }

    if (downloaded < 500_000L || downloaded > MAX_DOWNLOAD_BYTES || (totalBytes > 0L && downloaded != totalBytes)) {
      try { if (tmpFile.exists()) tmpFile.delete() } catch (_: Throwable) {}
      return null to (if (isFa) "✗ دانلود آپدیت ناموفق بود (${errDetail ?: "خطای شبکه"})" else "✗ Download failed (${errDetail ?: "network error"})")
    }
    val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
    if (!actualSha.equals(expectedHash, ignoreCase = true)) {
      try { tmpFile.delete() } catch (_: Throwable) {}
      return null to (if (isFa) "✗ خطای امنیتی: SHA-256 فایل مطابقت ندارد" else "✗ Security error: SHA-256 mismatch")
    }
    if (!tmpFile.renameTo(outApk)) {
      tmpFile.copyTo(outApk, overwrite = true)
      tmpFile.delete()
    }
    onProgress(100, downloaded, if (totalBytes > 0L) totalBytes else downloaded)
    return outApk to (if (isFa) "✓ فایل آپدیت با موفقیت دانلود شد" else "✓ Update APK downloaded successfully")
  }

  private fun getSigningCertSha256Set(context: Context, apkPath: String?): Set<String> {
    val result = mutableSetOf<String>()
    try {
      val pm = context.packageManager
      val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
      } else {
        @Suppress("DEPRECATION")
        android.content.pm.PackageManager.GET_SIGNATURES
      }
      val info = if (apkPath == null) {
        pm.getPackageInfo(context.packageName, flags)
      } else {
        pm.getPackageArchiveInfo(apkPath, flags)
      } ?: return emptySet()
      val sigs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        val si = info.signingInfo
        if (si != null) {
          if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory
        } else null
      } else {
        @Suppress("DEPRECATION")
        info.signatures
      }
      sigs?.forEach { sig ->
        val h = MessageDigest.getInstance("SHA-256").digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
        result.add(h)
      }
    } catch (_: Throwable) {}
    return result
  }

  fun installApk(context: Context, apkFile: File): Pair<Boolean, String> {
    val isFa = AppTheme.isFa
    if (!apkFile.exists() || apkFile.length() < 500_000L) {
      return false to (if (isFa) "✗ فایل نصبی یافت نشد" else "✗ APK file not found")
    }
    val archiveCheck = try {
      context.packageManager.getPackageArchiveInfo(apkFile.absolutePath, 0)
    } catch (_: Throwable) { null }
    if (archiveCheck == null) {
      return false to (if (isFa) "✗ فایل APK ناقص یا خراب است؛ دوباره دانلود کنید" else "✗ Corrupted or incomplete APK; please retry")
    }
    if (archiveCheck.packageName != context.packageName) {
      return false to (if (isFa) "✗ خطای امنیتی: نام پکیج فایل APK مطابقت ندارد" else "✗ Security error: APK package name mismatch")
    }
    val installedSigs = getSigningCertSha256Set(context, null)
    val newApkSigs = getSigningCertSha256Set(context, apkFile.absolutePath)
    if (installedSigs.isEmpty() || newApkSigs.isEmpty()) {
      return false to (if (isFa) "✗ خطای امنیتی: امکان تایید امضای APK وجود ندارد" else "✗ Security error: unable to verify APK signing certificate")
    }
    if (installedSigs.intersect(newApkSigs).isEmpty()) {
      return false to (if (isFa) "⚠ امضای نسخه فعلی (Debug) با نسخه جدید (Release) متفاوت است؛ یک‌بار نسخه قبلی را حذف و نسخه Release را نصب کنید" else "⚠ Signature mismatch (Debug vs Release); uninstall current build once and install Release APK")
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      val canInstall = try { context.packageManager.canRequestPackageInstalls() } catch (_: Throwable) { true }
      if (!canInstall) {
        try {
          val permIntent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${context.packageName}"))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
          context.startActivity(permIntent)
        } catch (_: Throwable) {}
        return false to (if (isFa) "⚠ مجوز نصب برنامه را فعال کرده و دوباره دکمه نصب را بزنید" else "⚠ Enable 'Install unknown apps' permission, then tap Install")
      }
    }
    return try {
      val contentUri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", apkFile)
      val installIntent = Intent(Intent.ACTION_VIEW).apply {
        setDataAndType(contentUri, "application/vnd.android.package-archive")
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
      }
      context.startActivity(installIntent)
      true to (if (isFa) "✓ پنجره نصب نسخه جدید باز شد" else "✓ Android package installer opened")
    } catch (e: Throwable) {
      false to (if (isFa) "✗ خطا در اجرای نصب: ${e.message}" else "✗ Failed to launch installer: ${e.message}")
    }
  }
  private fun pickMatchingAssetUrl(root: JSONObject, coreKey: String): Pair<String, String>? {
    val assets = root.optJSONArray("assets") ?: return null
    val abi = Build.SUPPORTED_ABIS.firstOrNull()?.lowercase() ?: "arm64-v8a"
    val isArm64 = abi.contains("arm64") || abi.contains("aarch64")
    val archTokens = if (isArm64) listOf("arm64-v8a", "arm64", "aarch64") else listOf("armeabi-v7a", "armv7", "arm-v7", "arm")
    var bestUrl = ""
    var bestName = ""
    var bestScore = -1
    for (i in 0 until assets.length()) {
      val a = assets.optJSONObject(i) ?: continue
      val name = a.optString("name", "")
      val url = a.optString("browser_download_url", "")
      val low = name.lowercase()
      if (url.isBlank() || !isAllowedGitHubUrl(url)) continue
      if (low.endsWith(".dgst") || low.endsWith(".sha256") || low.endsWith(".sig") || low.endsWith("-sources.jar")) continue
      if (coreKey == "xray" && low.endsWith(".aar")) return url to name
      if (coreKey == "masterdns") {
        if (isArm64 && (low.contains("termux_arm64") || low.contains("linux_arm64")) && (low.endsWith(".zip") || low.endsWith(".tar.gz"))) {
          val sc = if (low.contains("termux")) 100 else 80
          if (sc > bestScore) { bestScore = sc; bestUrl = url; bestName = name }
        } else if (!isArm64 && low.contains("armv7") && (low.endsWith(".zip") || low.endsWith(".tar.gz"))) {
          if (90 > bestScore) { bestScore = 90; bestUrl = url; bestName = name }
        }
        continue
      }
      if (coreKey == "stormdns") {
        if (isArm64 && (low.contains("termux_arm64") || low.contains("linux_arm64")) && !low.contains("legacy") && (low.endsWith(".zip") || low.endsWith(".tar.gz"))) {
          val sc = if (low.contains("termux")) 100 else 80
          if (sc > bestScore) { bestScore = sc; bestUrl = url; bestName = name }
        } else if (!isArm64 && low.contains("arm") && !low.contains("arm64") && (low.endsWith(".zip") || low.endsWith(".tar.gz"))) {
          if (70 > bestScore) { bestScore = 70; bestUrl = url; bestName = name }
        }
        continue
      }
      var score = 0
      if (low.contains("android") || low.contains("libv2ray")) score += 40
      else if (low.contains("linux")) score += 10
      else continue
      if (archTokens.any { low.contains(it) }) score += 30
      if (low.endsWith(".aar") || low.endsWith(".zip") || low.endsWith(".tar.gz") || low.endsWith(".tgz")) score += 10
      if (coreKey == "xray" && (low.endsWith(".aar") || (low.contains("android") && low.endsWith(".zip")))) score += 25
      if (coreKey == "v2fly" && low.startsWith("v2ray-android-") && low.endsWith(".zip")) score += 35
      if (score > bestScore) { bestScore = score; bestUrl = url; bestName = name }
    }
    return if (bestUrl.isNotEmpty()) bestUrl to bestName else null
  }

  private fun downloadAndInstallAsset(context: Context, coreKey: String, downloadUrl: String, fileName: String): Boolean {
    val conn = openGitHubConnection(downloadUrl, "application/octet-stream", 15000) ?: return false
    var archiveFile: File? = null
    return try {
      if (conn.responseCode !in 200..299) return false
      val coreDir = File(context.filesDir, "cores/$coreKey").apply { mkdirs() }
      val targetArchive = File(coreDir, File(fileName).name)
      archiveFile = targetArchive
      conn.inputStream.use { inp ->
        FileOutputStream(targetArchive).use { out ->
          val buf = ByteArray(16384)
          var total = 0L
          while (true) {
            val n = inp.read(buf)
            if (n <= 0) break
            total += n
            if (total > MAX_DOWNLOAD_BYTES) {
              throw IllegalStateException("Core asset exceeds max download size")
            }
            out.write(buf, 0, n)
          }
        }
      }
      val low = targetArchive.name.lowercase()
      when {
        low.endsWith(".zip") || low.endsWith(".aar") -> extractZipSafely(targetArchive, coreDir)
        low.endsWith(".tar.gz") || low.endsWith(".tgz") -> extractTarGzSafely(targetArchive, coreDir)
        else -> targetArchive.setExecutable(true)
      }
      true
    } catch (e: Throwable) {
      AppLogger.log("CoreUpdater asset install failed ($coreKey): ${e.message}")
      try { archiveFile?.delete() } catch (_: Throwable) {}
      false
    } finally {
      try { conn.disconnect() } catch (_: Throwable) {}
    }
  }

  private fun isMatchingDeviceAbiEntry(entryPath: String): Boolean {
    val norm = entryPath.replace('\\', '/').lowercase()
    val knownAbis = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
    val entryAbi = knownAbis.firstOrNull { norm.contains("/$it/") || norm.startsWith("$it/") } ?: return true
    val preferredAbi = Build.SUPPORTED_ABIS.firstOrNull { it in knownAbis } ?: "arm64-v8a"
    return entryAbi == preferredAbi
  }

  private fun extractZipSafely(zipFile: File, targetDir: File) {
    val maxExtractedTotal = 180L * 1024L * 1024L
    var totalExtracted = 0L
    val canonicalTarget = targetDir.canonicalFile
    try {
      ZipInputStream(BufferedInputStream(zipFile.inputStream())).use { zis ->
        val buf = ByteArray(16384)
        while (true) {
          val entry = zis.nextEntry ?: break
          if (!entry.isDirectory && isMatchingDeviceAbiEntry(entry.name)) {
            val safeName = File(entry.name).name
            if (safeName.isNotBlank() && !safeName.contains("..")) {
              val outFile = File(canonicalTarget, safeName)
              if (outFile.canonicalFile.parentFile == canonicalTarget) {
                FileOutputStream(outFile).use { fos ->
                  while (true) {
                    val r = zis.read(buf)
                    if (r <= 0) break
                    totalExtracted += r
                    if (totalExtracted > maxExtractedTotal) {
                      throw IllegalStateException("Archive exceeds max extracted size limit")
                    }
                    fos.write(buf, 0, r)
                  }
                }
                if (!safeName.endsWith(".dat")) outFile.setExecutable(true)
              }
            }
          }
          zis.closeEntry()
        }
      }
    } finally {
      try { zipFile.delete() } catch (_: Throwable) {}
    }
  }

  private fun readExactStream(inp: InputStream, size: Int): ByteArray? {
    val buf = ByteArray(size)
    var off = 0
    while (off < size) {
      val r = inp.read(buf, off, size - off)
      if (r <= 0) return null
      off += r
    }
    return buf
  }

  private fun extractTarGzSafely(tarGzFile: File, targetDir: File) {
    val maxExtractedTotal = 180L * 1024L * 1024L
    var totalExtracted = 0L
    val canonicalTarget = targetDir.canonicalFile
    try {
      GZIPInputStream(BufferedInputStream(tarGzFile.inputStream())).use { gis ->
        val buf = ByteArray(16384)
        while (true) {
          val header = readExactStream(gis, 512) ?: break
          if (header.all { it == 0.toByte() }) break
          val rawName = String(header, 0, 100, Charsets.US_ASCII).trim('\u0000', ' ')
          val sizeStr = String(header, 124, 12, Charsets.US_ASCII).trim('\u0000', ' ')
          val fileSize = sizeStr.toLongOrNull(8) ?: 0L
          val typeFlag = header[156].toInt().toChar()
          val safeName = File(rawName).name
          if ((typeFlag == '0' || typeFlag == '\u0000') && fileSize in 1L..MAX_DOWNLOAD_BYTES && safeName.isNotBlank() && !safeName.contains("..") && isMatchingDeviceAbiEntry(rawName)) {
            if (totalExtracted + fileSize > maxExtractedTotal) {
              throw IllegalStateException("Tar archive exceeds max extracted size limit")
            }
            val outFile = File(canonicalTarget, safeName)
            if (outFile.canonicalFile.parentFile == canonicalTarget) {
              FileOutputStream(outFile).use { fos ->
                var rem = fileSize
                while (rem > 0L) {
                  val r = gis.read(buf, 0, minOf(rem, buf.size.toLong()).toInt())
                  if (r <= 0) break
                  totalExtracted += r
                  fos.write(buf, 0, r)
                  rem -= r
                }
              }
              outFile.setExecutable(true)
            }
          } else if (fileSize > 0L) {
            var rem = fileSize
            while (rem > 0L) {
              val r = gis.read(buf, 0, minOf(rem, buf.size.toLong()).toInt())
              if (r <= 0) break
              rem -= r
            }
          }
          val pad = ((512L - (fileSize % 512L)) % 512L).toInt()
          if (pad > 0) readExactStream(gis, pad)
        }
      }
    } finally {
      try { tarGzFile.delete() } catch (_: Throwable) {}
    }
  }

  fun checkAndUpdateCore(context: Context, coreKey: String): CoreUpdateResult {
    val isFa = AppTheme.isFa
    val (displayName, repoPath) = when (coreKey) {
      "xray" -> "Xray Core" to "2dust/AndroidLibXrayLite"
      "v2fly" -> "V2Fly Core" to "v2fly/v2ray-core"
      "masterdns" -> "MasterDnsVPN" to "masterking32/MasterDnsVPN"
      "stormdns" -> "StormDNS" to "nullroute1970/StormDNS"
      "singbox" -> "Sing-box" to "SagerNet/sing-box"
      "aether" -> "Aether" to "CluvexStudio/Aether"
      else -> return CoreUpdateResult(coreKey, coreKey, "unknown", "unknown", false, if (isFa) "✗ هسته ناشناخته: $coreKey" else "✗ Unknown core: $coreKey")
    }
    val currentVer = getInstalledVersion(context, coreKey)
    val apiUrl = "https://api.github.com/repos/$repoPath/releases/latest"
    val conn = openGitHubConnection(apiUrl, "application/vnd.github+json", 8000)
      ?: return CoreUpdateResult(coreKey, displayName, currentVer, currentVer, false, if (isFa) "✗ خطا در اتصال برای $displayName" else "✗ Connection failed for $displayName")
    return try {
      val code = conn.responseCode
      if (code !in 200..299) {
        CoreUpdateResult(coreKey, displayName, currentVer, currentVer, false, if (isFa) "✗ خطای سرور ($code) برای $displayName" else "✗ HTTP $code for $displayName")
      } else {
        val json = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
        val latestTag = json.optString("tag_name", "").trim().ifBlank { currentVer }
        val forceInstallV2Fly = (coreKey == "v2fly" && !V2FlyBridge.hasNativeBinaryInstalled(context))
        if (!isNewerVersion(latestTag, currentVer) && !forceInstallV2Fly) {
          CoreUpdateResult(coreKey, displayName, currentVer, latestTag, false, if (isFa) "✓ $displayName به‌روز است ($latestTag)" else "✓ $displayName is up to date ($latestTag)")
        } else {
          val asset = pickMatchingAssetUrl(json, coreKey)
          if (asset != null) {
            val ok = downloadAndInstallAsset(context, coreKey, asset.first, asset.second)
            if (ok) {
              saveInstalledVersion(context, coreKey, latestTag)
              CoreUpdateResult(coreKey, displayName, latestTag, latestTag, true, if (isFa) "✓ $displayName به نسخه $latestTag آپدیت شد" else "✓ $displayName updated to $latestTag")
            } else {
              CoreUpdateResult(coreKey, displayName, currentVer, latestTag, false, if (isFa) "✗ خطا در دانلود $displayName" else "✗ Failed to download $displayName")
            }
          } else {
            CoreUpdateResult(coreKey, displayName, currentVer, latestTag, false, if (isFa) "✗ فایل باینری سازگار اندروید در نسخه $latestTag یافت نشد" else "✗ No compatible Android binary asset in release $latestTag")
          }
        }
      }
    } catch (e: Throwable) {
      CoreUpdateResult(coreKey, displayName, currentVer, currentVer, false, if (isFa) "✗ خطا در بررسی $displayName: ${e.message}" else "✗ Error checking $displayName: ${e.message}")
    } finally {
      try { conn.disconnect() } catch (_: Throwable) {}
    }
  }
}