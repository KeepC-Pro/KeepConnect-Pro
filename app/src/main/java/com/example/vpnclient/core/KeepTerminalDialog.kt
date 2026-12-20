package com.example.vpnclient.core
import android.app.Activity
import android.app.ActivityManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.util.Base64
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import com.example.vpnclient.utils.GeoIpHelper
import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.JSch
import com.jcraft.jsch.ProxySOCKS5
import com.jcraft.jsch.Session
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.nio.file.Files
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.Properties
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread
import kotlin.math.abs

data class TermLine(
  val id: Long,
  val text: String,
  val colorHex: Long = 0xFFE2E8F0L
)

data class PendingSshLogin(
  val user: String,
  val host: String,
  val port: Int,
  val useProxy: Boolean
)object KeepTerminalEngine {
  private const val MAX_CURL_BYTES = 128 * 1024
  private const val MAX_CAT_BYTES = 64 * 1024
  private const val MAX_SSH_OUTPUT_LINES = 500
  private val SAFE_HOST_REGEX = Regex("^[A-Za-z0-9._:\\-\\[\\]]{1,253}$")
  private val trustedHostFingerprints = ConcurrentHashMap<String, String>()
  private val secureRandom = SecureRandom()

  val lines = mutableStateListOf<TermLine>()
  val commandHistory = mutableStateListOf<String>()
  var isRunning by mutableStateOf(false)
    private set
  var isSshConnected by mutableStateOf(false)
    private set
  var pendingSshLogin by mutableStateOf<PendingSshLogin?>(null)
  @Volatile var currentProcess: Process? = null
  @Volatile var currentDir: File? = null
  @Volatile private var sshSession: Session? = null
  @Volatile private var sshChannel: ChannelExec? = null
  @Volatile private var sshUser: String = "root"
  @Volatile private var sshHost: String = ""
  @Volatile private var sshRemotePwd: String = "~"
  private val lineIdSeq = java.util.concurrent.atomic.AtomicLong(1L)
  private val mainHandler = android.os.Handler(android.os.Looper.getMainLooper())
  @Volatile private var cachedSandboxHome: File? = null
  @Volatile private var cachedSandboxHomePath: String = ""

  private fun runOnMain(block: () -> Unit) {
    if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
      block()
    } else {
      mainHandler.post(block)
    }
  }

  private fun sandboxHome(context: Context): File {
    cachedSandboxHome?.let { return it }
    val dir = File(context.applicationContext.cacheDir, "term_home").apply { mkdirs() }.canonicalFile
    cachedSandboxHome = dir
    cachedSandboxHomePath = dir.path
    return dir
  }

  private fun resolveJailedFile(context: Context, rawArg: String): File? {
    val home = sandboxHome(context)
    val homePath = home.canonicalPath
    val cur = currentDir?.takeIf {
      try {
        val cp = it.canonicalPath
        cp == homePath || cp.startsWith(homePath + File.separator)
      } catch (_: Throwable) { false }
    } ?: home
    val trimmed = rawArg.trim().trim('"', '\'')
    val candidate = when {
      trimmed.isEmpty() || trimmed == "~" -> home
      trimmed.startsWith("~/") -> File(home, trimmed.removePrefix("~/"))
      trimmed.startsWith("/") -> File(home, trimmed.removePrefix("/"))
      else -> File(cur, trimmed)
    }
    return try {
      if (candidate.exists() && Files.isSymbolicLink(candidate.toPath())) return null
      val canonical = candidate.canonicalFile
      val cp = canonical.path
      if (cp == homePath || cp.startsWith(homePath + File.separator)) canonical else null
    } catch (_: Throwable) {
      null
    }
  }

  private fun formatVirtualPath(context: Context, dir: File?): String {
    val homePath = cachedSandboxHomePath.ifBlank { sandboxHome(context).path }
    val dirPath = dir?.path ?: homePath
    return when {
      dirPath == homePath -> "~"
      dirPath.startsWith(homePath + File.separator) -> "~/" + dirPath.removePrefix(homePath + File.separator).replace(File.separatorChar, '/')
      else -> "~"
    }
  }

  private fun isLocalOrInternalTarget(host: String): Boolean {
    val h = host.trim().lowercase().removeSurrounding("[", "]")
    if (h.isEmpty() || h == "localhost" || h == "0.0.0.0" || h == "::1" || h == "::" || h.endsWith(".localhost")) {
      return true
    }
    return try {
      val addr = InetAddress.getByName(h)
      addr.isLoopbackAddress || addr.isAnyLocalAddress || addr.isLinkLocalAddress || addr.isSiteLocalAddress
    } catch (_: Throwable) {
      false
    }
  }

  private fun shellSingleQuote(value: String): String = "'" + value.replace("'", "'\"'\"'") + "'"

  private fun computeHostKeySha256(sess: Session): String {
    return try {
      val b64Key = sess.hostKey?.key ?: return "unknown"
      val rawKey = Base64.decode(b64Key, Base64.DEFAULT)
      val hash = MessageDigest.getInstance("SHA-256").digest(rawKey)
      "SHA256:" + Base64.encodeToString(hash, Base64.NO_WRAP or Base64.NO_PADDING)
    } catch (_: Throwable) {
      "unknown"
    }
  }

  fun initIfEmpty(context: Context) {
    SshTofuHelper.init(context)
    val home = sandboxHome(context)
    if (currentDir == null || currentDir?.exists() != true) {
      currentDir = home
    }
    if (lines.isEmpty()) {
      appendLine("Terminal Pro (Sandboxed Shell + SSH + Net Packages)", 0xFF2DD4BFL)
      appendLine("Packages: ssh, nmap, dig, whois, openssl, httping, curl, ping, wgkey, jq, speedtest, neofetch", 0xFF94A3B8L)
      appendLine("Type 'pkg list' or 'help' to see all available tools.", 0xFF64748BL)
    }
  }
  fun appendLine(text: String, colorHex: Long = 0xFFE2E8F0L) {
    val item = TermLine(id = lineIdSeq.getAndIncrement(), text = text, colorHex = colorHex)
    runOnMain {
      lines.add(item)
      if (lines.size > 1200) {
        lines.removeRange(0, lines.size - 900)
      }
    }
  }

  fun clearBuffer() {
    runOnMain { lines.clear() }
  }

  fun killRunningProcess() {
    val ch = sshChannel
    sshChannel = null
    if (ch != null) {
      try { ch.disconnect() } catch (_: Throwable) {}
      isRunning = false
      appendLine("^C", 0xFFF87171L)
      return
    }
    val p = currentProcess
    currentProcess = null
    isRunning = false
    if (p != null) {
      try { p.destroyForcibly() } catch (_: Throwable) { try { p.destroy() } catch (_: Throwable) {} }
      appendLine("^C", 0xFFF87171L)
    }
  }

  fun disconnectSshSession() {
    try { sshChannel?.disconnect() } catch (_: Throwable) {}
    try { sshSession?.disconnect() } catch (_: Throwable) {}
    sshChannel = null
    sshSession = null
    isSshConnected = false
    sshHost = ""
    sshRemotePwd = "~"
    appendLine("Connection closed.", 0xFFFBBF24L)
  }

  fun formatPrompt(context: Context): String {
    if (isSshConnected && sshSession?.isConnected == true) {
      return "$sshUser@$sshHost:$sshRemotePwd #"
    }
    return "${formatVirtualPath(context, currentDir)} $"
  }

  fun connectSshWithPassword(login: PendingSshLogin, password: String) {
    if (isRunning) return
    pendingSshLogin = null
    isRunning = true
    appendLine("Connecting to ${login.user}@${login.host}:${login.port}...", 0xFF38BDF8L)
    thread(start = true, isDaemon = true, name = "TermSshConnect") {
      try {
        if (isLocalOrInternalTarget(login.host)) {
          appendLine("Blocked: Cannot open SSH to local/internal interface.", 0xFFF87171L)
          return@thread
        }
        try { sshSession?.disconnect() } catch (_: Throwable) {}
        val jsch = JSch()
        val sess = jsch.getSession(login.user, login.host, login.port)
        sess.setPassword(password)
        sess.setServerAliveInterval(30_000)
        SshTofuHelper.configurePreAuthTofu(jsch, sess) { fp ->
          appendLine("TOFU trusted new SSH host key: $fp", 0xFFFBBF24L)
        }
        if (login.useProxy) {
          sess.setProxy(ProxySOCKS5("127.0.0.1", CoreBridge.getActiveSocks5Port()))
        }
        sess.connect(15000)
        val fp = computeHostKeySha256(sess)
        sshSession = sess
        sshUser = login.user
        sshHost = login.host
        sshRemotePwd = "~"
        runOnMain { isSshConnected = true }
        appendLine("Connected to ${login.user}@${login.host}:${login.port} [$fp]", 0xFF4ADE80L)
        appendLine("Type remote commands or 'exit' to disconnect.", 0xFF94A3B8L)
      } catch (e: Throwable) {
        runOnMain { isSshConnected = false }
        appendLine("SSH Error: ${e.message}", 0xFFF87171L)
      } finally {
        runOnMain { isRunning = false }
      }
    }
  }
  private fun executeLocalJailedBuiltin(context: Context, head: String, parts: List<String>, rawCmd: String): Boolean {
    when (head) {
      "pkg", "apt" -> {
        appendLine("=== Installed Termux Sandbox Packages ===", 0xFF2DD4BFL)
        appendLine("  openssh-client  [v2.28]  ssh [-x] user@host [-p port]", 0xFF38BDF8L)
        appendLine("  nmap-lite       [v1.4]   nmap <host> [ports|a-b]", 0xFF99F6E4L)
        appendLine("  dnsutils        [v9.18]  dig / nslookup <domain> [A|AAAA|NS|TXT|MX|HTTPS]", 0xFF99F6E4L)
        appendLine("  whois-geoip     [v2.1]   whois / geoip <ip|domain>", 0xFF99F6E4L)
        appendLine("  openssl-probe   [v3.2]   openssl / tls <host> [port] [sni]", 0xFF99F6E4L)
        appendLine("  httping         [v2.9]   httping [-x] <host|url> [-c 1..10]", 0xFF99F6E4L)
        appendLine("  curl-net        [v8.5]   curl [-x] <https://url>", 0xFF99F6E4L)
        appendLine("  speedtest-cli   [v4.0]   speedtest (live tunnel/direct test)", 0xFF99F6E4L)
        appendLine("  wireguard-tools [v1.0]   wgkey / x25519 (X25519 keypair gen)", 0xFF4ADE80L)
        appendLine("  crypto-utils    [v1.2]   uuid, pwgen [len], base64 -e/-d, sha256, md5, sha1", 0xFF4ADE80L)
        appendLine("  jq              [v1.7]   jq <json|file.json>", 0xFF4ADE80L)
        appendLine("  neofetch        [v7.1]   neofetch (device & network summary)", 0xFF4ADE80L)
        appendLine("  coreutils       [v9.4]   ls, cd, pwd, mkdir, touch, cat, head, tail, grep, wc, cp, mv, rm, echo", 0xFFCBD5E1L)
        return true
      }
      "neofetch" -> {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val mi = ActivityManager.MemoryInfo()
        am?.getMemoryInfo(mi)
        val totalRamMb = mi.totalMem / (1024 * 1024)
        val availRamMb = mi.availMem / (1024 * 1024)
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val caps = cm?.getNetworkCapabilities(cm.activeNetwork)
        val netStr = buildList {
          if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) add("VPN")
          if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) add("Wi-Fi")
          if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true) add("Cellular")
        }.ifEmpty { listOf("Offline") }.joinToString(" + ")
        appendLine("   _  __      ____   user@android", 0xFF2DD4BFL)
        appendLine("  | |/ /_ __ / ___|  OS      : Android ${android.os.Build.VERSION.RELEASE} (API ${android.os.Build.VERSION.SDK_INT})", 0xFF2DD4BFL)
        appendLine("  | ' /| '_ \\\\ |     Arch    : ${android.os.Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a"} (${Runtime.getRuntime().availableProcessors()} cores)", 0xFF38BDF8L)
        appendLine("  | . \\| |_) | |___  Memory  : ${totalRamMb - availRamMb} MB / $totalRamMb MB", 0xFF38BDF8L)
        appendLine("  |_|\\_\\ .__/ \\____| Network : $netStr", 0xFF4ADE80L)
        appendLine("       |_|           Shell   : Sandboxed Termux Engine (13 pkgs)", 0xFF4ADE80L)
        return true
      }
      "uuid" -> {
        appendLine(UUID.randomUUID().toString(), 0xFF4ADE80L)
        return true
      }
      "wgkey", "x25519" -> {
        val (priv, pub) = AetherBridge.generateKeyPairBase64()
        appendLine("PrivateKey : $priv", 0xFFFBBF24L)
        appendLine("PublicKey  : $pub", 0xFF4ADE80L)
        return true
      }
      "pwgen" -> {
        val len = (parts.getOrNull(1)?.toIntOrNull() ?: 20).coerceIn(8, 64)
        val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*-_"
        val sb = StringBuilder(len)
        repeat(len) { sb.append(alphabet[secureRandom.nextInt(alphabet.length)]) }
        appendLine(sb.toString(), 0xFF4ADE80L)
        return true
      }
      "base64" -> {
        val flag = parts.getOrNull(1).orEmpty()
        val payload = rawCmd.removePrefix("base64").trim().removePrefix(flag).trim()
        if (payload.isEmpty() || (flag != "-e" && flag != "-d")) {
          appendLine("Usage: base64 -e <text>  |  base64 -d <base64>", 0xFFFBBF24L)
        } else if (flag == "-e") {
          appendLine(Base64.encodeToString(payload.toByteArray(Charsets.UTF_8), Base64.NO_WRAP), 0xFF4ADE80L)
        } else {
          try {
            val dec = String(Base64.decode(payload, Base64.DEFAULT), Charsets.UTF_8)
            appendLine(dec, 0xFF4ADE80L)
          } catch (e: Throwable) {
            appendLine("base64 decode error: ${e.message}", 0xFFF87171L)
          }
        }
        return true
      }
      "sha256", "md5", "sha1" -> {
        val payload = rawCmd.substringAfter(" ", "").trim()
        if (payload.isEmpty()) {
          appendLine("Usage: $head <text>", 0xFFFBBF24L)
        } else {
          val alg = when (head) { "md5" -> "MD5"; "sha1" -> "SHA-1"; else -> "SHA-256" }
          val digest = MessageDigest.getInstance(alg).digest(payload.toByteArray(Charsets.UTF_8))
          appendLine(digest.joinToString("") { "%02x".format(it) }, 0xFF4ADE80L)
        }
        return true
      }
      "jq" -> {
        val arg = rawCmd.removePrefix("jq").trim()
        if (arg.isEmpty()) {
          appendLine("Usage: jq <json-string | file.json>", 0xFFFBBF24L)
        } else {
          val rawJson = if (arg.startsWith("{") || arg.startsWith("[")) arg
          else {
            val f = resolveJailedFile(context, arg)
            if (f != null && f.exists() && f.isFile && f.length() <= MAX_CAT_BYTES) f.readText(Charsets.UTF_8).trim()
            else { appendLine("jq: file not found or too large", 0xFFF87171L); return true }
          }
          try {
            val pretty = if (rawJson.startsWith("[")) JSONArray(rawJson).toString(2) else JSONObject(rawJson).toString(2)
            pretty.lines().take(120).forEach { appendLine(it, 0xFF99F6E4L) }
          } catch (e: Throwable) {
            appendLine("jq parse error: ${e.message}", 0xFFF87171L)
          }
        }
        return true
      }
      "pwd" -> {
        appendLine(formatVirtualPath(context, currentDir), 0xFF99F6E4L)
        return true
      }
      "cd" -> {
        val targetArg = rawCmd.removePrefix("cd").trim()
        val targetDir = resolveJailedFile(context, targetArg)
        if (targetDir == null) {
          appendLine("cd: Permission denied (sandboxed to ~)", 0xFFF87171L)
        } else if (targetDir.exists() && targetDir.isDirectory) {
          currentDir = targetDir
        } else {
          appendLine("cd: $targetArg: No such directory", 0xFFF87171L)
        }
        return true
      }
      "ls", "dir" -> {
        val showLong = parts.any { it.startsWith("-") && it.contains("l") }
        val argPath = parts.drop(1).firstOrNull { !it.startsWith("-") } ?: ""
        val target = resolveJailedFile(context, argPath)
        if (target == null || !target.exists()) {
          appendLine("ls: cannot access '$argPath': No such file or directory", 0xFFF87171L)
          return true
        }
        val items = if (target.isDirectory) target.listFiles()?.sortedBy { it.name.lowercase() }.orEmpty() else listOf(target)
        if (items.isEmpty()) {
          appendLine("(empty)", 0xFF64748BL)
        } else if (showLong) {
          val df = SimpleDateFormat("MMM dd HH:mm", Locale.US)
          items.forEach { f ->
            val typeCh = if (f.isDirectory) "d" else "-"
            val sz = String.format(Locale.US, "%8d", f.length())
            appendLine("${typeCh}rw-r--r-- $sz ${df.format(Date(f.lastModified()))} ${f.name}${if (f.isDirectory) "/" else ""}", if (f.isDirectory) 0xFF38BDF8L else 0xFFE2E8F0L)
          }
        } else {
          appendLine(items.joinToString("  ") { if (it.isDirectory) "${it.name}/" else it.name }, 0xFFE2E8F0L)
        }
        return true
      }
      "mkdir" -> {
        val name = parts.drop(1).firstOrNull { !it.startsWith("-") }.orEmpty()
        val target = if (name.isNotBlank()) resolveJailedFile(context, name) else null
        if (target == null) appendLine("mkdir: invalid or restricted path", 0xFFF87171L)
        else if (target.mkdirs()) appendLine("Created ${formatVirtualPath(context, target)}", 0xFF4ADE80L)
        else appendLine("mkdir: cannot create '$name'", 0xFFF87171L)
        return true
      }
      "touch" -> {
        val name = parts.drop(1).firstOrNull().orEmpty()
        val target = if (name.isNotBlank()) resolveJailedFile(context, name) else null
        if (target == null) appendLine("touch: invalid or restricted path", 0xFFF87171L)
        else try {
          target.parentFile?.mkdirs()
          if (!target.exists()) target.createNewFile() else target.setLastModified(System.currentTimeMillis())
        } catch (e: Throwable) { appendLine("touch: ${e.message}", 0xFFF87171L) }
        return true
      }
      "cat", "head", "tail" -> {
        val name = parts.drop(1).lastOrNull { !it.startsWith("-") }.orEmpty()
        val target = if (name.isNotBlank()) resolveJailedFile(context, name) else null
        if (target == null || !target.exists() || !target.isFile) {
          appendLine("$head: cannot read '$name'", 0xFFF87171L)
        } else if (target.length() > MAX_CAT_BYTES) {
          appendLine("$head: file exceeds 64KB preview limit", 0xFFFBBF24L)
        } else {
          val all = target.readText(Charsets.UTF_8).lines()
          val slice = when (head) {
            "head" -> all.take(15)
            "tail" -> all.takeLast(15)
            else -> all.take(200)
          }
          slice.forEach { appendLine(it, 0xFFE2E8F0L) }
        }
        return true
      }
      "wc" -> {
        val name = parts.getOrNull(1).orEmpty()
        val target = if (name.isNotBlank()) resolveJailedFile(context, name) else null
        if (target == null || !target.exists() || !target.isFile || target.length() > MAX_CAT_BYTES) {
          appendLine("wc: cannot read '$name'", 0xFFF87171L)
        } else {
          val txt = target.readText(Charsets.UTF_8)
          val lineCount = txt.lines().size
          val wordCount = txt.split(Regex("\\s+")).count { it.isNotBlank() }
          appendLine("$lineCount lines  $wordCount words  ${target.length()} bytes  ${target.name}", 0xFF99F6E4L)
        }
        return true
      }
      "grep" -> {
        val pattern = parts.getOrNull(1).orEmpty()
        val name = parts.getOrNull(2).orEmpty()
        val target = if (name.isNotBlank()) resolveJailedFile(context, name) else null
        if (pattern.isEmpty() || target == null || !target.exists() || !target.isFile || target.length() > MAX_CAT_BYTES) {
          appendLine("Usage: grep <pattern> <file>", 0xFFFBBF24L)
        } else {
          val matches = target.readText(Charsets.UTF_8).lines().mapIndexedNotNull { idx, l ->
            if (l.contains(pattern, ignoreCase = true)) "${idx + 1}: $l" else null
          }
          if (matches.isEmpty()) appendLine("(no matches)", 0xFF64748BL)
          else matches.take(80).forEach { appendLine(it, 0xFF4ADE80L) }
        }
        return true
      }
      "cp", "mv" -> {
        val src = parts.getOrNull(1)?.let { resolveJailedFile(context, it) }
        val dst = parts.getOrNull(2)?.let { resolveJailedFile(context, it) }
        if (src == null || dst == null || !src.exists() || !src.isFile || src.length() > MAX_CAT_BYTES) {
          appendLine("Usage: $head <src-file> <dst-file>", 0xFFFBBF24L)
        } else {
          dst.parentFile?.mkdirs()
          src.copyTo(dst, overwrite = true)
          if (head == "mv") src.delete()
          appendLine("OK -> ${formatVirtualPath(context, dst)}", 0xFF4ADE80L)
        }
        return true
      }
      "rm" -> {
        val recursive = parts.any { it.startsWith("-") && (it.contains("r") || it.contains("R")) }
        val name = parts.drop(1).firstOrNull { !it.startsWith("-") }.orEmpty()
        val target = if (name.isNotBlank()) resolveJailedFile(context, name) else null
        val home = sandboxHome(context)
        if (target == null || target.canonicalPath == home.canonicalPath || !target.exists()) {
          appendLine("rm: cannot remove '$name'", 0xFFF87171L)
        } else {
          val ok = if (target.isDirectory && recursive) target.deleteRecursively() else target.delete()
          if (!ok) appendLine("rm: failed (use rm -r for non-empty directory)", 0xFFF87171L)
        }
        return true
      }
      "echo" -> {
        val body = rawCmd.removePrefix("echo").trim()
        val redirIdx = body.indexOf(" > ")
        if (redirIdx >= 0) {
          val text = body.substring(0, redirIdx).trim().trim('"', '\'')
          val fileArg = body.substring(redirIdx + 3).trim()
          val target = resolveJailedFile(context, fileArg)
          if (target == null) appendLine("echo: permission denied", 0xFFF87171L)
          else { target.parentFile?.mkdirs(); target.writeText(text + "\n", Charsets.UTF_8) }
        } else {
          appendLine(body.trim('"', '\''), 0xFFE2E8F0L)
        }
        return true
      }
      "uname" -> {
        appendLine("Linux Android ${android.os.Build.VERSION.RELEASE} ${android.os.Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a"}", 0xFF99F6E4L)
        return true
      }
      "whoami" -> {
        appendLine("user", 0xFF99F6E4L)
        return true
      }
      "date" -> {
        appendLine(SimpleDateFormat("EEE MMM dd HH:mm:ss z yyyy", Locale.US).format(Date()), 0xFF99F6E4L)
        return true
      }
      "env" -> {
        appendLine("HOME=~", 0xFF99F6E4L)
        appendLine("TERM=xterm-256color", 0xFF99F6E4L)
        appendLine("SHELL=sandbox", 0xFF99F6E4L)
        return true
      }
    }
    return false
  }

  fun executeCommand(context: Context, rawCommand: String, onCloseRequest: () -> Unit) {
    val cmd = rawCommand.trim()
    if (cmd.isEmpty()) return
    val parts = cmd.split(Regex("\\s+")).filter { it.isNotEmpty() }
    val head = parts.firstOrNull()?.lowercase() ?: return
    val prompt = formatPrompt(context)

    val displayCmd = if (head == "ssh" && parts.size > 2 && !parts.last().startsWith("-") && parts.last().toIntOrNull() == null && !parts.last().contains("@") && !parts.last().contains(".")) {
      parts.dropLast(1).joinToString(" ") + " ****"
    } else cmd
    appendLine("$prompt $displayCmd", if (isSshConnected) 0xFF38BDF8L else 0xFF4ADE80L)
    if (commandHistory.lastOrNull() != displayCmd && !displayCmd.endsWith("****")) {
      commandHistory.add(displayCmd)
      if (commandHistory.size > 80) commandHistory.removeAt(0)
    }

    if (head == "clear" || head == "cls") {
      clearBuffer()
      return
    }

    if (isSshConnected && sshSession?.isConnected == true) {
      if (head == "exit" || head == "logout" || head == "quit") {
        disconnectSshSession()
        return
      }
      if (isRunning) {
        appendLine("Command is already running. Press ^C first.", 0xFFFBBF24L)
        return
      }
      isRunning = true
      thread(start = true, isDaemon = true, name = "TermSshExec") {
        var ch: ChannelExec? = null
        try {
          val sess = sshSession ?: throw IllegalStateException("SSH session disconnected")
          val isCd = (head == "cd")
          val safeDir = if (sshRemotePwd == "~") "~" else shellSingleQuote(sshRemotePwd)
          val wrapped = if (isCd) {
            val target = cmd.removePrefix("cd").trim().ifBlank { "~" }
            "cd $safeDir 2>/dev/null || cd ~; cd $target && pwd"
          } else {
            "cd $safeDir 2>/dev/null || cd ~; $cmd"
          }
          ch = sess.openChannel("exec") as ChannelExec
          sshChannel = ch
          ch.setCommand(wrapped)
          ch.setInputStream(null)
          val inp = ch.inputStream
          val err = ch.errStream
          ch.connect(10000)
          val outLines = mutableListOf<String>()
          val errLines = mutableListOf<String>()
          var printedCount = 0
          val tOut = thread(start = true) {
            try {
              inp.bufferedReader().useLines { seq ->
                seq.forEach { l ->
                  if (isCd) outLines.add(l)
                  else if (printedCount < MAX_SSH_OUTPUT_LINES) {
                    appendLine(l, 0xFFE2E8F0L)
                    printedCount++
                  }
                }
              }
            } catch (_: Throwable) {}
          }
          val tErr = thread(start = true) {
            try {
              err.bufferedReader().useLines { seq ->
                seq.forEach { l ->
                  if (isCd) errLines.add(l)
                  else if (printedCount < MAX_SSH_OUTPUT_LINES) {
                    appendLine(l, 0xFFFCA5A5L)
                    printedCount++
                  }
                }
              }
            } catch (_: Throwable) {}
          }
          tOut.join()
          tErr.join()
          val code = ch.exitStatus
          if (isCd) {
            if (code == 0 && outLines.isNotEmpty()) sshRemotePwd = outLines.last().trim()
            else {
              errLines.forEach { appendLine(it, 0xFFF87171L) }
              if (errLines.isEmpty()) appendLine("cd: failed", 0xFFF87171L)
            }
          } else if (code > 0) {
            appendLine("[exit $code]", 0xFFFBBF24L)
          }
        } catch (e: Throwable) {
          appendLine("SSH Error: ${e.message}", 0xFFF87171L)
        } finally {
          try { ch?.disconnect() } catch (_: Throwable) {}
          sshChannel = null
          isRunning = false
        }
      }
      return
    }

    when (head) {
      "exit", "quit" -> {
        onCloseRequest()
        return
      }
      "help", "?" -> {
        appendLine("Terminal Pro Commands (type 'pkg list' for details):", 0xFF2DD4BFL)
        appendLine("  ssh [-x] user@host [-p port]  Remote SSH shell (TOFU SHA256)", 0xFF38BDF8L)
        appendLine("  nmap <host> [ports]           TCP port & service banner scan", 0xFF99F6E4L)
        appendLine("  dig / nslookup <dom> [type]   DNS lookup (A/AAAA/NS/TXT/MX/HTTPS)", 0xFF99F6E4L)
        appendLine("  whois / geoip <ip|dom>        GeoIP, Country, ASN & ISP info", 0xFF99F6E4L)
        appendLine("  openssl / tls <host> [port]   TLS cert, cipher, ALPN & ECH check", 0xFF99F6E4L)
        appendLine("  httping [-x] <url> [-c N]     HTTP/HTTPS latency & jitter probe", 0xFF99F6E4L)
        appendLine("  ping / tcpping / curl / myip / speedtest / neofetch", 0xFF99F6E4L)
        appendLine("  wgkey / uuid / pwgen / base64 / sha256 / md5 / jq", 0xFF4ADE80L)
        appendLine("  ls / cd / pwd / mkdir / touch / cat / head / tail / grep / wc / cp / mv / rm / echo", 0xFFCBD5E1L)
        return
      }
      "ssh" -> {
        val useProxy = parts.any { it == "-x" || it == "--proxy" }
        val argsNoFlags = mutableListOf<String>()
        var port = 22
        var i = 1
        while (i < parts.size) {
          val tok = parts[i]
          when {
            tok == "-x" || tok == "--proxy" -> Unit
            tok == "-p" && i + 1 < parts.size -> {
              port = parts[i + 1].toIntOrNull()?.coerceIn(1, 65535) ?: 22
              i++
            }
            else -> argsNoFlags.add(tok)
          }
          i++
        }
        val target = argsNoFlags.firstOrNull().orEmpty()
        if (target.isBlank()) {
          appendLine("Usage: ssh [-x] [user@]host[:port] [-p port]", 0xFFFBBF24L)
          return
        }
        val user = if (target.contains("@")) target.substringBefore("@").ifBlank { "root" } else "root"
        val hostPort = if (target.contains("@")) target.substringAfter("@") else target
        val host = hostPort.substringBefore(":").trim()
        if (hostPort.contains(":") && port == 22) {
          port = hostPort.substringAfter(":").toIntOrNull()?.coerceIn(1, 65535) ?: 22
        }
        if (!SAFE_HOST_REGEX.matches(host) || isLocalOrInternalTarget(host)) {
          appendLine("ssh: invalid or restricted target host", 0xFFF87171L)
          return
        }
        pendingSshLogin = PendingSshLogin(user, host, port, useProxy)
        return
      }
    }
    if (executeLocalJailedBuiltin(context, head, parts, cmd)) return

    if (head !in listOf("ping", "tcpping", "dns", "dig", "nslookup", "curl", "myip", "nmap", "whois", "geoip", "openssl", "tls", "httping", "speedtest")) {
      appendLine("Unknown command '$head'. Type 'help' or 'pkg list'.", 0xFFFBBF24L)
      return
    }

    if (isRunning) {
      appendLine("Another command is running. Press ^C first.", 0xFFFBBF24L)
      return
    }
    isRunning = true
    thread(start = true, isDaemon = true, name = "TermNetWorker") {
      try {
        when (head) {
          "nmap" -> {
            val host = parts.getOrNull(1).orEmpty()
            if (host.isBlank() || !SAFE_HOST_REGEX.matches(host) || isLocalOrInternalTarget(host)) {
              appendLine("Usage: nmap <public-host> [22,80,443 | 80-90]", 0xFFFBBF24L)
            } else {
              val portSpec = parts.getOrNull(2).orEmpty()
              val ports = when {
                portSpec.contains("-") && !portSpec.contains(",") -> {
                  val a = portSpec.substringBefore("-").toIntOrNull()?.coerceIn(1, 65535) ?: 80
                  val b = portSpec.substringAfter("-").toIntOrNull()?.coerceIn(a, (a + 39).coerceAtMost(65535)) ?: a
                  (a..b).toList()
                }
                portSpec.isNotBlank() -> portSpec.split(",").mapNotNull { it.trim().toIntOrNull()?.takeIf { p -> p in 1..65535 } }.take(40)
                else -> NetworkScannerEngine.COMMON_PROXY_PORTS
              }.ifEmpty { NetworkScannerEngine.COMMON_PROXY_PORTS }
              appendLine("Nmap scanning ${ports.size} ports on $host...", 0xFF2DD4BFL)
              val res = NetworkScannerEngine.scanPorts(host, ports)
              val open = res.filter { it.isOpen }
              if (open.isEmpty()) appendLine("No open TCP ports detected on $host.", 0xFFF87171L)
              else open.forEach { p ->
                val b = if (p.banner.isNotBlank()) " | ${p.banner}" else ""
                appendLine("OPEN  ${p.port}/tcp  (${p.serviceHint})  ${p.rttMs}ms$b", 0xFF4ADE80L)
              }
            }
          }
          "openssl", "tls" -> {
            val host = parts.getOrNull(1).orEmpty()
            val port = (parts.getOrNull(2)?.toIntOrNull() ?: 443).coerceIn(1, 65535)
            val sni = parts.getOrNull(3).orEmpty()
            if (host.isBlank() || !SAFE_HOST_REGEX.matches(host) || isLocalOrInternalTarget(host)) {
              appendLine("Usage: openssl <public-host> [port] [sni]", 0xFFFBBF24L)
            } else {
              appendLine("Inspecting TLS/ECH on $host:$port...", 0xFF2DD4BFL)
              val tr = NetworkScannerEngine.inspectTlsAndEch(host, port, sni)
              if (tr.success) {
                appendLine("Protocol : ${tr.tlsProtocol}  •  ALPN: ${tr.alpn}  •  RTT: ${tr.rttMs}ms", 0xFF4ADE80L)
                appendLine("Cipher   : ${tr.cipherSuite}", 0xFF99F6E4L)
                appendLine("Subject  : ${tr.certSubject}", 0xFFE2E8F0L)
                appendLine("Issuer   : ${tr.certIssuer}", 0xFF94A3B8L)
                appendLine("SHA256   : ${tr.sha256Pin.take(44)}...", 0xFF38BDF8L)
                appendLine("ECH(T65) : ${if (tr.echSupported) "Supported (${tr.echInfo})" else "Not advertised"}", if (tr.echSupported) 0xFF4ADE80L else 0xFFFBBF24L)
              } else {
                appendLine("TLS Error: ${tr.error}", 0xFFF87171L)
              }
            }
          }
          "whois", "geoip" -> {
            val target = parts.getOrNull(1).orEmpty()
            if (target.isBlank() || !SAFE_HOST_REGEX.matches(target) || isLocalOrInternalTarget(target)) {
              appendLine("Usage: whois <public-ip-or-domain>", 0xFFFBBF24L)
            } else {
              val resolvedIp = if (target.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) || target.contains(":")) target
              else DnsCleanResolver.resolveDohIpWithIpv6(target)?.first ?: DnsCleanResolver.resolveSystemIp(target) ?: target
              var conn: HttpURLConnection? = null
              try {
                conn = (URL("https://ipwho.is/$resolvedIp").openConnection() as HttpURLConnection).apply {
                  connectTimeout = 4000; readTimeout = 4000
                  setRequestProperty("User-Agent", "curl/8.5.0")
                }
                val j = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
                if (!j.optBoolean("success", true)) {
                  appendLine("Lookup failed: ${j.optString("message", "invalid target")}", 0xFFF87171L)
                } else {
                  val cc = j.optString("country_code", "")
                  val flag = GeoIpHelper.countryCodeToEmoji(cc)
                  val cObj = j.optJSONObject("connection")
                  appendLine("Target   : $target ($resolvedIp)", 0xFF2DD4BFL)
                  appendLine("Location : $flag ${j.optString("country")} ($cc) • ${j.optString("region")} • ${j.optString("city")}", 0xFF4ADE80L)
                  appendLine("ASN/Org  : AS${cObj?.optInt("asn", 0)} • ${cObj?.optString("org")}", 0xFF38BDF8L)
                  appendLine("ISP      : ${cObj?.optString("isp")}", 0xFF99F6E4L)
                }
              } catch (e: Throwable) {
                appendLine("whois error: ${e.message}", 0xFFF87171L)
              } finally {
                try { conn?.disconnect() } catch (_: Throwable) {}
              }
            }
          }
          "httping" -> {
            val useProxy = parts.any { it == "-x" || it == "--proxy" }
            var count = 4
            var rawTarget = ""
            var i = 1
            while (i < parts.size) {
              if (parts[i] == "-c" && i + 1 < parts.size) {
                count = (parts[i + 1].toIntOrNull() ?: 4).coerceIn(1, 10)
                i += 2
              } else if (parts[i] == "-x" || parts[i] == "--proxy") {
                i++
              } else {
                rawTarget = parts[i]; i++
              }
            }
            if (rawTarget.isBlank()) {
              appendLine("Usage: httping [-x] <host-or-https://url> [-c 1..10]", 0xFFFBBF24L)
            } else {
              val urlStr = if (rawTarget.startsWith("http://", true) || rawTarget.startsWith("https://", true)) rawTarget else "https://$rawTarget"
              val u = URL(urlStr)
              if (isLocalOrInternalTarget(u.host)) {
                appendLine("httping: blocked local/internal host", 0xFFF87171L)
              } else {
                val rtts = mutableListOf<Long>()
                for (seq in 1..count) {
                  var c: HttpURLConnection? = null
                  try {
                    c = (if (useProxy) u.openConnection(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", CoreBridge.getActiveSocks5Port()))) else u.openConnection()) as HttpURLConnection
                    c.requestMethod = "HEAD"
                    c.instanceFollowRedirects = false
                    c.connectTimeout = 4000; c.readTimeout = 4000
                    val t0 = System.nanoTime()
                    val code = c.responseCode
                    val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                    rtts.add(ms)
                    appendLine("seq=$seq  HTTP/$code  time=${ms}ms", 0xFF4ADE80L)
                  } catch (e: Throwable) {
                    appendLine("seq=$seq  timeout (${e.message})", 0xFFF87171L)
                  } finally {
                    try { c?.disconnect() } catch (_: Throwable) {}
                  }
                  if (seq < count) try { Thread.sleep(250) } catch (_: Throwable) {}
                }
                if (rtts.isNotEmpty()) {
                  val jitter = if (rtts.size > 1) rtts.zipWithNext { a, b -> abs(a - b) }.average().toLong() else 0L
                  appendLine("min=${rtts.min()}ms  avg=${rtts.average().toLong()}ms  max=${rtts.max()}ms  jitter=${jitter}ms", 0xFF2DD4BFL)
                }
              }
            }
          }
          "speedtest" -> {
            appendLine("Running speed test...", 0xFF2DD4BFL)
            val st = TunnelMonitorEngine.measureTunnelSpeed(context)
            appendLine(st.message, if (st.success) 0xFF4ADE80L else 0xFFF87171L)
          }
          "ping" -> {
            var count = 4
            var host = ""
            var i = 1
            while (i < parts.size) {
              if (parts[i] == "-c" && i + 1 < parts.size) {
                count = (parts[i + 1].toIntOrNull() ?: 4).coerceIn(1, 10)
                i += 2
              } else {
                if (!parts[i].startsWith("-")) host = parts[i]
                i++
              }
            }
            if (host.isBlank() || !SAFE_HOST_REGEX.matches(host) || isLocalOrInternalTarget(host)) {
              appendLine("Usage: ping [-c 1..10] <public-host>", 0xFFFBBF24L)
            } else {
              val pb = ProcessBuilder("/system/bin/ping", "-c", count.toString(), "-W", "3", host)
              pb.redirectErrorStream(true)
              val proc = pb.start()
              currentProcess = proc
              proc.inputStream.bufferedReader().useLines { seq ->
                seq.take(40).forEach { line -> appendLine(line, 0xFFE2E8F0L) }
              }
              proc.waitFor()
            }
          }
          "myip" -> {
            var conn: HttpURLConnection? = null
            try {
              conn = (URL("https://ipwho.is/?fields=success,country_code,city,connection,ip").openConnection() as HttpURLConnection).apply {
                connectTimeout = 3500; readTimeout = 3500
                instanceFollowRedirects = false
                setRequestProperty("User-Agent", "curl/8.5.0")
              }
              val json = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
              val ispName = json.optJSONObject("connection")?.optString("isp", "").orEmpty()
              appendLine("IP       : ${json.optString("ip")}", 0xFF4ADE80L)
              appendLine("Location : ${json.optString("country_code")} - ${json.optString("city")}", 0xFF99F6E4L)
              appendLine("ISP      : $ispName", 0xFF38BDF8L)
            } catch (e: Throwable) {
              appendLine("myip error: ${e.message}", 0xFFF87171L)
            } finally {
              try { conn?.disconnect() } catch (_: Throwable) {}
            }
          }
          "tcpping" -> {
            val host = parts.getOrNull(1).orEmpty()
            val port = (parts.getOrNull(2)?.toIntOrNull() ?: 443).coerceIn(1, 65535)
            if (host.isBlank() || !SAFE_HOST_REGEX.matches(host) || isLocalOrInternalTarget(host)) {
              appendLine("Usage: tcpping <public-host> [port]", 0xFFFBBF24L)
            } else {
              var sock: Socket? = null
              try {
                sock = Socket()
                val t0 = System.nanoTime()
                sock.connect(InetSocketAddress(host, port), 3500)
                val rtt = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                appendLine("TCP $host:$port -> ${rtt}ms", 0xFF4ADE80L)
              } catch (e: Throwable) {
                appendLine("TCP $host:$port -> Failed: ${e.message}", 0xFFF87171L)
              } finally {
                try { sock?.close() } catch (_: Throwable) {}
              }
            }
          }
          "dns", "dig", "nslookup" -> {
            val cleanArgs = parts.drop(1).filter { !it.startsWith("@") }
            val domain = cleanArgs.firstOrNull().orEmpty()
            val rtype = cleanArgs.getOrNull(1)?.uppercase() ?: "A"
            if (domain.isBlank() || !SAFE_HOST_REGEX.matches(domain)) {
              appendLine("Usage: $head <domain> [A|AAAA|NS|TXT|CNAME|MX|SOA|SRV|HTTPS]", 0xFFFBBF24L)
            } else {
              val typeNum = when (rtype) {
                "AAAA" -> 28; "TXT" -> 16; "CNAME" -> 5; "NS" -> 2
                "MX" -> 15; "SOA" -> 6; "SRV" -> 33; "HTTPS" -> 65; else -> 1
              }
              var conn: HttpURLConnection? = null
              try {
                val t0 = System.nanoTime()
                val urlStr = "https://1.1.1.1/dns-query?name=${URLEncoder.encode(domain, "UTF-8")}&type=$typeNum"
                conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                  connectTimeout = 3500; readTimeout = 3500
                  instanceFollowRedirects = false
                  setRequestProperty("Accept", "application/dns-json")
                }
                val body = conn.inputStream.bufferedReader().use { it.readText() }
                val elapsed = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                val json = JSONObject(body)
                val ans = json.optJSONArray("Answer") ?: json.optJSONArray("Authority")
                if (ans == null || ans.length() == 0) {
                  appendLine("No $rtype records found for $domain (${elapsed}ms)", 0xFFFBBF24L)
                } else {
                  appendLine("; <<>> DoH 1.1.1.1 <<>> $domain $rtype (${elapsed}ms)", 0xFF64748BL)
                  for (i in 0 until ans.length()) {
                    val item = ans.optJSONObject(i) ?: continue
                    appendLine("[$rtype] ${item.optString("name")}  TTL=${item.optInt("TTL")}  ->  ${item.optString("data")}", 0xFF99F6E4L)
                  }
                }
              } catch (e: Throwable) {
                appendLine("DNS Error: ${e.message}", 0xFFF87171L)
              } finally {
                try { conn?.disconnect() } catch (_: Throwable) {}
              }
            }
          }
          "curl" -> {
            val useProxy = parts.any { it == "-x" || it == "--proxy" }
            val targetUrl = parts.lastOrNull { it.startsWith("http://", true) || it.startsWith("https://", true) }.orEmpty()
            if (targetUrl.isBlank()) {
              appendLine("Usage: curl [-x] <https://url>", 0xFFFBBF24L)
            } else {
              var conn: HttpURLConnection? = null
              try {
                val url = URL(targetUrl)
                if (isLocalOrInternalTarget(url.host)) {
                  appendLine("curl: blocked local/internal host '${url.host}'", 0xFFF87171L)
                  return@thread
                }
                conn = if (useProxy) {
                  val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", CoreBridge.getActiveSocks5Port()))
                  url.openConnection(proxy) as HttpURLConnection
                } else {
                  url.openConnection() as HttpURLConnection
                }
                conn.instanceFollowRedirects = false
                conn.connectTimeout = 5000; conn.readTimeout = 5000
                conn.setRequestProperty("User-Agent", "curl/8.5.0")
                val code = conn.responseCode
                appendLine("HTTP/$code ${conn.responseMessage}", if (code in 200..399) 0xFF4ADE80L else 0xFFFBBF24L)
                val stream = if (code in 200..399) conn.inputStream else conn.errorStream
                if (stream != null) {
                  val bos = ByteArrayOutputStream()
                  val buf = ByteArray(4096)
                  var total = 0
                  stream.use { inp ->
                    while (total < MAX_CURL_BYTES) {
                      val r = inp.read(buf, 0, minOf(buf.size, MAX_CURL_BYTES - total))
                      if (r <= 0) break
                      bos.write(buf, 0, r)
                      total += r
                    }
                  }
                  String(bos.toByteArray(), Charsets.UTF_8).lines().take(60).forEach { l -> appendLine(l, 0xFFE2E8F0L) }
                }
              } catch (e: Throwable) {
                appendLine("curl error: ${e.message}", 0xFFF87171L)
              } finally {
                try { conn?.disconnect() } catch (_: Throwable) {}
              }
            }
          }
        }
      } catch (e: Throwable) {
        appendLine("Error: ${e.message}", 0xFFF87171L)
      } finally {
        currentProcess = null
        isRunning = false
      }
    }
  }
}

@Composable
fun KeepTerminalDialog(onDismiss: () -> Unit) {
  val context = LocalContext.current
  val view = LocalView.current
  val isFa = com.example.vpnclient.ui.AppTheme.isFa
  val listState = rememberLazyListState()
  val focusRequester = remember { FocusRequester() }
  val keyboardController = LocalSoftwareKeyboardController.current
  var inputVal by remember { mutableStateOf(TextFieldValue("")) }
  var historyIndex by remember { mutableIntStateOf(-1) }
  var sshPasswordInput by remember { mutableStateOf("") }
  var showSshPass by remember { mutableStateOf(false) }

  // Enforce SOFT_INPUT_ADJUST_RESIZE on MainActivity window while Terminal is open (eliminates Dialog keyboard cover bug!)
  DisposableEffect(Unit) {
    val win = (view.context as? Activity)?.window
    @Suppress("DEPRECATION")
    win?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
    onDispose {
      keyboardController?.hide()
    }
  }

  BackHandler {
    keyboardController?.hide()
    onDismiss()
  }

  LaunchedEffect(Unit) {
    KeepTerminalEngine.initIfEmpty(context)
    kotlinx.coroutines.delay(160)
    try {
      focusRequester.requestFocus()
      keyboardController?.show()
    } catch (_: Throwable) {}
  }

  LaunchedEffect(KeepTerminalEngine.lines.size) {
    val count = KeepTerminalEngine.lines.size
    if (count > 0) {
      try { listState.scrollToItem(count - 1) } catch (_: Throwable) {}
    }
  }

  fun setInputTextAtEnd(newText: String) {
    inputVal = TextFieldValue(text = newText, selection = TextRange(newText.length))
  }

  fun submitCommand() {
    val raw = inputVal.text.trim()
    if (raw.isEmpty()) return
    inputVal = TextFieldValue("")
    historyIndex = -1
    KeepTerminalEngine.executeCommand(context, raw, onCloseRequest = {
      keyboardController?.hide()
      onDismiss()
    })
  }

  val quickKeys = remember {
    listOf("^C", "↑", "↓", "pkg list", "ssh ", "nmap ", "dig ", "whois ", "openssl ", "httping ", "wgkey", "neofetch", "ls -l", "ping ", "curl ", "clear")
  }
  // Rendered directly inside the Activity window (NOT a Dialog) -> native adjustResize guarantees 100% keyboard visibility!
  CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
    Surface(
      modifier = Modifier
        .fillMaxSize()
        .zIndex(5000f),
      color = Color(0xFF05070C)
    ) {
      Column(
        modifier = Modifier
          .fillMaxSize()
          .imePadding()
      ) {
        // 1. Header Bar
        Row(
          modifier = Modifier
            .fillMaxWidth()
            .background(Color(0xFF0A0F1D))
            .border(0.6.dp, Color(0xFF1E2D4A))
            .padding(horizontal = 10.dp, vertical = 7.dp),
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.SpaceBetween
        ) {
          Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.weight(1f)
          ) {
            Box(
              modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(
                  when {
                    KeepTerminalEngine.isRunning -> Color(0xFFF59E0B)
                    KeepTerminalEngine.isSshConnected -> Color(0xFF38BDF8)
                    else -> Color(0xFF4ADE80)
                  }
                )
            )
            Text(
              text = when {
                KeepTerminalEngine.isSshConnected -> "SSH • ${if (KeepTerminalEngine.isRunning) "EXEC" else "CONNECTED"}"
                else -> "Terminal • ${if (KeepTerminalEngine.isRunning) "RUNNING" else "READY"}"
              },
              color = if (KeepTerminalEngine.isSshConnected) Color(0xFF38BDF8) else Color(0xFF4ADE80),
              fontSize = 11.5.sp,
              fontWeight = FontWeight.ExtraBold,
              fontFamily = FontFamily.Monospace,
              maxLines = 1,
              overflow = TextOverflow.Ellipsis
            )
          }
          Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            if (KeepTerminalEngine.isSshConnected) {
              Surface(
                color = Color(0xFF1B243B),
                shape = RoundedCornerShape(5.dp),
                border = androidx.compose.foundation.BorderStroke(0.7.dp, Color(0xFF38BDF8)),
                modifier = Modifier.clickable { KeepTerminalEngine.disconnectSshSession() }
              ) {
                Text(if (isFa) "قطع اتصال" else "Disconnect", color = Color(0xFF93C5FD), fontSize = 9.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 7.dp, vertical = 4.dp))
              }
            }
            if (KeepTerminalEngine.isRunning) {
              Surface(
                color = Color(0xFF3A1215),
                shape = RoundedCornerShape(5.dp),
                border = androidx.compose.foundation.BorderStroke(0.7.dp, Color(0xFFF87171)),
                modifier = Modifier.clickable { KeepTerminalEngine.killRunningProcess() }
              ) {
                Row(
                  modifier = Modifier.padding(horizontal = 7.dp, vertical = 4.dp),
                  verticalAlignment = Alignment.CenterVertically,
                  horizontalArrangement = Arrangement.spacedBy(3.dp)
                ) {
                  Icon(Icons.Default.Stop, contentDescription = "Kill", tint = Color(0xFFFCA5A5), modifier = Modifier.size(13.dp))
                  Text("^C", color = Color(0xFFFCA5A5), fontSize = 10.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                }
              }
            }
            IconButton(
              onClick = {
                val allOut = KeepTerminalEngine.lines.joinToString("\n") { it.text }
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("Terminal Output", allOut))
                KpcToast.makeText(context, if (isFa) "کپی شد ✓" else "Copied ✓", Toast.LENGTH_SHORT).show()
              },
              modifier = Modifier.size(28.dp)
            ) {
              Icon(Icons.Default.ContentCopy, contentDescription = "Copy", tint = Color(0xFF2DD4BF), modifier = Modifier.size(15.dp))
            }
            IconButton(
              onClick = { KeepTerminalEngine.clearBuffer() },
              modifier = Modifier.size(28.dp)
            ) {
              Icon(Icons.Default.DeleteOutline, contentDescription = "Clear", tint = Color(0xFFFCA5A5), modifier = Modifier.size(16.dp))
            }
            IconButton(
              onClick = {
                keyboardController?.hide()
                onDismiss()
              },
              modifier = Modifier.size(28.dp)
            ) {
              Icon(Icons.Default.Close, contentDescription = "Close", tint = Color(0xFF94A3B8), modifier = Modifier.size(17.dp))
            }
          }
        }

        // 2. Smooth 120fps Output Stream (tap any line to copy)
        LazyColumn(
          state = listState,
          modifier = Modifier
            .weight(1f)
            .fillMaxWidth()
            .background(Color(0xFF04060A))
            .padding(horizontal = 10.dp, vertical = 6.dp),
          verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
          itemsIndexed(KeepTerminalEngine.lines, key = { _, item -> item.id }) { _, item ->
            Text(
              text = item.text,
              color = Color(item.colorHex),
              fontSize = 11.5.sp,
              fontFamily = FontFamily.Monospace,
              lineHeight = 15.5.sp,
              modifier = Modifier
                .fillMaxWidth()
                .clickable {
                  val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                  cm.setPrimaryClip(ClipData.newPlainText("Line", item.text))
                  KpcToast.makeText(context, if (isFa) "خط کپی شد ✓" else "Line copied ✓", Toast.LENGTH_SHORT).show()
                }
            )
          }
        }

        // 3. Quick Packages & Keys Strip
        Row(
          modifier = Modifier
            .fillMaxWidth()
            .background(Color(0xFF0A0F1D))
            .border(0.6.dp, Color(0xFF1E2D4A))
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 6.dp, vertical = 5.dp),
          horizontalArrangement = Arrangement.spacedBy(5.dp),
          verticalAlignment = Alignment.CenterVertically
        ) {
          quickKeys.forEach { label ->
            Surface(
              color = if (label == "^C") Color(0xFF2D1215) else Color(0xFF11192E),
              shape = RoundedCornerShape(5.dp),
              border = androidx.compose.foundation.BorderStroke(
                0.6.dp,
                if (label == "^C") Color(0xFFF87171) else Color(0xFF243556)
              ),
              modifier = Modifier.clickable {
                when (label) {
                  "^C" -> KeepTerminalEngine.killRunningProcess()
                  "↑" -> {
                    val hist = KeepTerminalEngine.commandHistory
                    if (hist.isNotEmpty()) {
                      historyIndex = if (historyIndex < 0) hist.lastIndex else (historyIndex - 1).coerceAtLeast(0)
                      setInputTextAtEnd(hist[historyIndex])
                    }
                  }
                  "↓" -> {
                    val hist = KeepTerminalEngine.commandHistory
                    if (hist.isNotEmpty() && historyIndex >= 0) {
                      if (historyIndex < hist.lastIndex) {
                        historyIndex++
                        setInputTextAtEnd(hist[historyIndex])
                      } else {
                        historyIndex = -1
                        setInputTextAtEnd("")
                      }
                    }
                  }
                  "pkg list", "wgkey", "neofetch", "ls -l" -> KeepTerminalEngine.executeCommand(context, label, onDismiss)
                  "clear" -> KeepTerminalEngine.clearBuffer()
                  "ssh " -> { setInputTextAtEnd("ssh root@"); focusRequester.requestFocus(); keyboardController?.show() }
                  "ping " -> { setInputTextAtEnd("ping -c 4 "); focusRequester.requestFocus(); keyboardController?.show() }
                  else -> { setInputTextAtEnd(label); focusRequester.requestFocus(); keyboardController?.show() }
                }
              }
            ) {
              Text(
                text = label,
                color = if (label == "^C") Color(0xFFFCA5A5) else Color(0xFF99F6E4),
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp)
              )
            }
          }
        }

        // 4. Always-Visible High-Contrast Command Input Bar directly above Android Keyboard
        Row(
          modifier = Modifier
            .fillMaxWidth()
            .background(Color(0xFF080D18))
            .padding(horizontal = 10.dp, vertical = 8.dp),
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
          Text(
            text = KeepTerminalEngine.formatPrompt(context),
            color = if (KeepTerminalEngine.isSshConnected) Color(0xFF38BDF8) else Color(0xFF4ADE80),
            fontSize = 12.5.sp,
            fontWeight = FontWeight.ExtraBold,
            fontFamily = FontFamily.Monospace
          )
          Box(
            modifier = Modifier
              .weight(1f)
              .heightIn(min = 42.dp)
              .clip(RoundedCornerShape(8.dp))
              .background(Color(0xFF111C30))
              .border(1.1.dp, Color(0xFF2DD4BF).copy(alpha = 0.7f), RoundedCornerShape(8.dp))
              .clickable {
                try {
                  focusRequester.requestFocus()
                  keyboardController?.show()
                } catch (_: Throwable) {}
              }
              .padding(horizontal = 10.dp, vertical = 10.dp),
            contentAlignment = Alignment.CenterStart
          ) {
            if (inputVal.text.isEmpty()) {
              Text(
                text = if (isFa) (if (KeepTerminalEngine.isSshConnected) "دستور ریموت..." else "تایپ کنید (pkg list, nmap, dig, ssh)...") else (if (KeepTerminalEngine.isSshConnected) "Remote command..." else "Type command (pkg list, nmap, dig, ssh)..."),
                color = Color(0xFF64748B),
                fontSize = 11.5.sp,
                fontFamily = FontFamily.Monospace,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
              )
            }
            BasicTextField(
              value = inputVal,
              onValueChange = { inputVal = it },
              singleLine = true,
              textStyle = TextStyle(
                color = Color(0xFFFFFFFF),
                fontSize = 13.5.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold
              ),
              cursorBrush = SolidColor(Color(0xFF4ADE80)),
              keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Ascii,
                autoCorrectEnabled = false,
                imeAction = ImeAction.Send
              ),
              keyboardActions = KeyboardActions(onSend = { submitCommand() }),
              modifier = Modifier
                .fillMaxWidth()
                .focusRequester(focusRequester)
            )
          }
          Surface(
            color = Color(0xFF024F4D),
            shape = RoundedCornerShape(8.dp),
            border = androidx.compose.foundation.BorderStroke(1.dp, Color(0xFF4ADE80)),
            modifier = Modifier
              .size(42.dp)
              .clickable { submitCommand() }
          ) {
            Box(contentAlignment = Alignment.Center, modifier = Modifier.fillMaxSize()) {
              Icon(Icons.Default.PlayArrow, contentDescription = "Run", tint = Color(0xFF4ADE80), modifier = Modifier.size(22.dp))
            }
          }
        }
      }
    }
  }

  val pendingLogin = KeepTerminalEngine.pendingSshLogin
  if (pendingLogin != null) {
    AlertDialog(
      onDismissRequest = {
        KeepTerminalEngine.pendingSshLogin = null
        sshPasswordInput = ""
      },
      containerColor = Color(0xFF0C1222),
      title = {
        Text(
          text = if (isFa) "پسورد SSH (${pendingLogin.user}@${pendingLogin.host}:${pendingLogin.port})" else "SSH Password (${pendingLogin.user}@${pendingLogin.host}:${pendingLogin.port})",
          color = Color(0xFF2DD4BF),
          fontSize = 13.5.sp,
          fontWeight = FontWeight.Bold,
          fontFamily = FontFamily.Monospace
        )
      },
      text = {
        OutlinedTextField(
          value = sshPasswordInput,
          onValueChange = { sshPasswordInput = it },
          label = { Text(if (isFa) "پسورد" else "Password", fontSize = 11.sp) },
          singleLine = true,
          visualTransformation = if (showSshPass) VisualTransformation.None else PasswordVisualTransformation(),
          trailingIcon = {
            Text(
              text = if (showSshPass) "🙈" else "👁",
              fontSize = 14.sp,
              modifier = Modifier.clickable { showSshPass = !showSshPass }.padding(horizontal = 8.dp)
            )
          },
          modifier = Modifier.fillMaxWidth(),
          colors = OutlinedTextFieldDefaults.colors(
            focusedTextColor = Color.White,
            unfocusedTextColor = Color.White,
            focusedBorderColor = Color(0xFF2DD4BF),
            unfocusedBorderColor = Color(0xFF1E2D4A)
          )
        )
      },
      confirmButton = {
        TextButton(
          onClick = {
            val pw = sshPasswordInput
            sshPasswordInput = ""
            KeepTerminalEngine.connectSshWithPassword(pendingLogin, pw)
          }
        ) {
          Text(if (isFa) "اتصال" else "Connect", color = Color(0xFF4ADE80), fontWeight = FontWeight.ExtraBold)
        }
      },
      dismissButton = {
        TextButton(
          onClick = {
            KeepTerminalEngine.pendingSshLogin = null
            sshPasswordInput = ""
          }
        ) {
          Text(if (isFa) "انصراف" else "Cancel", color = Color(0xFF94A3B8))
        }
      }
    )
  }
}