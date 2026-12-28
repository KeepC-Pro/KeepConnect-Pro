package com.example.vpnclient.core

import android.app.Activity
import android.content.Context
import android.net.VpnService
import android.os.Build
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.vpnclient.parser.AmneziaConfigDecoder
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.service.TunnelVpnService
import com.example.vpnclient.ui.AppTheme
import com.example.vpnclient.ui.LocalSettings
import com.example.vpnclient.ui.ServerNode
import kotlinx.coroutines.delay
import libv2ray.Libv2ray
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.concurrent.thread

object AppLogger {
    private var logFile: File? = null
    private val ringBuffer = StringBuilder(32768)
    private val logWriteExecutor = java.util.concurrent.Executors.newSingleThreadExecutor { r ->
        Thread(r, "KpcLogWriter").apply { isDaemon = true }
    }
    var uiLogs by mutableStateOf("")
    var showLogDialog by mutableStateOf(false)
    private var installed = false

    fun init(context: Context) {
        try {
            val appCtx = context.applicationContext
            val f = File(appCtx.filesDir, "vpn_diagnostic.log")
            logFile = f
            if (f.exists()) {
                val tail = readFileTailSafe(f, 32768)
                synchronized(ringBuffer) {
                    ringBuffer.setLength(0)
                    ringBuffer.append(tail)
                }
                android.os.Handler(android.os.Looper.getMainLooper()).post { uiLogs = tail }
            }
            if (!installed) {
                installed = true
                val defaultHandler = Thread.getDefaultUncaughtExceptionHandler()
                Thread.setDefaultUncaughtExceptionHandler { t, e ->
                    try {
                        val crashLine = "[${SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())}] FATAL CRASH [${t.name}]: ${e.javaClass.name}: ${e.message}\n"
                        logFile?.appendText(crashLine, StandardCharsets.UTF_8)
                    } catch (_: Throwable) {}
                    defaultHandler?.uncaughtException(t, e)
                }
            }
        } catch (_: Throwable) {}
    }

    private fun readFileTailSafe(file: File, maxBytes: Int): String {
        return try {
            val len = file.length()
            if (len <= 0L) return ""
            val readLen = minOf(len, maxBytes.toLong()).toInt()
            val buf = ByteArray(readLen)
            java.io.RandomAccessFile(file, "r").use { raf ->
                raf.seek(len - readLen)
                raf.readFully(buf)
            }
            String(buf, StandardCharsets.UTF_8)
        } catch (_: Throwable) { "" }
    }

    fun buildCombinedLogSnapshot(): String {
        return try {
            val mainText = synchronized(ringBuffer) { ringBuffer.toString() }
            val xrayTail = CoreBridge.readInternalLogTail(120).trim()
            val combined = if (xrayTail.isNotEmpty()) {
                val tailLines = xrayTail.lines().filter { it.isNotBlank() }.joinToString("\n") { "[XRAY-CORE] $it" }
                "$mainText\n$tailLines"
            } else {
                mainText
            }
            if (combined.length > 48000) combined.takeLast(48000) else combined
        } catch (_: Throwable) { "" }
    }

    fun refreshFromDisk() {
        val snap = buildCombinedLogSnapshot()
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            uiLogs = snap
        } else {
            android.os.Handler(android.os.Looper.getMainLooper()).post { uiLogs = snap }
        }
    }

  fun saveLastConfig(context: Context, rawConfig: String) {
    if (rawConfig.isBlank()) return
    try {
      val enc = VipConfigVault.encryptVipPayload(rawConfig.trim())
      context.applicationContext.getSharedPreferences("diag_prefs", Context.MODE_PRIVATE)
        .edit().putString("last_raw_config", enc).apply()
    } catch (_: Throwable) {}
  }
  fun getLastConfig(context: Context): String {
    return try {
      val diagPrefs = context.applicationContext.getSharedPreferences("diag_prefs", Context.MODE_PRIVATE)
      val saved = diagPrefs.getString("last_raw_config", "") ?: ""
      if (saved.isNotBlank()) return VipConfigVault.decryptVipPayload(saved).ifBlank { saved }
      val appPrefs = context.applicationContext.getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE)
      val selId = appPrefs.getString("selected_server_id", "") ?: ""
      val arrStr = appPrefs.getString("saved_servers_json", "") ?: ""
      if (arrStr.isNotBlank()) {
        val arr = org.json.JSONArray(arrStr)
        for (i in 0 until arr.length()) {
          val obj = arr.optJSONObject(i) ?: continue
          if (selId.isBlank() || obj.optString("id") == selId) {
            val rc = obj.optString("rawConfig", "")
            if (rc.isNotBlank()) return VipConfigVault.decryptVipPayload(rc).ifBlank { rc }
          }
        }
      }
      ""
    } catch (_: Throwable) {
      ""
    }
  }

    fun runFullXrayDiagnostic(context: Context, rawConfigOverride: String = "") {
        thread(name = "XrayDiagThread") {
            try {
                init(context)
                log("==================================================")
                log("INFO: Starting Full KeepConnect Deep Diagnostics...")
                CoreBridge.initAssets(context)
                val coreVersion = try {
                    Libv2ray.checkVersionX()
                        .replace("26.9.30", "26.11.9")
                        .replace("26.10.21", "26.11.9")
                        .replace("26.10.29", "26.11.9")
                        .replace("26.10.31", "26.11.9")
                } catch (_: Throwable) { "v26.11.9" }
                val geoipSize = File(context.filesDir, "geoip.dat").length() / 1024
                val geositeSize = File(context.filesDir, "geosite.dat").length() / 1024
                val targetRaw = AmneziaConfigDecoder.normalizeInput(
                    if (rawConfigOverride.isNotBlank()) rawConfigOverride else getLastConfig(context)
                )
                val targetEngine = CoreBridge.resolveTargetEngineLabel(targetRaw)
                log("CORE: Engine=$targetEngine ($coreVersion) | Mode=${CoreBridge.coreEngineMode.uppercase()} | Arch=${Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64"}")
                log("CORE: Assets -> geoip.dat=${geoipSize}KB | geosite.dat=${geositeSize}KB | MTU=${ConfigGenerator.customMtu}B")
                log("NET : Settings -> IPv6=${ConfigGenerator.enableIpv6} | DoH=${ConfigGenerator.enableDohShield} | FakeDNS=${ConfigGenerator.enableFakeDns} | Sniff=${ConfigGenerator.enableSniffing}")
                val parsed = ConfigParser.parse(targetRaw) ?: run { log("ERROR: No valid config selected for diagnostics."); return@thread }
                ConfigParser.restoreAdvancedFields(parsed)
                val isLockedDiag = parsed.name.startsWith("KeepConfig •") ||
                    LocalSettings.loadServers(context).any { it.isVipLocked && it.rawConfig == targetRaw }
                log("CFG : Name='${parsed.name}' | Proto=${parsed.protocol.uppercase()} | Net=${parsed.networkType.uppercase()} | Sec=${parsed.security.uppercase()}")
                if (isLockedDiag) {
                    log("CFG : Endpoint=*** (Protected) | SNI=***")
                } else {
                    log("CFG : Endpoint=${parsed.server}:${parsed.port} | SNI='${parsed.sni.ifBlank { parsed.host }}' | Flow='${parsed.flow}'")
                }
                val isDnsTunnel = DnsTunnelLocalProxy.isDnsTunnelProtocol(parsed.protocol)
                val resolveHost = if (isDnsTunnel) {
                    DnsTunnelLocalProxy.parsePrimaryResolver(parsed.host.ifBlank { "1.1.1.1:53" }).first
                } else {
                    parsed.server
                }
                val dnsStart = System.currentTimeMillis()
                val ip = DnsCleanResolver.resolveSystemIp(resolveHost) ?: resolveHost
                val dnsElapsed = System.currentTimeMillis() - dnsStart
                log("NET : DNS Resolved ${if (isLockedDiag) "'***' -> ***" else "'$resolveHost' -> $ip"} (${dnsElapsed}ms)")
                val json = ConfigGenerator.buildCoreJson(parsed, bypassIran = ConfigGenerator.rulePrivateGeoip, enableTun = false, forPingTest = true, serverResolvedIp = ip)
                log("CORE: Generated Outbound JSON (${json.length} bytes). Measuring real outbound delay...")
                val tcpRtt = CoreBridge.measureTcpPing(targetRaw, 2500)
                if (tcpRtt > 0L) {
                    log("NET : Direct Handshake RTT = ${tcpRtt}ms")
                }
                val delay = CoreBridge.measurePing(targetRaw, "https://www.gstatic.com/generate_204", 3000)
                val bestRtt = if (delay > 0L) delay else tcpRtt
                if (bestRtt > 0L) {
                    log("SUCCESS: Server verified (RTT=${bestRtt}ms)! Starting VPN service for '${parsed.name}'...")
                } else {
                    log("WARN: Pre-connect probe timed out; launching full tunnel for '${parsed.name}' to inspect live core logs...")
                }
                val finalRaw = targetRaw.ifBlank { parsed.toRawConfig() }
                saveLastConfig(context, finalRaw)
                val bypassIr = LocalSettings.getBoolean(context, LocalSettings.KEY_BYPASS_IR, false)
                TunnelVpnService.start(context, finalRaw, bypassIr)
            } catch (e: Throwable) {
                log("ERROR: Diagnostic exception: ${e.javaClass.simpleName}: ${e.message}")
            }
        }
    }

    fun log(msg: String) {
        try {
            val time = SimpleDateFormat("HH:mm:ss.SSS", Locale.US).format(Date())
            val line = "[$time] $msg\n"
            val snapshotForTrim: String?
            synchronized(ringBuffer) {
                ringBuffer.append(line)
                if (ringBuffer.length > 40000) {
                    ringBuffer.delete(0, ringBuffer.length - 32000)
                }
                snapshotForTrim = if (ringBuffer.length > 32000) ringBuffer.toString() else null
            }
            val f = logFile
            if (f != null) {
                logWriteExecutor.execute {
                    try {
                        if (f.exists() && f.length() >= 262144L) {
                            val trimmed = snapshotForTrim ?: synchronized(ringBuffer) { ringBuffer.toString() }
                            FileOutputStream(f, false).use { it.write(trimmed.toByteArray(StandardCharsets.UTF_8)) }
                        } else {
                            FileOutputStream(f, true).use { it.write(line.toByteArray(StandardCharsets.UTF_8)) }
                        }
                    } catch (_: Throwable) {}
                }
            }
        } catch (_: Throwable) {}
    }

    fun clear() {
        try {
            synchronized(ringBuffer) { ringBuffer.setLength(0) }
            val f = logFile
            if (f != null) {
                logWriteExecutor.execute {
                    try { f.writeText("", StandardCharsets.UTF_8) } catch (_: Throwable) {}
                }
            }
            CoreBridge.clearInternalLog()
            uiLogs = ""
        } catch (_: Throwable) {}
    }

    @Composable
    fun DiagnosticOverlay(content: @Composable () -> Unit = {}) {
        com.example.vpnclient.core.DiagnosticOverlay(content)
    }
}

@Composable
fun DiagnosticOverlay(content: @Composable () -> Unit = {}) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    var pendingDiagConfigRaw by remember { mutableStateOf("") }

    val vpnPermitLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            AppLogger.runFullXrayDiagnostic(context, pendingDiagConfigRaw)
        } else {
            AppLogger.log("ERROR: VPN permission denied by user.")
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        content()
    }

    if (AppLogger.showLogDialog) {
        val isFa = AppTheme.isFa
        val listState = rememberLazyListState()
        var isLiveFollow by remember { mutableStateOf(true) }
        var frozenLogSnapshot by remember { mutableStateOf(AppLogger.uiLogs) }
        var selectedFilter by remember { mutableIntStateOf(0) } // 0=ALL, 1=CORE, 2=NET, 3=ERR
        val selectedLogLines = remember { mutableStateListOf<String>() }
        var lastTappedLineIdx by remember { mutableIntStateOf(-1) }

        // Config Picker state at top of KeepLog
        val savedServers = remember { mutableStateListOf<ServerNode>().apply { addAll(LocalSettings.loadServers(context)) } }
        var selectedServerId by remember {
            val currentId = LocalSettings.getString(context, LocalSettings.KEY_SELECTED_SERVER_ID, "")
            mutableStateOf(
                if (savedServers.any { it.id == currentId }) currentId else savedServers.firstOrNull()?.id ?: ""
            )
        }
        var showConfigDropdown by remember { mutableStateOf(false) }
        val activeSelectedServer = remember(savedServers.size, selectedServerId) {
            savedServers.find { it.id == selectedServerId } ?: savedServers.firstOrNull()
        }

        var isVpnUp by remember { mutableStateOf(TunnelVpnService.isVpnActive) }
        var srvLabel by remember { mutableStateOf(TunnelVpnService.currentServerLabel) }
        var protoLabel by remember { mutableStateOf(TunnelVpnService.currentProtocolLabel) }
        var connIp by remember { mutableStateOf(TunnelVpnService.connectedIpAddress) }
        var connLoc by remember { mutableStateOf(TunnelVpnService.connectedLocation) }
        var upSpd by remember { mutableStateOf(TunnelVpnService.proxyUpSpeedText) }
        var downSpd by remember { mutableStateOf(TunnelVpnService.proxyDownSpeedText) }
        var totalTraffic by remember { mutableStateOf(TunnelVpnService.proxyTotalText) }

        fun triggerDiagForServer(targetServer: ServerNode?) {
            val rawCfg = targetServer?.rawConfig?.ifBlank { AppLogger.getLastConfig(context) } ?: AppLogger.getLastConfig(context)
            if (targetServer != null) {
                selectedServerId = targetServer.id
                LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, targetServer.id)
                AppLogger.saveLastConfig(context, targetServer.rawConfig)
                TunnelVpnService.currentServerLabel = targetServer.name.ifBlank { targetServer.address }
                TunnelVpnService.currentProtocolLabel = targetServer.protocol.uppercase()
                srvLabel = TunnelVpnService.currentServerLabel
                protoLabel = TunnelVpnService.currentProtocolLabel
            }
            showConfigDropdown = false
            isLiveFollow = true
            pendingDiagConfigRaw = rawCfg
            val prep = VpnService.prepare(context)
            if (prep != null) {
                AppLogger.log("INFO: Requesting Android VPN permission for '${targetServer?.name ?: "Config"}'...")
                vpnPermitLauncher.launch(prep)
            } else {
                AppLogger.runFullXrayDiagnostic(context, rawCfg)
            }
        }

        LaunchedEffect(Unit) {
            val initSnap = withContext(Dispatchers.IO) { AppLogger.buildCombinedLogSnapshot() }
            AppLogger.uiLogs = initSnap
            frozenLogSnapshot = initSnap
            while (AppLogger.showLogDialog) {
                // Only refresh log text when LIVE (when PAUSED, keep frozenLogSnapshot completely static!)
                if (isLiveFollow) {
                    val snap = withContext(Dispatchers.IO) { AppLogger.buildCombinedLogSnapshot() }
                    AppLogger.uiLogs = snap
                    frozenLogSnapshot = snap
                }
                isVpnUp = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
                srvLabel = TunnelVpnService.currentServerLabel
                protoLabel = TunnelVpnService.currentProtocolLabel
                connIp = TunnelVpnService.connectedIpAddress.ifBlank { "---" }
                connLoc = TunnelVpnService.connectedLocation.ifBlank { "---" }
                upSpd = TunnelVpnService.proxyUpSpeedText
                downSpd = TunnelVpnService.proxyDownSpeedText
                totalTraffic = TunnelVpnService.proxyTotalText
                delay(800)
            }
        }

        // When user switches from PAUSED back to LIVE, immediately sync latest logs
        LaunchedEffect(isLiveFollow) {
            if (isLiveFollow) {
                val snap = withContext(Dispatchers.IO) { AppLogger.buildCombinedLogSnapshot() }
                AppLogger.uiLogs = snap
                frozenLogSnapshot = snap
            }
        }

        val activeLogSource = if (isLiveFollow) AppLogger.uiLogs else frozenLogSnapshot
        val allLines = remember(activeLogSource) {
            activeLogSource.lines().map { it.trim() }.filter { it.isNotEmpty() }
        }
        val filteredLines = remember(allLines, selectedFilter) {
            when (selectedFilter) {
                1 -> allLines.filter { it.contains("Xray", true) || it.contains("V2FLY", true) || it.contains("AETHER", true) || it.contains("CORE", true) || it.contains("STEP", true) || it.contains("Sing-box", true) || it.contains("CFG", true) }
                2 -> allLines.filter { it.contains("AWG", true) || it.contains("NET", true) || it.contains("TX", true) || it.contains("RX", true) || it.contains("Handshake", true) || it.contains("Transport", true) || it.contains("RTT", true) || it.contains("dns", true) || it.contains("tcp", true) || it.contains("udp", true) }
                3 -> allLines.filter { it.contains("ERR", true) || it.contains("WARN", true) || it.contains("FAIL", true) || it.contains("❌") || it.contains("⚠️") }
                else -> allLines
            }
        }

        LaunchedEffect(filteredLines.size, isLiveFollow) {
            if (isLiveFollow && filteredLines.isNotEmpty()) {
                try {
                    listState.animateScrollToItem(filteredLines.size - 1)
                } catch (_: Throwable) {}
            }
        }

        val infiniteTransition = rememberInfiniteTransition(label = "KeepLogPulse")
        val pulseAlpha by infiniteTransition.animateFloat(
            initialValue = 0.30f,
            targetValue = 1.0f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 600, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "pulseAlpha"
        )
        val dropdownArrowDeg by animateFloatAsState(
            targetValue = if (showConfigDropdown) 180f else 0f,
            animationSpec = tween(180),
            label = "dropdownArrowDeg"
        )

        Dialog(
            onDismissRequest = { AppLogger.showLogDialog = false },
            properties = DialogProperties(usePlatformDefaultWidth = false)
        ) {
            com.example.vpnclient.ui.KpcSculptedBackdrop {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    // 1. Top Telemetry & Interactive Config Selector Header (Sculpted Card)
                    com.example.vpnclient.ui.Settings3DCard(accent = Color(0xFF2DD4BF)) {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(7.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .clickable {
                                        isLiveFollow = !isLiveFollow
                                        KpcToast.makeText(
                                            context,
                                            if (isLiveFollow) if (isFa) "DogLog: زنده ▶" else "DogLog: LIVE ▶" else if (isFa) "DogLog: متوقف ⏸" else "DogLog: PAUSED ⏸",
                                            Toast.LENGTH_SHORT
                                        ).show()
                                    }
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(8.dp)
                                        .clip(CircleShape)
                                        .background(if (isLiveFollow) Color(0xFF2DD4BF).copy(alpha = pulseAlpha) else Color(0xFFF59E0B))
                                )
                                Icon(
                                    imageVector = ImageVector.vectorResource(com.example.vpnclient.R.drawable.ic_dog_log),
                                    contentDescription = "DogLog",
                                    tint = if (isLiveFollow) Color(0xFF2DD4BF) else Color(0xFFF59E0B),
                                    modifier = Modifier.size(16.dp)
                                )
                                Text(
                                    text = "DogLog [${if (isLiveFollow) "LIVE" else "PAUSED"} • ${filteredLines.size}] | ${if (isVpnUp) "CONNECTED ($protoLabel)" else "STANDBY"} | ${CoreBridge.activeEngineLabel}",
                                    color = if (isLiveFollow) Color(0xFFE2E8F0) else Color(0xFFFDE68A),
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    fontFamily = FontFamily.Monospace,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            Surface(
                                color = if (isLiveFollow) Color(0xFF17253B) else Color(0xFF3B2606),
                                shape = RoundedCornerShape(5.dp),
                                border = androidx.compose.foundation.BorderStroke(
                                    0.8.dp,
                                    if (isLiveFollow) Color(0xFF2DD4BF) else Color(0xFFF59E0B)
                                ),
                                modifier = Modifier.clickable {
                                    isLiveFollow = !isLiveFollow
                                    KpcToast.makeText(
                                        context,
                                        if (isLiveFollow) if (isFa) "DogLog: زنده ▶" else "DogLog: LIVE ▶" else if (isFa) "DogLog: متوقف ⏸" else "DogLog: PAUSED ⏸",
                                        Toast.LENGTH_SHORT
                                    ).show()
                                }
                            ) {
                                Text(
                                    text = if (isFa) (if (isLiveFollow) "⏸ توقف" else "▶ زنده") else (if (isLiveFollow) "⏸ Pause" else "▶ Live"),
                                    color = if (isLiveFollow) Color(0xFF2DD4BF) else Color(0xFFFDE68A),
                                    fontSize = 9.5.sp,
                                    fontWeight = FontWeight.ExtraBold,
                                    fontFamily = FontFamily.Monospace,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                                )
                            }
                        }

                        Text(
                            text = "IP: $connIp ($connLoc) | $upSpd  $downSpd  ($totalTraffic)",
                            color = Color(0xFF94A3B8),
                            fontSize = 9.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            fontFamily = FontFamily.Monospace,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )

                        // Interactive Config Selector & Instant Diag Bar
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Surface(
                                color = Color(0xFF010B13),
                                shape = RoundedCornerShape(7.dp),
                                border = androidx.compose.foundation.BorderStroke(
                                    0.8.dp,
                                    if (showConfigDropdown) Color(0xFF2DD4BF) else Color(0xFF243556)
                                ),
                                modifier = Modifier
                                    .weight(1f)
                                    .height(30.dp)
                                    .clickable {
                                        val refreshed = LocalSettings.loadServers(context)
                                        savedServers.clear()
                                        savedServers.addAll(refreshed)
                                        showConfigDropdown = !showConfigDropdown
                                    }
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .padding(horizontal = 9.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    val selFlag = activeSelectedServer?.countryFlag ?: "🌐"
                                    val selName = activeSelectedServer?.name?.ifBlank { activeSelectedServer.address } ?: srvLabel
                                    val selProto = activeSelectedServer?.protocol?.uppercase() ?: protoLabel
                                    Text(
                                        text = "$selFlag $selName ($selProto)",
                                        color = Color(0xFFF1F5F9),
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Bold,
                                        fontFamily = FontFamily.Monospace,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Icon(
                                        imageVector = Icons.Default.KeyboardArrowDown,
                                        contentDescription = "Select Config",
                                        tint = Color(0xFF2DD4BF),
                                        modifier = Modifier
                                            .size(16.dp)
                                            .rotate(dropdownArrowDeg)
                                    )
                                }
                            }

                            Surface(
                                color = Color(0xFF024F4D),
                                shape = RoundedCornerShape(7.dp),
                                border = androidx.compose.foundation.BorderStroke(0.8.dp, Color(0xFF2DD4BF)),
                                modifier = Modifier
                                    .height(30.dp)
                                    .clickable { triggerDiagForServer(activeSelectedServer) }
                            ) {
                                Box(
                                    contentAlignment = Alignment.Center,
                                    modifier = Modifier.padding(horizontal = 10.dp)
                                ) {
                                    Text(
                                        text = if (isFa) "▶ تست انتخاب‌شده" else "▶ Diag Selected",
                                        color = Color(0xFFCCFBF1),
                                        fontSize = 9.5.sp,
                                        fontWeight = FontWeight.ExtraBold,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                            }
                        }

                        // Expandable Config Picker List inside KeepLog Header
                        AnimatedVisibility(
                            visible = showConfigDropdown,
                            enter = expandVertically(tween(180)) + fadeIn(tween(140)),
                            exit = shrinkVertically(tween(150)) + fadeOut(tween(110))
                        ) {
                            Surface(
                                color = Color(0xFF010B13),
                                shape = RoundedCornerShape(8.dp),
                                border = androidx.compose.foundation.BorderStroke(0.8.dp, Color(0xFF2DD4BF)),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(max = 210.dp)
                            ) {
                                if (savedServers.isEmpty()) {
                                    Box(
                                        contentAlignment = Alignment.Center,
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(14.dp)
                                    ) {
                                        Text(
                                            text = if (isFa) "هیچ کانفیگی در لیست وجود ندارد" else "No saved configs found",
                                            color = Color(0xFF64748B),
                                            fontSize = 10.5.sp,
                                            fontFamily = FontFamily.Monospace
                                        )
                                    }
                                } else {
                                    LazyColumn(
                                        modifier = Modifier.fillMaxWidth(),
                                        contentPadding = PaddingValues(6.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp)
                                    ) {
                                        items(savedServers, key = { it.id }) { srv ->
                                            val isSelectedCfg = srv.id == selectedServerId
                                            Row(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .clip(RoundedCornerShape(6.dp))
                                                    .background(if (isSelectedCfg) Color(0xFF0C2D30) else Color(0xFF0D1424))
                                                    .border(
                                                        0.6.dp,
                                                        if (isSelectedCfg) Color(0xFF2DD4BF) else Color(0xFF1E2D4A),
                                                        RoundedCornerShape(6.dp)
                                                    )
                                                    .clickable {
                                                        selectedServerId = srv.id
                                                        LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, srv.id)
                                                        AppLogger.saveLastConfig(context, srv.rawConfig)
                                                        showConfigDropdown = false
                                                        AppLogger.log("INFO: Selected config '${srv.name}' (${srv.protocol.uppercase()}) for diagnostics.")
                                                        KpcToast.makeText(context, if (isFa) "انتخاب شد: ${srv.name} ✓" else "Selected: ${srv.name} ✓", Toast.LENGTH_SHORT).show()
                                                    }
                                                    .padding(horizontal = 8.dp, vertical = 6.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.SpaceBetween
                                            ) {
                                                Row(
                                                    verticalAlignment = Alignment.CenterVertically,
                                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                                    modifier = Modifier.weight(1f)
                                                ) {
                                                    Text(text = srv.countryFlag, fontSize = 12.sp)
                                                    Column(modifier = Modifier.weight(1f)) {
                                                        Text(
                                                            text = srv.name.ifBlank { srv.address },
                                                            color = if (isSelectedCfg) Color.White else Color(0xFFE2E8F0),
                                                            fontSize = 10.5.sp,
                                                            fontWeight = FontWeight.Bold,
                                                            maxLines = 1,
                                                            overflow = TextOverflow.Ellipsis
                                                        )
                                                        Text(
                                                            text = if (srv.isVipLocked) "${srv.protocol.uppercase()} • 🔒 Protected" else "${srv.protocol.uppercase()} • ${srv.address}:${srv.port}",
                                                            color = Color(0xFF94A3B8),
                                                            fontSize = 8.5.sp,
                                                            fontFamily = FontFamily.Monospace,
                                                            maxLines = 1,
                                                            overflow = TextOverflow.Ellipsis
                                                        )
                                                    }
                                                }
                                                Surface(
                                                    color = Color(0xFF024F4D),
                                                    shape = RoundedCornerShape(5.dp),
                                                    border = androidx.compose.foundation.BorderStroke(0.6.dp, Color(0xFF2DD4BF)),
                                                    modifier = Modifier.clickable {
                                                        triggerDiagForServer(srv)
                                                    }
                                                ) {
                                                    Text(
                                                        text = if (isFa) "▶ تست" else "▶ Diag",
                                                        color = Color.White,
                                                        fontSize = 9.sp,
                                                        fontWeight = FontWeight.ExtraBold,
                                                        fontFamily = FontFamily.Monospace,
                                                        modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp)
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

                    // 2. Single Uniform Toolbar Row: ALL | CORE | NET | WARN/ERR | Diag | Copy | Clear
                    @Composable
                    fun UniformBarChip(
                        label: String,
                        bgColor: Color,
                        borderColor: Color,
                        textColor: Color,
                        modifier: Modifier = Modifier,
                        onClick: () -> Unit
                    ) {
                        Surface(
                            color = bgColor,
                            shape = RoundedCornerShape(5.dp),
                            border = androidx.compose.foundation.BorderStroke(0.7.dp, borderColor),
                            modifier = modifier
                                .height(26.dp)
                                .clickable { onClick() }
                        ) {
                            Box(
                                contentAlignment = Alignment.Center,
                                modifier = Modifier.fillMaxSize().padding(horizontal = 2.dp)
                            ) {
                                Text(
                                    text = label,
                                    color = textColor,
                                    fontSize = 9.sp,
                                    fontWeight = FontWeight.Bold,
                                    fontFamily = FontFamily.Monospace,
                                    maxLines = 1
                                )
                            }
                        }
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(Color(0xFF03101B))
                            .border(0.6.dp, Color(0xFF1E2D4A))
                            .padding(horizontal = 8.dp, vertical = 6.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        listOf(
                            0 to (if (isFa) "همه" else "ALL"),
                            1 to (if (isFa) "هسته" else "CORE"),
                            2 to (if (isFa) "شبکه" else "NET"),
                            3 to (if (isFa) "خطاها" else "WARN/ERR")
                        ).forEach { (idx, label) ->
                            val active = selectedFilter == idx
                            UniformBarChip(
                                label = label,
                                bgColor = if (active) Color(0xFF024F4D) else Color(0xFF11192E),
                                borderColor = if (active) Color(0xFF2DD4BF) else Color(0xFF1E2D4A),
                                textColor = if (active) Color.White else Color(0xFF94A3B8),
                                modifier = Modifier.weight(if (idx == 3) 1.35f else 0.9f)
                            ) {
                                selectedFilter = idx
                            }
                        }

                        UniformBarChip(
                            label = if (isFa) "تست" else "Diag",
                            bgColor = Color(0xFF024F4D),
                            borderColor = Color(0xFF2DD4BF),
                            textColor = Color(0xFFCCFBF1),
                            modifier = Modifier.weight(0.95f)
                        ) {
                            triggerDiagForServer(activeSelectedServer)
                        }

                        UniformBarChip(
                            label = if (isFa) (if (selectedLogLines.isEmpty()) "کپی" else "کپی(${selectedLogLines.size})") else (if (selectedLogLines.isEmpty()) "Copy" else "Copy(${selectedLogLines.size})"),
                            bgColor = if (selectedLogLines.isEmpty()) Color(0xFF11192E) else Color(0xFF024F4D),
                            borderColor = Color(0xFF2DD4BF).copy(alpha = if (selectedLogLines.isEmpty()) 0.55f else 1f),
                            textColor = if (selectedLogLines.isEmpty()) Color(0xFF2DD4BF) else Color.White,
                            modifier = Modifier.weight(0.95f)
                        ) {
                            if (selectedLogLines.isNotEmpty()) {
                                val orderedSelected = filteredLines.filter { selectedLogLines.contains(it) }
                                    .ifEmpty { selectedLogLines.toList() }
                                clipboard.setText(AnnotatedString(orderedSelected.joinToString("\n")))
                                KpcToast.makeText(context, if (isFa) "${orderedSelected.size} خط انتخاب‌شده کپی شد ✓" else "Copied ${orderedSelected.size} selected line(s) ✓", Toast.LENGTH_SHORT).show()
                                selectedLogLines.clear()
                                lastTappedLineIdx = -1
                            } else {
                                clipboard.setText(AnnotatedString(filteredLines.joinToString("\n")))
                                KpcToast.makeText(context, if (isFa) "کل گزارش DogLog کپی شد ✓" else "All DogLog copied ✓", Toast.LENGTH_SHORT).show()
                            }
                        }

                        UniformBarChip(
                            label = if (isFa) "پاک" else "Clear",
                            bgColor = Color(0xFF231217),
                            borderColor = Color(0xFFCE2029).copy(alpha = 0.7f),
                            textColor = Color(0xFFFCA5A5),
                            modifier = Modifier.weight(0.95f)
                        ) {
                            AppLogger.clear()
                            frozenLogSnapshot = ""
                            selectedLogLines.clear()
                            lastTappedLineIdx = -1
                        }
                    }

                    // 3. Full-Screen Code-Style Live Log Stream
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth()
                            .background(Color(0xFF010B13))
                            .padding(horizontal = 6.dp, vertical = 4.dp)
                    ) {
                        if (filteredLines.isEmpty()) {
                            Box(
                                modifier = Modifier.fillMaxSize(),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    text = if (isFa) "// کنسول تمام‌صفحه DogLog\n// یک کانفیگ را از بالا انتخاب کرده و «▶ تست انتخاب‌شده» را بزنید." else "// DogLog Full-Screen Diagnostic Console\n// Select a config at the top and tap '▶ Diag Selected' to stream detailed packets & core events.",
                                    color = Color(0xFF475569),
                                    fontSize = 11.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                    textAlign = TextAlign.Center,
                                    lineHeight = 17.sp
                                )
                            }
                        } else {
                            androidx.compose.foundation.text.selection.SelectionContainer {
                                LazyColumn(
                                    state = listState,
                                    modifier = Modifier.fillMaxSize(),
                                    contentPadding = PaddingValues(vertical = 4.dp),
                                    verticalArrangement = Arrangement.spacedBy(2.dp)
                                ) {
                                    itemsIndexed(filteredLines) { idx, rawLine ->
                                        val isLineSelected = selectedLogLines.contains(rawLine)
                                        val timePart = if (rawLine.startsWith("[") && rawLine.contains("]")) {
                                            rawLine.substringBefore("]") + "]"
                                        } else ""
                                        val bodyPart = if (timePart.isNotEmpty()) {
                                            rawLine.substringAfter("]").trim()
                                        } else rawLine
                                        val (tagLabel, tagColor, msgColor) = when {
                                            bodyPart.contains("ERROR", true) || bodyPart.contains("FATAL", true) || bodyPart.contains("Exception", true) || bodyPart.contains("❌") || bodyPart.contains("[Error]", true) ->
                                                Triple("ERR ", Color(0xFFF87171), Color(0xFFFCA5A5))
                                            bodyPart.contains("WARN", true) || bodyPart.contains("⚠️") || bodyPart.contains("[Warning]", true) ->
                                                Triple("WARN", Color(0xFFFBBF24), Color(0xFFFDE68A))
                                            bodyPart.contains("SUCCESS", true) || bodyPart.contains("Response OK", true) || bodyPart.contains("🎉") || bodyPart.contains("Connected", true) ->
                                                Triple(" OK ", Color(0xFF4ADE80), Color(0xFF86EFAC))
                                            bodyPart.contains("AWG", true) || bodyPart.contains("NET", true) || bodyPart.contains("TX:", true) || bodyPart.contains("RX:", true) || bodyPart.contains("Transport", true) || bodyPart.contains("Initiation", true) || bodyPart.contains("dns", true) ->
                                                Triple("NET ", Color(0xFF2DD4BF), Color(0xFF99F6E4))
                                            bodyPart.contains("Xray", true) || bodyPart.contains("V2FLY", true) || bodyPart.contains("AETHER", true) || bodyPart.contains("CORE", true) || bodyPart.contains("CFG", true) || bodyPart.contains("STEP", true) || bodyPart.contains("[Info]", true) ->
                                                Triple("CORE", Color(0xFF38BDF8), Color(0xFFBAE6FD))
                                            else ->
                                                Triple("INFO", Color(0xFF64748B), Color(0xFFCBD5E1))
                                        }
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .clip(RoundedCornerShape(4.dp))
                                                .background(
                                                    when {
                                                        isLineSelected -> Color(0xFF06373A)
                                                        idx % 2 == 0 -> Color(0xFF010B13)
                                                        else -> Color(0xFF041320)
                                                    }
                                                )
                                                .then(
                                                    if (isLineSelected) {
                                                        Modifier.border(0.7.dp, Color(0xFF2DD4BF), RoundedCornerShape(4.dp))
                                                    } else {
                                                        Modifier
                                                    }
                                                )
                                                .clickable {
                                                    if (isLiveFollow) {
                                                        frozenLogSnapshot = AppLogger.uiLogs
                                                        isLiveFollow = false
                                                    }
                                                    if (isLineSelected) {
                                                        selectedLogLines.remove(rawLine)
                                                    } else {
                                                        selectedLogLines.add(rawLine)
                                                        lastTappedLineIdx = idx
                                                    }
                                                    if (selectedLogLines.isNotEmpty()) {
                                                        val ordered = filteredLines.filter { selectedLogLines.contains(it) }
                                                        clipboard.setText(AnnotatedString(ordered.joinToString("\n")))
                                                    }
                                                }
                                                .padding(horizontal = 6.dp, vertical = 3.dp),
                                            verticalAlignment = Alignment.Top
                                        ) {
                                            Text(
                                                text = String.format(Locale.US, "%04d", idx + 1),
                                                color = if (isLineSelected) Color(0xFF2DD4BF) else Color(0xFF334155),
                                                fontSize = 9.5.sp,
                                                fontWeight = if (isLineSelected) FontWeight.ExtraBold else FontWeight.Normal,
                                                fontFamily = FontFamily.Monospace,
                                                modifier = Modifier
                                                    .width(30.dp)
                                                    .clickable {
                                                        if (isLiveFollow) {
                                                            frozenLogSnapshot = AppLogger.uiLogs
                                                            isLiveFollow = false
                                                        }
                                                        if (lastTappedLineIdx in filteredLines.indices && lastTappedLineIdx != idx) {
                                                            val startR = minOf(lastTappedLineIdx, idx)
                                                            val endR = maxOf(lastTappedLineIdx, idx)
                                                            for (r in startR..endR) {
                                                                val lineItem = filteredLines[r]
                                                                if (!selectedLogLines.contains(lineItem)) {
                                                                    selectedLogLines.add(lineItem)
                                                                }
                                                            }
                                                            val ordered = filteredLines.filter { selectedLogLines.contains(it) }
                                                            clipboard.setText(AnnotatedString(ordered.joinToString("\n")))
                                                            KpcToast.makeText(context, "Selected & copied lines ${startR + 1}..${endR + 1} ✓", Toast.LENGTH_SHORT).show()
                                                        } else {
                                                            lastTappedLineIdx = idx
                                                            if (!selectedLogLines.contains(rawLine)) {
                                                                selectedLogLines.add(rawLine)
                                                            }
                                                            clipboard.setText(AnnotatedString(rawLine))
                                                            KpcToast.makeText(context, "Line #${idx + 1} copied ✓", Toast.LENGTH_SHORT).show()
                                                        }
                                                    }
                                            )
                                            Text(
                                                text = tagLabel,
                                                color = tagColor,
                                                fontSize = 8.5.sp,
                                                fontWeight = FontWeight.ExtraBold,
                                                fontFamily = FontFamily.Monospace,
                                                modifier = Modifier
                                                    .padding(end = 6.dp)
                                                    .clip(RoundedCornerShape(3.dp))
                                                    .background(tagColor.copy(alpha = 0.15f))
                                                    .padding(horizontal = 4.dp, vertical = 0.5.dp)
                                            )
                                            val styledText = buildAnnotatedString {
                                                if (timePart.isNotEmpty()) {
                                                    withStyle(SpanStyle(color = Color(0xFF64748B), fontWeight = FontWeight.Medium)) {
                                                        append("$timePart ")
                                                    }
                                                }
                                                withStyle(SpanStyle(color = msgColor)) {
                                                    append(bodyPart)
                                                }
                                            }
                                            Text(
                                                text = styledText,
                                                fontSize = 10.5.sp,
                                                fontFamily = FontFamily.Monospace,
                                                lineHeight = 14.5.sp,
                                                modifier = Modifier.weight(1f)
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
    }
}