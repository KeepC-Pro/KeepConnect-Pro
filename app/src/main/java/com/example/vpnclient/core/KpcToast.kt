package com.example.vpnclient.core

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.service.TunnelVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL

data class KpcToastData(
    val message: String,
    val duration: Int = Toast.LENGTH_SHORT,
    val id: Long = System.nanoTime()
)

class KpcToast private constructor(
    private val message: String,
    private val duration: Int
) {
    fun show() {
        if (message.isBlank()) return
        _activeToast.value = KpcToastData(message = message.trim(), duration = duration)
    }

    companion object {
        @JvmStatic
        var isAppVisible: Boolean by mutableStateOf(true)
        @JvmStatic
        var isFa: Boolean by mutableStateOf(false)
        var isSettingsOpen: Boolean by mutableStateOf(false)

        private val _activeToast = MutableStateFlow<KpcToastData?>(null)
        val activeToast: StateFlow<KpcToastData?> = _activeToast.asStateFlow()

        @JvmStatic
        fun makeText(context: Context?, text: CharSequence?, duration: Int): KpcToast {
            return KpcToast(text?.toString() ?: "", duration)
        }

        @JvmStatic
        fun makeText(context: Context?, resId: Int, duration: Int): KpcToast {
            val resolved = try {
                context?.getString(resId) ?: ""
            } catch (_: Throwable) {
                ""
            }
            return KpcToast(resolved, duration)
        }

        fun dismiss() {
            _activeToast.value = null
        }
    }
}

private fun formatCompactIpv6(raw: String): String {
    val clean = raw.trim()
    if (clean.isEmpty() || !clean.contains(":")) return clean
    val parts = clean.split(":").filter { it.isNotBlank() }
    if (parts.size <= 4 && clean.length <= 22) return clean
    return if (parts.size >= 3) {
        "${parts[0]}:${parts[1]}::${parts.last()}"
    } else {
        clean.take(22)
    }
}

private fun getActiveNetworkSignature(context: Context): String {
    return try {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager ?: return "none"
        val net = cm.activeNetwork ?: return "offline"
        val lp = cm.getLinkProperties(net)
        val iface = lp?.interfaceName ?: ""
        val addrs = lp?.linkAddresses?.joinToString(",") { it.address.hostAddress ?: "" } ?: ""
        "${net.networkHandle}:$iface:$addrs"
    } catch (_: Throwable) {
        "unknown"
    }
}

private fun fetchUrlText(
    context: Context,
    urlStr: String,
    useSocksProxy: Boolean,
    timeoutMs: Int = 2200
): String? {
    var conn: HttpURLConnection? = null
    return try {
        val url = URL(urlStr)
        conn = if (useSocksProxy) {
            val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", CoreBridge.getActiveSocks5Port()))
            url.openConnection(proxy) as HttpURLConnection
        } else {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
            val activeNet = cm?.activeNetwork
            (if (activeNet != null) activeNet.openConnection(url) else url.openConnection()) as HttpURLConnection
        }
        conn.useCaches = false
        conn.connectTimeout = timeoutMs
        conn.readTimeout = timeoutMs
        conn.setRequestProperty("User-Agent", "KeepConnect/3.0")
        conn.setRequestProperty("Cache-Control", "no-cache, no-store, must-revalidate")
        conn.setRequestProperty("Pragma", "no-cache")
        conn.setRequestProperty("Connection", "close")
        if (conn.responseCode in 200..299) {
            val txt = conn.inputStream.bufferedReader().use { it.readText() }.trim()
            txt.ifEmpty { null }
        } else null
    } catch (_: Throwable) {
        null
    } finally {
        try { conn?.disconnect() } catch (_: Throwable) {}
    }
}

private fun getActiveCellularCarrierFallback(context: Context): String {
    return try {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
        val net = cm?.activeNetwork
        val caps = if (net != null) cm.getNetworkCapabilities(net) else null
        if (caps?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) == true) {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? android.telephony.TelephonyManager
            tm?.networkOperatorName?.trim().orEmpty()
        } else ""
    } catch (_: Throwable) {
        ""
    }
}

private fun normalizeOperatorName(context: Context, rawIsp: String, rawOrg: String = "", rawAs: String = ""): String {
    val combined = listOf(rawIsp, rawOrg, rawAs, getActiveCellularCarrierFallback(context))
        .filter { it.isNotBlank() }
        .joinToString(" ")
    val low = combined.lowercase()
    return when {
        low.contains("irmci") || low.contains("ir-mci") || low.contains("mobile communication company of iran") || Regex("\\bmci\\b").containsMatchIn(low) || low.contains("hamrah") -> "IR-Mci"
        low.contains("irancell") || low.contains("mtn") -> "MTN-Irancell"
        low.contains("rightel") -> "Rightel"
        low.contains("shatel") -> "Shatel"
        low.contains("samantel") || low.contains("saman tel") || low.contains("kish cell") -> "Samantel"
        low.contains("asiatech") -> "Asiatech"
        low.contains("parsonline") || low.contains("pars online") -> "ParsOnline"
        low.contains("hiweb") || low.contains("dade gostar") -> "HiWEB"
        low.contains("mobinnet") || low.contains("mobin net") -> "MobinNet"
        low.contains("telecommunication company of iran") || low.contains("mokhaberat") || Regex("\\btci\\b").containsMatchIn(low) -> "Mokhaberat"
        low.contains("zitel") -> "Zitel"
        low.contains("respina") -> "Respina"
        low.contains("afranet") -> "Afranet"
        low.contains("pishgaman") -> "Pishgaman"
        low.contains("sabanet") -> "Sabanet"
        low.contains("fanava") -> "Fanava"
        low.contains("aptel") -> "Aptel"
        low.contains("lotustel") -> "LotusTel"
        else -> {
            val base = rawIsp.ifBlank { rawOrg.ifBlank { rawAs } }
                .replace(Regex("^AS\\d+\\s+", RegexOption.IGNORE_CASE), "")
                .replace(Regex(",?\\s*\\b(Co\\.?|Ltd\\.?|Inc\\.?|LLC|PJS|GmbH|PJSC|Corp\\.?|Communications?|Telecom(munications?)?)\\b", RegexOption.IGNORE_CASE), "")
                .trim(' ', ',', '-', '.')
            base.take(22)
        }
    }
}

private fun measureRealNetworkPingMs(context: Context, timeoutMs: Int = 2800): Long {
    val vpnActive = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
    if (vpnActive) {
        // STARTED: Measure real end-to-end HTTP 204 round-trip through the active tunnel (never 2..6ms loopback)
        if (AetherBridge.isAetherActive) {
            val aetherRealRtt = AetherBridge.measureRealSocks5HttpPing(10819, timeoutMs)
            if (aetherRealRtt > 0L) return aetherRealRtt
        }
        if (V2FlyBridge.isV2FlyActive) {
            val v2flyRealRtt = AetherBridge.measureRealSocks5HttpPing(V2FlyBridge.activeSocksPort, timeoutMs)
            if (v2flyRealRtt > 0L) return v2flyRealRtt
        }
    val localSocksPort = CoreBridge.getActiveSocks5Port()
    val effectiveTimeout = if (DnsTunnelLocalProxy.isActive()) maxOf(timeoutMs, 6000) else maxOf(timeoutMs, 3800)
    val socksRealRtt = AetherBridge.measureRealSocks5HttpPing(localSocksPort, effectiveTimeout)
    if (socksRealRtt > 0L) return socksRealRtt

        val activeUri = CoreBridge.currentRawUri
        if (activeUri.isNotBlank() && !AetherBridge.isAetherActive) {
            val delayRtt = CoreBridge.measurePing(activeUri, "https://www.gstatic.com/generate_204", timeoutMs)
            if (delayRtt > 0L) return delayRtt
        }
        return -1L
    }

    // STOPED: Measure real Local network ping bound directly to the active physical network
    val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
    val activeNet = cm?.activeNetwork ?: return -1L

    val targets = listOf(
        "1.1.1.1" to 443,
        "8.8.8.8" to 443,
        "9.9.9.9" to 443,
        "1.0.0.1" to 80
    )
    for ((host, port) in targets) {
        var sock: Socket? = null
        try {
            sock = Socket()
            sock.tcpNoDelay = true
            sock.reuseAddress = false
            try { activeNet.bindSocket(sock) } catch (_: Throwable) {}
            val targetAddr = InetSocketAddress(java.net.InetAddress.getByName(host), port)
            val startNs = System.nanoTime()
            sock.connect(targetAddr, timeoutMs)
            return ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
        } catch (_: Throwable) {
        } finally {
            try { sock?.close() } catch (_: Throwable) {}
        }
    }
    return -1L
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun KpcAttachedNotificationCard(
    modifier: Modifier = Modifier,
    isStandalone: Boolean = false
) {
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()

    val currentToast by KpcToast.activeToast.collectAsState()
    val toastProgress = remember { Animatable(0f) }

    var isConnected by remember { mutableStateOf(false) }
    var isVipConnected by remember { mutableStateOf(false) }
    var serviceIp by remember { mutableStateOf("") }
    var serviceLoc by remember { mutableStateOf("") }
    var networkSig by remember { mutableStateOf("") }
    var manualRefreshTick by remember { mutableStateOf(0) }
    var liveSendSpeed by remember { mutableStateOf("↑ 0 B/s") }
    var liveRecvSpeed by remember { mutableStateOf("↓ 0 B/s") }

    var ipv4Text by remember { mutableStateOf("---") }
    var ipv6Text by remember { mutableStateOf("---") }
    var cityText by remember { mutableStateOf("") }
    var realPingText by remember { mutableStateOf(if (KpcToast.isFa) "تست پینگ" else "Tap: Ping") }
    var isPingingNow by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        var tick = 0
        while (true) {
            if (!KpcToast.isAppVisible) {
                androidx.compose.runtime.snapshotFlow { KpcToast.isAppVisible }.first { it }
            }
            val ksLocked = TunnelVpnService.isKillSwitchEngaged
            val nextConn = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive || ksLocked
            if (nextConn != isConnected) isConnected = nextConn
            val nextVip = (TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive) && TunnelVpnService.isActiveServerVipLocked
            if (nextVip != isVipConnected) isVipConnected = nextVip
            if (ksLocked) {
                val ksMsg = if (KpcToast.isFa) "🛡 قفل کیل سوییچ (مسدود)" else "🛡 KILL SWITCH (Blocked)"
                if (cityText != ksMsg) cityText = ksMsg
            }
            val nextIp = TunnelVpnService.connectedIpAddress.trim()
            if (nextIp != serviceIp) serviceIp = nextIp
            val nextLoc = TunnelVpnService.connectedLocation.trim()
            if (nextLoc != serviceLoc) serviceLoc = nextLoc
            if (tick % 3 == 0) {
                val currentSig = getActiveNetworkSignature(context)
                if (currentSig != networkSig) networkSig = currentSig
            }
            val nextUp = if (nextConn) TunnelVpnService.proxyUpSpeedText.ifBlank { "↑ 0 B/s" } else "↑ 0 B/s"
            val nextDown = if (nextConn) TunnelVpnService.proxyDownSpeedText.ifBlank { "↓ 0 B/s" } else "↓ 0 B/s"
            if (nextUp != liveSendSpeed) liveSendSpeed = nextUp
            if (nextDown != liveRecvSpeed) liveRecvSpeed = nextDown
            tick++
            delay(if (nextConn) 1000L else 2000L)
        }
    }

    // Do NOT auto-ping; only reset label when connection state, network, or language changes
    LaunchedEffect(isConnected, networkSig, KpcToast.isFa) {
        if (!isPingingNow) {
            realPingText = if (KpcToast.isFa) "تست پینگ" else "Tap: Ping"
        }
    }

    LaunchedEffect(isConnected, serviceIp, serviceLoc, networkSig, manualRefreshTick) {
        if (!isConnected) {
            val sig = networkSig.ifBlank { getActiveNetworkSignature(context) }
            if (sig == "offline") {
                ipv4Text = "---"
                ipv6Text = "N/A"
                cityText = if (KpcToast.isFa) "آفلاین" else "Offline"
                return@LaunchedEffect
            }
            val (resV4, resV6, resCity) = withContext(Dispatchers.IO) {
                var countryCodeStr = ""
                var cityNameStr = ""
                var ispStr = ""
                var orgStr = ""
                val asStr = ""
                var outV4 = ""
                var outV6 = ""
                var foundV4 = false

                if (countryCodeStr.isBlank() || cityNameStr.isBlank() || (ispStr.isBlank() && orgStr.isBlank())) {
                    val ipWhoJson = kotlinx.coroutines.withTimeoutOrNull(2500L) {
                        fetchUrlText(context, "https://ipwho.is/?fields=success,country_code,city,connection,ip", useSocksProxy = false, timeoutMs = 2000)
                    }
                    if (!ipWhoJson.isNullOrBlank()) {
                        try {
                            val obj = JSONObject(ipWhoJson)
                            val qIp = obj.optString("ip").trim()
                            if (!foundV4 && qIp.contains(".")) { outV4 = qIp; foundV4 = true }
                            else if (qIp.contains(":")) outV6 = formatCompactIpv6(qIp)
                            if (countryCodeStr.isBlank()) countryCodeStr = obj.optString("country_code").trim().uppercase()
                            if (cityNameStr.isBlank()) cityNameStr = obj.optString("city").trim()
                            val connObj = obj.optJSONObject("connection")
                            if (ispStr.isBlank()) ispStr = connObj?.optString("isp", "")?.trim().orEmpty()
                            if (orgStr.isBlank()) orgStr = connObj?.optString("org", "")?.trim().orEmpty()
                        } catch (_: Throwable) {}
                    }
                }

                if (countryCodeStr.isBlank() || cityNameStr.isBlank() || (ispStr.isBlank() && orgStr.isBlank())) {
                    val ipInfoJson = kotlinx.coroutines.withTimeoutOrNull(2200L) {
                        fetchUrlText(context, "https://ipinfo.io/json", useSocksProxy = false, timeoutMs = 1800)
                    }
                    if (!ipInfoJson.isNullOrBlank()) {
                        try {
                            val obj = JSONObject(ipInfoJson)
                            val qIp = obj.optString("ip").trim()
                            if (!foundV4 && qIp.contains(".")) { outV4 = qIp; foundV4 = true }
                            if (countryCodeStr.isBlank()) countryCodeStr = obj.optString("country").trim().uppercase()
                            if (cityNameStr.isBlank()) cityNameStr = obj.optString("city").trim()
                            if (orgStr.isBlank()) orgStr = obj.optString("org").trim()
                        } catch (_: Throwable) {}
                    }
                }

                val operatorName = normalizeOperatorName(context, ispStr, orgStr, asStr)
                val outCity = listOf(countryCodeStr, cityNameStr, operatorName)
                    .filter { it.isNotBlank() }
                    .joinToString(",")
                if (!foundV4) {
                    val v4 = kotlinx.coroutines.withTimeoutOrNull(2200L) {
                        fetchUrlText(context, "https://api4.ipify.org", useSocksProxy = false, timeoutMs = 1800)
                            ?: fetchUrlText(context, "https://v4.ident.me", useSocksProxy = false, timeoutMs = 1800)
                    }
                    if (!v4.isNullOrBlank() && v4.contains(".")) {
                        outV4 = v4.trim()
                    }
                }

                val v6 = kotlinx.coroutines.withTimeoutOrNull(2000L) {
                    fetchUrlText(context, "https://api6.ipify.org", useSocksProxy = false, timeoutMs = 1600)
                        ?: fetchUrlText(context, "https://v6.ident.me", useSocksProxy = false, timeoutMs = 1600)
                }
                val finalV6 = if (!v6.isNullOrBlank() && v6.contains(":")) formatCompactIpv6(v6) else outV6.ifBlank { "N/A" }
                Triple(outV4, finalV6, outCity)
            }
            if (resV4.isNotBlank()) ipv4Text = resV4
            ipv6Text = resV6
            cityText = resCity
            return@LaunchedEffect
        }

        cityText = if (serviceLoc.equals("CONNECTED", true) || serviceLoc.equals("Started", true) || serviceLoc.equals("Locating...", true)) "" else serviceLoc
        if (serviceIp.isNotBlank()) {
            if (serviceIp.contains(":")) ipv6Text = formatCompactIpv6(serviceIp)
            else if (serviceIp.contains(".")) ipv4Text = serviceIp
        }

        val initialV4 = ipv4Text
        val (tunV4, tunV6, tunCity) = withContext(Dispatchers.IO) {
            delay(250)
            var outV4 = initialV4
            var outV6 = ""
            var outCity = ""
            val exitGeo = kotlinx.coroutines.withTimeoutOrNull(5000L) {
                Socks5GeoProbe.detectExitIpv4AndLocation(CoreBridge.getActiveSocks5Port())
            }
            if (exitGeo != null) {
                val (exitIp, exitLoc) = exitGeo
                if (exitIp.contains(".")) outV4 = exitIp
                else if (exitIp.contains(":")) outV6 = formatCompactIpv6(exitIp)
                if (exitLoc.isNotBlank()) outCity = exitLoc
            }

            val exitV6 = kotlinx.coroutines.withTimeoutOrNull(2500L) {
                if (ConfigGenerator.enableIpv6 && TunnelVpnService.isTunnelIpv6Capable) Socks5GeoProbe.detectExitIpv6(CoreBridge.getActiveSocks5Port(), outV4, true) else ""
            } ?: ""
            Triple(outV4, exitV6.ifBlank { outV6.ifBlank { "N/A" } }, outCity)
        }
        if (tunV4.isNotBlank()) ipv4Text = tunV4
        ipv6Text = tunV6
        if (tunCity.isNotBlank()) cityText = tunCity
    }
    LaunchedEffect(currentToast?.id) {
        val toast = currentToast ?: return@LaunchedEffect
        val waitMs = if (toast.duration == Toast.LENGTH_LONG) 2800L else 1800L
        delay(waitMs)
        if (KpcToast.activeToast.value?.id == toast.id) {
            KpcToast.dismiss()
        }
    }

  val isLight = com.example.vpnclient.ui.AppTheme.isLight
  val isKeepT = com.example.vpnclient.ui.AppTheme.isKeepTheme
  val themePrimary = when {
    isKeepT -> if (isConnected) Color(0xFF34D399) else Color(0xFFFBBF24)
    isLight -> if (isConnected) Color(0xFF059669) else Color(0xFF025352)
    else -> if (isConnected) Color(0xFFFACC15) else Color(0xFF4ADE80)
  }
  val themeSecondary = when {
    isKeepT -> Color(0xFFA855F7)
    isLight -> Color(0xFF696969)
    else -> Color(0xFF3B82F6)
  }
  val cardShape = if (isStandalone) {
    RoundedCornerShape(if (isKeepT) 15.dp else 12.dp)
  } else {
    RoundedCornerShape(
      topStart = if (isKeepT) 15.dp else 12.dp,
      bottomStart = if (isKeepT) 15.dp else 12.dp,
      topEnd = 0.dp,
      bottomEnd = 0.dp
    )
  }
  CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
    Box(
      modifier = modifier
        .height(68.dp)
        .clip(cardShape)
        .background(
          Brush.verticalGradient(
            colors = when {
              isKeepT -> listOf(
                Color(0xFF1C133E),
                Color(0xFF120B2A),
                Color(0xFF080517)
              )
              isLight -> listOf(
                Color(0xFFFFFFFF),
                Color(0xFFF5F5F5),
                Color(0xFFECEFED)
              )
              else -> listOf(
                Color(0xFF091F31),
                Color(0xFF051523),
                Color(0xFF020C15)
              )
            }
          )
        )
        .then(
          if (isStandalone) {
            Modifier.border(
              width = 1.2.dp,
              brush = Brush.horizontalGradient(
                colors = if (isLight) listOf(
                  Color(0xFFB2BEB5),
                  themePrimary.copy(alpha = 0.65f),
                  Color(0xFFB2BEB5)
                ) else listOf(
                  themePrimary.copy(alpha = 0.75f),
                  Color(0x33FFFFFF),
                  themeSecondary.copy(alpha = 0.55f)
                )
              ),
              shape = cardShape
            )
          } else {
            Modifier
          }
        )
        .combinedClickable(
          onClick = {
            if (!isPingingNow) {
              isPingingNow = true
              realPingText = "..."
              if (ipv4Text == "---" || cityText.isBlank()) manualRefreshTick++
              scope.launch {
                try {
                  val ms = withContext(Dispatchers.IO) {
                    val isDnsTun = DnsTunnelLocalProxy.isActive()
                    kotlinx.coroutines.withTimeoutOrNull(if (isDnsTun) 7000L else 5000L) {
                      measureRealNetworkPingMs(context, if (isDnsTun) 6000 else 4200)
                    } ?: -1L
                  }
                  realPingText = if (ms > 0L) "${ms}ms" else if (KpcToast.isFa) "تایم‌اوت" else "Timeout"
                } finally {
                  isPingingNow = false
                }
              }
            }
          },
          onLongClick = {
            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
            val statusLabel = if (KpcToast.isFa) (if (isConnected) "متصل" else "متوقف") else (if (isConnected) "Started" else "Stoped")
            val fullCopyText = buildString {
              appendLine("KeepConnect Status: $statusLabel")
              appendLine("Location: $cityText")
              if (!isVipConnected) {
                appendLine("IPv4: $ipv4Text")
                appendLine("IPv6: $ipv6Text")
              }
              appendLine("Send: $liveSendSpeed")
              appendLine("Receive: $liveRecvSpeed")
              append("Ping: $realPingText")
            }
            try {
              val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
              cm.setPrimaryClip(ClipData.newPlainText("KeepConnect Telemetry", fullCopyText))
              KpcToast.makeText(context, if (KpcToast.isFa) "همه اطلاعات کپی شد ✓" else "All info copied ✓", Toast.LENGTH_SHORT).show()
            } catch (_: Throwable) {}
          }
        )
    ) {
      Canvas(modifier = Modifier.matchParentSize()) {
        val w = size.width
        drawLine(
          brush = Brush.horizontalGradient(
            colors = if (isLight) listOf(
              Color.Transparent,
              Color(0xFFFFFFFF),
              Color(0xFFB2BEB5).copy(alpha = 0.45f)
            ) else listOf(
              Color.Transparent,
              themePrimary.copy(alpha = 0.55f),
              Color(0x40FFFFFF),
              themeSecondary.copy(alpha = 0.40f)
            )
          ),
          start = Offset(10.dp.toPx(), 1.dp.toPx()),
          end = Offset(w, 1.dp.toPx()),
          strokeWidth = 1.dp.toPx(),
          cap = StrokeCap.Round
        )
      }
      Row(
        modifier = Modifier
          .fillMaxSize()
          .padding(start = 8.dp, end = 8.dp, top = 5.dp, bottom = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
      ) {
        Box(
          contentAlignment = Alignment.Center,
          modifier = Modifier.size(42.dp)
        ) {
          Banana3DMascotIcon(
            isConnected = isConnected,
            modifier = Modifier.size(40.dp)
          )
        }
        Column(
          modifier = Modifier.weight(1f),
          verticalArrangement = Arrangement.SpaceBetween
        ) {
          Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
          ) {
            Row(
              modifier = Modifier.weight(1f),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(5.dp)
            ) {
              val cleanLoc = cityText.takeUnless {
                it.equals("CONNECTED", true) || it.equals("Started", true) || it.equals("Stoped", true)
              } ?: ""
              if (cleanLoc.isNotBlank()) {
                Box(
                  modifier = Modifier
                    .size(5.5.dp)
                    .clip(CircleShape)
                    .background(themePrimary)
                )
                Text(
                  text = cleanLoc,
                  color = if (isLight) (if (isConnected) Color(0xFF047857) else Color(0xFF025352)) else (if (isConnected) Color(0xFF86EFAC) else Color(0xFFCCFBF1)),
                  fontSize = 9.5.sp,
                  fontWeight = FontWeight.ExtraBold,
                  maxLines = 1,
                  overflow = TextOverflow.Ellipsis
                )
              }
              if (currentToast != null) {
                if (cleanLoc.isNotBlank()) {
                  Text(text = "•", color = if (isLight) Color(0xFFB2BEB5) else Color(0xFF475569), fontSize = 9.sp)
                }
                AnimatedContent(
                  targetState = currentToast?.message ?: "",
                  transitionSpec = { fadeIn(tween(120)) togetherWith fadeOut(tween(100)) },
                  label = "toastMsg",
                  modifier = Modifier.weight(1f)
                ) { msg ->
                  Text(
                    text = msg,
                    color = if (isLight) Color(0xFF1F2421) else Color(0xFFF8FAFC),
                    fontSize = 9.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                  )
                }
              }
            }
            val pingValNum = realPingText.removeSuffix("ms").toIntOrNull() ?: -1
            val pingColor = when {
              isPingingNow -> if (isLight) Color(0xFF025352) else Color(0xFF2DD4BF)
              pingValNum in 1..200 -> if (isLight) Color(0xFF059669) else Color(0xFF34D399)
              pingValNum > 200 -> if (isLight) Color(0xFFD97706) else Color(0xFFFF9800)
              realPingText == "Timeout" || realPingText == "تایم‌اوت" -> if (isLight) Color(0xFFB91C1C) else Color(0xFF841617)
              else -> if (isLight) Color(0xFF025352) else Color(0xFF2DD4BF)
            }
            Box(
              modifier = Modifier.width(94.dp),
              contentAlignment = Alignment.CenterStart
            ) {
              Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                  .clip(RoundedCornerShape(3.5.dp))
                  .background(pingColor.copy(alpha = if (isLight) 0.12f else 0.16f))
                  .border(
                    width = 0.6.dp,
                    color = pingColor.copy(alpha = 0.45f),
                    shape = RoundedCornerShape(3.5.dp)
                  )
                  .padding(horizontal = 5.dp, vertical = 0.5.dp)
              ) {
                Text(
                  text = realPingText,
                  color = pingColor,
                  fontSize = 7.5.sp,
                  fontWeight = FontWeight.ExtraBold,
                  fontFamily = FontFamily.Monospace,
                  maxLines = 1
                )
              }
            }
          }
          Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
          ) {
            if (isVipConnected) {
              Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp)
              ) {
                Box(
                  modifier = Modifier
                    .clip(RoundedCornerShape(3.5.dp))
                    .background(themePrimary.copy(alpha = if (isLight) 0.12f else 0.16f))
                    .padding(horizontal = 6.dp, vertical = 1.dp),
                  contentAlignment = Alignment.Center
                ) {
                  Text(
                    text = if (KpcToast.isFa) "🔒 محافظت‌شده" else "🔒 Protected",
                    color = themePrimary,
                    fontSize = 7.5.sp,
                    fontWeight = FontWeight.ExtraBold,
                    fontFamily = FontFamily.Monospace
                  )
                }
              }
            } else {
              Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp)
              ) {
                Box(
                  modifier = Modifier
                    .width(28.dp)
                    .clip(RoundedCornerShape(3.5.dp))
                    .background(themePrimary.copy(alpha = if (isLight) 0.12f else 0.16f))
                    .padding(vertical = 0.5.dp),
                  contentAlignment = Alignment.Center
                ) {
                  Text(
                    text = "IPv4",
                    color = themePrimary,
                    fontSize = 7.5.sp,
                    fontWeight = FontWeight.ExtraBold,
                    fontFamily = FontFamily.Monospace
                  )
                }
                Text(
                  text = ipv4Text,
                  color = if (isLight) Color(0xFF1F2421) else Color(0xFFF1F5F9),
                  fontSize = 9.sp,
                  fontWeight = FontWeight.SemiBold,
                  fontFamily = FontFamily.Monospace,
                  maxLines = 1,
                  overflow = TextOverflow.Ellipsis
                )
              }
            }
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
              val sendAccent = if (isLight) Color(0xFF047857) else Color(0xFF34D399)
              Box(
                modifier = Modifier
                  .width(28.dp)
                  .clip(RoundedCornerShape(3.5.dp))
                  .background(sendAccent.copy(alpha = if (isLight) 0.12f else 0.15f))
                  .padding(vertical = 0.5.dp),
                contentAlignment = Alignment.Center
              ) {
                Text(
                  text = "SEND",
                  color = sendAccent,
                  fontSize = 7.sp,
                  fontWeight = FontWeight.ExtraBold,
                  fontFamily = FontFamily.Monospace
                )
              }
              Text(
                text = liveSendSpeed,
                color = if (isLight) Color(0xFF047857) else Color(0xFFA7F3D0),
                fontSize = 8.5.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace,
                maxLines = 1,
                modifier = Modifier.width(62.dp)
              )
            }
          }
          Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
          ) {
            val v6Accent = if (isLight) Color(0xFF696969) else (if (isConnected) Color(0xFF34D399) else Color(0xFF38BDF8))
            if (isVipConnected) {
              Spacer(modifier = Modifier.weight(1f))
            } else {
              Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp)
              ) {
                Box(
                  modifier = Modifier
                    .width(28.dp)
                    .clip(RoundedCornerShape(3.5.dp))
                    .background(v6Accent.copy(alpha = if (isLight) 0.14f else 0.16f))
                    .padding(vertical = 0.5.dp),
                  contentAlignment = Alignment.Center
                ) {
                  Text(
                    text = "IPv6",
                    color = v6Accent,
                    fontSize = 7.5.sp,
                    fontWeight = FontWeight.ExtraBold,
                    fontFamily = FontFamily.Monospace
                  )
                }
                Text(
                  text = ipv6Text,
                  color = if (isLight) Color(0xFF696969) else Color(0xFFCBD5E1),
                  fontSize = 8.5.sp,
                  fontWeight = FontWeight.SemiBold,
                  fontFamily = FontFamily.Monospace,
                  maxLines = 1,
                  overflow = TextOverflow.Ellipsis
                )
              }
            }
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
              val recvAccent = if (isLight) Color(0xFF025352) else Color(0xFF2DD4BF)
              Box(
                modifier = Modifier
                  .width(28.dp)
                  .clip(RoundedCornerShape(3.5.dp))
                  .background(recvAccent.copy(alpha = if (isLight) 0.12f else 0.15f))
                  .padding(vertical = 0.5.dp),
                contentAlignment = Alignment.Center
              ) {
                Text(
                  text = "RECV",
                  color = recvAccent,
                  fontSize = 7.sp,
                  fontWeight = FontWeight.ExtraBold,
                  fontFamily = FontFamily.Monospace
                )
              }
              Text(
                text = liveRecvSpeed,
                color = if (isLight) Color(0xFF025352) else Color(0xFF99F6E4),
                fontSize = 8.5.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace,
                maxLines = 1,
                modifier = Modifier.width(62.dp)
              )
            }
          }
        }
      }
    }
  }
}
@Composable
fun KpcToastHost(modifier: Modifier = Modifier) {
    val currentToast by KpcToast.activeToast.collectAsState()
    // On the main screen, KpcAttachedNotificationCard is rendered directly inside CyberGraphicalConnectDeck's Row.
    // Only render standalone host when Settings is open and a toast is active.
    if (!KpcToast.isAppVisible || !KpcToast.isSettingsOpen || currentToast == null) {
        return
    }
    Box(
        modifier = modifier
            .fillMaxSize()
            .zIndex(30f)
            .padding(start = 12.dp, end = 12.dp, bottom = 64.dp),
        contentAlignment = Alignment.BottomCenter
    ) {
        KpcAttachedNotificationCard(
            modifier = Modifier.fillMaxWidth(),
            isStandalone = true
        )
    }
}

@Composable
private fun Banana3DMascotIcon(
    isConnected: Boolean,
    modifier: Modifier = Modifier
) {
    val floatOffset: Float
    val tiltDeg: Float
    val tearPulse: Float
    val cigSmoke: Float
    if (KpcToast.isAppVisible) {
        val infiniteTransition = rememberInfiniteTransition(label = "Banana3DMascot")
        val f by infiniteTransition.animateFloat(
            initialValue = if (isConnected) -1.8f else 0.0f,
            targetValue = if (isConnected) 1.8f else 2.0f,
            animationSpec = infiniteRepeatable(
                animation = tween(
                    durationMillis = if (isConnected) 950 else 1700,
                    easing = FastOutSlowInEasing
                ),
                repeatMode = RepeatMode.Reverse
            ),
            label = "floatOffset"
        )
        val t by infiniteTransition.animateFloat(
            initialValue = if (isConnected) -5f else -9f,
            targetValue = if (isConnected) 5f else -3f,
            animationSpec = infiniteRepeatable(
                animation = tween(
                    durationMillis = if (isConnected) 1100 else 1900,
                    easing = FastOutSlowInEasing
                ),
                repeatMode = RepeatMode.Reverse
            ),
            label = "tiltDeg"
        )
        val p by infiniteTransition.animateFloat(
            initialValue = 0.65f,
            targetValue = 1.15f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1100, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "tearPulse"
        )
        val cs by infiniteTransition.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1600, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "cigSmoke"
        )
        floatOffset = f; tiltDeg = t; tearPulse = p; cigSmoke = cs
    } else {
        floatOffset = 0f; tiltDeg = 0f; tearPulse = 0.9f; cigSmoke = 0f
    }

    Box(        contentAlignment = Alignment.Center,
        modifier = modifier
    ) {
        Canvas(
            modifier = Modifier
                .fillMaxSize()
                .graphicsLayer {
                    translationY = floatOffset.dp.toPx()
                    rotationZ = tiltDeg
                    rotationY = if (isConnected) 8f else -8f
                    cameraDistance = 12f * density
                }
        ) {
            val w = size.width
            val h = size.height

            drawOval(
                brush = Brush.radialGradient(
                    colors = listOf(
                        if (isConnected) Color(0x66FACC15) else Color(0x5522C55E),
                        Color.Transparent
                    ),
                    center = Offset(w * 0.50f, h * 0.91f),
                    radius = w * 0.34f
                ),
                topLeft = Offset(w * 0.20f, h * 0.85f),
                size = Size(w * 0.60f, h * 0.11f)
            )

            val bananaOuter = Path().apply {
                moveTo(w * 0.62f, h * 0.12f)
                cubicTo(
                    w * 0.92f, h * 0.30f,
                    w * 0.86f, h * 0.78f,
                    w * 0.34f, h * 0.86f
                )
                cubicTo(
                    w * 0.22f, h * 0.86f,
                    w * 0.18f, h * 0.78f,
                    w * 0.24f, h * 0.72f
                )
                cubicTo(
                    w * 0.54f, h * 0.64f,
                    w * 0.60f, h * 0.36f,
                    w * 0.52f, h * 0.16f
                )
                close()
            }

            val bodyBrush = if (isConnected) {
                Brush.linearGradient(
                    colors = listOf(
                        Color(0xFFFEF9C3),
                        Color(0xFFFACC15),
                        Color(0xFFEAB308),
                        Color(0xFFA16207)
                    ),
                    start = Offset(w * 0.30f, h * 0.15f),
                    end = Offset(w * 0.82f, h * 0.85f)
                )
            } else {
                Brush.linearGradient(
                    colors = listOf(
                        Color(0xFFDCFCE7),
                        Color(0xFF4ADE80),
                        Color(0xFF16A34A),
                        Color(0xFF14532D)
                    ),
                    start = Offset(w * 0.30f, h * 0.15f),
                    end = Offset(w * 0.82f, h * 0.85f)
                )
            }

            drawPath(path = bananaOuter, brush = bodyBrush)

            val highlightRidge = Path().apply {
                moveTo(w * 0.57f, h * 0.20f)
                cubicTo(
                    w * 0.70f, h * 0.36f,
                    w * 0.66f, h * 0.66f,
                    w * 0.32f, h * 0.77f
                )
            }
            drawPath(
                path = highlightRidge,
                brush = Brush.verticalGradient(
                    colors = listOf(
                        Color.White.copy(alpha = 0.68f),
                        Color.White.copy(alpha = 0.22f),
                        Color.Transparent
                    )
                ),
                style = Stroke(width = 2.0.dp.toPx(), cap = StrokeCap.Round)
            )

            val stemColor = if (isConnected) Color(0xFF713F12) else Color(0xFF064E3B)
            val stemPath = Path().apply {
                moveTo(w * 0.53f, h * 0.17f)
                lineTo(w * 0.58f, h * 0.07f)
                lineTo(w * 0.66f, h * 0.10f)
                lineTo(w * 0.62f, h * 0.17f)
                close()
            }
            drawPath(path = stemPath, color = stemColor)
            drawCircle(
                color = stemColor,
                radius = 1.6.dp.toPx(),
                center = Offset(w * 0.23f, h * 0.78f)
            )
            val leftEye = Offset(w * 0.53f, h * 0.45f)
            val rightEye = Offset(w * 0.68f, h * 0.48f)
            val eyeRadius = 1.9.dp.toPx()

            if (isConnected) {
                // Cute rosy cheeks
                drawOval(
                    color = Color(0xFFF43F5E).copy(alpha = 0.42f),
                    topLeft = Offset(leftEye.x - 4.2.dp.toPx(), leftEye.y + 2.2.dp.toPx()),
                    size = Size(3.2.dp.toPx(), 1.8.dp.toPx())
                )
                drawOval(
                    color = Color(0xFFF43F5E).copy(alpha = 0.42f),
                    topLeft = Offset(rightEye.x + 1.0.dp.toPx(), rightEye.y + 2.2.dp.toPx()),
                    size = Size(3.2.dp.toPx(), 1.8.dp.toPx())
                )

                // Cute little Sunglasses when connected
                val lensW = 6.6.dp.toPx()
                val lensH = 4.6.dp.toPx()
                val lensCorner = androidx.compose.ui.geometry.CornerRadius(1.5.dp.toPx(), 1.5.dp.toPx())
                val leftLensTopLeft = Offset(leftEye.x - lensW * 0.52f, leftEye.y - lensH * 0.52f)
                val rightLensTopLeft = Offset(rightEye.x - lensW * 0.48f, rightEye.y - lensH * 0.52f)

                // Temple arms
                drawLine(
                    color = Color(0xFF090D16),
                    start = Offset(w * 0.38f, h * 0.41f),
                    end = Offset(leftLensTopLeft.x + 0.5.dp.toPx(), leftLensTopLeft.y + lensH * 0.35f),
                    strokeWidth = 1.3.dp.toPx(),
                    cap = StrokeCap.Round
                )
                drawLine(
                    color = Color(0xFF090D16),
                    start = Offset(rightLensTopLeft.x + lensW - 0.5.dp.toPx(), rightLensTopLeft.y + lensH * 0.35f),
                    end = Offset(w * 0.79f, h * 0.45f),
                    strokeWidth = 1.3.dp.toPx(),
                    cap = StrokeCap.Round
                )

                // Sunglasses bridge
                drawLine(
                    color = Color(0xFF090D16),
                    start = Offset(leftLensTopLeft.x + lensW - 0.4.dp.toPx(), leftLensTopLeft.y + lensH * 0.38f),
                    end = Offset(rightLensTopLeft.x + 0.4.dp.toPx(), rightLensTopLeft.y + lensH * 0.38f),
                    strokeWidth = 1.4.dp.toPx(),
                    cap = StrokeCap.Round
                )

                // Left & Right Dark Glossy Lenses
                val lensBrush = Brush.verticalGradient(
                    colors = listOf(Color(0xFF090D16), Color(0xFF1E293B))
                )
                drawRoundRect(
                    brush = lensBrush,
                    topLeft = leftLensTopLeft,
                    size = Size(lensW, lensH),
                    cornerRadius = lensCorner
                )
                drawRoundRect(
                    color = Color(0xFF020617),
                    topLeft = leftLensTopLeft,
                    size = Size(lensW, lensH),
                    cornerRadius = lensCorner,
                    style = Stroke(width = 1.0.dp.toPx())
                )

                drawRoundRect(
                    brush = lensBrush,
                    topLeft = rightLensTopLeft,
                    size = Size(lensW, lensH),
                    cornerRadius = lensCorner
                )
                drawRoundRect(
                    color = Color(0xFF020617),
                    topLeft = rightLensTopLeft,
                    size = Size(lensW, lensH),
                    cornerRadius = lensCorner,
                    style = Stroke(width = 1.0.dp.toPx())
                )

                // Diagonal Specular Glint on both lenses
                drawLine(
                    color = Color.White.copy(alpha = 0.80f),
                    start = Offset(leftLensTopLeft.x + lensW * 0.22f, leftLensTopLeft.y + lensH * 0.72f),
                    end = Offset(leftLensTopLeft.x + lensW * 0.55f, leftLensTopLeft.y + lensH * 0.22f),
                    strokeWidth = 1.0.dp.toPx(),
                    cap = StrokeCap.Round
                )
                drawLine(
                    color = Color.White.copy(alpha = 0.80f),
                    start = Offset(rightLensTopLeft.x + lensW * 0.22f, rightLensTopLeft.y + lensH * 0.72f),
                    end = Offset(rightLensTopLeft.x + lensW * 0.55f, rightLensTopLeft.y + lensH * 0.22f),
                    strokeWidth = 1.0.dp.toPx(),
                    cap = StrokeCap.Round
                )

                // Confident happy smile + Cigarette on lip
                val smilePath = Path().apply {
                    moveTo(w * 0.52f, h * 0.57f)
                    cubicTo(
                        w * 0.55f, h * 0.65f,
                        w * 0.65f, h * 0.66f,
                        w * 0.68f, h * 0.58f
                    )
                }
                drawPath(
                    path = smilePath,
                    color = Color(0xFF0F172A),
                    style = Stroke(
                        width = 1.5.dp.toPx(),
                        cap = StrokeCap.Round,
                        join = StrokeJoin.Round
                    )
                )

                val cigLip = Offset(w * 0.50f, h * 0.585f)
                val cigFilterEnd = Offset(w * 0.44f, h * 0.594f)
                val cigBodyEnd = Offset(w * 0.31f, h * 0.612f)
                val cigTip = Offset(w * 0.285f, h * 0.616f)

                drawLine(
                    color = Color(0xFF0F172A),
                    start = cigLip,
                    end = cigTip,
                    strokeWidth = 2.4.dp.toPx(),
                    cap = StrokeCap.Round
                )
                drawLine(
                    color = Color(0xFFD97706),
                    start = cigLip,
                    end = cigFilterEnd,
                    strokeWidth = 1.65.dp.toPx(),
                    cap = StrokeCap.Round
                )
                drawLine(
                    color = Color(0xFFF8FAFC),
                    start = cigFilterEnd,
                    end = cigBodyEnd,
                    strokeWidth = 1.65.dp.toPx(),
                    cap = StrokeCap.Butt
                )
                drawLine(
                    color = Color(0xFFEF4444),
                    start = cigBodyEnd,
                    end = cigTip,
                    strokeWidth = 1.65.dp.toPx(),
                    cap = StrokeCap.Round
                )
                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0xFFFDE047), Color(0xBBF97316), Color.Transparent),
                        center = cigTip,
                        radius = 2.3.dp.toPx()
                    ),
                    radius = 2.3.dp.toPx(),
                    center = cigTip
                )

                for (s in 0 until 3) {
                    val sp = (cigSmoke + s * 0.33f) % 1f
                    val sx = cigTip.x + kotlin.math.sin((sp * 5.2f) + s).toFloat() * (w * 0.022f) - sp * (w * 0.020f)
                    val sy = cigTip.y - sp * (h * 0.18f)
                    val sr = 0.85.dp.toPx() + sp * 1.65.dp.toPx()
                    val sa = ((1f - sp) * 0.65f).coerceIn(0f, 1f)
                    drawCircle(
                        color = Color(0xFFE2E8F0).copy(alpha = sa),
                        radius = sr,
                        center = Offset(sx, sy)
                    )
                }
            } else {
                drawCircle(color = Color(0xFF0F172A), radius = eyeRadius, center = leftEye)
                drawCircle(color = Color(0xFF0F172A), radius = eyeRadius, center = rightEye)
                drawCircle(
                    color = Color.White,
                    radius = eyeRadius * 0.42f,
                    center = Offset(leftEye.x - 0.5.dp.toPx(), leftEye.y - 0.6.dp.toPx())
                )
                drawCircle(
                    color = Color.White,
                    radius = eyeRadius * 0.42f,
                    center = Offset(rightEye.x - 0.5.dp.toPx(), rightEye.y - 0.6.dp.toPx())
                )

                drawLine(
                    color = Color(0xFF064E3B),
                    start = Offset(leftEye.x - 2.2.dp.toPx(), leftEye.y - 2.4.dp.toPx()),
                    end = Offset(leftEye.x + 1.4.dp.toPx(), leftEye.y - 3.5.dp.toPx()),
                    strokeWidth = 1.2.dp.toPx(),
                    cap = StrokeCap.Round
                )
                drawLine(
                    color = Color(0xFF064E3B),
                    start = Offset(rightEye.x - 1.4.dp.toPx(), rightEye.y - 3.3.dp.toPx()),
                    end = Offset(rightEye.x + 2.2.dp.toPx(), rightEye.y - 2.0.dp.toPx()),
                    cap = StrokeCap.Round,
                    strokeWidth = 1.2.dp.toPx()
                )

                val frownPath = Path().apply {
                    moveTo(w * 0.51f, h * 0.63f)
                    cubicTo(
                        w * 0.55f, h * 0.56f,
                        w * 0.63f, h * 0.57f,
                        w * 0.66f, h * 0.64f
                    )
                }
                drawPath(
                    path = frownPath,
                    color = Color(0xFF0F172A),
                    style = Stroke(
                        width = 1.5.dp.toPx(),
                        cap = StrokeCap.Round,
                        join = StrokeJoin.Round
                    )
                )

                val tearCenter = Offset(leftEye.x - 1.4.dp.toPx(), leftEye.y + 3.4.dp.toPx())
                val tearR = 1.5.dp.toPx() * tearPulse
                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0xFFE0F2FE), Color(0xFF38BDF8)),
                        center = tearCenter,
                        radius = tearR
                    ),
                    radius = tearR,
                    center = tearCenter
                )
            }
        }
    }
}