package com.example.vpnclient.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import kotlin.math.cos
import kotlin.math.ln
import kotlin.math.sin
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.vpnclient.core.*
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.parser.ParsedConfig
import com.example.vpnclient.service.TunnelVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun NetworkScannerSuiteDialog(
    servers: MutableList<ServerNode>,
    selectedServerId: String,
    onApplyCleanIpToSelected: (String, Int) -> Unit,
    onApplyCleanIpToServerId: ((String, String, Int) -> Unit)? = null,
    onApplyDnsToSelected: (String) -> Unit,
    onOpenSniScanner: (() -> Unit)? = null,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val isFa = AppTheme.isFa
    val scope = rememberCoroutineScope()
    var targetConfigId by remember(selectedServerId, servers.size) {
        mutableStateOf(
            servers.find { it.id == selectedServerId }?.id
                ?: servers.firstOrNull { !it.isVipLocked }?.id
                ?: servers.firstOrNull()?.id.orEmpty()
        )
    }
    var showTargetPicker by remember { mutableStateOf(false) }
    val activeServer = remember(servers.size, targetConfigId) {
        servers.find { it.id == targetConfigId } ?: servers.firstOrNull()
    }
    // -1 = Dedicated Hub Dashboard, 0..5 = Individual Full-Screen Deep Scanner
    var activeScanner by remember { mutableIntStateOf(-1) }
    var scannerBannerMsg by remember { mutableStateOf("") }
    var scannerBannerTick by remember { mutableIntStateOf(0) }
    var appliedCleanIpKey by remember { mutableStateOf("") }
    var appliedWarpEpKey by remember { mutableStateOf("") }
    var appliedDnsState by remember { mutableStateOf(false) }
    var copiedRealitySni by remember { mutableStateOf("") }
    LaunchedEffect(scannerBannerTick) {
        if (scannerBannerTick > 0) {
            kotlinx.coroutines.delay(2200)
            scannerBannerMsg = ""
        }
    }
    fun showScannerFeedback(msg: String) {
        scannerBannerMsg = msg
        scannerBannerTick++
    }

    @Composable
    fun tfColors() = OutlinedTextFieldDefaults.colors(
        focusedTextColor = AppTheme.GrayLight,
        unfocusedTextColor = AppTheme.GrayLight,
        focusedBorderColor = Color(0xFF2DD4BF),
        unfocusedBorderColor = AppTheme.BorderSubtle
    )

    // Scanner 0: Clean CDN IP State
    var cdnSelected by remember { mutableStateOf(setOf("cloudflare")) }
    var cdnDepth by remember { mutableIntStateOf(150) }
    var cdnRounds by remember { mutableIntStateOf(2) }
    var cdnIpVer by remember { mutableStateOf("IPv4") }
    var cdnMaxMs by remember { mutableStateOf("650") }
    var customCidrInput by remember { mutableStateOf("") }
    var cleanIpPort by remember { mutableStateOf("443") }
    var coloFilter by remember { mutableStateOf("") }
    var cdnHttpingEnabled by remember { mutableStateOf(true) }
    var verifyDlSpeed by remember { mutableStateOf(true) }
    var testOnSelectedCfg by remember { mutableStateOf(false) }
    var isScanningCdn by remember { mutableStateOf(false) }
    var cdnProgTested by remember { mutableIntStateOf(0) }
    var cdnProgTotal by remember { mutableIntStateOf(0) }
    var cdnProgFound by remember { mutableIntStateOf(0) }
    var cdnResultMsg by remember { mutableStateOf("") }
    var cdnNodes by remember { mutableStateOf<List<CleanIpNode>>(emptyList()) }

    // Scanner 1: Deep DNS Tunneling Scanner State
    var dnsTargetDomain by remember {
        mutableStateOf(
            if (activeServer?.isVipLocked == true) "cloudflare.com"
            else activeServer?.let { ConfigParser.parse(it.rawConfig) }?.takeIf { DnsTunnelLocalProxy.isDnsTunnelProtocol(it.protocol) }?.server
                ?: "cloudflare.com"
        )
    }
    var dnsRecordType by remember { mutableStateOf("ns") }
    var dnsScanScope by remember { mutableStateOf("Deep") }
    var dnsCustomCidrs by remember { mutableStateOf("") }
    var isScanningDns by remember { mutableStateOf(false) }
    var dnsProgTested by remember { mutableIntStateOf(0) }
    var dnsProgTotal by remember { mutableIntStateOf(0) }
    var dnsProgFound by remember { mutableIntStateOf(0) }
    var dnsScanMsg by remember { mutableStateOf("") }
    var dnsNodes by remember { mutableStateOf<List<DeepDnsNode>>(emptyList()) }

    // Scanner 2: WARP / MASQUE Endpoint Scanner State
    var warpIsH2 by remember { mutableStateOf(false) }
    var warpScanMode by remember { mutableStateOf("Validated") }
    var warpIpVer by remember { mutableStateOf("IPv4") }
    var warpDepth by remember { mutableIntStateOf(84) }
    var warpMasqueSni by remember { mutableStateOf("www.cloudflare.com") }
    var isScanningWarp by remember { mutableStateOf(false) }
    var warpProgTested by remember { mutableIntStateOf(0) }
    var warpProgTotal by remember { mutableIntStateOf(0) }
    var warpProgFound by remember { mutableIntStateOf(0) }
    var warpMsg by remember { mutableStateOf("") }
    var warpEndpoints by remember { mutableStateOf<List<Pair<String, Long>>>(emptyList()) }

    // Scanner 3: TCP Port, TLS/ECH & Reality SNI Finder State
    var portTargetHost by remember {
        mutableStateOf(
            if (activeServer?.isVipLocked == true) "1.1.1.1"
            else activeServer?.address?.takeUnless { it.equals("auto", true) || it.isBlank() } ?: "1.1.1.1"
        )
    }
    var customPortsText by remember { mutableStateOf("22,53,80,443,853,2053,2083,2087,2096,8080,8443,10808,51820") }
    var tlsSniInput by remember {
        mutableStateOf(
            if (activeServer?.isVipLocked == true) ""
            else activeServer?.let { ConfigParser.parse(it.rawConfig)?.sni }.orEmpty()
        )
    }
    var customRealitySniList by remember { mutableStateOf("") }
    var isScanningPorts by remember { mutableStateOf(false) }
    var portProgTested by remember { mutableIntStateOf(0) }
    var portProgTotal by remember { mutableIntStateOf(0) }
    var portProgFound by remember { mutableIntStateOf(0) }
    var portResults by remember { mutableStateOf<List<PortScanResult>>(emptyList()) }
    var tlsResult by remember { mutableStateOf<TlsInspectResult?>(null) }
    var realityResults by remember { mutableStateOf<List<RealitySniResult>>(emptyList()) }

    // Scanner 4: BrowserLeaks Audit & Deep WHOIS State
    var auditSubTab by remember { mutableIntStateOf(0) } // 0 = Full Leak Audit, 1 = Deep WHOIS / RDAP
    var isRunningLeak by remember { mutableStateOf(false) }
    var leakResult by remember { mutableStateOf<LeakDiagnosticResult?>(null) }
    var whoisInput by remember {
        mutableStateOf(
            if (activeServer?.isVipLocked == true) "1.1.1.1"
            else activeServer?.address?.takeUnless { it.isBlank() || it.equals("auto", true) } ?: "1.1.1.1"
        )
    }
    var isRunningWhois by remember { mutableStateOf(false) }
    var whoisResult by remember { mutableStateOf<DeepWhoisResult?>(null) }

    // Scanner 5: Pro Speed Test State
    var liveSpeed by remember { mutableStateOf(LiveSpeedTestState()) }
    DisposableEffect(Unit) {
        onDispose {
            CleanIpScannerEngine.cancelScan()
            DnsTunnelLocalProxy.cancelDeepDnsScan()
            AetherBridge.cancelEndpointScan()
            NetworkScannerEngine.cancelPortOrSniScan()
            TunnelMonitorEngine.cancelSpeedTest()
        }
    }

    data class ScannerCardMeta(
        val id: Int,
        val badge: String,
        val title: String,
        val desc: String,
        val accent: Color,
        val icon: ImageVector
    )
    val scannerCards = listOf(
        ScannerCardMeta(
            0, "CDN / IP",
            if (isFa) "اسکنر آی‌پی تمیز" else "Clean CDN IP Scanner",
            if (isFa) "تا ۳۰۰ IP • تست دانلود Mbps • HTTPing + Colo" else "Up to 300 IPs • Real DL Mbps • Colo & Config Test",
            Color(0xFF2DD4BF),
            Icons.Rounded.Public
        ),
        ScannerCardMeta(
            1, "DNS TUN",
            if (isFa) "اسکنر عمیق DNS" else "Deep DNS Tunnel Scanner",
            if (isFa) "تا ۱۸۰ ریسالور • ضد مسمومیت • NS/TXT/CNAME" else "180+ Resolvers • Anti-Poison • Base32 Probe",
            Color(0xFF34D399),
            Icons.Rounded.Dns
        ),
        ScannerCardMeta(
            2, "WARP/H2",
            if (isFa) "اسکنر WARP و MASQUE" else "WARP & MASQUE Scanner",
            if (isFa) "هندشیک واقعی UDP/H2 • IPv4 & IPv6 • تا ۱۵۰ اندپوینت" else "Real UDP/H2 Handshake • IPv4/IPv6 • Deep 150",
            Color(0xFF38BDF8),
            Icons.Rounded.Bolt
        ),
        ScannerCardMeta(
            3, "TLS / SNI",
            if (isFa) "پورت، TLS/ECH و Reality" else "Ports, TLS/ECH & Reality SNI",
            if (isFa) "اسکن ۱۲۰ پورت • یابنده SNI باز Reality (TLS1.3+H2)" else "120 Ports • Cert/ECH Pin • Reality SNI Finder",
            Color(0xFFC084FC),
            Icons.Rounded.Security
        ),
        ScannerCardMeta(
            4, "AUDIT/WHOIS",
            if (isFa) "آدیت جامع و WHOIS" else "BrowserLeaks Audit & WHOIS",
            if (isFa) "نشت IP/DNS/IPv6 • TLS/KEX • RDAP WHOIS • ۱۲ سرویس" else "IP/DNS/IPv6 Leak • TLS/KEX • Deep RDAP WHOIS • 12 Sites",
            Color(0xFFFBBF24),
            Icons.Rounded.VerifiedUser
        ),
        ScannerCardMeta(
            5, "SPEED",
            if (isFa) "تست سرعت حرفه‌ای" else "Speedtest Pro (Multi-Stream)",
            if (isFa) "پینگ + جیتر + دانلود و آپلود زنده" else "Ping + Jitter + 3x DL / 2x UL Live Gauge",
            Color(0xFF22D3EE),
            Icons.Rounded.Speed
        ),
        ScannerCardMeta(
            6, "SNI PRO",
            if (isFa) "اسکنر تخصصی SNI و Reality" else "SNI & Reality Pro Scanner",
            if (isFa) "بانک ۵۳+ دامنه • تست TLS1.3+H2+ECH • Bug-Host • تشخیص DPI Reset و اعمال SNI" else "53+ Curated Domains • TLS 1.3 + H2 + ECH • Bug-Host • DPI Reset Detector & 1-Tap Apply",
            Color(0xFFE879F9),
            Icons.Rounded.Radar
        )
    )

    fun parsePortsExpression(raw: String): List<Int> {
        val out = mutableListOf<Int>()
        for (tok in raw.split(",", " ", ";").map { it.trim() }.filter { it.isNotEmpty() }) {
            if (tok.contains("-")) {
                val a = tok.substringBefore("-").toIntOrNull()?.coerceIn(1, 65535) ?: continue
                val b = tok.substringAfter("-").toIntOrNull()?.coerceIn(a, (a + 119).coerceAtMost(65535)) ?: a
                for (p in a..b) out.add(p)
            } else {
                tok.toIntOrNull()?.takeIf { it in 1..65535 }?.let { out.add(it) }
            }
        }
        return out.distinct().take(120)
    }

    @Composable
    fun LiveScanProgressStrip(tested: Int, total: Int, found: Int, label: String, onStop: () -> Unit) {
        val frac = if (total > 0) (tested.toFloat() / total.toFloat()).coerceIn(0f, 1f) else 0f
        val pct = (frac * 100f).toInt().coerceIn(0, 100)
        val accent = if (AppTheme.isKeepTheme) KeepThemePalette.SacredGold else Color(0xFF2DD4BF)
        Surface(
            color = if (AppTheme.isKeepTheme) Color(0xEE181138) else AppTheme.SurfaceCard,
            shape = RoundedCornerShape(14.dp),
            border = androidx.compose.foundation.BorderStroke(1.1.dp, accent),
            shadowElevation = 8.dp,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(7.dp), modifier = Modifier.weight(1f)) {
                        CircularProgressIndicator(modifier = Modifier.size(14.dp), color = accent, strokeWidth = 2.dp)
                        Text(
                            text = "$label  $pct%  ($tested/$total) • OK: $found",
                            color = accent,
                            fontSize = 10.2.sp,
                            fontWeight = FontWeight.ExtraBold,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                    Surface(
                        color = Color(0xFF450A0A),
                        shape = RoundedCornerShape(7.dp),
                        border = androidx.compose.foundation.BorderStroke(0.9.dp, Color(0xFFF87171)),
                        modifier = Modifier.clickable { onStop() }
                    ) {
                        Text(if (isFa) "توقف" else "STOP", color = Color(0xFFFCA5A5), fontSize = 9.5.sp, fontWeight = FontWeight.Black, modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp))
                    }
                }
                LinearProgressIndicator(
                    progress = { frac },
                    color = accent,
                    trackColor = AppTheme.BorderSubtle,
                    modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(4.dp))
                )
            }
        }
    }

    val isKeepT = AppTheme.isKeepTheme
    val hubAccent = if (isKeepT) KeepThemePalette.SacredGold else Color(0xFF2DD4BF)

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(modifier = Modifier.fillMaxSize(), color = AppTheme.PureBlack) {
            Box(modifier = Modifier.fillMaxSize()) {
                if (isKeepT) {
                    KeepThemeSacredBackdrop(isConnected = isScanningCdn || isScanningDns || isScanningWarp || isScanningPorts, modifier = Modifier.fillMaxSize())
                } else if (!AppTheme.isLight) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(175.dp)
                            .background(
                                Brush.verticalGradient(
                                    listOf(Color(0xFF0E7490).copy(alpha = 0.22f), Color(0xFF6366F1).copy(alpha = 0.08f), Color.Transparent)
                                )
                            )
                    )
                }
                Column(modifier = Modifier.fillMaxSize().padding(14.dp)) {
                    // === 3D MODERN HEADER ===
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp), modifier = Modifier.weight(1f)) {
                            if (activeScanner >= 0) {
                                Surface(
                                    color = AppTheme.SurfaceCard,
                                    shape = RoundedCornerShape(10.dp),
                                    border = androidx.compose.foundation.BorderStroke(0.9.dp, hubAccent.copy(alpha = 0.55f)),
                                    shadowElevation = 5.dp,
                                    modifier = Modifier.clickable { activeScanner = -1 }
                                ) {
                                    Text(
                                        text = if (isFa) "← همه" else "← Hub",
                                        color = hubAccent,
                                        fontSize = 10.5.sp,
                                        fontWeight = FontWeight.Black,
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp)
                                    )
                                }
                            } else {
                                Box(
                                    contentAlignment = Alignment.Center,
                                    modifier = Modifier
                                        .size(38.dp)
                                        .shadow(8.dp, RoundedCornerShape(12.dp), ambientColor = hubAccent.copy(alpha = 0.55f))
                                        .clip(RoundedCornerShape(12.dp))
                                        .background(
                                            Brush.linearGradient(
                                                if (isKeepT) listOf(KeepThemePalette.SacredGold, KeepThemePalette.RoyalAmethyst)
                                                else listOf(Color(0xFF06B6D4), Color(0xFF6366F1))
                                            )
                                        )
                                        .border(0.9.dp, Color.White.copy(alpha = 0.45f), RoundedCornerShape(12.dp))
                                ) {
                                    Icon(Icons.Rounded.Radar, contentDescription = null, tint = Color.White, modifier = Modifier.size(20.dp))
                                }
                            }
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (activeScanner < 0) (if (isFa) "مرکز اسکنرهای KeepConnect" else "KeepConnect Scanner Hub")
                                    else scannerCards.first { it.id == activeScanner }.title,
                                    color = hubAccent,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.Black,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = if (activeScanner < 0) (if (isFa) "۷ اسکنر تخصصی، واقعی و پرسرعت" else "7 Dedicated, High-Depth Real Network Scanners")
                                    else scannerCards.first { it.id == activeScanner }.desc,
                                    color = AppTheme.GrayMuted,
                                    fontSize = 9.5.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                        Surface(
                            color = AppTheme.SurfaceCard,
                            shape = RoundedCornerShape(10.dp),
                            border = androidx.compose.foundation.BorderStroke(0.9.dp, AppTheme.BorderSubtle),
                            modifier = Modifier.size(36.dp).clickable { onDismiss() }
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(Icons.Rounded.Close, contentDescription = "Close", tint = AppTheme.GrayLight, modifier = Modifier.size(18.dp))
                            }
                        }
                    }

                    HorizontalDivider(color = AppTheme.BorderSubtle.copy(alpha = 0.7f), modifier = Modifier.padding(vertical = 8.dp))
                    KpcFeedbackBanner(message = scannerBannerMsg, modifier = Modifier.padding(bottom = 6.dp))

                    if (activeScanner < 0) {
                        // === 3D SCULPTED SCANNER HUB DASHBOARD ===
                        Column(
                            modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            val gridCards = scannerCards.take(6)
                            val featuredCard = scannerCards.last()
                            gridCards.chunked(2).forEach { pair ->
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    pair.forEach { card ->
                                        val cShape = RoundedCornerShape(16.dp)
                                        Box(
                                            modifier = Modifier
                                                .weight(1f)
                                                .height(132.dp)
                                                .shadow(
                                                    elevation = if (AppTheme.isLight) 6.dp else 12.dp,
                                                    shape = cShape,
                                                    ambientColor = card.accent.copy(alpha = 0.40f)
                                                )
                                                .clip(cShape)
                                                .background(if (AppTheme.isLight) Color(0xFFCBD5E1) else Color(0xFF040710))
                                                .padding(bottom = 3.dp)
                                                .clickable { activeScanner = card.id }
                                        ) {
                                            Column(
                                                modifier = Modifier
                                                    .fillMaxSize()
                                                    .clip(cShape)
                                                    .background(
                                                        Brush.verticalGradient(
                                                            if (AppTheme.isLight) listOf(Color.White, Color(0xFFF4F8FC))
                                                            else if (isKeepT) listOf(Color(0xEA1D1442), Color(0xEA100A28))
                                                            else listOf(Color(0xFF151E30), Color(0xFF0C1220))
                                                        )
                                                    )
                                                    .border(
                                                        width = 1.dp,
                                                        brush = Brush.verticalGradient(
                                                            listOf(card.accent.copy(alpha = 0.65f), card.accent.copy(alpha = 0.18f))
                                                        ),
                                                        shape = cShape
                                                    )
                                                    .padding(12.dp),
                                                verticalArrangement = Arrangement.SpaceBetween
                                            ) {
                                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                    Box(
                                                        contentAlignment = Alignment.Center,
                                                        modifier = Modifier
                                                            .size(32.dp)
                                                            .shadow(6.dp, RoundedCornerShape(10.dp), ambientColor = card.accent.copy(alpha = 0.5f))
                                                            .clip(RoundedCornerShape(10.dp))
                                                            .background(Brush.linearGradient(listOf(card.accent, card.accent.copy(alpha = 0.65f))))
                                                    ) {
                                                        Icon(card.icon, contentDescription = null, tint = Color(0xFF060A13), modifier = Modifier.size(18.dp))
                                                    }
                                                    Surface(
                                                        color = card.accent.copy(alpha = 0.16f),
                                                        shape = RoundedCornerShape(6.dp),
                                                        border = androidx.compose.foundation.BorderStroke(0.75.dp, card.accent.copy(alpha = 0.50f))
                                                    ) {
                                                        Text(card.badge, color = card.accent, fontSize = 8.4.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp))
                                                    }
                                                }
                                                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                                    Text(card.title, color = AppTheme.GrayLight, fontSize = 12.2.sp, fontWeight = FontWeight.Black, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                                    Text(card.desc, color = AppTheme.GrayMuted, fontSize = 9.2.sp, lineHeight = 12.5.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            // Full-width Featured 7th Scanner Card (SNI & Reality Pro)
                            run {
                                val card = featuredCard
                                val cShape = RoundedCornerShape(16.dp)
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .shadow(12.dp, cShape, ambientColor = card.accent.copy(alpha = 0.45f))
                                        .clip(cShape)
                                        .background(if (AppTheme.isLight) Color(0xFFCBD5E1) else Color(0xFF040710))
                                        .padding(bottom = 3.dp)
                                        .clickable { if (onOpenSniScanner != null) onOpenSniScanner() else activeScanner = card.id }
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clip(cShape)
                                            .background(
                                                Brush.horizontalGradient(
                                                    if (AppTheme.isLight) listOf(Color(0xFFFDF4FF), Color(0xFFF5F3FF))
                                                    else listOf(Color(0xFF241345), Color(0xFF140E2E))
                                                )
                                            )
                                            .border(
                                                1.1.dp,
                                                Brush.horizontalGradient(listOf(card.accent, Color(0xFF22D3EE))),
                                                cShape
                                            )
                                            .padding(13.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                                    ) {
                                        Box(
                                            contentAlignment = Alignment.Center,
                                            modifier = Modifier
                                                .size(40.dp)
                                                .shadow(8.dp, RoundedCornerShape(12.dp), ambientColor = card.accent.copy(alpha = 0.6f))
                                                .clip(RoundedCornerShape(12.dp))
                                                .background(Brush.linearGradient(listOf(card.accent, Color(0xFF6366F1))))
                                        ) {
                                            Icon(card.icon, contentDescription = null, tint = Color.White, modifier = Modifier.size(22.dp))
                                        }
                                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                                Text(card.title, color = AppTheme.GrayLight, fontSize = 13.sp, fontWeight = FontWeight.Black)
                                                Surface(color = card.accent.copy(alpha = 0.2f), shape = RoundedCornerShape(5.dp)) {
                                                    Text(card.badge, color = card.accent, fontSize = 8.2.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.5.dp))
                                                }
                                            }
                                            Text(card.desc, color = AppTheme.GrayMuted, fontSize = 9.5.sp, lineHeight = 13.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                        }
                                        Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = card.accent, modifier = Modifier.size(22.dp))
                                    }
                                }
                            }
                            if (activeServer != null) {
                                Surface(
                                    color = AppTheme.SurfaceCard,
                                    shape = RoundedCornerShape(12.dp),
                                    border = androidx.compose.foundation.BorderStroke(0.9.dp, hubAccent.copy(alpha = 0.4f)),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Row(modifier = Modifier.padding(11.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Icon(Icons.Rounded.MyLocation, contentDescription = null, tint = hubAccent, modifier = Modifier.size(16.dp))
                                        Text(
                                            text = (if (isFa) "سرور فعال برای اعمال نتایج: " else "Active target server: ") + "${activeServer.countryFlag} ${activeServer.name}",
                                            color = AppTheme.GrayLight,
                                            fontSize = 10.8.sp,
                                            fontWeight = FontWeight.Bold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                            }
                        }
                    } else {
                    // Quick horizontal switcher strip inside active scanner
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(bottom = 8.dp),
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        scannerCards.forEach { c ->
                            val sel = activeScanner == c.id
                            Surface(
                                color = if (sel) Color(0xFF024F4D) else AppTheme.ConfigCardBg,
                                shape = RoundedCornerShape(7.dp),
                                border = androidx.compose.foundation.BorderStroke(0.8.dp, if (sel) c.accent else AppTheme.ConfigCardBorder),
                                modifier = Modifier.clickable { if (c.id == 6 && onOpenSniScanner != null) onOpenSniScanner() else activeScanner = c.id }
                            ) {
                                Text(c.badge, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp))
                            }
                        }
                    }

                    Column(
                        modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(9.dp)
                    ) {
                        when (activeScanner) {
                            // === SCANNER 0: DEEP CLEAN CDN IP SCANNER ===
                            0 -> {
                                Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("cloudflare" to "Cloudflare", "fastly" to "Fastly", "akamai" to "Akamai", "cloudfront" to "CloudFront", "bunny" to "Bunny", "vercel" to "Vercel", "github" to "GitHub").forEach { (k, lbl) ->
                                        val chk = cdnSelected.contains(k)
                                        KpcModernSelectChip(
                                            label = lbl,
                                            selected = chk,
                                            onClick = { cdnSelected = if (chk) cdnSelected - k else cdnSelected + k }
                                        )
                                    }
                                }
                                // Depth & Ping Rounds selectors
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(60 to (if (isFa) "\u0633\u0631\u06cc\u0639 (60)" else "Fast (60)"), 150 to (if (isFa) "\u0639\u0645\u06cc\u0642 (150)" else "Deep (150)"), 300 to (if (isFa) "\u0641\u0648\u0642\u200c\u0639\u0645\u06cc\u0642 (300)" else "Ultra (300)")).forEach { (dVal, dLbl) ->
                                        val sel = cdnDepth == dVal
                                        Surface(color = if (sel) Color(0xFF024F4D) else AppTheme.ConfigCardBg, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder), modifier = Modifier.weight(1f).clickable { cdnDepth = dVal }) {
                                            Text(dLbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.8.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 6.dp))
                                        }
                                    }
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("IPv4", "IPv6", "IPv4/IPv6").forEach { iv ->
                                        val sel = cdnIpVer == iv
                                        Surface(color = if (sel) Color(0xFF024F4D) else AppTheme.ConfigCardBg, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder), modifier = Modifier.weight(1f).clickable { cdnIpVer = iv }) {
                                            Text(iv, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.8.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 5.5.dp))
                                        }
                                    }
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(2 to "2x Ping", 3 to "3x Ping", 4 to "4x Ping").forEach { (rVal, rLbl) ->
                                        val sel = cdnRounds == rVal
                                        Surface(color = if (sel) Color(0xFF024F4D) else AppTheme.ConfigCardBg, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder), modifier = Modifier.weight(1f).clickable { cdnRounds = rVal }) {
                                            Text(rLbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 5.5.dp))
                                        }
                                    }
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedTextField(value = cleanIpPort, onValueChange = { cleanIpPort = it.filter { c -> c.isDigit() }.take(5) }, label = { Text("Port", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.width(82.dp), colors = tfColors())
                                    OutlinedTextField(value = cdnMaxMs, onValueChange = { cdnMaxMs = it.filter { c -> c.isDigit() }.take(4) }, label = { Text("Max ms", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.width(88.dp), colors = tfColors())
                                    OutlinedTextField(value = coloFilter, onValueChange = { coloFilter = it.uppercase().take(12) }, label = { Text("Colo (FRA,AMS)", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                                }
                                // Quick Port Presets (TLS + Plain HTTP + Fastly Edge)
                                Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                    listOf("443", "8443", "2053", "2083", "80", "8080", "2499").forEach { pChip ->
                                        val pSel = cleanIpPort == pChip
                                        Surface(
                                            color = if (pSel) Color(0xFF024F4D) else AppTheme.ConfigCardBg,
                                            shape = RoundedCornerShape(7.dp),
                                            border = androidx.compose.foundation.BorderStroke(0.8.dp, if (pSel) hubAccent else AppTheme.ConfigCardBorder),
                                            modifier = Modifier.clickable { cleanIpPort = pChip }
                                        ) {
                                            Text(":$pChip", color = if (pSel) Color.White else AppTheme.GrayMuted, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp))
                                        }
                                    }
                                }
                                OutlinedTextField(value = customCidrInput, onValueChange = { customCidrInput = it }, label = { Text(if (isFa) "رنج CIDR یا IP دلخواه (اختیاری)" else "Custom CIDR / IP list (optional)", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text(if (isFa) "تایید واقعی HTTPing + تشخیص دیتاسنتر (Colo)" else "Real HTTPing + Datacenter Colo Verification", color = AppTheme.GrayLight, fontSize = 10.5.sp, modifier = Modifier.weight(1f))
                                    Switch(checked = cdnHttpingEnabled, onCheckedChange = { cdnHttpingEnabled = it }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF024F4D)))
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text(if (isFa) "تست سرعت دانلود واقعی (Mbps) روی ۶ آی‌پی برتر" else "Real Download Speed Benchmark (Mbps) on top 6 IPs", color = AppTheme.GrayLight, fontSize = 10.5.sp, modifier = Modifier.weight(1f))
                                    Switch(checked = verifyDlSpeed, onCheckedChange = { verifyDlSpeed = it }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF024F4D)))
                                }
                                val editableConfigs = remember(servers.toList()) { servers.filter { !it.isVipLocked } }
                                if (editableConfigs.isNotEmpty()) {
                                    Surface(
                                        color = AppTheme.ConfigCardBg,
                                        shape = RoundedCornerShape(9.dp),
                                        border = androidx.compose.foundation.BorderStroke(0.85.dp, Color(0xFF2DD4BF).copy(alpha = 0.45f)),
                                        modifier = Modifier.fillMaxWidth().clickable { showTargetPicker = !showTargetPicker }
                                    ) {
                                        Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(if (isFa) "\u06a9\u0627\u0646\u0641\u06cc\u06af \u0647\u062f\u0641 \u0628\u0631\u0627\u06cc \u0627\u0639\u0645\u0627\u0644 \u0622\u06cc\u200c\u067e\u06cc (Use):" else "Target Config for Use / Apply:", color = AppTheme.GrayMuted, fontSize = 9.sp)
                                                Text("${activeServer?.countryFlag ?: ""} ${activeServer?.name ?: "---"} (${activeServer?.protocol ?: ""})", color = Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.ExtraBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                            }
                                            Text(if (showTargetPicker) "\u25b2" else "\u25bc", color = Color(0xFF2DD4BF), fontSize = 11.sp)
                                        }
                                    }
                                    if (showTargetPicker) {
                                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                            editableConfigs.forEach { srv ->
                                                val sel = srv.id == activeServer?.id
                                                Surface(
                                                    color = if (sel) Color(0xFF024F4D) else AppTheme.ConfigCardBg,
                                                    shape = RoundedCornerShape(7.dp),
                                                    border = androidx.compose.foundation.BorderStroke(0.8.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder),
                                                    modifier = Modifier.clickable { targetConfigId = srv.id; showTargetPicker = false }
                                                ) {
                                                    Text("${srv.countryFlag} ${srv.name.take(18)}", color = if (sel) Color.White else AppTheme.GrayLight, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp))
                                                }
                                            }
                                        }
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Text(if (isFa) "\u062a\u0633\u062a \u0645\u0633\u062a\u0642\u06cc\u0645 \u0631\u0648\u06cc \u06a9\u0627\u0646\u0641\u06cc\u06af \u0627\u0646\u062a\u062e\u0627\u0628\u200c\u0634\u062f\u0647" else "Verify directly on target config", color = AppTheme.GrayLight, fontSize = 10.5.sp, modifier = Modifier.weight(1f))
                                        Switch(checked = testOnSelectedCfg, onCheckedChange = { testOnSelectedCfg = it }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF024F4D)))
                                    }
                                }
                                if (isScanningCdn) {
                                    LiveScanProgressStrip(cdnProgTested, cdnProgTotal, cdnProgFound, "CDN Scan") { CleanIpScannerEngine.cancelScan() }
                                } else {
                                    Button(
                                        onClick = {
                                            isScanningCdn = true; cdnProgTested = 0; cdnProgTotal = cdnDepth; cdnProgFound = 0
                                            cdnNodes = emptyList()
                                            cdnResultMsg = if (isFa) "در حال اسکن عمیق..." else "Running deep Clean IP scan..."
                                            val pNum = cleanIpPort.toIntOrNull()?.takeIf { it in 1..65535 } ?: 443
                                            val maxLat = cdnMaxMs.toLongOrNull()?.coerceIn(100L, 4000L) ?: 650L
                                            val cfgToTest = if (testOnSelectedCfg && activeServer != null) ConfigParser.parse(activeServer.rawConfig) else null
                                            val effectiveProviders = if (customCidrInput.isNotBlank() && cdnSelected.isEmpty()) emptySet() else cdnSelected.ifEmpty { setOf("cloudflare") }
                                            scope.launch {
                                                val sum = withContext(Dispatchers.IO) {
                                                    AetherBridge.init(context)
                                                    CleanIpScannerEngine.scanCleanIps(
                                                        cfg = CleanIpScanConfig(
                                                            providers = effectiveProviders,
                                                            customCidrsOrIps = customCidrInput,
                                                            port = pNum,
                                                            pingRounds = cdnRounds,
                                                            maxLatencyMs = maxLat,
                                                            httpingEnabled = cdnHttpingEnabled,
                                                            targetColoFilter = coloFilter,
                                                            testOnConfig = cfgToTest,
                                                            maxCandidates = cdnDepth,
                                                            verifyDownloadSpeed = verifyDlSpeed,
                                                            ipVersion = cdnIpVer
                                                        ),
                                                        onProgress = { t, tot, f, st ->
                                                            scope.launch(Dispatchers.Main) {
                                                                cdnProgTested = t; cdnProgTotal = tot; cdnProgFound = f; cdnResultMsg = st
                                                            }
                                                        },
                                                        onPartialNodes = { liveList ->
                                                            scope.launch(Dispatchers.Main) { cdnNodes = liveList }
                                                        }
                                                    )
                                                }
                                                isScanningCdn = false
                                                cdnNodes = sum.nodes
                                                cdnResultMsg = sum.summaryMessage
                                            }
                                        },
                                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                        shape = RoundedCornerShape(9.dp),
                                        modifier = Modifier.fillMaxWidth().height(42.dp)
                                    ) {
                                        Text(if (isFa) "\u0634\u0631\u0648\u0639 \u0627\u0633\u06a9\u0646 \u0639\u0645\u06cc\u0642 \u0622\u06cc\u200c\u067e\u06cc \u062a\u0645\u06cc\u0632 ($cdnDepth IP)" else "Start Deep Clean IP Scan ($cdnDepth IPs)", color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 12.sp)
                                    }
                                }
                                if (cdnResultMsg.isNotBlank()) {
                                    Text(cdnResultMsg, color = if (cdnResultMsg.startsWith("\u2713")) Color(0xFF4ADE80) else Color(0xFF2DD4BF), fontSize = 10.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                                }
                                if (cdnNodes.isNotEmpty()) {
                                    KpcActionFeedbackButton(
                                        label = if (isFa) "\u06a9\u067e\u06cc \u0647\u0645\u0647 ${cdnNodes.size} \u0622\u06cc\u200c\u067e\u06cc \u062a\u0645\u06cc\u0632" else "Copy All ${cdnNodes.size} Clean IPs",
                                        confirmedLabel = if (isFa) "${cdnNodes.size} \u0622\u06cc\u200c\u067e\u06cc \u06a9\u067e\u06cc \u0634\u062f" else "Copied ${cdnNodes.size} IPs",
                                        icon = Icons.Rounded.ContentCopy,
                                        autoFlash = true,
                                        containerColor = AppTheme.ConfigCardBg,
                                        contentColor = Color(0xFF2DD4BF),
                                        borderColor = AppTheme.ConfigCardBorder,
                                        compact = false,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        val allIps = cdnNodes.joinToString("\n") { it.ip }
                                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                        cm.setPrimaryClip(ClipData.newPlainText("Clean IPs", allIps))
                                        showScannerFeedback(if (isFa) "${cdnNodes.size} \u0622\u06cc\u200c\u067e\u06cc \u06a9\u067e\u06cc \u0634\u062f" else "Copied ${cdnNodes.size} Clean IPs")
                                    }
                                }
                                cdnNodes.forEach { node ->
                                    val isApplied = appliedCleanIpKey == "${activeServer?.id}:${node.ip}:${node.port}"
                                    Surface(
                                        color = if (isApplied) Color(0xFF072924) else AppTheme.ConfigCardBg,
                                        shape = RoundedCornerShape(9.dp),
                                        border = androidx.compose.foundation.BorderStroke(if (isApplied) 1.15.dp else 0.8.dp, if (isApplied) Color(0xFF4ADE80) else AppTheme.ConfigCardBorder),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Row(modifier = Modifier.fillMaxWidth().padding(10.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                val dlBadge = if (node.downloadMbps > 0.1) " • ${String.format(java.util.Locale.US, "%.1f", node.downloadMbps)} Mbps" else ""
                                                Text("${node.ip}:${node.port} ${if (node.colo.isNotBlank()) "[${node.colo}]" else ""}$dlBadge", color = if (isApplied) Color(0xFF4ADE80) else Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                                                val cfgRttText = if (node.configRttMs > 0) " • Cfg: ${node.configRttMs}ms" else ""
                                                Text("RTT: ${node.avgRttMs}ms • Jitter: ${node.jitterMs}ms • Loss: ${(node.lossRate * 100).toInt()}%$cfgRttText", color = AppTheme.GrayMuted, fontSize = 9.3.sp, fontFamily = FontFamily.Monospace)
                                            }
                                            Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                                KpcActionFeedbackButton(
                                                    label = if (isFa) "\u06a9\u067e\u06cc" else "Copy",
                                                    confirmedLabel = if (isFa) "\u06a9\u067e\u06cc \u0634\u062f" else "Copied",
                                                    icon = Icons.Rounded.ContentCopy,
                                                    autoFlash = true,
                                                    containerColor = AppTheme.ActionBtnBg,
                                                    contentColor = Color(0xFF99F6E4),
                                                    borderColor = AppTheme.ActionBtnBorder
                                                ) {
                                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                                    cm.setPrimaryClip(ClipData.newPlainText("Clean IP", node.ip))
                                                    showScannerFeedback(if (isFa) "\u06a9\u067e\u06cc \u0634\u062f: ${node.ip}" else "Copied ${node.ip}")
                                                }
                                                if (activeServer != null && !activeServer.isVipLocked) {
                                                    KpcActionFeedbackButton(
                                                        label = if (isFa) "Use" else "Use",
                                                        confirmedLabel = if (isFa) "\u0627\u0639\u0645\u0627\u0644 \u0634\u062f" else "Active",
                                                        icon = Icons.Rounded.Bolt,
                                                        isConfirmed = isApplied
                                                    ) {
                                                        if (onApplyCleanIpToServerId != null) {
                                                            onApplyCleanIpToServerId(activeServer.id, node.ip, node.port)
                                                        } else {
                                                            onApplyCleanIpToSelected(node.ip, node.port)
                                                        }
                                                        appliedCleanIpKey = "${activeServer.id}:${node.ip}:${node.port}"
                                                        showScannerFeedback(if (isFa) "${node.ip} \u0631\u0648\u06cc ${activeServer.name} \u0627\u0639\u0645\u0627\u0644 \u0634\u062f" else "Applied ${node.ip} -> ${activeServer.name}")
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // === SCANNER 1: ULTRA-DEEP DNS TUNNELING SCANNER ===
                            1 -> {
                                OutlinedTextField(value = dnsTargetDomain, onValueChange = { dnsTargetDomain = it }, label = { Text(if (isFa) "\u062f\u0627\u0645\u0646\u0647 \u062a\u0627\u0646\u0644 (Cloudflare NS Domain)" else "Tunnel Domain (NS)", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                    listOf("Fast" to "Fast (40)", "Deep" to "Deep (120)", "Ultra" to "Ultra (180+)", "Custom" to "CIDR").forEach { (k, l) ->
                                        val sel = dnsScanScope == k
                                        Surface(color = if (sel) Color(0xFF024F4D) else AppTheme.ConfigCardBg, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder), modifier = Modifier.weight(1f).clickable { dnsScanScope = k }) {
                                            Text(l, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.3.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 6.dp))
                                        }
                                    }
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                    listOf("ns" to "NS", "txt" to "TXT", "cname" to "CNAME", "a" to "A", "srv" to "SRV").forEach { (rk, rl) ->
                                        val sel = dnsRecordType == rk
                                        Surface(color = if (sel) Color(0xFF024F4D) else AppTheme.ConfigCardBg, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder), modifier = Modifier.weight(1f).clickable { dnsRecordType = rk }) {
                                            Text(rl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 5.5.dp))
                                        }
                                    }
                                }
                                if (dnsScanScope == "Custom") {
                                    OutlinedTextField(value = dnsCustomCidrs, onValueChange = { dnsCustomCidrs = it }, label = { Text(if (isFa) "\u0644\u06cc\u0633\u062a \u0631\u0646\u062c CIDR \u06cc\u0627 IP" else "Custom CIDRs or DNS IPs", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                                }
                                if (isScanningDns) {
                                    LiveScanProgressStrip(dnsProgTested, dnsProgTotal, dnsProgFound, "DNS Scan") { DnsTunnelLocalProxy.cancelDeepDnsScan() }
                                } else {
                                    Button(
                                        onClick = {
                                            val dnsTargetCap = when (dnsScanScope) {
                                                "Fast" -> 45
                                                "Deep" -> 125
                                                "Ultra" -> 190
                                                else -> 120
                                            }
                                            isScanningDns = true; dnsProgTested = 0; dnsProgTotal = dnsTargetCap; dnsProgFound = 0
                                            dnsNodes = emptyList()
                                            dnsScanMsg = if (isFa) "در حال اسکن عمیق DNS..." else "Running Deep DNS Tunneling scan..."
                                            scope.launch {
                                                val sum = withContext(Dispatchers.IO) {
                                                    DnsTunnelLocalProxy.scanDeepDnsTunnelResolvers(
                                                        config = ParsedConfig(protocol = "stormdns", server = dnsTargetDomain.trim(), serviceName = dnsRecordType),
                                                        scanScope = dnsScanScope,
                                                        customCandidates = dnsCustomCidrs,
                                                        maxCandidates = dnsTargetCap
                                                    ) { t, tot, f ->
                                                        scope.launch(Dispatchers.Main) { dnsProgTested = t; dnsProgTotal = tot; dnsProgFound = f }
                                                    }
                                                }
                                                isScanningDns = false
                                                dnsNodes = sum.nodes
                                                dnsScanMsg = sum.summaryMessage
                                            }
                                        },
                                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                        shape = RoundedCornerShape(9.dp),
                                        modifier = Modifier.fillMaxWidth().height(42.dp)
                                    ) {
                                        Text(if (isFa) "\u0634\u0631\u0648\u0639 \u0627\u0633\u06a9\u0646 \u0639\u0645\u06cc\u0642 DNS ($dnsScanScope • ${dnsRecordType.uppercase()})" else "Run Deep DNS Scan ($dnsScanScope • ${dnsRecordType.uppercase()})", color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 11.5.sp)
                                    }
                                }
                                if (dnsScanMsg.isNotBlank()) {
                                    Text(dnsScanMsg, color = if (dnsScanMsg.startsWith("\u2713")) Color(0xFF4ADE80) else Color(0xFFFCA5A5), fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                                }
                                if (dnsNodes.isNotEmpty()) {
                                    val topList = dnsNodes.take(8).joinToString(",") { it.endpoint }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        KpcActionFeedbackButton(
                                            label = if (isFa) "\u06a9\u067e\u06cc \u06f8 DNS \u0628\u0631\u062a\u0631" else "Copy Top 8",
                                            confirmedLabel = if (isFa) "\u06a9\u067e\u06cc \u0634\u062f" else "Copied",
                                            icon = Icons.Rounded.ContentCopy,
                                            autoFlash = true,
                                            containerColor = AppTheme.ConfigCardBg,
                                            contentColor = Color(0xFF2DD4BF),
                                            borderColor = AppTheme.ConfigCardBorder,
                                            compact = false,
                                            modifier = Modifier.weight(1f)
                                        ) {
                                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                            cm.setPrimaryClip(ClipData.newPlainText("DNS Resolvers", topList))
                                            showScannerFeedback(if (isFa) "\u06f8 \u0633\u0631\u0648\u0631 DNS \u06a9\u067e\u06cc \u0634\u062f" else "Copied Top 8 DNS resolvers")
                                        }
                                        if (activeServer != null) {
                                            KpcActionFeedbackButton(
                                                label = if (isFa) "\u0627\u0639\u0645\u0627\u0644 \u0631\u0648\u06cc \u06a9\u0627\u0646\u0641\u06cc\u06af" else "Use on Config",
                                                confirmedLabel = if (isFa) "\u0627\u0639\u0645\u0627\u0644 \u0634\u062f" else "Applied",
                                                icon = Icons.Rounded.Bolt,
                                                isConfirmed = appliedDnsState,
                                                compact = false,
                                                modifier = Modifier.weight(1f)
                                            ) {
                                                onApplyDnsToSelected(topList)
                                                appliedDnsState = true
                                                showScannerFeedback(if (isFa) "DNS\u0647\u0627 \u0631\u0648\u06cc \u0633\u0631\u0648\u0631 \u0627\u0639\u0645\u0627\u0644 \u0634\u062f" else "Applied DNS resolvers to config")
                                            }
                                        }
                                    }
                                    dnsNodes.forEach { d ->
                                        Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(8.dp), border = androidx.compose.foundation.BorderStroke(0.75.dp, if (d.tunnelVerified) Color(0x6634D399) else AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                            Row(modifier = Modifier.fillMaxWidth().padding(10.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                Text("${d.endpoint}  •  ${d.rttMs}ms", color = if (d.tunnelVerified) Color(0xFF4ADE80) else Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                                Text("[${d.statusTag}] Loss ${(d.lossRate * 100).toInt()}%", color = AppTheme.GrayMuted, fontSize = 9.5.sp, fontFamily = FontFamily.Monospace)
                                            }
                                        }
                                    }
                                }
                            }

                            // === SCANNER 2: DEEP WARP / MASQUE ENDPOINT SCANNER ===
                            2 -> {
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(false to "WARP UDP (2408/854..)", true to "MASQUE TLS/H2 (443)").forEach { (h2, lbl) ->
                                        val sel = warpIsH2 == h2
                                        Surface(color = if (sel) Color(0xFF024F4D) else AppTheme.ConfigCardBg, shape = RoundedCornerShape(7.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder), modifier = Modifier.weight(1f).clickable { warpIsH2 = h2 }) {
                                            Text(lbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 7.dp))
                                        }
                                    }
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("IPv4", "IPv6", "IPv4/IPv6").forEach { iv ->
                                        val sel = warpIpVer == iv
                                        Surface(color = if (sel) Color(0xFF024F4D) else AppTheme.ConfigCardBg, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder), modifier = Modifier.weight(1f).clickable { warpIpVer = iv }) {
                                            Text(iv, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 6.dp))
                                        }
                                    }
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(Triple("Fast", 36, "Fast (36)"), Triple("Validated", 84, "Deep (84)"), Triple("Ultra", 150, "Ultra (150)")).forEach { (m, dCnt, lbl) ->
                                        val sel = warpScanMode == m
                                        Surface(color = if (sel) Color(0xFF024F4D) else AppTheme.ConfigCardBg, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder), modifier = Modifier.weight(1f).clickable { warpScanMode = m; warpDepth = dCnt }) {
                                            Text(lbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 6.dp))
                                        }
                                    }
                                }
                                if (warpIsH2) {
                                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        val sniList = AetherBridge.parseExtraMasqueSnis(warpMasqueSni)
                                        AetherBridge.MASQUE_SNI_PRESETS.take(6).forEach { sPreset ->
                                            val sel = sniList.any { it.equals(sPreset, true) }
                                            KpcModernSelectChip(
                                                label = sPreset,
                                                selected = sel,
                                                onClick = {
                                                    val next = if (sel) sniList.filterNot { it.equals(sPreset, true) } else (sniList + sPreset).distinct()
                                                    warpMasqueSni = next.joinToString(", ").ifBlank { "www.cloudflare.com" }
                                                }
                                            )
                                        }
                                    }
                                    OutlinedTextField(
                                        value = warpMasqueSni,
                                        onValueChange = { warpMasqueSni = it },
                                        label = { Text(if (isFa) "SNI \u0627\u0636\u0627\u0641\u06cc MASQUE (\u062a\u06a9\u06cc \u06cc\u0627 \u0686\u0646\u062f\u062a\u0627\u06cc\u06cc \u0628\u0627 \u06a9\u0627\u0645\u0627)" else "MASQUE Extra SNI (single or comma-separated)", fontSize = 9.5.sp) },
                                        singleLine = true,
                                        modifier = Modifier.fillMaxWidth(),
                                        colors = tfColors()
                                    )
                                }
                                if (isScanningWarp) {
                                    LiveScanProgressStrip(warpProgTested, warpProgTotal, warpProgFound, "WARP/H2") { AetherBridge.cancelEndpointScan() }
                                } else {
                                    Button(
                                        onClick = {
                                            isScanningWarp = true; warpProgTested = 0; warpProgTotal = warpDepth; warpProgFound = 0
                                            warpEndpoints = emptyList()
                                            warpMsg = if (isFa) "در حال تست واقعی..." else "Probing WARP/MASQUE endpoints..."
                                            scope.launch {
                                                val res = withContext(Dispatchers.IO) {
                                                    AetherBridge.scanCloudflareEndpoints(
                                                        context = context,
                                                        options = AetherScanOptions(scanMode = warpScanMode, ipVersion = warpIpVer),
                                                        isH2OrMasque = warpIsH2,
                                                        sni = warpMasqueSni.ifBlank { "www.cloudflare.com" },
                                                        maxCandidates = warpDepth
                                                    ) { t, tot, f ->
                                                        scope.launch(Dispatchers.Main) { warpProgTested = t; warpProgTotal = tot; warpProgFound = f }
                                                    }
                                                }
                                                isScanningWarp = false
                                                warpMsg = res.message
                                                warpEndpoints = res.topEndpoints
                                            }
                                        },
                                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                        shape = RoundedCornerShape(9.dp),
                                        modifier = Modifier.fillMaxWidth().height(42.dp)
                                    ) {
                                        Text(if (isFa) "\u0634\u0631\u0648\u0639 \u0627\u0633\u06a9\u0646 \u0639\u0645\u06cc\u0642 WARP / MASQUE ($warpDepth)" else "Start Deep WARP/MASQUE Scan ($warpDepth)", color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 11.5.sp)
                                    }
                                }
                                if (warpMsg.isNotBlank()) Text(warpMsg, color = Color(0xFF2DD4BF), fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                                warpEndpoints.forEach { (ep, rtt) ->
                                    val isWarpUsed = appliedWarpEpKey == ep
                                    Surface(
                                        color = if (isWarpUsed) Color(0xFF072924) else AppTheme.ConfigCardBg,
                                        shape = RoundedCornerShape(8.dp),
                                        border = androidx.compose.foundation.BorderStroke(if (isWarpUsed) 1.1.dp else 0.75.dp, if (isWarpUsed) Color(0xFF4ADE80) else AppTheme.ConfigCardBorder),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Row(modifier = Modifier.fillMaxWidth().padding(9.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                            Text("$ep • ${rtt}ms", color = Color(0xFF4ADE80), fontSize = 11.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                            Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                                KpcActionFeedbackButton(
                                                    label = if (isFa) "\u06a9\u067e\u06cc" else "Copy",
                                                    confirmedLabel = if (isFa) "\u06a9\u067e\u06cc \u0634\u062f" else "Copied",
                                                    icon = Icons.Rounded.ContentCopy,
                                                    autoFlash = true,
                                                    containerColor = AppTheme.ActionBtnBg,
                                                    contentColor = Color(0xFF99F6E4),
                                                    borderColor = AppTheme.ActionBtnBorder
                                                ) {
                                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                                    cm.setPrimaryClip(ClipData.newPlainText("WARP Endpoint", ep))
                                                    showScannerFeedback(if (isFa) "\u06a9\u067e\u06cc \u0634\u062f: $ep" else "Copied $ep")
                                                }
                                                if (activeServer != null && !activeServer.isVipLocked) {
                                                    val h = ep.substringBeforeLast(":").removeSurrounding("[", "]")
                                                    val p = ep.substringAfterLast(":").toIntOrNull() ?: 443
                                                    KpcActionFeedbackButton(
                                                        label = "Use",
                                                        confirmedLabel = if (isFa) "\u0627\u0639\u0645\u0627\u0644 \u0634\u062f" else "Active",
                                                        icon = Icons.Rounded.Bolt,
                                                        isConfirmed = isWarpUsed
                                                    ) {
                                                        if (onApplyCleanIpToServerId != null) onApplyCleanIpToServerId(activeServer.id, h, p)
                                                        else onApplyCleanIpToSelected(h, p)
                                                        appliedWarpEpKey = ep
                                                        showScannerFeedback(if (isFa) "$ep \u0627\u0639\u0645\u0627\u0644 \u0634\u062f" else "Applied $ep")
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // === SCANNER 3: PORTS, TLS/ECH & REALITY SNI FINDER ===
                            3 -> {
                                OutlinedTextField(value = portTargetHost, onValueChange = { portTargetHost = it }, label = { Text(if (isFa) "\u0622\u06cc\u200c\u067e\u06cc \u06cc\u0627 \u062f\u0627\u0645\u0646\u0647 \u0647\u062f\u0641" else "Target Host / IP", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                                Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                    listOf(
                                        "Proxy/CDN" to "22,53,80,443,853,2053,2083,2087,2096,8080,8443,10808,51820",
                                        "Web/Mail" to "21,22,25,53,80,110,143,443,465,587,993,995,3306,8080,8443",
                                        "Xray/Panel" to "22,80,443,1194,2053,2083,2096,3128,4443,8443,10000,20530,51820",
                                        "Range 1-100" to "1-100"
                                    ).forEach { (pTitle, pList) ->
                                        Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.75.dp, AppTheme.ConfigCardBorder), modifier = Modifier.clickable { customPortsText = pList }) {
                                            Text(pTitle, color = Color(0xFF2DD4BF), fontSize = 9.5.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp))
                                        }
                                    }
                                }
                                OutlinedTextField(value = customPortsText, onValueChange = { customPortsText = it }, label = { Text(if (isFa) "\u067e\u0648\u0631\u062a\u200c\u0647\u0627 \u06cc\u0627 \u0631\u0646\u062c (\u062a\u0627 120 \u067e\u0648\u0631\u062a\u060c \u0645\u062b\u0644\u0627\u064b 80,443,2050-2100)" else "Ports or range (up to 120, e.g. 80,443,2050-2100)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                                OutlinedTextField(value = tlsSniInput, onValueChange = { tlsSniInput = it }, label = { Text(if (isFa) "\u062f\u0627\u0645\u0646\u0647 SNI \u0628\u0631\u0627\u06cc \u062a\u0633\u062a TLS / ECH" else "SNI for TLS / ECH Probe", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                                if (isScanningPorts) {
                                    LiveScanProgressStrip(portProgTested, portProgTotal, portProgFound, "Port / SNI") { NetworkScannerEngine.cancelPortOrSniScan() }
                                } else {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Button(
                                            onClick = {
                                                if (portTargetHost.isNotBlank()) {
                                                    val ports = parsePortsExpression(customPortsText).ifEmpty { NetworkScannerEngine.COMMON_PROXY_PORTS }
                                                    isScanningPorts = true; portProgTested = 0; portProgTotal = ports.size; portProgFound = 0
                                                    portResults = emptyList()
                                                    scope.launch {
                                                        val pRes = withContext(Dispatchers.IO) {
                                                            NetworkScannerEngine.scanPorts(portTargetHost, ports) { t, tot, o ->
                                                                scope.launch(Dispatchers.Main) { portProgTested = t; portProgTotal = tot; portProgFound = o }
                                                            }
                                                        }
                                                        portResults = pRes
                                                        isScanningPorts = false
                                                    }
                                                }
                                            },
                                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                            shape = RoundedCornerShape(8.dp),
                                            modifier = Modifier.weight(1f)
                                        ) {
                                            Text(if (isFa) "اسکن پورت" else "Scan Ports", color = Color.White, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                                        }
                                        Button(
                                            onClick = {
                                                if (portTargetHost.isNotBlank()) {
                                                    isScanningPorts = true; portProgTested = 0; portProgTotal = 1; portProgFound = 0
                                                    val parsedPorts = parsePortsExpression(customPortsText)
                                                    val firstPort = parsedPorts.firstOrNull { it in setOf(443, 8443, 2053, 2083, 2087, 2096, 853, 4443) }
                                                        ?: parsedPorts.firstOrNull()
                                                        ?: 443
                                                    scope.launch {
                                                        val tRes = withContext(Dispatchers.IO) { NetworkScannerEngine.inspectTlsAndEch(portTargetHost, firstPort, tlsSniInput) }
                                                        tlsResult = tRes
                                                        isScanningPorts = false
                                                    }
                                                }
                                            },
                                            colors = ButtonDefaults.buttonColors(containerColor = AppTheme.ConfigCardBg),
                                            shape = RoundedCornerShape(8.dp),
                                            modifier = Modifier.weight(1f)
                                        ) {
                                            Text("TLS / ECH", color = Color(0xFF2DD4BF), fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                                        }
                                        Button(
                                            onClick = {
                                                val extras = customRealitySniList.split(",", "\n", " ").map { it.trim() }.filter { it.contains(".") }
                                                isScanningPorts = true; portProgTested = 0; portProgTotal = 15 + extras.size; portProgFound = 0
                                                scope.launch {
                                                    val rList = withContext(Dispatchers.IO) {
                                                        NetworkScannerEngine.scanRealitySniTargets(extras) { t, tot, o ->
                                                            scope.launch(Dispatchers.Main) { portProgTested = t; portProgTotal = tot; portProgFound = o }
                                                        }
                                                    }
                                                    realityResults = rList
                                                    isScanningPorts = false
                                                }
                                            },
                                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF4C1D95)),
                                            shape = RoundedCornerShape(8.dp),
                                            modifier = Modifier.weight(1.1f)
                                        ) {
                                            Text("Reality SNI", color = Color.White, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                                        }
                                    }
                                }
                                OutlinedTextField(value = customRealitySniList, onValueChange = { customRealitySniList = it }, label = { Text(if (isFa) "\u062f\u0627\u0645\u0646\u0647\u200c\u0647\u0627\u06cc \u0627\u0636\u0627\u0641\u06cc \u0628\u0631\u0627\u06cc Reality SNI (\u0627\u062e\u062a\u06cc\u0627\u0631\u06cc)" else "Extra custom domains for Reality SNI Finder (optional)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())

                                tlsResult?.let { tr ->
                                    Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(9.dp), border = androidx.compose.foundation.BorderStroke(0.9.dp, if (tr.success) Color(0xFF2DD4BF) else Color(0xFFF87171)), modifier = Modifier.fillMaxWidth()) {
                                        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                            if (tr.success) {
                                                Text("OK TLS: ${tr.rttMs}ms • ${tr.tlsProtocol} • ALPN=${tr.alpn}", color = Color(0xFF4ADE80), fontSize = 10.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                                Text("Cipher: ${tr.cipherSuite}", color = AppTheme.GrayLight, fontSize = 9.5.sp, fontFamily = FontFamily.Monospace)
                                                Text("Subject: ${tr.certSubject}", color = AppTheme.GrayMuted, fontSize = 9.5.sp, fontFamily = FontFamily.Monospace)
                                                Text("SHA256: ${tr.sha256Pin.take(40)}...", color = Color(0xFF93C5FD), fontSize = 9.5.sp, fontFamily = FontFamily.Monospace)
                                                Text("ECH(65): ${if (tr.echSupported) "Supported" else "Not advertised"} (${tr.echInfo})", color = if (tr.echSupported) Color(0xFF4ADE80) else Color(0xFFFBBF24), fontSize = 9.5.sp, fontFamily = FontFamily.Monospace)
                                            } else {
                                                Text("ERR TLS Failed: ${tr.error}", color = Color(0xFFFCA5A5), fontSize = 10.5.sp, fontFamily = FontFamily.Monospace)
                                            }
                                        }
                                    }
                                }
                                if (realityResults.isNotEmpty()) {
                                    Text(if (isFa) "\u0646\u062a\u0627\u06cc\u062c \u06cc\u0627\u0628\u0646\u062f\u0647 SNI \u0631\u06cc\u0627\u0644\u06cc\u062a\u06cc (\u0644\u0645\u0633 \u0628\u0631\u0627\u06cc \u06a9\u067e\u06cc):" else "Reality SNI Finder Results (tap to copy):", color = Color(0xFFC084FC), fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                                    realityResults.forEach { rr ->
                                        val col = when {
                                            rr.scoreLabel == "EXCELLENT" -> Color(0xFF4ADE80)
                                            rr.scoreLabel.startsWith("GOOD") || rr.scoreLabel.startsWith("OK") -> Color(0xFF2DD4BF)
                                            else -> Color(0xFFF87171)
                                        }
                                        val isCopiedSni = copiedRealitySni == rr.domain
                                        Surface(
                                            color = if (isCopiedSni) Color(0xFF072924) else AppTheme.ConfigCardBg,
                                            shape = RoundedCornerShape(7.dp),
                                            border = androidx.compose.foundation.BorderStroke(if (isCopiedSni) 1.1.dp else 0.75.dp, if (isCopiedSni) Color(0xFF4ADE80) else col.copy(alpha = 0.45f)),
                                            modifier = Modifier.fillMaxWidth().clickable {
                                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                                cm.setPrimaryClip(ClipData.newPlainText("Reality SNI", rr.domain))
                                                copiedRealitySni = rr.domain
                                                showScannerFeedback("Copied SNI: ${rr.domain}")
                                            }
                                        ) {
                                            Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 7.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                Column(modifier = Modifier.weight(1f)) {
                                                    Text("${if (isCopiedSni) "\u2713 " else ""}${rr.domain}", color = if (isCopiedSni) Color(0xFF4ADE80) else AppTheme.GrayLight, fontSize = 10.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                                    Text("${rr.tlsVersion} • ${rr.alpn}${if (rr.echSupported) " • ECH" else ""}", color = AppTheme.GrayMuted, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                                                }
                                                Text(if (rr.reachable) "${rr.rttMs}ms [${rr.scoreLabel}]" else "BLOCKED", color = col, fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                                            }
                                        }
                                    }
                                }
                                portResults.forEach { pr ->
                                    Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.65.dp, if (pr.isOpen) Color(0xFF34D399) else AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                        Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 6.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                                            Text("${if (pr.isOpen) "OPEN" else "CLOSED"}  ${pr.port}/tcp (${pr.serviceHint})", color = if (pr.isOpen) Color(0xFF4ADE80) else AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                            Text(if (pr.isOpen) "${pr.rttMs}ms ${pr.banner}" else "--", color = Color(0xFF2DD4BF), fontSize = 9.5.sp, fontFamily = FontFamily.Monospace, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        }
                                    }
                                }
                            }

                            // === SCANNER 4: BROWSERLEAKS-GRADE AUDIT & DEEP RDAP WHOIS ===
                            4 -> {
                                @Composable
                                fun AuditKvRow(k: String, v: String, valCol: Color = AppTheme.GrayLight) {
                                    if (v.isBlank()) return
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.Top) {
                                        Text(k, color = AppTheme.GrayMuted, fontSize = 9.8.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.width(106.dp))
                                        Text(v, color = valCol, fontSize = 10.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                                    }
                                }

                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(
                                        0 to (if (isFa) "\u0622\u062f\u06cc\u062a \u06a9\u0627\u0645\u0644 (BrowserLeaks)" else "Privacy Audit (BrowserLeaks)"),
                                        1 to (if (isFa) "\u062c\u0633\u062a\u062c\u0648\u06cc \u0639\u0645\u06cc\u0642 WHOIS / RDAP" else "Deep WHOIS & RDAP")
                                    ).forEach { (id, lbl) ->
                                        val sel = auditSubTab == id
                                        Surface(
                                            color = if (sel) Color(0xFF024F4D) else AppTheme.ConfigCardBg,
                                            shape = RoundedCornerShape(8.dp),
                                            border = androidx.compose.foundation.BorderStroke(0.9.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder),
                                            modifier = Modifier.weight(1f).clickable { auditSubTab = id }
                                        ) {
                                            Text(lbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 8.dp, horizontal = 4.dp))
                                        }
                                    }
                                }

                                if (auditSubTab == 0) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Button(
                                            onClick = {
                                                if (!isRunningLeak) {
                                                    isRunningLeak = true
                                                    scope.launch {
                                                        val r = withContext(Dispatchers.IO) { NetworkScannerEngine.runLeakAndPoisonDiagnostic(context) }
                                                        leakResult = r
                                                        isRunningLeak = false
                                                    }
                                                }
                                            },
                                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                            shape = RoundedCornerShape(9.dp),
                                            modifier = Modifier.weight(1.4f).height(42.dp)
                                        ) {
                                            Text(
                                                text = if (isRunningLeak) (if (isFa) "\u062f\u0631 \u062d\u0627\u0644 \u0622\u062f\u06cc\u062a IP / DNS / TLS / \u06f1\u06f2 \u0633\u0631\u0648\u06cc\u0633..." else "Running Full Privacy Audit...")
                                                else (if (isFa) "\u0634\u0631\u0648\u0639 \u0622\u062f\u06cc\u062a \u062c\u0627\u0645\u0639 (IP • DNS • TLS • Leak)" else "Run Full BrowserLeaks Audit"),
                                                color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 11.sp
                                            )
                                        }
                                        leakResult?.let { lr ->
                                            KpcActionFeedbackButton(
                                                label = if (isFa) "\u06a9\u067e\u06cc" else "Copy",
                                                confirmedLabel = if (isFa) "\u06a9\u067e\u06cc \u0634\u062f" else "Copied",
                                                icon = Icons.Rounded.ContentCopy,
                                                autoFlash = true,
                                                containerColor = AppTheme.ConfigCardBg,
                                                contentColor = Color(0xFF2DD4BF),
                                                borderColor = AppTheme.ConfigCardBorder,
                                                compact = false,
                                                modifier = Modifier.weight(0.6f).height(42.dp)
                                            ) {
                                                val rep = buildString {
                                                    appendLine("=== KeepConnect Privacy Audit (Score: ${lr.privacyScore}/100) ===")
                                                    appendLine("Direct ISP : ${lr.directIpv4} | ${lr.directLocation} | ${lr.directIsp}")
                                                    appendLine("VPN Exit   : ${lr.vpnExitIpv4} | ${lr.vpnExitLocation} | ${lr.vpnExitIsp} (${lr.vpnExitAsn})")
                                                    appendLine("Exit IPv6  : ${lr.vpnExitIpv6} (${lr.ipv6Verdict})")
                                                    appendLine("DNS Leak   : ${lr.dnsLeakVerdict} -> ${lr.dnsLeakServers.joinToString { "${it.ip}(${it.geoIsp})" }}")
                                                    appendLine("ISP Poison : ${lr.poisonedResponse}")
                                                    appendLine("TLS/HTTP   : ${lr.tlsVersion} | ${lr.httpVersion} | KEX=${lr.keyExchange} | Colo=${lr.cfColo}")
                                                    appendLine("Headers    : ${lr.proxyHeadersLeaked}")
                                                }
                                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                                cm.setPrimaryClip(ClipData.newPlainText("KeepConnect Audit", rep))
                                                showScannerFeedback(if (isFa) "\u06af\u0632\u0627\u0631\u0634 \u06a9\u0627\u0645\u0644 \u06a9\u067e\u06cc \u0634\u062f" else "Full Audit report copied")
                                            }
                                        }
                                    }

                                    leakResult?.let { lr ->
                                        val scoreCol = when {
                                            lr.privacyScore >= 80 -> Color(0xFF4ADE80)
                                            lr.privacyScore >= 50 -> Color(0xFFFBBF24)
                                            else -> Color(0xFFF87171)
                                        }
                                        // 1. Privacy Score Summary Banner
                                        Surface(
                                            color = AppTheme.ConfigCardBg,
                                            shape = RoundedCornerShape(11.dp),
                                            border = androidx.compose.foundation.BorderStroke(1.dp, scoreCol.copy(alpha = 0.55f)),
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Row(modifier = Modifier.fillMaxWidth().padding(12.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                Column(modifier = Modifier.weight(1f)) {
                                                    Text(if (isFa) "\u0627\u0645\u062a\u06cc\u0627\u0632 \u0627\u0645\u0646\u06cc\u062a \u0648 \u062d\u0631\u06cc\u0645 \u062e\u0635\u0648\u0635\u06cc" else "Privacy & Leak Protection Score", color = AppTheme.GrayLight, fontSize = 11.5.sp, fontWeight = FontWeight.ExtraBold)
                                                    Text(
                                                        text = when {
                                                            !lr.vpnActive -> if (isFa) "VPN \u062e\u0627\u0645\u0648\u0634 \u0627\u0633\u062a — \u0627\u062a\u0635\u0627\u0644 \u0645\u0633\u062a\u0642\u06cc\u0645 \u0627\u067e\u0631\u0627\u062a\u0648\u0631" else "VPN Off — Direct ISP Connection"
                                                            lr.isIpMasked -> if (isFa) "IP \u0645\u062d\u0627\u0641\u0638\u062a\u200c\u0634\u062f\u0647 • ${lr.dnsLeakVerdict}" else "IP Protected • ${lr.dnsLeakVerdict}"
                                                            else -> if (isFa) "\u0647\u0634\u062f\u0627\u0631: IP \u0645\u062e\u0641\u06cc \u0646\u0634\u062f\u0647 \u0627\u0633\u062a!" else "Warning: IP Not Masked!"
                                                        },
                                                        color = scoreCol, fontSize = 9.8.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold
                                                    )
                                                }
                                                Surface(color = scoreCol.copy(alpha = 0.16f), shape = RoundedCornerShape(9.dp), border = androidx.compose.foundation.BorderStroke(1.dp, scoreCol)) {
                                                    Text("${lr.privacyScore}/100", color = scoreCol, fontSize = 15.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp))
                                                }
                                            }
                                        }

                                        // 2. IP Intelligence Card (browserleaks.com/ip)
                                        Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(10.dp), border = androidx.compose.foundation.BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                            Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(4.5.dp)) {
                                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                    Text("IP Intelligence & Leak", color = Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.ExtraBold)
                                                    if (lr.vpnExitIpv4.contains(".")) {
                                                        Text(
                                                            text = "WHOIS Exit IP \u203a",
                                                            color = Color(0xFF38BDF8), fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold,
                                                            modifier = Modifier.clickable {
                                                                whoisInput = lr.vpnExitIpv4
                                                                auditSubTab = 1
                                                                isRunningWhois = true
                                                                scope.launch {
                                                                    whoisResult = withContext(Dispatchers.IO) { NetworkScannerEngine.runDeepWhoisLookup(lr.vpnExitIpv4) }
                                                                    isRunningWhois = false
                                                                }
                                                            }
                                                        )
                                                    }
                                                }
                                                val exitFlag = if (lr.vpnExitCountryCode.length == 2) com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji(lr.vpnExitCountryCode) + " " else ""
                                                val directFlag = if (lr.directCountryCode.length == 2) com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji(lr.directCountryCode) + " " else ""
                                                AuditKvRow("VPN Exit IP:", "$exitFlag${lr.vpnExitIpv4}", if (lr.isIpMasked) Color(0xFF4ADE80) else Color(0xFFFBBF24))
                                                AuditKvRow("Exit Location:", lr.vpnExitLocation)
                                                AuditKvRow("Exit ISP/ASN:", "${lr.vpnExitIsp}${if (lr.vpnExitAsn.isNotBlank()) " (${lr.vpnExitAsn})" else ""}", Color(0xFF99F6E4))
                                                AuditKvRow("Organization:", lr.vpnExitOrg)
                                                AuditKvRow("Reverse PTR:", lr.vpnExitPtr, Color(0xFF93C5FD))
                                                AuditKvRow("Timezone:", lr.vpnExitTimezone)
                                                AuditKvRow("Coordinates:", lr.vpnExitCoords)
                                                HorizontalDivider(color = AppTheme.ConfigCardBorder, thickness = 0.6.dp, modifier = Modifier.padding(vertical = 3.dp))
                                                AuditKvRow("Direct ISP:", "$directFlag${lr.directIpv4} (${lr.directIsp})", AppTheme.GrayMuted)
                                                AuditKvRow("Direct Loc:", lr.directLocation, AppTheme.GrayMuted)
                                                AuditKvRow("IPv6 Status:", "${lr.vpnExitIpv6} • ${lr.ipv6Verdict}", if (lr.ipv6Verdict.contains("LEAK")) Color(0xFFF87171) else Color(0xFF38BDF8))
                                            }
                                        }

                                        // 3. DNS Leak Test (browserleaks.com/dns)
                                        Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(10.dp), border = androidx.compose.foundation.BorderStroke(0.85.dp, if (lr.dnsLeakVerdict.contains("LEAK!")) Color(0xFFF87171) else AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                            Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(4.5.dp)) {
                                                Text("DNS Leak & ISP Poisoning Test", color = Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.ExtraBold)
                                                AuditKvRow("DNS Verdict:", lr.dnsLeakVerdict, if (lr.dnsLeakVerdict.contains("LEAK!")) Color(0xFFF87171) else Color(0xFF4ADE80))
                                                lr.dnsLeakServers.forEachIndexed { idx, d ->
                                                    AuditKvRow("Resolver #${idx + 1}:", "${d.ip} • ${d.geoIsp}", Color(0xFF93C5FD))
                                                }
                                                AuditKvRow("ISP Poison:", lr.poisonedResponse, if (lr.isLocalDnsPoisoned) Color(0xFFFBBF24) else Color(0xFF4ADE80))
                                            }
                                        }

                                        // 4. TLS / Post-Quantum KEX / Proxy Headers (browserleaks.com/tls)
                                        Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(10.dp), border = androidx.compose.foundation.BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                            Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(4.5.dp)) {
                                                Text("TLS / HTTP Fingerprint & Headers", color = Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.ExtraBold)
                                                AuditKvRow("TLS / HTTP:", "${lr.tlsVersion}  •  ${lr.httpVersion}", Color(0xFF4ADE80))
                                                AuditKvRow("Key Exchange:", lr.keyExchange, Color(0xFFC084FC))
                                                AuditKvRow("CF Datacenter:", lr.cfColo)
                                                AuditKvRow("Proxy Headers:", lr.proxyHeadersLeaked, if (lr.proxyHeadersLeaked.startsWith("LEAK")) Color(0xFFF87171) else Color(0xFF4ADE80))
                                            }
                                        }

                                        // 5. WebRTC / Local Interfaces Exposure
                                        if (lr.localInterfaces.isNotEmpty()) {
                                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(10.dp), border = androidx.compose.foundation.BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                                Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                                    Text("Local Interfaces / WebRTC Exposure", color = Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.ExtraBold)
                                                    lr.localInterfaces.forEach { iface ->
                                                        AuditKvRow(
                                                            "${iface.name} (MTU ${iface.mtu}):",
                                                            iface.addresses,
                                                            if (iface.isTun) Color(0xFF4ADE80) else AppTheme.GrayLight
                                                        )
                                                    }
                                                }
                                            }
                                        }

                                        // 6. 12-Service Censorship Matrix
                                        val okServices = lr.siteChecks.count { it.second > 0L }
                                        Text(
                                            text = if (isFa) "\u0645\u0627\u062a\u0631\u06cc\u0633 \u062f\u0633\u062a\u0631\u0633\u06cc \u06f1\u06f2 \u0633\u0631\u0648\u06cc\u0633 ($okServices/${lr.siteChecks.size} \u0628\u0627\u0632):" else "12-Service Reachability Matrix ($okServices/${lr.siteChecks.size} Open):",
                                            color = Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.Bold
                                        )
                                        lr.siteChecks.chunked(2).forEach { pair ->
                                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                                pair.forEach { (site, ms) ->
                                                    val ok = ms > 0L
                                                    Surface(
                                                        color = AppTheme.ConfigCardBg,
                                                        shape = RoundedCornerShape(7.dp),
                                                        border = androidx.compose.foundation.BorderStroke(0.75.dp, if (ok) Color(0x554ADE80) else Color(0x55F87171)),
                                                        modifier = Modifier.weight(1f)
                                                    ) {
                                                        Row(modifier = Modifier.padding(horizontal = 9.dp, vertical = 7.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                            Text(site, color = AppTheme.GrayLight, fontSize = 10.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                                                            Text(if (ok) "${ms}ms" else "FAIL", color = if (ok) Color(0xFF4ADE80) else Color(0xFFF87171), fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                                                        }
                                                    }
                                                }
                                                if (pair.size == 1) Spacer(modifier = Modifier.weight(1f))
                                            }
                                        }
                                    }
                                } else {
                                    // === SUB-TAB 1: DEEP WHOIS & RDAP INSPECTOR ===
                                    OutlinedTextField(
                                        value = whoisInput,
                                        onValueChange = { whoisInput = it },
                                        label = { Text(if (isFa) "\u0622\u06cc\u200c\u067e\u06cc \u06cc\u0627 \u062f\u0627\u0645\u0646\u0647 \u0628\u0631\u0627\u06cc WHOIS / RDAP" else "Enter IP or Domain for Deep WHOIS / RDAP", fontSize = 10.sp) },
                                        singleLine = true,
                                        modifier = Modifier.fillMaxWidth(),
                                        colors = tfColors()
                                    )
                                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                        val exitIpChip = leakResult?.vpnExitIpv4?.takeIf { it.contains(".") } ?: TunnelVpnService.connectedIpAddress.takeIf { it.contains(".") }
                                        val directIpChip = leakResult?.directIpv4?.takeIf { it.contains(".") }
                                        val activeSrvChip = if (activeServer?.isVipLocked == true) null else activeServer?.address?.takeUnless { it.isBlank() || it.equals("auto", true) }
                                        listOfNotNull(
                                            exitIpChip?.let { "My Exit IP" to it },
                                            directIpChip?.let { "My Direct IP" to it },
                                            activeSrvChip?.let { "Active Server" to it },
                                            "1.1.1.1" to "1.1.1.1",
                                            "8.8.8.8" to "8.8.8.8"
                                        ).forEach { (chipTitle, targetVal) ->
                                            Surface(
                                                color = AppTheme.ConfigCardBg,
                                                shape = RoundedCornerShape(6.dp),
                                                border = androidx.compose.foundation.BorderStroke(0.75.dp, AppTheme.ConfigCardBorder),
                                                modifier = Modifier.clickable { whoisInput = targetVal }
                                            ) {
                                                Text(chipTitle, color = Color(0xFF2DD4BF), fontSize = 9.5.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp))
                                            }
                                        }
                                    }
                                    Button(
                                        enabled = !isRunningWhois && whoisInput.isNotBlank(),
                                        onClick = {
                                            isRunningWhois = true
                                            val q = whoisInput.trim()
                                            scope.launch {
                                                whoisResult = withContext(Dispatchers.IO) { NetworkScannerEngine.runDeepWhoisLookup(q) }
                                                isRunningWhois = false
                                            }
                                        },
                                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                        shape = RoundedCornerShape(9.dp),
                                        modifier = Modifier.fillMaxWidth().height(42.dp)
                                    ) {
                                        Text(
                                            text = if (isRunningWhois) (if (isFa) "\u062f\u0631 \u062d\u0627\u0644 \u0627\u0633\u062a\u0639\u0644\u0627\u0645 RDAP / WHOIS / DNS..." else "Querying RDAP / WHOIS / DNS...")
                                            else (if (isFa) "\u0627\u0633\u062a\u0639\u0644\u0627\u0645 \u06a9\u0627\u0645\u0644 WHOIS & RDAP" else "Run Deep WHOIS & RDAP Lookup"),
                                            color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 11.5.sp
                                        )
                                    }
                                    whoisResult?.let { wr ->
                                        if (!wr.success) {
                                            Text("ERR: ${wr.error}", color = Color(0xFFFCA5A5), fontSize = 10.5.sp, fontFamily = FontFamily.Monospace)
                                        } else {
                                            val flagStr = if (wr.countryCode.length == 2) com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji(wr.countryCode) + " " else ""
                                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(10.dp), border = androidx.compose.foundation.BorderStroke(0.9.dp, Color(0xFF2DD4BF).copy(alpha = 0.5f)), modifier = Modifier.fillMaxWidth()) {
                                                Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(4.5.dp)) {
                                                    Text("WHOIS & Geolocation — ${wr.query}", color = Color(0xFF2DD4BF), fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
                                                    AuditKvRow("IPv4:", wr.resolvedIpv4, Color(0xFF4ADE80))
                                                    AuditKvRow("IPv6:", wr.resolvedIpv6, Color(0xFF38BDF8))
                                                    AuditKvRow("Reverse PTR:", wr.reverseDnsPtr, Color(0xFF93C5FD))
                                                    AuditKvRow("Country:", "$flagStr${wr.countryName} (${wr.countryCode})")
                                                    AuditKvRow("Region/City:", listOf(wr.region, wr.city, wr.postal).filter { it.isNotBlank() }.joinToString(", "))
                                                    AuditKvRow("Coordinates:", wr.coordinates)
                                                    AuditKvRow("Timezone:", wr.timezone)
                                                    AuditKvRow("ISP:", wr.isp, Color(0xFF99F6E4))
                                                    AuditKvRow("Org / ASN:", listOf(wr.asn, wr.org).filter { it.isNotBlank() }.joinToString(" • "))
                                                    AuditKvRow("Usage Type:", wr.usageType, Color(0xFFFBBF24))
                                                }
                                            }
                                            if (wr.netName.isNotBlank() || wr.cidrRange.isNotBlank() || wr.registry.isNotBlank() || wr.abuseEmail.isNotBlank()) {
                                                Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(10.dp), border = androidx.compose.foundation.BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                                    Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(4.5.dp)) {
                                                        Text("Official RDAP Registry Record", color = Color(0xFFC084FC), fontSize = 11.sp, fontWeight = FontWeight.ExtraBold)
                                                        AuditKvRow("Registry:", wr.registry)
                                                        AuditKvRow("Netname:", wr.netName)
                                                        AuditKvRow("Handle:", wr.netHandle)
                                                        AuditKvRow("CIDR / Range:", wr.cidrRange, Color(0xFF4ADE80))
                                                        AuditKvRow("Created:", wr.createdDate)
                                                        AuditKvRow("Updated:", wr.updatedDate)
                                                        AuditKvRow("Abuse Email:", wr.abuseEmail, Color(0xFFFBBF24))
                                                        AuditKvRow("Status:", wr.statuses)
                                                    }
                                                }
                                            }
                                            if (wr.dnsRecords.isNotEmpty()) {
                                                Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(10.dp), border = androidx.compose.foundation.BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                                    Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                                        Text("DNS Records (DoH 1.1.1.1)", color = Color(0xFF38BDF8), fontSize = 11.sp, fontWeight = FontWeight.ExtraBold)
                                                        wr.dnsRecords.forEach { (rType, rVal) ->
                                                            AuditKvRow("[$rType]", rVal, Color(0xFFE2E8F0))
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // === SCANNER 5: PRO MULTI-STREAM SPEEDTEST ===
                            5 -> {
                                SpeedTestProPanel(
                                    liveSpeed = liveSpeed,
                                    onUpdate = { liveSpeed = it }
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
@Composable
fun VpsAutoDeployDialog(
    onConfigDeployed: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val isFa = AppTheme.isFa
    val scope = rememberCoroutineScope()
    var vpsHost by remember { mutableStateOf("") }
    var sshPort by remember { mutableStateOf("22") }
    var rootPassword by remember { mutableStateOf("") }
    var showPass by remember { mutableStateOf(false) }
    var selectedProto by remember { mutableStateOf(VpsDeployProtocol.VLESS_REALITY) }
    var servicePort by remember { mutableStateOf("443") }
    var sniOrDomain by remember { mutableStateOf("www.cloudflare.com") }
    var useVpnProxy by remember { mutableStateOf(TunnelVpnService.isVpnActive) }
    var isDeploying by remember { mutableStateOf(false) }
    var deployLogs by remember { mutableStateOf("") }
    var deployedUri by remember { mutableStateOf("") }
    var resultMsg by remember { mutableStateOf("") }

    @Composable
    fun tfColors() = kpcSculptedTextFieldColors(Color(0xFF0EA5E9))

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        KpcSculptedBackdrop {
            Column(modifier = Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                KpcSculptedHeaderCard(
                    title = if (isFa) "راه‌انداز خودکار سرور شخصی (VPS)" else "1-Click VPS Auto-Deployer",
                    subtitle = if (isFa) "نصب خودکار روی سرور لینوکس از طریق SSH و ساخت کانفیگ" else "Deploy over SSH & auto-import ready config",
                    icon = Icons.Rounded.RocketLaunch,
                    colorStart = Color(0xFF0EA5E9),
                    colorEnd = Color(0xFF2563EB),
                    onDismiss = onDismiss
                )

                Column(modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(11.dp)) {
                    Settings3DCard(accent = Color(0xFF0EA5E9)) {
                        Settings3DSectionHeader(
                            title = if (isFa) "پروتکل و مشخصات سرور" else "Protocol & Server Credentials",
                            subtitle = if (isFa) "پروتکل خروجی و اطلاعات SSH سرور را وارد کنید" else "Select protocol and enter SSH access",
                            icon = Icons.Rounded.Dns,
                            colorStart = Color(0xFF0EA5E9),
                            colorEnd = Color(0xFF0284C7)
                        )
                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            VpsDeployProtocol.values().forEach { p ->
                                Settings3DKeycap(
                                    label = p.label,
                                    selected = selectedProto == p,
                                    accentStart = Color(0xFF0EA5E9),
                                    accentEnd = Color(0xFF2563EB),
                                    modifier = Modifier.widthIn(min = 96.dp)
                                ) {
                                    selectedProto = p
                                    servicePort = when (p) {
                                        VpsDeployProtocol.MASTERDNS -> "53"
                                        VpsDeployProtocol.AMNEZIAWG -> "51820"
                                        VpsDeployProtocol.OPENVPN -> "1194"
                                        else -> "443"
                                    }
                                    sniOrDomain = when (p) {
                                        VpsDeployProtocol.MASTERDNS -> "v.example.com"
                                        VpsDeployProtocol.HYSTERIA2 -> "bing.com"
                                        else -> "www.cloudflare.com"
                                    }
                                }
                            }
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(value = vpsHost, onValueChange = { vpsHost = it }, label = { Text(if (isFa) "IP یا دامنه VPS" else "VPS IP / Domain", fontSize = 10.sp) }, singleLine = true, shape = RoundedCornerShape(13.dp), modifier = Modifier.weight(1f), colors = tfColors())
                            OutlinedTextField(value = sshPort, onValueChange = { sshPort = it.filter { c -> c.isDigit() }.take(5) }, label = { Text("SSH", fontSize = 10.sp) }, singleLine = true, shape = RoundedCornerShape(13.dp), modifier = Modifier.width(74.dp), colors = tfColors())
                            OutlinedTextField(value = servicePort, onValueChange = { servicePort = it.filter { c -> c.isDigit() }.take(5) }, label = { Text("Port", fontSize = 10.sp) }, singleLine = true, shape = RoundedCornerShape(13.dp), modifier = Modifier.width(82.dp), colors = tfColors())
                        }
                        OutlinedTextField(
                            value = rootPassword,
                            onValueChange = { rootPassword = it },
                            label = { Text(if (isFa) "پسورد Root سرور" else "Server Root Password", fontSize = 10.sp) },
                            singleLine = true,
                            shape = RoundedCornerShape(13.dp),
                            visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
                            trailingIcon = {
                                Text(if (showPass) "🙈" else "👁", fontSize = 14.sp, modifier = Modifier.clickable { showPass = !showPass }.padding(horizontal = 8.dp))
                            },
                            modifier = Modifier.fillMaxWidth(),
                            colors = tfColors()
                        )
                        if (selectedProto != VpsDeployProtocol.AMNEZIAWG && selectedProto != VpsDeployProtocol.OPENVPN) {
                            OutlinedTextField(
                                value = sniOrDomain,
                                onValueChange = { sniOrDomain = it },
                                label = {
                                    Text(
                                        if (selectedProto == VpsDeployProtocol.MASTERDNS) (if (isFa) "دامنه NS کلودفلر (v.domain.com)" else "Cloudflare NS Domain")
                                        else (if (isFa) "دامنه SNI / نقاب (www.cloudflare.com)" else "SNI / Masquerade Domain"),
                                        fontSize = 10.sp
                                    )
                                },
                                singleLine = true,
                                shape = RoundedCornerShape(13.dp),
                                modifier = Modifier.fillMaxWidth(),
                                colors = tfColors()
                            )
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(if (isFa) "عبور اتصال SSH از تانل VPN فعال (پورت 10808)" else "Tunnel SSH through active VPN (127.0.0.1:10808)", color = S3D.textPrimary, fontSize = 11.2.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f).padding(end = 8.dp))
                            Settings3DSwitch(checked = useVpnProxy, accentStart = Color(0xFF0EA5E9), accentEnd = Color(0xFF2563EB), onCheckedChange = { useVpnProxy = it })
                        }

                        KpcSculptedPrimaryButton(
                            label = if (isDeploying) (if (isFa) "در حال نصب روی سرور..." else "Installing on VPS...") else (if (isFa) "نصب خودکار و ساخت کانفیگ" else "Auto-Install & Import Config"),
                            icon = Icons.Rounded.RocketLaunch,
                            colorStart = Color(0xFF0EA5E9),
                            colorEnd = Color(0xFF2563EB),
                            enabled = !isDeploying,
                            isLoading = isDeploying,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            if (!isDeploying) {
                                isDeploying = true
                                deployLogs = ""
                                deployedUri = ""
                                resultMsg = if (isFa) "⏳ در حال اتصال و نصب خودکار..." else "⏳ Deploying on VPS..."
                                val req = VpsDeployRequest(
                                    host = vpsHost,
                                    sshPort = sshPort.toIntOrNull() ?: 22,
                                    rootPassword = rootPassword,
                                    servicePort = servicePort.toIntOrNull() ?: 443,
                                    protocol = selectedProto,
                                    sniOrDomain = sniOrDomain,
                                    useVpnProxy = useVpnProxy
                                )
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        VpsDeployerEngine.deployViaSsh(req) { logLine ->
                                            scope.launch(Dispatchers.Main) {
                                                deployLogs = (deployLogs + logLine + "\n").takeLast(6000)
                                            }
                                        }
                                    }
                                    isDeploying = false
                                    resultMsg = res.message
                                    if (res.success && res.generatedUri.isNotBlank()) {
                                        deployedUri = res.generatedUri
                                        onConfigDeployed(res.generatedUri)
                                    }
                                }
                            }
                        }
                    }

                    if (resultMsg.isNotBlank()) {
                        KpcSculptedWell(accent = if (resultMsg.startsWith("✓")) S3D.emerald else Color(0xFFEF4444)) {
                            Text(resultMsg, color = if (resultMsg.startsWith("✓")) Color(0xFF4ADE80) else Color(0xFFF87171), fontSize = 11.2.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                    if (deployedUri.isNotBlank()) {
                        KpcSculptedWell(
                            accent = S3D.teal,
                            modifier = Modifier.clickable {
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                cm.setPrimaryClip(ClipData.newPlainText("Deployed Config", deployedUri))
                                KpcToast.makeText(context, if (isFa) "لینک کانفیگ کپی شد ✓" else "Config URI copied ✓", Toast.LENGTH_SHORT).show()
                            }
                        ) {
                            Text(deployedUri, color = S3D.teal, fontSize = 10.2.sp, fontFamily = FontFamily.Monospace)
                        }
                    }
                    if (deployLogs.isNotBlank()) {
                        KpcSculptedWell(accent = Color(0xFF0EA5E9)) {
                            Text(deployLogs, color = S3D.textPrimary, fontSize = 9.8.sp, fontFamily = FontFamily.Monospace)
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun GeoAndTrafficDialog(
    servers: List<ServerNode>,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val isFa = AppTheme.isFa
    val scope = rememberCoroutineScope()
    var geoStatus by remember { mutableStateOf(GeoDatUpdater.getGeoStatus(context)) }
    var isUpdatingGeo by remember { mutableStateOf(false) }
    var geoMsg by remember { mutableStateOf("") }
    var iranEnhanced by remember { mutableStateOf(true) }
    var refreshTick by remember { mutableIntStateOf(0) }

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        KpcSculptedBackdrop {
            Column(modifier = Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                KpcSculptedHeaderCard(
                    title = if (isFa) "آپدیت GeoIP و مصرف ترافیک" else "GeoData Updater & Server Traffic",
                    subtitle = if (isFa) "بروزرسانی دیتابیس قوانین و آمار مصرف هر سرور" else "Update routing databases & inspect traffic",
                    icon = Icons.Rounded.DataUsage,
                    colorStart = Color(0xFFF59E0B),
                    colorEnd = Color(0xFFEA580C),
                    onDismiss = onDismiss
                )

                Settings3DCard(accent = Color(0xFFF59E0B)) {
                    Settings3DSectionHeader(
                        title = if (isFa) "فایل‌های GeoIP و Geosite" else "GeoIP & Geosite Databases",
                        subtitle = "${if (isFa) "آخرین بروزرسانی" else "Last Updated"}: ${geoStatus.lastUpdatedText}",
                        icon = Icons.Rounded.Public,
                        colorStart = Color(0xFFF59E0B),
                        colorEnd = Color(0xFFEA580C)
                    )
                    KpcSculptedWell(accent = Color(0xFFF59E0B)) {
                        Text(
                            "geoip.dat: ${geoStatus.geoipSizeText}  •  geosite.dat: ${geoStatus.geositeSizeText}",
                            color = S3D.teal,
                            fontSize = 11.2.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Settings3DKeycap(
                            label = if (isFa) "قوانین کامل ایران" else "Iran Enhanced",
                            subLabel = "CHOCOLATE4U",
                            selected = iranEnhanced,
                            accentStart = Color(0xFFF59E0B),
                            accentEnd = Color(0xFFEA580C),
                            modifier = Modifier.weight(1f)
                        ) { iranEnhanced = true }
                        Settings3DKeycap(
                            label = if (isFa) "استاندارد جهانی" else "Standard Global",
                            subLabel = "LOYALSOLDIER",
                            selected = !iranEnhanced,
                            accentStart = Color(0xFF06B6D4),
                            accentEnd = Color(0xFF0284C7),
                            modifier = Modifier.weight(1f)
                        ) { iranEnhanced = false }
                    }
                    KpcSculptedPrimaryButton(
                        label = if (isUpdatingGeo) (if (isFa) "در حال دانلود..." else "Downloading...") else (if (isFa) "دانلود و آپدیت فایل‌های GeoData" else "Update geoip.dat & geosite.dat"),
                        icon = Icons.Rounded.Download,
                        colorStart = Color(0xFFF59E0B),
                        colorEnd = Color(0xFFEA580C),
                        enabled = !isUpdatingGeo,
                        isLoading = isUpdatingGeo,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        if (!isUpdatingGeo) {
                            isUpdatingGeo = true
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    GeoDatUpdater.updateGeoFiles(context, iranEnhanced) { p ->
                                        scope.launch(Dispatchers.Main) { geoMsg = p }
                                    }
                                }
                                geoStatus = GeoDatUpdater.getGeoStatus(context)
                                geoMsg = res
                                isUpdatingGeo = false
                            }
                        }
                    }
                    if (geoMsg.isNotBlank()) {
                        Text(
                            geoMsg,
                            color = if (geoMsg.startsWith("✓")) Color(0xFF4ADE80) else S3D.cyan,
                            fontSize = 10.2.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    KpcSculptedSecondaryButton(
                        label = if (isFa) "پاکسازی کامل کش‌ها، GeoIP و فایل‌های اضافی" else "Clean All Caches, GeoIP Cache & Temp Files",
                        icon = Icons.Rounded.CleaningServices,
                        accent = Color(0xFFF87171),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        scope.launch {
                            val (cleanMsg, refreshedGeo) = withContext(Dispatchers.IO) {
                                val m = SystemCleanerEngine.cleanAllExtraCaches(context, alsoClearGeoCache = true)
                                m to GeoDatUpdater.getGeoStatus(context)
                            }
                            geoMsg = cleanMsg
                            geoStatus = refreshedGeo
                        }
                    }
                }

                Settings3DCard(accent = Color(0xFF14B8A6), modifier = Modifier.weight(1f)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Settings3DIconOrb(icon = Icons.Rounded.BarChart, colorStart = Color(0xFF14B8A6), colorEnd = Color(0xFF059669), size = 30.dp, iconSize = 16.dp)
                            Text(if (isFa) "مصرف ترافیک ثبت‌شده هر سرور" else "Persistent Traffic Per Server", color = S3D.textPrimary, fontWeight = FontWeight.Black, fontSize = 12.8.sp)
                        }
                        TextButton(onClick = {
                            TunnelMonitorEngine.clearAllTrafficStats(context)
                            refreshTick++
                        }) {
                            Text(if (isFa) "ریست آمار" else "Reset", color = Color(0xFFF87171), fontSize = 10.8.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                    LazyColumn(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                        items(servers, key = { "${it.id}_$refreshTick" }) { srv ->
                            val totalBytes = TunnelMonitorEngine.getServerTrafficBytes(context, srv.id)
                            val rowShape = RoundedCornerShape(12.dp)
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(rowShape)
                                    .background(S3D.wellBg)
                                    .border(0.8.dp, S3D.wellBorderBottom, rowShape)
                                    .padding(horizontal = 11.dp, vertical = 9.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text("${srv.countryFlag} ${srv.name.ifBlank { srv.address }}", color = S3D.textPrimary, fontSize = 11.8.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                                Text(TunnelVpnService.formatBytes(totalBytes), color = Color(0xFF4ADE80), fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                            }
                        }
                    }
                }
            }
        }
    }
}
@Composable
fun LockedStormDnsResolverDialog(
    server: ServerNode,
    onSaveResolvers: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val isFa = AppTheme.isFa
    val scope = rememberCoroutineScope()
    val parsedCfg = remember(server.rawConfig) {
        ConfigParser.parse(server.rawConfig)?.also { ConfigParser.restoreAdvancedFields(it) }
    }
    var resolversText by remember(server.id) {
        mutableStateOf(
            DnsTunnelLocalProxy.formatResolversForDnsTunnel(parsedCfg?.host.orEmpty().ifBlank { "8.8.8.8:53,1.1.1.1:53" })
        )
    }
    var scanScope by remember { mutableStateOf("Deep") }
    var customCidrs by remember { mutableStateOf("") }
    var isScanning by remember { mutableStateOf(false) }
    var statusMsg by remember { mutableStateOf("") }
    var discoveredNodes by remember { mutableStateOf<List<DeepDnsNode>>(emptyList()) }

    @Composable
    fun tfColors() = OutlinedTextFieldDefaults.colors(
        focusedTextColor = AppTheme.GrayLight,
        unfocusedTextColor = AppTheme.GrayLight,
        focusedBorderColor = AppTheme.AccentTeal,
        unfocusedBorderColor = AppTheme.BorderSubtle
    )

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(modifier = Modifier.fillMaxSize(), color = AppTheme.SurfaceCard) {
            Column(
                modifier = Modifier.fillMaxSize().padding(16.dp),
                verticalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (isFa) "🔒 تنظیم و اسکن DNS (${server.name})" else "🔒 DNS Resolver Setup (${server.name})",
                            color = AppTheme.AccentTeal,
                            fontWeight = FontWeight.ExtraBold,
                            fontSize = 14.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = if (isFa) "کانفیگ قفل و محافظت‌شده است • فقط تغییر و اسکن DNS مجاز است" else "Protected config • Only DNS resolver scan & tuning enabled",
                            color = AppTheme.GrayMuted,
                            fontSize = 10.sp
                        )
                    }
                    IconButton(onClick = onDismiss, modifier = Modifier.size(28.dp)) {
                        Icon(Icons.Default.Close, contentDescription = "Close", tint = AppTheme.GrayMuted)
                    }
                }
                HorizontalDivider(color = AppTheme.BorderSubtle, modifier = Modifier.padding(vertical = 8.dp))

                Column(
                    modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedTextField(
                        value = resolversText,
                        onValueChange = { resolversText = it },
                        label = {
                            Text(
                                if (isFa) "سرورهای DNS (مثلاً 8.8.8.8:53,1.1.1.1:53)" else "DNS Resolver(s) (e.g. 8.8.8.8:53,1.1.1.1:53)",
                                fontSize = 10.sp
                            )
                        },
                        trailingIcon = {
                            Surface(
                                color = Color(0xFF024F4D),
                                shape = RoundedCornerShape(5.dp),
                                modifier = Modifier
                                    .padding(end = 6.dp)
                                    .clickable {
                                        resolversText = DnsTunnelLocalProxy.formatResolversForDnsTunnel(resolversText)
                                        KpcToast.makeText(context, if (isFa) "فرمت :53 اعمال شد ✓" else "Formatted :53 ✓", Toast.LENGTH_SHORT).show()
                                    }
                            ) {
                                Text(
                                    text = ":53",
                                    color = Color(0xFF99F6E4),
                                    fontSize = 9.5.sp,
                                    fontWeight = FontWeight.ExtraBold,
                                    fontFamily = FontFamily.Monospace,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 3.dp)
                                )
                            }
                        },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        colors = tfColors()
                    )

                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(
                            "Fast" to (if (isFa) "سریع (۴۰ DNS)" else "Fast (40)"),
                            "Deep" to (if (isFa) "عمیق (۱۱۰+ DNS)" else "Deep (110+)"),
                            "Custom" to (if (isFa) "رنج دلخواه" else "Custom CIDR")
                        ).forEach { (k, lbl) ->
                            val sel = scanScope == k
                            Surface(
                                color = if (sel) Color(0xFF024F4D) else AppTheme.SurfaceDark,
                                shape = RoundedCornerShape(7.dp),
                                border = androidx.compose.foundation.BorderStroke(0.8.dp, if (sel) AppTheme.AccentTeal else AppTheme.BorderSubtle),
                                modifier = Modifier.weight(1f).clickable { scanScope = k }
                            ) {
                                Text(
                                    text = lbl,
                                    color = if (sel) Color.White else AppTheme.GrayMuted,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Bold,
                                    textAlign = TextAlign.Center,
                                    modifier = Modifier.padding(vertical = 7.dp)
                                )
                            }
                        }
                    }

                    if (scanScope == "Custom") {
                        OutlinedTextField(
                            value = customCidrs,
                            onValueChange = { customCidrs = it },
                            label = { Text(if (isFa) "رنج CIDR یا آی‌پی‌های DNS دلخواه" else "Custom CIDRs or DNS IPs", fontSize = 10.sp) },
                            minLines = 2,
                            maxLines = 3,
                            modifier = Modifier.fillMaxWidth(),
                            colors = tfColors()
                        )
                    }

                    Button(
                        enabled = !isScanning && parsedCfg != null,
                        onClick = {
                            val targetCfg = parsedCfg?.copy(host = resolversText) ?: return@Button
                            isScanning = true
                            statusMsg = if (isFa) "⏳ در حال اسکن عمیق DNSهای سالم برای تانل..." else "⏳ Scanning tunnel-safe DNS resolvers..."
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    DnsTunnelLocalProxy.scanDeepDnsTunnelResolvers(
                                        config = targetCfg,
                                        scanScope = scanScope,
                                        customCandidates = customCidrs
                                    )
                                }
                                isScanning = false
                                discoveredNodes = res.nodes
                                if (res.nodes.isNotEmpty()) {
                                    resolversText = res.formattedResolvers
                                    val best = res.nodes.first()
                                    statusMsg = if (isFa) {
                                        "✓ ${res.nodes.size} سرور DNS سالم یافت شد • بهترین: ${best.endpoint} (${best.rttMs}ms • ${best.statusTag})"
                                    } else {
                                        "✓ Found ${res.nodes.size} tunnel-safe DNS • Best: ${best.endpoint} (${best.rttMs}ms • ${best.statusTag})"
                                    }
                                } else {
                                    statusMsg = if (isFa) "✗ سرور DNS سالمی پاسخ نداد؛ پیش‌فرض حفظ شد" else "✗ No clean DNS responders found"
                                }
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                        shape = RoundedCornerShape(9.dp),
                        modifier = Modifier.fillMaxWidth().height(42.dp)
                    ) {
                        Text(
                            text = if (isScanning) (if (isFa) "⏳ در حال اسکن عمیق DNS..." else "⏳ Scanning DNS...") else (if (isFa) "🔍 شروع اسکن عمیق DNS" else "🔍 Run Deep DNS Scan"),
                            color = Color.White,
                            fontWeight = FontWeight.ExtraBold,
                            fontSize = 11.5.sp
                        )
                    }

                    if (statusMsg.isNotBlank()) {
                        Surface(
                            color = if (statusMsg.startsWith("✓")) Color(0x1A10B981) else AppTheme.SurfaceDark,
                            shape = RoundedCornerShape(8.dp),
                            border = androidx.compose.foundation.BorderStroke(
                                0.8.dp,
                                if (statusMsg.startsWith("✓")) Color(0xFF34D399) else AppTheme.BorderSubtle
                            ),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = statusMsg,
                                color = if (statusMsg.startsWith("✓")) (if (AppTheme.isLight) Color(0xFF047857) else Color(0xFF4ADE80)) else AppTheme.GrayLight,
                                fontSize = 10.5.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(10.dp)
                            )
                        }
                    }

                    if (discoveredNodes.isNotEmpty()) {
                        Text(
                            text = if (isFa) "DNSهای تاییدشده (برای انتخاب/حذف لمس کنید):" else "Verified DNS (tap to toggle):",
                            color = AppTheme.GrayMuted,
                            fontSize = 10.sp
                        )
                        discoveredNodes.forEach { dNode ->
                            val curList = DnsTunnelLocalProxy.parseResolverEntries(resolversText)
                            val isIncluded = curList.contains(dNode.endpoint)
                            Surface(
                                color = if (isIncluded) Color(0xFF024F4D) else AppTheme.SurfaceDark,
                                shape = RoundedCornerShape(8.dp),
                                border = androidx.compose.foundation.BorderStroke(
                                    0.8.dp,
                                    if (isIncluded) Color(0xFF2DD4BF) else AppTheme.BorderSubtle
                                ),
                                modifier = Modifier.fillMaxWidth().clickable {
                                    val mutable = DnsTunnelLocalProxy.parseResolverEntries(resolversText).toMutableList()
                                    if (mutable.contains(dNode.endpoint)) {
                                        if (mutable.size > 1) mutable.remove(dNode.endpoint)
                                    } else {
                                        mutable.add(dNode.endpoint)
                                    }
                                    resolversText = mutable.joinToString(",")
                                }
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = "${if (isIncluded) "✓ " else ""}${dNode.endpoint}",
                                        color = if (isIncluded) Color.White else AppTheme.GrayLight,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Bold,
                                        fontFamily = FontFamily.Monospace
                                    )
                                    Text(
                                        text = "${dNode.rttMs}ms [${dNode.statusTag}]",
                                        color = if (isIncluded) Color(0xFF99F6E4) else AppTheme.AccentTeal,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Bold,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = onDismiss,
                        shape = RoundedCornerShape(9.dp),
                        border = androidx.compose.foundation.BorderStroke(0.9.dp, AppTheme.BorderSubtle),
                        modifier = Modifier.weight(0.8f).height(44.dp)
                    ) {
                        Text(if (isFa) "انصراف" else "Cancel", color = AppTheme.GrayMuted, fontWeight = FontWeight.Bold)
                    }
                    Button(
                        onClick = {
                            val formatted = DnsTunnelLocalProxy.formatResolversForDnsTunnel(resolversText)
                            onSaveResolvers(formatted)
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF1B4D3E)),
                        shape = RoundedCornerShape(9.dp),
                        modifier = Modifier.weight(1.2f).height(44.dp)
                    ) {
                        Text(if (isFa) "ذخیره و اعمال DNS" else "Save & Apply DNS", color = Color.White, fontWeight = FontWeight.ExtraBold)
                    }
                }
            }
        }
    }
}