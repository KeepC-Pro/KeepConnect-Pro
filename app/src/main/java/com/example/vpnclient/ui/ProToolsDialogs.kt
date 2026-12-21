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
    fun tfColors(accent: Color = Color(0xFF2DD4BF)) = kpcSculptedTextFieldColors(accent)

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

    // Scanner 2: WARP / MASQUE Endpoint Scanner State (0 = WARP UDP, 1 = MASQUE H2, 2 = MASQUE H3 QUIC)
    var warpProtoMode by remember { mutableIntStateOf(1) }
    var warpScanMode by remember { mutableStateOf("Validated") }
    var warpIpVer by remember { mutableStateOf("IPv4") }
    var warpDepth by remember { mutableIntStateOf(96) }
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
    var customPortsText by remember { mutableStateOf("21,22,53,80,443,853,1080,1194,2053,2083,2087,2096,3128,4443,8080,8443,9443,10808,51820") }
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
        val accentEnd: Color,
        val icon: ImageVector
    )
    val scannerCards = listOf(
        ScannerCardMeta(
            0, "CDN / IP",
            if (isFa) "اسکنر آی‌پی تمیز" else "Clean CDN IP Scanner",
            if (isFa) "۱۱ CDN واقعی • تا ۵۰۰ IP • IPv4/IPv6 • دانلود Mbps و Colo" else "11 Real CDNs • Up to 500 IPs • IPv4/IPv6 • DL Mbps & Colo",
            Color(0xFF06B6D4), Color(0xFF0D9488),
            Icons.Rounded.Public
        ),
        ScannerCardMeta(
            1, "DNS TUN",
            if (isFa) "اسکنر عمیق DNS" else "Deep DNS Tunnel Scanner",
            if (isFa) "${DnsTunnelLocalProxy.PUBLIC_POOL_SIZE}+ ریسالور جهانی و ایران • ضد مسمومیت • NS/TXT/CNAME" else "${DnsTunnelLocalProxy.PUBLIC_POOL_SIZE}+ Global & Regional Resolvers • Anti-Poison • NS/TXT",
            Color(0xFF10B981), Color(0xFF059669),
            Icons.Rounded.Dns
        ),
        ScannerCardMeta(
            2, "WARP/H2/H3",
            if (isFa) "اسکنر WARP و MASQUE" else "WARP & MASQUE Scanner",
            if (isFa) "WARP UDP + MASQUE H2 + H3 QUIC • IPv4/IPv6 • تا ۱۸۰ اندپوینت" else "WARP UDP + MASQUE H2 + H3 QUIC • IPv4/IPv6 • Up to 180",
            Color(0xFF38BDF8), Color(0xFF2563EB),
            Icons.Rounded.Bolt
        ),
        ScannerCardMeta(
            3, "TLS / SNI",
            if (isFa) "پورت، TLS/ECH و Reality" else "Ports, TLS/ECH & Reality SNI",
            if (isFa) "اسکن ۲۰۰ پورت • آنالیز Cert/ECH • بانک ۴۵+ دامنه Reality" else "200 Ports • Cert/ECH Inspector • 45+ Reality SNI Finder",
            Color(0xFFA855F7), Color(0xFF6366F1),
            Icons.Rounded.Security
        ),
        ScannerCardMeta(
            4, "AUDIT/WHOIS",
            if (isFa) "آدیت جامع و WHOIS" else "BrowserLeaks Audit & WHOIS",
            if (isFa) "نشت IP/DNS/IPv6 • TLS/KEX • RDAP WHOIS • ۱۶ سرویس" else "IP/DNS/IPv6 Leak • TLS/KEX • Deep RDAP WHOIS • 16 Sites",
            Color(0xFFF59E0B), Color(0xFFEA580C),
            Icons.Rounded.VerifiedUser
        ),
        ScannerCardMeta(
            5, "SPEED",
            if (isFa) "تست سرعت حرفه‌ای" else "Speedtest Pro (Multi-Stream)",
            if (isFa) "پینگ + جیتر + دانلود و آپلود چندنخی زنده" else "Ping + Jitter + Multi-Stream DL & UL Live Gauge",
            Color(0xFF22D3EE), Color(0xFF0284C7),
            Icons.Rounded.Speed
        ),
        ScannerCardMeta(
            6, "SNI PRO",
            if (isFa) "اسکنر تخصصی SNI و Reality" else "SNI & Reality Pro Scanner",
            if (isFa) "بانک ${SniScannerEngine.TOTAL_CURATED_COUNT}+ دامنه در ۵ دسته • TLS1.3+H2+ECH • Bug-Host و DPI Reset" else "${SniScannerEngine.TOTAL_CURATED_COUNT}+ Domains in 5 Categories • TLS1.3+H2+ECH • Bug-Host & DPI Reset",
            Color(0xFFE879F9), Color(0xFF7C3AED),
            Icons.Rounded.Radar
        )
    )

    fun parsePortsExpression(raw: String): List<Int> {
        val out = mutableListOf<Int>()
        for (tok in raw.split(",", " ", ";").map { it.trim() }.filter { it.isNotEmpty() }) {
            if (tok.contains("-")) {
                val a = tok.substringBefore("-").toIntOrNull()?.coerceIn(1, 65535) ?: continue
                val b = tok.substringAfter("-").toIntOrNull()?.coerceIn(a, (a + 199).coerceAtMost(65535)) ?: a
                for (p in a..b) out.add(p)
            } else {
                tok.toIntOrNull()?.takeIf { it in 1..65535 }?.let { out.add(it) }
            }
        }
        return out.distinct().take(200)
    }

    @Composable
    fun LiveScanProgressStrip(tested: Int, total: Int, found: Int, label: String, accent: Color = Color(0xFF06B6D4), onStop: () -> Unit) {
        val frac = if (total > 0) (tested.toFloat() / total.toFloat()).coerceIn(0f, 1f) else 0f
        val pct = (frac * 100f).toInt().coerceIn(0, 100)
        Settings3DCard(accent = accent) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.weight(1f)) {
                    CircularProgressIndicator(modifier = Modifier.size(15.dp), color = accent, strokeWidth = 2.dp)
                    Text(
                        text = "$label  $pct%  ($tested/$total) • OK: $found",
                        color = accent,
                        fontSize = 10.4.sp,
                        fontWeight = FontWeight.ExtraBold,
                        fontFamily = FontFamily.Monospace
                    )
                }
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .background(Color(0xFF7F1D1D).copy(alpha = 0.85f))
                        .border(0.9.dp, Color(0xFFF87171), RoundedCornerShape(8.dp))
                        .clickable { onStop() }
                        .padding(horizontal = 11.dp, vertical = 5.dp)
                ) {
                    Text(if (isFa) "توقف" else "STOP", color = Color(0xFFFECACA), fontSize = 9.5.sp, fontWeight = FontWeight.Black)
                }
            }
            LinearProgressIndicator(
                progress = { frac },
                color = accent,
                trackColor = S3D.wellBg,
                modifier = Modifier.fillMaxWidth().height(7.dp).clip(RoundedCornerShape(4.dp))
            )
        }
    }

    val activeMeta = remember(activeScanner, isFa) {
        if (activeScanner >= 0) scannerCards.firstOrNull { it.id == activeScanner } else null
    }
    val hubAccent = activeMeta?.accent ?: if (AppTheme.isKeepTheme) KeepThemePalette.SacredGold else Color(0xFF06B6D4)
    val hubAccentEnd = activeMeta?.accentEnd ?: if (AppTheme.isKeepTheme) KeepThemePalette.RoyalAmethyst else Color(0xFF6366F1)

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        KpcSculptedBackdrop {
            Column(
                modifier = Modifier.fillMaxSize().padding(horizontal = 14.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                KpcSculptedHeaderCard(
                    title = activeMeta?.title ?: (if (isFa) "مرکز اسکنرهای شبکه" else "Network Scanner Lab"),
                    subtitle = activeMeta?.desc ?: (if (isFa) "۷ اسکنر تخصصی، واقعی و عمیق" else "7 Dedicated, High-Depth Real Network Scanners"),
                    icon = activeMeta?.icon ?: Icons.Rounded.Radar,
                    colorStart = hubAccent,
                    colorEnd = hubAccentEnd,
                    badgeText = activeMeta?.badge ?: "7 TOOLS",
                    trailing = if (activeScanner >= 0) {
                        {
                            val bShape = RoundedCornerShape(10.dp)
                            Box(
                                propagateMinConstraints = true,
                                modifier = Modifier
                                    .height(34.dp)
                                    .clip(bShape)
                                    .background(S3D.cardBaseDepth)
                                    .padding(bottom = 2.dp)
                                    .clickable { activeScanner = -1 }
                            ) {
                                Box(
                                    contentAlignment = Alignment.Center,
                                    modifier = Modifier
                                        .clip(bShape)
                                        .background(Brush.verticalGradient(listOf(S3D.cardFaceTop, S3D.wellBg)))
                                        .border(0.85.dp, hubAccent.copy(alpha = 0.5f), bShape)
                                        .padding(horizontal = 10.dp)
                                ) {
                                    Text(
                                        text = if (isFa) "← همه" else "← Hub",
                                        color = hubAccent,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Black
                                    )
                                }
                            }
                        }
                    } else null,
                    onDismiss = onDismiss
                )

                KpcFeedbackBanner(message = scannerBannerMsg)

                if (activeScanner < 0) {
                    // === SCULPTED SCANNER HUB DASHBOARD ===
                    Column(
                        modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        val gridCards = scannerCards.take(6)
                        val featuredCard = scannerCards.last()
                        gridCards.chunked(2).forEach { pair ->
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                pair.forEach { card ->
                                    Settings3DCard(
                                        accent = card.accent,
                                        modifier = Modifier
                                            .weight(1f)
                                            .height(136.dp)
                                            .clickable { activeScanner = card.id }
                                    ) {
                                        Column(
                                            modifier = Modifier.fillMaxSize(),
                                            verticalArrangement = Arrangement.SpaceBetween
                                        ) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Settings3DIconOrb(
                                                    icon = card.icon,
                                                    colorStart = card.accent,
                                                    colorEnd = card.accentEnd,
                                                    size = 34.dp,
                                                    iconSize = 18.dp
                                                )
                                                Box(
                                                    modifier = Modifier
                                                        .clip(RoundedCornerShape(7.dp))
                                                        .background(card.accent.copy(alpha = if (AppTheme.isLight) 0.14f else 0.18f))
                                                        .border(0.8.dp, card.accent.copy(alpha = 0.5f), RoundedCornerShape(7.dp))
                                                        .padding(horizontal = 6.dp, vertical = 2.5.dp)
                                                ) {
                                                    Text(
                                                        card.badge,
                                                        color = card.accent,
                                                        fontSize = 8.2.sp,
                                                        fontWeight = FontWeight.Black,
                                                        fontFamily = FontFamily.Monospace
                                                    )
                                                }
                                            }
                                            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                                Text(
                                                    card.title,
                                                    color = S3D.textPrimary,
                                                    fontSize = 12.2.sp,
                                                    fontWeight = FontWeight.Black,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                                Text(
                                                    card.desc,
                                                    color = S3D.textMuted,
                                                    fontSize = 9.2.sp,
                                                    lineHeight = 12.6.sp,
                                                    maxLines = 2,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // Full-width Featured 7th Scanner Card (SNI & Reality Pro)
                        run {
                            val card = featuredCard
                            Settings3DCard(
                                accent = card.accent,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { if (onOpenSniScanner != null) onOpenSniScanner() else activeScanner = card.id }
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                                ) {
                                    Settings3DIconOrb(
                                        icon = card.icon,
                                        colorStart = card.accent,
                                        colorEnd = card.accentEnd,
                                        size = 42.dp,
                                        iconSize = 22.dp
                                    )
                                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            Text(card.title, color = S3D.textPrimary, fontSize = 13.2.sp, fontWeight = FontWeight.Black)
                                            Box(
                                                modifier = Modifier
                                                    .clip(RoundedCornerShape(6.dp))
                                                    .background(card.accent.copy(alpha = 0.2f))
                                                    .border(0.75.dp, card.accent.copy(alpha = 0.55f), RoundedCornerShape(6.dp))
                                                    .padding(horizontal = 6.dp, vertical = 2.dp)
                                            ) {
                                                Text(card.badge, color = card.accent, fontSize = 8.2.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace)
                                            }
                                        }
                                        Text(card.desc, color = S3D.textMuted, fontSize = 9.6.sp, lineHeight = 13.2.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                    }
                                    Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = card.accent, modifier = Modifier.size(22.dp))
                                }
                            }
                        }

                        if (activeServer != null) {
                            Settings3DCard(accent = hubAccent) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    Settings3DIconOrb(
                                        icon = Icons.Rounded.MyLocation,
                                        colorStart = hubAccent,
                                        colorEnd = hubAccentEnd,
                                        size = 30.dp,
                                        iconSize = 16.dp
                                    )
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = if (isFa) "سرور فعال برای اعمال نتایج" else "Active Target Server",
                                            color = S3D.textMuted,
                                            fontSize = 9.4.sp,
                                            fontWeight = FontWeight.SemiBold
                                        )
                                        Text(
                                            text = "${activeServer.countryFlag} ${activeServer.name}",
                                            color = S3D.textPrimary,
                                            fontSize = 11.8.sp,
                                            fontWeight = FontWeight.Black,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                            }
                        }
                    }
                } else {
                    // Quick horizontal sculpted switcher strip inside active scanner
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        scannerCards.forEach { c ->
                            val sel = activeScanner == c.id
                            Settings3DKeycap(
                                label = c.badge,
                                selected = sel,
                                accentStart = c.accent,
                                accentEnd = c.accentEnd,
                                horizontalPadding = 12.dp,
                                modifier = Modifier.defaultMinSize(minWidth = 62.dp).height(34.dp)
                            ) {
                                if (c.id == 6 && onOpenSniScanner != null) onOpenSniScanner() else activeScanner = c.id
                            }
                        }
                    }

                    Column(
                        modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        when (activeScanner) {
                            // === SCANNER 0: DEEP CLEAN CDN IP SCANNER ===
                            0 -> {
                                val cAcc = Color(0xFF06B6D4)
                                val cEnd = Color(0xFF0D9488)
                                Settings3DCard(accent = cAcc) {
                                    Text(
                                        text = if (isFa) "ارائه‌دهندگان CDN (۱۱ شبکه واقعی)" else "CDN Providers (11 Real Networks)",
                                        color = cAcc,
                                        fontSize = 10.6.sp,
                                        fontWeight = FontWeight.ExtraBold
                                    )
                                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf(
                                            "cloudflare" to "Cloudflare", "fastly" to "Fastly", "akamai" to "Akamai",
                                            "cloudfront" to "CloudFront", "gcore" to "Gcore", "google" to "Google",
                                            "azure" to "Azure", "bunny" to "Bunny", "vercel" to "Vercel",
                                            "github" to "GitHub", "arvan" to "ArvanCloud"
                                        ).forEach { (k, lbl) ->
                                            val chk = cdnSelected.contains(k)
                                            Settings3DKeycap(
                                                label = lbl,
                                                selected = chk,
                                                accentStart = cAcc,
                                                accentEnd = cEnd,
                                                horizontalPadding = 12.dp,
                                                modifier = Modifier.defaultMinSize(minWidth = 64.dp).height(34.dp)
                                            ) {
                                                cdnSelected = if (chk) cdnSelected - k else cdnSelected + k
                                            }
                                        }
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf(
                                            Triple(60, "60", if (isFa) "سریع" else "Fast"),
                                            Triple(150, "150", if (isFa) "عمیق" else "Deep"),
                                            Triple(300, "300", if (isFa) "فوق" else "Ultra"),
                                            Triple(500, "500", if (isFa) "حداکثر" else "Max")
                                        ).forEach { (dVal, dLbl, dSub) ->
                                            Settings3DKeycap(
                                                label = dLbl,
                                                subLabel = dSub,
                                                selected = cdnDepth == dVal,
                                                accentStart = cAcc,
                                                accentEnd = cEnd,
                                                horizontalPadding = 6.dp,
                                                modifier = Modifier.weight(1f)
                                            ) { cdnDepth = dVal }
                                        }
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf("IPv4", "IPv6", "IPv4/IPv6").forEach { iv ->
                                            Settings3DKeycap(
                                                label = iv,
                                                selected = cdnIpVer == iv,
                                                accentStart = cAcc,
                                                accentEnd = cEnd,
                                                modifier = Modifier.weight(1f).height(36.dp)
                                            ) { cdnIpVer = iv }
                                        }
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf(2 to "2x Ping", 3 to "3x Ping", 4 to "4x Ping").forEach { (rVal, rLbl) ->
                                            Settings3DKeycap(
                                                label = rLbl,
                                                selected = cdnRounds == rVal,
                                                accentStart = cAcc,
                                                accentEnd = cEnd,
                                                modifier = Modifier.weight(1f).height(36.dp)
                                            ) { cdnRounds = rVal }
                                        }
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                        OutlinedTextField(value = cleanIpPort, onValueChange = { cleanIpPort = it.filter { c -> c.isDigit() }.take(5) }, label = { Text("Port", fontSize = 10.sp) }, singleLine = true, shape = RoundedCornerShape(11.dp), modifier = Modifier.weight(0.8f), colors = tfColors(cAcc))
                                        OutlinedTextField(value = cdnMaxMs, onValueChange = { cdnMaxMs = it.filter { c -> c.isDigit() }.take(4) }, label = { Text("Max ms", fontSize = 10.sp) }, singleLine = true, shape = RoundedCornerShape(11.dp), modifier = Modifier.weight(0.9f), colors = tfColors(cAcc))
                                        OutlinedTextField(value = coloFilter, onValueChange = { coloFilter = it.uppercase().take(12) }, label = { Text("Colo (FRA,AMS)", fontSize = 10.sp) }, singleLine = true, shape = RoundedCornerShape(11.dp), modifier = Modifier.weight(1.3f), colors = tfColors(cAcc))
                                    }
                                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf("443", "8443", "2053", "2083", "2087", "2096", "80", "8080", "2499").forEach { pChip ->
                                            Settings3DKeycap(
                                                label = ":$pChip",
                                                selected = cleanIpPort == pChip,
                                                accentStart = cAcc,
                                                accentEnd = cEnd,
                                                horizontalPadding = 10.dp,
                                                modifier = Modifier.defaultMinSize(minWidth = 48.dp).height(32.dp)
                                            ) { cleanIpPort = pChip }
                                        }
                                    }
                                    OutlinedTextField(value = customCidrInput, onValueChange = { customCidrInput = it }, label = { Text(if (isFa) "رنج CIDR یا IP دلخواه (IPv4/IPv6 اختیاری)" else "Custom CIDR / IP list (IPv4/IPv6 optional)", fontSize = 10.sp) }, singleLine = true, shape = RoundedCornerShape(11.dp), modifier = Modifier.fillMaxWidth(), colors = tfColors(cAcc))
                                    Settings3DSubDivider()
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Text(if (isFa) "تایید واقعی HTTPing + تشخیص دیتاسنتر (Colo)" else "Real HTTPing + Datacenter Colo Verification", color = S3D.textPrimary, fontSize = 10.8.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                                        Settings3DSwitch(checked = cdnHttpingEnabled, accentStart = cAcc, accentEnd = cEnd, onCheckedChange = { cdnHttpingEnabled = it })
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Text(if (isFa) "تست سرعت دانلود واقعی (Mbps) روی ۶ آی‌پی برتر" else "Real Download Speed Benchmark (Mbps) on top 6 IPs", color = S3D.textPrimary, fontSize = 10.8.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                                        Settings3DSwitch(checked = verifyDlSpeed, accentStart = cAcc, accentEnd = cEnd, onCheckedChange = { verifyDlSpeed = it })
                                    }
                                    val editableConfigs = remember(servers.toList()) { servers.filter { !it.isVipLocked } }
                                    if (editableConfigs.isNotEmpty()) {
                                        Settings3DSubDivider()
                                        KpcSculptedWell(
                                            accent = cAcc,
                                            padding = PaddingValues(horizontal = 11.dp, vertical = 9.dp),
                                            modifier = Modifier.clickable { showTargetPicker = !showTargetPicker }
                                        ) {
                                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                Column(modifier = Modifier.weight(1f)) {
                                                    Text(if (isFa) "کانفیگ هدف برای اعمال آی‌پی (Use):" else "Target Config for Use / Apply:", color = S3D.textMuted, fontSize = 9.2.sp)
                                                    Text("${activeServer?.countryFlag ?: ""} ${activeServer?.name ?: "---"} (${activeServer?.protocol ?: ""})", color = cAcc, fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                                }
                                                Text(if (showTargetPicker) "▲" else "▼", color = cAcc, fontSize = 11.sp)
                                            }
                                        }
                                        if (showTargetPicker) {
                                            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                                editableConfigs.forEach { srv ->
                                                    Settings3DKeycap(
                                                        label = "${srv.countryFlag} ${srv.name.take(18)}",
                                                        selected = srv.id == activeServer?.id,
                                                        accentStart = cAcc,
                                                        accentEnd = cEnd,
                                                        horizontalPadding = 11.dp,
                                                        modifier = Modifier.height(34.dp)
                                                    ) { targetConfigId = srv.id; showTargetPicker = false }
                                                }
                                            }
                                        }
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                            Text(if (isFa) "تست مستقیم روی کانفیگ انتخاب‌شده" else "Verify directly on target config", color = S3D.textPrimary, fontSize = 10.8.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                                            Settings3DSwitch(checked = testOnSelectedCfg, accentStart = cAcc, accentEnd = cEnd, onCheckedChange = { testOnSelectedCfg = it })
                                        }
                                    }
                                }

                                if (isScanningCdn) {
                                    LiveScanProgressStrip(cdnProgTested, cdnProgTotal, cdnProgFound, "CDN Scan", cAcc) { CleanIpScannerEngine.cancelScan() }
                                } else {
                                    KpcSculptedPrimaryButton(
                                        label = if (isFa) "شروع اسکن عمیق آی‌پی تمیز ($cdnDepth IP)" else "Start Deep Clean IP Scan ($cdnDepth IPs)",
                                        icon = Icons.Rounded.Radar,
                                        colorStart = cAcc,
                                        colorEnd = cEnd,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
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
                                    }
                                }
                                if (cdnResultMsg.isNotBlank()) {
                                    Text(cdnResultMsg, color = if (cdnResultMsg.startsWith("✓")) Color(0xFF4ADE80) else cAcc, fontSize = 10.2.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                                }
                                if (cdnNodes.isNotEmpty()) {
                                    KpcSculptedSecondaryButton(
                                        label = if (isFa) "کپی همه ${cdnNodes.size} آی‌پی تمیز" else "Copy All ${cdnNodes.size} Clean IPs",
                                        icon = Icons.Rounded.ContentCopy,
                                        accent = cAcc,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        val allIps = cdnNodes.joinToString("\n") { it.ip }
                                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                        cm.setPrimaryClip(ClipData.newPlainText("Clean IPs", allIps))
                                        showScannerFeedback(if (isFa) "${cdnNodes.size} آی‌پی کپی شد" else "Copied ${cdnNodes.size} Clean IPs")
                                    }
                                }
                                cdnNodes.forEach { node ->
                                    val isApplied = appliedCleanIpKey == "${activeServer?.id}:${node.ip}:${node.port}"
                                    KpcSculptedWell(
                                        accent = if (isApplied) Color(0xFF4ADE80) else cAcc,
                                        padding = PaddingValues(horizontal = 11.dp, vertical = 9.dp)
                                    ) {
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                val dlBadge = if (node.downloadMbps > 0.1) " • ${String.format(java.util.Locale.US, "%.1f", node.downloadMbps)} Mbps" else ""
                                                Text("${node.ip}:${node.port} ${if (node.colo.isNotBlank()) "[${node.colo}]" else ""}$dlBadge", color = if (isApplied) Color(0xFF4ADE80) else cAcc, fontSize = 11.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                                                val cfgRttText = if (node.configRttMs > 0) " • Cfg: ${node.configRttMs}ms" else ""
                                                Text("${node.provider.uppercase()} • RTT: ${node.avgRttMs}ms • Jitter: ${node.jitterMs}ms • Loss: ${(node.lossRate * 100).toInt()}%$cfgRttText", color = S3D.textMuted, fontSize = 9.3.sp, fontFamily = FontFamily.Monospace)
                                            }
                                            Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                                KpcActionFeedbackButton(
                                                    label = if (isFa) "کپی" else "Copy",
                                                    confirmedLabel = if (isFa) "کپی شد" else "Copied",
                                                    icon = Icons.Rounded.ContentCopy,
                                                    autoFlash = true,
                                                    containerColor = S3D.cardFaceTop,
                                                    contentColor = cAcc,
                                                    borderColor = cAcc.copy(alpha = 0.45f)
                                                ) {
                                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                                    cm.setPrimaryClip(ClipData.newPlainText("Clean IP", node.ip))
                                                    showScannerFeedback(if (isFa) "کپی شد: ${node.ip}" else "Copied ${node.ip}")
                                                }
                                                if (activeServer != null && !activeServer.isVipLocked) {
                                                    KpcActionFeedbackButton(
                                                        label = "Use",
                                                        confirmedLabel = if (isFa) "اعمال شد" else "Active",
                                                        icon = Icons.Rounded.Bolt,
                                                        isConfirmed = isApplied
                                                    ) {
                                                        if (onApplyCleanIpToServerId != null) {
                                                            onApplyCleanIpToServerId(activeServer.id, node.ip, node.port)
                                                        } else {
                                                            onApplyCleanIpToSelected(node.ip, node.port)
                                                        }
                                                        appliedCleanIpKey = "${activeServer.id}:${node.ip}:${node.port}"
                                                        showScannerFeedback(if (isFa) "${node.ip} روی ${activeServer.name} اعمال شد" else "Applied ${node.ip} -> ${activeServer.name}")
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // === SCANNER 1: ULTRA-DEEP DNS TUNNELING SCANNER ===
                            1 -> {
                                val dAcc = Color(0xFF10B981)
                                val dEnd = Color(0xFF059669)
                                Settings3DCard(accent = dAcc) {
                                    OutlinedTextField(value = dnsTargetDomain, onValueChange = { dnsTargetDomain = it }, label = { Text(if (isFa) "دامنه تانل (Cloudflare NS Domain)" else "Tunnel Domain (NS)", fontSize = 10.sp) }, singleLine = true, shape = RoundedCornerShape(11.dp), modifier = Modifier.fillMaxWidth(), colors = tfColors(dAcc))
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf(
                                            Triple("Fast", if (isFa) "سریع" else "Fast", "50"),
                                            Triple("Deep", if (isFa) "عمیق" else "Deep", "150"),
                                            Triple("Ultra", if (isFa) "فوق" else "Ultra", "240+"),
                                            Triple("Custom", if (isFa) "دلخواه" else "Custom", "CIDR")
                                        ).forEach { (k, l, sub) ->
                                            Settings3DKeycap(
                                                label = l,
                                                subLabel = sub,
                                                selected = dnsScanScope == k,
                                                accentStart = dAcc,
                                                accentEnd = dEnd,
                                                horizontalPadding = 6.dp,
                                                modifier = Modifier.weight(1f)
                                            ) { dnsScanScope = k }
                                        }
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                        listOf("ns" to "NS", "txt" to "TXT", "cname" to "CNAME", "a" to "A", "srv" to "SRV").forEach { (rk, rl) ->
                                            Settings3DKeycap(
                                                label = rl,
                                                selected = dnsRecordType == rk,
                                                accentStart = dAcc,
                                                accentEnd = dEnd,
                                                horizontalPadding = 4.dp,
                                                modifier = Modifier.weight(1f).height(34.dp)
                                            ) { dnsRecordType = rk }
                                        }
                                    }
                                    if (dnsScanScope == "Custom") {
                                        OutlinedTextField(value = dnsCustomCidrs, onValueChange = { dnsCustomCidrs = it }, label = { Text(if (isFa) "لیست رنج CIDR یا IP" else "Custom CIDRs or DNS IPs", fontSize = 10.sp) }, singleLine = true, shape = RoundedCornerShape(11.dp), modifier = Modifier.fillMaxWidth(), colors = tfColors(dAcc))
                                    }
                                }
                                if (isScanningDns) {
                                    LiveScanProgressStrip(dnsProgTested, dnsProgTotal, dnsProgFound, "DNS Scan", dAcc) { DnsTunnelLocalProxy.cancelDeepDnsScan() }
                                } else {
                                    KpcSculptedPrimaryButton(
                                        label = if (isFa) "شروع اسکن عمیق DNS ($dnsScanScope • ${dnsRecordType.uppercase()})" else "Run Deep DNS Scan ($dnsScanScope • ${dnsRecordType.uppercase()})",
                                        icon = Icons.Rounded.Dns,
                                        colorStart = dAcc,
                                        colorEnd = dEnd,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        val dnsTargetCap = when (dnsScanScope) {
                                            "Fast" -> 55
                                            "Deep" -> 155
                                            "Ultra" -> 260
                                            else -> 150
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
                                    }
                                }
                                if (dnsScanMsg.isNotBlank()) {
                                    Text(dnsScanMsg, color = if (dnsScanMsg.startsWith("✓")) Color(0xFF4ADE80) else Color(0xFFFCA5A5), fontSize = 10.2.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                                }
                                if (dnsNodes.isNotEmpty()) {
                                    val topList = dnsNodes.take(8).joinToString(",") { it.endpoint }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        KpcSculptedSecondaryButton(
                                            label = if (isFa) "کپی ۸ DNS برتر" else "Copy Top 8",
                                            icon = Icons.Rounded.ContentCopy,
                                            accent = dAcc,
                                            modifier = Modifier.weight(1f)
                                        ) {
                                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                            cm.setPrimaryClip(ClipData.newPlainText("DNS Resolvers", topList))
                                            showScannerFeedback(if (isFa) "۸ سرور DNS کپی شد" else "Copied Top 8 DNS resolvers")
                                        }
                                        if (activeServer != null) {
                                            KpcSculptedPrimaryButton(
                                                label = if (appliedDnsState) (if (isFa) "اعمال شد ✓" else "Applied ✓") else (if (isFa) "اعمال روی کانفیگ" else "Use on Config"),
                                                icon = Icons.Rounded.Bolt,
                                                colorStart = dAcc,
                                                colorEnd = dEnd,
                                                modifier = Modifier.weight(1f)
                                            ) {
                                                onApplyDnsToSelected(topList)
                                                appliedDnsState = true
                                                showScannerFeedback(if (isFa) "DNSها روی سرور اعمال شد" else "Applied DNS resolvers to config")
                                            }
                                        }
                                    }
                                    dnsNodes.forEach { d ->
                                        KpcSculptedWell(
                                            accent = if (d.tunnelVerified) Color(0xFF4ADE80) else dAcc,
                                            padding = PaddingValues(horizontal = 11.dp, vertical = 9.dp)
                                        ) {
                                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                Text("${d.endpoint}  •  ${d.rttMs}ms", color = if (d.tunnelVerified) Color(0xFF4ADE80) else dAcc, fontSize = 11.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                                Text("[${d.statusTag}] Loss ${(d.lossRate * 100).toInt()}%", color = S3D.textMuted, fontSize = 9.5.sp, fontFamily = FontFamily.Monospace)
                                            }
                                        }
                                    }
                                }
                            }

                            // === SCANNER 2: DEEP WARP / MASQUE H2 / MASQUE H3 ENDPOINT SCANNER ===
                            2 -> {
                                val wAcc = Color(0xFF38BDF8)
                                val wEnd = Color(0xFF2563EB)
                                Settings3DCard(accent = wAcc) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf(
                                            Triple(0, "WARP", "UDP"),
                                            Triple(1, "MASQUE", "H2 TLS"),
                                            Triple(2, "MASQUE", "H3 QUIC")
                                        ).forEach { (mIdx, lbl, sub) ->
                                            Settings3DKeycap(
                                                label = lbl,
                                                subLabel = sub,
                                                selected = warpProtoMode == mIdx,
                                                accentStart = wAcc,
                                                accentEnd = wEnd,
                                                horizontalPadding = 6.dp,
                                                modifier = Modifier.weight(1f)
                                            ) { warpProtoMode = mIdx }
                                        }
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf("IPv4", "IPv6", "IPv4/IPv6").forEach { iv ->
                                            Settings3DKeycap(
                                                label = iv,
                                                selected = warpIpVer == iv,
                                                accentStart = wAcc,
                                                accentEnd = wEnd,
                                                modifier = Modifier.weight(1f).height(36.dp)
                                            ) { warpIpVer = iv }
                                        }
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf(
                                            Triple("Fast", 40, if (isFa) "سریع" else "Fast"),
                                            Triple("Validated", 96, if (isFa) "عمیق" else "Deep"),
                                            Triple("Ultra", 180, if (isFa) "فوق" else "Ultra")
                                        ).forEach { (m, dCnt, lbl) ->
                                            Settings3DKeycap(
                                                label = lbl,
                                                subLabel = "$dCnt EP",
                                                selected = warpScanMode == m,
                                                accentStart = wAcc,
                                                accentEnd = wEnd,
                                                horizontalPadding = 6.dp,
                                                modifier = Modifier.weight(1f)
                                            ) { warpScanMode = m; warpDepth = dCnt }
                                        }
                                    }
                                    if (warpProtoMode != 0) {
                                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            val sniList = AetherBridge.parseExtraMasqueSnis(warpMasqueSni)
                                            AetherBridge.MASQUE_SNI_PRESETS.forEach { sPreset ->
                                                val sel = sniList.any { it.equals(sPreset, true) }
                                                Settings3DKeycap(
                                                    label = sPreset,
                                                    selected = sel,
                                                    accentStart = wAcc,
                                                    accentEnd = wEnd,
                                                    horizontalPadding = 11.dp,
                                                    modifier = Modifier.height(34.dp)
                                                ) {
                                                    val next = if (sel) sniList.filterNot { it.equals(sPreset, true) } else (sniList + sPreset).distinct()
                                                    warpMasqueSni = next.joinToString(", ").ifBlank { "www.cloudflare.com" }
                                                }
                                            }
                                        }
                                        OutlinedTextField(
                                            value = warpMasqueSni,
                                            onValueChange = { warpMasqueSni = it },
                                            label = { Text(if (isFa) "SNI اضافی MASQUE (تکی یا چندتایی با کاما)" else "MASQUE Extra SNI (single or comma-separated)", fontSize = 9.5.sp) },
                                            singleLine = true,
                                            shape = RoundedCornerShape(11.dp),
                                            modifier = Modifier.fillMaxWidth(),
                                            colors = tfColors(wAcc)
                                        )
                                    }
                                }
                                if (isScanningWarp) {
                                    val lbl = when (warpProtoMode) { 0 -> "WARP UDP"; 2 -> "MASQUE H3"; else -> "MASQUE H2" }
                                    LiveScanProgressStrip(warpProgTested, warpProgTotal, warpProgFound, lbl, wAcc) { AetherBridge.cancelEndpointScan() }
                                } else {
                                    val modeTitle = when (warpProtoMode) { 0 -> "WARP UDP"; 2 -> "MASQUE H3 QUIC"; else -> "MASQUE H2 TLS" }
                                    KpcSculptedPrimaryButton(
                                        label = if (isFa) "شروع اسکن عمیق $modeTitle ($warpDepth)" else "Start Deep $modeTitle Scan ($warpDepth)",
                                        icon = Icons.Rounded.Bolt,
                                        colorStart = wAcc,
                                        colorEnd = wEnd,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        isScanningWarp = true; warpProgTested = 0; warpProgTotal = warpDepth; warpProgFound = 0
                                        warpEndpoints = emptyList()
                                        warpMsg = if (isFa) "در حال تست واقعی..." else "Probing $modeTitle endpoints..."
                                        scope.launch {
                                            val res = withContext(Dispatchers.IO) {
                                                AetherBridge.scanCloudflareEndpoints(
                                                    context = context,
                                                    options = AetherScanOptions(scanMode = warpScanMode, ipVersion = warpIpVer),
                                                    isH2OrMasque = warpProtoMode != 0,
                                                    sni = warpMasqueSni.ifBlank { "www.cloudflare.com" },
                                                    maxCandidates = warpDepth,
                                                    isMasqueH3 = warpProtoMode == 2
                                                ) { t, tot, f ->
                                                    scope.launch(Dispatchers.Main) { warpProgTested = t; warpProgTotal = tot; warpProgFound = f }
                                                }
                                            }
                                            isScanningWarp = false
                                            warpMsg = res.message
                                            warpEndpoints = res.topEndpoints
                                        }
                                    }
                                }
                                if (warpMsg.isNotBlank()) Text(warpMsg, color = wAcc, fontSize = 10.2.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                                warpEndpoints.forEach { (ep, rtt) ->
                                    val isWarpUsed = appliedWarpEpKey == ep
                                    KpcSculptedWell(
                                        accent = if (isWarpUsed) Color(0xFF4ADE80) else wAcc,
                                        padding = PaddingValues(horizontal = 11.dp, vertical = 9.dp)
                                    ) {
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                            Text("$ep • ${rtt}ms", color = Color(0xFF4ADE80), fontSize = 11.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                            Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                                KpcActionFeedbackButton(
                                                    label = if (isFa) "کپی" else "Copy",
                                                    confirmedLabel = if (isFa) "کپی شد" else "Copied",
                                                    icon = Icons.Rounded.ContentCopy,
                                                    autoFlash = true,
                                                    containerColor = S3D.cardFaceTop,
                                                    contentColor = wAcc,
                                                    borderColor = wAcc.copy(alpha = 0.45f)
                                                ) {
                                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                                    cm.setPrimaryClip(ClipData.newPlainText("WARP Endpoint", ep))
                                                    showScannerFeedback(if (isFa) "کپی شد: $ep" else "Copied $ep")
                                                }
                                                if (activeServer != null && !activeServer.isVipLocked) {
                                                    val h = ep.substringBeforeLast(":").removeSurrounding("[", "]")
                                                    val p = ep.substringAfterLast(":").toIntOrNull() ?: 443
                                                    KpcActionFeedbackButton(
                                                        label = "Use",
                                                        confirmedLabel = if (isFa) "اعمال شد" else "Active",
                                                        icon = Icons.Rounded.Bolt,
                                                        isConfirmed = isWarpUsed
                                                    ) {
                                                        if (onApplyCleanIpToServerId != null) onApplyCleanIpToServerId(activeServer.id, h, p)
                                                        else onApplyCleanIpToSelected(h, p)
                                                        appliedWarpEpKey = ep
                                                        showScannerFeedback(if (isFa) "$ep اعمال شد" else "Applied $ep")
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // === SCANNER 3: PORTS, TLS/ECH & REALITY SNI FINDER ===
                            3 -> {
                                val pAcc = Color(0xFFA855F7)
                                val pEnd = Color(0xFF6366F1)
                                Settings3DCard(accent = pAcc) {
                                    OutlinedTextField(value = portTargetHost, onValueChange = { portTargetHost = it }, label = { Text(if (isFa) "آی‌پی یا دامنه هدف" else "Target Host / IP", fontSize = 10.sp) }, singleLine = true, shape = RoundedCornerShape(11.dp), modifier = Modifier.fillMaxWidth(), colors = tfColors(pAcc))
                                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf(
                                            "Proxy/CDN" to "21,22,53,80,443,853,1080,2052,2053,2082,2083,2086,2087,2095,2096,8080,8443,8880,10808",
                                            "VPN/Tunnel" to "22,53,80,443,500,853,1194,1701,2408,4443,4500,8443,9443,51820",
                                            "Web/Mail" to "21,22,25,53,80,110,143,443,465,587,993,995,3306,5432,6379,8080,8443",
                                            "Xray/Panel" to "22,80,443,1194,2053,2083,2096,3128,4443,8443,8888,10000,20530,51820,54321",
                                            "Range 1-150" to "1-150"
                                        ).forEach { (pTitle, pList) ->
                                            Settings3DKeycap(
                                                label = pTitle,
                                                selected = customPortsText == pList,
                                                accentStart = pAcc,
                                                accentEnd = pEnd,
                                                horizontalPadding = 12.dp,
                                                modifier = Modifier.height(34.dp)
                                            ) { customPortsText = pList }
                                        }
                                    }
                                    OutlinedTextField(value = customPortsText, onValueChange = { customPortsText = it }, label = { Text(if (isFa) "پورت‌ها یا رنج (تا 200 پورت، مثلاً 80,443,2050-2100)" else "Ports or range (up to 200, e.g. 80,443,2050-2100)", fontSize = 9.5.sp) }, singleLine = true, shape = RoundedCornerShape(11.dp), modifier = Modifier.fillMaxWidth(), colors = tfColors(pAcc))
                                    OutlinedTextField(value = tlsSniInput, onValueChange = { tlsSniInput = it }, label = { Text(if (isFa) "دامنه SNI برای تست TLS / ECH" else "SNI for TLS / ECH Probe", fontSize = 10.sp) }, singleLine = true, shape = RoundedCornerShape(11.dp), modifier = Modifier.fillMaxWidth(), colors = tfColors(pAcc))
                                    OutlinedTextField(value = customRealitySniList, onValueChange = { customRealitySniList = it }, label = { Text(if (isFa) "دامنه‌های اضافی برای Reality SNI (اختیاری)" else "Extra custom domains for Reality SNI Finder (optional)", fontSize = 9.5.sp) }, singleLine = true, shape = RoundedCornerShape(11.dp), modifier = Modifier.fillMaxWidth(), colors = tfColors(pAcc))
                                }

                                if (isScanningPorts) {
                                    LiveScanProgressStrip(portProgTested, portProgTotal, portProgFound, "Port / SNI", pAcc) { NetworkScannerEngine.cancelPortOrSniScan() }
                                } else {
                                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            KpcSculptedPrimaryButton(
                                                label = if (isFa) "اسکن پورت‌ها" else "Scan Ports",
                                                icon = Icons.Rounded.Lan,
                                                colorStart = Color(0xFF06B6D4),
                                                colorEnd = Color(0xFF0D9488),
                                                height = 44.dp,
                                                modifier = Modifier.weight(1f)
                                            ) {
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
                                            }
                                            KpcSculptedSecondaryButton(
                                                label = "TLS / ECH",
                                                icon = Icons.Rounded.Security,
                                                accent = Color(0xFF2DD4BF),
                                                height = 44.dp,
                                                modifier = Modifier.weight(1f)
                                            ) {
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
                                            }
                                        }
                                        KpcSculptedPrimaryButton(
                                            label = if (isFa) "یابنده SNI ریالیتی (${NetworkScannerEngine.REALITY_SNI_CANDIDATES.size} دامنه)" else "Reality SNI Finder (${NetworkScannerEngine.REALITY_SNI_CANDIDATES.size} Domains)",
                                            icon = Icons.Rounded.Radar,
                                            colorStart = pAcc,
                                            colorEnd = pEnd,
                                            height = 44.dp,
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            val extras = customRealitySniList.split(",", "\n", " ").map { it.trim() }.filter { it.contains(".") }
                                            isScanningPorts = true; portProgTested = 0; portProgTotal = (NetworkScannerEngine.REALITY_SNI_CANDIDATES.size + extras.size).coerceAtMost(55); portProgFound = 0
                                            scope.launch {
                                                val rList = withContext(Dispatchers.IO) {
                                                    NetworkScannerEngine.scanRealitySniTargets(extras) { t, tot, o ->
                                                        scope.launch(Dispatchers.Main) { portProgTested = t; portProgTotal = tot; portProgFound = o }
                                                    }
                                                }
                                                realityResults = rList
                                                isScanningPorts = false
                                            }
                                        }
                                    }
                                }

                                tlsResult?.let { tr ->
                                    Settings3DCard(accent = if (tr.success) Color(0xFF2DD4BF) else Color(0xFFF87171)) {
                                        if (tr.success) {
                                            Text("OK TLS: ${tr.rttMs}ms • ${tr.tlsProtocol} • ALPN=${tr.alpn}", color = Color(0xFF4ADE80), fontSize = 10.6.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                            Text("Cipher: ${tr.cipherSuite}", color = S3D.textPrimary, fontSize = 9.6.sp, fontFamily = FontFamily.Monospace)
                                            Text("Subject: ${tr.certSubject}", color = S3D.textMuted, fontSize = 9.5.sp, fontFamily = FontFamily.Monospace)
                                            Text("SHA256: ${tr.sha256Pin.take(40)}...", color = Color(0xFF93C5FD), fontSize = 9.5.sp, fontFamily = FontFamily.Monospace)
                                            Text("ECH(65): ${if (tr.echSupported) "Supported" else "Not advertised"} (${tr.echInfo})", color = if (tr.echSupported) Color(0xFF4ADE80) else Color(0xFFFBBF24), fontSize = 9.5.sp, fontFamily = FontFamily.Monospace)
                                        } else {
                                            Text("ERR TLS Failed: ${tr.error}", color = Color(0xFFFCA5A5), fontSize = 10.5.sp, fontFamily = FontFamily.Monospace)
                                        }
                                    }
                                }
                                if (realityResults.isNotEmpty()) {
                                    Text(if (isFa) "نتایج یابنده SNI ریالیتی (لمس برای کپی):" else "Reality SNI Finder Results (tap to copy):", color = pAcc, fontSize = 10.6.sp, fontWeight = FontWeight.Bold)
                                    realityResults.forEach { rr ->
                                        val col = when {
                                            rr.scoreLabel == "EXCELLENT" -> Color(0xFF4ADE80)
                                            rr.scoreLabel.startsWith("GOOD") || rr.scoreLabel.startsWith("OK") -> Color(0xFF2DD4BF)
                                            else -> Color(0xFFF87171)
                                        }
                                        val isCopiedSni = copiedRealitySni == rr.domain
                                        KpcSculptedWell(
                                            accent = if (isCopiedSni) Color(0xFF4ADE80) else col,
                                            padding = PaddingValues(horizontal = 11.dp, vertical = 8.dp),
                                            modifier = Modifier.clickable {
                                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                                cm.setPrimaryClip(ClipData.newPlainText("Reality SNI", rr.domain))
                                                copiedRealitySni = rr.domain
                                                showScannerFeedback("Copied SNI: ${rr.domain}")
                                            }
                                        ) {
                                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                Column(modifier = Modifier.weight(1f)) {
                                                    Text("${if (isCopiedSni) "✓ " else ""}${rr.domain}", color = if (isCopiedSni) Color(0xFF4ADE80) else S3D.textPrimary, fontSize = 10.6.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                                    Text("${rr.tlsVersion} • ${rr.alpn}${if (rr.echSupported) " • ECH" else ""}", color = S3D.textMuted, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                                                }
                                                Text(if (rr.reachable) "${rr.rttMs}ms [${rr.scoreLabel}]" else "BLOCKED", color = col, fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                                            }
                                        }
                                    }
                                }
                                portResults.forEach { pr ->
                                    KpcSculptedWell(
                                        accent = if (pr.isOpen) Color(0xFF34D399) else S3D.textMuted,
                                        padding = PaddingValues(horizontal = 10.dp, vertical = 7.dp)
                                    ) {
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                            Text("${if (pr.isOpen) "OPEN" else "CLOSED"}  ${pr.port}/tcp (${pr.serviceHint})", color = if (pr.isOpen) Color(0xFF4ADE80) else S3D.textMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                            Text(if (pr.isOpen) "${pr.rttMs}ms ${pr.banner}" else "--", color = Color(0xFF2DD4BF), fontSize = 9.5.sp, fontFamily = FontFamily.Monospace, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        }
                                    }
                                }
                            }

                            // === SCANNER 4: BROWSERLEAKS-GRADE AUDIT & DEEP RDAP WHOIS ===
                            4 -> {
                                val aAcc = Color(0xFFF59E0B)
                                val aEnd = Color(0xFFEA580C)
                                @Composable
                                fun AuditKvRow(k: String, v: String, valCol: Color = S3D.textPrimary) {
                                    if (v.isBlank()) return
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.Top) {
                                        Text(k, color = S3D.textMuted, fontSize = 9.8.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.width(106.dp))
                                        Text(v, color = valCol, fontSize = 10.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                                    }
                                }

                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    listOf(
                                        Triple(0, if (isFa) "آدیت کامل" else "Privacy Audit", "BrowserLeaks"),
                                        Triple(1, "WHOIS / RDAP", if (isFa) "جستجوی عمیق" else "Deep Lookup")
                                    ).forEach { (id, lbl, sub) ->
                                        Settings3DKeycap(
                                            label = lbl,
                                            subLabel = sub,
                                            selected = auditSubTab == id,
                                            accentStart = aAcc,
                                            accentEnd = aEnd,
                                            modifier = Modifier.weight(1f)
                                        ) { auditSubTab = id }
                                    }
                                }

                                if (auditSubTab == 0) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        KpcSculptedPrimaryButton(
                                            label = if (isRunningLeak) (if (isFa) "در حال آدیت IP / DNS / ۱۶ سرویس..." else "Running Full Audit...")
                                            else (if (isFa) "شروع آدیت کامل حریم خصوصی" else "Run Privacy & Leak Audit"),
                                            icon = Icons.Rounded.VerifiedUser,
                                            colorStart = aAcc,
                                            colorEnd = aEnd,
                                            isLoading = isRunningLeak,
                                            modifier = Modifier.weight(1f)
                                        ) {
                                            if (!isRunningLeak) {
                                                isRunningLeak = true
                                                scope.launch {
                                                    val r = withContext(Dispatchers.IO) { NetworkScannerEngine.runLeakAndPoisonDiagnostic(context) }
                                                    leakResult = r
                                                    isRunningLeak = false
                                                }
                                            }
                                        }
                                        leakResult?.let { lr ->
                                            KpcSculptedSecondaryButton(
                                                label = if (isFa) "کپی" else "Copy",
                                                icon = Icons.Rounded.ContentCopy,
                                                accent = aAcc,
                                                height = 46.dp,
                                                modifier = Modifier.width(88.dp)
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
                                                showScannerFeedback(if (isFa) "گزارش کامل کپی شد" else "Full Audit report copied")
                                            }
                                        }
                                    }

                                    leakResult?.let { lr ->
                                        val scoreCol = when {
                                            lr.privacyScore >= 80 -> Color(0xFF4ADE80)
                                            lr.privacyScore >= 50 -> Color(0xFFFBBF24)
                                            else -> Color(0xFFF87171)
                                        }
                                        Settings3DCard(accent = scoreCol) {
                                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                Column(modifier = Modifier.weight(1f)) {
                                                    Text(if (isFa) "امتیاز امنیت و حریم خصوصی" else "Privacy & Leak Protection Score", color = S3D.textPrimary, fontSize = 11.8.sp, fontWeight = FontWeight.ExtraBold)
                                                    Text(
                                                        text = when {
                                                            !lr.vpnActive -> if (isFa) "VPN خاموش است — اتصال مستقیم اپراتور" else "VPN Off — Direct ISP Connection"
                                                            lr.isIpMasked -> if (isFa) "IP محافظت‌شده • ${lr.dnsLeakVerdict}" else "IP Protected • ${lr.dnsLeakVerdict}"
                                                            else -> if (isFa) "هشدار: IP مخفی نشده است!" else "Warning: IP Not Masked!"
                                                        },
                                                        color = scoreCol, fontSize = 9.8.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold
                                                    )
                                                }
                                                Box(
                                                    modifier = Modifier
                                                        .clip(RoundedCornerShape(10.dp))
                                                        .background(scoreCol.copy(alpha = 0.16f))
                                                        .border(1.dp, scoreCol, RoundedCornerShape(10.dp))
                                                        .padding(horizontal = 10.dp, vertical = 5.dp)
                                                ) {
                                                    Text("${lr.privacyScore}/100", color = scoreCol, fontSize = 15.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace)
                                                }
                                            }
                                        }

                                        Settings3DCard(accent = Color(0xFF2DD4BF)) {
                                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                Text("IP Intelligence & Leak", color = Color(0xFF2DD4BF), fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
                                                if (lr.vpnExitIpv4.contains(".")) {
                                                    Text(
                                                        text = "WHOIS Exit IP ›",
                                                        color = Color(0xFF38BDF8), fontSize = 9.8.sp, fontWeight = FontWeight.ExtraBold,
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
                                            AuditKvRow("Exit ISP/ASN:", "${lr.vpnExitIsp}${if (lr.vpnExitAsn.isNotBlank()) " (${lr.vpnExitAsn})" else ""}", Color(0xFF2DD4BF))
                                            AuditKvRow("Organization:", lr.vpnExitOrg)
                                            AuditKvRow("Reverse PTR:", lr.vpnExitPtr, Color(0xFF38BDF8))
                                            AuditKvRow("Timezone:", lr.vpnExitTimezone)
                                            AuditKvRow("Coordinates:", lr.vpnExitCoords)
                                            Settings3DSubDivider()
                                            AuditKvRow("Direct ISP:", "$directFlag${lr.directIpv4} (${lr.directIsp})", S3D.textMuted)
                                            AuditKvRow("Direct Loc:", lr.directLocation, S3D.textMuted)
                                            AuditKvRow("IPv6 Status:", "${lr.vpnExitIpv6} • ${lr.ipv6Verdict}", if (lr.ipv6Verdict.contains("LEAK")) Color(0xFFF87171) else Color(0xFF38BDF8))
                                        }

                                        Settings3DCard(accent = if (lr.dnsLeakVerdict.contains("LEAK!")) Color(0xFFF87171) else Color(0xFF10B981)) {
                                            Text("DNS Leak & ISP Poisoning Test", color = Color(0xFF10B981), fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
                                            AuditKvRow("DNS Verdict:", lr.dnsLeakVerdict, if (lr.dnsLeakVerdict.contains("LEAK!")) Color(0xFFF87171) else Color(0xFF4ADE80))
                                            lr.dnsLeakServers.forEachIndexed { idx, d ->
                                                AuditKvRow("Resolver #${idx + 1}:", "${d.ip} • ${d.geoIsp}", Color(0xFF38BDF8))
                                            }
                                            AuditKvRow("ISP Poison:", lr.poisonedResponse, if (lr.isLocalDnsPoisoned) Color(0xFFFBBF24) else Color(0xFF4ADE80))
                                        }

                                        Settings3DCard(accent = Color(0xFFA855F7)) {
                                            Text("TLS / HTTP Fingerprint & Headers", color = Color(0xFFA855F7), fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
                                            AuditKvRow("TLS / HTTP:", "${lr.tlsVersion}  •  ${lr.httpVersion}", Color(0xFF4ADE80))
                                            AuditKvRow("Key Exchange:", lr.keyExchange, Color(0xFFC084FC))
                                            AuditKvRow("CF Datacenter:", lr.cfColo)
                                            AuditKvRow("Proxy Headers:", lr.proxyHeadersLeaked, if (lr.proxyHeadersLeaked.startsWith("LEAK")) Color(0xFFF87171) else Color(0xFF4ADE80))
                                        }

                                        if (lr.localInterfaces.isNotEmpty()) {
                                            Settings3DCard(accent = Color(0xFF38BDF8)) {
                                                Text("Local Interfaces / WebRTC Exposure", color = Color(0xFF38BDF8), fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
                                                lr.localInterfaces.forEach { iface ->
                                                    AuditKvRow(
                                                        "${iface.name} (MTU ${iface.mtu}):",
                                                        iface.addresses,
                                                        if (iface.isTun) Color(0xFF4ADE80) else S3D.textPrimary
                                                    )
                                                }
                                            }
                                        }

                                        val okServices = lr.siteChecks.count { it.second > 0L }
                                        Settings3DCard(accent = aAcc) {
                                            Text(
                                                text = if (isFa) "ماتریس دسترسی ${lr.siteChecks.size} سرویس ($okServices/${lr.siteChecks.size} باز)" else "${lr.siteChecks.size}-Service Reachability Matrix ($okServices/${lr.siteChecks.size} Open)",
                                                color = aAcc, fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold
                                            )
                                            lr.siteChecks.chunked(2).forEach { pair ->
                                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                                    pair.forEach { (site, ms) ->
                                                        val ok = ms > 0L
                                                        KpcSculptedWell(
                                                            accent = if (ok) Color(0xFF4ADE80) else Color(0xFFF87171),
                                                            cornerRadius = 10.dp,
                                                            padding = PaddingValues(horizontal = 9.dp, vertical = 7.dp),
                                                            modifier = Modifier.weight(1f)
                                                        ) {
                                                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                                Text(site, color = S3D.textPrimary, fontSize = 10.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                                                                Text(if (ok) "${ms}ms" else "FAIL", color = if (ok) Color(0xFF4ADE80) else Color(0xFFF87171), fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                                                            }
                                                        }
                                                    }
                                                    if (pair.size == 1) Spacer(modifier = Modifier.weight(1f))
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    // === SUB-TAB 1: DEEP WHOIS & RDAP INSPECTOR ===
                                    Settings3DCard(accent = aAcc) {
                                        OutlinedTextField(
                                            value = whoisInput,
                                            onValueChange = { whoisInput = it },
                                            label = { Text(if (isFa) "آی‌پی یا دامنه برای WHOIS / RDAP" else "Enter IP or Domain for Deep WHOIS / RDAP", fontSize = 10.sp) },
                                            singleLine = true,
                                            shape = RoundedCornerShape(11.dp),
                                            modifier = Modifier.fillMaxWidth(),
                                            colors = tfColors(aAcc)
                                        )
                                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            val exitIpChip = leakResult?.vpnExitIpv4?.takeIf { it.contains(".") } ?: TunnelVpnService.connectedIpAddress.takeIf { it.contains(".") }
                                            val directIpChip = leakResult?.directIpv4?.takeIf { it.contains(".") }
                                            val activeSrvChip = if (activeServer?.isVipLocked == true) null else activeServer?.address?.takeUnless { it.isBlank() || it.equals("auto", true) }
                                            listOfNotNull(
                                                exitIpChip?.let { "My Exit IP" to it },
                                                directIpChip?.let { "My Direct IP" to it },
                                                activeSrvChip?.let { "Active Server" to it },
                                                "1.1.1.1" to "1.1.1.1",
                                                "8.8.8.8" to "8.8.8.8",
                                                "github.com" to "github.com"
                                            ).forEach { (chipTitle, targetVal) ->
                                                Settings3DKeycap(
                                                    label = chipTitle,
                                                    selected = whoisInput == targetVal,
                                                    accentStart = aAcc,
                                                    accentEnd = aEnd,
                                                    horizontalPadding = 11.dp,
                                                    modifier = Modifier.height(34.dp)
                                                ) { whoisInput = targetVal }
                                            }
                                        }
                                    }
                                    KpcSculptedPrimaryButton(
                                        label = if (isRunningWhois) (if (isFa) "در حال استعلام RDAP / WHOIS / DNS..." else "Querying RDAP / WHOIS / DNS...")
                                        else (if (isFa) "استعلام کامل WHOIS & RDAP" else "Run Deep WHOIS & RDAP Lookup"),
                                        icon = Icons.Rounded.Search,
                                        colorStart = aAcc,
                                        colorEnd = aEnd,
                                        enabled = whoisInput.isNotBlank(),
                                        isLoading = isRunningWhois,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        isRunningWhois = true
                                        val q = whoisInput.trim()
                                        scope.launch {
                                            whoisResult = withContext(Dispatchers.IO) { NetworkScannerEngine.runDeepWhoisLookup(q) }
                                            isRunningWhois = false
                                        }
                                    }
                                    whoisResult?.let { wr ->
                                        if (!wr.success) {
                                            Text("ERR: ${wr.error}", color = Color(0xFFFCA5A5), fontSize = 10.5.sp, fontFamily = FontFamily.Monospace)
                                        } else {
                                            val flagStr = if (wr.countryCode.length == 2) com.example.vpnclient.utils.GeoIpHelper.countryCodeToEmoji(wr.countryCode) + " " else ""
                                            Settings3DCard(accent = Color(0xFF2DD4BF)) {
                                                Text("WHOIS & Geolocation — ${wr.query}", color = Color(0xFF2DD4BF), fontSize = 11.4.sp, fontWeight = FontWeight.ExtraBold)
                                                AuditKvRow("IPv4:", wr.resolvedIpv4, Color(0xFF4ADE80))
                                                AuditKvRow("IPv6:", wr.resolvedIpv6, Color(0xFF38BDF8))
                                                AuditKvRow("Reverse PTR:", wr.reverseDnsPtr, Color(0xFF38BDF8))
                                                AuditKvRow("Country:", "$flagStr${wr.countryName} (${wr.countryCode})")
                                                AuditKvRow("Region/City:", listOf(wr.region, wr.city, wr.postal).filter { it.isNotBlank() }.joinToString(", "))
                                                AuditKvRow("Coordinates:", wr.coordinates)
                                                AuditKvRow("Timezone:", wr.timezone)
                                                AuditKvRow("ISP:", wr.isp, Color(0xFF2DD4BF))
                                                AuditKvRow("Org / ASN:", listOf(wr.asn, wr.org).filter { it.isNotBlank() }.joinToString(" • "))
                                                AuditKvRow("Usage Type:", wr.usageType, Color(0xFFFBBF24))
                                            }
                                            if (wr.netName.isNotBlank() || wr.cidrRange.isNotBlank() || wr.registry.isNotBlank() || wr.abuseEmail.isNotBlank()) {
                                                Settings3DCard(accent = Color(0xFFA855F7)) {
                                                    Text("Official RDAP Registry Record", color = Color(0xFFC084FC), fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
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
                                            if (wr.dnsRecords.isNotEmpty()) {
                                                Settings3DCard(accent = Color(0xFF38BDF8)) {
                                                    Text("DNS Records (DoH 1.1.1.1)", color = Color(0xFF38BDF8), fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
                                                    wr.dnsRecords.forEach { (rType, rVal) ->
                                                        AuditKvRow("[$rType]", rVal, S3D.textPrimary)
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
    fun tfColors() = kpcSculptedTextFieldColors(Color(0xFF10B981))

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        KpcSculptedBackdrop {
            Column(
                modifier = Modifier.fillMaxSize().padding(horizontal = 14.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                KpcSculptedHeaderCard(
                    title = if (isFa) "تنظیم و اسکن DNS (${server.name})" else "DNS Resolver Setup (${server.name})",
                    subtitle = if (isFa) "کانفیگ محافظت‌شده • فقط تغییر و اسکن DNS مجاز است" else "Protected config • DNS resolver scan & tuning",
                    icon = Icons.Rounded.Dns,
                    colorStart = Color(0xFF10B981),
                    colorEnd = Color(0xFF059669),
                    onDismiss = onDismiss
                )

                Column(
                    modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Settings3DCard(accent = Color(0xFF10B981)) {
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
                                Box(
                                    modifier = Modifier
                                        .padding(end = 6.dp)
                                        .clip(RoundedCornerShape(7.dp))
                                        .background(Color(0xFF10B981).copy(alpha = 0.2f))
                                        .border(0.8.dp, Color(0xFF10B981), RoundedCornerShape(7.dp))
                                        .clickable {
                                            resolversText = DnsTunnelLocalProxy.formatResolversForDnsTunnel(resolversText)
                                            KpcToast.makeText(context, if (isFa) "فرمت :53 اعمال شد ✓" else "Formatted :53 ✓", Toast.LENGTH_SHORT).show()
                                        }
                                        .padding(horizontal = 7.dp, vertical = 4.dp)
                                ) {
                                    Text(
                                        text = ":53",
                                        color = Color(0xFF10B981),
                                        fontSize = 9.5.sp,
                                        fontWeight = FontWeight.ExtraBold,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                            },
                            singleLine = true,
                            shape = RoundedCornerShape(11.dp),
                            modifier = Modifier.fillMaxWidth(),
                            colors = tfColors()
                        )

                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(
                                Triple("Fast", if (isFa) "سریع" else "Fast", "50"),
                                Triple("Deep", if (isFa) "عمیق" else "Deep", "150"),
                                Triple("Ultra", if (isFa) "فوق" else "Ultra", "240+"),
                                Triple("Custom", if (isFa) "دلخواه" else "Custom", "CIDR")
                            ).forEach { (k, lbl, sub) ->
                                Settings3DKeycap(
                                    label = lbl,
                                    subLabel = sub,
                                    selected = scanScope == k,
                                    accentStart = Color(0xFF10B981),
                                    accentEnd = Color(0xFF059669),
                                    horizontalPadding = 6.dp,
                                    modifier = Modifier.weight(1f)
                                ) { scanScope = k }
                            }
                        }

                        if (scanScope == "Custom") {
                            OutlinedTextField(
                                value = customCidrs,
                                onValueChange = { customCidrs = it },
                                label = { Text(if (isFa) "رنج CIDR یا آی‌پی‌های DNS دلخواه" else "Custom CIDRs or DNS IPs", fontSize = 10.sp) },
                                minLines = 2,
                                maxLines = 3,
                                shape = RoundedCornerShape(11.dp),
                                modifier = Modifier.fillMaxWidth(),
                                colors = tfColors()
                            )
                        }
                    }

                    KpcSculptedPrimaryButton(
                        label = if (isScanning) (if (isFa) "در حال اسکن عمیق DNS..." else "Scanning DNS...") else (if (isFa) "شروع اسکن عمیق DNS" else "Run Deep DNS Scan"),
                        icon = Icons.Rounded.Radar,
                        colorStart = Color(0xFF10B981),
                        colorEnd = Color(0xFF059669),
                        enabled = parsedCfg != null,
                        isLoading = isScanning,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        val targetCfg = parsedCfg?.copy(host = resolversText) ?: return@KpcSculptedPrimaryButton
                        isScanning = true
                        statusMsg = if (isFa) "در حال اسکن عمیق DNSهای سالم برای تانل..." else "Scanning tunnel-safe DNS resolvers..."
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
                    }

                    if (statusMsg.isNotBlank()) {
                        KpcSculptedWell(
                            accent = if (statusMsg.startsWith("✓")) Color(0xFF34D399) else Color(0xFF10B981),
                            padding = PaddingValues(11.dp)
                        ) {
                            Text(
                                text = statusMsg,
                                color = if (statusMsg.startsWith("✓")) (if (AppTheme.isLight) Color(0xFF047857) else Color(0xFF4ADE80)) else S3D.textPrimary,
                                fontSize = 10.5.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }

                    if (discoveredNodes.isNotEmpty()) {
                        Text(
                            text = if (isFa) "DNSهای تاییدشده (برای انتخاب/حذف لمس کنید):" else "Verified DNS (tap to toggle):",
                            color = S3D.textMuted,
                            fontSize = 10.sp
                        )
                        discoveredNodes.forEach { dNode ->
                            val curList = DnsTunnelLocalProxy.parseResolverEntries(resolversText)
                            val isIncluded = curList.contains(dNode.endpoint)
                            KpcSculptedWell(
                                accent = if (isIncluded) Color(0xFF4ADE80) else S3D.textMuted,
                                padding = PaddingValues(horizontal = 11.dp, vertical = 9.dp),
                                modifier = Modifier.clickable {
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
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = "${if (isIncluded) "✓ " else ""}${dNode.endpoint}",
                                        color = if (isIncluded) Color(0xFF4ADE80) else S3D.textPrimary,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Bold,
                                        fontFamily = FontFamily.Monospace
                                    )
                                    Text(
                                        text = "${dNode.rttMs}ms [${dNode.statusTag}]",
                                        color = if (isIncluded) Color(0xFF2DD4BF) else S3D.textMuted,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Bold,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                            }
                        }
                    }
                }

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    KpcSculptedSecondaryButton(
                        label = if (isFa) "انصراف" else "Cancel",
                        accent = S3D.textMuted,
                        modifier = Modifier.weight(0.8f)
                    ) { onDismiss() }
                    KpcSculptedPrimaryButton(
                        label = if (isFa) "ذخیره و اعمال DNS" else "Save & Apply DNS",
                        icon = Icons.Rounded.Check,
                        colorStart = Color(0xFF10B981),
                        colorEnd = Color(0xFF059669),
                        modifier = Modifier.weight(1.2f)
                    ) {
                        val formatted = DnsTunnelLocalProxy.formatResolversForDnsTunnel(resolversText)
                        onSaveResolvers(formatted)
                    }
                }
            }
        }
    }
}