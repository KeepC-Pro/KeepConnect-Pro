package com.example.vpnclient.ui

import android.annotation.SuppressLint
import android.net.Uri
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.vpnclient.core.*
import com.example.vpnclient.parser.ParsedConfig
import com.example.vpnclient.service.TunnelVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun FirefoxVpnDialog(
    onImportNode: (ServerNode, Boolean) -> Unit,
    onApplyPinnedIpToConfigs: (String) -> Unit = {},
    onDismiss: () -> Unit,
    embedded: Boolean = false
) {
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val isFa = AppTheme.isFa
    val isLight = AppTheme.isLight
    val scope = rememberCoroutineScope()

    val fxOrange = Color(0xFFFF7139)
    val fxFlameDeep = Color(0xFFEA580C)
    val fxBlue = Color(0xFF0060DF)
    val fxSky = Color(0xFF0EA5E9)
    val fxAmber = Color(0xFFFFB020)
    val fxAccent = Color(0xFF14B8A6)
    val fxGreen = Color(0xFF22C55E)
    val fxDanger = Color(0xFFEF4444)
    val fxHeroBg = if (isLight) Color(0xFFF0F6FF) else Color(0xFF0B1320)
    val fxCardBg = if (isLight) Color(0xFFFFFFFF) else Color(0xFF101928)
    val fxCardBorder = if (isLight) Color(0xFFD6E3F0) else Color(0xFF1E304A)

    // Reactive Compose state for active account & live traffic
    val activeAccount = FirefoxVpnEngine.accountsState.firstOrNull { it.id == FirefoxVpnEngine.activeAccountIdState }
        ?: FirefoxVpnEngine.accountsState.firstOrNull()
    val isEngineRunning = FirefoxVpnEngine.isRunning
    val activeEdgeHost = FirefoxVpnEngine.activeEdgeHostState
    val liveSessionTx = FirefoxVpnEngine.sessionTxBytes
    val liveSessionRx = FirefoxVpnEngine.sessionRxBytes

    // 0 = Servers, 1 = Account, 2 = Core & Anti-DPI
    var activeTab by remember { mutableIntStateOf(if (FirefoxVpnEngine.getActiveAccount() == null) 1 else 0) }
    var settings by remember { mutableStateOf(FirefoxVpnEngine.getSettings(context)) }
    var serverSearch by remember { mutableStateOf("") }
    var regionFilter by remember { mutableStateOf("ALL") }
    var isBusy by remember { mutableStateOf(false) }
    var isSyncingQuota by remember { mutableStateOf(false) }
    var isPingingAll by remember { mutableStateOf(false) }
    var isScanningFastly by remember { mutableStateOf(false) }
    var fastlyScanDepth by remember { mutableIntStateOf(120) }
    var fastlyTested by remember { mutableIntStateOf(0) }
    var fastlyTotal by remember { mutableIntStateOf(0) }
    var fastlyFoundNodes by remember { mutableStateOf<List<CleanIpNode>>(emptyList()) }
    var statusBanner by remember { mutableStateOf("") }
    var statusIsError by remember { mutableStateOf(false) }

    // Auth UI states
    var activeWebOAuth by remember { mutableStateOf<FirefoxVpnEngine.PkceOAuthSession?>(null) }
    var showEmailLogin by remember { mutableStateOf(false) }
    var emailInput by remember { mutableStateOf("") }
    var passwordInput by remember { mutableStateOf("") }
    var showPass by remember { mutableStateOf(false) }
    var pending2FaSession by remember { mutableStateOf("") }
    var code2FaInput by remember { mutableStateOf("") }
    var showTokenImport by remember { mutableStateOf(false) }
    var refreshTokenInput by remember { mutableStateOf("") }
    var tokenLabelInput by remember { mutableStateOf("") }

    val pingMap = remember { mutableStateMapOf<String, Int>() }
    val pingingHostMap = remember { mutableStateMapOf<String, Boolean>() }
    val addedServerKeys = remember {
        mutableStateMapOf<String, Boolean>().apply {
            LocalSettings.loadServers(context).forEach { srv ->
                if (srv.protocol.equals("FIREFOXVPN", true) || srv.rawConfig.startsWith("firefoxvpn://", true)) {
                    put("${srv.address.lowercase()}:${srv.port}", true)
                }
            }
        }
    }
    var lastPulsedKey by remember { mutableStateOf("") }
    var pulseTick by remember { mutableIntStateOf(0) }
    var actionFeedbackMsg by remember { mutableStateOf("") }
    var feedbackTick by remember { mutableIntStateOf(0) }

    // Auto-sync live server list & Guardian quota immediately on open
    LaunchedEffect(Unit) {
        FirefoxVpnEngine.init(context)
        launch(Dispatchers.IO) {
            FirefoxVpnEngine.fetchServerList(context, forceRefresh = false)
        }
        val acc = FirefoxVpnEngine.getActiveAccount()
        if (acc != null) {
            isSyncingQuota = true
            withContext(Dispatchers.IO) {
                FirefoxVpnEngine.fetchProxyUsage(context, acc)
            }
            isSyncingQuota = false
        }
    }

    LaunchedEffect(pulseTick) {
        if (pulseTick > 0) {
            delay(280)
            lastPulsedKey = ""
        }
    }
    LaunchedEffect(feedbackTick) {
        if (feedbackTick > 0) {
            delay(2200)
            actionFeedbackMsg = ""
        }
    }

    fun triggerActionVisual(itemKey: String, bannerMsg: String) {
        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
        lastPulsedKey = itemKey
        pulseTick++
        actionFeedbackMsg = bannerMsg
        feedbackTick++
    }

    fun showStatus(msg: String, isErr: Boolean) {
        statusBanner = msg
        statusIsError = isErr
    }

    fun pingSingleServer(fx: FxServerNode) {
        if (pingingHostMap[fx.host] == true) return
        pingingHostMap[fx.host] = true
        scope.launch(Dispatchers.IO) {
            val ms = FirefoxVpnEngine.measureEdgePing(
                ParsedConfig(protocol = "firefoxvpn", server = fx.host, port = fx.port, host = settings.pinnedEdgeIp),
                2200
            ).toInt()
            withContext(Dispatchers.Main) {
                pingMap[fx.host] = if (ms > 0) ms else -1
                pingingHostMap[fx.host] = false
            }
        }
    }

    fun formatResetShort(iso: String): String {
        val t = iso.trim()
        if (t.length < 10) return ""
        return t.substring(0, 10)
    }

    // Deduplicated, cleanly filtered server list
    val allServers = FirefoxVpnEngine.serversState.toList()
    val filteredServers = remember(allServers, serverSearch, regionFilter) {
        val q = serverSearch.trim().lowercase()
        allServers
            .filter { srv ->
                val matchesRegion = when (regionFilter) {
                    "ALL" -> true
                    "EU" -> srv.regionGroup == "EU"
                    "AM" -> srv.regionGroup == "AM"
                    "AP" -> srv.regionGroup == "AP"
                    else -> srv.regionGroup == "OT"
                }
                val matchesQuery = q.isEmpty() ||
                    srv.countryName.lowercase().contains(q) ||
                    srv.cityName.lowercase().contains(q) ||
                    srv.countryCode.lowercase().contains(q) ||
                    srv.cityCode.lowercase().contains(q) ||
                    srv.host.lowercase().contains(q)
                matchesRegion && matchesQuery
            }
            .sortedWith(
                compareByDescending<FxServerNode> { it.isRecommended }
                    .thenBy { it.countryName.lowercase() }
                    .thenBy { it.cityName.lowercase() }
            )
    }

    fun buildServerNode(fx: FxServerNode): ServerNode {
        val uri = FirefoxVpnEngine.buildUriForServer(fx, settings)
        val p = pingMap[fx.host] ?: fx.pingMs
        return ServerNode(
            id = "fx_${fx.countryCode}_${fx.host.hashCode()}",
            name = "FirefoxVPN • ${fx.displayTitle}",
            address = fx.host,
            port = fx.port,
            protocol = "FIREFOXVPN",
            rawConfig = uri,
            countryFlag = fx.flag,
            pingMs = p,
            isVipLocked = false
        )
    }

    @Composable
    fun tfColors() = OutlinedTextFieldDefaults.colors(
        focusedTextColor = AppTheme.GrayLight,
        unfocusedTextColor = AppTheme.GrayLight,
        focusedBorderColor = fxOrange,
        unfocusedBorderColor = fxCardBorder
    )

    val isVisibleAnim = KpcToast.isAppVisible
    val pulseAlpha: Float
    val spinAngle: Float
    if (isVisibleAnim) {
        val infiniteTransition = rememberInfiniteTransition(label = "fxPulse")
        pulseAlpha = infiniteTransition.animateFloat(
            initialValue = 0.45f,
            targetValue = 1.0f,
            animationSpec = infiniteRepeatable(tween(900, easing = LinearEasing), RepeatMode.Reverse),
            label = "pulseAlpha"
        ).value
        spinAngle = infiniteTransition.animateFloat(
            initialValue = 0f,
            targetValue = 360f,
            animationSpec = infiniteRepeatable(tween(900, easing = LinearEasing), RepeatMode.Restart),
            label = "syncSpin"
        ).value
    } else {
        pulseAlpha = 0.9f
        spinAngle = 0f
    }

    val mainBody: @Composable () -> Unit = {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = if (embedded) Color.Transparent else AppTheme.PureBlack
        ) {
            Box(modifier = Modifier.fillMaxSize()) {
                // Clean Firefox Ocean-Blue & Flame-Orange Top Glow Backdrop (Zero Pink/Purple)
                if (!isLight && !embedded) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(190.dp)
                            .background(
                                Brush.verticalGradient(
                                    listOf(
                                        fxBlue.copy(alpha = 0.24f),
                                        fxOrange.copy(alpha = 0.09f),
                                        Color.Transparent
                                    )
                                )
                            )
                    )
                }

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = if (embedded) 0.dp else 14.dp, vertical = if (embedded) 2.dp else 12.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    // ==================== 1. MODERN GRAPHICAL HEADER ====================
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(11.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            // Official Firefox Fox-Wrapping-Globe Vector Emblem
                            Box(contentAlignment = Alignment.Center, modifier = Modifier.size(46.dp)) {
                                Canvas(modifier = Modifier.fillMaxSize()) {
                                    val rad = (size.minDimension * 0.56f).coerceAtLeast(1f)
                                    drawCircle(
                                        brush = Brush.radialGradient(
                                            colors = listOf(
                                                fxOrange.copy(alpha = 0.34f),
                                                fxBlue.copy(alpha = 0.16f),
                                                Color.Transparent
                                            ),
                                            radius = rad
                                        ),
                                        radius = rad
                                    )
                                }
                                FirefoxOfficialLogo(modifier = Modifier.size(40.dp))
                                if (isEngineRunning) {
                                    Box(
                                        modifier = Modifier
                                            .align(Alignment.BottomEnd)
                                            .size(11.dp)
                                            .clip(CircleShape)
                                            .background(AppTheme.PureBlack)
                                            .padding(1.8.dp)
                                            .clip(CircleShape)
                                            .background(fxGreen.copy(alpha = pulseAlpha))
                                    )
                                }
                            }

                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(
                                        text = "Firefox VPN",
                                        color = AppTheme.GrayLight,
                                        fontSize = 17.sp,
                                        fontWeight = FontWeight.Black
                                    )
                                    Surface(
                                        color = fxOrange.copy(alpha = 0.16f),
                                        shape = RoundedCornerShape(6.dp),
                                        border = BorderStroke(0.75.dp, fxOrange.copy(alpha = 0.55f))
                                    ) {
                                        Text(
                                            text = if (settings.transport == "h1") "FASTLY H1" else "FASTLY H2",
                                            color = fxAmber,
                                            fontSize = 8.2.sp,
                                            fontWeight = FontWeight.Black,
                                            fontFamily = FontFamily.Monospace,
                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                        )
                                    }
                                    if (isEngineRunning) {
                                        Surface(
                                            color = fxGreen.copy(alpha = 0.15f),
                                            shape = RoundedCornerShape(6.dp),
                                            border = BorderStroke(0.7.dp, fxGreen.copy(alpha = 0.55f))
                                        ) {
                                            Text(
                                                text = "LIVE",
                                                color = fxGreen,
                                                fontSize = 8.sp,
                                                fontWeight = FontWeight.Black,
                                                fontFamily = FontFamily.Monospace,
                                                modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.5.dp)
                                            )
                                        }
                                    }
                                }
                                Text(
                                    text = when {
                                        isEngineRunning && activeEdgeHost.isNotBlank() ->
                                            if (isFa) "متصل به $activeEdgeHost" else "Connected • $activeEdgeHost"
                                        activeAccount != null -> activeAccount.email
                                        else -> if (isFa) "محافظت آی‌پی رایگان موزیلا (Fastly Edge)" else "Mozilla Free IP Protection (Fastly Edge)"
                                    },
                                    color = if (isEngineRunning) fxGreen else AppTheme.GrayMuted,
                                    fontSize = 10.2.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }

                        if (!embedded) {
                            Surface(
                                color = fxCardBg,
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(0.85.dp, fxCardBorder),
                                modifier = Modifier.size(36.dp).clickable { onDismiss() }
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(Icons.Rounded.Close, contentDescription = "Close", tint = AppTheme.GrayLight, modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                    }

                    // ==================== 2. SLEEK 3-TAB SEGMENT BAR ====================
                    Surface(
                        color = fxCardBg,
                        shape = RoundedCornerShape(13.dp),
                        border = BorderStroke(0.9.dp, fxCardBorder),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(modifier = Modifier.fillMaxWidth().padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            listOf(
                                Triple(0, Icons.Rounded.Public, if (isFa) "سرورها (${allServers.size})" else "Servers (${allServers.size})"),
                                Triple(1, Icons.Rounded.AccountCircle, if (isFa) "حساب موزیلا" else "Account"),
                                Triple(2, Icons.Rounded.Tune, if (isFa) "هسته و DPI" else "Core & DPI")
                            ).forEach { (tabId, tabIcon, tabLabel) ->
                                val sel = activeTab == tabId
                                val tabBg = if (sel) Brush.horizontalGradient(listOf(fxBlue, fxOrange))
                                else Brush.horizontalGradient(listOf(Color.Transparent, Color.Transparent))
                                Box(
                                    contentAlignment = Alignment.Center,
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(37.dp)
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(tabBg)
                                        .clickable { activeTab = tabId }
                                        .padding(horizontal = 6.dp)
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.Center
                                    ) {
                                        Icon(tabIcon, contentDescription = null, tint = if (sel) Color.White else AppTheme.GrayMuted, modifier = Modifier.size(15.dp))
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text(
                                            text = tabLabel,
                                            color = if (sel) Color.White else AppTheme.GrayMuted,
                                            fontSize = 10.3.sp,
                                            fontWeight = if (sel) FontWeight.ExtraBold else FontWeight.SemiBold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                            }
                        }
                    }

                    // Action toast banner
                    AnimatedVisibility(
                        visible = actionFeedbackMsg.isNotBlank(),
                        enter = expandVertically(tween(180)) + fadeIn(tween(150)),
                        exit = shrinkVertically(tween(160)) + fadeOut(tween(140))
                    ) {
                        Surface(
                            color = Color(0xFF063A2E),
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, fxGreen),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 11.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = fxGreen, modifier = Modifier.size(17.dp))
                                Text(
                                    text = actionFeedbackMsg,
                                    color = Color(0xFFECFDF5),
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.ExtraBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }

                    if (statusBanner.isNotBlank()) {
                        Surface(
                            color = if (statusIsError) Color(0x24EF4444) else Color(0x2210B981),
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(0.85.dp, if (statusIsError) Color(0xFFF87171) else Color(0xFF34D399)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 7.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = statusBanner,
                                    color = if (statusIsError) Color(0xFFFCA5A5) else fxGreen,
                                    fontSize = 10.4.sp,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.weight(1f)
                                )
                                Icon(
                                    Icons.Rounded.Close,
                                    contentDescription = null,
                                    tint = AppTheme.GrayMuted,
                                    modifier = Modifier.size(15.dp).clickable { statusBanner = "" }
                                )
                            }
                        }
                    }

                    // ==================== 3. TAB CONTENT ====================
                    when (activeTab) {
                        // ==================== TAB 0: SERVERS & GRAPHICAL QUOTA GAUGE ====================
                        0 -> {
                            // Graphical Circular Quota Hero Card
                            Surface(
                                color = fxHeroBg,
                                shape = RoundedCornerShape(16.dp),
                                border = BorderStroke(
                                    1.dp,
                                    Brush.linearGradient(
                                        if (activeAccount != null) listOf(fxBlue.copy(alpha = 0.72f), fxSky.copy(alpha = 0.55f), fxOrange.copy(alpha = 0.68f))
                                        else listOf(fxOrange.copy(alpha = 0.75f), fxAmber.copy(alpha = 0.55f))
                                    )
                                ),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                if (activeAccount == null) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth().clickable { activeTab = 1 }.padding(13.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                                            modifier = Modifier.weight(1f)
                                        ) {
                                            Box(
                                                contentAlignment = Alignment.Center,
                                                modifier = Modifier
                                                    .size(38.dp)
                                                    .clip(CircleShape)
                                                    .background(fxOrange.copy(alpha = 0.16f))
                                            ) {
                                                Icon(Icons.Rounded.PersonAdd, contentDescription = null, tint = fxOrange, modifier = Modifier.size(20.dp))
                                            }
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(
                                                    text = if (isFa) "هنوز وارد حساب فایرفاکس نشده‌اید" else "Sign in to Firefox Account",
                                                    color = fxOrange,
                                                    fontSize = 12.sp,
                                                    fontWeight = FontWeight.ExtraBold
                                                )
                                                Text(
                                                    text = if (isFa) "برای فعال‌سازی سهمیه رایگان و اتصال لمس کنید" else "Tap to unlock free Mozilla Fastly servers",
                                                    color = AppTheme.GrayMuted,
                                                    fontSize = 9.8.sp
                                                )
                                            }
                                        }
                                        Box(
                                            modifier = Modifier
                                                .clip(RoundedCornerShape(9.dp))
                                                .background(Brush.horizontalGradient(listOf(fxBlue, fxOrange)))
                                                .padding(horizontal = 12.dp, vertical = 7.dp)
                                        ) {
                                            Text(if (isFa) "ورود ›" else "Sign In ›", color = Color.White, fontSize = 10.8.sp, fontWeight = FontWeight.ExtraBold)
                                        }
                                    }
                                } else {
                                    val limit = if (activeAccount.quotaLimitBytes > 0L) activeAccount.quotaLimitBytes else FirefoxVpnEngine.DEFAULT_FREE_QUOTA_BYTES
                                    val effRem = when {
                                        activeAccount.effectiveRemainingBytes >= 0L -> activeAccount.effectiveRemainingBytes.coerceAtMost(limit)
                                        else -> (limit - activeAccount.localUsedSinceSyncBytes.coerceAtLeast(0L)).coerceAtLeast(0L)
                                    }
                                    val effUsed = (limit - effRem).coerceAtLeast(0L)
                                    val targetFrac = (effRem.toFloat() / limit.toFloat()).coerceIn(0f, 1f)
                                    val animatedSweep by animateFloatAsState(
                                        targetValue = targetFrac * 270f,
                                        animationSpec = tween(550),
                                        label = "quotaSweep"
                                    )
                                    val pctInt = (targetFrac * 100f).toInt().coerceIn(0, 100)
                                    val resetLabel = formatResetShort(activeAccount.quotaResetAt)

                                    Row(
                                        modifier = Modifier.fillMaxWidth().padding(12.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                                    ) {
                                        // Animated Arc Quota Gauge
                                        Box(contentAlignment = Alignment.Center, modifier = Modifier.size(72.dp)) {
                                            Canvas(modifier = Modifier.fillMaxSize().padding(4.dp)) {
                                                val strokeW = 7.dp.toPx()
                                                val arcSize = Size(size.width - strokeW, size.height - strokeW)
                                                val topLeft = Offset(strokeW / 2f, strokeW / 2f)
                                                // Track arc (270 degrees)
                                                drawArc(
                                                    color = Color(0xFF1E2D44),
                                                    startAngle = 135f,
                                                    sweepAngle = 270f,
                                                    useCenter = false,
                                                    topLeft = topLeft,
                                                    size = arcSize,
                                                    style = Stroke(width = strokeW, cap = StrokeCap.Round)
                                                )
                                                // Progress arc with Firefox Ocean-Blue -> Teal -> Flame-Orange gradient
                                                val arcColors = when {
                                                    targetFrac > 0.25f -> listOf(fxBlue, fxSky, fxAccent, fxOrange)
                                                    else -> listOf(fxDanger, fxFlameDeep, fxAmber)
                                                }
                                                drawArc(
                                                    brush = Brush.sweepGradient(arcColors),
                                                    startAngle = 135f,
                                                    sweepAngle = animatedSweep.coerceAtLeast(6f),
                                                    useCenter = false,
                                                    topLeft = topLeft,
                                                    size = arcSize,
                                                    style = Stroke(width = strokeW, cap = StrokeCap.Round)
                                                )
                                            }
                                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                                Text(
                                                    text = "$pctInt%",
                                                    color = if (targetFrac > 0.2f) Color.White else fxDanger,
                                                    fontSize = 14.5.sp,
                                                    fontWeight = FontWeight.Black,
                                                    fontFamily = FontFamily.Monospace
                                                )
                                                Text(
                                                    text = if (isFa) "باقی‌مانده" else "LEFT",
                                                    color = AppTheme.GrayMuted,
                                                    fontSize = 7.2.sp,
                                                    fontWeight = FontWeight.Bold
                                                )
                                            }
                                        }

                                        // Right Telemetry Stack
                                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Row(
                                                    verticalAlignment = Alignment.CenterVertically,
                                                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                                                    modifier = Modifier.weight(1f)
                                                ) {
                                                    Box(modifier = Modifier.size(7.dp).clip(CircleShape).background(if (isEngineRunning) fxGreen else fxSky))
                                                    Text(
                                                        text = activeAccount.email,
                                                        color = AppTheme.GrayLight,
                                                        fontSize = 11.5.sp,
                                                        fontWeight = FontWeight.ExtraBold,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                }
                                                // Live Sync Quota Button
                                                Surface(
                                                    color = fxBlue.copy(alpha = 0.22f),
                                                    shape = RoundedCornerShape(7.dp),
                                                    border = BorderStroke(0.75.dp, fxSky.copy(alpha = 0.55f)),
                                                    modifier = Modifier.clickable(enabled = !isSyncingQuota) {
                                                        isSyncingQuota = true
                                                        scope.launch {
                                                            val (ok, msg) = withContext(Dispatchers.IO) {
                                                                FirefoxVpnEngine.fetchProxyUsage(context, activeAccount)
                                                            }
                                                            isSyncingQuota = false
                                                            showStatus(
                                                                if (ok) (if (isFa) "سهمیه زنده از سرور موزیلا همگام شد" else "Quota synced with Mozilla Guardian")
                                                                else msg,
                                                                !ok
                                                            )
                                                        }
                                                    }
                                                ) {
                                                    Row(
                                                        modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.5.dp),
                                                        verticalAlignment = Alignment.CenterVertically,
                                                        horizontalArrangement = Arrangement.spacedBy(3.dp)
                                                    ) {
                                                        Icon(
                                                            Icons.Rounded.Sync,
                                                            contentDescription = "Sync Quota",
                                                            tint = fxAmber,
                                                            modifier = Modifier
                                                                .size(12.dp)
                                                                .graphicsLayer { rotationZ = if (isSyncingQuota) spinAngle else 0f }
                                                        )
                                                        Text(
                                                            text = if (isFa) "بروزرسانی" else "Sync",
                                                            color = Color.White,
                                                            fontSize = 8.6.sp,
                                                            fontWeight = FontWeight.Bold
                                                        )
                                                    }
                                                }
                                            }

                                            // Remaining / Limit Readout (always finite GB, never misleading Unlimited)
                                            val quotaMain = "${TunnelVpnService.formatBytes(effRem)} / ${TunnelVpnService.formatBytes(limit)}"
                                            Text(
                                                text = quotaMain,
                                                color = if (targetFrac < 0.15f) fxDanger else fxSky,
                                                fontSize = 11.4.sp,
                                                fontWeight = FontWeight.Black,
                                                fontFamily = FontFamily.Monospace
                                            )

                                            // Live Used + Session RX/TX + Reset Date Chips
                                            Row(
                                                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                FxMiniStatChip(
                                                    label = if (isFa) "مصرف: ${TunnelVpnService.formatBytes(effUsed)}" else "Used: ${TunnelVpnService.formatBytes(effUsed)}",
                                                    tint = fxOrange
                                                )
                                                if (isEngineRunning || liveSessionRx > 0L || liveSessionTx > 0L) {
                                                    FxMiniStatChip(
                                                        label = "↓ ${TunnelVpnService.formatBytes(liveSessionRx)}  ↑ ${TunnelVpnService.formatBytes(liveSessionTx)}",
                                                        tint = fxGreen
                                                    )
                                                }
                                                if (resetLabel.isNotEmpty()) {
                                                    FxMiniStatChip(
                                                        label = if (isFa) "ریست: $resetLabel" else "Reset: $resetLabel",
                                                        tint = fxSky
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Search + Refresh + Ping All Toolbar
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                OutlinedTextField(
                                    value = serverSearch,
                                    onValueChange = { serverSearch = it },
                                    placeholder = { Text(if (isFa) "جستجوی کشور یا شهر..." else "Search country or city...", fontSize = 10.5.sp) },
                                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = AppTheme.GrayMuted, modifier = Modifier.size(17.dp)) },
                                    trailingIcon = if (serverSearch.isNotEmpty()) {
                                        { Icon(Icons.Rounded.Close, contentDescription = null, tint = AppTheme.GrayMuted, modifier = Modifier.size(16.dp).clickable { serverSearch = "" }) }
                                    } else null,
                                    singleLine = true,
                                    shape = RoundedCornerShape(11.dp),
                                    modifier = Modifier.weight(1f),
                                    colors = tfColors()
                                )
                                Surface(
                                    color = fxCardBg,
                                    shape = RoundedCornerShape(11.dp),
                                    border = BorderStroke(0.9.dp, fxCardBorder),
                                    modifier = Modifier.size(48.dp).clickable(enabled = !isBusy) {
                                        isBusy = true
                                        scope.launch {
                                            val list = withContext(Dispatchers.IO) { FirefoxVpnEngine.fetchServerList(context, forceRefresh = true) }
                                            isBusy = false
                                            showStatus(if (isFa) "${list.size} سرور بدون تکرار از موزیلا بروز شد" else "Synced ${list.size} clean Mozilla servers", false)
                                        }
                                    }
                                ) {
                                    Box(contentAlignment = Alignment.Center) {
                                        Icon(
                                            Icons.Rounded.Refresh,
                                            contentDescription = "Refresh",
                                            tint = fxAccent,
                                            modifier = Modifier
                                                .size(20.dp)
                                                .graphicsLayer { rotationZ = if (isBusy) spinAngle else 0f }
                                        )
                                    }
                                }
                                Box(
                                    contentAlignment = Alignment.Center,
                                    modifier = Modifier
                                        .height(48.dp)
                                        .clip(RoundedCornerShape(11.dp))
                                        .background(Brush.horizontalGradient(listOf(Color(0xFF0F766E), Color(0xFF0284C7))))
                                        .clickable(enabled = !isPingingAll) {
                                            isPingingAll = true
                                            scope.launch(Dispatchers.IO) {
                                                val snap = FirefoxVpnEngine.serversState.toList()
                                                withContext(Dispatchers.Main) { snap.forEach { pingingHostMap[it.host] = true } }
                                                snap.chunked(6).forEach { batch ->
                                                    batch.map { srv ->
                                                        async {
                                                            val ms = FirefoxVpnEngine.measureEdgePing(
                                                                ParsedConfig(protocol = "firefoxvpn", server = srv.host, port = srv.port, host = settings.pinnedEdgeIp),
                                                                2000
                                                            ).toInt()
                                                            withContext(Dispatchers.Main) {
                                                                pingMap[srv.host] = if (ms > 0) ms else -1
                                                                pingingHostMap[srv.host] = false
                                                            }
                                                        }
                                                    }.awaitAll()
                                                }
                                                withContext(Dispatchers.Main) { isPingingAll = false }
                                            }
                                        }
                                        .padding(horizontal = 11.dp)
                                ) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                        if (isPingingAll) CircularProgressIndicator(modifier = Modifier.size(13.dp), color = Color.White, strokeWidth = 1.8.dp)
                                        else Icon(Icons.Rounded.Speed, contentDescription = null, tint = Color.White, modifier = Modifier.size(16.dp))
                                        Text("Ping", color = Color.White, fontSize = 10.5.sp, fontWeight = FontWeight.ExtraBold)
                                    }
                                }
                            }

                            // Sleek Region Filter Chips + Add All Action Button
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(
                                    modifier = Modifier.weight(1f).horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    val euCount = allServers.count { it.regionGroup == "EU" }
                                    val amCount = allServers.count { it.regionGroup == "AM" }
                                    val apCount = allServers.count { it.regionGroup == "AP" }
                                    listOf(
                                        "ALL" to (if (isFa) "همه (${allServers.size})" else "All (${allServers.size})"),
                                        "EU" to (if (isFa) "اروپا ($euCount)" else "Europe ($euCount)"),
                                        "AM" to (if (isFa) "آمریکا ($amCount)" else "Americas ($amCount)"),
                                        "AP" to (if (isFa) "آسیا-اقیانوسیه ($apCount)" else "Asia-Pacific ($apCount)")
                                    ).forEach { (rKey, rLabel) ->
                                        val sel = regionFilter == rKey
                                        Surface(
                                            color = if (sel) fxOrange.copy(alpha = 0.20f) else fxCardBg,
                                            shape = RoundedCornerShape(20.dp),
                                            border = BorderStroke(0.85.dp, if (sel) fxOrange else fxCardBorder),
                                            modifier = Modifier.clickable { regionFilter = rKey }
                                        ) {
                                            Text(
                                                text = rLabel,
                                                color = if (sel) fxAmber else AppTheme.GrayMuted,
                                                fontSize = 9.8.sp,
                                                fontWeight = if (sel) FontWeight.ExtraBold else FontWeight.SemiBold,
                                                modifier = Modifier.padding(horizontal = 11.dp, vertical = 5.dp)
                                            )
                                        }
                                    }
                                }

                                // Add All Visible Servers Button
                                Box(
                                    contentAlignment = Alignment.Center,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(20.dp))
                                        .background(Brush.horizontalGradient(listOf(fxBlue, fxOrange)))
                                        .clickable(enabled = filteredServers.isNotEmpty()) {
                                            var newlyAdded = 0
                                            filteredServers.forEach { fx ->
                                                val hk = "${fx.host.lowercase()}:${fx.port}"
                                                if (addedServerKeys[hk] != true) {
                                                    onImportNode(buildServerNode(fx), false)
                                                    addedServerKeys[hk] = true
                                                    newlyAdded++
                                                }
                                            }
                                            if (newlyAdded == 0) {
                                                // Re-sync existing configs with current settings (pinned IP / transport)
                                                filteredServers.forEach { fx ->
                                                    onImportNode(buildServerNode(fx), false)
                                                }
                                            }
                                            val countMsg = if (newlyAdded > 0) newlyAdded else filteredServers.size
                                            triggerActionVisual(
                                                "fx_add_all",
                                                if (isFa) "✓ $countMsg سرور فایرفاکس به لیست اصلی اضافه شد" else "✓ Added $countMsg Firefox servers"
                                            )
                                        }
                                        .padding(horizontal = 11.dp, vertical = 5.5.dp)
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                                    ) {
                                        Icon(Icons.Rounded.LibraryAdd, contentDescription = null, tint = Color.White, modifier = Modifier.size(13.dp))
                                        Text(
                                            text = if (isFa) "افزودن همه" else "Add All",
                                            color = Color.White,
                                            fontSize = 9.6.sp,
                                            fontWeight = FontWeight.ExtraBold
                                        )
                                    }
                                }
                            }

                            // Clean Zero-Duplicate Graphical Server Cards List
                            LazyColumn(
                                modifier = Modifier.weight(1f).fillMaxWidth(),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                                contentPadding = PaddingValues(bottom = 6.dp)
                            ) {
                                items(filteredServers, key = { "${it.host}:${it.port}" }) { fx ->
                                    val hostKey = "${fx.host.lowercase()}:${fx.port}"
                                    val isAdded = addedServerKeys[hostKey] == true
                                    val isConnectedHere = isEngineRunning && activeEdgeHost.equals(fx.host, ignoreCase = true)
                                    val isPulsing = lastPulsedKey == hostKey

                                    val addScale by animateFloatAsState(
                                        targetValue = if (isPulsing) 1.12f else 1.0f,
                                        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMedium),
                                        label = "addScale"
                                    )
                                    val cardBorder by animateColorAsState(
                                        targetValue = when {
                                            isConnectedHere -> fxGreen
                                            isPulsing -> fxGreen
                                            fx.isRecommended -> fxOrange.copy(alpha = 0.70f)
                                            isAdded -> fxAccent.copy(alpha = 0.45f)
                                            else -> fxCardBorder
                                        },
                                        animationSpec = tween(220),
                                        label = "fxCardBorderAnim"
                                    )

                                    val testedOnce = pingMap.containsKey(fx.host)
                                    val pMs = pingMap[fx.host] ?: fx.pingMs
                                    val isPinging = pingingHostMap[fx.host] == true
                                    val pCol = when {
                                        isPinging -> fxAccent
                                        pMs in 1..180 -> fxGreen
                                        pMs in 181..350 -> Color(0xFFFBBF24)
                                        pMs > 350 -> Color(0xFFFB923C)
                                        testedOnce -> Color(0xFFF87171)
                                        else -> fxAccent
                                    }
                                    val pLabel = when {
                                        isPinging -> "..."
                                        pMs > 0 -> "${pMs}ms"
                                        testedOnce -> if (isFa) "تایم‌اوت" else "timeout"
                                        else -> if (isFa) "پینگ" else "Ping"
                                    }
                                    val signalBars = when {
                                        pMs in 1..180 -> 3
                                        pMs in 181..350 -> 2
                                        pMs > 350 -> 1
                                        else -> 0
                                    }

                                    val citySub = fx.cleanCityLabel
                                    val popTag = fx.cityCode.takeIf { it.isNotBlank() && !it.equals(fx.countryCode, true) && !fx.isRecommended }.orEmpty()

                                    Surface(
                                        color = if (fx.isRecommended && !isLight) Color(0xFF0E1D33) else fxCardBg,
                                        shape = RoundedCornerShape(14.dp),
                                        border = BorderStroke(if (isConnectedHere || fx.isRecommended) 1.15.dp else 0.85.dp, cardBorder),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Column(
                                            modifier = Modifier.fillMaxWidth().padding(horizontal = 11.dp, vertical = 10.dp),
                                            verticalArrangement = Arrangement.spacedBy(8.dp)
                                        ) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Row(
                                                    verticalAlignment = Alignment.CenterVertically,
                                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                                    modifier = Modifier.weight(1f).padding(end = 6.dp)
                                                ) {
                                                    // Flag Badge Container
                                                    Box(
                                                        contentAlignment = Alignment.Center,
                                                        modifier = Modifier
                                                            .size(40.dp)
                                                            .clip(RoundedCornerShape(11.dp))
                                                            .background(
                                                                if (fx.isRecommended) Brush.linearGradient(listOf(fxBlue.copy(alpha = 0.35f), fxOrange.copy(alpha = 0.35f)))
                                                                else Brush.linearGradient(listOf(Color(0xFF16243A), Color(0xFF0F1929)))
                                                            )
                                                            .border(
                                                                0.8.dp,
                                                                if (fx.isRecommended) fxOrange.copy(alpha = 0.55f) else fxCardBorder,
                                                                RoundedCornerShape(11.dp)
                                                            )
                                                    ) {
                                                        Text(fx.flag, fontSize = 20.sp)
                                                    }

                                                    // Clean Country Title + Non-Duplicate City & POP Subtitle
                                                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                                            Text(
                                                                text = if (fx.isRecommended) (if (isFa) "پیشنهادی (خودکار)" else "Recommended")
                                                                else fx.countryName,
                                                                color = if (fx.isRecommended) fxAmber else AppTheme.GrayLight,
                                                                fontSize = 12.8.sp,
                                                                fontWeight = FontWeight.ExtraBold,
                                                                maxLines = 1,
                                                                overflow = TextOverflow.Ellipsis
                                                            )
                                                            if (!fx.isRecommended && fx.countryCode.isNotBlank()) {
                                                                Surface(
                                                                    color = fxCardBorder.copy(alpha = 0.55f),
                                                                    shape = RoundedCornerShape(4.dp)
                                                                ) {
                                                                    Text(
                                                                        text = fx.countryCode,
                                                                        color = AppTheme.GrayMuted,
                                                                        fontSize = 8.sp,
                                                                        fontWeight = FontWeight.Black,
                                                                        fontFamily = FontFamily.Monospace,
                                                                        modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp)
                                                                    )
                                                                }
                                                            }
                                                            if (isConnectedHere) {
                                                                Surface(
                                                                    color = fxGreen.copy(alpha = 0.18f),
                                                                    shape = RoundedCornerShape(4.dp)
                                                                ) {
                                                                    Text(
                                                                        text = if (isFa) "متصل" else "ACTIVE",
                                                                        color = fxGreen,
                                                                        fontSize = 7.8.sp,
                                                                        fontWeight = FontWeight.Black,
                                                                        modifier = Modifier.padding(horizontal = 4.5.dp, vertical = 1.dp)
                                                                    )
                                                                }
                                                            }
                                                        }

                                                        Row(
                                                            verticalAlignment = Alignment.CenterVertically,
                                                            horizontalArrangement = Arrangement.spacedBy(5.dp)
                                                        ) {
                                                            if (citySub.isNotEmpty()) {
                                                                Text(
                                                                    text = citySub,
                                                                    color = fxAccent,
                                                                    fontSize = 9.8.sp,
                                                                    fontWeight = FontWeight.Bold,
                                                                    maxLines = 1
                                                                )
                                                                Text("•", color = AppTheme.GrayMuted, fontSize = 9.sp)
                                                            }
                                                            if (popTag.isNotEmpty()) {
                                                                Text(
                                                                    text = popTag,
                                                                    color = fxSky,
                                                                    fontSize = 8.8.sp,
                                                                    fontWeight = FontWeight.ExtraBold,
                                                                    fontFamily = FontFamily.Monospace
                                                                )
                                                                Text("•", color = AppTheme.GrayMuted, fontSize = 9.sp)
                                                            }
                                                            Text(
                                                                text = fx.host,
                                                                color = AppTheme.GrayMuted,
                                                                fontSize = 8.6.sp,
                                                                fontFamily = FontFamily.Monospace,
                                                                maxLines = 1,
                                                                overflow = TextOverflow.Ellipsis
                                                            )
                                                        }
                                                    }
                                                }

                                                // Graphical Ping + Signal Strength Bars Pill
                                                Surface(
                                                    color = pCol.copy(alpha = 0.13f),
                                                    shape = RoundedCornerShape(8.dp),
                                                    border = BorderStroke(0.8.dp, pCol.copy(alpha = 0.48f)),
                                                    modifier = Modifier.clickable { pingSingleServer(fx) }
                                                ) {
                                                    Row(
                                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp),
                                                        verticalAlignment = Alignment.CenterVertically,
                                                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                                                    ) {
                                                        if (isPinging) {
                                                            CircularProgressIndicator(modifier = Modifier.size(10.dp), color = pCol, strokeWidth = 1.5.dp)
                                                        } else {
                                                            FxSignalBars(bars = signalBars, activeColor = pCol)
                                                        }
                                                        Text(
                                                            text = pLabel,
                                                            color = pCol,
                                                            fontSize = 9.2.sp,
                                                            fontWeight = FontWeight.ExtraBold,
                                                            fontFamily = FontFamily.Monospace
                                                        )
                                                    }
                                                }
                                            }

                                            // Action Buttons Row
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.spacedBy(7.dp)
                                            ) {
                                                // Add / Added Button
                                                Surface(
                                                    color = if (isAdded) Color(0xFF064E3B) else AppTheme.ActionBtnBg,
                                                    shape = RoundedCornerShape(9.dp),
                                                    border = BorderStroke(0.9.dp, if (isAdded) fxGreen else fxCardBorder),
                                                    modifier = Modifier
                                                        .weight(1f)
                                                        .graphicsLayer { scaleX = addScale; scaleY = addScale }
                                                        .clickable {
                                                            val node = buildServerNode(fx)
                                                            onImportNode(node, false)
                                                            addedServerKeys[hostKey] = true
                                                            triggerActionVisual(
                                                                hostKey,
                                                                if (isFa) "به لیست سرورها اضافه شد: ${fx.displayTitle}" else "Added: ${fx.displayTitle}"
                                                            )
                                                        }
                                                ) {
                                                    Row(
                                                        modifier = Modifier.fillMaxWidth().padding(vertical = 7.dp),
                                                        horizontalArrangement = Arrangement.Center,
                                                        verticalAlignment = Alignment.CenterVertically
                                                    ) {
                                                        Icon(
                                                            imageVector = if (isAdded) Icons.Rounded.CheckCircle else Icons.Rounded.AddCircleOutline,
                                                            contentDescription = null,
                                                            tint = if (isAdded) fxGreen else fxAccent,
                                                            modifier = Modifier.size(14.dp)
                                                        )
                                                        Spacer(modifier = Modifier.width(4.dp))
                                                        Text(
                                                            text = if (isAdded) (if (isFa) "اضافه شد" else "Added") else (if (isFa) "افزودن" else "Add"),
                                                            color = if (isAdded) fxGreen else AppTheme.GrayLight,
                                                            fontSize = 10.sp,
                                                            fontWeight = FontWeight.ExtraBold
                                                        )
                                                    }
                                                }

                                                // Gradient Connect Button
                                                Box(
                                                    contentAlignment = Alignment.Center,
                                                    modifier = Modifier
                                                        .weight(1.15f)
                                                        .clip(RoundedCornerShape(9.dp))
                                                        .background(
                                                            if (isConnectedHere) Brush.horizontalGradient(listOf(Color(0xFF047857), Color(0xFF0D9488)))
                                                            else Brush.horizontalGradient(listOf(fxBlue, fxOrange))
                                                        )
                                                        .clickable {
                                                            if (activeAccount == null) {
                                                                activeTab = 1
                                                                showStatus(if (isFa) "ابتدا وارد حساب موزیلا شوید" else "Please sign into Mozilla Account first", true)
                                                            } else {
                                                                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                                                addedServerKeys[hostKey] = true
                                                                onImportNode(buildServerNode(fx), true)
                                                                onDismiss()
                                                            }
                                                        }
                                                        .padding(vertical = 7.dp)
                                                ) {
                                                    Row(
                                                        verticalAlignment = Alignment.CenterVertically,
                                                        horizontalArrangement = Arrangement.Center
                                                    ) {
                                                        Icon(
                                                            imageVector = if (isConnectedHere) Icons.Rounded.Verified else Icons.Rounded.Bolt,
                                                            contentDescription = null,
                                                            tint = Color.White,
                                                            modifier = Modifier.size(14.dp)
                                                        )
                                                        Spacer(modifier = Modifier.width(4.dp))
                                                        Text(
                                                            text = if (isConnectedHere) (if (isFa) "اتصال مجدد" else "Reconnect") else (if (isFa) "اتصال سریع" else "Connect"),
                                                            color = Color.White,
                                                            fontSize = 10.sp,
                                                            fontWeight = FontWeight.ExtraBold
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // ==================== TAB 1: MOZILLA ACCOUNT & LOGIN ====================
                        1 -> {
                            Column(
                                modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                // Hero OAuth PKCE Card
                                Surface(
                                    color = fxHeroBg,
                                    shape = RoundedCornerShape(15.dp),
                                    border = BorderStroke(1.dp, Brush.linearGradient(listOf(fxBlue, fxOrange))),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            FirefoxOfficialLogo(modifier = Modifier.size(36.dp))
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(
                                                    text = if (isFa) "ورود امن با مرورگر داخلی (پیشنهادی)" else "Built-In Mozilla Browser Sign-In",
                                                    color = fxAmber,
                                                    fontSize = 12.5.sp,
                                                    fontWeight = FontWeight.ExtraBold
                                                )
                                                Text(
                                                    text = if (isFa) "بدون خطای 406 • پشتیبانی از کپچا، 2FA، گوگل و اپل" else "Zero HTTP 406 • Supports CAPTCHA, 2FA, Google & Apple",
                                                    color = AppTheme.GrayMuted,
                                                    fontSize = 9.8.sp
                                                )
                                            }
                                        }
                                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            FxMiniStatChip("OAuth PKCE S256", fxSky)
                                            FxMiniStatChip("Guardian JWT", fxOrange)
                                            FxMiniStatChip("Auto-Renew", fxAccent)
                                        }
                                        Box(
                                            contentAlignment = Alignment.Center,
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .height(45.dp)
                                                .clip(RoundedCornerShape(11.dp))
                                                .background(Brush.horizontalGradient(listOf(fxBlue, fxFlameDeep, fxOrange)))
                                                .clickable(enabled = !isBusy) {
                                                    activeWebOAuth = FirefoxVpnEngine.createBrowserOAuthSession()
                                                }
                                        ) {
                                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                                Icon(Icons.Rounded.Login, contentDescription = null, tint = Color.White, modifier = Modifier.size(18.dp))
                                                Text(
                                                    text = if (isFa) "ورود به حساب Mozilla / Firefox" else "Sign in with Firefox Account",
                                                    color = Color.White,
                                                    fontWeight = FontWeight.ExtraBold,
                                                    fontSize = 12.sp
                                                )
                                            }
                                        }
                                    }
                                }

                                // Direct Email + Password (+ 2FA) Collapsible Card
                                Surface(color = fxCardBg, shape = RoundedCornerShape(13.dp), border = BorderStroke(0.85.dp, fxCardBorder), modifier = Modifier.fillMaxWidth()) {
                                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth().clickable { showEmailLogin = !showEmailLogin },
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                                Icon(Icons.Rounded.Email, contentDescription = null, tint = fxAccent, modifier = Modifier.size(17.dp))
                                                Text(if (isFa) "ورود مستقیم با ایمیل و رمز عبور (Hawk + 2FA)" else "Direct Email & Password Login (Hawk + 2FA)", color = fxAccent, fontSize = 11.4.sp, fontWeight = FontWeight.Bold)
                                            }
                                            Icon(if (showEmailLogin) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore, contentDescription = null, tint = AppTheme.GrayMuted)
                                        }
                                        if (showEmailLogin) {
                                            OutlinedTextField(value = emailInput, onValueChange = { emailInput = it }, label = { Text("Mozilla Email", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                                            OutlinedTextField(
                                                value = passwordInput,
                                                onValueChange = { passwordInput = it },
                                                label = { Text("Password", fontSize = 10.sp) },
                                                singleLine = true,
                                                visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
                                                trailingIcon = { Text(if (showPass) "Hide" else "Show", color = fxAccent, fontSize = 9.5.sp, modifier = Modifier.clickable { showPass = !showPass }.padding(horizontal = 6.dp)) },
                                                modifier = Modifier.fillMaxWidth(),
                                                colors = tfColors()
                                            )
                                            if (pending2FaSession.isNotBlank()) {
                                                OutlinedTextField(value = code2FaInput, onValueChange = { code2FaInput = it }, label = { Text(if (isFa) "کد تایید ایمیل (6 رقم)" else "Email Verification Code (6 digits)", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                                            }
                                            Button(
                                                enabled = !isBusy,
                                                onClick = {
                                                    isBusy = true
                                                    scope.launch {
                                                        val res = withContext(Dispatchers.IO) {
                                                            if (pending2FaSession.isNotBlank()) {
                                                                FirefoxVpnEngine.verifyEmail2FaAndComplete(context, pending2FaSession, code2FaInput, emailInput)
                                                            } else {
                                                                FirefoxVpnEngine.loginWithEmailPassword(context, emailInput, passwordInput)
                                                            }
                                                        }
                                                        isBusy = false
                                                        if (res.needs2Fa || res.needsEmailLink) {
                                                            pending2FaSession = res.sessionToken
                                                            showStatus(res.message, false)
                                                        } else if (res.success) {
                                                            pending2FaSession = ""; code2FaInput = ""; passwordInput = ""
                                                            showStatus(res.message, false)
                                                            activeTab = 0
                                                        } else {
                                                            showStatus(res.message, true)
                                                        }
                                                    }
                                                },
                                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF0F766E)),
                                                shape = RoundedCornerShape(9.dp),
                                                modifier = Modifier.fillMaxWidth()
                                            ) {
                                                Text(
                                                    text = if (isBusy) (if (isFa) "در حال بررسی..." else "Authenticating...")
                                                    else if (pending2FaSession.isNotBlank()) (if (isFa) "تایید کد 2FA" else "Verify 2FA Code")
                                                    else (if (isFa) "ورود مستقیم" else "Sign In"),
                                                    color = Color.White,
                                                    fontWeight = FontWeight.Bold
                                                )
                                            }
                                        }
                                    }
                                }

                                // Manual Refresh Token Import
                                Surface(color = fxCardBg, shape = RoundedCornerShape(13.dp), border = BorderStroke(0.85.dp, fxCardBorder), modifier = Modifier.fillMaxWidth()) {
                                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth().clickable { showTokenImport = !showTokenImport },
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                                Icon(Icons.Rounded.VpnKey, contentDescription = null, tint = fxAmber, modifier = Modifier.size(17.dp))
                                                Text(if (isFa) "ایمپورت دستی Refresh Token" else "Import Refresh Token (Manual)", color = AppTheme.GrayLight, fontSize = 11.4.sp, fontWeight = FontWeight.Bold)
                                            }
                                            Icon(if (showTokenImport) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore, contentDescription = null, tint = AppTheme.GrayMuted)
                                        }
                                        if (showTokenImport) {
                                            OutlinedTextField(value = tokenLabelInput, onValueChange = { tokenLabelInput = it }, label = { Text("Label (optional)", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                                            OutlinedTextField(value = refreshTokenInput, onValueChange = { refreshTokenInput = it }, label = { Text("Firefox OAuth Refresh Token", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                                            Button(
                                                enabled = !isBusy && refreshTokenInput.isNotBlank(),
                                                onClick = {
                                                    isBusy = true
                                                    scope.launch {
                                                        val (ok, msg) = withContext(Dispatchers.IO) {
                                                            FirefoxVpnEngine.importRefreshToken(context, refreshTokenInput, tokenLabelInput)
                                                        }
                                                        isBusy = false
                                                        showStatus(msg, !ok)
                                                        if (ok) { refreshTokenInput = ""; activeTab = 0 }
                                                    }
                                                },
                                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF0F766E)),
                                                shape = RoundedCornerShape(9.dp),
                                                modifier = Modifier.fillMaxWidth()
                                            ) {
                                                Text(if (isFa) "ثبت توکن" else "Import Token", color = Color.White, fontWeight = FontWeight.Bold)
                                            }
                                        }
                                    }
                                }

                                // Saved Accounts Pool with Live Quota Bars
                                Surface(color = fxCardBg, shape = RoundedCornerShape(13.dp), border = BorderStroke(0.85.dp, fxCardBorder), modifier = Modifier.fillMaxWidth()) {
                                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Text(
                                            text = if (isFa) "اکانت‌های ذخیره‌شده (${FirefoxVpnEngine.accountsState.size})" else "Saved Mozilla Accounts (${FirefoxVpnEngine.accountsState.size})",
                                            color = fxAccent,
                                            fontSize = 11.8.sp,
                                            fontWeight = FontWeight.ExtraBold
                                        )
                                        if (FirefoxVpnEngine.accountsState.isEmpty()) {
                                            Text(if (isFa) "هیچ اکانتی ذخیره نشده است." else "No accounts signed in yet.", color = AppTheme.GrayMuted, fontSize = 10.sp)
                                        } else {
                                            FirefoxVpnEngine.accountsState.forEach { acc ->
                                                val isCur = acc.id == FirefoxVpnEngine.activeAccountIdState
                                                val accLim = if (acc.quotaLimitBytes > 0L) acc.quotaLimitBytes else FirefoxVpnEngine.DEFAULT_FREE_QUOTA_BYTES
                                                val effRem = if (acc.effectiveRemainingBytes >= 0L) acc.effectiveRemainingBytes.coerceAtMost(accLim) else (accLim - acc.localUsedSinceSyncBytes).coerceAtLeast(0L)
                                                val frac = (effRem.toFloat() / accLim.toFloat()).coerceIn(0f, 1f)
                                                Column(
                                                    modifier = Modifier
                                                        .fillMaxWidth()
                                                        .clip(RoundedCornerShape(11.dp))
                                                        .background(if (isCur) Color(0xFF0E1D33) else AppTheme.ActionBtnBg)
                                                        .border(if (isCur) 1.1.dp else 0.8.dp, if (isCur) fxOrange else fxCardBorder, RoundedCornerShape(11.dp))
                                                        .clickable { FirefoxVpnEngine.setActiveAccount(context, acc.id) }
                                                        .padding(10.dp),
                                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                                ) {
                                                    Row(
                                                        modifier = Modifier.fillMaxWidth(),
                                                        horizontalArrangement = Arrangement.SpaceBetween,
                                                        verticalAlignment = Alignment.CenterVertically
                                                    ) {
                                                        Column(modifier = Modifier.weight(1f)) {
                                                            Text(acc.email, color = if (isCur) Color.White else AppTheme.GrayLight, fontSize = 11.5.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                                            val qText = "${TunnelVpnService.formatBytes(effRem)} / ${TunnelVpnService.formatBytes(accLim)}"
                                                            Text(qText, color = if (isCur) fxSky else AppTheme.GrayMuted, fontSize = 9.5.sp, fontFamily = FontFamily.Monospace)
                                                        }
                                                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                                                            Icon(
                                                                Icons.Rounded.Sync,
                                                                contentDescription = "Refresh Quota",
                                                                tint = fxAmber,
                                                                modifier = Modifier.size(19.dp).clickable(enabled = !isBusy) {
                                                                    isBusy = true
                                                                    scope.launch {
                                                                        val (ok, msg) = withContext(Dispatchers.IO) {
                                                                            FirefoxVpnEngine.fetchOrRenewProxyPass(context, acc, forceNew = true)
                                                                        }
                                                                        isBusy = false
                                                                        showStatus(if (ok) (if (isFa) "سهمیه و توکن بروز شد" else "Quota & JWT refreshed") else msg, !ok)
                                                                    }
                                                                }
                                                            )
                                                            Icon(
                                                                Icons.Rounded.DeleteOutline,
                                                                contentDescription = "Remove",
                                                                tint = Color(0xFFFCA5A5),
                                                                modifier = Modifier.size(19.dp).clickable { FirefoxVpnEngine.removeAccount(context, acc.id) }
                                                            )
                                                        }
                                                    }
                                                    LinearProgressIndicator(
                                                        progress = { frac },
                                                        color = if (frac > 0.2f) fxSky else fxDanger,
                                                        trackColor = Color(0xFF1E2D44),
                                                        modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(3.dp))
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // ==================== TAB 2: CORE, TRANSPORT & ANTI-DPI ====================
                        2 -> {
                            Column(
                                modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                // Transport & TLS Fragmentation
                                Surface(color = fxCardBg, shape = RoundedCornerShape(14.dp), border = BorderStroke(0.9.dp, fxCardBorder), modifier = Modifier.fillMaxWidth()) {
                                    Column(modifier = Modifier.padding(13.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            Icon(Icons.Rounded.Hub, contentDescription = null, tint = fxOrange, modifier = Modifier.size(17.dp))
                                            Text(if (isFa) "پروتکل انتقال Fastly Edge" else "Fastly Edge Transport", color = fxAmber, fontSize = 11.8.sp, fontWeight = FontWeight.ExtraBold)
                                        }
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            listOf(
                                                Triple("h2", "HTTP/2 Multiplex", if (isFa) "سریع و چندکاناله" else "Fast & Pooled"),
                                                Triple("h1", "HTTP/1.1 TLS", if (isFa) "سازگاری بالا" else "Max Compatibility")
                                            ).forEach { (k, lbl, sub) ->
                                                val sel = settings.transport == k
                                                Surface(
                                                    color = if (sel) fxBlue.copy(alpha = 0.28f) else AppTheme.ActionBtnBg,
                                                    shape = RoundedCornerShape(10.dp),
                                                    border = BorderStroke(if (sel) 1.1.dp else 0.8.dp, if (sel) fxOrange else fxCardBorder),
                                                    modifier = Modifier.weight(1f).clickable {
                                                        settings = settings.copy(transport = k)
                                                        FirefoxVpnEngine.saveSettings(context, settings)
                                                    }
                                                ) {
                                                    Column(modifier = Modifier.padding(vertical = 9.dp, horizontal = 8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                                                        Text(lbl, color = if (sel) Color.White else AppTheme.GrayLight, fontSize = 10.6.sp, fontWeight = FontWeight.ExtraBold)
                                                        Text(sub, color = if (sel) fxAmber else AppTheme.GrayMuted, fontSize = 8.6.sp)
                                                    }
                                                }
                                            }
                                        }

                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            Icon(Icons.Rounded.Security, contentDescription = null, tint = fxAccent, modifier = Modifier.size(17.dp))
                                            Text(if (isFa) "فرگمنت TLS ClientHello (ضد DPI ایران)" else "TLS ClientHello Fragmentation (Anti-DPI)", color = fxAccent, fontSize = 11.5.sp, fontWeight = FontWeight.ExtraBold)
                                        }
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            listOf(
                                                "off" to (if (isFa) "خاموش" else "Off"),
                                                "first-byte" to "1-Byte Split",
                                                "sni" to "SNI Split (9B)"
                                            ).forEach { (fk, flbl) ->
                                                val sel = settings.tlsFragmentMode == fk
                                                Surface(
                                                    color = if (sel) Color(0xFF064E3B) else AppTheme.ActionBtnBg,
                                                    shape = RoundedCornerShape(9.dp),
                                                    border = BorderStroke(0.9.dp, if (sel) fxAccent else fxCardBorder),
                                                    modifier = Modifier.weight(1f).clickable {
                                                        settings = settings.copy(tlsFragmentMode = fk)
                                                        FirefoxVpnEngine.saveSettings(context, settings)
                                                    }
                                                ) {
                                                    Text(flbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 8.dp))
                                                }
                                            }
                                        }
                                    }
                                }

                                // Fastly Edge Clean IP Pinning + Live Deep Scanner
                                Surface(color = fxCardBg, shape = RoundedCornerShape(14.dp), border = BorderStroke(0.9.dp, fxCardBorder), modifier = Modifier.fillMaxWidth()) {
                                    Column(modifier = Modifier.padding(13.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            Icon(Icons.Rounded.Radar, contentDescription = null, tint = fxAccent, modifier = Modifier.size(17.dp))
                                            Text(if (isFa) "اسکن عمیق و پین آی‌پی تمیز Fastly Edge (:2499)" else "Deep Fastly Edge IP Scanner (:2499)", color = fxAccent, fontSize = 11.5.sp, fontWeight = FontWeight.ExtraBold)
                                        }
                                        OutlinedTextField(
                                            value = settings.pinnedEdgeIp,
                                            onValueChange = {
                                                settings = settings.copy(pinnedEdgeIp = it)
                                                FirefoxVpnEngine.saveSettings(context, settings)
                                            },
                                            label = { Text("e.g. 23.235.42.10 (blank = Auto DNS)", fontSize = 10.sp) },
                                            singleLine = true,
                                            modifier = Modifier.fillMaxWidth(),
                                            colors = tfColors()
                                        )
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            listOf(48 to "Fast (48)", 120 to "Deep (120)", 200 to "Ultra (200)").forEach { (d, lbl) ->
                                                val sel = fastlyScanDepth == d
                                                Surface(
                                                    color = if (sel) Color(0xFF024F4D) else AppTheme.ActionBtnBg,
                                                    shape = RoundedCornerShape(8.dp),
                                                    border = BorderStroke(0.85.dp, if (sel) fxAccent else fxCardBorder),
                                                    modifier = Modifier.weight(1f).clickable { fastlyScanDepth = d }
                                                ) {
                                                    Text(lbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.8.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 6.dp))
                                                }
                                            }
                                        }
                                        if (isScanningFastly) {
                                            val frac = if (fastlyTotal > 0) (fastlyTested.toFloat() / fastlyTotal.toFloat()).coerceIn(0f, 1f) else 0f
                                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                Text("Fastly $fastlyTested/$fastlyTotal • Found: ${fastlyFoundNodes.size}", color = fxAccent, fontSize = 10.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                                                Surface(
                                                    color = Color(0xFF3A1215),
                                                    shape = RoundedCornerShape(6.dp),
                                                    border = BorderStroke(0.8.dp, Color(0xFFF87171)),
                                                    modifier = Modifier.clickable { CleanIpScannerEngine.cancelScan() }
                                                ) {
                                                    Text(if (isFa) "توقف" else "STOP", color = Color(0xFFFCA5A5), fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold, modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp))
                                                }
                                            }
                                            LinearProgressIndicator(progress = { frac }, color = fxAccent, trackColor = Color(0xFF282B3A), modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(3.dp)))
                                        } else {
                                            Box(
                                                contentAlignment = Alignment.Center,
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .height(42.dp)
                                                    .clip(RoundedCornerShape(10.dp))
                                                    .background(Brush.horizontalGradient(listOf(Color(0xFF0F766E), Color(0xFF0284C7))))
                                                    .clickable {
                                                        isScanningFastly = true
                                                        fastlyTested = 0; fastlyTotal = fastlyScanDepth; fastlyFoundNodes = emptyList()
                                                        showStatus(if (isFa) "در حال اسکن عمیق آی‌پی تمیز Fastly (:2499)..." else "Deep scanning Fastly MASQUE edges (:2499)...", false)
                                                        scope.launch {
                                                            val res = withContext(Dispatchers.IO) {
                                                                CleanIpScannerEngine.scanCleanIps(
                                                                    cfg = CleanIpScanConfig(
                                                                        providers = setOf("fastly"),
                                                                        customCidrsOrIps = "23.235.42.0/24",
                                                                        port = 2499,
                                                                        pingRounds = 2,
                                                                        maxCandidates = fastlyScanDepth,
                                                                        httpingEnabled = false
                                                                    ),
                                                                    onProgress = { t, tot, _, _ ->
                                                                        scope.launch(Dispatchers.Main) { fastlyTested = t; fastlyTotal = tot }
                                                                    },
                                                                    onPartialNodes = { partial ->
                                                                        scope.launch(Dispatchers.Main) { fastlyFoundNodes = partial }
                                                                    }
                                                                )
                                                            }
                                                            isScanningFastly = false
                                                            fastlyFoundNodes = res.nodes
                                                            if (res.nodes.isNotEmpty()) showStatus(res.summaryMessage, false)
                                                            else showStatus(if (isFa) "آی‌پی تمیز Fastly پیدا نشد" else "No clean Fastly IP found", true)
                                                        }
                                                    }
                                            ) {
                                                Text(if (isFa) "شروع اسکن عمیق Fastly Edge ($fastlyScanDepth)" else "Start Deep Fastly Edge Scan ($fastlyScanDepth)", color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 11.2.sp)
                                            }
                                        }
                                        if (fastlyFoundNodes.isNotEmpty()) {
                                            Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                                                fastlyFoundNodes.take(12).forEach { n ->
                                                    val ipKey = "fx_ip_${n.ip}"
                                                    val isUsed = settings.pinnedEdgeIp == n.ip
                                                    val isIpPulsing = lastPulsedKey == ipKey
                                                    val useScale by animateFloatAsState(
                                                        targetValue = if (isIpPulsing) 1.12f else 1.0f,
                                                        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMedium),
                                                        label = "useIpScale"
                                                    )
                                                    Row(
                                                        modifier = Modifier
                                                            .fillMaxWidth()
                                                            .clip(RoundedCornerShape(10.dp))
                                                            .background(if (isUsed) Color(0xFF072924) else AppTheme.ActionBtnBg)
                                                            .border(if (isUsed || isIpPulsing) 1.15.dp else 0.8.dp, if (isUsed || isIpPulsing) fxGreen else fxCardBorder, RoundedCornerShape(10.dp))
                                                            .padding(horizontal = 10.dp, vertical = 7.dp),
                                                        horizontalArrangement = Arrangement.SpaceBetween,
                                                        verticalAlignment = Alignment.CenterVertically
                                                    ) {
                                                        Column(modifier = Modifier.weight(1f)) {
                                                            Text("${n.ip}:2499", color = if (isUsed) fxGreen else fxAccent, fontSize = 11.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                                                            Text("RTT: ${n.avgRttMs}ms • Jitter: ${n.jitterMs}ms • Loss: ${(n.lossRate * 100).toInt()}%", color = AppTheme.GrayMuted, fontSize = 8.9.sp, fontFamily = FontFamily.Monospace)
                                                        }
                                                        Surface(
                                                            color = if (isUsed) Color(0xFF064E3B) else Color(0xFF024F4D),
                                                            shape = RoundedCornerShape(7.dp),
                                                            border = BorderStroke(0.9.dp, if (isUsed) fxGreen else fxAccent.copy(alpha = 0.6f)),
                                                            modifier = Modifier
                                                                .graphicsLayer { scaleX = useScale; scaleY = useScale }
                                                                .clickable {
                                                                    settings = settings.copy(pinnedEdgeIp = n.ip)
                                                                    FirefoxVpnEngine.applyPinnedIpHot(context, n.ip)
                                                                    onApplyPinnedIpToConfigs(n.ip)
                                                                    triggerActionVisual(
                                                                        ipKey,
                                                                        if (isFa) "آی‌پی ${n.ip} روی Firefox VPN اعمال شد (${n.avgRttMs}ms)" else "Applied ${n.ip} (${n.avgRttMs}ms)"
                                                                    )
                                                                }
                                                        ) {
                                                            Row(
                                                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.5.dp),
                                                                verticalAlignment = Alignment.CenterVertically,
                                                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                                                            ) {
                                                                Icon(
                                                                    imageVector = if (isUsed) Icons.Rounded.CheckCircle else Icons.Rounded.Bolt,
                                                                    contentDescription = null,
                                                                    tint = if (isUsed) fxGreen else Color.White,
                                                                    modifier = Modifier.size(13.dp)
                                                                )
                                                                Text(
                                                                    text = if (isUsed) (if (isFa) "اعمال شد" else "Active") else "Use",
                                                                    color = if (isUsed) fxGreen else Color.White,
                                                                    fontSize = 9.8.sp,
                                                                    fontWeight = FontWeight.ExtraBold
                                                                )
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                // API Proxy & Auto-Rotate Card
                                Surface(color = fxCardBg, shape = RoundedCornerShape(14.dp), border = BorderStroke(0.9.dp, fxCardBorder), modifier = Modifier.fillMaxWidth()) {
                                    Column(modifier = Modifier.padding(13.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(if (isFa) "عبور API ورود/توکن از VPN فعال" else "Use Active VPN for Login & Guardian API", color = AppTheme.GrayLight, fontSize = 11.4.sp, fontWeight = FontWeight.Bold)
                                                Text(if (isFa) "رفع خطای منطقه‌ای HTTP 451 هنگام ورود و دریافت توکن" else "Bypasses HTTP 451 regional blocks on vpn.mozilla.org", color = AppTheme.GrayMuted, fontSize = 9.4.sp)
                                            }
                                            Switch(
                                                checked = settings.useActiveVpnForApi,
                                                onCheckedChange = {
                                                    settings = settings.copy(useActiveVpnForApi = it)
                                                    FirefoxVpnEngine.saveSettings(context, settings)
                                                },
                                                colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = fxOrange)
                                            )
                                        }
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(if (isFa) "چرخش خودکار اکانت در صورت اتمام سهمیه" else "Auto-Rotate Accounts on 429 Quota", color = AppTheme.GrayLight, fontSize = 11.4.sp, fontWeight = FontWeight.Bold)
                                                Text(if (isFa) "سوییچ خودکار به اکانت بعدی ذخیره‌شده" else "Rotates automatically across saved Mozilla accounts", color = AppTheme.GrayMuted, fontSize = 9.4.sp)
                                            }
                                            Switch(
                                                checked = settings.autoRotateAccounts,
                                                onCheckedChange = {
                                                    settings = settings.copy(autoRotateAccounts = it)
                                                    FirefoxVpnEngine.saveSettings(context, settings)
                                                },
                                                colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = fxOrange)
                                            )
                                        }
                                        OutlinedTextField(
                                            value = settings.customApiProxy,
                                            onValueChange = {
                                                settings = settings.copy(customApiProxy = it)
                                                FirefoxVpnEngine.saveSettings(context, settings)
                                            },
                                            label = { Text("Custom API Proxy (optional: socks5://host:port)", fontSize = 9.5.sp) },
                                            singleLine = true,
                                            modifier = Modifier.fillMaxWidth(),
                                            colors = tfColors()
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

    if (embedded) {
        mainBody()
    } else {
        Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
            mainBody()
        }
    }

    // === EMBEDDED MOZILLA WEBVIEW OAUTH (PKCE) DIALOG ===
    activeWebOAuth?.let { oauthSession ->
        var handledCode by remember { mutableStateOf(false) }
        Dialog(onDismissRequest = { activeWebOAuth = null }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
            Surface(modifier = Modifier.fillMaxSize(), color = AppTheme.PureBlack) {
                Column(modifier = Modifier.fillMaxSize()) {
                    Row(
                        modifier = Modifier.fillMaxWidth().background(fxCardBg).padding(horizontal = 12.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(if (isFa) "ورود رسمی به Mozilla Account" else "Mozilla Account OAuth Sign-In", color = fxOrange, fontSize = 13.5.sp, fontWeight = FontWeight.ExtraBold)
                            Text("accounts.firefox.com (PKCE S256)", color = AppTheme.GrayMuted, fontSize = 9.5.sp, fontFamily = FontFamily.Monospace)
                        }
                        IconButton(onClick = { activeWebOAuth = null }, modifier = Modifier.size(28.dp)) {
                            Icon(Icons.Rounded.Close, contentDescription = "Close", tint = AppTheme.GrayLight)
                        }
                    }
                    AndroidView(
                        modifier = Modifier.weight(1f).fillMaxWidth(),
                        factory = { ctx ->
                            @SuppressLint("SetJavaScriptEnabled")
                            WebView(ctx).apply {
                                layoutParams = ViewGroup.LayoutParams(
                                    ViewGroup.LayoutParams.MATCH_PARENT,
                                    ViewGroup.LayoutParams.MATCH_PARENT
                                )
                                CookieManager.getInstance().setAcceptCookie(true)
                                CookieManager.getInstance().setAcceptThirdPartyCookies(this, true)
                                getSettings().apply {
                                    javaScriptEnabled = true
                                    domStorageEnabled = true
                                    allowFileAccess = false
                                    allowContentAccess = false
                                    @Suppress("DEPRECATION")
                                    allowFileAccessFromFileURLs = false
                                    @Suppress("DEPRECATION")
                                    allowUniversalAccessFromFileURLs = false
                                    userAgentString = "Mozilla/5.0 (Linux; Android 14; Mobile; rv:138.0) Gecko/138.0 Firefox/138.0"
                                }

                                fun checkRedirectUrl(urlStr: String?): Boolean {
                                    if (handledCode || urlStr.isNullOrBlank()) return false
                                    val parsed = try { Uri.parse(urlStr) } catch (_: Throwable) { return false }
                                    val expectedRedirect = try { Uri.parse(FirefoxVpnEngine.OAUTH_REDIRECT_URI) } catch (_: Throwable) { null }
                                    val expectedHost = expectedRedirect?.host?.lowercase().orEmpty().ifBlank { "accounts.firefox.com" }
                                    val schemeOk = parsed.scheme.equals("https", ignoreCase = true)
                                    val hostOk = parsed.host?.lowercase() == expectedHost
                                    val pathOk = parsed.path?.startsWith("/oauth/success/${FirefoxVpnEngine.OAUTH_CLIENT_ID}") == true ||
                                        urlStr.startsWith(FirefoxVpnEngine.OAUTH_REDIRECT_URI, ignoreCase = true)
                                    if (schemeOk && hostOk && pathOk) {
                                        val code = parsed.getQueryParameter("code")?.trim().orEmpty()
                                        val returnedState = parsed.getQueryParameter("state")?.trim().orEmpty()
                                        if (code.isNotEmpty()) {
                                            if (oauthSession.state.isNotBlank() && returnedState != oauthSession.state) {
                                                handledCode = true
                                                activeWebOAuth = null
                                                showStatus(if (isFa) "خطای امنیتی OAuth (عدم تطابق state)" else "OAuth security error: state mismatch", true)
                                                return true
                                            }
                                            handledCode = true
                                            activeWebOAuth = null
                                            isBusy = true
                                            showStatus(if (isFa) "در حال دریافت توکن Guardian..." else "Exchanging OAuth code & fetching Guardian token...", false)
                                            scope.launch {
                                                try {
                                                    val (ok, msg) = withContext(Dispatchers.IO) {
                                                        FirefoxVpnEngine.exchangeOAuthCode(context, code, oauthSession.codeVerifier)
                                                    }
                                                    showStatus(msg, !ok)
                                                    if (ok) activeTab = 0
                                                } finally {
                                                    isBusy = false
                                                }
                                            }
                                            return true
                                        }
                                    }
                                    return false
                                }

                                webViewClient = object : WebViewClient() {
                                    override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                                        val nextUrl = request?.url?.toString().orEmpty()
                                        if (checkRedirectUrl(nextUrl)) return true
                                        return !nextUrl.startsWith("https://", ignoreCase = true)
                                    }
                                    override fun onPageStarted(view: WebView?, url: String?, favicon: android.graphics.Bitmap?) {
                                        checkRedirectUrl(url)
                                    }
                                    override fun onPageFinished(view: WebView?, url: String?) {
                                        checkRedirectUrl(url)
                                    }
                                }
                                loadUrl(oauthSession.authUrl)
                            }
                        },
                        onRelease = { webView ->
                            try {
                                webView.stopLoading()
                                webView.clearHistory()
                                webView.loadUrl("about:blank")
                                webView.destroy()
                                CookieManager.getInstance().removeAllCookies(null)
                                CookieManager.getInstance().flush()
                            } catch (_: Throwable) {}
                        }
                    )
                }
            }
        }
    }
}

@Composable
fun FirefoxOfficialLogo(modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        if (w <= 2f || h <= 2f) return@Canvas
        val cx = w * 0.50f
        val cy = h * 0.52f
        val r = (minOf(w, h) * 0.44f).coerceAtLeast(1f)

        // 1. Iconic Deep Ocean-Blue Globe (Zero Purple/Pink)
        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(
                    Color(0xFF38BDF8),
                    Color(0xFF0060DF),
                    Color(0xFF003087)
                ),
                center = Offset(cx - r * 0.18f, cy - r * 0.22f),
                radius = r * 1.15f
            ),
            radius = r * 0.78f,
            center = Offset(cx + r * 0.03f, cy + r * 0.02f)
        )

        // Subtle globe latitude shine
        drawArc(
            color = Color(0x55BAE6FD),
            startAngle = 205f,
            sweepAngle = 75f,
            useCenter = false,
            topLeft = Offset(cx - r * 0.62f, cy - r * 0.60f),
            size = Size(r * 1.24f, r * 1.24f),
            style = Stroke(width = r * 0.09f, cap = StrokeCap.Round)
        )

        // 2. Fiery Curling Fox Body & Tail Wrapping Clockwise Around the Globe
        val foxWrapPath = Path().apply {
            // Outer fiery flame silhouette starting from top-left tail tip sweeping under bottom to right flank
            moveTo(cx - r * 0.52f, cy - r * 0.76f)
            cubicTo(
                cx - r * 1.08f, cy - r * 0.36f,
                cx - r * 1.04f, cy + r * 0.58f,
                cx - r * 0.18f, cy + r * 0.96f
            )
            cubicTo(
                cx + r * 0.62f, cy + r * 1.06f,
                cx + r * 1.08f, cy + r * 0.44f,
                cx + r * 0.96f, cy - r * 0.28f
            )
            // Curve into fox right shoulder & neck
            cubicTo(
                cx + r * 0.88f, cy - r * 0.68f,
                cx + r * 0.52f, cy - r * 0.94f,
                cx + r * 0.14f, cy - r * 0.84f
            )
            // Inner fox cheek & snout curving left over top of globe
            cubicTo(
                cx - r * 0.10f, cy - r * 0.76f,
                cx - r * 0.20f, cy - r * 0.52f,
                cx + r * 0.04f, cy - r * 0.44f
            )
            cubicTo(
                cx + r * 0.26f, cy - r * 0.36f,
                cx + r * 0.54f, cy - r * 0.44f,
                cx + r * 0.56f, cy - r * 0.10f
            )
            // Inner belly hugging the right & bottom edge of the blue globe
            cubicTo(
                cx + r * 0.60f, cy + r * 0.36f,
                cx + r * 0.22f, cy + r * 0.66f,
                cx - r * 0.18f, cy + r * 0.58f
            )
            cubicTo(
                cx - r * 0.56f, cy + r * 0.48f,
                cx - r * 0.70f, cy + r * 0.02f,
                cx - r * 0.46f, cy - r * 0.34f
            )
            // Tail flare tucking back to top-left flame tip
            cubicTo(
                cx - r * 0.62f, cy - r * 0.48f,
                cx - r * 0.66f, cy - r * 0.66f,
                cx - r * 0.52f, cy - r * 0.76f
            )
            close()
        }
        drawPath(
            path = foxWrapPath,
            brush = Brush.linearGradient(
                colors = listOf(
                    Color(0xFFFFD54F),
                    Color(0xFFFF9100),
                    Color(0xFFFF5722),
                    Color(0xFFDD2C00)
                ),
                start = Offset(cx - r * 0.65f, cy - r * 0.80f),
                end = Offset(cx + r * 0.85f, cy + r * 0.85f)
            )
        )

        // 3. Bright Golden Tail Crest Highlight (Top-Left Flame Tip)
        val tailFlamePath = Path().apply {
            moveTo(cx - r * 0.52f, cy - r * 0.76f)
            cubicTo(
                cx - r * 0.90f, cy - r * 0.42f,
                cx - r * 0.92f, cy + r * 0.16f,
                cx - r * 0.58f, cy + r * 0.54f
            )
            cubicTo(
                cx - r * 0.72f, cy + r * 0.12f,
                cx - r * 0.66f, cy - r * 0.30f,
                cx - r * 0.38f, cy - r * 0.50f
            )
            close()
        }
        drawPath(
            path = tailFlamePath,
            brush = Brush.linearGradient(
                colors = listOf(Color(0xFFFFF176), Color(0xFFFFB300), Color(0xFFFF6D00)),
                start = Offset(cx - r * 0.55f, cy - r * 0.78f),
                end = Offset(cx - r * 0.60f, cy + r * 0.48f)
            )
        )

        // 4. Pointed Fox Ear & Bright Cheek Accent (Top-Right)
        val earPath = Path().apply {
            moveTo(cx + r * 0.18f, cy - r * 0.82f)
            lineTo(cx + r * 0.40f, cy - r * 1.04f)
            lineTo(cx + r * 0.54f, cy - r * 0.72f)
            close()
        }
        drawPath(
            path = earPath,
            brush = Brush.linearGradient(
                colors = listOf(Color(0xFFFFD54F), Color(0xFFFF7139)),
                start = Offset(cx + r * 0.36f, cy - r * 1.04f),
                end = Offset(cx + r * 0.44f, cy - r * 0.70f)
            )
        )
    }
}

@Composable
private fun FxMiniStatChip(label: String, tint: Color) {
    Surface(
        color = tint.copy(alpha = 0.14f),
        shape = RoundedCornerShape(6.dp),
        border = BorderStroke(0.65.dp, tint.copy(alpha = 0.40f))
    ) {
        Text(
            text = label,
            color = tint,
            fontSize = 8.6.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
        )
    }
}

@Composable
private fun FxSignalBars(bars: Int, activeColor: Color) {
    Row(
        horizontalArrangement = Arrangement.spacedBy(1.5.dp),
        verticalAlignment = Alignment.Bottom,
        modifier = Modifier.height(10.dp)
    ) {
        listOf(4.dp, 7.dp, 10.dp).forEachIndexed { idx, h ->
            val lit = bars > idx
            Box(
                modifier = Modifier
                    .width(2.6.dp)
                    .height(h)
                    .clip(RoundedCornerShape(1.dp))
                    .background(if (lit) activeColor else activeColor.copy(alpha = 0.25f))
            )
        }
    }
}
