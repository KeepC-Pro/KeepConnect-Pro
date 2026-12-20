package com.example.vpnclient.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.vpnclient.core.SniScanOptions
import com.example.vpnclient.core.SniScanResult
import com.example.vpnclient.core.SniScannerEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun DedicatedSniScannerDialog(
    activeServer: ServerNode?,
    onApplySniToSelected: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val isFa = AppTheme.isFa
    val isLight = AppTheme.isLight
    val isKeepT = AppTheme.isKeepTheme
    val scope = rememberCoroutineScope()

    val accentMain = if (isKeepT) KeepThemePalette.SacredGold else Color(0xFF2DD4BF)
    val accentAlt = if (isKeepT) KeepThemePalette.RoyalAmethyst else Color(0xFFA855F7)
    val accentCyan = Color(0xFF22D3EE)
    val cardBg = if (isKeepT) Color(0xE8160F34) else if (isLight) Color(0xFFFFFFFF) else Color(0xFF121826)
    val cardBorder = if (isKeepT) KeepThemePalette.BorderAmethyst else if (isLight) Color(0xFFCBD5E1) else Color(0xFF25324A)

    var selectedCategories by remember { mutableStateOf(setOf("reality", "cdn")) }
    var useTargetIpMode by remember { mutableStateOf(false) }
    var targetIpInput by remember {
        mutableStateOf(
            if (activeServer?.isVipLocked == true) ""
            else activeServer?.address?.takeUnless { it.equals("auto", true) }.orEmpty()
        )
    }
    var portText by remember { mutableStateOf("443") }
    var timeoutText by remember { mutableStateOf("2400") }
    var checkEch by remember { mutableStateOf(true) }
    var customDomainsText by remember { mutableStateOf("") }

    var isScanning by remember { mutableStateOf(false) }
    var testedCount by remember { mutableIntStateOf(0) }
    var totalCount by remember { mutableIntStateOf(0) }
    var idealCount by remember { mutableIntStateOf(0) }
    var okCount by remember { mutableIntStateOf(0) }
    var filterTab by remember { mutableIntStateOf(0) } // 0=All, 1=Ideal Reality, 2=Open, 3=DPI Reset
    var results by remember { mutableStateOf<List<SniScanResult>>(emptyList()) }
    var appliedSniDom by remember { mutableStateOf("") }
    var sniBannerMsg by remember { mutableStateOf("") }
    var sniBannerTick by remember { mutableIntStateOf(0) }
    LaunchedEffect(sniBannerTick) {
        if (sniBannerTick > 0) {
            kotlinx.coroutines.delay(2000)
            sniBannerMsg = ""
        }
    }
    fun showSniFeedback(msg: String) {
        sniBannerMsg = msg
        sniBannerTick++
    }

    DisposableEffect(Unit) {
        onDispose { SniScannerEngine.cancelScan() }
    }

    @Composable
    fun tfColors() = OutlinedTextFieldDefaults.colors(
        focusedTextColor = AppTheme.GrayLight,
        unfocusedTextColor = AppTheme.GrayLight,
        focusedBorderColor = accentMain,
        unfocusedBorderColor = cardBorder,
        focusedContainerColor = if (isLight) Color(0xFFF8FAFC) else Color(0xFF0A0F1C),
        unfocusedContainerColor = if (isLight) Color(0xFFF8FAFC) else Color(0xFF0A0F1C)
    )

    val displayedResults = remember(results, filterTab) {
        when (filterTab) {
            1 -> results.filter { it.isRealityIdeal }
            2 -> results.filter { it.handshakeOk }
            3 -> results.filter { it.isDpiReset || it.isDnsPoisoned }
            else -> results
        }
    }

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(modifier = Modifier.fillMaxSize(), color = AppTheme.PureBlack) {
            Box(modifier = Modifier.fillMaxSize()) {
                if (isKeepT) {
                    KeepThemeSacredBackdrop(isConnected = isScanning, modifier = Modifier.fillMaxSize())
                } else if (!isLight) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(170.dp)
                            .background(
                                Brush.verticalGradient(
                                    listOf(accentAlt.copy(alpha = 0.20f), accentCyan.copy(alpha = 0.08f), Color.Transparent)
                                )
                            )
                    )
                }

                Column(
                    modifier = Modifier.fillMaxSize().padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(9.dp)
                ) {
                    // === 3D MODERN HEADER ===
                    Row(
                        modifier = Modifier.fillMaxWidth(),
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
                                    .size(40.dp)
                                    .shadow(8.dp, RoundedCornerShape(12.dp), ambientColor = accentAlt.copy(alpha = 0.55f))
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(Brush.linearGradient(listOf(accentAlt, accentCyan)))
                                    .border(0.9.dp, Color.White.copy(alpha = 0.45f), RoundedCornerShape(12.dp))
                            ) {
                                Icon(Icons.Rounded.Radar, contentDescription = null, tint = Color.White, modifier = Modifier.size(21.dp))
                            }
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (isFa) "اسکنر تخصصی SNI و Reality" else "SNI & Reality Pro Scanner",
                                    color = accentMain,
                                    fontSize = 15.5.sp,
                                    fontWeight = FontWeight.Black
                                )
                                Text(
                                    text = if (isFa) "تست واقعی TLS 1.3 + H2 + ECH + تشخیص DPI Reset و مسمومیت DNS" else "TLS 1.3 + H2 + ECH + DPI Reset & DNS Poisoning Detector",
                                    color = AppTheme.GrayMuted,
                                    fontSize = 9.6.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                        Surface(
                            color = cardBg,
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(0.9.dp, cardBorder),
                            modifier = Modifier.size(36.dp).clickable { onDismiss() }
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(Icons.Rounded.Close, contentDescription = "Close", tint = AppTheme.GrayLight, modifier = Modifier.size(18.dp))
                            }
                        }
                    }

                    KpcFeedbackBanner(message = sniBannerMsg)

                    // === 3D CONTROL DECK CARD ===
                    Surface(
                        color = cardBg,
                        shape = RoundedCornerShape(16.dp),
                        border = BorderStroke(1.dp, cardBorder),
                        shadowElevation = 8.dp,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(11.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            // Mode Switch: Direct Reality Dest vs Custom Server IP (Bug-Host / VPS)
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                listOf(
                                    false to (if (isFa) "یابنده SNI ریالیتی (مستقیم)" else "Reality SNI (Direct)"),
                                    true to (if (isFa) "تست روی IP سرور (Bug-Host)" else "Test on Server IP (Bug-Host)")
                                ).forEach { (isIpMode, lbl) ->
                                    val sel = useTargetIpMode == isIpMode
                                    Box(
                                        contentAlignment = Alignment.Center,
                                        modifier = Modifier
                                            .weight(1f)
                                            .clip(RoundedCornerShape(10.dp))
                                            .background(
                                                if (sel) Brush.horizontalGradient(listOf(accentAlt, accentCyan))
                                                else Brush.horizontalGradient(listOf(AppTheme.ActionBtnBg, AppTheme.ActionBtnBg))
                                            )
                                            .border(0.9.dp, if (sel) Color.White.copy(alpha = 0.4f) else cardBorder, RoundedCornerShape(10.dp))
                                            .clickable { useTargetIpMode = isIpMode }
                                            .padding(vertical = 8.dp, horizontal = 6.dp)
                                    ) {
                                        Text(
                                            text = lbl,
                                            color = if (sel) Color.White else AppTheme.GrayMuted,
                                            fontSize = 10.sp,
                                            fontWeight = if (sel) FontWeight.ExtraBold else FontWeight.SemiBold,
                                            textAlign = TextAlign.Center,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                            }

                            // Category Chips (Multi-select)
                            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(
                                    "reality" to "Reality Top (20)",
                                    "cdn" to "CDN & Dev (17)",
                                    "iran" to (if (isFa) "داخلی ایران (16)" else "Iran Local (16)")
                                ).forEach { (cKey, cLbl) ->
                                    val chk = selectedCategories.contains(cKey)
                                    KpcModernSelectChip(
                                        label = cLbl,
                                        selected = chk,
                                        onClick = {
                                            selectedCategories = if (chk) selectedCategories - cKey else selectedCategories + cKey
                                        }
                                    )
                                }
                            }

                            if (useTargetIpMode) {
                                OutlinedTextField(
                                    value = targetIpInput,
                                    onValueChange = { targetIpInput = it },
                                    label = { Text(if (isFa) "IP سرور یا IP تمیز کلودفلر" else "Target Server / Clean IP", fontSize = 9.8.sp) },
                                    singleLine = true,
                                    shape = RoundedCornerShape(11.dp),
                                    modifier = Modifier.fillMaxWidth(),
                                    colors = tfColors()
                                )
                            }

                            // Port + Timeout (ms) + ECH toggle row (now fully editable!)
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                OutlinedTextField(
                                    value = portText,
                                    onValueChange = { portText = it.filter { c -> c.isDigit() }.take(5) },
                                    label = { Text("Port", fontSize = 9.5.sp) },
                                    singleLine = true,
                                    shape = RoundedCornerShape(11.dp),
                                    modifier = Modifier.weight(0.85f),
                                    colors = tfColors()
                                )
                                OutlinedTextField(
                                    value = timeoutText,
                                    onValueChange = { timeoutText = it.filter { c -> c.isDigit() }.take(4) },
                                    label = { Text("Timeout ms", fontSize = 9.5.sp) },
                                    singleLine = true,
                                    shape = RoundedCornerShape(11.dp),
                                    modifier = Modifier.weight(1.1f),
                                    colors = tfColors()
                                )
                                Box(
                                    contentAlignment = Alignment.Center,
                                    modifier = Modifier
                                        .height(50.dp)
                                        .clip(RoundedCornerShape(11.dp))
                                        .background(
                                            if (checkEch) Brush.horizontalGradient(listOf(Color(0xFF0F766E), accentCyan))
                                            else Brush.horizontalGradient(listOf(AppTheme.ActionBtnBg, AppTheme.ActionBtnBg))
                                        )
                                        .border(0.9.dp, if (checkEch) accentCyan else cardBorder, RoundedCornerShape(11.dp))
                                        .clickable { checkEch = !checkEch }
                                        .padding(horizontal = 12.dp)
                                ) {
                                    Text(
                                        text = if (checkEch) "ECH ✓" else "ECH",
                                        color = if (checkEch) Color.White else AppTheme.GrayMuted,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Black,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                            }

                            OutlinedTextField(
                                value = customDomainsText,
                                onValueChange = { customDomainsText = it },
                                label = { Text(if (isFa) "دامنه‌های دلخواه (با ویرگول یا خط جدید - اختیاری)" else "Custom SNI domains (comma/newline - optional)", fontSize = 9.6.sp) },
                                singleLine = true,
                                shape = RoundedCornerShape(11.dp),
                                modifier = Modifier.fillMaxWidth(),
                                colors = tfColors()
                            )
                        }
                    }

                    // === START / LIVE 3D PROGRESS + STOP ===
                    if (isScanning) {
                        val frac = if (totalCount > 0) (testedCount.toFloat() / totalCount.toFloat()).coerceIn(0f, 1f) else 0f
                        Surface(
                            color = cardBg,
                            shape = RoundedCornerShape(14.dp),
                            border = BorderStroke(1.1.dp, accentMain),
                            shadowElevation = 8.dp,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.weight(1f)) {
                                        CircularProgressIndicator(modifier = Modifier.size(14.dp), color = accentMain, strokeWidth = 2.dp)
                                        Text(
                                            text = "SNI $testedCount/$totalCount • Ideal: $idealCount • OK: $okCount",
                                            color = accentMain,
                                            fontSize = 10.2.sp,
                                            fontWeight = FontWeight.ExtraBold,
                                            fontFamily = FontFamily.Monospace
                                        )
                                    }
                                    Surface(
                                        color = Color(0xFF450A0A),
                                        shape = RoundedCornerShape(7.dp),
                                        border = BorderStroke(0.9.dp, Color(0xFFF87171)),
                                        modifier = Modifier.clickable { SniScannerEngine.cancelScan() }
                                    ) {
                                        Text(if (isFa) "توقف" else "STOP", color = Color(0xFFFCA5A5), fontSize = 9.5.sp, fontWeight = FontWeight.Black, modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp))
                                    }
                                }
                                LinearProgressIndicator(
                                    progress = { frac },
                                    color = accentMain,
                                    trackColor = cardBorder,
                                    modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(4.dp))
                                )
                            }
                        }
                    } else {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Box(
                                contentAlignment = Alignment.Center,
                                modifier = Modifier
                                    .weight(1.35f)
                                    .height(44.dp)
                                    .shadow(8.dp, RoundedCornerShape(12.dp), ambientColor = accentAlt.copy(alpha = 0.5f))
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(Brush.horizontalGradient(listOf(accentAlt, accentCyan)))
                                    .border(0.9.dp, Color.White.copy(alpha = 0.35f), RoundedCornerShape(12.dp))
                                    .clickable {
                                        isScanning = true
                                        testedCount = 0; totalCount = 0; idealCount = 0; okCount = 0
                                        results = emptyList()
                                        val opts = SniScanOptions(
                                            categories = selectedCategories,
                                            customDomainsRaw = customDomainsText,
                                            targetServerIp = if (useTargetIpMode) targetIpInput.trim() else "",
                                            port = portText.toIntOrNull()?.takeIf { it in 1..65535 } ?: 443,
                                            checkEch = checkEch,
                                            timeoutMs = timeoutText.toIntOrNull()?.coerceIn(900, 6000) ?: 2400
                                        )
                                        scope.launch {
                                            val finalRes = withContext(Dispatchers.IO) {
                                                SniScannerEngine.scanSniPool(opts) { t, tot, idl, ok, partial ->
                                                    scope.launch(Dispatchers.Main) {
                                                        testedCount = t; totalCount = tot; idealCount = idl; okCount = ok
                                                        results = partial
                                                    }
                                                }
                                            }
                                            results = finalRes
                                            isScanning = false
                                        }
                                    }
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Icon(Icons.Rounded.PlayArrow, contentDescription = null, tint = Color.White, modifier = Modifier.size(18.dp))
                                    Text(if (isFa) "شروع اسکن عمیق SNI" else "Start Deep SNI Scan", color = Color.White, fontWeight = FontWeight.Black, fontSize = 12.sp)
                                }
                            }
                            if (results.any { it.handshakeOk }) {
                                KpcActionFeedbackButton(
                                    label = if (isFa) "کپی همه" else "Copy All",
                                    confirmedLabel = if (isFa) "کپی شد" else "Copied",
                                    icon = Icons.Rounded.ContentCopy,
                                    autoFlash = true,
                                    containerColor = cardBg,
                                    contentColor = accentMain,
                                    borderColor = cardBorder,
                                    compact = false,
                                    modifier = Modifier.weight(0.72f).height(44.dp)
                                ) {
                                    val good = results.filter { it.isRealityIdeal }.ifEmpty { results.filter { it.handshakeOk } }
                                    val text = good.joinToString("\n") { it.domain }
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    cm.setPrimaryClip(ClipData.newPlainText("Clean SNIs", text))
                                    showSniFeedback(if (isFa) "${good.size} دامنه SNI کپی شد" else "Copied ${good.size} SNI(s)")
                                }
                            }
                        }
                    }

                    // Filter Tabs for Live Results
                    if (results.isNotEmpty()) {
                        val cAll = results.size
                        val cIdeal = results.count { it.isRealityIdeal }
                        val cOpen = results.count { it.handshakeOk }
                        val cDpi = results.count { it.isDpiReset || it.isDnsPoisoned }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                            listOf(
                                0 to "All ($cAll)",
                                1 to "Reality ($cIdeal)",
                                2 to "Open ($cOpen)",
                                3 to "DPI/DNS ($cDpi)"
                            ).forEach { (idx, lbl) ->
                                val sel = filterTab == idx
                                Surface(
                                    color = if (sel) accentAlt.copy(alpha = 0.25f) else cardBg,
                                    shape = RoundedCornerShape(9.dp),
                                    border = BorderStroke(0.9.dp, if (sel) accentMain else cardBorder),
                                    modifier = Modifier.weight(1f).clickable { filterTab = idx }
                                ) {
                                    Text(lbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, textAlign = TextAlign.Center, maxLines = 1, modifier = Modifier.padding(vertical = 6.dp))
                                }
                            }
                        }
                    }

                    // Results List
                    LazyColumn(
                        modifier = Modifier.weight(1f).fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(7.dp)
                    ) {
                        items(displayedResults, key = { it.domain }) { item ->
                            val accentCol = when {
                                item.isRealityIdeal -> Color(0xFF4ADE80)
                                item.handshakeOk -> accentCyan
                                item.isDpiReset || item.isDnsPoisoned -> Color(0xFFFBBF24)
                                else -> Color(0xFFF87171)
                            }
                            val isActiveApplied = appliedSniDom == item.domain
                            val borderCol by animateColorAsState(
                                targetValue = if (isActiveApplied) Color(0xFF4ADE80) else accentCol.copy(alpha = 0.50f),
                                animationSpec = tween(220),
                                label = "sniCardBorder"
                            )
                            Surface(
                                color = if (isActiveApplied && !isLight) Color(0xFF0A2A24) else cardBg,
                                shape = RoundedCornerShape(13.dp),
                                border = BorderStroke(if (isActiveApplied) 1.2.dp else 0.9.dp, borderCol),
                                shadowElevation = 4.dp,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(7.dp), modifier = Modifier.weight(1f)) {
                                            Box(
                                                contentAlignment = Alignment.Center,
                                                modifier = Modifier
                                                    .size(28.dp)
                                                    .clip(CircleShape)
                                                    .background(accentCol.copy(alpha = 0.16f))
                                                    .border(0.9.dp, accentCol.copy(alpha = 0.65f), CircleShape)
                                            ) {
                                                Text(
                                                    text = if (item.handshakeOk) "${item.score}" else "0",
                                                    color = accentCol,
                                                    fontSize = 9.5.sp,
                                                    fontWeight = FontWeight.Black,
                                                    fontFamily = FontFamily.Monospace
                                                )
                                            }
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(item.domain, color = AppTheme.GrayLight, fontSize = 11.8.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                                Text(
                                                    text = if (item.handshakeOk) {
                                                        "${item.tlsVersion} • ${item.alpn}${if (item.echSupported) " • ECH" else ""} • ${item.resolvedIp}"
                                                    } else {
                                                        "IP: ${item.resolvedIp} • ${item.error}"
                                                    },
                                                    color = AppTheme.GrayMuted,
                                                    fontSize = 8.8.sp,
                                                    fontFamily = FontFamily.Monospace,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                            }
                                        }
                                        Surface(
                                            color = accentCol.copy(alpha = 0.15f),
                                            shape = RoundedCornerShape(6.dp),
                                            border = BorderStroke(0.7.dp, accentCol.copy(alpha = 0.5f))
                                        ) {
                                            Text(
                                                text = if (item.handshakeOk) "${item.rttMs}ms • ${item.verdict}" else item.verdict,
                                                color = accentCol,
                                                fontSize = 8.6.sp,
                                                fontWeight = FontWeight.Black,
                                                fontFamily = FontFamily.Monospace,
                                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.5.dp)
                                            )
                                        }
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End, verticalAlignment = Alignment.CenterVertically) {
                                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            KpcActionFeedbackButton(
                                                label = if (isFa) "کپی" else "Copy",
                                                confirmedLabel = if (isFa) "کپی شد" else "Copied",
                                                icon = Icons.Rounded.ContentCopy,
                                                autoFlash = true,
                                                containerColor = AppTheme.ActionBtnBg,
                                                contentColor = accentCyan,
                                                borderColor = AppTheme.ActionBtnBorder
                                            ) {
                                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                                cm.setPrimaryClip(ClipData.newPlainText("SNI", item.domain))
                                                showSniFeedback(if (isFa) "کپی شد: ${item.domain}" else "Copied: ${item.domain}")
                                            }
                                            if (item.handshakeOk && activeServer != null && !activeServer.isVipLocked) {
                                                KpcActionFeedbackButton(
                                                    label = "Use SNI",
                                                    confirmedLabel = if (isFa) "اعمال شد" else "Active",
                                                    icon = Icons.Rounded.Bolt,
                                                    isConfirmed = isActiveApplied
                                                ) {
                                                    onApplySniToSelected(item.domain)
                                                    appliedSniDom = item.domain
                                                    showSniFeedback(if (isFa) "SNI اعمال شد: ${item.domain}" else "Applied SNI: ${item.domain}")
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
    }
}
