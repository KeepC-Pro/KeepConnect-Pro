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

    val accentMain = if (isKeepT) KeepThemePalette.SacredGold else Color(0xFFE879F9)
    val accentEnd = if (isKeepT) KeepThemePalette.RoyalAmethyst else Color(0xFF7C3AED)
    val accentCyan = Color(0xFF22D3EE)

    var selectedCategories by remember { mutableStateOf(setOf("reality", "cdn", "cloud")) }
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
    fun tfColors() = kpcSculptedTextFieldColors(accentMain)

    val displayedResults = remember(results, filterTab) {
        when (filterTab) {
            1 -> results.filter { it.isRealityIdeal }
            2 -> results.filter { it.handshakeOk }
            3 -> results.filter { it.isDpiReset || it.isDnsPoisoned }
            else -> results
        }
    }

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        KpcSculptedBackdrop {
            Column(
                modifier = Modifier.fillMaxSize().padding(horizontal = 14.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                KpcSculptedHeaderCard(
                    title = if (isFa) "اسکنر تخصصی SNI و Reality" else "SNI & Reality Pro Scanner",
                    subtitle = if (isFa) "تست واقعی TLS 1.3 + H2 + ECH + تشخیص DPI Reset و مسمومیت DNS" else "TLS 1.3 + H2 + ECH + DPI Reset & DNS Poisoning Detector",
                    icon = Icons.Rounded.Radar,
                    colorStart = accentMain,
                    colorEnd = accentEnd,
                    badgeText = "${SniScannerEngine.TOTAL_CURATED_COUNT}+ SNI",
                    onDismiss = onDismiss
                )

                KpcFeedbackBanner(message = sniBannerMsg)

                // === SCULPTED CONTROL DECK CARD ===
                Settings3DCard(accent = accentMain) {
                    // Mode Switch: Direct Reality Dest vs Custom Server IP (Bug-Host / VPS)
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                        listOf(
                            Triple(false, if (isFa) "SNI ریالیتی" else "Reality SNI", if (isFa) "اسکن مستقیم" else "Direct Probe"),
                            Triple(true, if (isFa) "تست Bug-Host" else "Bug-Host", if (isFa) "روی IP سرور" else "Custom Server IP")
                        ).forEach { (isIpMode, lbl, sub) ->
                            Settings3DKeycap(
                                label = lbl,
                                subLabel = sub,
                                selected = useTargetIpMode == isIpMode,
                                accentStart = accentMain,
                                accentEnd = accentEnd,
                                modifier = Modifier.weight(1f)
                            ) { useTargetIpMode = isIpMode }
                        }
                    }

                    // 5 Curated Category Chips (Multi-select)
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        val allKeys = setOf("reality", "cdn", "cloud", "gaming", "iran")
                        Settings3DKeycap(
                            label = if (isFa) "همه (${SniScannerEngine.TOTAL_CURATED_COUNT})" else "All (${SniScannerEngine.TOTAL_CURATED_COUNT})",
                            selected = selectedCategories.containsAll(allKeys),
                            accentStart = accentCyan,
                            accentEnd = accentEnd,
                            horizontalPadding = 12.dp,
                            modifier = Modifier.height(34.dp)
                        ) {
                            selectedCategories = if (selectedCategories.containsAll(allKeys)) setOf("reality") else allKeys
                        }
                        listOf(
                            "reality" to "Reality (${SniScannerEngine.REALITY_TOP_DOMAINS.size})",
                            "cdn" to "CDN & Dev (${SniScannerEngine.CDN_DEV_DOMAINS.size})",
                            "cloud" to "Cloud/SaaS (${SniScannerEngine.CLOUD_SAAS_DOMAINS.size})",
                            "gaming" to "Gaming/Media (${SniScannerEngine.GAMING_MEDIA_DOMAINS.size})",
                            "iran" to (if (isFa) "داخلی ایران (${SniScannerEngine.IRAN_LOCAL_DOMAINS.size})" else "Iran Local (${SniScannerEngine.IRAN_LOCAL_DOMAINS.size})")
                        ).forEach { (cKey, cLbl) ->
                            val chk = selectedCategories.contains(cKey)
                            Settings3DKeycap(
                                label = cLbl,
                                selected = chk,
                                accentStart = accentMain,
                                accentEnd = accentEnd,
                                horizontalPadding = 12.dp,
                                modifier = Modifier.height(34.dp)
                            ) {
                                selectedCategories = if (chk) selectedCategories - cKey else selectedCategories + cKey
                            }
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

                    // Port + Timeout (ms) + ECH toggle row
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(7.dp),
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
                        Settings3DKeycap(
                            label = if (checkEch) "ECH ✓" else "ECH",
                            selected = checkEch,
                            accentStart = Color(0xFF06B6D4),
                            accentEnd = Color(0xFF0D9488),
                            horizontalPadding = 10.dp,
                            modifier = Modifier.padding(top = 6.dp).width(74.dp).height(50.dp)
                        ) { checkEch = !checkEch }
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

                // === START / LIVE PROGRESS + STOP ===
                if (isScanning) {
                    val frac = if (totalCount > 0) (testedCount.toFloat() / totalCount.toFloat()).coerceIn(0f, 1f) else 0f
                    Settings3DCard(accent = accentMain) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(7.dp), modifier = Modifier.weight(1f)) {
                                CircularProgressIndicator(modifier = Modifier.size(14.dp), color = accentMain, strokeWidth = 2.dp)
                                Text(
                                    text = "SNI $testedCount/$totalCount • Ideal: $idealCount • OK: $okCount",
                                    color = accentMain,
                                    fontSize = 10.2.sp,
                                    fontWeight = FontWeight.ExtraBold,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(Color(0xFF7F1D1D).copy(alpha = 0.85f))
                                    .border(0.9.dp, Color(0xFFF87171), RoundedCornerShape(8.dp))
                                    .clickable { SniScannerEngine.cancelScan() }
                                    .padding(horizontal = 10.dp, vertical = 4.5.dp)
                            ) {
                                Text(if (isFa) "توقف" else "STOP", color = Color(0xFFFECACA), fontSize = 9.5.sp, fontWeight = FontWeight.Black)
                            }
                        }
                        LinearProgressIndicator(
                            progress = { frac },
                            color = accentMain,
                            trackColor = S3D.wellBg,
                            modifier = Modifier.fillMaxWidth().height(7.dp).clip(RoundedCornerShape(4.dp))
                        )
                    }
                } else {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        KpcSculptedPrimaryButton(
                            label = if (isFa) "شروع اسکن عمیق SNI" else "Start Deep SNI Scan",
                            icon = Icons.Rounded.PlayArrow,
                            colorStart = accentMain,
                            colorEnd = accentEnd,
                            modifier = Modifier.weight(1f)
                        ) {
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
                        if (results.any { it.handshakeOk }) {
                            KpcSculptedSecondaryButton(
                                label = if (isFa) "کپی همه" else "Copy All",
                                icon = Icons.Rounded.ContentCopy,
                                accent = accentMain,
                                height = 46.dp,
                                modifier = Modifier.width(106.dp)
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
                            Triple(0, if (isFa) "همه" else "All", "$cAll"),
                            Triple(1, "Reality", "$cIdeal"),
                            Triple(2, if (isFa) "باز" else "Open", "$cOpen"),
                            Triple(3, "DPI/DNS", "$cDpi")
                        ).forEach { (idx, lbl, cnt) ->
                            Settings3DKeycap(
                                label = lbl,
                                subLabel = cnt,
                                selected = filterTab == idx,
                                accentStart = accentMain,
                                accentEnd = accentEnd,
                                horizontalPadding = 5.dp,
                                modifier = Modifier.weight(1f)
                            ) { filterTab = idx }
                        }
                    }
                }

                // Results List
                LazyColumn(
                    modifier = Modifier.weight(1f).fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(displayedResults, key = { it.domain }) { item ->
                        val accentCol = when {
                            item.isRealityIdeal -> Color(0xFF4ADE80)
                            item.handshakeOk -> accentCyan
                            item.isDpiReset || item.isDnsPoisoned -> Color(0xFFFBBF24)
                            else -> Color(0xFFF87171)
                        }
                        val isActiveApplied = appliedSniDom == item.domain
                        val activeBorderCol by animateColorAsState(
                            targetValue = if (isActiveApplied) Color(0xFF4ADE80) else accentCol,
                            animationSpec = tween(220),
                            label = "sniCardBorder"
                        )
                        KpcSculptedWell(
                            accent = activeBorderCol,
                            padding = PaddingValues(11.dp)
                        ) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.weight(1f)) {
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
                                        Text(item.domain, color = S3D.textPrimary, fontSize = 11.8.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        Text(
                                            text = if (item.handshakeOk) {
                                                "[${item.category}] ${item.tlsVersion} • ${item.alpn}${if (item.echSupported) " • ECH" else ""} • ${item.resolvedIp}"
                                            } else {
                                                "[${item.category}] IP: ${item.resolvedIp} • ${item.error}"
                                            },
                                            color = S3D.textMuted,
                                            fontSize = 8.8.sp,
                                            fontFamily = FontFamily.Monospace,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                                Box(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(6.dp))
                                        .background(accentCol.copy(alpha = 0.15f))
                                        .border(0.75.dp, accentCol.copy(alpha = 0.55f), RoundedCornerShape(6.dp))
                                        .padding(horizontal = 6.dp, vertical = 2.5.dp)
                                ) {
                                    Text(
                                        text = if (item.handshakeOk) "${item.rttMs}ms • ${item.verdict}" else item.verdict,
                                        color = accentCol,
                                        fontSize = 8.6.sp,
                                        fontWeight = FontWeight.Black,
                                        fontFamily = FontFamily.Monospace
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
                                        containerColor = S3D.cardFaceTop,
                                        contentColor = accentCyan,
                                        borderColor = accentCyan.copy(alpha = 0.45f)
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
