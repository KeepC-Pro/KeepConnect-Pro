package com.example.vpnclient.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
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
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.vpnclient.core.KpcToast
import com.example.vpnclient.core.WifiShareProxyServer
import com.example.vpnclient.service.TunnelVpnService
import com.example.vpnclient.utils.QrCodeHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun WifiShareConfigDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val isFa = AppTheme.isFa
    val scope = rememberCoroutineScope()
    val accent = Color(0xFF2DD4BF)

    var activeTab by remember { mutableIntStateOf(0) } // 0 = All Apps / QR, 1 = Limits & Auth, 2 = Clients
    var httpPortText by remember { mutableStateOf(WifiShareProxyServer.getHttpPort(context).toString()) }
    var socksPortText by remember { mutableStateOf(WifiShareProxyServer.getSocksPort(context).toString()) }
    var maxUsers by remember { mutableIntStateOf(WifiShareProxyServer.getMaxUsers(context)) }
    var requireAuth by remember { mutableStateOf(WifiShareProxyServer.isAuthRequired(context)) }
    var username by remember { mutableStateOf(WifiShareProxyServer.getUsername(context)) }
    var password by remember { mutableStateOf(WifiShareProxyServer.getPassword(context)) }
    var showPass by remember { mutableStateOf(false) }
    var speedLimitKbps by remember { mutableIntStateOf(WifiShareProxyServer.getSpeedLimitKbps(context)) }
    var dataLimitMb by remember { mutableIntStateOf(WifiShareProxyServer.getDataLimitMb(context)) }
    var autoStart by remember { mutableStateOf(WifiShareProxyServer.isAutoStartWithVpn(context)) }
    var isTogglingRoot by remember { mutableStateOf(false) }
    var activeQrMode by remember { mutableIntStateOf(0) } // 0 = Telegram, 1 = Full-Device SOCKS5 VPN

    var localIps by remember { mutableStateOf<List<Pair<String, String>>>(emptyList()) }
    var statusMsg by remember { mutableStateOf(WifiShareProxyServer.lastStatusMessage) }

    LaunchedEffect(Unit) {
        WifiShareProxyServer.checkRootAccessAsync()
        while (true) {
            localIps = withContext(Dispatchers.IO) { WifiShareProxyServer.detectLocalWifiOrHotspotIps() }
            delay(3000)
        }
    }

    fun persistOptions() {
        WifiShareProxyServer.saveSettings(
            context = context,
            httpPort = httpPortText.toIntOrNull() ?: 10889,
            socksPort = socksPortText.toIntOrNull() ?: 10888,
            maxUsers = maxUsers,
            requireAuth = requireAuth,
            username = username,
            password = password,
            speedLimitKbps = speedLimitKbps,
            dataLimitMb = dataLimitMb,
            autoStartWithVpn = autoStart
        )
    }

    fun copyWithToast(label: String, value: String) {
        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, value))
        KpcToast.makeText(context, if (isFa) "کپی شد ✓ ($label)" else "Copied $label ✓", Toast.LENGTH_SHORT).show()
    }

    @Composable
    fun tfColors() = OutlinedTextFieldDefaults.colors(
        focusedTextColor = AppTheme.GrayLight,
        unfocusedTextColor = AppTheme.GrayLight,
        focusedBorderColor = accent,
        unfocusedBorderColor = AppTheme.ConfigCardBorder
    )

    val running = WifiShareProxyServer.isRunning
    val rootActive = WifiShareProxyServer.isRootHotspotActive
    val primaryIp = localIps.firstOrNull()?.first ?: "192.168.43.1"
    val displayHttpPort = if (running) WifiShareProxyServer.activeHttpPort else (httpPortText.toIntOrNull() ?: 10889)
    val displaySocksPort = if (running) WifiShareProxyServer.activeSocksPort else (socksPortText.toIntOrNull() ?: 10888)

    val tgUri = remember(primaryIp, displaySocksPort, requireAuth, username, password) {
        WifiShareProxyServer.buildTelegramSocksUri(primaryIp, displaySocksPort, requireAuth, username, password)
    }
    val socksUri = remember(primaryIp, displaySocksPort, requireAuth, username, password) {
        WifiShareProxyServer.buildSocksClientUri(primaryIp, displaySocksPort, requireAuth, username, password)
    }
    val portalUrl = remember(primaryIp, displayHttpPort) { WifiShareProxyServer.buildPortalUrl(primaryIp, displayHttpPort) }
    val pacUrl = remember(primaryIp, displayHttpPort) { WifiShareProxyServer.buildPacUrl(primaryIp, displayHttpPort) }

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(modifier = Modifier.fillMaxSize(), color = AppTheme.PureBlack) {
            Column(modifier = Modifier.fillMaxSize().padding(14.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
                // Header
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (isFa) "اشتراک کامل روی WiFi (همه برنامه‌ها)" else "Share on WiFi (Full-Device & Hotspot)",
                            color = accent, fontSize = 15.sp, fontWeight = FontWeight.ExtraBold
                        )
                        Text(
                            text = when {
                                rootActive -> "ROOT TUNNEL LIVE • ${WifiShareProxyServer.activeRootInfo}"
                                running -> "LIVE (TCP+UDP) • $primaryIp • Users: ${WifiShareProxyServer.activeClientsSnapshot.size}/${if (maxUsers == 0) "∞" else maxUsers}"
                                else -> if (isFa) "تونل تلگرام، تمام برنامه‌ها (TCP+UDP) و Root Hotspot" else "Telegram QR, Full-Device SOCKS5 (UDP) & Root Hotspot"
                            },
                            color = if (running || rootActive) Color(0xFF4ADE80) else AppTheme.GrayMuted,
                            fontSize = 9.5.sp, fontFamily = FontFamily.Monospace, maxLines = 1, overflow = TextOverflow.Ellipsis
                        )
                    }
                    IconButton(onClick = onDismiss, modifier = Modifier.size(28.dp)) {
                        Icon(Icons.Rounded.Close, contentDescription = "Close", tint = AppTheme.GrayMuted)
                    }
                }

                // 3-Tab Navigation Bar
                Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(11.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                    Row(modifier = Modifier.fillMaxWidth().padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        listOf(
                            Triple(0, Icons.Rounded.QrCode2, if (isFa) "تونل کل دستگاه" else "All Apps"),
                            Triple(1, Icons.Rounded.Tune, if (isFa) "محدودیت و رمز" else "Limits"),
                            Triple(2, Icons.Rounded.Devices, if (isFa) "کاربران (${WifiShareProxyServer.activeClientsSnapshot.size})" else "Users (${WifiShareProxyServer.activeClientsSnapshot.size})")
                        ).forEach { (tabId, ic, lbl) ->
                            val sel = activeTab == tabId
                            Surface(
                                color = if (sel) Color(0xFF024F4D) else Color.Transparent,
                                shape = RoundedCornerShape(8.dp),
                                border = if (sel) BorderStroke(0.8.dp, accent.copy(alpha = 0.65f)) else null,
                                modifier = Modifier.weight(1f).height(34.dp).clickable { activeTab = tabId }
                            ) {
                                Row(modifier = Modifier.fillMaxSize().padding(horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.Center) {
                                    Icon(ic, contentDescription = null, tint = if (sel) Color(0xFF5EEAD4) else AppTheme.GrayMuted, modifier = Modifier.size(14.dp))
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text(lbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = if (sel) FontWeight.ExtraBold else FontWeight.SemiBold, maxLines = 1)
                                }
                            }
                        }
                    }
                }

                Column(modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(9.dp)) {
                    when (activeTab) {
                        // ==================== TAB 0: FULL-DEVICE TUNNEL & TELEGRAM ====================
                        0 -> {
                            // 1. Root Transparent Hotspot Card (Zero setup on client device!)
                            Surface(
                                color = AppTheme.ConfigCardBg,
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(0.95.dp, if (rootActive) Color(0xFF4ADE80) else if (WifiShareProxyServer.isRootAvailable) accent.copy(alpha = 0.55f) else AppTheme.ConfigCardBorder),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.weight(1f)) {
                                            Icon(Icons.Rounded.Security, contentDescription = null, tint = if (rootActive) Color(0xFF4ADE80) else Color(0xFFFBBF24), modifier = Modifier.size(17.dp))
                                            Text(
                                                text = if (isFa) "تونل شفاف کل دستگاه (Root Hotspot)" else "Zero-Setup Transparent Hotspot (Root)",
                                                color = AppTheme.GrayLight, fontSize = 11.5.sp, fontWeight = FontWeight.ExtraBold
                                            )
                                        }
                                        Surface(
                                            color = when {
                                                rootActive -> Color(0xFF064E3B)
                                                WifiShareProxyServer.isRootAvailable -> Color(0x222DD4BF)
                                                else -> Color(0x22FBBF24)
                                            },
                                            shape = RoundedCornerShape(6.dp)
                                        ) {
                                            Text(
                                                text = when {
                                                    rootActive -> "ACTIVE"
                                                    WifiShareProxyServer.isRootAvailable -> "ROOT OK"
                                                    else -> "NO ROOT"
                                                },
                                                color = when {
                                                    rootActive -> Color(0xFF4ADE80)
                                                    WifiShareProxyServer.isRootAvailable -> accent
                                                    else -> Color(0xFFFBBF24)
                                                },
                                                fontSize = 8.5.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace,
                                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                            )
                                        }
                                    }
                                    Text(
                                        text = if (WifiShareProxyServer.isRootAvailable) {
                                            if (isFa) "گوشی شما روت است: با روشن کردن این گزینه، بدون هیچ تنظیمی روی گوشی دوم، تمام برنامه‌ها (تلگرام، اینستاگرام، بازی‌ها و...) خودکار از VPN عبور می‌کنند."
                                            else "Root detected! Enabling routes 100% of hotspot TCP+UDP+DNS traffic directly into VPN tun0 with zero client setup."
                                        } else {
                                            if (isFa) "تنظیم پروکسی وای‌فای اندروید فقط روی مرورگر اثر دارد و گوشی غیرروت اجازه NAT هات‌اسپات را نمی‌دهد. برای باز شدن تلگرام و کل برنامه‌ها از یکی از دو QR کد پایین استفاده کنید:"
                                            else "Non-rooted Android blocks kernel hotspot NAT. To tunnel Telegram or ALL apps on the client device, scan one of the ready QR codes below:"
                                        },
                                        color = AppTheme.GrayMuted, fontSize = 9.6.sp, lineHeight = 13.5.sp
                                    )
                                    if (WifiShareProxyServer.isRootAvailable) {
                                        Button(
                                            enabled = !isTogglingRoot,
                                            onClick = {
                                                isTogglingRoot = true
                                                scope.launch {
                                                    if (rootActive) {
                                                        WifiShareProxyServer.stopRootTransparentHotspot()
                                                        statusMsg = if (isFa) "✓ تونل شفاف روت متوقف شد" else "✓ Root Transparent Hotspot stopped"
                                                    } else {
                                                        val (_, msg) = withContext(Dispatchers.IO) {
                                                            WifiShareProxyServer.startRootTransparentHotspot()
                                                        }
                                                        statusMsg = msg
                                                    }
                                                    isTogglingRoot = false
                                                }
                                            },
                                            colors = ButtonDefaults.buttonColors(containerColor = if (rootActive) Color(0xFFB91C1C) else Color(0xFF024F4D)),
                                            shape = RoundedCornerShape(9.dp),
                                            modifier = Modifier.fillMaxWidth().height(38.dp)
                                        ) {
                                            Text(
                                                text = if (isTogglingRoot) "..." else if (rootActive) (if (isFa) "■ توقف تونل شفاف روت" else "■ Stop Root Tunnel") else (if (isFa) "⚡ فعال‌سازی تونل شفاف روت (همه برنامه‌ها)" else "⚡ Enable Root Transparent Tunnel"),
                                                color = Color.White, fontSize = 10.5.sp, fontWeight = FontWeight.ExtraBold
                                            )
                                        }
                                    }
                                }
                            }

                            // 2. One-Tap QR Code Card: Telegram SOCKS5 & Full-Device VPN (TCP + UDP)
                            val activeUri = if (activeQrMode == 0) tgUri else socksUri
                            val qrBmp by produceState<android.graphics.Bitmap?>(initialValue = null, key1 = activeUri) {
                                value = withContext(Dispatchers.Default) { QrCodeHelper.generateQrBitmap(activeUri, 480) }
                            }
                            Surface(
                                color = AppTheme.ConfigCardBg,
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(0.95.dp, if (activeQrMode == 0) Color(0xFF38BDF8).copy(alpha = 0.65f) else accent.copy(alpha = 0.65f)),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf(
                                            0 to (if (isFa) "تلگرام (بدون برنامه اضافه)" else "Telegram Direct"),
                                            1 to (if (isFa) "کل دستگاه (KeepConnect/v2rayNG)" else "Full Device (VPN App)")
                                        ).forEach { (m, lbl) ->
                                            val sel = activeQrMode == m
                                            Surface(
                                                color = if (sel) (if (m == 0) Color(0xFF0369A1) else Color(0xFF024F4D)) else AppTheme.ActionBtnBg,
                                                shape = RoundedCornerShape(8.dp),
                                                border = BorderStroke(0.85.dp, if (sel) (if (m == 0) Color(0xFF38BDF8) else accent) else AppTheme.ActionBtnBorder),
                                                modifier = Modifier.weight(1f).clickable { activeQrMode = m }
                                            ) {
                                                Text(lbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 7.dp, horizontal = 4.dp))
                                            }
                                        }
                                    }

                                    Text(
                                        text = if (activeQrMode == 0) {
                                            if (isFa) "در گوشی دوم دوربین را بگیرید تا مستقیم داخل تلگرام فعال شود (بدون نیاز به هیچ فیلترشکنی روی گوشی دوم):"
                                            else "Scan on client phone to activate Telegram directly over hotspot (no VPN app needed on client):"
                                        } else {
                                            if (isFa) "این QR را در KeepConnect / v2rayNG / NekoBox / Shadowrocket گوشی دوم اسکن و Connect بزنید (کل برنامه‌ها + بازی‌ها TCP/UDP):"
                                            else "Scan inside KeepConnect / v2rayNG / NekoBox / Shadowrocket on client device to tunnel 100% of apps (TCP + UDP):"
                                        },
                                        color = AppTheme.GrayMuted, fontSize = 9.5.sp, lineHeight = 13.5.sp, textAlign = TextAlign.Center
                                    )

                                    val renderedQr = qrBmp
                                    if (renderedQr != null) {
                                        Surface(color = Color.White, shape = RoundedCornerShape(12.dp), modifier = Modifier.size(168.dp)) {
                                            Image(bitmap = renderedQr.asImageBitmap(), contentDescription = "QR", modifier = Modifier.fillMaxSize().padding(8.dp))
                                        }
                                    }

                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Button(
                                            onClick = { copyWithToast(if (activeQrMode == 0) "Telegram SOCKS5" else "SOCKS5 VPN URI", activeUri) },
                                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                            shape = RoundedCornerShape(8.dp),
                                            modifier = Modifier.weight(1f).height(38.dp)
                                        ) {
                                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, tint = Color.White, modifier = Modifier.size(15.dp))
                                            Spacer(modifier = Modifier.width(5.dp))
                                            Text(if (isFa) "کپی لینک" else "Copy Link", color = Color.White, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                        }
                                        Button(
                                            onClick = {
                                                if (activeQrMode == 0) {
                                                    QrCodeHelper.shareConfigLink(context, "Telegram Hotspot Proxy", activeUri)
                                                } else {
                                                    QrCodeHelper.shareConfigLink(context, "KeepConnect WiFi Full-Device VPN", activeUri)
                                                }
                                            },
                                            colors = ButtonDefaults.buttonColors(containerColor = if (activeQrMode == 0) Color(0xFF0369A1) else Color(0xFF0E7490)),
                                            shape = RoundedCornerShape(8.dp),
                                            modifier = Modifier.weight(1f).height(38.dp)
                                        ) {
                                            Icon(Icons.Rounded.Share, contentDescription = null, tint = Color.White, modifier = Modifier.size(15.dp))
                                            Spacer(modifier = Modifier.width(5.dp))
                                            Text(if (isFa) "اشتراک‌گذاری" else "Share", color = Color.White, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                        }
                                    }
                                }
                            }

                            // 3. Built-in Hotspot Setup Portal & Classic Browser Proxy Info
                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Text(if (isFa) "آدرس پورتال هات‌اسپات و پروکسی" else "Hotspot Portal, PAC & Proxy Info", color = accent, fontSize = 11.sp, fontWeight = FontWeight.ExtraBold)
                                        Surface(color = AppTheme.ActionBtnBg, shape = RoundedCornerShape(6.dp), modifier = Modifier.clickable { WifiShareProxyServer.openHotspotSettings(context) }) {
                                            Text(if (isFa) "تنظیمات Hotspot" else "Hotspot Settings", color = Color(0xFF38BDF8), fontSize = 9.2.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp))
                                        }
                                    }
                                    Row(
                                        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(7.dp)).background(AppTheme.ActionBtnBg)
                                            .clickable { copyWithToast("Portal URL", portalUrl) }.padding(horizontal = 9.dp, vertical = 7.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text("Portal: $portalUrl", color = Color(0xFF4ADE80), fontSize = 10.2.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                            Text("Auto-PAC: $pacUrl", color = AppTheme.GrayMuted, fontSize = 8.8.sp, fontFamily = FontFamily.Monospace)
                                        }
                                        Text(if (isFa) "کپی" else "Copy", color = accent, fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold)
                                    }
                                    if (localIps.isEmpty()) {
                                        Text(if (isFa) "⚠ Hotspot گوشی هنوز روشن نیست" else "⚠ Enable Hotspot or Wi-Fi first", color = Color(0xFFFBBF24), fontSize = 9.8.sp)
                                    } else {
                                        localIps.forEach { (ip, tag) ->
                                            Row(
                                                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(7.dp)).background(AppTheme.ActionBtnBg)
                                                    .clickable { copyWithToast("HTTP Proxy", "$ip:$displayHttpPort") }.padding(horizontal = 9.dp, vertical = 6.dp),
                                                horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Column {
                                                    Text("$tag -> HTTP: $ip:$displayHttpPort", color = AppTheme.GrayLight, fontSize = 10.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                                    Text("SOCKS5 (TCP+UDP): $ip:$displaySocksPort", color = AppTheme.GrayMuted, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                                                }
                                                Text(if (isFa) "کپی" else "Copy", color = accent, fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold)
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // ==================== TAB 1: LIMITS, AUTH & PORTS ====================
                        1 -> {
                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text(if (isFa) "محدودیت تعداد کاربر (Max Users)" else "Max Simultaneous Users Limit", color = accent, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                        listOf(1 to "1", 2 to "2", 3 to "3", 5 to "5", 10 to "10", 0 to (if (isFa) "نامحدود" else "Unlim")).forEach { (uVal, uLbl) ->
                                            val sel = maxUsers == uVal
                                            Surface(
                                                color = if (sel) Color(0xFF024F4D) else AppTheme.ActionBtnBg,
                                                shape = RoundedCornerShape(6.dp),
                                                border = BorderStroke(0.8.dp, if (sel) accent else AppTheme.ActionBtnBorder),
                                                modifier = Modifier.weight(1f).clickable { maxUsers = uVal; persistOptions() }
                                            ) {
                                                Text(uLbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.8.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 6.dp))
                                            }
                                        }
                                    }
                                    Text(if (isFa) "محدودیت سرعت (Speed Limit)" else "Speed Cap (per stream)", color = accent, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                        listOf(0 to (if (isFa) "نامحدود" else "Unlimited"), 512 to "512 KB/s", 1024 to "1 MB/s", 2048 to "2 MB/s", 5120 to "5 MB/s").forEach { (spVal, spLbl) ->
                                            val sel = speedLimitKbps == spVal
                                            Surface(
                                                color = if (sel) Color(0xFF024F4D) else AppTheme.ActionBtnBg,
                                                shape = RoundedCornerShape(6.dp),
                                                border = BorderStroke(0.8.dp, if (sel) accent else AppTheme.ActionBtnBorder),
                                                modifier = Modifier.clickable { speedLimitKbps = spVal; persistOptions() }
                                            ) {
                                                Text(spLbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.5.dp))
                                            }
                                        }
                                    }
                                    Text(if (isFa) "سقف حجم اشتراک (Data Quota)" else "Total Data Quota Limit", color = accent, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                        listOf(0 to (if (isFa) "نامحدود" else "Unlimited"), 250 to "250 MB", 500 to "500 MB", 1024 to "1 GB", 5120 to "5 GB").forEach { (dVal, dLbl) ->
                                            val sel = dataLimitMb == dVal
                                            Surface(
                                                color = if (sel) Color(0xFF024F4D) else AppTheme.ActionBtnBg,
                                                shape = RoundedCornerShape(6.dp),
                                                border = BorderStroke(0.8.dp, if (sel) accent else AppTheme.ActionBtnBorder),
                                                modifier = Modifier.clickable { dataLimitMb = dVal; persistOptions() }
                                            ) {
                                                Text(dLbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.5.dp))
                                            }
                                        }
                                    }
                                }
                            }

                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(if (isFa) "رمز عبور برای کاربران WiFi" else "Require Username & Password", color = AppTheme.GrayLight, fontSize = 11.5.sp, fontWeight = FontWeight.Bold)
                                            Text(if (isFa) "احراز هویت HTTP 407 و SOCKS5" else "Enforces HTTP 407 & SOCKS5 Auth", color = AppTheme.GrayMuted, fontSize = 9.5.sp)
                                        }
                                        Switch(checked = requireAuth, onCheckedChange = { requireAuth = it; persistOptions() }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF024F4D)))
                                    }
                                    if (requireAuth) {
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                            OutlinedTextField(value = username, onValueChange = { username = it; persistOptions() }, label = { Text("Username", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                                            OutlinedTextField(
                                                value = password, onValueChange = { password = it; persistOptions() },
                                                label = { Text("Password", fontSize = 9.5.sp) }, singleLine = true,
                                                visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
                                                trailingIcon = { Text(if (showPass) "Hide" else "Show", color = accent, fontSize = 9.sp, modifier = Modifier.clickable { showPass = !showPass }.padding(horizontal = 6.dp)) },
                                                modifier = Modifier.weight(1f), colors = tfColors()
                                            )
                                        }
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                        OutlinedTextField(value = httpPortText, onValueChange = { httpPortText = it.filter { c -> c.isDigit() }.take(5); persistOptions() }, label = { Text("HTTP Port (10889)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                                        OutlinedTextField(value = socksPortText, onValueChange = { socksPortText = it.filter { c -> c.isDigit() }.take(5); persistOptions() }, label = { Text("SOCKS5 Port (10888)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Text(if (isFa) "شروع خودکار همراه با اتصال VPN" else "Auto-Start Share when VPN Connects", color = AppTheme.GrayLight, fontSize = 11.sp, fontWeight = FontWeight.Medium)
                                        Switch(checked = autoStart, onCheckedChange = { autoStart = it; persistOptions() }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF024F4D)))
                                    }
                                }
                            }
                        }

                        // ==================== TAB 2: LIVE CLIENTS MONITOR ====================
                        2 -> {
                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Text(
                                            text = (if (isFa) "کاربران متصل (${WifiShareProxyServer.activeClientsSnapshot.size}) • مصرف: " else "Connected (${WifiShareProxyServer.activeClientsSnapshot.size}) • Total: ") + TunnelVpnService.formatBytes(WifiShareProxyServer.totalSharedBytes),
                                            color = accent, fontSize = 10.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace
                                        )
                                        Text(if (isFa) "ریست" else "Reset", color = Color(0xFFFCA5A5), fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.clickable { WifiShareProxyServer.resetQuotaStats() })
                                    }
                                    if (WifiShareProxyServer.activeClientsSnapshot.isEmpty()) {
                                        Text(if (isFa) "هنوز دستگاهی از طریق WiFi متصل نشده است" else "No WiFi clients connected yet", color = AppTheme.GrayMuted, fontSize = 10.sp)
                                    } else {
                                        WifiShareProxyServer.activeClientsSnapshot.forEach { cl ->
                                            Row(
                                                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(7.dp)).background(AppTheme.ActionBtnBg).padding(horizontal = 9.dp, vertical = 7.dp),
                                                horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.weight(1f)) {
                                                    Box(modifier = Modifier.size(6.dp).clip(CircleShape).background(if (cl.activeConnections > 0) Color(0xFF4ADE80) else AppTheme.GrayMuted))
                                                    Column {
                                                        Text("${cl.ip} (${cl.activeConnections} conn)", color = AppTheme.GrayLight, fontSize = 10.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                                        Text("↑ ${TunnelVpnService.formatBytes(cl.bytesUp)}  ↓ ${TunnelVpnService.formatBytes(cl.bytesDown)}", color = AppTheme.GrayMuted, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                                                    }
                                                }
                                                Surface(color = Color(0xFF3A1215), shape = RoundedCornerShape(6.dp), modifier = Modifier.clickable { WifiShareProxyServer.blockClientIp(cl.ip) }) {
                                                    Text(if (isFa) "مسدود" else "Block", color = Color(0xFFFCA5A5), fontSize = 9.2.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp))
                                                }
                                            }
                                        }
                                    }
                                    if (WifiShareProxyServer.blockedIpsSnapshot.isNotEmpty()) {
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                            Text("Blocked: ${WifiShareProxyServer.blockedIpsSnapshot.joinToString(", ")}", color = Color(0xFFFCA5A5), fontSize = 9.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                                            Text(if (isFa) "رفع مسدودی" else "Unblock All", color = accent, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, modifier = Modifier.clickable { WifiShareProxyServer.clearBlockedIps() })
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (statusMsg.isNotBlank()) {
                        Text(statusMsg, color = if (statusMsg.startsWith("✓")) Color(0xFF4ADE80) else Color(0xFFFBBF24), fontSize = 10.2.sp, fontWeight = FontWeight.Bold)
                    }
                }

                // Bottom Master Start / Stop Button
                Button(
                    onClick = {
                        if (running) {
                            scope.launch {
                                withContext(Dispatchers.IO) { WifiShareProxyServer.stop() }
                                statusMsg = if (isFa) "✓ اشتراک‌گذاری WiFi متوقف شد" else "✓ Share on WiFi stopped"
                            }
                        } else {
                            persistOptions()
                            scope.launch {
                                val (_, msg) = withContext(Dispatchers.IO) { WifiShareProxyServer.start(context) }
                                statusMsg = msg
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = if (running) Color(0xFFB91C1C) else Color(0xFF024F4D)),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth().height(44.dp)
                ) {
                    Text(
                        text = if (running) (if (isFa) "■ توقف Share on WiFi" else "■ Stop Share on WiFi")
                        else (if (isFa) "▶ شروع Share on WiFi (TCP + UDP)" else "▶ Start Share on WiFi (TCP + UDP)"),
                        color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 12.sp
                    )
                }
            }
        }
    }
}