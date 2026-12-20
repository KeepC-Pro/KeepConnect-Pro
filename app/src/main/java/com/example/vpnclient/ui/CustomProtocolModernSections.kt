package com.example.vpnclient.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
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
import com.example.vpnclient.core.*
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.parser.ParsedConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID

data class KpcProtocolMeta(
    val key: String,
    val title: String,
    val category: String, // "proxy", "vpn", "dns", "dpi"
    val badge: String,
    val descEn: String,
    val descFa: String,
    val icon: ImageVector,
    val accent: Color
)

val KPC_ALL_PROTOCOLS: List<KpcProtocolMeta> = listOf(
    KpcProtocolMeta("vless", "VLESS", "proxy", "XRAY", "Vision / Reality / xHTTP / WS", "ریالیتی، ویژن، xHTTP و WS", Icons.Rounded.Bolt, Color(0xFF2DD4BF)),
    KpcProtocolMeta("vmess", "VMess", "proxy", "XRAY", "AEAD • WS / gRPC / TCP", "رمزنگاری AEAD روی WS و gRPC", Icons.Rounded.Layers, Color(0xFF38BDF8)),
    KpcProtocolMeta("trojan", "Trojan", "proxy", "TLS", "HTTPS camouflage • TLS / WS", "استتار HTTPS با TLS و WS", Icons.Rounded.Shield, Color(0xFFA78BFA)),
    KpcProtocolMeta("hysteria2", "Hysteria2", "proxy", "QUIC", "UDP QUIC • Salamander • Hopping", "پروتکل سریع QUIC با پرش پورت", Icons.Rounded.Speed, Color(0xFFF472B6)),
    KpcProtocolMeta("tuic", "TUIC v5", "proxy", "QUIC", "0-RTT QUIC • BBR Congestion", "اتصال سریع QUIC با BBR", Icons.Rounded.FlashOn, Color(0xFFFB923C)),
    KpcProtocolMeta("shadowsocks", "Shadowsocks", "proxy", "AEAD", "ChaCha20 / AES-256-GCM", "سبک و سریع (AEAD 2022)", Icons.Rounded.Lock, Color(0xFF34D399)),
    KpcProtocolMeta("ssh3", "SSH3", "proxy", "H3", "HTTP/3 QUIC SSH Tunnel", "تانل SSH روی HTTP/3", Icons.Rounded.Terminal, Color(0xFF60A5FA)),

    KpcProtocolMeta("aether", "Aether", "vpn", "MASQUE", "MASQUE H2/H3 • Psiphon • Tor", "هسته هوشمند MASQUE، سایفون و تور", Icons.Rounded.Hub, Color(0xFF2DD4BF)),
    KpcProtocolMeta("warp", "WARP", "vpn", "CF-UDP", "Cloudflare WARP WireGuard", "کلودفلر WARP با اسکنر UDP", Icons.Rounded.CloudQueue, Color(0xFFFBBF24)),
    KpcProtocolMeta("wireguard", "WireGuard", "vpn", "WG", "Standard WireGuard (.conf)", "وایرگارد استاندارد پرسرعت", Icons.Rounded.VpnKey, Color(0xFF4ADE80)),
    KpcProtocolMeta("amneziawg", "AmneziaWG", "vpn", "AWG 3.1", "Anti-DPI WG • HPK & VPS Setup", "وایرگارد ضد فیلتر + نصب سرور", Icons.Rounded.Security, Color(0xFF22D3EE)),
    KpcProtocolMeta("openvpn", "OpenVPN", "vpn", "OVPN", "OpenVPN 2.x • TLS-Crypt (.ovpn)", "فایل .ovpn کامل (UDP / TCP)", Icons.Rounded.VpnLock, Color(0xFFFB923C)),

    KpcProtocolMeta("stormdns", "StormDNS", "dns", "DNS", "High-Speed DNS Tunnel (CF NS)", "تانل DNS پرسرعت با اسکنر عمیق", Icons.Rounded.Dns, Color(0xFF34D399)),
    KpcProtocolMeta("dnstt", "DNSTT", "dns", "DNS", "Noise DNS Tunnel (UDP / DoH)", "تانل Noise DNS روی UDP/DoH", Icons.Rounded.Dns, Color(0xFF38BDF8)),
    KpcProtocolMeta("vaydns", "VayDNS", "dns", "DNS", "Slipnet / VayDNS Tunnel", "تانل VayDNS / Slipnet", Icons.Rounded.Dns, Color(0xFFA78BFA)),
    KpcProtocolMeta("slipstream", "Slipstream", "dns", "QUIC-DNS", "QUIC-over-DNS Tunnel", "تانل QUIC روی DNS", Icons.Rounded.Dns, Color(0xFFF472B6)),

    KpcProtocolMeta("serverless", "Serverless", "dpi", "IRAN", "No-Server Fragment + DoH", "بدون سرور با فرگمنت و DoH", Icons.Rounded.Public, Color(0xFF4ADE80)),
    KpcProtocolMeta("domainfronting", "MitM Fronting", "dpi", "MITM", "CDN Domain Fronting + CA", "دامنه فرانتینگ CDN و CA", Icons.Rounded.VerifiedUser, Color(0xFFC084FC)),
    KpcProtocolMeta("trusttunnel", "TrustTunnel", "dpi", "XHTTP", "H3/H2 TrustTunnel", "تانل استتار TrustTunnel", Icons.Rounded.Verified, Color(0xFF2DD4BF)),
    KpcProtocolMeta("sudoku", "Sudoku", "dpi", "PACKET", "Packet-Up Obfuscated Stream", "تانل مبهم‌سازی Sudoku", Icons.Rounded.GridView, Color(0xFFFBBF24)),
    KpcProtocolMeta("calltunnel", "CallTunnel", "dpi", "mKCP", "WeChat-Video mKCP Mask", "استتار تماس تصویری mKCP", Icons.Rounded.Call, Color(0xFF38BDF8)),
    KpcProtocolMeta("gooserelay", "GooseRelay", "dpi", "RELAY", "xHTTP Relay Transport", "رله ضد فیلتر GooseRelay", Icons.Rounded.AltRoute, Color(0xFFFB923C))
)

@Composable
fun kpcEditorTfColors() = OutlinedTextFieldDefaults.colors(
    focusedTextColor = AppTheme.GrayLight,
    unfocusedTextColor = AppTheme.GrayLight,
    focusedBorderColor = Color(0xFF2DD4BF),
    unfocusedBorderColor = AppTheme.ConfigCardBorder,
    focusedLabelColor = Color(0xFF2DD4BF),
    unfocusedLabelColor = AppTheme.GrayMuted
)

@Composable
fun KpcEditorSectionCard(
    title: String,
    icon: ImageVector,
    accent: Color = Color(0xFF2DD4BF),
    subtitle: String = "",
    trailing: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val isLight = AppTheme.isLight
    Surface(
        color = AppTheme.ConfigCardBg,
        shape = RoundedCornerShape(13.dp),
        border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.weight(1f)) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier
                            .size(28.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .background(accent.copy(alpha = if (isLight) 0.13f else 0.16f))
                            .border(0.75.dp, accent.copy(alpha = 0.42f), RoundedCornerShape(8.dp))
                    ) {
                        Icon(icon, contentDescription = null, tint = accent, modifier = Modifier.size(16.dp))
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(title, color = AppTheme.GrayLight, fontSize = 12.sp, fontWeight = FontWeight.ExtraBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        if (subtitle.isNotBlank()) {
                            Text(subtitle, color = AppTheme.GrayMuted, fontSize = 9.3.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
                if (trailing != null) trailing()
            }
            content()
        }
    }
}

@Composable
fun KpcEditorSegmentedBar(
    tabs: List<Triple<Int, ImageVector, String>>,
    activeTab: Int,
    onSelect: (Int) -> Unit
) {
    Surface(
        color = AppTheme.ConfigCardBg,
        shape = RoundedCornerShape(11.dp),
        border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(modifier = Modifier.fillMaxWidth().padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            tabs.forEach { (id, icon, label) ->
                val sel = activeTab == id
                Surface(
                    color = if (sel) Color(0xFF024F4D) else Color.Transparent,
                    shape = RoundedCornerShape(8.dp),
                    border = if (sel) BorderStroke(0.8.dp, Color(0xFF2DD4BF).copy(alpha = 0.65f)) else null,
                    modifier = Modifier.weight(1f).height(35.dp).clickable { onSelect(id) }
                ) {
                    Row(
                        modifier = Modifier.fillMaxSize().padding(horizontal = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center
                    ) {
                        Icon(icon, contentDescription = null, tint = if (sel) Color(0xFF5EEAD4) else AppTheme.GrayMuted, modifier = Modifier.size(14.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(label, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = if (sel) FontWeight.ExtraBold else FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
        }
    }
}

@Composable
fun KpcEditorSwitchRow(
    title: String,
    subtitle: String = "",
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth().clickable { onCheckedChange(!checked) }.padding(vertical = 2.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
            Text(title, color = AppTheme.GrayLight, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold)
            if (subtitle.isNotBlank()) {
                Text(subtitle, color = AppTheme.GrayMuted, fontSize = 9.5.sp, lineHeight = 13.sp)
            }
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color.White,
                checkedTrackColor = Color(0xFF0F766E),
                checkedBorderColor = Color(0xFF2DD4BF)
            )
        )
    }
}

@Composable
fun KpcModernProtocolPickerCard(
    selectedProtocol: String,
    isFa: Boolean,
    onProtocolSelected: (String) -> Unit
) {
    val haptic = LocalHapticFeedback.current
    val isLight = AppTheme.isLight
    var expanded by remember { mutableStateOf(true) }
    var activeCat by remember { mutableStateOf("all") }

    val currentMeta = remember(selectedProtocol) {
        KPC_ALL_PROTOCOLS.firstOrNull { it.key.equals(selectedProtocol, true) }
            ?: KPC_ALL_PROTOCOLS.first()
    }
    val visibleProtocols = remember(activeCat) {
        if (activeCat == "all") KPC_ALL_PROTOCOLS
        else KPC_ALL_PROTOCOLS.filter { it.category == activeCat }
    }

    Surface(
        color = AppTheme.ConfigCardBg,
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, currentMeta.accent.copy(alpha = 0.55f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(11.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
            // Selected Protocol Hero Row
            Row(
                modifier = Modifier.fillMaxWidth().clickable { expanded = !expanded },
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.weight(1f)) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier
                            .size(38.dp)
                            .clip(RoundedCornerShape(11.dp))
                            .background(currentMeta.accent.copy(alpha = if (isLight) 0.14f else 0.18f))
                            .border(1.dp, currentMeta.accent.copy(alpha = 0.55f), RoundedCornerShape(11.dp))
                    ) {
                        Icon(currentMeta.icon, contentDescription = null, tint = currentMeta.accent, modifier = Modifier.size(20.dp))
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(currentMeta.title, color = AppTheme.GrayLight, fontSize = 14.sp, fontWeight = FontWeight.ExtraBold)
                            Surface(
                                color = currentMeta.accent.copy(alpha = 0.15f),
                                shape = RoundedCornerShape(5.dp),
                                border = BorderStroke(0.65.dp, currentMeta.accent.copy(alpha = 0.45f))
                            ) {
                                Text(currentMeta.badge, color = currentMeta.accent, fontSize = 8.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.5.dp))
                            }
                        }
                        Text(if (isFa) currentMeta.descFa else currentMeta.descEn, color = AppTheme.GrayMuted, fontSize = 9.8.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
                Surface(
                    color = AppTheme.ActionBtnBg,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(0.8.dp, AppTheme.ActionBtnBorder)
                ) {
                    Row(modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text(if (expanded) (if (isFa) "\u0628\u0633\u062a\u0646" else "Hide") else (if (isFa) "\u062a\u063a\u06cc\u06cc\u0631" else "Change"), color = Color(0xFF2DD4BF), fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold)
                        Icon(if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore, contentDescription = null, tint = Color(0xFF2DD4BF), modifier = Modifier.size(15.dp))
                    }
                }
            }

            AnimatedVisibility(
                visible = expanded,
                enter = expandVertically(tween(180)) + fadeIn(tween(150)),
                exit = shrinkVertically(tween(150)) + fadeOut(tween(120))
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    // Category Filter Pills
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                        listOf(
                            "all" to (if (isFa) "\u0647\u0645\u0647 (${KPC_ALL_PROTOCOLS.size})" else "All (${KPC_ALL_PROTOCOLS.size})"),
                            "proxy" to (if (isFa) "\u067e\u0631\u0648\u06a9\u0633\u06cc (VLESS/VMess)" else "Proxy (VLESS/HY2)"),
                            "vpn" to (if (isFa) "VPN / Aether / AWG" else "VPN / Aether / OVPN"),
                            "dns" to (if (isFa) "\u062a\u0627\u0646\u0644 DNS" else "DNS Tunnel"),
                            "dpi" to (if (isFa) "\u0636\u062f DPI / \u0633\u0631\u0648\u0631\u0644\u0633" else "Anti-DPI")
                        ).forEach { (cKey, cLbl) ->
                            val sel = activeCat == cKey
                            Surface(
                                color = if (sel) Color(0xFF024F4D) else AppTheme.ActionBtnBg,
                                shape = RoundedCornerShape(16.dp),
                                border = BorderStroke(0.8.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.ActionBtnBorder),
                                modifier = Modifier.clickable { activeCat = cKey }
                            ) {
                                Text(cLbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp))
                            }
                        }
                    }

                    // 2-Column Rich Protocol Cards Grid
                    visibleProtocols.chunked(2).forEach { pair ->
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            pair.forEach { pm ->
                                val sel = selectedProtocol.equals(pm.key, true)
                                val bg by animateColorAsState(
                                    targetValue = if (sel) Color(0xFF05383A) else AppTheme.ActionBtnBg,
                                    animationSpec = tween(160),
                                    label = "pCardBg"
                                )
                                Surface(
                                    color = bg,
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(if (sel) 1.15.dp else 0.75.dp, if (sel) pm.accent else AppTheme.ActionBtnBorder),
                                    modifier = Modifier.weight(1f).clickable {
                                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                        onProtocolSelected(pm.key)
                                        expanded = false
                                    }
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 7.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(7.dp)
                                    ) {
                                        Box(
                                            contentAlignment = Alignment.Center,
                                            modifier = Modifier
                                                .size(26.dp)
                                                .clip(RoundedCornerShape(7.dp))
                                                .background(pm.accent.copy(alpha = if (sel) 0.22f else 0.12f))
                                        ) {
                                            Icon(pm.icon, contentDescription = null, tint = pm.accent, modifier = Modifier.size(15.dp))
                                        }
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(pm.title, color = if (sel) Color.White else AppTheme.GrayLight, fontSize = 10.6.sp, fontWeight = FontWeight.ExtraBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                            Text(pm.badge, color = if (sel) pm.accent else AppTheme.GrayMuted, fontSize = 8.2.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, maxLines = 1)
                                        }
                                        if (sel) {
                                            Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = pm.accent, modifier = Modifier.size(14.dp))
                                        }
                                    }
                                }
                            }
                            if (pair.size == 1) Spacer(modifier = Modifier.weight(1f))
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun ModernStandardXraySection(
    protocol: String,
    isFa: Boolean,
    name: String, onNameChange: (String) -> Unit,
    server: String, onServerChange: (String) -> Unit,
    portText: String, onPortChange: (String) -> Unit,
    uuidOrKey: String, onUuidChange: (String) -> Unit,
    passOrEnc: String, onPassOrEncChange: (String) -> Unit,
    flow: String, onFlowChange: (String) -> Unit,
    networkType: String, onNetworkTypeChange: (String) -> Unit,
    security: String, onSecurityChange: (String) -> Unit,
    sni: String, onSniChange: (String) -> Unit,
    hostHeader: String, onHostChange: (String) -> Unit,
    path: String, onPathChange: (String) -> Unit,
    serviceNameField: String, onServiceNameChange: (String) -> Unit,
    alpn: String, onAlpnChange: (String) -> Unit,
    fingerPrint: String, onFingerprintChange: (String) -> Unit,
    ech: String, onEchChange: (String) -> Unit,
    allowInsecure: Boolean, onAllowInsecureChange: (Boolean) -> Unit,
    modeOrHeader: String, onModeChange: (String) -> Unit,
    publicKey: String, onPubKeyChange: (String) -> Unit,
    shortId: String, onShortIdChange: (String) -> Unit,
    spiderX: String, onSpiderXChange: (String) -> Unit,
    cipherSuites: String, onCipherSuitesChange: (String) -> Unit,
    curvePreferences: String, onCurvePrefsChange: (String) -> Unit,
    enableSessionResumption: Boolean, onSessionResumptionChange: (Boolean) -> Unit,
    tcpUserTimeoutText: String, onTcpUserTimeoutChange: (String) -> Unit,
    acceptProxyProtocol: Boolean, onAcceptProxyProtocolChange: (Boolean) -> Unit,
    tcpHeaderType: String, onTcpHeaderTypeChange: (String) -> Unit,
    httpMethod: String, onHttpMethodChange: (String) -> Unit,
    sockoptTcpNoDelay: Boolean, onSockoptTcpNoDelayChange: (Boolean) -> Unit,
    sockoptTcpFastOpen: Boolean, onSockoptTcpFastOpenChange: (Boolean) -> Unit,
    sockoptTcpMptcp: Boolean, onSockoptTcpMptcpChange: (Boolean) -> Unit,
    sockoptKeepAliveIdleText: String, onSockoptKeepAliveChange: (String) -> Unit,
    sockoptDomainStrategy: String, onSockoptDomainStrategyChange: (String) -> Unit,
    tcpMaskType: String, onTcpMaskTypeChange: (String) -> Unit,
    tcpMaskLength: String, onTcpMaskLengthChange: (String) -> Unit,
    tcpMaskInterval: String, onTcpMaskIntervalChange: (String) -> Unit,
    chainUri: String, onChainUriChange: (String) -> Unit,
    onBuildPreviewUri: () -> String,
    onNotify: (String) -> Unit
) {
    val context = LocalContext.current
    var subTab by remember { mutableIntStateOf(0) }
    val supportsTransport = protocol !in listOf("shadowsocks", "ss", "socks", "socks5", "http", "https")
    val protoAccent = KPC_ALL_PROTOCOLS.firstOrNull { it.key.equals(protocol, true) }?.accent ?: Color(0xFF2DD4BF)

    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        val effectiveSubTab = if (supportsTransport) subTab else 0
        if (supportsTransport) {
            KpcEditorSegmentedBar(
                tabs = listOf(
                    Triple(0, Icons.Rounded.Dns, if (isFa) "\u0627\u0635\u0644\u06cc" else "Basic"),
                    Triple(1, Icons.Rounded.Security, if (isFa) "\u0627\u0646\u062a\u0642\u0627\u0644/TLS" else "Stream/TLS"),
                    Triple(2, Icons.Rounded.Tune, if (isFa) "\u067e\u06cc\u0634\u0631\u0641\u062a\u0647" else "Advanced")
                ),
                activeTab = effectiveSubTab,
                onSelect = { subTab = it }
            )
        }

        when (effectiveSubTab) {
            // ==================== TAB 0: BASIC SERVER & AUTH ====================
            0 -> {
                KpcEditorSectionCard(
                    title = if (isFa) "\u0645\u0634\u062e\u0635\u0627\u062a \u0633\u0631\u0648\u0631 (${protocol.uppercase()})" else "${protocol.uppercase()} Server Endpoint",
                    icon = Icons.Rounded.Public,
                    accent = protoAccent
                ) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                        OutlinedTextField(value = name, onValueChange = onNameChange, label = { Text(if (isFa) "\u0646\u0627\u0645 \u06a9\u0627\u0646\u0641\u06cc\u06af" else "Remarks / Name", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                        OutlinedTextField(value = portText, onValueChange = { onPortChange(it.filter { c -> c.isDigit() }.take(5)) }, label = { Text(if (isFa) "\u067e\u0648\u0631\u062a" else "Port", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.width(88.dp), colors = kpcEditorTfColors())
                    }
                    OutlinedTextField(value = server, onValueChange = onServerChange, label = { Text(if (isFa) "\u0622\u062f\u0631\u0633 \u0633\u0631\u0648\u0631 \u06cc\u0627 \u062f\u0627\u0645\u0646\u0647 (IP / Domain)" else "Server Address / Domain", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
                }

                KpcEditorSectionCard(
                    title = if (isFa) "\u0627\u062d\u0631\u0627\u0632 \u0647\u0648\u06cc\u062a \u0648 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc" else "Authentication & Encryption",
                    icon = Icons.Rounded.VpnKey,
                    accent = protoAccent,
                    trailing = if (protocol in listOf("vless", "vmess")) {
                        {
                            Surface(
                                color = Color(0xFF024F4D),
                                shape = RoundedCornerShape(7.dp),
                                modifier = Modifier.clickable {
                                    val fresh = UUID.randomUUID().toString()
                                    onUuidChange(fresh)
                                    onNotify("New UUID generated")
                                }
                            ) {
                                Text(if (isFa) "\u062a\u0648\u0644\u06cc\u062f UUID" else "Gen UUID", color = Color.White, fontSize = 9.2.sp, fontWeight = FontWeight.ExtraBold, modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp))
                            }
                        }
                    } else null
                ) {
                    OutlinedTextField(
                        value = uuidOrKey,
                        onValueChange = onUuidChange,
                        label = {
                            Text(
                                when (protocol) {
                                    "trojan", "shadowsocks", "ss" -> if (isFa) "\u0631\u0645\u0632 \u0639\u0628\u0648\u0631 (Password)" else "Password"
                                    "ssh3" -> if (isFa) "\u0646\u0627\u0645 \u06a9\u0627\u0631\u0628\u0631\u06cc / \u062a\u0648\u06a9\u0646" else "SSH3 Username / Token"
                                    "socks", "socks5", "http", "https" -> if (isFa) "\u0646\u0627\u0645 \u06a9\u0627\u0631\u0628\u0631\u06cc (\u0627\u062e\u062a\u06cc\u0627\u0631\u06cc)" else "Username (optional)"
                                    else -> "UUID"
                                },
                                fontSize = 10.sp
                            )
                        },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        colors = kpcEditorTfColors()
                    )

                    if (protocol == "vless") {
                        Text("Flow (XTLS Vision)", color = AppTheme.GrayMuted, fontSize = 9.5.sp, fontWeight = FontWeight.Bold)
                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("" to "None", "xtls-rprx-vision" to "xtls-rprx-vision", "xtls-rprx-vision-udp443" to "vision-udp443").forEach { (fVal, fLbl) ->
                                KpcModernSelectChip(label = fLbl, selected = flow == fVal, onClick = { onFlowChange(fVal) })
                            }
                        }
                        OutlinedTextField(value = passOrEnc, onValueChange = onPassOrEncChange, label = { Text("Encryption (none / mlkem...)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
                    } else if (protocol == "vmess") {
                        Text(if (isFa) "\u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc VMess" else "VMess Cipher", color = AppTheme.GrayMuted, fontSize = 9.5.sp, fontWeight = FontWeight.Bold)
                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("auto", "aes-128-gcm", "chacha20-poly1305", "zero", "none").forEach { scy ->
                                KpcModernSelectChip(label = scy, selected = passOrEnc.equals(scy, true), onClick = { onPassOrEncChange(scy) })
                            }
                        }
                    } else if (protocol in listOf("shadowsocks", "ss")) {
                        Text(if (isFa) "\u0645\u062a\u062f \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc Shadowsocks" else "Shadowsocks Cipher", color = AppTheme.GrayMuted, fontSize = 9.5.sp, fontWeight = FontWeight.Bold)
                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("chacha20-ietf-poly1305", "aes-256-gcm", "aes-128-gcm", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm").forEach { m ->
                                KpcModernSelectChip(label = m, selected = passOrEnc.equals(m, true), onClick = { onPassOrEncChange(m) })
                            }
                        }
                        OutlinedTextField(value = passOrEnc, onValueChange = onPassOrEncChange, label = { Text("Custom Method", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
                    } else {
                        OutlinedTextField(value = passOrEnc, onValueChange = onPassOrEncChange, label = { Text(if (isFa) "\u0631\u0645\u0632 \u0639\u0628\u0648\u0631 \u0627\u0636\u0627\u0641\u06cc (\u0627\u062e\u062a\u06cc\u0627\u0631\u06cc)" else "Secondary Password (optional)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
                    }
                }
            }

            // ==================== TAB 1: TRANSPORT & TLS / REALITY ====================
            1 -> {
                KpcEditorSectionCard(
                    title = if (isFa) "\u0644\u0627\u06cc\u0647 \u0627\u0646\u062a\u0642\u0627\u0644 (Transport / Stream)" else "Transport & Stream",
                    icon = Icons.Rounded.SwapHoriz,
                    accent = protoAccent
                ) {
                    val transports = listOf("tcp" to "TCP", "ws" to "WebSocket", "httpupgrade" to "HTTPUpgrade", "xhttp" to "xHTTP", "xdrive" to "XDRIVE", "grpc" to "gRPC", "kcp" to "mKCP", "quic" to "QUIC")
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        transports.forEach { (tk, tLbl) ->
                            KpcModernSelectChip(
                                label = tLbl,
                                selected = networkType.equals(tk, true),
                                accentColor = protoAccent,
                                onClick = {
                                    onNetworkTypeChange(tk)
                                    if (tk == "xdrive" && path.isBlank()) onPathChange("/xdrive/v1/sync")
                                    if (tk == "kcp" && modeOrHeader.isBlank()) onModeChange("wechat-video")
                                    onNotify("Transport: $tLbl")
                                }
                            )
                        }
                    }

                    if (networkType.equals("tcp", true)) {
                        KpcEditorSwitchRow(
                            title = if (isFa) "\u067e\u0631\u0648\u062a\u06a9\u0644 \u067e\u0631\u0648\u06a9\u0633\u06cc (Proxy Protocol)" else "Proxy Protocol (v1/v2)",
                            checked = acceptProxyProtocol,
                            onCheckedChange = onAcceptProxyProtocolChange
                        )
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("none" to "Raw TCP", "http" to "HTTP Obfuscation").forEach { (hk, hl) ->
                                KpcModernSelectChip(label = hl, selected = tcpHeaderType.equals(hk, true), pillShape = false, modifier = Modifier.weight(1f), onClick = { onTcpHeaderTypeChange(hk) })
                            }
                        }
                        if (tcpHeaderType.equals("http", true)) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf("GET", "POST", "HEAD").forEach { hm ->
                                    KpcModernSelectChip(label = hm, selected = httpMethod.equals(hm, true), pillShape = false, modifier = Modifier.weight(1f), onClick = { onHttpMethodChange(hm) })
                                }
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                OutlinedTextField(value = hostHeader, onValueChange = onHostChange, label = { Text("HTTP Host", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                                OutlinedTextField(value = path, onValueChange = onPathChange, label = { Text("HTTP Path", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(0.8f), colors = kpcEditorTfColors())
                            }
                        }
                    } else {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                            OutlinedTextField(value = hostHeader, onValueChange = onHostChange, label = { Text("Host Header", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                            if (networkType.equals("grpc", true)) {
                                OutlinedTextField(value = serviceNameField, onValueChange = onServiceNameChange, label = { Text("ServiceName", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                            } else {
                                OutlinedTextField(value = path, onValueChange = onPathChange, label = { Text("Path (/)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                            }
                        }
                        if (networkType in listOf("xhttp", "splithttp", "xdrive", "kcp", "mkcp", "grpc")) {
                            val modePresets = when {
                                networkType in listOf("kcp", "mkcp") -> listOf("wechat-video", "srtp", "dtls", "wireguard", "none")
                                networkType == "grpc" -> listOf("gun", "multi")
                                else -> listOf("auto", "packet-up", "stream-up", "stream-one")
                            }
                            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                modePresets.forEach { mp ->
                                    KpcModernSelectChip(label = mp, selected = modeOrHeader.equals(mp, true), onClick = { onModeChange(mp) })
                                }
                            }
                        }
                    }
                }

                KpcEditorSectionCard(
                    title = if (isFa) "\u0627\u0645\u0646\u06cc\u062a \u0644\u0627\u06cc\u0647 \u0627\u0646\u062a\u0642\u0627\u0644 (TLS / Reality)" else "Transport Security (TLS / Reality)",
                    icon = Icons.Rounded.Shield,
                    accent = Color(0xFF4ADE80)
                ) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("none" to "None", "tls" to "TLS", "reality" to "Reality").forEach { (sk, sl) ->
                            KpcModernSelectChip(label = sl, selected = security.equals(sk, true), accentColor = Color(0xFF4ADE80), pillShape = false, modifier = Modifier.weight(1f), onClick = { onSecurityChange(sk); onNotify("Security: $sl") })
                        }
                    }

                    if (security.equals("tls", true) || security.equals("reality", true)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                            OutlinedTextField(value = sni, onValueChange = onSniChange, label = { Text("SNI", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                            OutlinedTextField(value = fingerPrint, onValueChange = onFingerprintChange, label = { Text("uTLS fp", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.width(102.dp), colors = kpcEditorTfColors())
                        }
                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("chrome", "firefox", "safari", "ios", "edge", "random", "none").forEach { fp ->
                                KpcModernSelectChip(label = fp, selected = fingerPrint.equals(fp, true), onClick = { onFingerprintChange(fp) })
                            }
                        }
                    }

                    if (security.equals("tls", true)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                            OutlinedTextField(value = alpn, onValueChange = onAlpnChange, label = { Text("ALPN (h2,http/1.1)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                            OutlinedTextField(value = ech, onValueChange = onEchChange, label = { Text("ECH (optional)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                            OutlinedTextField(value = cipherSuites, onValueChange = onCipherSuitesChange, label = { Text("Cipher Suites", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                            OutlinedTextField(value = curvePreferences, onValueChange = onCurvePrefsChange, label = { Text("Curves", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                        }
                        KpcEditorSwitchRow(if (isFa) "\u0627\u0632\u0633\u0631\u06af\u06cc\u0631\u06cc \u0646\u0634\u0633\u062a TLS (Session Resumption)" else "Session Resumption", checked = enableSessionResumption, onCheckedChange = onSessionResumptionChange)
                        KpcEditorSwitchRow(if (isFa) "\u0646\u0627\u062f\u06cc\u062f\u0647\u200c\u06af\u0631\u0641\u062a\u0646 \u062e\u0637\u0627\u06cc SSL (Allow Insecure)" else "Allow Insecure TLS", checked = allowInsecure, onCheckedChange = onAllowInsecureChange)
                    }

                    if (security.equals("reality", true)) {
                        OutlinedTextField(value = publicKey, onValueChange = onPubKeyChange, label = { Text("Reality Public Key (pbk)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                            OutlinedTextField(value = shortId, onValueChange = onShortIdChange, label = { Text("Short ID (sid)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                            OutlinedTextField(value = spiderX, onValueChange = onSpiderXChange, label = { Text("SpiderX (spx)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                        }
                    }
                }
            }

            // ==================== TAB 2: SOCKOPT, TCP MASKS & CHAIN ====================
            2 -> {
                KpcEditorSectionCard(
                    title = if (isFa) "\u062a\u0646\u0638\u06cc\u0645\u0627\u062a \u0633\u0648\u06a9\u062a (Sockopt)" else "Sockopt Tuning",
                    icon = Icons.Rounded.Memory,
                    accent = Color(0xFF38BDF8)
                ) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        KpcModernSelectChip("NoDelay", sockoptTcpNoDelay, Modifier.weight(1f), pillShape = false) { onSockoptTcpNoDelayChange(!sockoptTcpNoDelay) }
                        KpcModernSelectChip("FastOpen", sockoptTcpFastOpen, Modifier.weight(1f), pillShape = false) { onSockoptTcpFastOpenChange(!sockoptTcpFastOpen) }
                        KpcModernSelectChip("MPTCP", sockoptTcpMptcp, Modifier.weight(1f), pillShape = false) { onSockoptTcpMptcpChange(!sockoptTcpMptcp) }
                    }
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("" to "Default", "AsIs" to "AsIs", "UseIP" to "UseIP", "UseIPv4" to "UseIPv4", "ForceIP" to "ForceIP").forEach { (dk, dl) ->
                            KpcModernSelectChip(label = dl, selected = sockoptDomainStrategy == dk, onClick = { onSockoptDomainStrategyChange(dk) })
                        }
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                        OutlinedTextField(value = sockoptKeepAliveIdleText, onValueChange = { onSockoptKeepAliveChange(it.filter { c -> c.isDigit() }.take(4)) }, label = { Text("KeepAlive (s)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                        OutlinedTextField(value = tcpUserTimeoutText, onValueChange = { onTcpUserTimeoutChange(it.filter { c -> c.isDigit() }.take(6)) }, label = { Text("UserTimeout (ms)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                    }
                }

                KpcEditorSectionCard(
                    title = if (isFa) "\u0645\u0627\u0633\u06a9 \u0648 \u0641\u0631\u06af\u0645\u0646\u062a TCP (Anti-DPI)" else "TCP Fragment Masks",
                    icon = Icons.Rounded.AutoFixHigh,
                    accent = Color(0xFFC084FC)
                ) {
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(
                            Triple("None", "none", "10-20" to "10-20"),
                            Triple("tlshello (10-20)", "tlshello", "10-20" to "10-20"),
                            Triple("Frag-A (6-98)", "tlshello", "6-98" to "10-15"),
                            Triple("Frag-B (1-105)", "tlshello", "1-105" to "10-15"),
                            Triple("Packet 1-3", "1-3", "10-20" to "10-20")
                        ).forEach { (mTitle, mPkt, mLenInt) ->
                            val sel = tcpMaskType == mPkt && (mPkt == "none" || tcpMaskLength == mLenInt.first)
                            KpcModernSelectChip(label = mTitle, selected = sel, accentColor = Color(0xFFC084FC)) {
                                onTcpMaskTypeChange(mPkt); onTcpMaskLengthChange(mLenInt.first); onTcpMaskIntervalChange(mLenInt.second)
                            }
                        }
                    }
                    if (tcpMaskType != "none" && tcpMaskType.isNotBlank()) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedTextField(value = tcpMaskType, onValueChange = onTcpMaskTypeChange, label = { Text("Packets", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                            OutlinedTextField(value = tcpMaskLength, onValueChange = onTcpMaskLengthChange, label = { Text("Length", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                            OutlinedTextField(value = tcpMaskInterval, onValueChange = onTcpMaskIntervalChange, label = { Text("Interval", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(0.9f), colors = kpcEditorTfColors())
                        }
                    }
                    OutlinedTextField(value = chainUri, onValueChange = onChainUriChange, label = { Text(if (isFa) "\u0644\u06cc\u0646\u06a9 \u067e\u0631\u0648\u06a9\u0633\u06cc \u0648\u0627\u0633\u0637 (Proxy Chain - \u0627\u062e\u062a\u06cc\u0627\u0631\u06cc)" else "Relay / Entry Proxy Chain URI (optional)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
                }

                val previewUri = onBuildPreviewUri()
                if (previewUri.isNotBlank()) {
                    Surface(
                        color = AppTheme.ConfigCardBg,
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(0.8.dp, protoAccent.copy(alpha = 0.45f)),
                        modifier = Modifier.fillMaxWidth().clickable {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cm.setPrimaryClip(ClipData.newPlainText("Config URI", previewUri))
                            onNotify(if (isFa) "\u0644\u06cc\u0646\u06a9 \u06a9\u0627\u0646\u0641\u06cc\u06af \u06a9\u067e\u06cc \u0634\u062f" else "Config URI copied")
                        }
                    ) {
                        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text("Live URI Preview (Tap to Copy)", color = protoAccent, fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold)
                                Icon(Icons.Rounded.ContentCopy, contentDescription = null, tint = protoAccent, modifier = Modifier.size(14.dp))
                            }
                            Text(previewUri, color = AppTheme.GrayMuted, fontSize = 9.sp, fontFamily = FontFamily.Monospace, maxLines = 3, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun ModernHy2TuicSection(
    protocol: String,
    isFa: Boolean,
    name: String, onNameChange: (String) -> Unit,
    server: String, onServerChange: (String) -> Unit,
    portText: String, onPortChange: (String) -> Unit,
    uuidOrKey: String, onUuidChange: (String) -> Unit,
    passOrEnc: String, onPassOrEncChange: (String) -> Unit,
    sni: String, onSniChange: (String) -> Unit,
    alpn: String, onAlpnChange: (String) -> Unit,
    modeOrHeader: String, onModeChange: (String) -> Unit,
    seedOrUdpMode: String, onUdpModeChange: (String) -> Unit,
    hy2PortHopping: String, onPortHoppingChange: (String) -> Unit,
    hy2UpMbpsText: String, onUpMbpsChange: (String) -> Unit,
    hy2DownMbpsText: String, onDownMbpsChange: (String) -> Unit,
    allowInsecure: Boolean, onAllowInsecureChange: (Boolean) -> Unit
) {
    val isTuic = protocol.startsWith("tuic", true)
    val accent = if (isTuic) Color(0xFFFB923C) else Color(0xFFF472B6)

    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        KpcEditorSectionCard(
            title = if (isTuic) "TUIC v5 Endpoint & Auth" else "Hysteria2 Endpoint & Auth",
            icon = if (isTuic) Icons.Rounded.FlashOn else Icons.Rounded.Speed,
            accent = accent
        ) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                OutlinedTextField(value = name, onValueChange = onNameChange, label = { Text(if (isFa) "\u0646\u0627\u0645 \u06a9\u0627\u0646\u0641\u06cc\u06af" else "Remarks / Name", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                OutlinedTextField(value = portText, onValueChange = { onPortChange(it.filter { c -> c.isDigit() }.take(5)) }, label = { Text("Port", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.width(88.dp), colors = kpcEditorTfColors())
            }
            OutlinedTextField(value = server, onValueChange = onServerChange, label = { Text(if (isFa) "\u0622\u062f\u0631\u0633 \u0633\u0631\u0648\u0631" else "Server Address", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
            OutlinedTextField(value = uuidOrKey, onValueChange = onUuidChange, label = { Text(if (isTuic) "UUID" else (if (isFa) "\u0631\u0645\u0632 \u0627\u062d\u0631\u0627\u0632 \u0647\u0648\u06cc\u062a (Auth)" else "Auth Password"), fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
            OutlinedTextField(value = passOrEnc, onValueChange = onPassOrEncChange, label = { Text(if (isTuic) "TUIC Password" else "Salamander Obfs Password (optional)", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
        }

        KpcEditorSectionCard(
            title = if (isTuic) "QUIC Congestion & UDP Relay" else "QUIC Bandwidth & Port Hopping",
            icon = Icons.Rounded.Tune,
            accent = accent
        ) {
            if (isTuic) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("bbr", "cubic", "new_reno").forEach { cc ->
                        KpcModernSelectChip(label = cc.uppercase(), selected = modeOrHeader.ifBlank { "bbr" }.equals(cc, true), accentColor = accent, pillShape = false, modifier = Modifier.weight(1f), onClick = { onModeChange(cc) })
                    }
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("native" to "UDP Native", "quic" to "UDP QUIC").forEach { (uk, ul) ->
                        KpcModernSelectChip(label = ul, selected = seedOrUdpMode.ifBlank { "native" }.equals(uk, true), accentColor = accent, pillShape = false, modifier = Modifier.weight(1f), onClick = { onUdpModeChange(uk) })
                    }
                }
            } else {
                OutlinedTextField(value = hy2PortHopping, onValueChange = onPortHoppingChange, label = { Text("Port Hopping (e.g. 20000-40000)", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                    OutlinedTextField(value = hy2UpMbpsText, onValueChange = { onUpMbpsChange(it.filter { c -> c.isDigit() }) }, label = { Text("Up Mbps", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                    OutlinedTextField(value = hy2DownMbpsText, onValueChange = { onDownMbpsChange(it.filter { c -> c.isDigit() }) }, label = { Text("Down Mbps", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                OutlinedTextField(value = sni, onValueChange = onSniChange, label = { Text("SNI", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                OutlinedTextField(value = alpn, onValueChange = onAlpnChange, label = { Text("ALPN (h3)", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.width(96.dp), colors = kpcEditorTfColors())
            }
            KpcEditorSwitchRow(if (isFa) "\u0646\u0627\u062f\u06cc\u062f\u0647\u200c\u06af\u0631\u0641\u062a\u0646 \u062e\u0637\u0627\u06cc SSL (Allow Insecure)" else "Allow Insecure TLS", checked = allowInsecure, onCheckedChange = onAllowInsecureChange)
        }
    }
}

@Composable
fun ModernWarpWgSection(
    isStandaloneWarp: Boolean,
    isFa: Boolean,
    name: String, onNameChange: (String) -> Unit,
    server: String, onServerChange: (String) -> Unit,
    portText: String, onPortChange: (String) -> Unit,
    uuidOrKey: String, onUuidChange: (String) -> Unit,
    publicKey: String, onPubKeyChange: (String) -> Unit,
    wgAddress: String, onWgAddressChange: (String) -> Unit,
    wgReserved: String, onWgReservedChange: (String) -> Unit,
    wgPresharedKey: String, onWgPskChange: (String) -> Unit,
    wgMtuText: String, onWgMtuChange: (String) -> Unit,
    wgKeepAliveText: String, onWgKeepAliveChange: (String) -> Unit,
    onStatus: (String) -> Unit,
    onNotify: (String) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val accent = if (isStandaloneWarp) Color(0xFFFBBF24) else Color(0xFF4ADE80)
    var isFetching by remember { mutableStateOf(false) }
    var isScanning by remember { mutableStateOf(false) }
    var savedKeys by remember { mutableStateOf(AetherBridge.getSavedRegisteredWarpKeys(context)) }
    var foundEps by remember { mutableStateOf<List<Pair<String, Long>>>(emptyList()) }

    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (isStandaloneWarp) {
            KpcEditorSectionCard(
                title = if (isFa) "\u062f\u0631\u06cc\u0627\u0641\u062a \u06a9\u0644\u06cc\u062f \u0648\u0627\u0642\u0639\u06cc WARP \u0648 \u0627\u0633\u06a9\u0646 UDP" else "WARP Key Registration & UDP Scanner",
                icon = Icons.Rounded.CloudQueue,
                accent = accent
            ) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                    Button(
                        enabled = !isFetching,
                        onClick = {
                            isFetching = true
                            scope.launch {
                                val creds = withContext(Dispatchers.IO) {
                                    AetherBridge.fetchWarpCredentialsAdvanced(AetherWarpKeyRequest(AetherKeyIdentity.WIREGUARD, fragmentClientHello = true))
                                }
                                isFetching = false
                                if (creds.isOnlineRegistered && creds.privateKey.isNotBlank()) {
                                    onUuidChange(creds.privateKey); onPubKeyChange(creds.peerPublicKey)
                                    onWgAddressChange(creds.tunnelAddresses); onWgReservedChange(creds.reservedBytes); onWgMtuChange("1280")
                                    if (server.isBlank()) onServerChange(creds.endpointHost)
                                    if (portText.isBlank() || portText == "443") onPortChange(creds.endpointPort.toString())
                                    savedKeys = AetherBridge.getSavedRegisteredWarpKeys(context)
                                }
                                onStatus(creds.statusMessage)
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                        shape = RoundedCornerShape(9.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(if (isFetching) "..." else (if (isFa) "\u06a9\u0644\u06cc\u062f WARP" else "Get WARP Key"), color = Color.White, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                    }
                    Button(
                        enabled = !isScanning,
                        onClick = {
                            isScanning = true
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    AetherBridge.scanCloudflareEndpoints(context, AetherScanOptions("Normal", "Automatic", "IPv4"), isH2OrMasque = false)
                                }
                                isScanning = false
                                onServerChange(res.ip); onPortChange(res.port.toString())
                                foundEps = res.topEndpoints; onStatus(res.message)
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF0E7490)),
                        shape = RoundedCornerShape(9.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(if (isScanning) "Scanning..." else (if (isFa) "\u0627\u0633\u06a9\u0646 UDP" else "Scan UDP"), color = Color.White, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                    }
                }
                if (savedKeys.isNotEmpty()) {
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        savedKeys.forEach { sk ->
                            KpcModernSelectChip(label = sk.statusMessage, selected = uuidOrKey == sk.privateKey, accentColor = accent) {
                                onUuidChange(sk.privateKey); onPubKeyChange(sk.peerPublicKey); onWgAddressChange(sk.tunnelAddresses); onWgReservedChange(sk.reservedBytes)
                            }
                        }
                    }
                }
                if (foundEps.isNotEmpty()) {
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        foundEps.forEach { (ep, ms) ->
                            val h = ep.substringBeforeLast(":").removeSurrounding("[", "]")
                            val p = ep.substringAfterLast(":")
                            KpcModernSelectChip(label = "$ep (${ms}ms)", selected = server == h && portText == p, accentColor = accent) {
                                onServerChange(h); onPortChange(p); onNotify("Endpoint: $ep")
                            }
                        }
                    }
                }
            }
        } else {
            KpcEditorSectionCard(
                title = if (isFa) "\u0627\u0628\u0632\u0627\u0631 \u0633\u0631\u06cc\u0639 WireGuard" else "WireGuard Quick Tools",
                icon = Icons.Rounded.VpnKey,
                accent = accent
            ) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                    Button(
                        onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            val clip = cm.primaryClip?.getItemAt(0)?.text?.toString()?.trim().orEmpty()
                            val parsed = ConfigParser.parse(clip)
                            if (parsed != null && parsed.protocol.lowercase() in listOf("wireguard", "wg", "amneziawg", "awg")) {
                                onUuidChange(parsed.uuid); onPubKeyChange(parsed.publicKey); onWgAddressChange(parsed.wgLocalAddress); onWgPskChange(parsed.wgPresharedKey)
                                if (parsed.server.isNotBlank()) onServerChange(parsed.server)
                                if (parsed.port in 1..65535) onPortChange(parsed.port.toString())
                                onNotify("Imported .conf keys")
                            } else onStatus("Copy a valid .conf config first")
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                        shape = RoundedCornerShape(9.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(if (isFa) "\u067e\u06cc\u0633\u062a .conf" else "Paste .conf", color = Color.White, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                    }
                    Button(
                        onClick = {
                            val (priv, pub) = AetherBridge.generateKeyPairBase64()
                            onUuidChange(priv); if (publicKey.isBlank()) onPubKeyChange(pub)
                            onNotify("Generated X25519 KeyPair")
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = AppTheme.ActionBtnBg),
                        shape = RoundedCornerShape(9.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(if (isFa) "\u062a\u0648\u0644\u06cc\u062f X25519" else "Gen X25519", color = accent, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        KpcEditorSectionCard(
            title = if (isStandaloneWarp) "WARP Parameters" else "WireGuard Interface & Peer",
            icon = Icons.Rounded.SettingsEthernet,
            accent = accent
        ) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                OutlinedTextField(value = name, onValueChange = onNameChange, label = { Text("Remarks", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                OutlinedTextField(value = portText, onValueChange = { onPortChange(it.filter { c -> c.isDigit() }.take(5)) }, label = { Text("Port", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.width(88.dp), colors = kpcEditorTfColors())
            }
            OutlinedTextField(value = server, onValueChange = onServerChange, label = { Text("Endpoint Host / IP", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
            OutlinedTextField(value = uuidOrKey, onValueChange = onUuidChange, label = { Text("Private Key", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
            OutlinedTextField(value = publicKey, onValueChange = onPubKeyChange, label = { Text("Peer Public Key", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                OutlinedTextField(value = wgAddress, onValueChange = onWgAddressChange, label = { Text("Local Address", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                if (isStandaloneWarp) {
                    OutlinedTextField(value = wgReserved, onValueChange = onWgReservedChange, label = { Text("Reserved", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(0.75f), colors = kpcEditorTfColors())
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(value = wgPresharedKey, onValueChange = onWgPskChange, label = { Text("PSK", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                OutlinedTextField(value = wgMtuText, onValueChange = { onWgMtuChange(it.filter { c -> c.isDigit() }.take(4)) }, label = { Text("MTU", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.width(78.dp), colors = kpcEditorTfColors())
                OutlinedTextField(value = wgKeepAliveText, onValueChange = { onWgKeepAliveChange(it.filter { c -> c.isDigit() }.take(3)) }, label = { Text("KA", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.width(72.dp), colors = kpcEditorTfColors())
            }
        }
    }
}

@Composable
fun ModernOpenVpnSection(
    isFa: Boolean,
    name: String, onNameChange: (String) -> Unit,
    server: String, onServerChange: (String) -> Unit,
    portText: String, onPortChange: (String) -> Unit,
    ovpnProto: String, onProtoChange: (String) -> Unit,
    ovpnCipher: String, onCipherChange: (String) -> Unit,
    ovpnTlsMode: String, onTlsModeChange: (String) -> Unit,
    ovpnKeyDir: Int, onKeyDirChange: (Int) -> Unit,
    ovpnUser: String, onUserChange: (String) -> Unit,
    ovpnPass: String, onPassChange: (String) -> Unit,
    ovpnRawText: String, onRawTextChange: (String) -> Unit,
    onPickOvpnFile: () -> Unit,
    onBuildMinimalOvpn: () -> String,
    onStatus: (String) -> Unit,
    onNotify: (String) -> Unit
) {
    val context = LocalContext.current
    val accent = Color(0xFFFB923C)
    var showPass by remember { mutableStateOf(false) }

    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        KpcEditorSectionCard(
            title = "OpenVPN 2.x Profile (.ovpn)",
            subtitle = "UDP / TCP • TLS-Crypt / TLS-Auth • AES-GCM",
            icon = Icons.Rounded.VpnLock,
            accent = accent
        ) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Button(onClick = onPickOvpnFile, colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)), shape = RoundedCornerShape(9.dp), modifier = Modifier.weight(1f)) {
                    Text(if (isFa) "\u0641\u0627\u06cc\u0644 .ovpn" else "Import .ovpn", color = Color.White, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                }
                Button(
                    onClick = {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        val clip = cm.primaryClip?.getItemAt(0)?.text?.toString()?.trim().orEmpty()
                        val prof = OpenVpnEngine.parseOvpnText(clip, ovpnUser, ovpnPass)
                        if (prof != null) {
                            onRawTextChange(prof.rawOvpn); onServerChange(prof.host); onPortChange(prof.port.toString())
                            onProtoChange(prof.proto); onCipherChange(prof.cipher); onTlsModeChange(prof.tlsMode); onKeyDirChange(prof.keyDirection)
                            if (name.isBlank() || name == "Custom Server") onNameChange("OpenVPN-${prof.host}")
                            onNotify("Loaded .ovpn (${prof.host}:${prof.port})")
                        } else onStatus("Clipboard does not contain valid .ovpn")
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = AppTheme.ActionBtnBg),
                    shape = RoundedCornerShape(9.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Text(if (isFa) "\u067e\u06cc\u0633\u062a .ovpn" else "Paste .ovpn", color = accent, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                }
                Button(
                    onClick = {
                        val outOvpn = ovpnRawText.ifBlank { onBuildMinimalOvpn() }
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("client.ovpn", outOvpn))
                        onNotify("Copied .ovpn")
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = AppTheme.ActionBtnBg),
                    shape = RoundedCornerShape(9.dp),
                    modifier = Modifier.weight(0.75f)
                ) {
                    Text("Copy", color = Color(0xFF2DD4BF), fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                OutlinedTextField(value = name, onValueChange = onNameChange, label = { Text("Remarks", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                OutlinedTextField(value = portText, onValueChange = { onPortChange(it.filter { c -> c.isDigit() }.take(5)) }, label = { Text("Port", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.width(88.dp), colors = kpcEditorTfColors())
            }
            OutlinedTextField(value = server, onValueChange = onServerChange, label = { Text("Remote Host / IP", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
        }

        KpcEditorSectionCard(title = "Protocol, Cipher & Auth", icon = Icons.Rounded.Security, accent = accent) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("udp" to "UDP", "tcp" to "TCP").forEach { (pk, pl) ->
                    KpcModernSelectChip(label = pl, selected = ovpnProto.equals(pk, true), accentColor = accent, pillShape = false, modifier = Modifier.weight(1f), onClick = { onProtoChange(pk) })
                }
            }
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305", "AES-256-CBC").forEach { cItem ->
                    KpcModernSelectChip(label = cItem, selected = ovpnCipher.equals(cItem, true), accentColor = accent, onClick = { onCipherChange(cItem) })
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("tls-crypt" to "TLS-Crypt", "tls-auth" to "TLS-Auth", "none" to "Standard TLS").forEach { (tk, tl) ->
                    KpcModernSelectChip(label = tl, selected = ovpnTlsMode.equals(tk, true), accentColor = accent, pillShape = false, modifier = Modifier.weight(1f), onClick = { onTlsModeChange(tk) })
                }
            }
            if (ovpnTlsMode.equals("tls-auth", true)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(0 to "key-direction 0", 1 to "key-direction 1").forEach { (kdVal, kdLbl) ->
                        KpcModernSelectChip(label = kdLbl, selected = ovpnKeyDir == kdVal, accentColor = accent, pillShape = false, modifier = Modifier.weight(1f), onClick = { onKeyDirChange(kdVal) })
                    }
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                OutlinedTextField(value = ovpnUser, onValueChange = onUserChange, label = { Text("Username", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = kpcEditorTfColors())
                OutlinedTextField(
                    value = ovpnPass,
                    onValueChange = onPassChange,
                    label = { Text("Password", fontSize = 10.sp) },
                    singleLine = true,
                    visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = { Text(if (showPass) "Hide" else "Show", color = accent, fontSize = 9.sp, modifier = Modifier.clickable { showPass = !showPass }.padding(horizontal = 6.dp)) },
                    modifier = Modifier.weight(1f),
                    colors = kpcEditorTfColors()
                )
            }
            OutlinedTextField(value = ovpnRawText, onValueChange = onRawTextChange, label = { Text("Full .ovpn Profile (<ca>, <cert>, <key>)", fontSize = 9.5.sp) }, minLines = 4, maxLines = 10, textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 9.5.sp), modifier = Modifier.fillMaxWidth(), colors = kpcEditorTfColors())
        }
    }
}