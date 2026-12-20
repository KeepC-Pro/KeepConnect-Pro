package com.example.vpnclient.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.vpnclient.core.*
import com.example.vpnclient.parser.ParsedConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID

/**
 * Unified Services Hub for:
 *  - Tab 0: Opera Free VPN (SurfEasy HTTPS CONNECT + ClientHello Fragment, zero account)
 *  - Tab 1: Riseup VPN (Official LEAP v3 OpenVPN API, zero account)
 *  - Tab 2: SSH Dynamic SOCKS5 Tunnel (JSch password or PEM key)
 */
@Composable
fun ExtraFreeVpnHubDialog(
    initialTab: Int = 0,
    onImportNode: (ServerNode, Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val isFa = AppTheme.isFa
    val accent = Color(0xFF2DD4BF)

    var activeTab by remember { mutableIntStateOf(initialTab.coerceIn(0, 2)) }
    var statusBanner by remember { mutableStateOf("") }

    // Opera VPN state (auto-loads persisted gateway cache on open & region change!)
    var operaRegion by remember { mutableStateOf("EU") }
    var operaFrag by remember { mutableStateOf(true) }
    var operaBusy by remember { mutableStateOf(false) }
    var operaGateways by remember { mutableStateOf(OperaVpnEngine.loadCachedGateways(context, "EU")) }
    var operaCreds by remember { mutableStateOf(OperaVpnEngine.getSavedCredentials(context)) }

    LaunchedEffect(operaRegion) {
        operaGateways = OperaVpnEngine.loadCachedGateways(context, operaRegion)
    }

    // Riseup VPN state (auto-loads persisted cert + gateway list immediately!)
    var riseupTcp by remember { mutableStateOf(true) }
    var riseupBusy by remember { mutableStateOf(false) }
    var riseupBundle by remember { mutableStateOf(RiseupVpnEngine.loadCachedBundle(context)) }

    // SSH Tunnel state
    var sshRemark by remember { mutableStateOf("") }
    var sshHost by remember { mutableStateOf("") }
    var sshPort by remember { mutableStateOf("22") }
    var sshUser by remember { mutableStateOf("root") }
    var sshPass by remember { mutableStateOf("") }
    var sshKeyPem by remember { mutableStateOf("") }
    var sshTesting by remember { mutableStateOf(false) }

    @Composable
    fun tfColors() = OutlinedTextFieldDefaults.colors(
        focusedTextColor = AppTheme.GrayLight,
        unfocusedTextColor = AppTheme.GrayLight,
        focusedBorderColor = accent,
        unfocusedBorderColor = AppTheme.ConfigCardBorder
    )

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            shape = RoundedCornerShape(0.dp),
            color = AppTheme.SurfaceCard
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                // Header
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text(
                            text = if (isFa) "سرویس‌های رایگان و تونل SSH" else "Free VPN Services & SSH Tunnel",
                            color = AppTheme.GrayLight,
                            fontSize = 15.5.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                        Text(
                            text = "Opera VPN • Riseup VPN • SSH SOCKS5",
                            color = accent,
                            fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.Rounded.Close, contentDescription = "Close", tint = AppTheme.GrayMuted)
                    }
                }

                // 3-Tab Switcher
                Surface(
                    color = AppTheme.ConfigCardBg,
                    shape = RoundedCornerShape(11.dp),
                    border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(modifier = Modifier.fillMaxWidth().padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        listOf(
                            Triple(0, Icons.Rounded.Language, "Opera VPN"),
                            Triple(1, Icons.Rounded.Shield, "Riseup VPN"),
                            Triple(2, Icons.Rounded.Terminal, "SSH Tunnel")
                        ).forEach { (id, ic, lbl) ->
                            val sel = activeTab == id
                            Surface(
                                color = if (sel) Color(0xFF024F4D) else Color.Transparent,
                                shape = RoundedCornerShape(8.dp),
                                border = if (sel) BorderStroke(0.8.dp, accent.copy(alpha = 0.65f)) else null,
                                modifier = Modifier.weight(1f).height(36.dp).clickable { activeTab = id }
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxSize().padding(horizontal = 4.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.Center
                                ) {
                                    Icon(ic, contentDescription = null, tint = if (sel) Color(0xFF5EEAD4) else AppTheme.GrayMuted, modifier = Modifier.size(14.dp))
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text(lbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = if (sel) FontWeight.ExtraBold else FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            }
                        }
                    }
                }

                if (statusBanner.isNotBlank()) {
                    val isOk = statusBanner.startsWith("✓")
                    Surface(
                        color = if (isOk) Color(0xFF063B32) else Color(0xFF331818),
                        shape = RoundedCornerShape(9.dp),
                        border = BorderStroke(0.8.dp, if (isOk) Color(0xFF34D399) else Color(0xFFF87171)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = statusBanner,
                            color = if (isOk) Color(0xFF6EE7B7) else Color(0xFFFCA5A5),
                            fontSize = 10.2.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }

                Column(
                    modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    when (activeTab) {
                        // ==================== TAB 0: OPERA FREE VPN ====================
                        0 -> {
                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Text(if (isFa) "Opera Free VPN (رایگان بدون اکانت)" else "Opera Free VPN (No Account)", color = Color(0xFFFB7185), fontSize = 12.sp, fontWeight = FontWeight.ExtraBold)
                                        Text(
                                            text = if (operaCreds != null) "✓ Registered" else "○ Auto-Reg",
                                            color = if (operaCreds != null) Color(0xFF34D399) else AppTheme.GrayMuted,
                                            fontSize = 9.5.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                    }
                                    Text(
                                        text = if (isFa) "پروکسی رمزنگاری‌شده HTTPS CONNECT اپرا با ثبت‌نام خودکار دستگاه، انتخاب قاره و فرگمنت ClientHello." else "Opera SurfEasy HTTPS CONNECT proxy with auto anonymous registration, region selector & ClientHello fragmentation.",
                                        color = AppTheme.GrayMuted,
                                        fontSize = 10.sp
                                    )
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        OperaVpnEngine.REGIONS.forEach { (code, lbl) ->
                                            KpcModernSelectChip(
                                                label = lbl,
                                                selected = operaRegion == code,
                                                pillShape = false,
                                                modifier = Modifier.weight(1f),
                                                onClick = { operaRegion = code }
                                            )
                                        }
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Text(if (isFa) "فرگمنت ClientHello ضدفیلتر" else "Anti-DPI ClientHello Fragment", color = AppTheme.GrayLight, fontSize = 11.sp)
                                        Switch(checked = operaFrag, onCheckedChange = { operaFrag = it }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF0F766E)))
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Button(
                                            enabled = !operaBusy,
                                            onClick = {
                                                operaBusy = true
                                                scope.launch {
                                                    val (gws, msg) = withContext(Dispatchers.IO) { OperaVpnEngine.discoverGateways(context, operaRegion) }
                                                    operaCreds = OperaVpnEngine.getSavedCredentials(context)
                                                    operaGateways = gws
                                                    operaBusy = false
                                                    statusBanner = msg
                                                }
                                            },
                                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF9F1239)),
                                            shape = RoundedCornerShape(9.dp),
                                            modifier = Modifier.weight(1.4f).height(40.dp)
                                        ) {
                                            Text(if (operaBusy) (if (isFa) "در حال دریافت..." else "Discovering...") else (if (isFa) "دریافت سرورهای $operaRegion" else "Discover $operaRegion Gateways"), color = Color.White, fontSize = 10.8.sp, fontWeight = FontWeight.ExtraBold)
                                        }
                                        Button(
                                            enabled = !operaBusy,
                                            onClick = {
                                                val uri = "operavpn://auto@auto:443?region=$operaRegion${if (operaFrag) "&frag=1" else ""}#Opera%20VPN%20%E2%80%A2%20$operaRegion"
                                                val node = ServerNode(
                                                    id = UUID.randomUUID().toString(),
                                                    name = "Opera VPN • $operaRegion (Auto)",
                                                    protocol = "OPERAVPN",
                                                    address = "auto",
                                                    port = 443,
                                                    rawConfig = uri
                                                )
                                                onImportNode(node, true)
                                                onDismiss()
                                            },
                                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                            shape = RoundedCornerShape(9.dp),
                                            modifier = Modifier.weight(1f).height(40.dp)
                                        ) {
                                            Text(if (isFa) "اتصال سریع" else "Quick Connect", color = Color.White, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                                        }
                                    }
                                }
                            }

                            operaGateways.forEach { gw ->
                                Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(10.dp), border = BorderStroke(0.8.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth().padding(11.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text("Opera • ${gw.country} (${gw.ip}:${gw.port})", color = AppTheme.GrayLight, fontSize = 11.5.sp, fontWeight = FontWeight.Bold)
                                            Text(gw.host, color = AppTheme.GrayMuted, fontSize = 9.5.sp, fontFamily = FontFamily.Monospace, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        }
                                        Button(
                                            onClick = {
                                                val creds = operaCreds ?: return@Button
                                                val uri = OperaVpnEngine.buildUriForGateway(gw, creds, operaFrag)
                                                val node = ServerNode(
                                                    id = UUID.randomUUID().toString(),
                                                    name = "Opera VPN • ${gw.country} (${gw.ip})",
                                                    protocol = "OPERAVPN",
                                                    address = gw.ip,
                                                    port = gw.port,
                                                    rawConfig = uri
                                                )
                                                onImportNode(node, true)
                                                onDismiss()
                                            },
                                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                            shape = RoundedCornerShape(8.dp),
                                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                        ) {
                                            Text(if (isFa) "افزودن و اتصال" else "Connect", color = Color.White, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                        }
                                    }
                                }
                            }
                        }

                        // ==================== TAB 1: RISEUP VPN (LEAP OPENVPN) ====================
                        1 -> {
                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Text(if (isFa) "Riseup VPN (رایگان روی OpenVPN)" else "Riseup VPN (Free LEAP)", color = Color(0xFF38BDF8), fontSize = 12.sp, fontWeight = FontWeight.ExtraBold)
                                        val cachedCur = riseupBundle
                                        if (cachedCur != null) {
                                            Text(
                                                text = "✓ ${cachedCur.gateways.size} GW • ${RiseupVpnEngine.formatFetchedTime(cachedCur.fetchedAtMs)}",
                                                color = Color(0xFF34D399),
                                                fontSize = 9.sp,
                                                fontFamily = FontFamily.Monospace,
                                                fontWeight = FontWeight.Bold
                                            )
                                        }
                                    }
                                    Text(
                                        text = if (isFa) "دریافت خودکار گواهی و سرورها با Anti-DPI Fragment (بدون نیاز به فیلترشکن) + ذخیره دائمی لیست سرورها." else "Anti-DPI fragmented TLS cert & gateway fetch (works without VPN) + persistent cached server list.",
                                        color = AppTheme.GrayMuted,
                                        fontSize = 10.sp
                                    )
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        KpcModernSelectChip(label = "TCP 443 (Recommended)", selected = riseupTcp, pillShape = false, modifier = Modifier.weight(1f), onClick = { riseupTcp = true })
                                        KpcModernSelectChip(label = "UDP 1194 (Fast)", selected = !riseupTcp, pillShape = false, modifier = Modifier.weight(1f), onClick = { riseupTcp = false })
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Button(
                                            enabled = !riseupBusy,
                                            onClick = {
                                                riseupBusy = true
                                                scope.launch {
                                                    val (bundle, msg) = withContext(Dispatchers.IO) { RiseupVpnEngine.fetchRiseupBundle(context) }
                                                    if (bundle != null) riseupBundle = bundle
                                                    riseupBusy = false
                                                    statusBanner = msg
                                                }
                                            },
                                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF0369A1)),
                                            shape = RoundedCornerShape(9.dp),
                                            modifier = Modifier.weight(1.6f).height(40.dp)
                                        ) {
                                            Icon(Icons.Rounded.CloudDownload, contentDescription = null, tint = Color.White, modifier = Modifier.size(16.dp))
                                            Spacer(modifier = Modifier.width(6.dp))
                                            Text(
                                                if (riseupBusy) (if (isFa) "در حال دریافت Anti-DPI..." else "Fetching (Anti-DPI)...")
                                                else if (riseupBundle != null) (if (isFa) "به‌روزرسانی لیست و گواهی" else "Refresh List & Cert")
                                                else (if (isFa) "دریافت سرورها و گواهی Riseup" else "Fetch Riseup Gateways & Cert"),
                                                color = Color.White, fontSize = 10.8.sp, fontWeight = FontWeight.ExtraBold
                                            )
                                        }
                                        if (riseupBundle != null) {
                                            Button(
                                                onClick = {
                                                    RiseupVpnEngine.clearCache(context)
                                                    riseupBundle = null
                                                    statusBanner = if (isFa) "✓ کش Riseup پاک شد" else "✓ Riseup cache cleared"
                                                },
                                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF2B1418)),
                                                shape = RoundedCornerShape(9.dp),
                                                contentPadding = PaddingValues(horizontal = 8.dp),
                                                modifier = Modifier.weight(0.55f).height(40.dp)
                                            ) {
                                                Text(if (isFa) "پاک" else "Clear", color = Color(0xFFFCA5A5), fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                            }
                                        }
                                    }
                                }
                            }

                            riseupBundle?.let { bundle ->
                                bundle.gateways.forEach { gw ->
                                    Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(10.dp), border = BorderStroke(0.8.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth().padding(11.dp),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text("${gw.countryCode} • ${gw.location}", color = AppTheme.GrayLight, fontSize = 11.8.sp, fontWeight = FontWeight.Bold)
                                                Text("${gw.ip} • TCP:${gw.tcpPorts.joinToString(",")} UDP:${gw.udpPorts.joinToString(",")}", color = AppTheme.GrayMuted, fontSize = 9.3.sp, fontFamily = FontFamily.Monospace)
                                            }
                                            Button(
                                                onClick = {
                                                    val uri = RiseupVpnEngine.buildOpenVpnUri(bundle, gw, preferTcp = riseupTcp)
                                                    val p = if (riseupTcp) (gw.tcpPorts.firstOrNull { it == 443 } ?: gw.tcpPorts.firstOrNull() ?: 443) else (gw.udpPorts.firstOrNull() ?: 1194)
                                                    val node = ServerNode(
                                                        id = UUID.randomUUID().toString(),
                                                        name = "Riseup VPN • ${gw.countryCode} ${gw.location}",
                                                        protocol = "OPENVPN",
                                                        address = gw.ip,
                                                        port = p,
                                                        rawConfig = uri
                                                    )
                                                    onImportNode(node, true)
                                                    onDismiss()
                                                },
                                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                                shape = RoundedCornerShape(8.dp),
                                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                            ) {
                                                Text(if (isFa) "اتصال" else "Connect", color = Color.White, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // ==================== TAB 2: SSH DYNAMIC SOCKS5 TUNNEL ====================
                        2 -> {
                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text(if (isFa) "ساخت تونل مستقیم SSH (Dynamic SOCKS5)" else "SSH Dynamic SOCKS5 Tunnel", color = Color(0xFF4ADE80), fontSize = 12.sp, fontWeight = FontWeight.ExtraBold)
                                    OutlinedTextField(value = sshRemark, onValueChange = { sshRemark = it }, label = { Text(if (isFa) "نام سرور (اختیاری)" else "Remark (Optional)", fontSize = 9.8.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                        OutlinedTextField(value = sshHost, onValueChange = { sshHost = it }, label = { Text("SSH Host / IP", fontSize = 9.8.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                                        OutlinedTextField(value = sshPort, onValueChange = { sshPort = it.filter { c -> c.isDigit() }.take(5) }, label = { Text("Port", fontSize = 9.8.sp) }, singleLine = true, modifier = Modifier.width(84.dp), colors = tfColors())
                                    }
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                        OutlinedTextField(value = sshUser, onValueChange = { sshUser = it }, label = { Text("Username", fontSize = 9.8.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                                        OutlinedTextField(value = sshPass, onValueChange = { sshPass = it }, label = { Text("Password / Passphrase", fontSize = 9.8.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                                    }
                                    OutlinedTextField(value = sshKeyPem, onValueChange = { sshKeyPem = it }, label = { Text("Private Key PEM (Optional)", fontSize = 9.5.sp) }, minLines = 2, maxLines = 4, textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 9.sp), modifier = Modifier.fillMaxWidth(), colors = tfColors())
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Button(
                                            enabled = !sshTesting && sshHost.isNotBlank(),
                                            onClick = {
                                                sshTesting = true
                                                val p = sshPort.toIntOrNull() ?: 22
                                                val testCfg = ParsedConfig(protocol = "ssh", server = sshHost.trim(), port = p, uuid = sshUser.trim(), encryption = sshPass)
                                                scope.launch {
                                                    val ms = withContext(Dispatchers.IO) { SshTunnelBridge.measurePing(testCfg) }
                                                    sshTesting = false
                                                    statusBanner = if (ms > 0) {
                                                        if (isFa) "✓ سرور SSH در دسترس است (${ms}ms)" else "✓ SSH server reachable (${ms}ms)"
                                                    } else {
                                                        if (isFa) "✗ سرور SSH پاسخ نداد" else "✗ SSH server unreachable"
                                                    }
                                                }
                                            },
                                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF153B50)),
                                            shape = RoundedCornerShape(9.dp),
                                            modifier = Modifier.weight(0.9f).height(40.dp)
                                        ) {
                                            Text(if (sshTesting) "..." else (if (isFa) "تست پینگ" else "Ping"), color = Color.White, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                                        }
                                        Button(
                                            enabled = sshHost.isNotBlank(),
                                            onClick = {
                                                val p = sshPort.toIntOrNull()?.takeIf { it in 1..65535 } ?: 22
                                                val finalName = sshRemark.trim().ifBlank { "SSH • ${sshHost.trim()}:$p" }
                                                val parsed = ParsedConfig(
                                                    protocol = "ssh",
                                                    name = finalName,
                                                    server = sshHost.trim(),
                                                    port = p,
                                                    uuid = sshUser.trim().ifBlank { "root" },
                                                    encryption = sshPass.trim().ifBlank { "none" },
                                                    publicKey = sshKeyPem.trim()
                                                )
                                                val node = ServerNode(
                                                    id = UUID.randomUUID().toString(),
                                                    name = finalName,
                                                    protocol = "SSH",
                                                    address = parsed.server,
                                                    port = p,
                                                    rawConfig = parsed.toRawConfig()
                                                )
                                                onImportNode(node, true)
                                                onDismiss()
                                            },
                                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                            shape = RoundedCornerShape(9.dp),
                                            modifier = Modifier.weight(1.3f).height(40.dp)
                                        ) {
                                            Text(if (isFa) "ذخیره و اتصال SSH" else "Save & Connect SSH", color = Color.White, fontSize = 10.8.sp, fontWeight = FontWeight.ExtraBold)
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
