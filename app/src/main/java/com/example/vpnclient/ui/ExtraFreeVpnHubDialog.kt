package com.example.vpnclient.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.ui.draw.clip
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
 *  - Tab 0: Psiphon Tunnel (Native libpsiphon-tunnel-core.so + bundled RSA-signed server list + MASQUE chaining)
 *  - Tab 1: Cloudflare WARP & MASQUE (H2 / H3 / WireGuard UDP / WARP-in-WARP + 1-tap key register & scanner)
 *  - Tab 2: Firefox VPN (Mozilla Free IP Protection via Fastly H2/H1 with live quota & scanner)
 *  - Tab 3: Riseup VPN (Official LEAP v3 OpenVPN API with Anti-DPI cert fetch & cached gateways)
 *  - Tab 4: SSH Dynamic SOCKS5 Tunnel (JSch password or PEM private key)
 */
@Composable
fun ExtraFreeVpnHubDialog(
    initialTab: Int = 0,
    onImportNode: (ServerNode, Boolean) -> Unit,
    onApplyPinnedIpToConfigs: (String) -> Unit = {},
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val isFa = AppTheme.isFa
    val accent = Color(0xFF2DD4BF)

    var activeTab by remember { mutableIntStateOf(initialTab.coerceIn(0, 4)) }
    var statusBanner by remember { mutableStateOf("") }

    // ==================== TAB 0: PSIPHON STATE ====================
    val hasPsiphonBin = remember { AetherBridge.hasBundledPsiphonBinary(context) }
    var psiphonMode by remember { mutableStateOf("psiphon-only") } // psiphon-only, masque-psiphon, psiphon-reverse
    var psiphonCountry by remember { mutableStateOf("") } // "" = Auto
    var psiphonTransport by remember { mutableStateOf("auto") } // auto, OSSH, FRONTED-MEEK, UNFRONTED-MEEK, QUIC
    var psiphonTactics by remember { mutableStateOf("auto") } // auto, on, off
    var psiphonBundled by remember { mutableStateOf(true) }
    var psiphonFrontingIps by remember { mutableStateOf("") }
    var psiphonUnpacking by remember { mutableStateOf(false) }

    val psiphonCountries = remember {
        listOf(
            "" to "Auto",
            "DE" to "DE",
            "NL" to "NL",
            "US" to "US",
            "GB" to "GB",
            "CA" to "CA",
            "FR" to "FR",
            "JP" to "JP",
            "SG" to "SG",
            "SE" to "SE",
            "CH" to "CH",
            "FI" to "FI",
            "AT" to "AT",
            "NO" to "NO",
            "PL" to "PL"
        )
    }

    // ==================== TAB 1: CLOUDFLARE WARP / MASQUE STATE ====================
    var warpMode by remember { mutableStateOf("masque-h2") } // masque-h2, masque, wg, wiw
    var warpIpVer by remember { mutableStateOf("IPv4") } // IPv4, IPv6, IPv4/IPv6
    var warpObscurity by remember { mutableStateOf("Automatic") } // Automatic, GFW, Aggressive, Firewall
    var warpFragment by remember { mutableStateOf(true) }
    var warpEndpoint by remember { mutableStateOf("auto") }
    var warpPrivateKey by remember { mutableStateOf("") }
    var warpLocalAddr by remember { mutableStateOf("172.16.0.2/32") }
    var warpReserved by remember { mutableStateOf("") }
    var warpBusy by remember { mutableStateOf(false) }
    var warpScanBusy by remember { mutableStateOf(false) }
    var warpScanHits by remember { mutableStateOf<List<Pair<String, Long>>>(emptyList()) }
    var savedWarpCount by remember { mutableIntStateOf(AetherBridge.getSavedRegisteredWarpKeys(context).size) }

    // ==================== TAB 2: RISEUP VPN STATE ====================
    var riseupTcp by remember { mutableStateOf(true) }
    var riseupBusy by remember { mutableStateOf(false) }
    var riseupBundle by remember { mutableStateOf(RiseupVpnEngine.loadCachedBundle(context)) }

    // ==================== TAB 3: SSH TUNNEL STATE ====================
    var sshRemark by remember { mutableStateOf("") }
    var sshHost by remember { mutableStateOf("") }
    var sshPort by remember { mutableStateOf("22") }
    var sshUser by remember { mutableStateOf("root") }
    var sshPass by remember { mutableStateOf("") }
    var sshKeyPem by remember { mutableStateOf("") }
    var sshTesting by remember { mutableStateOf(false) }

    @Composable
    fun tfColors() = kpcSculptedTextFieldColors(accent)

    fun buildPsiphonNode(): ServerNode {
        val ccTag = if (psiphonCountry.isBlank()) "Auto" else psiphonCountry
        val modeLabel = when (psiphonMode) {
            "masque-psiphon" -> "MASQUE ➔ Psiphon"
            "psiphon-reverse" -> "Psiphon ➔ MASQUE"
            else -> "Psiphon Direct"
        }
        val title = "$modeLabel • $ccTag (${psiphonTransport.uppercase()})"
        val parsed = if (psiphonMode == "psiphon-only") {
            ParsedConfig(
                protocol = "psiphon-only",
                name = title,
                server = "127.0.0.1",
                port = 10820,
                mode = "psiphon-only",
                serviceName = psiphonTransport,
                allowInsecure = psiphonBundled,
                path = if (psiphonBundled) "shipped-list" else "fetch-first",
                host = psiphonFrontingIps.trim(),
                spiderX = psiphonCountry
            )
        } else {
            ParsedConfig(
                protocol = "aether",
                name = title,
                server = "auto",
                port = 0,
                uuid = "auto",
                mode = "masque-h2",
                aetherPsiphonMode = if (psiphonMode == "psiphon-reverse") "reverse" else "on",
                aetherPsiphonTransport = psiphonTransport,
                aetherPsiphonTactics = psiphonTactics,
                aetherPsiphonBundled = psiphonBundled,
                aetherPsiphonFrontingIps = psiphonFrontingIps.trim(),
                spiderX = psiphonCountry,
                aetherExitLoc = psiphonCountry,
                aetherObscurity = "Automatic",
                aetherFragment = true
            )
        }
        return ServerNode(
            id = UUID.randomUUID().toString(),
            name = title,
            protocol = if (psiphonMode == "psiphon-only") "PSIPHON" else "AETHER",
            address = if (psiphonMode == "psiphon-only") "psiphon.auto" else "auto",
            port = if (psiphonMode == "psiphon-only") 10820 else 443,
            rawConfig = parsed.toRawConfig()
        )
    }

    fun buildWarpNode(overrideEndpoint: String? = null): ServerNode {
        val epRaw = (overrideEndpoint ?: warpEndpoint).trim().ifBlank { "auto" }
        var epHost = "auto"
        var epPort = 0
        if (!epRaw.equals("auto", ignoreCase = true)) {
            if (epRaw.startsWith("[")) {
                val close = epRaw.indexOf(']')
                if (close > 1) {
                    epHost = epRaw.substring(1, close)
                    epPort = epRaw.substring(close + 1).removePrefix(":").toIntOrNull() ?: 443
                } else {
                    epHost = epRaw.removeSurrounding("[", "]")
                    epPort = 443
                }
            } else if (epRaw.count { it == ':' } == 1) {
                val idx = epRaw.lastIndexOf(':')
                epHost = epRaw.substring(0, idx)
                epPort = epRaw.substring(idx + 1).toIntOrNull() ?: if (warpMode == "wg" || warpMode == "wiw") 2408 else 443
            } else {
                epHost = epRaw
                epPort = if (warpMode == "wg" || warpMode == "wiw") 2408 else 443
            }
        }
        val modeName = when (warpMode) {
            "masque-h2" -> "WARP MASQUE H2"
            "masque" -> "WARP MASQUE H3"
            "wiw" -> "WARP-in-WARP"
            else -> "Cloudflare WARP"
        }
        val epLabel = if (epHost == "auto") "Auto" else "$epHost:$epPort"
        val title = "$modeName • $warpIpVer ($epLabel)"
        val parsed = ParsedConfig(
            protocol = "aether",
            name = title,
            server = epHost,
            port = epPort,
            uuid = warpPrivateKey.trim().ifBlank { "auto" },
            wgLocalAddress = warpLocalAddr.trim().ifBlank { "172.16.0.2/32" },
            wgReserved = warpReserved.trim(),
            mode = warpMode,
            aetherIpVersion = warpIpVer,
            aetherObscurity = warpObscurity,
            aetherScanMode = "Normal",
            aetherFragment = warpFragment
        )
        return ServerNode(
            id = UUID.randomUUID().toString(),
            name = title,
            protocol = "AETHER",
            address = epHost,
            port = if (epPort > 0) epPort else 443,
            rawConfig = parsed.toRawConfig()
        )
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        KpcSculptedBackdrop {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                KpcSculptedHeaderCard(
                    title = if (isFa) "سرویس‌های رایگان و تونل‌ها" else "Free VPN Services & Tunnels",
                    subtitle = "Psiphon • WARP • Firefox • Riseup • SSH",
                    icon = Icons.Rounded.Public,
                    colorStart = Color(0xFF06B6D4),
                    colorEnd = Color(0xFF2563EB),
                    onDismiss = onDismiss
                )

                // Sculpted 5-Tab Switcher
                Settings3DCard(accent = accent) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        listOf(
                            Triple(0, "Psiphon", Color(0xFFE11D48) to Color(0xFFBE123C)),
                            Triple(1, "WARP", Color(0xFFF97316) to Color(0xFFEA580C)),
                            Triple(2, "Firefox", Color(0xFFFF7139) to Color(0xFF0060DF)),
                            Triple(3, "Riseup", Color(0xFF10B981) to Color(0xFF059669)),
                            Triple(4, "SSH", Color(0xFF06B6D4) to Color(0xFF0284C7))
                        ).forEach { (id, lbl, grad) ->
                            Settings3DKeycap(
                                label = lbl,
                                selected = activeTab == id,
                                accentStart = grad.first,
                                accentEnd = grad.second,
                                modifier = Modifier.width(78.dp)
                            ) {
                                activeTab = id
                                statusBanner = ""
                            }
                        }
                    }
                }

                if (statusBanner.isNotBlank()) {
                    val isOk = statusBanner.startsWith("✓")
                    Surface(
                        color = if (isOk) Color(0xFF063B32) else Color(0xFF331818),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(0.9.dp, if (isOk) Color(0xFF34D399) else Color(0xFFF87171)),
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

                if (activeTab == 2) {
                    // ==================== TAB 2: FIREFOX VPN (EMBEDDED) ====================
                    Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                        FirefoxVpnDialog(
                            onImportNode = onImportNode,
                            onApplyPinnedIpToConfigs = onApplyPinnedIpToConfigs,
                            onDismiss = onDismiss,
                            embedded = true
                        )
                    }
                } else Column(
                    modifier = Modifier
                        .weight(1f)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    when (activeTab) {
                        // ==================== TAB 0: PSIPHON ====================
                        0 -> {
                            Settings3DCard(accent = Color(0xFFE11D48)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = if (isFa) "سایفون بومی (Psiphon Core)" else "Psiphon Native Core",
                                        color = Color(0xFFFB7185),
                                        fontSize = 12.8.sp,
                                        fontWeight = FontWeight.ExtraBold
                                    )
                                    Box(
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(7.dp))
                                            .background(if (hasPsiphonBin) Color(0xFF064E3B) else Color(0xFF3F1D1D))
                                            .border(0.8.dp, if (hasPsiphonBin) Color(0xFF34D399) else Color(0xFFF87171), RoundedCornerShape(7.dp))
                                            .padding(horizontal = 7.dp, vertical = 3.dp)
                                    ) {
                                        Text(
                                            text = if (hasPsiphonBin) "✓ Core Ready" else "○ Missing Core",
                                            color = if (hasPsiphonBin) Color(0xFF6EE7B7) else Color(0xFFFCA5A5),
                                            fontSize = 9.sp,
                                            fontWeight = FontWeight.Bold,
                                            fontFamily = FontFamily.Monospace
                                        )
                                    }
                                }
                                Text(
                                    text = if (isFa) "اتصال مستقیم سایفون با لیست سرور امضاشده داخلی یا زنجیره‌سازی ضدسانسور با Cloudflare MASQUE، بدون نیاز به اکانت."
                                    else "Direct Psiphon tunnel with bundled signed server list or anti-censorship MASQUE chaining — zero account required.",
                                    color = S3D.textMuted,
                                    fontSize = 10.2.sp
                                )

                                // Tunnel Mode Selector
                                Text(
                                    text = if (isFa) "حالت تونل" else "Tunnel Mode",
                                    color = S3D.textPrimary,
                                    fontSize = 10.5.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(
                                        Triple("psiphon-only", if (isFa) "مستقیم" else "Direct", "Psiphon"),
                                        Triple("masque-psiphon", "MASQUE➔Psi", "Chain"),
                                        Triple("psiphon-reverse", "Psi➔MASQUE", "Reverse")
                                    ).forEach { (id, lbl, sub) ->
                                        Settings3DKeycap(
                                            label = lbl,
                                            subLabel = sub,
                                            selected = psiphonMode == id,
                                            accentStart = Color(0xFFE11D48),
                                            accentEnd = Color(0xFFBE123C),
                                            modifier = Modifier.weight(1f)
                                        ) { psiphonMode = id }
                                    }
                                }

                                // Country / Exit Region Selector
                                Text(
                                    text = if (isFa) "کشور خروجی" else "Exit Country",
                                    color = S3D.textPrimary,
                                    fontSize = 10.5.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                                ) {
                                    psiphonCountries.forEach { (code, label) ->
                                        Settings3DKeycap(
                                            label = label,
                                            selected = psiphonCountry == code,
                                            accentStart = Color(0xFF06B6D4),
                                            accentEnd = Color(0xFF0284C7),
                                            modifier = Modifier.width(56.dp)
                                        ) { psiphonCountry = code }
                                    }
                                }

                                // Transport Protocol Selector
                                Text(
                                    text = if (isFa) "پروتکل انتقال سایفون" else "Psiphon Transport",
                                    color = S3D.textPrimary,
                                    fontSize = 10.5.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                                ) {
                                    listOf(
                                        "auto" to "Auto",
                                        "OSSH" to "OSSH",
                                        "FRONTED-MEEK" to "Fronted",
                                        "UNFRONTED-MEEK" to "Meek",
                                        "QUIC" to "QUIC"
                                    ).forEach { (id, lbl) ->
                                        Settings3DKeycap(
                                            label = lbl,
                                            selected = psiphonTransport == id,
                                            accentStart = Color(0xFF8B5CF6),
                                            accentEnd = Color(0xFF6D28D9),
                                            modifier = Modifier.width(74.dp)
                                        ) { psiphonTransport = id }
                                    }
                                }

                                // Bundled List & Tactics
                                KpcSculptedWell(accent = Color(0xFFE11D48)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = if (isFa) "لیست سرور داخلی (آفلاین)" else "Bundled Server List (Offline)",
                                                color = S3D.textPrimary,
                                                fontSize = 11.sp,
                                                fontWeight = FontWeight.Bold
                                            )
                                            Text(
                                                text = if (isFa) "اتصال سریع بدون نیاز به دانلود اولیه سرورها" else "Fast bootstrap without remote server fetch",
                                                color = S3D.textMuted,
                                                fontSize = 9.5.sp
                                            )
                                        }
                                        Settings3DSwitch(
                                            checked = psiphonBundled,
                                            accentStart = Color(0xFFE11D48),
                                            accentEnd = Color(0xFFBE123C),
                                            onCheckedChange = { psiphonBundled = it }
                                        )
                                    }
                                    if (psiphonMode != "psiphon-only") {
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            listOf("auto" to "Tactics: Auto", "on" to "Tactics: On", "off" to "Tactics: Off").forEach { (id, lbl) ->
                                                Settings3DKeycap(
                                                    label = lbl,
                                                    selected = psiphonTactics == id,
                                                    accentStart = Color(0xFF14B8A6),
                                                    accentEnd = Color(0xFF0F766E),
                                                    modifier = Modifier.weight(1f)
                                                ) { psiphonTactics = id }
                                            }
                                        }
                                    }
                                    OutlinedTextField(
                                        value = psiphonFrontingIps,
                                        onValueChange = { psiphonFrontingIps = it },
                                        label = {
                                            Text(
                                                if (isFa) "آی‌پی Fronting سفارشی (اختیاری)" else "Custom Fronting IPs (Optional)",
                                                fontSize = 9.5.sp
                                            )
                                        },
                                        singleLine = true,
                                        modifier = Modifier.fillMaxWidth(),
                                        colors = tfColors()
                                    )
                                }

                                // Action Buttons
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                    KpcSculptedPrimaryButton(
                                        label = if (isFa) "ذخیره در لیست" else "Save",
                                        icon = Icons.Rounded.Add,
                                        colorStart = Color(0xFF334155),
                                        colorEnd = Color(0xFF1E293B),
                                        modifier = Modifier.weight(0.9f),
                                        height = 44.dp
                                    ) {
                                        val node = buildPsiphonNode()
                                        onImportNode(node, false)
                                        statusBanner = if (isFa) "✓ کانفیگ سایفون به لیست اضافه شد" else "✓ Psiphon config added to list"
                                    }
                                    KpcSculptedPrimaryButton(
                                        label = if (isFa) "افزودن و اتصال" else "Add & Connect",
                                        icon = Icons.Rounded.Bolt,
                                        colorStart = Color(0xFFE11D48),
                                        colorEnd = Color(0xFFBE123C),
                                        modifier = Modifier.weight(1.35f),
                                        height = 44.dp
                                    ) {
                                        val node = buildPsiphonNode()
                                        onImportNode(node, true)
                                        onDismiss()
                                    }
                                }

                                KpcSculptedPrimaryButton(
                                    label = if (psiphonUnpacking) (if (isFa) "در حال بررسی..." else "Verifying...")
                                    else (if (isFa) "بررسی و آماده‌سازی لیست سرور داخلی" else "Verify & Prepare Bundled Server List"),
                                    icon = Icons.Rounded.VerifiedUser,
                                    colorStart = Color(0xFF0F766E),
                                    colorEnd = Color(0xFF115E59),
                                    isLoading = psiphonUnpacking,
                                    modifier = Modifier.fillMaxWidth(),
                                    height = 40.dp
                                ) {
                                    psiphonUnpacking = true
                                    scope.launch {
                                        val f = withContext(Dispatchers.IO) { AetherBridge.unpackBundledPsiphonServerList(context) }
                                        psiphonUnpacking = false
                                        statusBanner = if (f != null && f.isFile && f.length() > 0L) {
                                            val count = runCatching { f.readLines().count { it.isNotBlank() } }.getOrDefault(0)
                                            if (isFa) "✓ لیست سرور داخلی سایفون آماده شد ($count سرور امضاشده)"
                                            else "✓ Bundled Psiphon list verified ($count signed servers)"
                                        } else {
                                            if (isFa) "✗ فایل لیست داخلی سایفون یافت نشد"
                                            else "✗ Bundled Psiphon server list not found"
                                        }
                                    }
                                }
                            }
                        }

                        // ==================== TAB 1: CLOUDFLARE WARP & MASQUE ====================
                        1 -> {
                            Settings3DCard(accent = Color(0xFFF97316)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = if (isFa) "کلودفلر WARP و MASQUE" else "Cloudflare WARP & MASQUE",
                                        color = Color(0xFFFB923C),
                                        fontSize = 12.8.sp,
                                        fontWeight = FontWeight.ExtraBold
                                    )
                                    Box(
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(7.dp))
                                            .background(Color(0xFF431407))
                                            .border(0.8.dp, Color(0xFFF97316), RoundedCornerShape(7.dp))
                                            .padding(horizontal = 7.dp, vertical = 3.dp)
                                    ) {
                                        Text(
                                            text = if (savedWarpCount > 0) "✓ $savedWarpCount Key(s)" else "Auto-Key",
                                            color = Color(0xFFFDBA74),
                                            fontSize = 9.sp,
                                            fontWeight = FontWeight.Bold,
                                            fontFamily = FontFamily.Monospace
                                        )
                                    }
                                }
                                Text(
                                    text = if (isFa) "اتصال پرسرعت Cloudflare روی MASQUE HTTP/2، MASQUE HTTP/3 QUIC، WireGuard UDP یا WARP-in-WARP همراه با ثبت کلید رایگان و اسکنر اندپوینت."
                                    else "High-speed Cloudflare tunnel over MASQUE H2, MASQUE H3 QUIC, WireGuard UDP, or WARP-in-WARP with 1-tap key registration & endpoint scanner.",
                                    color = S3D.textMuted,
                                    fontSize = 10.2.sp
                                )

                                // Protocol Mode
                                Text(
                                    text = if (isFa) "پروتکل کلودفلر" else "Cloudflare Protocol",
                                    color = S3D.textPrimary,
                                    fontSize = 10.5.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                    listOf(
                                        Triple("masque-h2", "MASQUE H2", "TCP/TLS"),
                                        Triple("masque", "MASQUE H3", "QUIC"),
                                        Triple("wg", "WARP UDP", "WireGuard"),
                                        Triple("wiw", "WARP×2", "Double")
                                    ).forEach { (id, lbl, sub) ->
                                        Settings3DKeycap(
                                            label = lbl,
                                            subLabel = sub,
                                            selected = warpMode == id,
                                            accentStart = Color(0xFFF97316),
                                            accentEnd = Color(0xFFEA580C),
                                            modifier = Modifier.weight(1f)
                                        ) { warpMode = id }
                                    }
                                }

                                // IP Version & Obscurity
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("IPv4", "IPv6", "IPv4/IPv6").forEach { ipV ->
                                        Settings3DKeycap(
                                            label = ipV,
                                            selected = warpIpVer == ipV,
                                            accentStart = Color(0xFF06B6D4),
                                            accentEnd = Color(0xFF0284C7),
                                            modifier = Modifier.weight(1f)
                                        ) { warpIpVer = ipV }
                                    }
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                    listOf("Automatic", "GFW", "Aggressive", "Firewall").forEach { obs ->
                                        Settings3DKeycap(
                                            label = obs,
                                            selected = warpObscurity == obs,
                                            accentStart = Color(0xFF8B5CF6),
                                            accentEnd = Color(0xFF6D28D9),
                                            modifier = Modifier.weight(1f)
                                        ) { warpObscurity = obs }
                                    }
                                }

                                KpcSculptedWell(accent = Color(0xFFF97316)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(
                                            text = if (isFa) "فرگمنت TLS ClientHello (ضدفیلتر)" else "Anti-DPI TLS Fragment",
                                            color = S3D.textPrimary,
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                        Settings3DSwitch(
                                            checked = warpFragment,
                                            accentStart = Color(0xFFF97316),
                                            accentEnd = Color(0xFFEA580C),
                                            onCheckedChange = { warpFragment = it }
                                        )
                                    }
                                    OutlinedTextField(
                                        value = warpEndpoint,
                                        onValueChange = { warpEndpoint = it },
                                        label = { Text(if (isFa) "اندپوینت (auto یا IP:Port)" else "Endpoint (auto or IP:Port)", fontSize = 9.5.sp) },
                                        singleLine = true,
                                        modifier = Modifier.fillMaxWidth(),
                                        colors = tfColors()
                                    )
                                    OutlinedTextField(
                                        value = warpPrivateKey,
                                        onValueChange = { warpPrivateKey = it },
                                        label = { Text(if (isFa) "کلید خصوصی WARP (خالی = خودکار)" else "WARP Private Key (Blank = Auto)", fontSize = 9.5.sp) },
                                        singleLine = true,
                                        textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 9.5.sp),
                                        modifier = Modifier.fillMaxWidth(),
                                        colors = tfColors()
                                    )
                                }

                                // 1-Tap Register Key & Quick Scan Endpoint
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    KpcSculptedPrimaryButton(
                                        label = if (warpBusy) (if (isFa) "ثبت کلید..." else "Registering...")
                                        else (if (isFa) "ثبت کلید رایگان" else "Register Key"),
                                        icon = Icons.Rounded.VpnKey,
                                        colorStart = Color(0xFF0284C7),
                                        colorEnd = Color(0xFF1D4ED8),
                                        enabled = !warpBusy && !warpScanBusy,
                                        isLoading = warpBusy,
                                        modifier = Modifier.weight(1f),
                                        height = 42.dp
                                    ) {
                                        warpBusy = true
                                        scope.launch {
                                            val acc = withContext(Dispatchers.IO) {
                                                val idEnum = when (warpMode) {
                                                    "masque-h2", "masque" -> AetherKeyIdentity.MASQUE
                                                    "wiw" -> AetherKeyIdentity.WARP_IN_WARP
                                                    else -> AetherKeyIdentity.WIREGUARD
                                                }
                                                AetherBridge.fetchWarpCredentialsAdvanced(
                                                    AetherWarpKeyRequest(
                                                        identity = idEnum,
                                                        fragmentClientHello = warpFragment
                                                    )
                                                )
                                            }
                                            if (acc.privateKey.isNotBlank()) {
                                                warpPrivateKey = acc.privateKey
                                                if (acc.tunnelAddresses.isNotBlank()) warpLocalAddr = acc.tunnelAddresses
                                                if (acc.reservedBytes.isNotBlank()) warpReserved = acc.reservedBytes
                                                AetherBridge.saveRegisteredWarpKey(context, "WARP-$warpMode", acc)
                                                savedWarpCount = AetherBridge.getSavedRegisteredWarpKeys(context).size
                                            }
                                            warpBusy = false
                                            statusBanner = if (acc.isOnlineRegistered) {
                                                if (isFa) "✓ کلید رایگان WARP ثبت شد (${acc.tunnelAddresses})"
                                                else "✓ Free WARP key registered (${acc.tunnelAddresses})"
                                            } else {
                                                if (isFa) "✓ کلید آماده شد (${acc.statusMessage.ifBlank { "Auto-Fallback" }})"
                                                else "✓ Key ready (${acc.statusMessage.ifBlank { "Auto-Fallback" }})"
                                            }
                                        }
                                    }

                                    KpcSculptedPrimaryButton(
                                        label = if (warpScanBusy) (if (isFa) "در حال اسکن..." else "Scanning...")
                                        else (if (isFa) "اسکن اندپوینت" else "Quick Scan"),
                                        icon = Icons.Rounded.Radar,
                                        colorStart = Color(0xFF0D9488),
                                        colorEnd = Color(0xFF0F766E),
                                        enabled = !warpScanBusy && !warpBusy,
                                        isLoading = warpScanBusy,
                                        modifier = Modifier.weight(1f),
                                        height = 42.dp
                                    ) {
                                        warpScanBusy = true
                                        scope.launch {
                                            val res = withContext(Dispatchers.IO) {
                                                val isH2OrMasque = (warpMode == "masque-h2" || warpMode == "masque")
                                                val isH3 = (warpMode == "masque")
                                                AetherBridge.scanCloudflareEndpoints(
                                                    context = context,
                                                    options = AetherScanOptions(
                                                        scanMode = "Fast",
                                                        obscurity = warpObscurity,
                                                        ipVersion = warpIpVer
                                                    ),
                                                    isH2OrMasque = isH2OrMasque,
                                                    maxCandidates = 40,
                                                    isMasqueH3 = isH3
                                                )
                                            }
                                            warpScanBusy = false
                                            warpScanHits = res.topEndpoints.take(8)
                                            if (res.ip.isNotBlank() && res.port > 0) {
                                                val best = if (res.ip.contains(":")) "[${res.ip}]:${res.port}" else "${res.ip}:${res.port}"
                                                warpEndpoint = best
                                                statusBanner = if (isFa) "✓ بهترین اندپوینت: $best (${res.rttMs}ms)"
                                                else "✓ Best endpoint: $best (${res.rttMs}ms)"
                                            } else {
                                                statusBanner = "✗ ${res.message}"
                                            }
                                        }
                                    }
                                }

                                // Save / Add & Connect
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                    KpcSculptedPrimaryButton(
                                        label = if (isFa) "ذخیره در لیست" else "Save",
                                        icon = Icons.Rounded.Add,
                                        colorStart = Color(0xFF334155),
                                        colorEnd = Color(0xFF1E293B),
                                        modifier = Modifier.weight(0.9f),
                                        height = 44.dp
                                    ) {
                                        onImportNode(buildWarpNode(), false)
                                        statusBanner = if (isFa) "✓ کانفیگ Cloudflare WARP اضافه شد" else "✓ Cloudflare WARP config added"
                                    }
                                    KpcSculptedPrimaryButton(
                                        label = if (isFa) "افزودن و اتصال" else "Add & Connect",
                                        icon = Icons.Rounded.Bolt,
                                        colorStart = Color(0xFFF97316),
                                        colorEnd = Color(0xFFEA580C),
                                        modifier = Modifier.weight(1.35f),
                                        height = 44.dp
                                    ) {
                                        onImportNode(buildWarpNode(), true)
                                        onDismiss()
                                    }
                                }
                            }

                            if (warpScanHits.isNotEmpty()) {
                                Settings3DCard(accent = Color(0xFF14B8A6)) {
                                    Text(
                                        text = if (isFa) "اندپوینت‌های یافت‌شده (${warpScanHits.size})" else "Scanned Endpoints (${warpScanHits.size})",
                                        color = Color(0xFF5EEAD4),
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.ExtraBold
                                    )
                                    warpScanHits.forEach { (ep, rtt) ->
                                        KpcSculptedWell(accent = Color(0xFF14B8A6), padding = PaddingValues(10.dp)) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Column(modifier = Modifier.weight(1f)) {
                                                    Text(ep, color = S3D.textPrimary, fontSize = 11.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                                                    Text("${rtt}ms • $warpMode", color = Color(0xFF34D399), fontSize = 9.3.sp, fontFamily = FontFamily.Monospace)
                                                }
                                                KpcSculptedPrimaryButton(
                                                    label = if (isFa) "اتصال" else "Connect",
                                                    colorStart = Color(0xFF0D9488),
                                                    colorEnd = Color(0xFF0F766E),
                                                    modifier = Modifier.width(88.dp),
                                                    height = 34.dp
                                                ) {
                                                    onImportNode(buildWarpNode(ep), true)
                                                    onDismiss()
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // ==================== TAB 3: RISEUP VPN (LEAP OPENVPN) ====================
                        3 -> {
                            Settings3DCard(accent = Color(0xFF10B981)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = if (isFa) "Riseup VPN (رایگان روی OpenVPN)" else "Riseup VPN (Free LEAP)",
                                        color = Color(0xFF34D399),
                                        fontSize = 12.5.sp,
                                        fontWeight = FontWeight.ExtraBold
                                    )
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
                                    text = if (isFa) "دریافت خودکار گواهی و سرورها با Anti-DPI Fragment و ذخیره دائمی لیست سرورها."
                                    else "Anti-DPI fragmented TLS cert & gateway fetch + persistent cached server list.",
                                    color = S3D.textMuted,
                                    fontSize = 10.sp
                                )
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Settings3DKeycap(
                                        label = "TCP",
                                        subLabel = "443 / 80 / 1194",
                                        selected = riseupTcp,
                                        accentStart = Color(0xFF10B981),
                                        accentEnd = Color(0xFF059669),
                                        modifier = Modifier.weight(1f)
                                    ) { riseupTcp = true }
                                    Settings3DKeycap(
                                        label = "UDP",
                                        subLabel = "1194 / 53",
                                        selected = !riseupTcp,
                                        accentStart = Color(0xFF06B6D4),
                                        accentEnd = Color(0xFF0284C7),
                                        modifier = Modifier.weight(1f)
                                    ) { riseupTcp = false }
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    KpcSculptedPrimaryButton(
                                        label = if (riseupBusy) (if (isFa) "در حال دریافت..." else "Fetching...")
                                        else if (riseupBundle != null) (if (isFa) "به‌روزرسانی لیست و گواهی" else "Refresh List & Cert")
                                        else (if (isFa) "دریافت سرورها و گواهی" else "Fetch Gateways & Cert"),
                                        icon = Icons.Rounded.CloudDownload,
                                        colorStart = Color(0xFF10B981),
                                        colorEnd = Color(0xFF059669),
                                        enabled = !riseupBusy,
                                        isLoading = riseupBusy,
                                        modifier = Modifier.weight(1.6f),
                                        height = 42.dp
                                    ) {
                                        riseupBusy = true
                                        scope.launch {
                                            val (bundle, msg) = withContext(Dispatchers.IO) { RiseupVpnEngine.fetchRiseupBundle(context) }
                                            if (bundle != null) riseupBundle = bundle
                                            riseupBusy = false
                                            statusBanner = msg
                                        }
                                    }
                                    if (riseupBundle != null) {
                                        KpcSculptedPrimaryButton(
                                            label = if (isFa) "پاک" else "Clear",
                                            colorStart = Color(0xFF991B1B),
                                            colorEnd = Color(0xFF7F1D1D),
                                            modifier = Modifier.weight(0.55f),
                                            height = 42.dp
                                        ) {
                                            RiseupVpnEngine.clearCache(context)
                                            riseupBundle = null
                                            statusBanner = if (isFa) "✓ کش Riseup پاک شد" else "✓ Riseup cache cleared"
                                        }
                                    }
                                }
                            }

                            riseupBundle?.let { bundle ->
                                bundle.gateways.forEach { gw ->
                                    Settings3DCard(accent = Color(0xFF10B981)) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text("${gw.countryCode} • ${gw.location}", color = S3D.textPrimary, fontSize = 11.8.sp, fontWeight = FontWeight.Bold)
                                                Text("${gw.ip} • TCP:${gw.tcpPorts.joinToString(",")} UDP:${gw.udpPorts.joinToString(",")}", color = S3D.textMuted, fontSize = 9.3.sp, fontFamily = FontFamily.Monospace)
                                            }
                                            KpcSculptedPrimaryButton(
                                                label = if (isFa) "اتصال" else "Connect",
                                                colorStart = Color(0xFF10B981),
                                                colorEnd = Color(0xFF059669),
                                                modifier = Modifier.width(88.dp),
                                                height = 36.dp
                                            ) {
                                                val uri = RiseupVpnEngine.buildOpenVpnUri(bundle, gw, preferTcp = riseupTcp)
                                                val p = if (riseupTcp) {
                                                    gw.tcpPorts.firstOrNull { it == 443 }
                                                        ?: gw.tcpPorts.firstOrNull { it == 80 }
                                                        ?: gw.tcpPorts.firstOrNull { it == 1194 }
                                                        ?: gw.tcpPorts.firstOrNull()
                                                        ?: 1194
                                                } else {
                                                    gw.udpPorts.firstOrNull { it == 1194 }
                                                        ?: gw.udpPorts.firstOrNull { it == 53 }
                                                        ?: gw.udpPorts.firstOrNull()
                                                        ?: 1194
                                                }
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
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // ==================== TAB 4: SSH DYNAMIC SOCKS5 TUNNEL ====================
                        4 -> {
                            Settings3DCard(accent = Color(0xFF06B6D4)) {
                                Text(
                                    text = if (isFa) "ساخت تونل مستقیم SSH (Dynamic SOCKS5)" else "SSH Dynamic SOCKS5 Tunnel",
                                    color = Color(0xFF38BDF8),
                                    fontSize = 12.5.sp,
                                    fontWeight = FontWeight.ExtraBold
                                )
                                OutlinedTextField(
                                    value = sshRemark,
                                    onValueChange = { sshRemark = it },
                                    label = { Text(if (isFa) "نام سرور (اختیاری)" else "Remark (Optional)", fontSize = 9.8.sp) },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                    colors = tfColors()
                                )
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                    OutlinedTextField(
                                        value = sshHost,
                                        onValueChange = { sshHost = it },
                                        label = { Text("SSH Host / IP", fontSize = 9.8.sp) },
                                        singleLine = true,
                                        modifier = Modifier.weight(1f),
                                        colors = tfColors()
                                    )
                                    OutlinedTextField(
                                        value = sshPort,
                                        onValueChange = { sshPort = it.filter { c -> c.isDigit() }.take(5) },
                                        label = { Text("Port", fontSize = 9.8.sp) },
                                        singleLine = true,
                                        modifier = Modifier.width(84.dp),
                                        colors = tfColors()
                                    )
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                    OutlinedTextField(
                                        value = sshUser,
                                        onValueChange = { sshUser = it },
                                        label = { Text("Username", fontSize = 9.8.sp) },
                                        singleLine = true,
                                        modifier = Modifier.weight(1f),
                                        colors = tfColors()
                                    )
                                    OutlinedTextField(
                                        value = sshPass,
                                        onValueChange = { sshPass = it },
                                        label = { Text("Password / Passphrase", fontSize = 9.8.sp) },
                                        singleLine = true,
                                        modifier = Modifier.weight(1f),
                                        colors = tfColors()
                                    )
                                }
                                OutlinedTextField(
                                    value = sshKeyPem,
                                    onValueChange = { sshKeyPem = it },
                                    label = { Text("Private Key PEM (Optional)", fontSize = 9.5.sp) },
                                    minLines = 2,
                                    maxLines = 4,
                                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 9.sp),
                                    modifier = Modifier.fillMaxWidth(),
                                    colors = tfColors()
                                )
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    KpcSculptedPrimaryButton(
                                        label = if (sshTesting) "..." else (if (isFa) "تست پینگ" else "Ping"),
                                        icon = Icons.Rounded.NetworkCheck,
                                        colorStart = Color(0xFF0284C7),
                                        colorEnd = Color(0xFF0369A1),
                                        enabled = !sshTesting && sshHost.isNotBlank(),
                                        isLoading = sshTesting,
                                        modifier = Modifier.weight(0.9f),
                                        height = 44.dp
                                    ) {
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
                                    }
                                    KpcSculptedPrimaryButton(
                                        label = if (isFa) "ذخیره و اتصال SSH" else "Save & Connect SSH",
                                        icon = Icons.Rounded.Bolt,
                                        colorStart = Color(0xFF0D9488),
                                        colorEnd = Color(0xFF0F766E),
                                        enabled = sshHost.isNotBlank(),
                                        modifier = Modifier.weight(1.3f),
                                        height = 44.dp
                                    ) {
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
