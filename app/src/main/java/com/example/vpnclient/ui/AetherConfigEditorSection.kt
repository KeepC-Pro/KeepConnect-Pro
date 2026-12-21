package com.example.vpnclient.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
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

@Stable
class AetherFormState(init: ParsedConfig, context: Context) {
    private val savedOpts = AetherBridge.getSavedScanOptions(context)

    var name by mutableStateOf(init.name)
    var server by mutableStateOf(init.server.trim().removeSurrounding("[", "]").let { if (it.equals("auto", true)) "" else it })
    var port by mutableStateOf(if (init.port in 1..65535 && !init.server.equals("auto", true)) init.port.toString() else "")
    var innerEndpoint by mutableStateOf(init.aetherInnerEndpoint)
    var coreMode by mutableStateOf(
        init.mode.trim().lowercase().takeIf { it in listOf("masque-h2", "masque", "wg", "wiw", "mim", "gool") } ?: "masque-h2"
    )
    var ipVersion by mutableStateOf(
        init.aetherIpVersion.takeIf { it in AetherBridge.IP_VERSIONS }
            ?: init.host.takeIf { it in AetherBridge.IP_VERSIONS }
            ?: if (init.server.contains(":")) "IPv6" else savedOpts.ipVersion
    )
    var scanMode by mutableStateOf(
        init.aetherScanMode.takeIf { it in AetherBridge.SCAN_MODES }
            ?: init.path.takeIf { it in AetherBridge.SCAN_MODES }
            ?: savedOpts.scanMode
    )
    var obscurity by mutableStateOf(
        init.aetherObscurity.let { if (it.equals("GosHit", true)) "GFW" else it }
            .takeIf { it in AetherBridge.OBSCURITY_MODES }
            ?: init.shortId.takeIf { it in AetherBridge.OBSCURITY_MODES }
            ?: savedOpts.obscurity
    )
    var exitLoc by mutableStateOf(init.aetherExitLoc)
    var tunnelDns by mutableStateOf(init.aetherDns)
    var opener by mutableStateOf(init.aetherOpener.ifBlank { "auto" })
    var handshakeVia by mutableStateOf(init.aetherHandshakeVia)
    var nat64 by mutableStateOf(init.aetherNat64)
    var teamOrg by mutableStateOf(init.aetherTeamOrg)
    var teamToken by mutableStateOf(init.aetherTeamToken)
    var teamId by mutableStateOf(init.aetherTeamId)
    var teamSecret by mutableStateOf(init.aetherTeamSecret)

    // Keys, TLS, Fragment & ECH
    var privateKey by mutableStateOf(init.uuid)
    var innerKey by mutableStateOf(init.aetherInnerKey.ifBlank { init.hy2ObfsPassword })
    var publicKey by mutableStateOf(init.publicKey.ifBlank { "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" })
    var tunnelAddress by mutableStateOf(init.wgLocalAddress.ifBlank { "172.16.0.2/32" })
    var reserved by mutableStateOf(init.wgReserved)
    var mtu by mutableStateOf(init.wgMtu.coerceIn(1280, 1420).toString())
    var sni by mutableStateOf(init.sni.ifBlank { "www.cloudflare.com" })
    var alpn by mutableStateOf(init.alpn.ifBlank { if (init.mode == "wg" || init.mode == "wiw") "" else if (init.mode == "masque") "h3" else "h2" })
    var fingerprint by mutableStateOf(
        init.fingerPrint.trim().lowercase().takeIf { it in AetherBridge.FINGERPRINT_PRESETS } ?: "chrome"
    )
    var fragmentEnabled by mutableStateOf(init.aetherFragment)
    var fragmentSize by mutableStateOf(init.aetherFragmentSize)
    var fragmentDelay by mutableStateOf(init.aetherFragmentDelay)
    var echEnabled by mutableStateOf(init.aetherEch)
    var echDns by mutableStateOf(init.aetherEchDns)
    var echDomain by mutableStateOf(init.aetherEchDomain)

    // Overlay: Psiphon / Tor (including PattNG nested modes!)
    var overlayMode by mutableStateOf(
        when {
            init.protocol.equals("psiphon-only", true) || init.aetherPsiphonMode.equals("psiphon-only", true) -> "psiphon-only"
            init.protocol.equals("tor-only", true) || init.aetherTorMode == "tor-only" -> "tor-only"
            init.aetherPsiphonMode.equals("psiphon-reverse", true) && init.aetherTorMode == "tor" -> "psi-masque-tor"
            init.aetherTorMode == "tor-reverse" && init.aetherPsiphonMode in listOf("masque-psiphon", "warp-psiphon") -> "tor-masque-psi"
            init.aetherPsiphonMode.equals("psiphon-reverse", true) -> "psiphon-reverse"
            init.protocol in listOf("warp-psiphon", "psiphon", "cfon", "oblivion") || init.aetherPsiphonMode in listOf("masque-psiphon", "warp-psiphon") -> "psiphon-chain"
            init.aetherTorMode == "tor-reverse" -> "tor-reverse"
            init.aetherTorMode == "tor" -> "tor"
            else -> "off"
        }
    )
    var psiphonCountry by mutableStateOf(init.spiderX.trim().uppercase().take(2).ifBlank { "DE" })
    var psiphonTransport by mutableStateOf(init.aetherPsiphonTransport.ifBlank { "auto" })
    var psiphonTactics by mutableStateOf(init.aetherPsiphonTactics.ifBlank { "auto" })
    var psiphonBundled by mutableStateOf(init.aetherPsiphonBundled)
    var psiphonFrontingIps by mutableStateOf(init.aetherPsiphonFrontingIps)
    var psiphonCdnSni by mutableStateOf(init.aetherPsiphonCdnSni)
    var psiphonCdnLists by mutableStateOf(
        init.aetherPsiphonCdnLists.split(",").map { it.trim().lowercase() }.filter { it.isNotEmpty() }.toSet()
    )
    var torBridgeMode by mutableStateOf(init.aetherTorBridgeMode.ifBlank { "auto" })
    var torRelays by mutableStateOf(init.aetherTorRelays.ifBlank { "auto" })
    var torRelayPorts by mutableStateOf(init.aetherTorRelayPorts.ifBlank { "web" })
    var torCountry by mutableStateOf(init.aetherTorCountry)
    var torDirectSecs by mutableStateOf(init.aetherTorDirectSecs)
    var torBridgeLines by mutableStateOf(init.aetherTorBridges)

    // Advanced (Xray Exit-Node + Custom CLI)
    var dialMode by mutableStateOf(init.dialMode)
    var tcpUserTimeout by mutableStateOf(if (init.tcpUserTimeout > 0) init.tcpUserTimeout.toString() else "")
    var finalMaskJson by mutableStateOf(init.finalMaskJson)
    var chainUri by mutableStateOf(init.chainProxyUri)
    var customCommand by mutableStateOf(init.aetherCommand)

    fun toParsedConfig(base: ParsedConfig): ParsedConfig {
        val cleanSrv = server.trim().removeSurrounding("[", "]")
        val finalSrv = cleanSrv.ifBlank { "auto" }
        val finalPort = if (finalSrv == "auto") 0 else (port.trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: if (coreMode == "wg" || coreMode == "wiw") 2408 else 443)
        val effIpVer = if (finalSrv.contains(":") && ipVersion == "IPv4") "IPv6" else ipVersion
        val psiModeStr = when (overlayMode) {
            "psiphon-only" -> "psiphon-only"
            "psiphon-reverse", "psi-masque-tor" -> "psiphon-reverse"
            "psiphon-chain", "tor-masque-psi" -> if (coreMode == "wg" && overlayMode == "psiphon-chain") "warp-psiphon" else "masque-psiphon"
            else -> "off"
        }
        val torModeStr = when (overlayMode) {
            "tor", "psi-masque-tor" -> "tor"
            "tor-reverse", "tor-masque-psi" -> "tor-reverse"
            "tor-only" -> "tor-only"
            else -> "off"
        }
        val autoLabel = when {
            overlayMode == "psiphon-only" -> "Aether • Psiphon-Only"
            overlayMode == "psi-masque-tor" -> "Aether • Psiphon ➔ MASQUE ➔ Tor"
            overlayMode == "tor-masque-psi" -> "Aether • Tor ➔ MASQUE ➔ Psiphon"
            overlayMode == "psiphon-reverse" -> "Aether • Psiphon ➔ MASQUE"
            overlayMode == "psiphon-chain" -> "Aether • Psiphon ($psiphonCountry)"
            overlayMode == "tor-only" -> "Aether • Tor-Only"
            overlayMode == "tor-reverse" -> "Aether • Tor ➔ MASQUE"
            overlayMode == "tor" -> "Aether • MASQUE ➔ Tor"
            finalSrv == "auto" -> "Aether • ${coreMode.uppercase()} ($effIpVer)"
            else -> "Aether • $finalSrv"
        }
        return base.copy(
            protocol = "aether",
            name = name.trim().ifBlank { autoLabel },
            server = finalSrv,
            port = finalPort,
            uuid = privateKey.trim(),
            publicKey = publicKey.trim().ifBlank { "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" },
            wgLocalAddress = tunnelAddress.trim().ifBlank { "172.16.0.2/32" },
            wgReserved = reserved.trim(),
            wgMtu = mtu.trim().toIntOrNull()?.coerceIn(1280, 1420) ?: 1280,
            networkType = if (coreMode == "wg" || coreMode == "wiw") "udp" else "xhttp",
            security = if (coreMode == "wg" || coreMode == "wiw") "none" else "tls",
            mode = coreMode,
            sni = sni.trim().ifBlank { "www.cloudflare.com" },
            alpn = alpn.trim(),
            fingerPrint = fingerprint.trim().ifBlank { "chrome" },
            spiderX = psiphonCountry.trim().uppercase().take(2),
            host = effIpVer,
            path = scanMode,
            shortId = obscurity,
            hy2ObfsPassword = innerKey.trim(),
            aetherIpVersion = effIpVer,
            aetherScanMode = scanMode,
            aetherObscurity = obscurity,
            aetherInnerKey = innerKey.trim(),
            aetherInnerEndpoint = innerEndpoint.trim(),
            aetherFragment = fragmentEnabled,
            aetherFragmentSize = fragmentSize.trim(),
            aetherFragmentDelay = fragmentDelay.trim(),
            aetherEch = echEnabled,
            aetherEchDns = echDns.trim(),
            aetherEchDomain = echDomain.trim(),
            aetherExitLoc = exitLoc.trim().uppercase(),
            aetherDns = tunnelDns.trim(),
            aetherOpener = opener.trim().lowercase().ifBlank { "auto" },
            aetherHandshakeVia = handshakeVia.trim().uppercase(),
            aetherNat64 = nat64.trim(),
            aetherTeamOrg = teamOrg.trim(),
            aetherTeamToken = teamToken.trim(),
            aetherTeamId = teamId.trim(),
            aetherTeamSecret = teamSecret.trim(),
            aetherCommand = customCommand.trim(),
            aetherPsiphonMode = psiModeStr,
            aetherPsiphonTransport = psiphonTransport,
            aetherPsiphonTactics = psiphonTactics.trim().lowercase().ifBlank { "auto" },
            aetherPsiphonBundled = psiphonBundled,
            aetherPsiphonFrontingIps = psiphonFrontingIps.trim(),
            aetherPsiphonCdnLists = psiphonCdnLists.joinToString(","),
            aetherPsiphonCdnSni = psiphonCdnSni.trim(),
            aetherTorMode = torModeStr,
            aetherTorBridgeMode = torBridgeMode,
            aetherTorRelays = torRelays,
            aetherTorRelayPorts = torRelayPorts,
            aetherTorCountry = torCountry.trim().lowercase(),
            aetherTorDirectSecs = torDirectSecs,
            aetherTorBridges = torBridgeLines.trim(),
            dialMode = dialMode.trim(),
            tcpUserTimeout = tcpUserTimeout.trim().toIntOrNull()?.coerceAtLeast(0) ?: 0,
            finalMaskJson = finalMaskJson.trim(),
            chainProxyUri = chainUri.trim()
        )
    }
}

@Composable
fun AetherConfigEditorSection(
    form: AetherFormState,
    baseParsed: ParsedConfig,
    onStatus: (String) -> Unit,
    onNotify: (String) -> Unit
) {
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()
    val isFa = AppTheme.isFa
    val accent = Color(0xFF2DD4BF)

    // 0 = Core & Endpoint, 1 = Keys & TLS, 2 = Psiphon & Tor, 3 = Advanced
    var activeTab by remember { mutableIntStateOf(0) }
    var isScanning by remember { mutableStateOf(false) }
    var isDeepScanning by remember { mutableStateOf(false) }
    var isTestingTunnelPing by remember { mutableStateOf(false) }
    var deepScanLog by remember { mutableStateOf("") }
    var scanTested by remember { mutableIntStateOf(0) }
    var scanTotal by remember { mutableIntStateOf(0) }
    var scanFound by remember { mutableIntStateOf(0) }
    var foundEndpoints by remember { mutableStateOf<List<Pair<String, Long>>>(emptyList()) }

    var selectedKeyId by remember { mutableStateOf(AetherKeyIdentity.ALL) }
    var apiAddrInput by remember { mutableStateOf("Default") }
    var apiSniInput by remember { mutableStateOf("Default") }
    var apiHostInput by remember { mutableStateOf("Default") }
    var fragApiHello by remember { mutableStateOf(true) }
    var requireEchApi by remember { mutableStateOf(false) }
    var useActiveProxyReg by remember { mutableStateOf(true) }
    var isFetchingKey by remember { mutableStateOf(false) }
    var regLiveLog by remember { mutableStateOf("") }
    var identityStatuses by remember { mutableStateOf(AetherBridge.readAetherIdentityStatuses(context)) }
    var isScanningCdn by remember { mutableStateOf(false) }
    var isFetchingTorMoat by remember { mutableStateOf(false) }

    val hasPsiphonBin = remember { AetherBridge.hasBundledPsiphonBinary(context) }
    val hasTorPtBin = remember { AetherBridge.hasBundledTorPtBinary(context) }

    DisposableEffect(Unit) {
        onDispose { AetherBridge.cancelEndpointScan() }
    }

    @Composable
    fun tfColors() = OutlinedTextFieldDefaults.colors(
        focusedTextColor = AppTheme.GrayLight,
        unfocusedTextColor = AppTheme.GrayLight,
        focusedBorderColor = accent,
        unfocusedBorderColor = AppTheme.ConfigCardBorder
    )

    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        // === MODERN 4-TAB NAVIGATION BAR ===
        Surface(
            color = AppTheme.ConfigCardBg,
            shape = RoundedCornerShape(11.dp),
            border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder),
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(modifier = Modifier.fillMaxWidth().padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                listOf(
                    Triple(0, Icons.Rounded.Hub, if (isFa) "\u0647\u0633\u062a\u0647" else "Core"),
                    Triple(1, Icons.Rounded.VpnKey, if (isFa) "\u06a9\u0644\u06cc\u062f/TLS" else "Keys/TLS"),
                    Triple(2, Icons.Rounded.Layers, if (isFa) "\u0633\u0627\u06cc\u0641\u0648\u0646/\u062a\u0648\u0631" else "Overlay"),
                    Triple(3, Icons.Rounded.Tune, if (isFa) "\u067e\u06cc\u0634\u0631\u0641\u062a\u0647" else "More")
                ).forEach { (id, ic, lbl) ->
                    val sel = activeTab == id
                    Surface(
                        color = if (sel) Color(0xFF024F4D) else Color.Transparent,
                        shape = RoundedCornerShape(8.dp),
                        border = if (sel) BorderStroke(0.8.dp, accent.copy(alpha = 0.65f)) else null,
                        modifier = Modifier.weight(1f).height(34.dp).clickable { activeTab = id }
                    ) {
                        Row(modifier = Modifier.fillMaxSize().padding(horizontal = 3.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.Center) {
                            Icon(ic, contentDescription = null, tint = if (sel) Color(0xFF5EEAD4) else AppTheme.GrayMuted, modifier = Modifier.size(13.5.dp))
                            Spacer(modifier = Modifier.width(3.dp))
                            Text(lbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.5.sp, fontWeight = if (sel) FontWeight.ExtraBold else FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }
        }

        when (activeTab) {
            // ==================== TAB 0: CORE, IPv4/IPv6 & DUAL SCANNER ====================
            0 -> {
                OutlinedTextField(
                    value = form.name,
                    onValueChange = { form.name = it },
                    label = { Text(if (isFa) "\u0646\u0627\u0645 \u06a9\u0627\u0646\u0641\u06cc\u06af (Remarks)" else "Config Name / Remarks", fontSize = 10.sp) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    colors = tfColors()
                )

                // 2x3 Modern Core Protocol Selector Cards
                Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                        Text(if (isFa) "\u067e\u0631\u0648\u062a\u06a9\u0644 \u0647\u0633\u062a\u0647 Aether" else "Aether Core Protocol", color = accent, fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
                        listOf(
                            Triple("masque-h2", "MASQUE H2", "HTTP/2 • TCP"),
                            Triple("masque", "MASQUE H3", "QUIC • UDP"),
                            Triple("wg", "WARP UDP", "WireGuard"),
                            Triple("wiw", "WARP-in-WARP", "2-Hop UDP"),
                            Triple("mim", "MASQUE-in-M", "2-Hop H2"),
                            Triple("gool", "WG / MASQUE", "Gool 2-Hop")
                        ).chunked(2).forEach { pair ->
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                pair.forEach { (mKey, title, sub) ->
                                    val sel = form.coreMode == mKey
                                    Surface(
                                        color = if (sel) Color(0xFF05383A) else AppTheme.ActionBtnBg,
                                        shape = RoundedCornerShape(9.dp),
                                        border = BorderStroke(if (sel) 1.1.dp else 0.75.dp, if (sel) accent else AppTheme.ActionBtnBorder),
                                        modifier = Modifier.weight(1f).clickable {
                                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                            form.coreMode = mKey
                                            form.alpn = when (mKey) {
                                                "wg", "wiw" -> ""
                                                "masque" -> "h3"
                                                else -> "h2"
                                            }
                                            val isMasqueMode = mKey !in listOf("wg", "wiw")
                                            if (isMasqueMode && form.server.isNotBlank() && !AetherBridge.isDedicatedMasqueGatewayIp(form.server)) {
                                                form.server = ""
                                                form.port = ""
                                            } else if (mKey != "wg" && mKey != "wiw" && mKey != "masque" && form.port == "2408") {
                                                form.port = "443"
                                            }
                                            onNotify("Aether: $title")
                                        }
                                    ) {
                                        Column(modifier = Modifier.padding(horizontal = 9.dp, vertical = 7.dp)) {
                                            Text(title, color = if (sel) Color.White else AppTheme.GrayLight, fontSize = 10.5.sp, fontWeight = FontWeight.ExtraBold, maxLines = 1)
                                            Text(sub, color = if (sel) accent else AppTheme.GrayMuted, fontSize = 8.8.sp, fontFamily = FontFamily.Monospace, maxLines = 1)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // IPv4 / IPv6 Endpoint & 2-Hop Card
                Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(if (isFa) "\u0646\u0633\u062e\u0647 \u0622\u06cc\u200c\u067e\u06cc \u0648 Endpoint" else "IP Version & Endpoint", color = accent, fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
                            Surface(
                                color = if (form.server.isBlank()) Color(0xFF05383A) else AppTheme.ActionBtnBg,
                                shape = RoundedCornerShape(6.dp),
                                border = BorderStroke(0.8.dp, if (form.server.isBlank()) Color(0xFF4ADE80) else AppTheme.ActionBtnBorder),
                                modifier = Modifier.clickable {
                                    form.server = ""; form.port = ""; form.innerEndpoint = ""
                                    onNotify(if (isFa) "\u062d\u0627\u0644\u062a \u0627\u0633\u06a9\u0646 \u062e\u0648\u062f\u06a9\u0627\u0631 (Auto)" else "Auto-Endpoint Mode")
                                }
                            ) {
                                Text(if (isFa) "Auto (\u0628\u062f\u0648\u0646 IP)" else "Auto Endpoint", color = if (form.server.isBlank()) Color(0xFF4ADE80) else AppTheme.GrayMuted, fontSize = 9.2.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp))
                            }
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            AetherBridge.IP_VERSIONS.forEach { iv ->
                                val sel = form.ipVersion == iv
                                Surface(
                                    color = if (sel) Color(0xFF024F4D) else AppTheme.ActionBtnBg,
                                    shape = RoundedCornerShape(8.dp),
                                    border = BorderStroke(0.9.dp, if (sel) accent else AppTheme.ActionBtnBorder),
                                    modifier = Modifier.weight(1f).clickable {
                                        form.ipVersion = iv
                                        AetherBridge.saveScanOptions(context, AetherScanOptions(form.scanMode, form.obscurity, form.ipVersion))
                                        onNotify("IP Version: $iv")
                                    }
                                ) {
                                    Text(iv, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 10.5.sp, fontWeight = FontWeight.ExtraBold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 7.dp))
                                }
                            }
                        }
                        val isTwoHop = form.coreMode in listOf("wiw", "mim", "gool")
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                            OutlinedTextField(
                                value = form.server,
                                onValueChange = { raw ->
                                    val clean = raw.trim().removeSurrounding("[", "]")
                                    form.server = clean
                                    if (clean.contains(":") && form.ipVersion == "IPv4") {
                                        form.ipVersion = "IPv6"
                                    }
                                },
                                label = {
                                    Text(
                                        if (isTwoHop) (if (isFa) "Outer IP (هاپ اول • خالی=خودکار)" else "Outer IP (Hop 1, blank=Auto)")
                                        else (if (isFa) "IPv4 \u06cc\u0627 IPv6 (\u062e\u0627\u0644\u06cc = \u062e\u0648\u062f\u06a9\u0627\u0631)" else "IPv4 or IPv6 (blank = Auto)"),
                                        fontSize = 9.5.sp
                                    )
                                },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                                colors = tfColors()
                            )
                            OutlinedTextField(
                                value = form.port,
                                onValueChange = { form.port = it.filter { c -> c.isDigit() }.take(5) },
                                label = { Text("Port", fontSize = 9.5.sp) },
                                singleLine = true,
                                modifier = Modifier.width(84.dp),
                                colors = tfColors()
                            )
                        }
                        if (isTwoHop) {
                            OutlinedTextField(
                                value = form.innerEndpoint,
                                onValueChange = { form.innerEndpoint = it },
                                label = { Text(if (isFa) "Inner Endpoint (هاپ دوم • مثال 162.159.193.5:2408)" else "Inner Endpoint (Hop 2, e.g. 162.159.193.5:2408)", fontSize = 9.5.sp) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                                colors = tfColors()
                            )
                        }
                        if (form.coreMode == "masque") {
                            Text(if (isFa) "بازکننده پکت HTTP/3 (--opener)" else "HTTP/3 QUIC Opener (--opener)", color = AppTheme.GrayMuted, fontSize = 9.2.sp, fontWeight = FontWeight.Bold)
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                AetherBridge.OPENER_MODES.forEach { op ->
                                    KpcModernSelectChip(
                                        label = op.uppercase(),
                                        selected = form.opener.equals(op, true),
                                        pillShape = false,
                                        modifier = Modifier.weight(1f),
                                        onClick = { form.opener = op }
                                    )
                                }
                            }
                            Text(if (isFa) "هندشیک HTTP/3 از طریق سایفون (--handshake-via)" else "HTTP/3 Handshake via Psiphon (--handshake-via)", color = AppTheme.GrayMuted, fontSize = 9.2.sp, fontWeight = FontWeight.Bold)
                            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                listOf("" to "Off", "DE" to "DE", "NL" to "NL", "US" to "US", "GB" to "GB", "FR" to "FR", "CA" to "CA").forEach { (cc, lbl) ->
                                    KpcModernSelectChip(
                                        label = lbl,
                                        selected = form.handshakeVia.equals(cc, true),
                                        onClick = { form.handshakeVia = cc }
                                    )
                                }
                            }
                        }
                        if (form.coreMode == "gool") {
                            Text(if (isFa) "مسیریابی NAT64 برای WG/MASQUE (--nat64)" else "NAT64 Prefix for WG/MASQUE (--nat64)", color = AppTheme.GrayMuted, fontSize = 9.2.sp, fontWeight = FontWeight.Bold)
                            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                listOf("" to "Auto", "off" to "Off", "NL" to "NL", "GB" to "GB", "FI" to "FI", "US" to "US").forEach { (nv, nlbl) ->
                                    KpcModernSelectChip(
                                        label = nlbl,
                                        selected = form.nat64.equals(nv, true),
                                        onClick = { form.nat64 = nv }
                                    )
                                }
                            }
                            OutlinedTextField(
                                value = form.nat64,
                                onValueChange = { form.nat64 = it },
                                label = { Text("NAT64 (blank=Auto, off, NL,GB or IPv6/96)", fontSize = 9.2.sp) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                                colors = tfColors()
                            )
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                            OutlinedTextField(
                                value = form.exitLoc,
                                onValueChange = { form.exitLoc = it.uppercase() },
                                label = { Text(if (isFa) "کشور خروجی (--exit-loc)" else "Exit Loc (e.g. !IR,DE)", fontSize = 9.2.sp) },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                                colors = tfColors()
                            )
                            OutlinedTextField(
                                value = form.tunnelDns,
                                onValueChange = { form.tunnelDns = it },
                                label = { Text("DNS (1.1.1.1)", fontSize = 9.2.sp) },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                                colors = tfColors()
                            )
                        }
                    }
                }

                // Integrated Dual Scanner (Fast Kotlin Scanner + Native libaether.so Deep Scanner)
                Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(if (isFa) "\u0627\u0633\u06a9\u0646\u0631 Endpoint \u06a9\u0644\u0648\u062f\u0641\u0644\u0631 (${form.ipVersion})" else "Cloudflare Endpoint Scanner (${form.ipVersion})", color = accent, fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
                        // All 5 PattNG Scan Modes
                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                            AetherBridge.SCAN_MODES.forEach { sm ->
                                KpcModernSelectChip(
                                    label = sm,
                                    selected = form.scanMode == sm,
                                    onClick = {
                                        form.scanMode = sm
                                        AetherBridge.saveScanOptions(context, AetherScanOptions(form.scanMode, form.obscurity, form.ipVersion))
                                    }
                                )
                            }
                        }
                        // All 7 PattNG Obfuscation (--noize) Modes (UDP only!)
                        val isUdpMode = form.coreMode in listOf("wg", "wiw", "masque")
                        if (isUdpMode) {
                            Text(if (isFa) "مبهم‌سازی پکت UDP (--noize)" else "UDP Obfuscation (--noize)", color = AppTheme.GrayMuted, fontSize = 9.2.sp, fontWeight = FontWeight.Bold)
                            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                AetherBridge.OBSCURITY_MODES.forEach { obs ->
                                    KpcModernSelectChip(
                                        label = obs,
                                        selected = form.obscurity == obs,
                                        onClick = {
                                            form.obscurity = obs
                                            AetherBridge.saveScanOptions(context, AetherScanOptions(form.scanMode, form.obscurity, form.ipVersion))
                                        }
                                    )
                                }
                            }
                        }
                        if (isScanning || isDeepScanning) {
                            val frac = if (isScanning && scanTotal > 0) (scanTested.toFloat() / scanTotal.toFloat()).coerceIn(0f, 1f) else 0f
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    if (isDeepScanning) (deepScanLog.ifBlank { if (isFa) "اسکن عمیق هسته Aether..." else "Aether core deep scan..." })
                                    else "Fast Scan $scanTested/$scanTotal • OK: $scanFound",
                                    color = accent, fontSize = 9.4.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold,
                                    maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Surface(color = Color(0xFF3A1215), shape = RoundedCornerShape(6.dp), border = BorderStroke(0.8.dp, Color(0xFFF87171)), modifier = Modifier.clickable { AetherBridge.cancelEndpointScan() }) {
                                    Text(if (isFa) "\u062a\u0648\u0642\u0641" else "STOP", color = Color(0xFFFCA5A5), fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold, modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp))
                                }
                            }
                            if (isDeepScanning) {
                                LinearProgressIndicator(color = accent, trackColor = Color(0xFF2B2B2B), modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(3.dp)))
                            } else {
                                LinearProgressIndicator(progress = { frac }, color = accent, trackColor = Color(0xFF2B2B2B), modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(3.dp)))
                            }
                        } else {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Button(
                                    onClick = {
                                        isScanning = true; scanTested = 0; scanTotal = 84; scanFound = 0
                                        val opts = AetherScanOptions(form.scanMode, form.obscurity, form.ipVersion)
                                        val isMasque = form.coreMode != "wg" && form.coreMode != "wiw"
                                        val isMasqueH3 = form.coreMode == "masque"
                                        scope.launch {
                                            val res = withContext(Dispatchers.IO) {
                                                AetherBridge.scanCloudflareEndpoints(
                                                    context = context,
                                                    options = opts,
                                                    isH2OrMasque = isMasque,
                                                    sni = form.sni.ifBlank { "www.cloudflare.com" },
                                                    isMasqueH3 = isMasqueH3
                                                ) { t, tot, f ->
                                                    scope.launch(Dispatchers.Main) { scanTested = t; scanTotal = tot; scanFound = f }
                                                }
                                            }
                                            isScanning = false
                                            foundEndpoints = res.topEndpoints
                                            if (res.rttMs > 0) {
                                                form.server = res.ip
                                                form.port = res.port.toString()
                                                if (res.ip.contains(":") && form.ipVersion == "IPv4") form.ipVersion = "IPv6"
                                            }
                                            onStatus(res.message)
                                        }
                                    },
                                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                    shape = RoundedCornerShape(9.dp),
                                    contentPadding = PaddingValues(horizontal = 8.dp),
                                    modifier = Modifier.weight(1f).height(40.dp)
                                ) {
                                    Icon(Icons.Rounded.Radar, contentDescription = null, tint = Color(0xFF5EEAD4), modifier = Modifier.size(15.dp))
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text(if (isFa) "اسکن سریع" else "Fast Scan", color = Color.White, fontSize = 10.2.sp, fontWeight = FontWeight.ExtraBold, maxLines = 1)
                                }
                                Button(
                                    onClick = {
                                        isDeepScanning = true; deepScanLog = ""
                                        val snapCfg = form.toParsedConfig(baseParsed)
                                        scope.launch {
                                            val res = withContext(Dispatchers.IO) {
                                                AetherBridge.scanWithNativeAetherCore(context, snapCfg) { line ->
                                                    scope.launch(Dispatchers.Main) { deepScanLog = line.take(70) }
                                                }
                                            }
                                            isDeepScanning = false
                                            if (res.success && res.outerEndpoint.isNotBlank()) {
                                                val epHost = res.outerEndpoint.substringBeforeLast(":").removeSurrounding("[", "]")
                                                val epPort = res.outerEndpoint.substringAfterLast(":")
                                                form.server = epHost
                                                form.port = epPort
                                                if (epHost.contains(":") && form.ipVersion == "IPv4") form.ipVersion = "IPv6"
                                                if (res.innerEndpoint.isNotBlank()) form.innerEndpoint = res.innerEndpoint
                                                if (res.switchedSni.isNotBlank()) form.sni = res.switchedSni
                                            }
                                            onStatus(res.message)
                                        }
                                    },
                                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF153B50)),
                                    shape = RoundedCornerShape(9.dp),
                                    contentPadding = PaddingValues(horizontal = 8.dp),
                                    modifier = Modifier.weight(1f).height(40.dp)
                                ) {
                                    Icon(Icons.Rounded.VerifiedUser, contentDescription = null, tint = Color(0xFF38BDF8), modifier = Modifier.size(15.dp))
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text(if (isFa) "اسکن عمیق هسته" else "Core Deep Scan", color = Color.White, fontSize = 10.2.sp, fontWeight = FontWeight.ExtraBold, maxLines = 1)
                                }
                            }
                            Button(
                                enabled = !isTestingTunnelPing,
                                onClick = {
                                    isTestingTunnelPing = true
                                    val snapCfg = form.toParsedConfig(baseParsed)
                                    scope.launch {
                                        val (_, msg) = withContext(Dispatchers.IO) {
                                            AetherBridge.measureRealAetherTunnelPing(context, snapCfg)
                                        }
                                        isTestingTunnelPing = false
                                        onStatus(msg)
                                    }
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF1F2937)),
                                shape = RoundedCornerShape(9.dp),
                                modifier = Modifier.fillMaxWidth().height(36.dp)
                            ) {
                                Icon(Icons.Rounded.Speed, contentDescription = null, tint = Color(0xFF4ADE80), modifier = Modifier.size(15.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    if (isTestingTunnelPing) (if (isFa) "در حال تست پینگ واقعی داخل تونل..." else "Measuring real tunnel HTTP 204...")
                                    else (if (isFa) "تست پینگ واقعی داخل تونل (HTTP 204)" else "Real Tunnel Delay Test (HTTP 204)"),
                                    color = Color(0xFFD1FAE5), fontSize = 10.sp, fontWeight = FontWeight.Bold
                                )
                            }
                        }
                        if (foundEndpoints.isNotEmpty()) {
                            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                foundEndpoints.forEach { (epStr, rtt) ->
                                    val epHost = epStr.substringBeforeLast(":").removeSurrounding("[", "]")
                                    val epPort = epStr.substringAfterLast(":")
                                    val isCur = form.server == epHost && form.port == epPort
                                    KpcModernSelectChip(
                                        label = "$epStr (${rtt}ms)",
                                        selected = isCur,
                                        onClick = {
                                            form.server = epHost
                                            form.port = epPort
                                            if (epHost.contains(":") && form.ipVersion == "IPv4") form.ipVersion = "IPv6"
                                            onNotify("Use $epStr")
                                        }
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // ==================== TAB 1: REAL AETHER IDENTITIES, TLS, FRAGMENT & ECH ====================
            1 -> {
                // Live Aether Core Identity Files Card + Native --register
                Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(if (isFa) "\u0647\u0648\u06cc\u062a\u200c\u0647\u0627\u06cc \u0648\u0627\u0642\u0639\u06cc \u0647\u0633\u062a\u0647 Aether (--register)" else "Aether Core Identities (--register)", color = accent, fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
                            Surface(
                                color = Color(0xFF2B1418),
                                shape = RoundedCornerShape(6.dp),
                                border = BorderStroke(0.8.dp, Color(0xFFF87171).copy(alpha = 0.55f)),
                                modifier = Modifier.clickable {
                                    val msg = AetherBridge.clearAetherIdentities(context)
                                    identityStatuses = AetherBridge.readAetherIdentityStatuses(context)
                                    onStatus(msg)
                                }
                            ) {
                                Text(if (isFa) "\u067e\u0627\u06a9\u0633\u0627\u0632\u06cc" else "Clear", color = Color(0xFFFCA5A5), fontSize = 9.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp))
                            }
                        }
                        // Status pills of real .toml identity files read by libaether.so
                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                            identityStatuses.forEach { st ->
                                Surface(
                                    color = if (st.present) Color(0xFF063B32) else AppTheme.ActionBtnBg,
                                    shape = RoundedCornerShape(7.dp),
                                    border = BorderStroke(0.8.dp, if (st.present) Color(0xFF34D399) else AppTheme.ActionBtnBorder)
                                ) {
                                    Text(
                                        text = if (st.present) "✓ ${st.label}" else "○ ${st.label}",
                                        color = if (st.present) Color(0xFF6EE7B7) else AppTheme.GrayMuted,
                                        fontSize = 9.2.sp,
                                        fontWeight = FontWeight.Bold,
                                        modifier = Modifier.padding(horizontal = 7.dp, vertical = 4.dp)
                                    )
                                }
                            }
                        }
                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            AetherKeyIdentity.values().forEach { idItem ->
                                KpcModernSelectChip(
                                    label = idItem.label,
                                    selected = selectedKeyId == idItem,
                                    onClick = { selectedKeyId = idItem }
                                )
                            }
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedTextField(
                                value = apiAddrInput,
                                onValueChange = { apiAddrInput = it },
                                label = { Text("API Address (IP/Default)", fontSize = 9.sp) },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                                colors = tfColors()
                            )
                            OutlinedTextField(
                                value = apiSniInput,
                                onValueChange = { apiSniInput = it },
                                label = { Text("API SNI", fontSize = 9.sp) },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                                colors = tfColors()
                            )
                        }
                        OutlinedTextField(
                            value = apiHostInput,
                            onValueChange = { apiHostInput = it },
                            label = { Text("API Host Header (Default / api.cloudflareclient.com)", fontSize = 9.sp) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            colors = tfColors()
                        )
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(if (isFa) "\u0641\u0631\u06af\u0645\u0646\u062a ClientHello \u062f\u0631 \u062b\u0628\u062a \u06a9\u0644\u06cc\u062f" else "Fragment API ClientHello", color = AppTheme.GrayLight, fontSize = 10.5.sp)
                            Switch(checked = fragApiHello, onCheckedChange = { fragApiHello = it }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF0F766E)))
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(if (isFa) "\u0639\u0628\u0648\u0631 \u0627\u0632 \u067e\u0631\u0648\u06a9\u0633\u06cc/\u0641\u06cc\u0644\u062a\u0631\u0634\u06a9\u0646 \u0641\u0639\u0627\u0644 (--upstream)" else "Use Active VPN/Proxy (--upstream)", color = AppTheme.GrayLight, fontSize = 10.5.sp)
                            Switch(checked = useActiveProxyReg, onCheckedChange = { useActiveProxyReg = it }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF0F766E)))
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(if (isFa) "\u0627\u0644\u0632\u0627\u0645 ECH \u0628\u0631\u0627\u06cc API" else "Require ECH for API (--ech auto)", color = AppTheme.GrayLight, fontSize = 10.5.sp)
                            Switch(checked = requireEchApi, onCheckedChange = { requireEchApi = it }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF0F766E)))
                        }
                        if (regLiveLog.isNotBlank()) {
                            Text(regLiveLog, color = accent, fontSize = 9.sp, fontFamily = FontFamily.Monospace, maxLines = 2, overflow = TextOverflow.Ellipsis)
                        }
                        Button(
                            enabled = !isFetchingKey,
                            onClick = {
                                isFetchingKey = true
                                regLiveLog = if (isFa) "در حال اجرای libaether.so --register ${selectedKeyId.registerFlag}..." else "Running libaether.so --register ${selectedKeyId.registerFlag}..."
                                val req = AetherWarpKeyRequest(
                                    identity = selectedKeyId,
                                    apiAddress = apiAddrInput.trim().ifBlank { "Default" },
                                    apiSni = apiSniInput.trim().ifBlank { "Default" },
                                    apiHost = apiHostInput.trim().ifBlank { "Default" },
                                    fragmentClientHello = fragApiHello,
                                    fragmentSize = form.fragmentSize.ifBlank { "2-5" },
                                    fragmentDelay = form.fragmentDelay.ifBlank { "5-15" },
                                    echEnabled = requireEchApi,
                                    echDns = form.echDns,
                                    echDomain = form.echDomain.ifBlank { "cloudflare-ech.com" },
                                    fingerprint = form.fingerprint,
                                    useActiveProxyUpstream = useActiveProxyReg
                                )
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        AetherBridge.registerAetherIdentityNative(context, req) { line ->
                                            scope.launch(Dispatchers.Main) { regLiveLog = line.take(80) }
                                        }
                                    }
                                    isFetchingKey = false
                                    identityStatuses = AetherBridge.readAetherIdentityStatuses(context)
                                    onStatus(res.summary)
                                }
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                            shape = RoundedCornerShape(9.dp),
                            modifier = Modifier.fillMaxWidth().height(40.dp)
                        ) {
                            Icon(Icons.Rounded.Key, contentDescription = null, tint = Color(0xFF5EEAD4), modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                if (isFetchingKey) (if (isFa) "\u062f\u0631 \u062d\u0627\u0644 \u062b\u0628\u062a \u0647\u0648\u06cc\u062a..." else "Registering...")
                                else (if (isFa) "\u062b\u0628\u062a \u06a9\u0644\u06cc\u062f ${selectedKeyId.label} \u062f\u0631 \u0647\u0633\u062a\u0647 Aether" else "Register ${selectedKeyId.label} in Aether Core"),
                                color = Color.White, fontSize = 10.8.sp, fontWeight = FontWeight.ExtraBold
                            )
                        }
                    }
                }

                // MASQUE SNI, PattNG TLS Fingerprints, Fragment & ECH Card
                Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(if (isFa) "SNI\u060c اثر انگشت TLS\u060c فرگمنت و ECH" else "MASQUE SNI, TLS Fingerprint, Fragment & ECH", color = accent, fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
                        val activeSnis = AetherBridge.parseExtraMasqueSnis(form.sni)
                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            KpcModernSelectChip(
                                label = "auto",
                                selected = form.sni.trim().equals("auto", true),
                                onClick = { form.sni = "auto" }
                            )
                            AetherBridge.MASQUE_SNI_PRESETS.forEach { preset ->
                                val isSel = activeSnis.any { it.equals(preset, true) }
                                KpcModernSelectChip(
                                    label = preset,
                                    selected = isSel,
                                    onClick = {
                                        val next = if (isSel) activeSnis.filterNot { it.equals(preset, true) } else (activeSnis + preset).distinct()
                                        form.sni = next.joinToString(", ")
                                    }
                                )
                            }
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                            OutlinedTextField(value = form.sni, onValueChange = { form.sni = it }, label = { Text("MASQUE SNI (auto or comma-separated)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                            OutlinedTextField(value = form.alpn, onValueChange = { form.alpn = it }, label = { Text("ALPN", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.width(78.dp), colors = tfColors())
                        }
                        Text(if (isFa) "اثر انگشت TLS (BoringSSL PattNG)" else "TLS ClientHello Fingerprint (BoringSSL)", color = AppTheme.GrayMuted, fontSize = 9.2.sp, fontWeight = FontWeight.Bold)
                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            AetherBridge.FINGERPRINT_PRESETS.forEach { fpItem ->
                                KpcModernSelectChip(
                                    label = fpItem,
                                    selected = form.fingerprint.equals(fpItem, true),
                                    onClick = { form.fingerprint = fpItem }
                                )
                            }
                        }
                        // ClientHello Fragmentation
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(if (isFa) "فرگمنت ClientHello (--fragment)" else "Fragment ClientHello (--fragment)", color = AppTheme.GrayLight, fontSize = 10.5.sp)
                            Switch(checked = form.fragmentEnabled, onCheckedChange = { form.fragmentEnabled = it }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF0F766E)))
                        }
                        if (form.fragmentEnabled) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                OutlinedTextField(value = form.fragmentSize, onValueChange = { form.fragmentSize = it }, label = { Text("Size (e.g. 2-5 or 8-16)", fontSize = 9.2.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                                OutlinedTextField(value = form.fragmentDelay, onValueChange = { form.fragmentDelay = it }, label = { Text("Delay ms (e.g. 5-15)", fontSize = 9.2.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                            }
                        }
                        // ECH Controls
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(if (isFa) "رمزنگاری SNI با ECH (--ech auto)" else "Encrypted Client Hello (--ech auto)", color = AppTheme.GrayLight, fontSize = 10.5.sp)
                            Switch(checked = form.echEnabled, onCheckedChange = { form.echEnabled = it }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF0F766E)))
                        }
                        if (form.echEnabled) {
                            OutlinedTextField(value = form.echDns, onValueChange = { form.echDns = it }, label = { Text("ECH DNS (udp://1.1.1.1:53 or https://...)", fontSize = 9.2.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                            OutlinedTextField(value = form.echDomain, onValueChange = { form.echDomain = it }, label = { Text("ECH Domain (default: cloudflare-ech.com)", fontSize = 9.2.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                        }
                    }
                }

                // Optional WARP Zero Trust / Team Credentials Card (libaether.so v2.5.3)
                Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                        Text(if (isFa) "حساب Cloudflare Zero Trust / WARP Team (اختیاری)" else "Cloudflare Zero Trust / WARP Team (Optional)", color = accent, fontSize = 10.8.sp, fontWeight = FontWeight.ExtraBold)
                        OutlinedTextField(value = form.teamOrg, onValueChange = { form.teamOrg = it }, label = { Text("Organization (--organization)", fontSize = 9.2.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                        OutlinedTextField(value = form.teamToken, onValueChange = { form.teamToken = it }, label = { Text("Access JWT Token (--access-token)", fontSize = 9.2.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedTextField(value = form.teamId, onValueChange = { form.teamId = it }, label = { Text("Service Access ID", fontSize = 9.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                            OutlinedTextField(value = form.teamSecret, onValueChange = { form.teamSecret = it }, label = { Text("Service Secret", fontSize = 9.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                        }
                    }
                }

                // Optional Manual WireGuard Fallback Fields
                OutlinedTextField(value = form.privateKey, onValueChange = { form.privateKey = it }, label = { Text("Fallback WireGuard Private Key (Optional)", fontSize = 9.8.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedTextField(value = form.tunnelAddress, onValueChange = { form.tunnelAddress = it }, label = { Text("Tunnel IP", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1.2f), colors = tfColors())
                    OutlinedTextField(value = form.reserved, onValueChange = { form.reserved = it }, label = { Text("Reserved", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(0.8f), colors = tfColors())
                    OutlinedTextField(value = form.mtu, onValueChange = { form.mtu = it.filter { c -> c.isDigit() }.take(4) }, label = { Text("MTU", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.width(74.dp), colors = tfColors())
                }
            }

            // ==================== TAB 2: PSIPHON & TOR OVERLAY ====================
            2 -> {
                Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(if (isFa) "\u0644\u0627\u06cc\u0647 \u0645\u06a9\u0645\u0644 (Psiphon / Tor Overlay)" else "Overlay Routing Mode (Psiphon / Tor)", color = accent, fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
                        listOf(
                            "off" to (if (isFa) "\u0645\u0633\u062a\u0642\u06cc\u0645 (Off)" else "Direct (Off)"),
                            "psiphon-chain" to "Aether ➔ Psiphon",
                            "psiphon-reverse" to "Psiphon ➔ MASQUE",
                            "psiphon-only" to "Psiphon-Only",
                            "tor" to "Aether ➔ Tor",
                            "tor-reverse" to "Tor ➔ MASQUE",
                            "tor-only" to "Tor-Only",
                            "psi-masque-tor" to "Psi ➔ M ➔ Tor",
                            "tor-masque-psi" to "Tor ➔ M ➔ Psi"
                        ).chunked(2).forEach { pair ->
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                pair.forEach { (ok, olbl) ->
                                    KpcModernSelectChip(
                                        label = olbl,
                                        selected = form.overlayMode == ok,
                                        pillShape = false,
                                        modifier = Modifier.weight(1f),
                                        onClick = { form.overlayMode = ok; onNotify("Overlay: $olbl") }
                                    )
                                }
                                if (pair.size == 1) Spacer(modifier = Modifier.weight(1f))
                            }
                        }
                    }
                }

                if (form.overlayMode in listOf("psiphon-chain", "psiphon-reverse", "psiphon-only", "psi-masque-tor", "tor-masque-psi")) {
                    if (!hasPsiphonBin) {
                        Surface(color = Color(0xFF33220B), shape = RoundedCornerShape(9.dp), border = BorderStroke(0.8.dp, Color(0xFFF59E0B)), modifier = Modifier.fillMaxWidth()) {
                            Text(
                                text = if (isFa) "⚠ باینری libpsiphon-tunnel-core.so در jniLibs پروژه قرار داده نشده است؛ برای اجرای واقعی Psiphon داخل Aether باید این فایل اضافه شود." else "⚠ libpsiphon-tunnel-core.so is not bundled in jniLibs; add it to run native Psiphon inside Aether.",
                                color = Color(0xFFFDE68A), fontSize = 9.5.sp, modifier = Modifier.padding(9.dp)
                            )
                        }
                    }
                    Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(if (isFa) "\u06a9\u0634\u0648\u0631 \u062e\u0631\u0648\u062c\u06cc \u0633\u0627\u06cc\u0641\u0648\u0646" else "Psiphon Egress Country", color = accent, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                PsiphonChainBridge.SUPPORTED_REGIONS.forEach { (cc, cLbl) ->
                                    KpcModernSelectChip(label = cLbl, selected = form.psiphonCountry == cc, onClick = { form.psiphonCountry = cc })
                                }
                            }
                            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf("auto", "cdn", "direct").forEach { pm ->
                                    KpcModernSelectChip(label = pm.uppercase(), selected = form.psiphonTransport.equals(pm, true), onClick = { form.psiphonTransport = pm })
                                }
                            }
                            Text(if (isFa) "تاکتیک سایفون (--psiphon-tactics)" else "Psiphon Tactics (--psiphon-tactics)", color = AppTheme.GrayMuted, fontSize = 9.2.sp, fontWeight = FontWeight.Bold)
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                AetherBridge.PSIPHON_TACTICS_MODES.forEach { tm ->
                                    KpcModernSelectChip(
                                        label = tm.uppercase(),
                                        selected = form.psiphonTactics.equals(tm, true),
                                        pillShape = false,
                                        modifier = Modifier.weight(1f),
                                        onClick = { form.psiphonTactics = tm }
                                    )
                                }
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text(if (isFa) "\u0634\u0631\u0648\u0639 \u0627\u0632 \u0644\u06cc\u0633\u062a \u0633\u0631\u0648\u0631\u0647\u0627\u06cc \u062f\u0627\u062e\u0644\u06cc" else "Use Bundled Server List", color = AppTheme.GrayLight, fontSize = 11.sp)
                                Switch(checked = form.psiphonBundled, onCheckedChange = { form.psiphonBundled = it }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF0F766E)))
                            }
                            PsiphonChainBridge.CDN_EDGE_LISTS.chunked(2).forEach { pair ->
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    pair.forEach { item ->
                                        val chk = form.psiphonCdnLists.contains(item.key)
                                        KpcModernSelectChip(
                                            label = item.label,
                                            selected = chk,
                                            pillShape = false,
                                            modifier = Modifier.weight(1f),
                                            onClick = { form.psiphonCdnLists = if (chk) form.psiphonCdnLists - item.key else form.psiphonCdnLists + item.key }
                                        )
                                    }
                                    if (pair.size == 1) Spacer(modifier = Modifier.weight(1f))
                                }
                            }
                            OutlinedTextField(value = form.psiphonFrontingIps, onValueChange = { form.psiphonFrontingIps = it }, label = { Text("Custom CDN Fronting IPs (--psiphon-cdn-ips)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                            OutlinedTextField(value = form.psiphonCdnSni, onValueChange = { form.psiphonCdnSni = it }, label = { Text("Custom CDN SNI (--psiphon-cdn-sni)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Button(
                                    enabled = !isScanningCdn,
                                    onClick = {
                                        isScanningCdn = true
                                        scope.launch {
                                            val res = withContext(Dispatchers.IO) { PsiphonChainBridge.scanFastCdnFrontingIps(form.psiphonCdnLists, form.psiphonFrontingIps) }
                                            isScanningCdn = false
                                            if (res.bestIps.isNotEmpty()) form.psiphonFrontingIps = res.bestIps.joinToString(", ")
                                            onStatus(res.summaryMessage)
                                        }
                                    },
                                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                    shape = RoundedCornerShape(8.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(if (isScanningCdn) "Scanning..." else "Scan CDN", color = Color.White, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                                }
                                Button(
                                    onClick = { onStatus(PsiphonChainBridge.clearPsiphonCache(context)) },
                                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF2B1418)),
                                    shape = RoundedCornerShape(8.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(if (isFa) "\u067e\u0627\u06a9\u0633\u0627\u0632\u06cc \u06a9\u0634" else "Clear Cache", color = Color(0xFFFCA5A5), fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                                }
                            }
                        }
                    }
                }

                if (form.overlayMode in listOf("tor", "tor-reverse", "tor-only", "psi-masque-tor", "tor-masque-psi")) {
                    if (!hasTorPtBin) {
                        Surface(color = Color(0xFF33220B), shape = RoundedCornerShape(9.dp), border = BorderStroke(0.8.dp, Color(0xFFF59E0B)), modifier = Modifier.fillMaxWidth()) {
                            Text(
                                text = if (isFa) "ℹ باینری liblyrebird.so در jniLibs نیست (تور مستقیم/ریلی کار می‌کند، ولی پل‌های obfs4/snowflake/webtunnel نیاز به liblyrebird.so دارند)." else "ℹ liblyrebird.so is not in jniLibs (direct Tor/relays work, but obfs4/snowflake/webtunnel bridges need liblyrebird.so).",
                                color = Color(0xFFFDE68A), fontSize = 9.3.sp, modifier = Modifier.padding(9.dp)
                            )
                        }
                    } else {
                        Surface(color = Color(0xFF063B32), shape = RoundedCornerShape(9.dp), border = BorderStroke(0.8.dp, Color(0xFF34D399).copy(alpha = 0.6f)), modifier = Modifier.fillMaxWidth()) {
                            Text(
                                text = if (isFa) "✓ موتور Tor (Arti) + پلاگین liblyrebird.so فعال است (obfs4 • snowflake • webtunnel • meek)" else "✓ Tor (Arti) + liblyrebird.so PT ready (obfs4 • snowflake • webtunnel • meek)",
                                color = Color(0xFF6EE7B7), fontSize = 9.3.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp)
                            )
                        }
                    }
                    Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(if (isFa) "\u067e\u0644\u200c\u0647\u0627 \u0648 \u0631\u06cc\u0644\u06cc\u200c\u0647\u0627\u06cc \u062a\u0648\u0631 (Tor Bridges & Circumvention)" else "Tor Bridges & Circumvention", color = accent, fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
                            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(
                                    "auto" to (if (isFa) "خودکار (Auto)" else "Auto"),
                                    "always" to (if (isFa) "اول پل‌ها (First)" else "Bridges First"),
                                    "off" to (if (isFa) "بدون پل (Direct)" else "Direct Only"),
                                    "custom" to (if (isFa) "پل سفارشی" else "Custom")
                                ).forEach { (bk, blbl) ->
                                    KpcModernSelectChip(label = blbl, selected = form.torBridgeMode == bk, onClick = { form.torBridgeMode = bk })
                                }
                            }
                            if (form.torBridgeMode == "auto" || form.torBridgeMode == "always") {
                                Text(if (isFa) "منبع دریافت پل (--tor-relays)" else "Fetched Bridge Source (--tor-relays)", color = AppTheme.GrayMuted, fontSize = 9.2.sp, fontWeight = FontWeight.Bold)
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("auto" to "Auto", "only" to "Relays Only", "off" to "BridgeDB").forEach { (rk, rlbl) ->
                                        KpcModernSelectChip(label = rlbl, selected = form.torRelays == rk, pillShape = false, modifier = Modifier.weight(1f), onClick = { form.torRelays = rk })
                                    }
                                }
                                Text(if (isFa) "پورت‌های ریلی (--tor-relay-ports)" else "Relay Ports (--tor-relay-ports)", color = AppTheme.GrayMuted, fontSize = 9.2.sp, fontWeight = FontWeight.Bold)
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("web" to "Web (80/443)", "any" to "Any Port").forEach { (pk, plbl) ->
                                        KpcModernSelectChip(label = plbl, selected = form.torRelayPorts == pk, pillShape = false, modifier = Modifier.weight(1f), onClick = { form.torRelayPorts = pk })
                                    }
                                }
                                Text(if (isFa) "کشور برای BridgeDB Moat (AETHER_TOR_COUNTRY)" else "BridgeDB Country Profile (AETHER_TOR_COUNTRY)", color = AppTheme.GrayMuted, fontSize = 9.2.sp, fontWeight = FontWeight.Bold)
                                Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                    AetherBridge.TOR_COUNTRIES.forEach { (cc, clbl) ->
                                        KpcModernSelectChip(label = clbl, selected = form.torCountry.equals(cc, true), onClick = { form.torCountry = cc })
                                    }
                                }
                                if (form.torBridgeMode == "auto") {
                                    Text(if (isFa) "مهلت اتصال مستقیم قبل از سوییچ به پل" else "Direct Timeout Before Bridges", color = AppTheme.GrayMuted, fontSize = 9.2.sp, fontWeight = FontWeight.Bold)
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        AetherBridge.TOR_DIRECT_SECS_OPTIONS.forEach { (secs, slbl) ->
                                            val tag = if (secs == 0) (if (isFa) "پیش‌فرض ($slbl)" else "Default ($slbl)") else (if (isFa) "سریع ($slbl)" else "Fast ($slbl)")
                                            KpcModernSelectChip(label = tag, selected = form.torDirectSecs == secs, pillShape = false, modifier = Modifier.weight(1f), onClick = { form.torDirectSecs = secs })
                                        }
                                    }
                                }
                            }
                            if (form.torBridgeMode == "custom" || form.torBridgeLines.isNotBlank()) {
                                val parsedSummary = remember(form.torBridgeLines) { AetherBridge.parseAndValidateTorBridges(form.torBridgeLines) }
                                val missingCustom = form.torBridgeMode == "custom" && parsedSummary.total == 0
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text(
                                        text = if (missingCustom) (if (isFa) "⚠ حداقل یک خط پل معتبر وارد یا دریافت کنید" else "⚠ Add or fetch at least 1 valid bridge line") else parsedSummary.badgeText(isFa),
                                        color = if (missingCustom) Color(0xFFFBBF24) else Color(0xFF6EE7B7),
                                        fontSize = 9.4.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                    Button(
                                        enabled = !isFetchingTorMoat,
                                        onClick = {
                                            isFetchingTorMoat = true
                                            val cc = form.torCountry.ifBlank { "ir" }
                                            scope.launch {
                                                val (lines, msg) = withContext(Dispatchers.IO) { AetherBridge.fetchTorMoatBridges(cc) }
                                                isFetchingTorMoat = false
                                                if (lines.isNotEmpty()) {
                                                    form.torBridgeLines = lines.joinToString("\n")
                                                    form.torBridgeMode = "custom"
                                                }
                                                onStatus(msg)
                                            }
                                        },
                                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                        shape = RoundedCornerShape(8.dp),
                                        contentPadding = PaddingValues(horizontal = 6.dp),
                                        modifier = Modifier.weight(1.25f).height(34.dp)
                                    ) {
                                        Text(
                                            if (isFetchingTorMoat) "..." else (if (isFa) "دریافت Moat" else "Fetch Moat"),
                                            color = Color.White, fontSize = 9.4.sp, fontWeight = FontWeight.Bold, maxLines = 1
                                        )
                                    }
                                    Button(
                                        onClick = {
                                            val existing = AetherBridge.parseAndValidateTorBridges(form.torBridgeLines).cleanLines
                                            val merged = (existing + AetherBridge.BUILTIN_SNOWFLAKE_BRIDGES).distinct()
                                            form.torBridgeLines = merged.joinToString("\n")
                                            form.torBridgeMode = "custom"
                                            onNotify(if (isFa) "✓ پل‌های رسمی Snowflake اضافه شدند" else "✓ Official Snowflake bridges added")
                                        },
                                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF153B50)),
                                        shape = RoundedCornerShape(8.dp),
                                        contentPadding = PaddingValues(horizontal = 6.dp),
                                        modifier = Modifier.weight(1.1f).height(34.dp)
                                    ) {
                                        Text("+ Snowflake", color = Color(0xFF7DD3FC), fontSize = 9.4.sp, fontWeight = FontWeight.Bold, maxLines = 1)
                                    }
                                    Button(
                                        onClick = {
                                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                            val clip = cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                                            val parsed = AetherBridge.parseAndValidateTorBridges(clip)
                                            if (parsed.total > 0) {
                                                form.torBridgeLines = parsed.cleanLines.joinToString("\n")
                                                form.torBridgeMode = "custom"
                                                onNotify(parsed.badgeText(isFa))
                                            } else {
                                                onNotify(if (isFa) "پل معتبری در کلیپ‌بورد یافت نشد" else "No valid bridges in clipboard")
                                            }
                                        },
                                        colors = ButtonDefaults.buttonColors(containerColor = AppTheme.ActionBtnBg),
                                        shape = RoundedCornerShape(8.dp),
                                        contentPadding = PaddingValues(horizontal = 6.dp),
                                        modifier = Modifier.weight(0.85f).height(34.dp)
                                    ) {
                                        Text(if (isFa) "جایگذاری" else "Paste", color = AppTheme.GrayLight, fontSize = 9.4.sp, fontWeight = FontWeight.Bold, maxLines = 1)
                                    }
                                }
                                OutlinedTextField(
                                    value = form.torBridgeLines,
                                    onValueChange = { form.torBridgeLines = it },
                                    label = { Text("obfs4 / webtunnel / snowflake lines", fontSize = 9.5.sp) },
                                    minLines = 3,
                                    maxLines = 5,
                                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 9.2.sp),
                                    modifier = Modifier.fillMaxWidth(),
                                    colors = tfColors()
                                )
                            }
                            Button(
                                onClick = { onStatus(AetherBridge.clearTorCache(context)) },
                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF2B1418)),
                                shape = RoundedCornerShape(8.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(if (isFa) "\u067e\u0627\u06a9\u0633\u0627\u0632\u06cc \u06a9\u0634 Tor" else "Clear Tor Cache", color = Color(0xFFFCA5A5), fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }
            }

            // ==================== TAB 3: EXIT-NODE, CUSTOM CLI & LIVE PREVIEW ====================
            3 -> {
                Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(12.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(if (isFa) "Exit-Node خروجی Xray (--upstream)" else "Xray Exit-Node (--upstream)", color = accent, fontSize = 11.2.sp, fontWeight = FontWeight.ExtraBold)
                        Text(
                            if (isFa) "تنظیم FinalMask، Relay یا Timeout باعث می‌شود ترافیک libaether.so از طریق exit-node در Xray عبور کند (دقیقاً مشابه PattNG)." else "Setting FinalMask, Relay URI, or TCP User Timeout routes libaether.so through an Xray exit-node via --upstream (PattNG architecture).",
                            color = AppTheme.GrayMuted, fontSize = 9.2.sp
                        )
                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(
                                "Default" to "",
                                "tlshello-0-len" to ConfigParser.FM_TLSHELLO_0_LEN,
                                "tlshello-6-98" to ConfigParser.FM_TLSHELLO_6_98,
                                "udp-noise" to ConfigParser.FM_UDP_NOISE,
                                "Merge TCP+UDP" to ConfigParser.mergeFinalMaskJson(ConfigParser.FM_TLSHELLO_0_LEN, ConfigParser.FM_UDP_NOISE)
                            ).forEach { (pLbl, pJson) ->
                                KpcModernSelectChip(label = pLbl, selected = form.finalMaskJson.trim() == pJson.trim(), onClick = { form.finalMaskJson = pJson })
                            }
                        }
                        OutlinedTextField(value = form.finalMaskJson, onValueChange = { form.finalMaskJson = it }, label = { Text("Exit-node FinalMask JSON", fontSize = 9.5.sp) }, minLines = 3, maxLines = 5, textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 9.5.sp), modifier = Modifier.fillMaxWidth(), colors = tfColors())
                        OutlinedTextField(value = form.tcpUserTimeout, onValueChange = { form.tcpUserTimeout = it.filter { c -> c.isDigit() }.take(6) }, label = { Text("TCP User Timeout ms (Optional, e.g. 15000)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                        OutlinedTextField(value = form.chainUri, onValueChange = { form.chainUri = it }, label = { Text("Relay / Entry Proxy URI (vless://, trojan://, socks://)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                        OutlinedTextField(value = form.customCommand, onValueChange = { form.customCommand = it }, label = { Text(if (isFa) "فرمان سفارشی Aether CLI (اختیاری • جایگزین تنظیمات)" else "Custom Aether CLI Command (Optional override)", fontSize = 9.5.sp) }, minLines = 2, maxLines = 4, textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 9.5.sp), modifier = Modifier.fillMaxWidth(), colors = tfColors())
                    }
                }

                // Live Preview of Generated libaether.so CLI Command
                val liveParsed by remember(baseParsed) { derivedStateOf { form.toParsedConfig(baseParsed) } }
                val liveCli by remember(baseParsed) { derivedStateOf { AetherBridge.previewAetherCliCommand(liveParsed, context) } }
                val liveUri by remember(baseParsed) { derivedStateOf { liveParsed.toRawConfig() } }

                Surface(
                    color = AppTheme.ConfigCardBg,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(0.85.dp, Color(0xFF38BDF8).copy(alpha = 0.45f)),
                    modifier = Modifier.fillMaxWidth().clickable {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("Aether CLI", liveCli))
                        onNotify(if (isFa) "فرمان CLI کپی شد" else "Copied Aether CLI command")
                    }
                ) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text("Live libaether.so CLI (Tap to Copy)", color = Color(0xFF38BDF8), fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold)
                            Icon(Icons.Rounded.Terminal, contentDescription = null, tint = Color(0xFF38BDF8), modifier = Modifier.size(14.dp))
                        }
                        Text(liveCli, color = AppTheme.GrayMuted, fontSize = 8.8.sp, fontFamily = FontFamily.Monospace, maxLines = 4, overflow = TextOverflow.Ellipsis)
                    }
                }

                Surface(
                    color = AppTheme.ConfigCardBg,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(0.85.dp, accent.copy(alpha = 0.45f)),
                    modifier = Modifier.fillMaxWidth().clickable {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("Aether Config", liveUri))
                        onNotify(if (isFa) "\u0644\u06cc\u0646\u06a9 aether:// \u06a9\u067e\u06cc \u0634\u062f" else "Copied aether:// URI")
                    }
                ) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text("Live aether:// Preview (Tap to Copy)", color = accent, fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold)
                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, tint = accent, modifier = Modifier.size(14.dp))
                        }
                        Text(liveUri, color = AppTheme.GrayMuted, fontSize = 9.sp, fontFamily = FontFamily.Monospace, maxLines = 4, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
        }
    }
}
