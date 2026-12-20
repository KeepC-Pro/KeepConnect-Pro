package com.example.vpnclient.ui

import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.rounded.NetworkCheck
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.vpnclient.core.AetherBridge
import com.example.vpnclient.core.AetherKeyIdentity
import com.example.vpnclient.core.AetherScanOptions
import com.example.vpnclient.core.AetherWarpKeyRequest
import com.example.vpnclient.core.DnsTunnelLocalProxy
import com.example.vpnclient.core.MitmCertManager
import com.example.vpnclient.core.KpcToast
import com.example.vpnclient.core.PsiphonChainBridge
import com.example.vpnclient.parser.AmneziaConfigDecoder
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.parser.ParsedConfig
import com.example.vpnclient.utils.GeoIpHelper
import com.example.vpnclient.utils.PingHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.util.UUID

@Composable
fun CustomConfigEditorDialog(
    initialServer: ServerNode,
    isCreatingNew: Boolean,
    onDismiss: () -> Unit,
    onSave: (ServerNode) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val isFa = AppTheme.isFa

    val isRawJsonConfig = remember(initialServer.rawConfig, isCreatingNew) {
        !isCreatingNew && initialServer.rawConfig.trim().startsWith("{")
    }

    val parsedInit = remember(initialServer.rawConfig) {
        ConfigParser.parse(initialServer.rawConfig)?.also { ConfigParser.restoreAdvancedFields(it) } ?: ParsedConfig(
            protocol = initialServer.protocol.lowercase().ifBlank { "vless" },
            name = initialServer.name,
            server = initialServer.address,
            port = initialServer.port,
            uuid = if (isCreatingNew) UUID.randomUUID().toString() else ""
        )
    }

    var protocol by remember { mutableStateOf(parsedInit.protocol.lowercase().ifBlank { "vless" }) }
    var name by remember { mutableStateOf(parsedInit.name.ifBlank { initialServer.name }) }
    var server by remember {
        mutableStateOf(
            parsedInit.server.ifBlank { initialServer.address }.let { if (it.equals("auto", true)) "" else it }
        )
    }
    var portText by remember {
        mutableStateOf(
            if (parsedInit.port <= 0 || parsedInit.server.equals("auto", true)) "" else parsedInit.port.toString()
        )
    }
    var uuidOrKey by remember { mutableStateOf(parsedInit.uuid) }
    var passOrEnc by remember {
        mutableStateOf(
            when {
                DnsTunnelLocalProxy.isDnsTunnelProtocol(parsedInit.protocol) ->
                    DnsTunnelLocalProxy.normalizeEncryptionCode(parsedInit.encryption.ifBlank { "1" }).toString()
                parsedInit.protocol.equals("vless", true) -> parsedInit.encryption.ifBlank { "none" }
                parsedInit.protocol.equals("vmess", true) -> parsedInit.encryption.ifBlank { "auto" }
                else -> parsedInit.encryption.takeIf { it != "none" } ?: parsedInit.hy2ObfsPassword
            }
        )
    }
    var flow by remember { mutableStateOf(parsedInit.flow) }
    var networkType by remember { mutableStateOf(parsedInit.networkType.ifBlank { "tcp" }) }
    var security by remember { mutableStateOf(parsedInit.security.ifBlank { "none" }) }
    var sni by remember { mutableStateOf(parsedInit.sni) }
    var hostHeader by remember { mutableStateOf(parsedInit.host) }
    var path by remember { mutableStateOf(parsedInit.path) }
    var serviceNameField by remember { mutableStateOf(parsedInit.serviceName) }
    var alpn by remember { mutableStateOf(parsedInit.alpn) }
    var fingerPrint by remember {
        mutableStateOf(
            parsedInit.fingerPrint.ifBlank {
                if (parsedInit.protocol.lowercase() in listOf("aether", "masque-h2", "masque-http2", "warp-psiphon")) "firefox" else "chrome"
            }
        )
    }
    var ech by remember { mutableStateOf(parsedInit.ech) }
    var allowInsecure by remember { mutableStateOf(parsedInit.allowInsecure) }
    var modeOrHeader by remember { mutableStateOf(parsedInit.mode) }
    var seedOrUdpMode by remember { mutableStateOf(parsedInit.serviceName.ifBlank { parsedInit.spiderX }) }
    var publicKey by remember { mutableStateOf(parsedInit.publicKey) }
    var shortId by remember { mutableStateOf(parsedInit.shortId) }
    var spiderX by remember { mutableStateOf(parsedInit.spiderX) }
    var finalMaskJson by remember { mutableStateOf(parsedInit.finalMaskJson) }
    var cipherSuites by remember { mutableStateOf(parsedInit.cipherSuites) }
    var curvePreferences by remember { mutableStateOf(parsedInit.curvePreferences) }
    var enableSessionResumption by remember { mutableStateOf(parsedInit.enableSessionResumption) }
    var dialMode by remember { mutableStateOf(parsedInit.dialMode) }
    var tcpUserTimeoutText by remember { mutableStateOf(if (parsedInit.tcpUserTimeout > 0) parsedInit.tcpUserTimeout.toString() else "") }
    var acceptProxyProtocol by remember { mutableStateOf(parsedInit.acceptProxyProtocol) }
    var tcpHeaderType by remember { mutableStateOf(parsedInit.tcpHeaderType.ifBlank { "none" }) }
    var httpMethod by remember { mutableStateOf(parsedInit.httpMethod.ifBlank { "GET" }) }
    var sockoptTcpNoDelay by remember { mutableStateOf(parsedInit.sockoptTcpNoDelay) }
    var sockoptTcpFastOpen by remember { mutableStateOf(parsedInit.sockoptTcpFastOpen) }
    var sockoptTcpMptcp by remember { mutableStateOf(parsedInit.sockoptTcpMptcp) }
    var sockoptKeepAliveIdleText by remember { mutableStateOf(if (parsedInit.sockoptKeepAliveIdle > 0) parsedInit.sockoptKeepAliveIdle.toString() else "") }
    var sockoptDomainStrategy by remember { mutableStateOf(parsedInit.sockoptDomainStrategy) }
    var tcpMaskType by remember { mutableStateOf(parsedInit.tcpMaskType.ifBlank { "none" }) }
    var tcpMaskLength by remember { mutableStateOf(parsedInit.tcpMaskLength.ifBlank { "10-20" }) }
    var tcpMaskInterval by remember { mutableStateOf(parsedInit.tcpMaskInterval.ifBlank { "10-20" }) }
    var showVlessSockoptPanel by remember { mutableStateOf(false) }
    var showVlessTcpMasksPanel by remember { mutableStateOf(parsedInit.tcpMaskType != "none" && parsedInit.tcpMaskType.isNotBlank()) }
    var savedWarpKeys by remember { mutableStateOf(AetherBridge.getSavedRegisteredWarpKeys(context)) }
    // WireGuard / AmneziaWG / WARP states
    var wgAddress by remember { mutableStateOf(parsedInit.wgLocalAddress) }
    var wgPresharedKey by remember { mutableStateOf(parsedInit.wgPresharedKey) }
    var wgReserved by remember { mutableStateOf(parsedInit.wgReserved) }
    var wgMtuText by remember { mutableStateOf(parsedInit.wgMtu.toString()) }
    var wgKeepAliveText by remember { mutableStateOf(parsedInit.awgPersistentKeepaliveRange.ifBlank { parsedInit.wgKeepAlive.toString() }) }
    val awgState = remember(initialServer.rawConfig) { Awg3FormState(parsedInit) }
    val aetherForm = remember(initialServer.rawConfig) { AetherFormState(parsedInit, context) }
    // Hysteria2 states
    var hy2PortHopping by remember { mutableStateOf(parsedInit.hy2PortHopping) }
    var hy2UpMbpsText by remember { mutableStateOf(parsedInit.hy2UpMbps.toString()) }
    var hy2DownMbpsText by remember { mutableStateOf(parsedInit.hy2DownMbps.toString()) }
    // OpenVPN states
    var ovpnRawText by remember { mutableStateOf(parsedInit.ovpnRawProfile) }
    var ovpnUser by remember { mutableStateOf(parsedInit.ovpnUsername) }
    var ovpnPass by remember { mutableStateOf(parsedInit.ovpnPassword) }
    var ovpnShowPass by remember { mutableStateOf(false) }
    var ovpnProto by remember { mutableStateOf(parsedInit.ovpnProto.ifBlank { "udp" }) }
    var ovpnCipher by remember { mutableStateOf(parsedInit.ovpnCipher.ifBlank { "AES-256-GCM" }) }
    var ovpnTlsMode by remember { mutableStateOf(parsedInit.ovpnTlsMode.ifBlank { "tls-crypt" }) }
    var ovpnKeyDir by remember { mutableIntStateOf(parsedInit.ovpnKeyDirection) }
    var chainUri by remember { mutableStateOf(parsedInit.chainProxyUri) }
    var rawJsonText by remember { mutableStateOf(initialServer.rawConfig) }
    var showRawSection by remember { mutableStateOf(false) }

    var isTesting by remember { mutableStateOf(false) }
    var isFetchingKey by remember { mutableStateOf(false) }
    var testResultText by remember { mutableStateOf("") }
    val importOvpnFileLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri?.let { picked ->
            val curUser = ovpnUser
            val curPass = ovpnPass
            scope.launch {
                val res = withContext(Dispatchers.IO) {
                    try {
                        val bytes = context.contentResolver.openInputStream(picked)?.use { inp ->
                            val bos = java.io.ByteArrayOutputStream()
                            val buf = ByteArray(8192)
                            val maxBytes = 512 * 1024
                            var total = 0
                            while (total < maxBytes) {
                                val r = inp.read(buf, 0, minOf(buf.size, maxBytes - total))
                                if (r <= 0) break
                                bos.write(buf, 0, r)
                                total += r
                            }
                            bos.toByteArray()
                        } ?: ByteArray(0)
                        val txt = String(bytes, Charsets.UTF_8).trim()
                        val prof = com.example.vpnclient.core.OpenVpnEngine.parseOvpnText(txt, curUser, curPass)
                        prof to null
                    } catch (e: Throwable) {
                        null to (e.message ?: "Read error")
                    }
                }
                val (prof, err) = res
                if (prof != null) {
                    ovpnRawText = prof.rawOvpn
                    server = prof.host
                    portText = prof.port.toString()
                    ovpnProto = prof.proto
                    ovpnCipher = prof.cipher
                    ovpnTlsMode = prof.tlsMode
                    ovpnKeyDir = prof.keyDirection
                    if (prof.username.isNotBlank()) ovpnUser = prof.username
                    if (prof.password.isNotBlank()) ovpnPass = prof.password
                    if (name.isBlank() || name == "Custom Server") name = "OpenVPN-${prof.host}"
                    testResultText = "OK: Loaded .ovpn (${prof.host}:${prof.port} / ${prof.proto.uppercase()} / ${prof.tlsMode})"
                } else {
                    testResultText = "ERR: ${err ?: "Invalid .ovpn file"}"
                }
            }
        }
    }
    var customActionNotice by remember { mutableStateOf<String?>(null) }
    var customActionNoticeSeq by remember { mutableStateOf(0) }
    fun notifyCustomChange(label: String) {
        val msg = "✓ $label"
        customActionNotice = msg
        customActionNoticeSeq++
        testResultText = msg
        KpcToast.makeText(context, msg, Toast.LENGTH_SHORT).show()
    }
    LaunchedEffect(customActionNoticeSeq) {
        if (customActionNoticeSeq > 0) {
            kotlinx.coroutines.delay(1600)
            customActionNotice = null
        }
    }
    // Aether nested expandable sections
    var showAetherProtoPanel by remember { mutableStateOf(false) }
    var showAetherPsiphonPanel by remember { mutableStateOf(false) }
    var showAetherTorPanel by remember { mutableStateOf(parsedInit.aetherTorMode != "off" && parsedInit.aetherTorMode.isNotBlank()) }
    var aetherTorMode by remember {
        mutableStateOf(
            if (parsedInit.protocol.equals("tor-only", true) || parsedInit.mode.equals("tor-only", true)) "tor-only"
            else parsedInit.aetherTorMode.ifBlank { "off" }
        )
    }
    var aetherTorBridgeMode by remember { mutableStateOf(parsedInit.aetherTorBridgeMode.ifBlank { "auto" }) }
    var aetherTorBridgesText by remember { mutableStateOf(parsedInit.aetherTorBridges) }
    var showGetWarpKeysPanel by remember { mutableStateOf(false) }
    var showFinalMaskPanel by remember { mutableStateOf(parsedInit.finalMaskJson.isNotBlank()) }
    var selectedFinalMaskPreset by remember {
        mutableStateOf(
            when (parsedInit.finalMaskJson.trim()) {
                "" -> "Default"
                ConfigParser.FM_TLSHELLO_0_LEN -> "tlshello-0-len"
                ConfigParser.FM_TLSHELLO_6_98 -> "tlshello-6-98"
                ConfigParser.FM_UDP_NOISE -> "udp-noise"
                else -> if (parsedInit.finalMaskJson.contains("\"tcp\"") && parsedInit.finalMaskJson.contains("\"udp\"")) "merge" else "custom"
            }
        )
    }

    // Aether Psiphon nested mode: "off", "warp-psiphon", "masque-psiphon", "psiphon-only"
    var aetherPsiphonType by remember {
        mutableStateOf(
            when {
                parsedInit.protocol.equals("psiphon-only", true) || parsedInit.mode.equals("psiphon-only", true) -> "psiphon-only"
                parsedInit.protocol in listOf("warp-psiphon", "psiphon", "cfon", "oblivion") && parsedInit.mode.equals("wg", true) -> "warp-psiphon"
                parsedInit.protocol in listOf("warp-psiphon", "psiphon", "cfon", "oblivion") -> "masque-psiphon"
                else -> "off"
            }
        )
    }

    var selectedWarpIdentity by remember { mutableStateOf(AetherKeyIdentity.MASQUE) }
    var apiAddressOpt by remember { mutableStateOf("Default") }
    var apiSniOpt by remember { mutableStateOf("Default") }
    var apiHostOpt by remember { mutableStateOf("Default") }
    var fragmentApiClientHello by remember { mutableStateOf(true) }
    var echApiEnabled by remember { mutableStateOf(false) }
    var echDomainOpt by remember { mutableStateOf("cloudflare-ech.com") }

    val savedScanOpts = remember { AetherBridge.getSavedScanOptions(context) }
    var aetherScanMode by remember {
        mutableStateOf(parsedInit.path.takeIf { it in AetherBridge.SCAN_MODES } ?: savedScanOpts.scanMode)
    }
    var aetherObscurity by remember {
        mutableStateOf(parsedInit.shortId.takeIf { it in AetherBridge.OBSCURITY_MODES } ?: savedScanOpts.obscurity)
    }
    var aetherIpVersion by remember {
        mutableStateOf(parsedInit.host.takeIf { it in AetherBridge.IP_VERSIONS } ?: savedScanOpts.ipVersion)
    }
    var innerPrivKey by remember { mutableStateOf(parsedInit.hy2ObfsPassword) }
    var isScanningClf by remember { mutableStateOf(false) }
    var discoveredEndpoints by remember { mutableStateOf<List<Pair<String, Long>>>(emptyList()) }
    var discoveredCleanIps by remember { mutableStateOf<List<Pair<String, Long>>>(emptyList()) }
    var serverlessSelectedCdns by remember { mutableStateOf(setOf("cloudflare")) }
    var testCleanIpOnConfig by remember { mutableStateOf(true) }

    // Psiphon CDN Fronting, Edge Lists, Bundled Server List & Scanner states
    var psiphonStartBundled by remember {
        mutableStateOf(
            if (parsedInit.protocol.equals("psiphon-only", true)) {
                parsedInit.allowInsecure || !parsedInit.path.equals("fetch-first", true)
            } else true
        )
    }
    var psiphonSelectedCdnLists by remember {
        mutableStateOf(
            if (parsedInit.protocol.equals("psiphon-only", true)) {
                parsedInit.shortId.split(",").map { it.trim().lowercase() }.filter { it.isNotEmpty() }.toSet()
            } else emptySet()
        )
    }
    var psiphonFrontingIpsText by remember {
        mutableStateOf(if (parsedInit.protocol.equals("psiphon-only", true)) parsedInit.host else "")
    }
    var psiphonBindPortText by remember {
        mutableStateOf(if (parsedInit.protocol.equals("psiphon-only", true) && parsedInit.port in 1024..65535) parsedInit.port.toString() else "10820")
    }
    var psiphonBindHostText by remember {
        mutableStateOf(if (parsedInit.protocol.equals("psiphon-only", true) && parsedInit.server.isNotBlank()) parsedInit.server else "127.0.0.1")
    }
    var psiphonModeText by remember {
        mutableStateOf(if (parsedInit.protocol.equals("psiphon-only", true) && parsedInit.serviceName.isNotBlank()) parsedInit.serviceName else "auto")
    }
    var psiphonEntriesText by remember {
        mutableStateOf(if (parsedInit.protocol.equals("psiphon-only", true) && parsedInit.path.isNotBlank()) parsedInit.path else "shipped-list")
    }
    var isScanningPsiphonCdn by remember { mutableStateOf(false) }

    var serverlessDoh by remember {
        mutableStateOf(
            if (parsedInit.protocol in listOf("serverless", "iran-serverless") && parsedInit.host.startsWith("https", true)) parsedInit.host
            else "https://8.8.8.8/dns-query"
        )
    }
    var serverlessUdpNoise by remember {
        mutableStateOf(if (parsedInit.protocol in listOf("serverless", "iran-serverless")) parsedInit.allowInsecure else false)
    }
    var mitmEngineMode by remember {
        mutableStateOf(
            if (parsedInit.protocol in listOf("domainfronting", "df", "mitm", "mitm-df") && parsedInit.mode.equals("local-proxy", true)) {
                "local-proxy"
            } else "xray-mitm"
        )
    }
    var mitmCdnPreset by remember {
        mutableStateOf(
            if (parsedInit.protocol in listOf("domainfronting", "df", "mitm", "mitm-df")) parsedInit.spiderX.ifBlank { "all" } else "all"
        )
    }
    var hasMitmCertReady by remember { mutableStateOf(MitmCertManager.hasValidCertPair(context)) }

    val importMitmCertLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri?.let { picked ->
            scope.launch {
                val (ok, ready) = withContext(Dispatchers.IO) {
                    val imported = MitmCertManager.importCertOrKey(context, picked, isPrivateKey = false)
                    imported to MitmCertManager.hasValidCertPair(context)
                }
                if (ok) {
                    hasMitmCertReady = ready
                    testResultText = if (isFa) "✓ فایل mycert.crt با موفقیت وارد شد" else "✓ Imported mycert.crt successfully"
                }
            }
        }
    }
    val importMitmKeyLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri?.let { picked ->
            scope.launch {
                val (ok, ready) = withContext(Dispatchers.IO) {
                    val imported = MitmCertManager.importCertOrKey(context, picked, isPrivateKey = true)
                    imported to MitmCertManager.hasValidCertPair(context)
                }
                if (ok) {
                    hasMitmCertReady = ready
                    testResultText = if (isFa) "✓ فایل mycert.key با موفقیت وارد شد" else "✓ Imported mycert.key successfully"
                }
            }
        }
    }
    // Clean top-level protocol list (MASQUE-HTTP/2, WARP-MASQUE(H3), MasterDnsVPN removed; Psiphon moved inside Aether)
    val protocolList = listOf(
        "vless" to "VLESS",
        "vmess" to "VMess",
        "trojan" to "Trojan",
        "hysteria2" to "Hysteria2",
        "tuic" to "TUICv5",
        "shadowsocks" to "Shadowsocks",
        "aether" to if (isFa) "Aether (هسته هوشمند)" else "Aether",
        "warp" to "WARP",
        "wireguard" to "WireGuard",
        "amneziawg" to "AmneziaWG",
        "openvpn" to "OpenVPN (.ovpn)",
        "stormdns" to "StormDNS",
        "dnstt" to "DNSTT",
        "vaydns" to "VayDNS",
        "slipstream" to "Slipstream",
        "serverless" to if (isFa) "بدون سرور (ایران)" else "Serverless (Iran)",
        "domainfronting" to "MitM-DomainFronting",
        "ssh3" to "SSH3",
        "trusttunnel" to "TrustTunnel",
        "sudoku" to "Sudoku",
        "calltunnel" to "CallTunnel",
        "gooserelay" to "GooseRelay"
    )

    val transportList = listOf(
        "tcp" to "TCP",
        "ws" to "WebSocket",
        "httpupgrade" to "HTTPUpgrade",
        "xhttp" to "xHTTP",
        "xdrive" to "XDRIVE",
        "grpc" to "gRPC",
        "kcp" to "mKCP",
        "quic" to "QUIC"
    )

    fun scanModeLabel(m: String): String = if (!isFa) m else when (m) {
        "Fast" -> "سریع"
        "Validated" -> "تاییدشده"
        else -> "معمولی"
    }

    fun obscurityLabel(o: String): String = if (!isFa) o else when (o) {
        "Automatic" -> "خودکار"
        "Firewall" -> "فایروال"
        "GosHit" -> "گوشیت"
        else -> "معمولی"
    }

    @Composable
    fun tfColors() = OutlinedTextFieldDefaults.colors(
        focusedTextColor = AppTheme.GrayLight,
        unfocusedTextColor = AppTheme.GrayLight,
        focusedBorderColor = Color(0xFF2DD4BF),
        unfocusedBorderColor = AppTheme.BorderSubtle
    )

    val isUnifiedAetherView = protocol in listOf(
        "aether", "gool", "tor-only", "aether-tor", "warp-tor", "psiphon-only", "warp-psiphon", "psiphon", "cfon", "oblivion", "masque", "masque-h2", "masque-http2", "masque2", "warp-masque"
    )
    val isStandaloneWarp = protocol == "warp"
    val isDnsFamily = com.example.vpnclient.core.DnsTunnelLocalProxy.isDnsTunnelProtocol(protocol)
    val isServerlessDfFamily = protocol in listOf("serverless", "iran-serverless", "domainfronting", "df", "mitm", "mitm-df")
    val isAwgView = protocol in listOf("amneziawg", "awg")
    val isOpenVpnView = protocol in listOf("openvpn", "ovpn")
    val isWgFamily = protocol in listOf("wireguard", "wg")
    val isHy2TuicFamily = protocol in listOf("hysteria2", "hy2", "hysteria", "tuic", "tuicv5")

    fun effectiveProtocolForSave(): String {
        if (!isUnifiedAetherView) return protocol
        return when (aetherPsiphonType) {
            "psiphon-only" -> "psiphon-only"
            "warp-psiphon", "masque-psiphon" -> "warp-psiphon"
            else -> if (protocol in listOf("psiphon-only", "warp-psiphon")) "aether" else protocol
        }
    }

    fun buildCurrentParsed(): ParsedConfig {
        if (isUnifiedAetherView) {
            return aetherForm.toParsedConfig(parsedInit)
        }
        val targetProto = effectiveProtocolForSave()
        val isPsiphonOnlyEffective = targetProto == "psiphon-only"
        val cleanSrv = if (isPsiphonOnlyEffective) {
            psiphonBindHostText.trim().ifBlank { "127.0.0.1" }
        } else {
            server.trim().let { if (it.isEmpty() && (isUnifiedAetherView || isStandaloneWarp)) "auto" else it }
        }
        val pNum = if (isPsiphonOnlyEffective) {
            psiphonBindPortText.trim().toIntOrNull()?.takeIf { it in 1024..65535 } ?: 10820
        } else {
            portText.trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: if (cleanSrv == "auto") 0 else 443
        }
        val mtuNum = wgMtuText.toIntOrNull()?.coerceIn(1280, 1500) ?: 1280
        val keepAliveNum = AmneziaConfigDecoder.pickRangeInt(wgKeepAliveText, 25).coerceIn(5, 300)
        return parsedInit.copy(
            protocol = targetProto,
            name = name.trim().ifBlank { if (cleanSrv == "auto") "${targetProto.uppercase()} (Auto-Scan)" else "${targetProto.uppercase()}-$cleanSrv" },
            server = cleanSrv,
            port = pNum,
            uuid = uuidOrKey.trim().let { if (it.isBlank() && (isUnifiedAetherView || isStandaloneWarp)) AetherBridge.generateKeyPairBase64().first else it },
            encryption = when (targetProto) {
                "vless" -> passOrEnc.trim().ifBlank { "none" }
                "vmess" -> passOrEnc.trim().ifBlank { "auto" }
                "shadowsocks", "ss" -> passOrEnc.trim().ifBlank { "chacha20-ietf-poly1305" }
                else -> passOrEnc.trim().ifBlank { "none" }
            },
            flow = flow.trim(),
            hy2Obfs = if (targetProto in listOf("hysteria2", "hy2") && passOrEnc.isNotBlank()) "salamander" else "",
            hy2ObfsPassword = if (isUnifiedAetherView) innerPrivKey.trim() else passOrEnc.trim(),
            hy2PortHopping = hy2PortHopping.trim(),
            hy2UpMbps = hy2UpMbpsText.toIntOrNull()?.coerceIn(1, 10000) ?: 100,
            hy2DownMbps = hy2DownMbpsText.toIntOrNull()?.coerceIn(1, 10000) ?: 100,
            networkType = networkType,
            security = security,
            sni = sni.trim(),
            host = when {
                isPsiphonOnlyEffective -> psiphonFrontingIpsText.trim()
                targetProto in listOf("serverless", "iran-serverless") -> serverlessDoh.trim().ifBlank { "https://8.8.8.8/dns-query" }
                targetProto == "aether" -> aetherIpVersion
                DnsTunnelLocalProxy.isDnsTunnelProtocol(targetProto) -> DnsTunnelLocalProxy.formatResolversForDnsTunnel(hostHeader)
                else -> hostHeader.trim()
            },
            path = when {
                isPsiphonOnlyEffective -> if (psiphonStartBundled) psiphonEntriesText.trim().ifBlank { "shipped-list" } else "fetch-first"
                targetProto == "aether" -> aetherScanMode
                else -> path.trim()
            },
            serviceName = when {
                isPsiphonOnlyEffective -> psiphonModeText.trim().ifBlank { "auto" }
                isDnsFamily || targetProto in listOf("warp-psiphon", "tuic", "serverless", "iran-serverless", "domainfronting", "df", "mitm", "mitm-df") -> seedOrUdpMode.trim()
                else -> serviceNameField.trim()
            },
            alpn = alpn.trim(),
            fingerPrint = fingerPrint.trim().ifBlank { if (isUnifiedAetherView) "firefox" else "chrome" },
            ech = ech.trim(),
            allowInsecure = when { isPsiphonOnlyEffective -> psiphonStartBundled; targetProto in listOf("serverless", "iran-serverless") -> serverlessUdpNoise; else -> allowInsecure },
            mode = when {
                isPsiphonOnlyEffective -> "psiphon-only"
                aetherPsiphonType == "warp-psiphon" -> "wg"
                aetherPsiphonType == "masque-psiphon" -> "masque-h2"
                targetProto in listOf("domainfronting", "df", "mitm", "mitm-df") -> mitmEngineMode
                else -> modeOrHeader.trim().ifBlank { if (targetProto == "aether") "masque-h2" else "" }
            },
            publicKey = if ((isUnifiedAetherView || isStandaloneWarp) && publicKey.isBlank()) "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" else publicKey.trim(),
            shortId = when {
                isPsiphonOnlyEffective -> psiphonSelectedCdnLists.joinToString(",")
                targetProto == "aether" -> aetherObscurity
                else -> shortId.trim()
            },
            spiderX = when {
                targetProto in listOf("warp-psiphon", "psiphon-only") -> spiderX.trim().ifBlank { if (targetProto == "warp-psiphon") "DE" else "" }
                targetProto in listOf("domainfronting", "df", "mitm", "mitm-df") -> mitmCdnPreset.ifBlank { "all" }
                else -> spiderX.trim()
            },
            wgLocalAddress = wgAddress.trim().ifBlank { "172.16.0.2/32" },
            wgPresharedKey = wgPresharedKey.trim(),
            wgReserved = wgReserved.trim(),
            wgMtu = mtuNum,
            wgKeepAlive = keepAliveNum,
            awgJc = awgState.jc.toIntOrNull() ?: 4,
            awgJmin = awgState.jmin.toIntOrNull() ?: 40,
            awgJmax = awgState.jmax.toIntOrNull() ?: 70,
            awgS1 = awgState.s1.toIntOrNull() ?: 0,
            awgS2 = awgState.s2.toIntOrNull() ?: 0,
            awgS3 = awgState.s3.toIntOrNull() ?: 0,
            awgS4 = awgState.s4.toIntOrNull() ?: 0,
            awgH1 = AmneziaConfigDecoder.parseHeaderLong(awgState.h1, 1L),
            awgH2 = AmneziaConfigDecoder.parseHeaderLong(awgState.h2, 2L),
            awgH3 = AmneziaConfigDecoder.parseHeaderLong(awgState.h3, 3L),
            awgH4 = AmneziaConfigDecoder.parseHeaderLong(awgState.h4, 4L),
            awgH1Max = AmneziaConfigDecoder.parseHeaderMaxLong(awgState.h1, 1L),
            awgH2Max = AmneziaConfigDecoder.parseHeaderMaxLong(awgState.h2, 2L),
            awgH3Max = AmneziaConfigDecoder.parseHeaderMaxLong(awgState.h3, 3L),
            awgH4Max = AmneziaConfigDecoder.parseHeaderMaxLong(awgState.h4, 4L),
            awgI1 = awgState.i1.trim(),
            awgI2 = awgState.i2.trim(),
            awgI3 = awgState.i3.trim(),
            awgI4 = awgState.i4.trim(),
            awgI5 = awgState.i5.trim(),
            awgHeaderProtectionKey = awgState.hpk.trim(),
            awgRandomTrailers = awgState.randomTrailers,
            awgContentPaddingAddition = awgState.cpa.trim(),
            awgRekeyAfterTime = awgState.rat.trim(),
            awgRekeyTimeout = awgState.rto.trim(),
            awgRejectAfterTime = awgState.rjt.trim(),
            awgKeepaliveTimeout = awgState.kat.trim(),
            awgMaxHandshakeAttempts = awgState.mha.trim(),
            awgPersistentKeepaliveRange = if (wgKeepAliveText.contains("-")) wgKeepAliveText.trim() else "",
            awgDisableCookies = awgState.disableCookies,
            finalMaskJson = if (isUnifiedAetherView) finalMaskJson.trim() else "",
            cipherSuites = cipherSuites.trim(),
            curvePreferences = curvePreferences.trim(),
            enableSessionResumption = enableSessionResumption,
            dialMode = if (isUnifiedAetherView) dialMode.trim() else "",
            tcpUserTimeout = tcpUserTimeoutText.trim().toIntOrNull()?.coerceIn(0, 120000) ?: 0,
            acceptProxyProtocol = acceptProxyProtocol,
            tcpHeaderType = tcpHeaderType,
            httpMethod = httpMethod.trim().ifBlank { "GET" },
            sockoptTcpNoDelay = sockoptTcpNoDelay,
            sockoptTcpFastOpen = sockoptTcpFastOpen,
            sockoptTcpMptcp = sockoptTcpMptcp,
            sockoptKeepAliveIdle = sockoptKeepAliveIdleText.trim().toIntOrNull()?.coerceIn(0, 7200) ?: 0,
            sockoptDomainStrategy = sockoptDomainStrategy.trim(),
            tcpMaskType = tcpMaskType.trim().ifBlank { "none" },
            tcpMaskLength = tcpMaskLength.trim().ifBlank { "10-20" },
            tcpMaskInterval = tcpMaskInterval.trim().ifBlank { "10-20" },
            aetherTorMode = if (isUnifiedAetherView) aetherTorMode else "off",
            aetherTorBridgeMode = if (isUnifiedAetherView) aetherTorBridgeMode else "auto",
            aetherTorBridges = if (isUnifiedAetherView) aetherTorBridgesText.trim() else "",
            ovpnRawProfile = ovpnRawText.trim(),
            ovpnUsername = ovpnUser.trim(),
            ovpnPassword = ovpnPass,
            ovpnProto = ovpnProto.trim().lowercase().ifBlank { "udp" },
            ovpnCipher = ovpnCipher.trim().uppercase().ifBlank { "AES-256-GCM" },
            ovpnTlsMode = ovpnTlsMode.trim().lowercase().ifBlank { "none" },
            ovpnKeyDirection = ovpnKeyDir,
            chainProxyUri = chainUri.trim()
        )
    }

    @Composable
    fun ExitNodeFinalMaskSection() {
        val fmArrowDeg by animateFloatAsState(
            targetValue = if (showFinalMaskPanel) 180f else 0f,
            animationSpec = tween(200),
            label = "fmArrowDeg"
        )
        Surface(
            color = if (AppTheme.isLight) Color(0xFFF5F5F5) else Color(0xFF010B13),
            shape = RoundedCornerShape(10.dp),
            border = androidx.compose.foundation.BorderStroke(
                0.9.dp,
                if (showFinalMaskPanel || finalMaskJson.isNotBlank()) Color(0xFF2DD4BF) else Color(0xFF0F766E)
            ),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { showFinalMaskPanel = !showFinalMaskPanel }
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (isFa) "ماسک خروجی (Exit-node finalMask Raw JSON)" else "Exit-node finalMask (Raw JSON Format)",
                            color = Color(0xFF2DD4BF),
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                        Text(
                            text = "[FinalMaskObject] • $selectedFinalMaskPreset",
                            color = AppTheme.GrayMuted,
                            fontSize = 9.5.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                    Icon(
                        Icons.Default.KeyboardArrowDown,
                        contentDescription = "Expand",
                        tint = Color(0xFF2DD4BF),
                        modifier = Modifier.size(20.dp).rotate(fmArrowDeg)
                    )
                }

                AnimatedVisibility(
                    visible = showFinalMaskPanel,
                    enter = expandVertically(tween(180)) + fadeIn(tween(150)),
                    exit = shrinkVertically(tween(150)) + fadeOut(tween(120))
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(start = 10.dp, end = 10.dp, bottom = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val fmPresets = listOf(
                            "Default" to (if (isFa) "پیش‌فرض (Default)" else "Default"),
                            "tlshello-0-len" to "tlshello-0-len (0-104-1-0-0-114-1-1-11)",
                            "tlshello-6-98" to "tlshello (6-98-1-0-0-114-1-1-11)",
                            "udp-noise" to "udp-noise (rnd-24-1200-1230)",
                            "merge" to "Merge (TCP + UDP)"
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                            fmPresets.forEach { (pKey, pLabel) ->
                                val isSel = selectedFinalMaskPreset == pKey
                                Surface(
                                    color = if (isSel) Color(0xFF024F4D) else AppTheme.SurfaceDark,
                                    shape = RoundedCornerShape(7.dp),
                                    border = androidx.compose.foundation.BorderStroke(0.8.dp, if (isSel) Color(0xFF2DD4BF) else AppTheme.BorderSubtle),
                                    modifier = Modifier.fillMaxWidth().clickable {
                                        selectedFinalMaskPreset = pKey
                                        notifyCustomChange("FinalMask: $pLabel")
                                        finalMaskJson = when (pKey) {
                                            "Default" -> ""
                                            "tlshello-0-len" -> ConfigParser.FM_TLSHELLO_0_LEN
                                            "tlshello-6-98" -> ConfigParser.FM_TLSHELLO_6_98
                                            "udp-noise" -> ConfigParser.FM_UDP_NOISE
                                            "merge" -> {
                                                val baseTcp = if (finalMaskJson.contains("\"tcp\"")) finalMaskJson else ConfigParser.FM_TLSHELLO_0_LEN
                                                val addUdp = if (finalMaskJson.contains("\"udp\"")) finalMaskJson else ConfigParser.FM_UDP_NOISE
                                                ConfigParser.mergeFinalMaskJson(baseTcp, addUdp)
                                            }
                                            else -> finalMaskJson
                                        }
                                    }
                                ) {
                                    Text(
                                        text = pLabel,
                                        color = if (isSel) Color.White else AppTheme.GrayLight,
                                        fontSize = 10.5.sp,
                                        fontWeight = FontWeight.Bold,
                                        fontFamily = FontFamily.Monospace,
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp)
                                    )
                                }
                            }
                        }

                        OutlinedTextField(
                            value = finalMaskJson,
                            onValueChange = {
                                finalMaskJson = it
                                selectedFinalMaskPreset = if (it.isBlank()) "Default" else "custom"
                            },
                            label = { Text("[FinalMaskObject] Raw JSON", fontSize = 10.sp) },
                            minLines = 3,
                            maxLines = 8,
                            textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 10.sp),
                            modifier = Modifier.fillMaxWidth(),
                            colors = tfColors()
                        )
                    }
                }
            }
        }
    }

    @Composable
    fun RenderAetherSection() {
        AetherConfigEditorSection(
            form = aetherForm,
            baseParsed = parsedInit,
            onStatus = { testResultText = it },
            onNotify = { notifyCustomChange(it) }
        )
    }
    @Composable
    fun RenderDnsTunnelSection() {

                        // ================= DNS TUNNEL FAMILY (StormDNS / WhiteDNS / MasterDNS / DNSTT) =================
                        var cfNsStatusText by remember { mutableStateOf("") }
                        val dnsValidation = remember(protocol, server, hostHeader, publicKey, passOrEnc) {
                            DnsTunnelLocalProxy.validateDnsTunnelConfig(buildCurrentParsed())
                        }
                        LaunchedEffect(server, isDnsFamily) {
                            if (isDnsFamily && server.contains(".")) {
                                val res = withContext(Dispatchers.IO) { DnsTunnelLocalProxy.checkCloudflareNsRecord(server, 2400) }
                                cfNsStatusText = res
                            } else {
                                cfNsStatusText = ""
                            }
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text(if (isFa) "نام کانفیگ" else "Remarks / Name", fontSize = 10.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                            OutlinedTextField(value = portText, onValueChange = { portText = it.filter { c -> c.isDigit() }.take(5) }, label = { Text(if (isFa) "پورت" else "Port", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.width(86.dp), colors = tfColors())
                        }
                        OutlinedTextField(value = server, onValueChange = { server = it }, label = { Text(if (isFa) "دامنه تانل (Cloudflare NS Domain)" else "Tunnel Domain (Cloudflare NS Domain)", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                        if (cfNsStatusText.isNotBlank()) {
                            Surface(
                                color = if (cfNsStatusText.startsWith("✓")) Color(0x1A10B981) else Color(0x1AF59E0B),
                                shape = RoundedCornerShape(7.dp),
                                border = androidx.compose.foundation.BorderStroke(0.7.dp, if (cfNsStatusText.startsWith("✓")) Color(0xFF34D399) else Color(0xFFFBBF24)),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = cfNsStatusText,
                                    color = if (cfNsStatusText.startsWith("✓")) Color(0xFF4ADE80) else Color(0xFFFDE68A),
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                                )
                            }
                        }
                        OutlinedTextField(
                            value = hostHeader,
                            onValueChange = { hostHeader = it },
                            label = { Text(if (isFa) "سرورهای DNS (فرمت استاندارد: 8.8.8.8:53,1.1.1.1:53)" else "DNS Resolver(s) (Format: 8.8.8.8:53,1.1.1.1:53)", fontSize = 10.sp) },
                            placeholder = { Text("8.8.8.8:53,1.1.1.1:53", fontSize = 10.sp) },
                            trailingIcon = {
                                Surface(
                                    color = Color(0xFF024F4D),
                                    shape = RoundedCornerShape(5.dp),
                                    modifier = Modifier
                                        .padding(end = 6.dp)
                                        .clickable {
                                            hostHeader = DnsTunnelLocalProxy.formatResolversForDnsTunnel(hostHeader)
                                            notifyCustomChange(if (isFa) "فرمت به IP:53 استاندارد شد" else "Formatted as IP:53,IP2:53")
                                        }
                                ) {
                                    Text(":53", color = Color(0xFF99F6E4), fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 6.dp, vertical = 3.dp))
                                }
                            },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            colors = tfColors()
                        )
                        // Deep DNS Tunneling Scanner Card (StormDNS / MasterDNS / DNSTT / VayDNS / Slipstream)
                        var showDeepDnsScanner by remember { mutableStateOf(protocol in listOf("stormdns", "storm", "sdns", "cottendns", "whitedns", "soar")) }
                        var isScanningDns by remember { mutableStateOf(false) }
                        var dnsScanScope by remember { mutableStateOf("Deep") }
                        var dnsCustomPoolText by remember { mutableStateOf("") }
                        var dnsScanStatusText by remember { mutableStateOf("") }
                        var discoveredDnsNodes by remember { mutableStateOf<List<com.example.vpnclient.core.DeepDnsNode>>(emptyList()) }
                        Surface(
                            color = if (AppTheme.isLight) Color(0xFFF5F5F5) else Color(0xFF010B13),
                            shape = RoundedCornerShape(10.dp),
                            border = androidx.compose.foundation.BorderStroke(0.9.dp, if (showDeepDnsScanner) Color(0xFF2DD4BF) else Color(0xFF0F766E)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.fillMaxWidth()) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable { showDeepDnsScanner = !showDeepDnsScanner }
                                        .padding(horizontal = 12.dp, vertical = 9.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = if (isFa) "📡 اسکنر عمیق DNS مخصوص DNS Tunneling" else "📡 Deep DNS Tunneling Scanner (IP:53)",
                                            color = Color(0xFF2DD4BF),
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.ExtraBold
                                        )
                                        Text(
                                            text = if (isFa) "تست EDNS0 + ضد مسمومیت + ارسال بسته Base32 روی دامنه (خروجی: IP:53,IP:53)" else "Tests Anti-Poisoning + EDNS0 + Base32 QNAME (Output: 8.8.8.8:53,1.1.1.1:53)",
                                            color = AppTheme.GrayMuted,
                                            fontSize = 9.sp
                                        )
                                    }
                                    Icon(Icons.Default.KeyboardArrowDown, contentDescription = null, tint = Color(0xFF2DD4BF), modifier = Modifier.size(19.dp))
                                }
                                AnimatedVisibility(visible = showDeepDnsScanner) {
                                    Column(
                                        modifier = Modifier.fillMaxWidth().padding(start = 10.dp, end = 10.dp, bottom = 10.dp),
                                        verticalArrangement = Arrangement.spacedBy(7.dp)
                                    ) {
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            listOf(
                                                "Fast" to (if (isFa) "سریع (۴۰ DNS)" else "Fast (40)"),
                                                "Deep" to (if (isFa) "عمیق (۱۱۰+ DNS)" else "Deep (110+)"),
                                                "Custom" to (if (isFa) "رنج/لیست دلخواه" else "Custom CIDR/IP")
                                            ).forEach { (scKey, scLbl) ->
                                                val isSel = dnsScanScope == scKey
                                                Surface(
                                                    color = if (isSel) Color(0xFF024F4D) else AppTheme.SurfaceDark,
                                                    shape = RoundedCornerShape(6.dp),
                                                    border = androidx.compose.foundation.BorderStroke(0.8.dp, if (isSel) Color(0xFF2DD4BF) else AppTheme.BorderSubtle),
                                                    modifier = Modifier.weight(1f).clickable {
                                                        dnsScanScope = scKey
                                                        notifyCustomChange("DNS Scan Scope: $scLbl")
                                                    }
                                                ) {
                                                    Text(scLbl, color = if (isSel) Color.White else AppTheme.GrayMuted, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 6.dp))
                                                }
                                            }
                                        }
                                        if (dnsScanScope == "Custom") {
                                            OutlinedTextField(
                                                value = dnsCustomPoolText,
                                                onValueChange = { dnsCustomPoolText = it },
                                                label = { Text(if (isFa) "رنج CIDR یا آی‌پی‌های DNS دلخواه (مثلاً 178.22.122.0/24, 9.9.9.9)" else "Custom CIDRs or DNS IPs (e.g. 178.22.122.0/24, 9.9.9.9)", fontSize = 9.5.sp) },
                                                minLines = 2,
                                                maxLines = 3,
                                                modifier = Modifier.fillMaxWidth(),
                                                colors = tfColors()
                                            )
                                        }
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            Button(
                                                onClick = {
                                                    if (!isScanningDns) {
                                                        isScanningDns = true
                                                        val targetCfg = buildCurrentParsed()
                                                        dnsScanStatusText = if (isFa) "⏳ در حال اسکن عمیق DNS (تست مسمومیت + Base32 روی ${targetCfg.server.ifBlank { "دامنه" }})..." else "⏳ Deep scanning DNS resolvers (EDNS0 + Base32 on ${targetCfg.server})..."
                                                        scope.launch {
                                                            val res = withContext(Dispatchers.IO) {
                                                                DnsTunnelLocalProxy.scanDeepDnsTunnelResolvers(
                                                                    config = targetCfg,
                                                                    scanScope = dnsScanScope,
                                                                    customCandidates = dnsCustomPoolText
                                                                )
                                                            }
                                                            isScanningDns = false
                                                            discoveredDnsNodes = res.nodes
                                                            dnsScanStatusText = res.summaryMessage
                                                            if (res.nodes.isNotEmpty()) {
                                                                hostHeader = res.formattedResolvers
                                                                notifyCustomChange(if (isFa) "${res.nodes.size} DNS سالم اعمال شد" else "Applied clean DNS list")
                                                            }
                                                        }
                                                    }
                                                },
                                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                                shape = RoundedCornerShape(8.dp),
                                                modifier = Modifier.weight(1.3f)
                                            ) {
                                                Text(
                                                    text = if (isScanningDns) (if (isFa) "⏳ در حال اسکن عمیق..." else "⏳ Deep Scanning...") else (if (isFa) "🔍 شروع اسکن عمیق DNS" else "🔍 Run Deep DNS Scan"),
                                                    color = Color.White,
                                                    fontSize = 10.5.sp,
                                                    fontWeight = FontWeight.ExtraBold
                                                )
                                            }
                                            if (discoveredDnsNodes.isNotEmpty()) {
                                                Button(
                                                    onClick = {
                                                        val topFormatted = discoveredDnsNodes.take(5).joinToString(",") { it.endpoint }
                                                        hostHeader = topFormatted
                                                        val cm = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                                                        cm.setPrimaryClip(android.content.ClipData.newPlainText("DNS Resolvers", topFormatted))
                                                        notifyCustomChange(if (isFa) "۵ سرور برتر جای‌گذاری و کپی شد" else "Top 5 DNS copied & applied")
                                                    },
                                                    colors = ButtonDefaults.buttonColors(containerColor = if (AppTheme.isLight) Color(0xFFE3E8E5) else Color(0xFF051421)),
                                                    shape = RoundedCornerShape(8.dp),
                                                    modifier = Modifier.weight(0.8f)
                                                ) {
                                                    Text(if (isFa) "اعمال ۵ برتر" else "Apply Top 5", color = Color(0xFF2DD4BF), fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                                }
                                            }
                                        }
                                        if (dnsScanStatusText.isNotBlank()) {
                                            Text(
                                                text = dnsScanStatusText,
                                                color = if (dnsScanStatusText.startsWith("✓")) Color(0xFF4ADE80) else if (dnsScanStatusText.startsWith("✗")) Color(0xFFFCA5A5) else Color(0xFF99F6E4),
                                                fontSize = 9.5.sp,
                                                fontFamily = FontFamily.Monospace,
                                                fontWeight = FontWeight.Bold
                                            )
                                        }
                                        if (discoveredDnsNodes.isNotEmpty()) {
                                            Text(
                                                text = if (isFa) "DNSهای تاییدشده (برای افزودن/حذف در لیست لمس کنید):" else "Verified Tunnel-Safe DNS (tap to toggle in list):",
                                                color = AppTheme.GrayMuted,
                                                fontSize = 9.sp
                                            )
                                            Row(
                                                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                                                horizontalArrangement = Arrangement.spacedBy(5.dp)
                                            ) {
                                                discoveredDnsNodes.forEach { dNode ->
                                                    val currentList = DnsTunnelLocalProxy.parseResolverEntries(hostHeader)
                                                    val isIncluded = currentList.contains(dNode.endpoint)
                                                    Surface(
                                                        color = if (isIncluded) Color(0xFF024F4D) else AppTheme.SurfaceDark,
                                                        shape = RoundedCornerShape(6.dp),
                                                        border = androidx.compose.foundation.BorderStroke(
                                                            0.8.dp,
                                                            if (isIncluded) Color(0xFF2DD4BF) else if (dNode.tunnelVerified) Color(0xFF34D399) else AppTheme.BorderSubtle
                                                        ),
                                                        modifier = Modifier.clickable {
                                                            val mutable = DnsTunnelLocalProxy.parseResolverEntries(hostHeader).toMutableList()
                                                            if (mutable.contains(dNode.endpoint)) {
                                                                if (mutable.size > 1) mutable.remove(dNode.endpoint)
                                                            } else {
                                                                mutable.add(dNode.endpoint)
                                                            }
                                                            hostHeader = mutable.joinToString(",")
                                                            notifyCustomChange("DNS: $hostHeader")
                                                        }
                                                    ) {
                                                        Text(
                                                            text = "${if (isIncluded) "✓ " else ""}${dNode.endpoint} • ${dNode.rttMs}ms [${dNode.statusTag}]",
                                                            color = if (isIncluded) Color.White else if (dNode.tunnelVerified) Color(0xFF4ADE80) else Color(0xFF2DD4BF),
                                                            fontSize = 9.sp,
                                                            fontWeight = FontWeight.Bold,
                                                            fontFamily = FontFamily.Monospace,
                                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp)
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        OutlinedTextField(
                            value = publicKey,
                            onValueChange = { publicKey = it },
                            label = {
                                Text(
                                    when (protocol) {
                                        "masterdns", "masterdnsvpn", "stormdns", "cottendns" -> if (isFa) "کلید رمزنگاری (mkey / ENCRYPTION_KEY)" else "Encryption Key (ENCRYPTION_KEY / mkey)"
                                        "slipstream" -> if (isFa) "پین گواهی یا کلید Slipstream (اختیاری)" else "Slipstream Cert Pin / Key (optional)"
                                        else -> if (isFa) "کلید عمومی سرور (Hex / Base64)" else "Server Public Key (64-char Hex / Base64)"
                                    },
                                    fontSize = 10.sp
                                )
                            },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            colors = tfColors()
                        )
                        if (dnsValidation.errors.isNotEmpty() || dnsValidation.warnings.isNotEmpty()) {
                            val isErr = dnsValidation.errors.isNotEmpty()
                            val msgText = (dnsValidation.errors + dnsValidation.warnings).joinToString(" • ")
                            Surface(
                                color = if (isErr) Color(0x1FEF4444) else Color(0x1AF59E0B),
                                shape = RoundedCornerShape(7.dp),
                                border = androidx.compose.foundation.BorderStroke(0.7.dp, if (isErr) Color(0xFFF87171) else Color(0xFFFBBF24)),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = "${if (isErr) "✗" else "⚠"} $msgText",
                                    color = if (isErr) Color(0xFFFCA5A5) else Color(0xFFFDE68A),
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                                )
                            }
                        }
                        Text(if (isFa) "روش انتقال و نوع رکورد DNS (پشتیبانی از NS کلودفلر)" else "DNS Transport & Record Type (Cloudflare NS Supported)", color = Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.Bold)
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("udp" to "UDP :53", "doh" to "DoH", "dot" to "DoT :853", "tcp" to "TCP").forEach { (mKey, mLabel) ->
                                val isSel = modeOrHeader.lowercase() == mKey
                                Surface(color = if (isSel) Color(0xFF024F4D) else AppTheme.SurfaceDark, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (isSel) Color(0xFF2DD4BF) else AppTheme.BorderSubtle), modifier = Modifier.weight(1f).clickable { modeOrHeader = mKey; notifyCustomChange("DNS Transport: $mLabel") }) {
                                    Text(mLabel, color = if (isSel) Color.White else AppTheme.GrayMuted, fontSize = 10.5.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(vertical = 6.dp), textAlign = TextAlign.Center)
                                }
                            }
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                            listOf("ns" to "NS (CF)", "txt" to "TXT", "cname" to "CNAME", "a" to "A", "srv" to "SRV").forEach { (rKey, rLabel) ->
                                val curRType = seedOrUdpMode.lowercase().let {
                                    when (it) {
                                        "2", "ns" -> "ns"
                                        "16", "txt" -> "txt"
                                        "5", "cname" -> "cname"
                                        "1", "a" -> "a"
                                        "33", "srv" -> "srv"
                                        else -> it
                                    }
                                }
                                val isSel = curRType == rKey
                                Surface(color = if (isSel) Color(0xFF024F4D) else AppTheme.SurfaceDark, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (isSel) Color(0xFF2DD4BF) else AppTheme.BorderSubtle), modifier = Modifier.weight(1f).clickable { seedOrUdpMode = rKey; notifyCustomChange("Record Type: $rLabel") }) {
                                    Text(rLabel, color = if (isSel) Color.White else AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(vertical = 6.dp), textAlign = TextAlign.Center)
                                }
                            }
                        }
                        if (protocol in listOf("masterdns", "masterdnsvpn", "mdns", "stormdns", "storm", "sdns", "cottendns", "whitedns", "soar", "vaydns")) {
                            Text(if (isFa) "روش رمزنگاری (Encryption)" else "Encryption (None / XOR / ChaCha20 / AES-GCM)", color = Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.Bold)
                            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf("0" to (if (isFa) "بدون رمز" else "None"), "1" to "XOR", "2" to "ChaCha20", "3" to "AES-128", "4" to "AES-192", "5" to "AES-256").forEach { (eCode, eLabel) ->
                                    val curCode = DnsTunnelLocalProxy.normalizeEncryptionCode(passOrEnc).toString()
                                    val isSel = curCode == eCode
                                    Surface(color = if (isSel) Color(0xFF024F4D) else AppTheme.SurfaceDark, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (isSel) Color(0xFF2DD4BF) else AppTheme.BorderSubtle), modifier = Modifier.clickable { passOrEnc = eCode; notifyCustomChange("Encryption: $eLabel") }) {
                                        Text(eLabel, color = if (isSel) Color.White else AppTheme.GrayMuted, fontSize = 10.5.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp))
                                    }
                                }
                            }
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Button(
                                onClick = {
                                    if (server.isBlank()) {
                                        testResultText = if (isFa) "✗ لطفاً ابتدا دامنه تانل را وارد کنید" else "✗ Please enter the tunnel domain first"
                                        return@Button
                                    }
                                    cfNsStatusText = if (isFa) "⏳ در حال بررسی رکورد NS کلودفلر..." else "⏳ Verifying Cloudflare NS record..."
                                    scope.launch {
                                        val res = withContext(Dispatchers.IO) { DnsTunnelLocalProxy.checkCloudflareNsRecord(server) }
                                        cfNsStatusText = res
                                        testResultText = res
                                    }
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = if (AppTheme.isLight) Color(0xFFE3E8E5) else Color(0xFF051421)),
                                shape = RoundedCornerShape(8.dp),
                                modifier = Modifier.weight(1.1f)
                            ) {
                                Text(if (isFa) "🔍 بررسی رکورد NS کلودفلر" else "🔍 Verify CF NS", color = Color(0xFF2DD4BF), fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                            }
                            Button(
                                onClick = {
                                    val toml = DnsTunnelLocalProxy.buildClientConfigToml(buildCurrentParsed())
                                    val cm = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                                    cm.setPrimaryClip(android.content.ClipData.newPlainText("client_config.toml", toml))
                                    notifyCustomChange(if (isFa) "client_config.toml کپی شد" else "client_config.toml copied")
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                shape = RoundedCornerShape(8.dp),
                                modifier = Modifier.weight(0.9f)
                            ) {
                                Text(if (isFa) "📋 کپی TOML" else "📋 Copy TOML", color = Color.White, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                            }
                        }

    }

    @Composable
    fun RenderServerlessSection() {

                        val isServerlessOnly = protocol in listOf("serverless", "iran-serverless")

                        // Expanded Real Clean IP & Endpoint Scanner for Serverless & MitM-DomainFronting (Cloudflare, Fastly, Akamai, CloudFront)
                        Surface(
                            color = if (AppTheme.isLight) Color(0xFFF5F5F5) else Color(0xFF010B13),
                            shape = RoundedCornerShape(10.dp),
                            border = androidx.compose.foundation.BorderStroke(0.9.dp, Color(0xFF0F766E)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.fillMaxWidth().padding(10.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                                Text(
                                    text = if (isFa) "📡 اسکنر گسترده آی‌پی تمیز و Endpoint (Cloudflare • Fastly • Akamai)" else "📡 Expanded Clean IP & Endpoint Scanner (Cloudflare • Fastly • Akamai)",
                                    color = Color(0xFF2DD4BF),
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.ExtraBold
                                )
                                Text(
                                    text = if (isFa) "شبکه‌های CDN مورد نظر را برای اسکن زیرشبکه‌های واقعی انتخاب کنید:" else "Select CDN networks to scan real /24 edge subnets:",
                                    color = AppTheme.GrayMuted,
                                    fontSize = 9.5.sp
                                )
                                Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(
                                        "cloudflare" to "Cloudflare",
                                        "fastly" to "Fastly",
                                        "akamai" to "Akamai",
                                        "cloudfront" to "CloudFront",
                                        "bunny" to "Bunny",
                                        "vercel" to "Vercel",
                                        "github" to "GitHub"
                                    ).forEach { (cdnKey, cdnLabel) ->
                                        val isChecked = serverlessSelectedCdns.contains(cdnKey)
                                        KpcModernSelectChip(
                                            label = cdnLabel,
                                            selected = isChecked,
                                            onClick = {
                                                serverlessSelectedCdns = if (isChecked) serverlessSelectedCdns - cdnKey else serverlessSelectedCdns + cdnKey
                                            }
                                        )
                                    }
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text(
                                        text = if (isFa) "🧪 تست مستقیم آی‌پی‌های پیداشده روی همین کانفیگ (Xray)" else "🧪 Test discovered Clean IPs on this Config (Xray)",
                                        color = AppTheme.GrayLight,
                                        fontSize = 10.5.sp,
                                        fontWeight = FontWeight.Medium,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Switch(
                                        checked = testCleanIpOnConfig,
                                        onCheckedChange = { testCleanIpOnConfig = it; notifyCustomChange("Test Clean IP on Config: ${if (it) "ON" else "OFF"}") },
                                        colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF024F4D))
                                    )
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Button(
                                        onClick = {
                                            if (!isScanningPsiphonCdn) {
                                                isScanningPsiphonCdn = true
                                                val activeSet = serverlessSelectedCdns.ifEmpty { setOf("cloudflare", "fastly", "akamai") }
                                                testResultText = if (isFa) "⏳ در حال اسکن چندمرحله‌ای (0% Loss + HTTPing + Colo) روی ${activeSet.joinToString("/").uppercase()}..." else "⏳ Multi-round scanning (0% Loss + HTTPing + Colo) on ${activeSet.joinToString("/").uppercase()}..."
                                                val cfgSnapshot = if (testCleanIpOnConfig) buildCurrentParsed() else null
                                                scope.launch {
                                                    val res = withContext(Dispatchers.IO) {
                                                        PsiphonChainBridge.scanFastCdnFrontingIps(activeSet, server, 900, cfgSnapshot)
                                                    }
                                                    isScanningPsiphonCdn = false
                                                    discoveredCleanIps = res.bestIpsWithRtt
                                                    if (res.bestIps.isNotEmpty()) {
                                                        server = res.bestIps.first()
                                                        portText = "443"
                                                        if (sni.isBlank()) {
                                                            sni = when {
                                                                activeSet.contains("fastly") && !activeSet.contains("cloudflare") -> "fastly.jsdelivr.net"
                                                                activeSet.contains("akamai") && !activeSet.contains("cloudflare") -> "www.akamai.com"
                                                                else -> "speed.cloudflare.com"
                                                            }
                                                        }
                                                    }
                                                    testResultText = res.summaryMessage
                                                }
                                            }
                                        },
                                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                        shape = RoundedCornerShape(8.dp),
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Text(
                                            text = if (isScanningPsiphonCdn) (if (isFa) "⏳ در حال اسکن آی‌پی تمیز..." else "⏳ Scanning Clean IPs...") else (if (isFa) "📡 اسکن آی‌پی تمیز (Cloudflare / Fastly / Akamai)" else "📡 Scan Clean IP (CF / Fastly / Akamai)"),
                                            color = Color.White,
                                            fontSize = 10.5.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                    }
                                }
                                if (discoveredCleanIps.isNotEmpty()) {
                                    Text(if (isFa) "سریع‌ترین آی‌پی‌های تمیز [دیتاسنتر • پینگ] (برای انتخاب لمس کنید):" else "Fastest Clean IPs [Colo • RTT] (tap to apply):", color = AppTheme.GrayMuted, fontSize = 9.5.sp)
                                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        discoveredCleanIps.forEach { (labelWithColo, rtt) ->
                                            val rawIpOnly = labelWithColo.substringBefore(" ").trim()
                                            val isCur = server == rawIpOnly
                                            Surface(
                                                color = if (isCur) Color(0xFF024F4D) else AppTheme.SurfaceDark,
                                                shape = RoundedCornerShape(6.dp),
                                                border = androidx.compose.foundation.BorderStroke(0.8.dp, if (isCur) Color(0xFF2DD4BF) else AppTheme.BorderSubtle),
                                                modifier = Modifier.clickable {
                                                    server = rawIpOnly
                                                    portText = "443"
                                                    testResultText = "✓ Clean IP: $labelWithColo (${rtt}ms)"
                                                }
                                            ) {
                                                Text("$labelWithColo • ${rtt}ms", color = if (isCur) Color.White else Color(0xFF2DD4BF), fontSize = 9.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp))
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if (isServerlessOnly) {
                            Text(if (isFa) "\u067e\u0631\u0648\u0641\u0627\u06cc\u0644\u200c\u0647\u0627\u06cc \u0627\u0633\u062a\u0627\u0646\u062f\u0627\u0631\u062f Serverless \u0627\u067e\u0631\u0627\u062a\u0648\u0631\u0647\u0627\u06cc \u0627\u06cc\u0631\u0627\u0646" else "Iran ISP Serverless Presets (Xray-Core Verified)", color = Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.Bold)
                            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(
                                    Triple(if (isFa) "\u0647\u0645\u0631\u0627\u0647 \u0627\u0648\u0644 (10-20)" else "MCI (10-20)", "tlshello", "10-20" to "10-20"),
                                    Triple(if (isFa) "\u0627\u06cc\u0631\u0627\u0646\u0633\u0644 (100-200)" else "Irancell (100-200)", "tlshello", "100-200" to "10-20"),
                                    Triple(if (isFa) "\u0641\u06cc\u0644\u062a\u0631 \u0634\u062f\u06cc\u062f (2-5)" else "Strict DPI (2-5)", "tlshello", "2-5" to "1-5"),
                                    Triple(if (isFa) "\u0634\u0627\u062a\u0644/\u0645\u062e\u0627\u0628\u0631\u0627\u062a (50-100)" else "ADSL/TCI (50-100)", "tlshello", "50-100" to "10-15"),
                                    Triple(if (isFa) "\u0645\u062a\u0639\u0627\u062f\u0644 (1-3)" else "Balanced (1-3)", "1-3", "10-30" to "10-20")
                                ).forEach { (pTitle, pkt, lenInt) ->
                                    val isSel = modeOrHeader == pkt && path == lenInt.first && seedOrUdpMode == lenInt.second
                                    Surface(
                                        color = if (isSel) Color(0xFF024F4D) else AppTheme.SurfaceDark,
                                        shape = RoundedCornerShape(6.dp),
                                        border = androidx.compose.foundation.BorderStroke(0.8.dp, if (isSel) Color(0xFF2DD4BF) else AppTheme.BorderSubtle),
                                        modifier = Modifier.clickable {
                                            modeOrHeader = pkt
                                            path = lenInt.first
                                            seedOrUdpMode = lenInt.second
                                            spiderX = lenInt.first
                                            finalMaskJson = ""
                                            dialMode = ""
                                            if (server.isBlank()) server = "162.159.135.42"
                                            if (portText.isBlank()) portText = "443"
                                            uuidOrKey = "serverless"
                                            if (sni.isBlank()) sni = "speed.cloudflare.com"
                                            if (name.isBlank() || name == "Custom Server" || name.startsWith("Serverless")) name = "Serverless • $pTitle"
                                            notifyCustomChange(pTitle)
                                        }
                                    ) {
                                        Text(pTitle, color = if (isSel) Color.White else AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp))
                                    }
                                }
                            }
                        } else {
                            Text(if (isFa) "حالت اجرای MitM-DomainFronting (v23)" else "MitM-DomainFronting v23 Mode", color = Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.Bold)
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(
                                    "xray-mitm" to (if (isFa) "Xray MITM (با سرتیفیکیت CA)" else "Xray MITM (CA Cert)"),
                                    "local-proxy" to (if (isFa) "Local Fragment (بدون CA)" else "Local Fragment (No CA)")
                                ).forEach { (mKey, mLbl) ->
                                    val isSel = mitmEngineMode == mKey
                                    Surface(color = if (isSel) Color(0xFF024F4D) else AppTheme.SurfaceDark, shape = RoundedCornerShape(7.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (isSel) Color(0xFF2DD4BF) else AppTheme.BorderSubtle), modifier = Modifier.weight(1f).clickable { mitmEngineMode = mKey; notifyCustomChange("MitM Mode: $mLbl") }) {
                                        Text(mLbl, color = if (isSel) Color.White else AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 7.dp, horizontal = 4.dp))
                                    }
                                }
                            }

                            if (mitmEngineMode == "xray-mitm") {
                                Surface(color = if (AppTheme.isLight) Color(0xFFF5F5F5) else Color(0xFF010B13), shape = RoundedCornerShape(10.dp), border = androidx.compose.foundation.BorderStroke(0.9.dp, Color(0xFF0F766E)), modifier = Modifier.fillMaxWidth()) {
                                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                            Text(if (isFa) "سرتیفیکیت شخصی MITM (CA)" else "Personal MITM Root CA", color = Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                            Text(
                                                text = if (hasMitmCertReady) (if (isFa) "✓ آماده (mycert)" else "✓ Ready") else (if (isFa) "⚠ ایجاد نشده" else "⚠ Not created"),
                                                color = if (hasMitmCertReady) Color(0xFF4ADE80) else Color(0xFFFBBF24),
                                                fontSize = 10.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace
                                            )
                                        }
                                        Text(
                                            text = if (isFa) "برای مرورگرها (Chrome/Firefox بدون روت): سرتیفیکیت شخصی بسازید و در تنظیمات امنیتی اندروید نصب کنید." else "For browsers on non-rooted Android: generate your personal CA and install it as a Trusted CA Certificate.",
                                            color = AppTheme.GrayMuted, fontSize = 9.5.sp, lineHeight = 13.sp
                                        )
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            Button(
                                                onClick = {
                                                    testResultText = if (isFa) "⏳ در حال ساخت کلید RSA-2048 و گواهی CA..." else "⏳ Generating RSA-2048 CA certificate..."
                                                    scope.launch {
                                                        val (ok, ready) = withContext(Dispatchers.IO) {
                                                            val gen = MitmCertManager.generatePersonalCa(context)
                                                            gen to MitmCertManager.hasValidCertPair(context)
                                                        }
                                                        hasMitmCertReady = ready
                                                        testResultText = if (ok) (if (isFa) "✓ سرتیفیکیت شخصی mycert.crt و mycert.key ساخته شد" else "✓ Personal CA mycert.crt & mycert.key generated") else (if (isFa) "✗ خطا در ساخت CA" else "✗ CA generation failed")
                                                    }
                                                },
                                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)), shape = RoundedCornerShape(7.dp), modifier = Modifier.weight(1f)
                                            ) {
                                                Text(if (isFa) "🔐 ساخت CA" else "🔐 Generate CA", color = Color.White, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                                            }
                                            Button(
                                                onClick = {
                                                    scope.launch {
                                                        val msg = withContext(Dispatchers.IO) { MitmCertManager.launchAndroidCaInstall(context) }
                                                        hasMitmCertReady = withContext(Dispatchers.IO) { MitmCertManager.hasValidCertPair(context) }
                                                        testResultText = msg
                                                    }
                                                },
                                                colors = ButtonDefaults.buttonColors(containerColor = if (AppTheme.isLight) Color(0xFFE3E8E5) else Color(0xFF051421)), shape = RoundedCornerShape(7.dp), modifier = Modifier.weight(1f)
                                            ) {
                                                Text(if (isFa) "📲 نصب در اندروید" else "📲 Install CA", color = Color(0xFF2DD4BF), fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                                            }
                                        }
                                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            OutlinedButton(onClick = { importMitmCertLauncher.launch(arrayOf("*/*")) }, shape = RoundedCornerShape(7.dp), border = androidx.compose.foundation.BorderStroke(0.7.dp, AppTheme.BorderSubtle), modifier = Modifier.weight(1f)) {
                                                Text(if (isFa) "📁 ایمپورت .crt" else "📁 Import .crt", color = AppTheme.GrayLight, fontSize = 10.sp)
                                            }
                                            OutlinedButton(onClick = { importMitmKeyLauncher.launch(arrayOf("*/*")) }, shape = RoundedCornerShape(7.dp), border = androidx.compose.foundation.BorderStroke(0.7.dp, AppTheme.BorderSubtle), modifier = Modifier.weight(1f)) {
                                                Text(if (isFa) "🗝 ایمپورت .key" else "🗝 Import .key", color = AppTheme.GrayLight, fontSize = 10.sp)
                                            }
                                        }
                                    }
                                }

                                Text(if (isFa) "هدف‌های Domain Fronting (CDN Groups)" else "Domain Fronting CDN Targets", color = Color(0xFF2DD4BF), fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                                Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(
                                        "all" to (if (isFa) "همه (YT/Meta/Fastly/Vercel)" else "All Services"),
                                        "google" to "Google / YouTube",
                                        "meta" to "Meta (IG/WA/FB)",
                                        "fastly" to "Fastly / Reddit",
                                        "vercel" to "Vercel",
                                        "cloudfront" to "CloudFront",
                                        "custom" to "Custom"
                                    ).forEach { (cKey, cLbl) ->
                                        val isSel = mitmCdnPreset == cKey
                                        Surface(color = if (isSel) Color(0xFF024F4D) else AppTheme.SurfaceDark, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (isSel) Color(0xFF2DD4BF) else AppTheme.BorderSubtle), modifier = Modifier.clickable { mitmCdnPreset = cKey; notifyCustomChange("CDN Target: $cLbl") }) {
                                            Text(cLbl, color = if (isSel) Color.White else AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp))
                                        }
                                    }
                                }
                            }
                        }

                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text(if (isFa) "نام کانفیگ" else "Remarks / Name", fontSize = 10.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                            OutlinedTextField(value = portText, onValueChange = { portText = it.filter { c -> c.isDigit() }.take(5) }, label = { Text(if (isFa) "پورت تست" else "Test Port", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.width(92.dp), colors = tfColors())
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(value = server, onValueChange = { server = it }, label = { Text(if (isFa) "آی‌پی تست / کلودفلر" else "Test Clean IP", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                            OutlinedTextField(value = sni, onValueChange = { sni = it }, label = { Text(if (isFa) "دامنه تست / SNI" else "Test SNI / Front SNI", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                        }

                        if (isServerlessOnly) {
                            Text(if (isFa) "سرور DoH ضد مسمومیت DNS" else "Encrypted DoH DNS Server", color = Color(0xFF2DD4BF), fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(
                                    "https://cloudflare-dns.com/dns-query" to "Cloudflare (Clean IP)",
                                    "https://dns.adguard-dns.com/dns-query" to "AdGuard (94.140.14.14)",
                                    "https://dns.google/dns-query" to "dns.google",
                                    "https://9.9.9.9/dns-query" to "Quad9 (9.9.9.9)"
                                ).forEach { (dUrl, dLbl) ->
                                    val isSel = serverlessDoh == dUrl
                                    Surface(color = if (isSel) Color(0xFF024F4D) else AppTheme.SurfaceDark, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (isSel) Color(0xFF2DD4BF) else AppTheme.BorderSubtle), modifier = Modifier.clickable { serverlessDoh = dUrl; notifyCustomChange("DoH: $dLbl") }) {
                                        Text(dLbl, color = if (isSel) Color.White else AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp))
                                    }
                                }
                            }
                            OutlinedTextField(value = serverlessDoh, onValueChange = { serverlessDoh = it }, label = { Text("DoH URL (https://...)", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                        } else {
                            OutlinedTextField(value = hostHeader, onValueChange = { hostHeader = it }, label = { Text(if (isFa) "دامنه واقعی / ورکر" else "Real Host / Worker", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfColors())
                        }

                        Text(if (isFa) "بسته‌های فرگمنت (Fragment Packets)" else "Fragment Packets", color = Color(0xFF2DD4BF), fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("tlshello", "1-3", "1-5", "1-1").forEach { fpkt ->
                                val isSel = modeOrHeader.ifBlank { "tlshello" } == fpkt
                                Surface(color = if (isSel) Color(0xFF024F4D) else AppTheme.SurfaceDark, shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, if (isSel) Color(0xFF2DD4BF) else AppTheme.BorderSubtle), modifier = Modifier.weight(1f).clickable { modeOrHeader = fpkt; notifyCustomChange("Fragment Packets: $fpkt") }) {
                                    Text(fpkt, color = if (isSel) Color.White else AppTheme.GrayMuted, fontSize = 10.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 6.dp))
                                }
                            }
                        }

                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(value = path, onValueChange = { path = it }, label = { Text(if (isFa) "طول تکه‌ها (10-20)" else "Length (10-20)", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                            OutlinedTextField(value = seedOrUdpMode, onValueChange = { seedOrUdpMode = it }, label = { Text(if (isFa) "فاصله ms (10-20)" else "Interval ms (10-20)", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                            OutlinedTextField(value = shortId, onValueChange = { shortId = it.filter { c -> c.isDigit() } }, label = { Text("MaxSplit", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.width(86.dp), colors = tfColors())
                        }

                        if (isServerlessOnly) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Column(modifier = Modifier.weight(1f).padding(end = 6.dp)) {
                                    Text(if (isFa) "نویز تصادفی UDP (Freedom UDP Noise)" else "Freedom UDP Noise (QUIC Bypass)", color = AppTheme.GrayLight, fontSize = 11.5.sp, fontWeight = FontWeight.Bold)
                                    Text(if (isFa) "روشن: ارسال نویز UDP (خاموش = مسدود کردن UDP 443 و اجبار TCP Fragment)" else "ON: sends UDP noise; OFF: blocks UDP 443 for strict TCP Fragment", color = AppTheme.GrayMuted, fontSize = 9.5.sp)
                                }
                                Switch(checked = serverlessUdpNoise, onCheckedChange = { serverlessUdpNoise = it; notifyCustomChange("UDP Noise: ${if (it) "ON" else "OFF"}") }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF024F4D)))
                            }
                        }

    }

    @Composable
    fun RenderStandardXraySection() {
        ModernStandardXraySection(
            protocol = protocol, isFa = isFa,
            name = name, onNameChange = { name = it },
            server = server, onServerChange = { server = it },
            portText = portText, onPortChange = { portText = it },
            uuidOrKey = uuidOrKey, onUuidChange = { uuidOrKey = it },
            passOrEnc = passOrEnc, onPassOrEncChange = { passOrEnc = it },
            flow = flow, onFlowChange = { flow = it },
            networkType = networkType, onNetworkTypeChange = { networkType = it },
            security = security, onSecurityChange = { security = it },
            sni = sni, onSniChange = { sni = it },
            hostHeader = hostHeader, onHostChange = { hostHeader = it },
            path = path, onPathChange = { path = it },
            serviceNameField = serviceNameField, onServiceNameChange = { serviceNameField = it },
            alpn = alpn, onAlpnChange = { alpn = it },
            fingerPrint = fingerPrint, onFingerprintChange = { fingerPrint = it },
            ech = ech, onEchChange = { ech = it },
            allowInsecure = allowInsecure, onAllowInsecureChange = { allowInsecure = it },
            modeOrHeader = modeOrHeader, onModeChange = { modeOrHeader = it },
            publicKey = publicKey, onPubKeyChange = { publicKey = it },
            shortId = shortId, onShortIdChange = { shortId = it },
            spiderX = spiderX, onSpiderXChange = { spiderX = it },
            cipherSuites = cipherSuites, onCipherSuitesChange = { cipherSuites = it },
            curvePreferences = curvePreferences, onCurvePrefsChange = { curvePreferences = it },
            enableSessionResumption = enableSessionResumption, onSessionResumptionChange = { enableSessionResumption = it },
            tcpUserTimeoutText = tcpUserTimeoutText, onTcpUserTimeoutChange = { tcpUserTimeoutText = it },
            acceptProxyProtocol = acceptProxyProtocol, onAcceptProxyProtocolChange = { acceptProxyProtocol = it },
            tcpHeaderType = tcpHeaderType, onTcpHeaderTypeChange = { tcpHeaderType = it },
            httpMethod = httpMethod, onHttpMethodChange = { httpMethod = it },
            sockoptTcpNoDelay = sockoptTcpNoDelay, onSockoptTcpNoDelayChange = { sockoptTcpNoDelay = it },
            sockoptTcpFastOpen = sockoptTcpFastOpen, onSockoptTcpFastOpenChange = { sockoptTcpFastOpen = it },
            sockoptTcpMptcp = sockoptTcpMptcp, onSockoptTcpMptcpChange = { sockoptTcpMptcp = it },
            sockoptKeepAliveIdleText = sockoptKeepAliveIdleText, onSockoptKeepAliveChange = { sockoptKeepAliveIdleText = it },
            sockoptDomainStrategy = sockoptDomainStrategy, onSockoptDomainStrategyChange = { sockoptDomainStrategy = it },
            tcpMaskType = tcpMaskType, onTcpMaskTypeChange = { tcpMaskType = it },
            tcpMaskLength = tcpMaskLength, onTcpMaskLengthChange = { tcpMaskLength = it },
            tcpMaskInterval = tcpMaskInterval, onTcpMaskIntervalChange = { tcpMaskInterval = it },
            chainUri = chainUri, onChainUriChange = { chainUri = it },
            onBuildPreviewUri = { buildCurrentParsed().toRawConfig().ifBlank { initialServer.rawConfig } },
            onNotify = { notifyCustomChange(it) }
        )
    }
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = AppTheme.PureBlack
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(16.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(
                            text = if (isFa) {
                                if (isCreatingNew) "ساخت کانفیگ سفارشی کامل" else "ویرایش کانفیگ"
                            } else {
                                if (isCreatingNew) "Create Full Custom Config" else "Edit Config"
                            },
                            color = AppTheme.GrayLight,
                            fontWeight = FontWeight.ExtraBold,
                            fontSize = 15.5.sp
                        )
                        if (!isCreatingNew) {
                            Surface(
                                color = Color(0xFF024F4D),
                                shape = RoundedCornerShape(6.dp),
                                border = androidx.compose.foundation.BorderStroke(0.8.dp, Color(0xFF2DD4BF))
                            ) {
                                Text(
                                    text = protocol.uppercase(),
                                    color = Color(0xFF99F6E4),
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.ExtraBold,
                                    fontFamily = FontFamily.Monospace,
                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
                                )
                            }
                        }
                    }
                    IconButton(onClick = onDismiss, modifier = Modifier.size(28.dp)) {
                        Icon(Icons.Default.Close, contentDescription = "Close", tint = AppTheme.GrayMuted)
                    }
                }

                HorizontalDivider(color = AppTheme.BorderSubtle, modifier = Modifier.padding(vertical = 8.dp))
                AnimatedVisibility(
                    visible = customActionNotice != null,
                    enter = expandVertically(tween(130)) + fadeIn(tween(130)),
                    exit = shrinkVertically(tween(130)) + fadeOut(tween(130))
                ) {
                    Surface(
                        color = Color(0xFF062C2D),
                        shape = RoundedCornerShape(8.dp),
                        border = androidx.compose.foundation.BorderStroke(0.9.dp, Color(0xFF2DD4BF)),
                        modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp)
                    ) {
                        Text(
                            text = customActionNotice.orEmpty(),
                            color = Color(0xFF99F6E4),
                            fontSize = 11.sp,
                            fontWeight = FontWeight.ExtraBold,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                        )
                    }
                }
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    if (isCreatingNew) {
                        KpcModernProtocolPickerCard(
                            selectedProtocol = protocol,
                            isFa = isFa,
                            onProtocolSelected = { pKey ->
                                protocol = pKey
                                val metaTitle = KPC_ALL_PROTOCOLS.firstOrNull { it.key == pKey }?.title ?: pKey.uppercase()
                                notifyCustomChange(if (isFa) "\u067e\u0631\u0648\u062a\u06a9\u0644: $metaTitle" else "Protocol: $metaTitle")
                                when {
                                    DnsTunnelLocalProxy.isDnsTunnelProtocol(pKey) -> {
                                        if (portText == "443" || portText.isBlank()) portText = "53"
                                        if (hostHeader.isBlank()) hostHeader = "8.8.8.8:53,1.1.1.1:53"
                                        if (modeOrHeader.isBlank() || modeOrHeader == "masque-h2") modeOrHeader = "udp"
                                        if (seedOrUdpMode.isBlank()) seedOrUdpMode = if (pKey in listOf("stormdns", "masterdns")) "ns" else "txt"
                                        if (passOrEnc.isBlank() || passOrEnc == "none") passOrEnc = "1"
                                    }
                                    pKey == "openvpn" -> if (portText == "443" || portText.isBlank()) portText = "1194"
                                    pKey in listOf("wireguard", "amneziawg") -> if (portText == "443" || portText.isBlank()) portText = "51820"
                                    pKey == "warp" -> if (portText == "443" || portText.isBlank()) portText = "2408"
                                    pKey in listOf("hysteria2", "tuic") -> {
                                        if (portText.isBlank()) portText = "443"
                                        if (alpn.isBlank()) alpn = "h3"
                                    }
                                    pKey == "serverless" -> {
                                        if (server.isBlank()) server = "162.159.135.42"
                                        if (portText.isBlank()) portText = "443"
                                        if (sni.isBlank()) sni = "speed.cloudflare.com"
                                        if (modeOrHeader.isBlank() || modeOrHeader !in listOf("tlshello", "1-1", "1-2", "1-3", "1-5")) modeOrHeader = "tlshello"
                                        if (path.isBlank() || !path.matches(Regex("^\\d+(-\\d+)?$"))) path = "10-20"
                                        if (seedOrUdpMode.isBlank() || !seedOrUdpMode.matches(Regex("^\\d+(-\\d+)?$"))) seedOrUdpMode = "10-20"
                                        if (serverlessDoh.isBlank() || serverlessDoh.contains("://8.8.8.8/")) serverlessDoh = "https://cloudflare-dns.com/dns-query"
                                        if (name.isBlank() || name == "Custom Server") name = "Serverless-Iran"
                                    }
                                    pKey == "aether" -> {
                                        aetherForm.coreMode = "masque-h2"
                                        aetherForm.fingerprint = "firefox"
                                    }
                                }
                            }
                        )
                    }
                    if (isRawJsonConfig) {
                        OutlinedTextField(
                            value = name,
                            onValueChange = { name = it },
                            label = { Text(if (isFa) "نام کانفیگ" else "Remarks / Name", fontSize = 10.5.sp) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            colors = tfColors()
                        )
                        OutlinedTextField(
                            value = rawJsonText,
                            onValueChange = { rawJsonText = it },
                            label = { Text(if (isFa) "متن کامل JSON کانفیگ" else "Full Raw JSON Config", fontSize = 10.5.sp) },
                            minLines = 12,
                            maxLines = 22,
                            textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 10.5.sp),
                            modifier = Modifier.fillMaxWidth(),
                            colors = tfColors()
                        )
                    } else if (isUnifiedAetherView) {
                        RenderAetherSection()
                    } else if (isOpenVpnView) {
                        ModernOpenVpnSection(
                            isFa = isFa,
                            name = name, onNameChange = { name = it },
                            server = server, onServerChange = { server = it },
                            portText = portText, onPortChange = { portText = it },
                            ovpnProto = ovpnProto, onProtoChange = { ovpnProto = it },
                            ovpnCipher = ovpnCipher, onCipherChange = { ovpnCipher = it },
                            ovpnTlsMode = ovpnTlsMode, onTlsModeChange = { ovpnTlsMode = it },
                            ovpnKeyDir = ovpnKeyDir, onKeyDirChange = { ovpnKeyDir = it },
                            ovpnUser = ovpnUser, onUserChange = { ovpnUser = it },
                            ovpnPass = ovpnPass, onPassChange = { ovpnPass = it },
                            ovpnRawText = ovpnRawText, onRawTextChange = { ovpnRawText = it },
                            onPickOvpnFile = { importOvpnFileLauncher.launch(arrayOf("*/*")) },
                            onBuildMinimalOvpn = { com.example.vpnclient.core.OpenVpnEngine.buildMinimalOvpnFromFields(buildCurrentParsed()) },
                            onStatus = { testResultText = it },
                            onNotify = { notifyCustomChange(it) }
                        )
                    } else if (isAwgView) {
                        Awg3EditorSection(
                            isFa = isFa,
                            awgState = awgState,
                            name = name,
                            onNameChange = { name = it },
                            server = server,
                            onServerChange = { server = it },
                            portText = portText,
                            onPortChange = { portText = it },
                            uuidOrKey = uuidOrKey,
                            onUuidChange = { uuidOrKey = it },
                            publicKey = publicKey,
                            onPubKeyChange = { publicKey = it },
                            wgAddress = wgAddress,
                            onWgAddressChange = { wgAddress = it },
                            wgPresharedKey = wgPresharedKey,
                            onWgPskChange = { wgPresharedKey = it },
                            wgMtuText = wgMtuText,
                            onWgMtuChange = { wgMtuText = it },
                            wgKeepAliveText = wgKeepAliveText,
                            onWgKeepAliveChange = { wgKeepAliveText = it },
                            isFetchingKey = isFetchingKey,
                            onFetchingChange = { isFetchingKey = it },
                            onStatusText = { testResultText = it },
                            onNotify = { notifyCustomChange(it) },
                            onBuildConf = { AmneziaConfigDecoder.exportToAwgConf(buildCurrentParsed()) }
                        )
                    } else if (isStandaloneWarp || isWgFamily) {
                        ModernWarpWgSection(
                            isStandaloneWarp = isStandaloneWarp, isFa = isFa,
                            name = name, onNameChange = { name = it },
                            server = server, onServerChange = { server = it },
                            portText = portText, onPortChange = { portText = it },
                            uuidOrKey = uuidOrKey, onUuidChange = { uuidOrKey = it },
                            publicKey = publicKey, onPubKeyChange = { publicKey = it },
                            wgAddress = wgAddress, onWgAddressChange = { wgAddress = it },
                            wgReserved = wgReserved, onWgReservedChange = { wgReserved = it },
                            wgPresharedKey = wgPresharedKey, onWgPskChange = { wgPresharedKey = it },
                            wgMtuText = wgMtuText, onWgMtuChange = { wgMtuText = it },
                            wgKeepAliveText = wgKeepAliveText, onWgKeepAliveChange = { wgKeepAliveText = it },
                            onStatus = { testResultText = it },
                            onNotify = { notifyCustomChange(it) }
                        )
                    } else if (isDnsFamily) {
                        RenderDnsTunnelSection()
                    } else if (isServerlessDfFamily) {
                        RenderServerlessSection()
                    } else if (isHy2TuicFamily) {
                        ModernHy2TuicSection(
                            protocol = protocol, isFa = isFa,
                            name = name, onNameChange = { name = it },
                            server = server, onServerChange = { server = it },
                            portText = portText, onPortChange = { portText = it },
                            uuidOrKey = uuidOrKey, onUuidChange = { uuidOrKey = it },
                            passOrEnc = passOrEnc, onPassOrEncChange = { passOrEnc = it },
                            sni = sni, onSniChange = { sni = it },
                            alpn = alpn, onAlpnChange = { alpn = it },
                            modeOrHeader = modeOrHeader, onModeChange = { modeOrHeader = it },
                            seedOrUdpMode = seedOrUdpMode, onUdpModeChange = { seedOrUdpMode = it },
                            hy2PortHopping = hy2PortHopping, onPortHoppingChange = { hy2PortHopping = it },
                            hy2UpMbpsText = hy2UpMbpsText, onUpMbpsChange = { hy2UpMbpsText = it },
                            hy2DownMbpsText = hy2DownMbpsText, onDownMbpsChange = { hy2DownMbpsText = it },
                            allowInsecure = allowInsecure, onAllowInsecureChange = { allowInsecure = it }
                        )
                    } else {
                        // ================= VLESS / VMESS / TROJAN / SS / SSH3 / CUSTOM XRAY FAMILY =================
                        RenderStandardXraySection()
                    }

                    if (!isRawJsonConfig) {
                        if (!isUnifiedAetherView) {
                            OutlinedTextField(
                                value = chainUri,
                                onValueChange = { chainUri = it },
                                label = { Text(if (isFa) "لینک پروکسی واسط / رله (اختیاری)" else "Relay / Entry Proxy URI (Optional Proxy Chain)", fontSize = 10.sp) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                                colors = tfColors()
                            )
                        }

                        if (!isCreatingNew) {
                            Surface(color = AppTheme.SurfaceDark, shape = RoundedCornerShape(8.dp), border = androidx.compose.foundation.BorderStroke(0.7.dp, AppTheme.BorderSubtle), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.fillMaxWidth()) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth().clickable { showRawSection = !showRawSection }.padding(horizontal = 10.dp, vertical = 8.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Text(if (isFa) "لینک خام کانفیگ (Raw URI Preview)" else "Raw Config URI Preview", color = Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                        Icon(Icons.Default.KeyboardArrowDown, contentDescription = null, tint = Color(0xFF2DD4BF), modifier = Modifier.size(18.dp))
                                    }
                                    AnimatedVisibility(visible = showRawSection) {
                                        Text(
                                            text = buildCurrentParsed().toRawConfig().ifBlank { initialServer.rawConfig },
                                            color = AppTheme.GrayMuted,
                                            fontSize = 10.sp,
                                            fontFamily = FontFamily.Monospace,
                                            modifier = Modifier.padding(start = 10.dp, end = 10.dp, bottom = 10.dp)
                                        )
                                    }
                                }
                            }
                        }
                    }

                    if (testResultText.isNotEmpty()) {
                        Surface(
                            color = if (testResultText.startsWith("✓")) Color(0x1F10B981) else Color(0x1FEF4444),
                            shape = RoundedCornerShape(8.dp),
                            border = androidx.compose.foundation.BorderStroke(0.8.dp, if (testResultText.startsWith("✓")) Color(0xFF34D399) else Color(0xFFF87171)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = testResultText,
                                color = if (testResultText.startsWith("✓")) Color(0xFF4ADE80) else Color(0xFFFCA5A5),
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(10.dp)
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            val allowEmptyServer = isUnifiedAetherView || isStandaloneWarp
                            if (!isRawJsonConfig && server.isBlank() && !allowEmptyServer && aetherPsiphonType != "psiphon-only") {
                                testResultText = if (isFa) "✗ لطفاً ابتدا آدرس سرور را وارد کنید" else "✗ Please enter Server Address first"
                                return@Button
                            }
                            if (!isTesting) {
                                isTesting = true
                                testResultText = if (isFa) "⏳ در حال تست اتصال واقعی..." else "⏳ Testing real connection..."
                                val built = buildCurrentParsed()
                                val raw = if (isRawJsonConfig) rawJsonText.trim() else built.toRawConfig()
                                scope.launch {
                                    val rtt = withContext(Dispatchers.IO) { PingHelper.measureRealDelay(built.server, built.port, raw, 3200) }
                                    isTesting = false
                                    val activeEp = if (isUnifiedAetherView) AetherBridge.activeEndpointText.ifBlank { "${built.server}:${built.port}" } else "${built.server}:${built.port}"
                                    testResultText = if (rtt > 0) {
                                        if (isFa) "✓ اتصال موفق: ${rtt}ms • $activeEp" else "✓ Connected: ${rtt}ms • Endpoint: $activeEp"
                                    } else {
                                        if (isFa) "✗ عدم پاسخ ($activeEp)" else "✗ Timeout / Unreachable ($activeEp)"
                                    }
                                }
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = if (AppTheme.isLight) Color(0xFFE3E8E5) else Color(0xFF051421)),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.NetworkCheck, contentDescription = null, tint = Color(0xFF2DD4BF), modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (isTesting) (if (isFa) "در حال تست..." else "Testing...") else (if (isFa) "تست واقعی" else "Real Test"), color = Color(0xFF2DD4BF), fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    }

                    Button(
                        onClick = {
                            if (isRawJsonConfig) {
                                val trimmedJson = rawJsonText.trim()
                                val finalJson = try {
                                    val obj = JSONObject(trimmedJson)
                                    if (name.isNotBlank()) obj.put("remarks", name.trim())
                                    obj.toString()
                                } catch (_: Throwable) { trimmedJson }
                                onSave(initialServer.copy(name = name.trim().ifBlank { initialServer.name }, rawConfig = finalJson))
                                return@Button
                            }
                            val allowEmptyHost = isUnifiedAetherView || isStandaloneWarp
                            if (server.isBlank() && !allowEmptyHost && aetherPsiphonType != "psiphon-only") {
                                KpcToast.makeText(context, if (isFa) "آدرس سرور الزامی است" else "Server address is required", Toast.LENGTH_SHORT).show()
                                return@Button
                            }
                            val built = buildCurrentParsed()
                            if (isUnifiedAetherView) {
                                AetherBridge.saveScanOptions(context, AetherScanOptions(aetherForm.scanMode, aetherForm.obscurity, aetherForm.ipVersion))
                            }
                            val raw = built.toRawConfig().ifBlank { initialServer.rawConfig }
                            val flag = GeoIpHelper.detectFlagFast(built.server, built.name)
                            onSave(
                                initialServer.copy(
                                    name = built.name,
                                    address = built.server,
                                    port = built.port,
                                    protocol = built.protocol.uppercase(),
                                    rawConfig = raw,
                                    countryFlag = flag
                                )
                            )
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.weight(1.2f)
                    ) {
                        Text(if (isFa) "ذخیره کانفیگ" else "Save Config", color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 12.sp)
                    }
                }
            }
        }
    }
}

@Stable
private class Awg3FormState(init: ParsedConfig) {
    var jc by mutableStateOf(init.awgJc.toString())
    var jmin by mutableStateOf(init.awgJmin.toString())
    var jmax by mutableStateOf(init.awgJmax.toString())
    var s1 by mutableStateOf(init.awgS1.toString())
    var s2 by mutableStateOf(init.awgS2.toString())
    var s3 by mutableStateOf(init.awgS3.toString())
    var s4 by mutableStateOf(init.awgS4.toString())
    var h1 by mutableStateOf(if (init.awgH1Max > init.awgH1) "${init.awgH1}-${init.awgH1Max}" else init.awgH1.toString())
    var h2 by mutableStateOf(if (init.awgH2Max > init.awgH2) "${init.awgH2}-${init.awgH2Max}" else init.awgH2.toString())
    var h3 by mutableStateOf(if (init.awgH3Max > init.awgH3) "${init.awgH3}-${init.awgH3Max}" else init.awgH3.toString())
    var h4 by mutableStateOf(if (init.awgH4Max > init.awgH4) "${init.awgH4}-${init.awgH4Max}" else init.awgH4.toString())
    var i1 by mutableStateOf(init.awgI1)
    var i2 by mutableStateOf(init.awgI2)
    var i3 by mutableStateOf(init.awgI3)
    var i4 by mutableStateOf(init.awgI4)
    var i5 by mutableStateOf(init.awgI5)
    var hpk by mutableStateOf(init.awgHeaderProtectionKey)
    var randomTrailers by mutableStateOf(init.awgRandomTrailers)
    var disableCookies by mutableStateOf(init.awgDisableCookies)
    var cpa by mutableStateOf(init.awgContentPaddingAddition)
    var rat by mutableStateOf(init.awgRekeyAfterTime)
    var rto by mutableStateOf(init.awgRekeyTimeout)
    var rjt by mutableStateOf(init.awgRejectAfterTime)
    var kat by mutableStateOf(init.awgKeepaliveTimeout)
    var mha by mutableStateOf(init.awgMaxHandshakeAttempts)
}

@Composable
private fun Awg3EditorSection(
    isFa: Boolean,
    awgState: Awg3FormState,
    name: String,
    onNameChange: (String) -> Unit,
    server: String,
    onServerChange: (String) -> Unit,
    portText: String,
    onPortChange: (String) -> Unit,
    uuidOrKey: String,
    onUuidChange: (String) -> Unit,
    publicKey: String,
    onPubKeyChange: (String) -> Unit,
    wgAddress: String,
    onWgAddressChange: (String) -> Unit,
    wgPresharedKey: String,
    onWgPskChange: (String) -> Unit,
    wgMtuText: String,
    onWgMtuChange: (String) -> Unit,
    wgKeepAliveText: String,
    onWgKeepAliveChange: (String) -> Unit,
    isFetchingKey: Boolean,
    onFetchingChange: (Boolean) -> Unit,
    onStatusText: (String) -> Unit,
    onNotify: (String) -> Unit,
    onBuildConf: () -> String
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var awgRootPassword by remember { mutableStateOf("") }
    var awgShowPassword by remember { mutableStateOf(false) }
    var awgServerVersionMode by remember { mutableIntStateOf(3) }
    var showAwg3AdvancedPanel by remember {
        mutableStateOf(
            awgState.cpa.isNotBlank() || awgState.rat.isNotBlank() ||
                awgState.kat.isNotBlank() || awgState.disableCookies || awgState.i2.isNotBlank()
        )
    }

    val tfCols = OutlinedTextFieldDefaults.colors(
        focusedTextColor = AppTheme.GrayLight,
        unfocusedTextColor = AppTheme.GrayLight,
        focusedBorderColor = Color(0xFF2DD4BF),
        unfocusedBorderColor = AppTheme.BorderSubtle
    )

    Surface(
        color = if (AppTheme.isLight) Color(0xFFF5F5F5) else Color(0xFF010B13),
        shape = RoundedCornerShape(10.dp),
        border = androidx.compose.foundation.BorderStroke(0.9.dp, Color(0xFF2DD4BF)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(9.dp)
        ) {
            Text(
                text = if (isFa) "🚀 نصب خودکار AmneziaWG 3.1 روی سرور شخصی" else "🚀 Setup AmneziaWG 3.1 on Personal Server",
                color = Color(0xFF2DD4BF),
                fontSize = 12.sp,
                fontWeight = FontWeight.ExtraBold
            )
            Text(
                text = if (isFa) "فقط IP/دامنه سرور، پورت و پسورد Root را وارد کنید؛ سرور رسمی AWG 3.1 (همراه با HPK + RandomTrailers) نصب و کلاینت تنظیم می‌شود." else "Enter Server IP/Domain, AWG Port, and Root Password to auto-install AmneziaWG 3.1 (HPK + RandomTrailers) on your VPS.",
                color = AppTheme.GrayMuted,
                fontSize = 10.sp
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = server,
                    onValueChange = onServerChange,
                    label = { Text(if (isFa) "IP یا دامنه سرور" else "Server IP / Domain", fontSize = 10.sp) },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                    colors = tfCols
                )
                OutlinedTextField(
                    value = portText,
                    onValueChange = { onPortChange(it.filter { c -> c.isDigit() }.take(5)) },
                    label = { Text(if (isFa) "پورت AWG" else "AWG Port", fontSize = 10.sp) },
                    singleLine = true,
                    modifier = Modifier.width(100.dp),
                    colors = tfCols
                )
            }
            OutlinedTextField(
                value = awgRootPassword,
                onValueChange = { awgRootPassword = it },
                label = { Text(if (isFa) "پسورد Root سرور" else "Server Root Password", fontSize = 10.sp) },
                singleLine = true,
                visualTransformation = if (awgShowPassword) androidx.compose.ui.text.input.VisualTransformation.None else androidx.compose.ui.text.input.PasswordVisualTransformation(),
                trailingIcon = {
                    Text(
                        text = if (awgShowPassword) "🙈" else "👁",
                        fontSize = 14.sp,
                        modifier = Modifier.clickable { awgShowPassword = !awgShowPassword }.padding(horizontal = 8.dp)
                    )
                },
                modifier = Modifier.fillMaxWidth(),
                colors = tfCols
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(
                    3 to (if (isFa) "AWG 3.1 (HPK + Trailers)" else "AWG 3.1 (HPK)"),
                    2 to (if (isFa) "AWG 2.0 (H1..H4 تصادفی)" else "AWG 2.0 (Rand H)"),
                    1 to (if (isFa) "پیش‌فرض (H1..4)" else "Default (1..4)")
                ).forEach { (verInt, lbl) ->
                    val isSel = awgServerVersionMode == verInt
                    Surface(
                        color = if (isSel) Color(0xFF024F4D) else AppTheme.SurfaceDark,
                        shape = RoundedCornerShape(6.dp),
                        border = androidx.compose.foundation.BorderStroke(0.8.dp, if (isSel) Color(0xFF2DD4BF) else AppTheme.BorderSubtle),
                        modifier = Modifier.weight(1f).clickable {
                            awgServerVersionMode = verInt
                            onNotify("Amnezia Mode: $lbl")
                        }
                    ) {
                        Text(lbl, color = if (isSel) Color.White else AppTheme.GrayMuted, fontSize = 9.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 6.dp, horizontal = 3.dp))
                    }
                }
            }
            Button(
                onClick = {
                    if (!isFetchingKey) {
                        if (server.isBlank()) {
                            onNotify(if (isFa) "لطفاً ابتدا IP یا دامنه سرور را وارد کنید" else "Please enter Server IP or Domain")
                            return@Button
                        }
                        if (awgRootPassword.isBlank()) {
                            onNotify(if (isFa) "لطفاً پسورد Root سرور را وارد کنید" else "Please enter Server Root Password")
                            return@Button
                        }
                        onFetchingChange(true)
                        val targetPort = portText.toIntOrNull()?.takeIf { it in 1024..65535 } ?: 51820
                        onStatusText(if (isFa) "⏳ در حال اتصال SSH به سرور و نصب خودکار AmneziaWG..." else "⏳ Connecting via SSH & installing AmneziaWG on VPS...")
                        scope.launch {
                            val setup = withContext(Dispatchers.IO) {
                                AmneziaConfigDecoder.installAmneziaOnPersonalServerViaSsh(
                                    vpsHost = server,
                                    rootPassword = awgRootPassword,
                                    awgPort = targetPort,
                                    sshPort = 22,
                                    useRandomHeaders = awgServerVersionMode >= 2,
                                    awgMode = awgServerVersionMode,
                                    onProgress = { status -> scope.launch(Dispatchers.Main) { onStatusText(status) } }
                                )
                            }
                            onFetchingChange(false)
                            onPortChange(setup.serverPort.toString())
                            onUuidChange(setup.clientPrivateKey)
                            onPubKeyChange(setup.serverPublicKey)
                            onWgPskChange(setup.presharedKey)
                            onWgAddressChange(setup.clientTunnelIp)
                            onWgMtuChange(if (setup.awgVersion >= 3) "1280" else "1360")
                            onWgKeepAliveChange(if (setup.awgVersion >= 3) "20-35" else "25")
                            awgState.jc = setup.jc.toString()
                            awgState.jmin = setup.jmin.toString()
                            awgState.jmax = setup.jmax.toString()
                            awgState.s1 = setup.s1.toString()
                            awgState.s2 = setup.s2.toString()
                            awgState.s3 = setup.s3.toString()
                            awgState.s4 = setup.s4.toString()
                            awgState.h1 = setup.h1.toString()
                            awgState.h2 = setup.h2.toString()
                            awgState.h3 = setup.h3.toString()
                            awgState.h4 = setup.h4.toString()
                            awgState.i1 = setup.i1
                            awgState.hpk = setup.headerProtectionKey
                            awgState.randomTrailers = setup.randomTrailers
                            awgState.disableCookies = setup.disableCookies
                            awgState.cpa = setup.contentPaddingAddition
                            awgState.rat = setup.rekeyAfterTime
                            awgState.kat = setup.keepaliveTimeout
                            if (name.isBlank() || name == "Custom Server") {
                                onNameChange((if (setup.awgVersion >= 3) "AmneziaWG3 • " else "AmneziaWG • ") + server.trim())
                            }
                            onStatusText(setup.statusMessage)
                            if (setup.sshInstalled) {
                                onNotify(if (isFa) "نصب AmneziaWG روی سرور انجام شد" else "AmneziaWG Installed on VPS")
                            }
                        }
                    }
                },
                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                shape = RoundedCornerShape(8.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = if (isFetchingKey) (if (isFa) "⏳ در حال نصب AmneziaWG روی سرور..." else "⏳ Installing AmneziaWG via SSH...") else (if (isFa) "⚡ نصب خودکار AmneziaWG ${if (awgServerVersionMode >= 3) "3.1" else "2.0"} روی سرور" else "⚡ Auto-Install AmneziaWG ${if (awgServerVersionMode >= 3) "3.1" else "2.0"} on Server"),
                    color = Color.White,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.ExtraBold
                )
            }
        }
    }

    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        Text(if (isFa) "پارامترهای ضد فیلتر AmneziaWG 3.x" else "AmneziaWG 3.x Obfuscation", color = Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.ExtraBold)
        Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
            Surface(
                color = Color(0xFF1B4D3E),
                shape = RoundedCornerShape(6.dp),
                border = androidx.compose.foundation.BorderStroke(0.7.dp, Color(0xFF4ADE80)),
                modifier = Modifier.clickable {
                    val s = AmneziaConfigDecoder.generatePersonalServerAwgSetup(server, 22, portText.toIntOrNull() ?: 51820, true, awgMode = 3)
                    awgState.jc = s.jc.toString()
                    awgState.jmin = s.jmin.toString()
                    awgState.jmax = s.jmax.toString()
                    awgState.s1 = s.s1.toString()
                    awgState.s2 = s.s2.toString()
                    awgState.s3 = s.s3.toString()
                    awgState.s4 = s.s4.toString()
                    awgState.h1 = "1"; awgState.h2 = "2"; awgState.h3 = "3"; awgState.h4 = "4"
                    awgState.i1 = s.i1
                    awgState.hpk = s.headerProtectionKey
                    awgState.randomTrailers = true
                    awgState.disableCookies = true
                    awgState.cpa = s.contentPaddingAddition
                    awgState.rat = s.rekeyAfterTime
                    awgState.kat = s.keepaliveTimeout
                    onWgKeepAliveChange("20-35")
                    onWgMtuChange("1280")
                    onNotify(if (isFa) "پروفایل کامل AWG 3.1 (HPK + Trailers) اعمال شد" else "Full AWG 3.1 preset applied")
                }
            ) {
                Text("⚡ AWG 3.1", color = Color.White, fontSize = 9.5.sp, fontWeight = FontWeight.ExtraBold, modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp))
            }
            Surface(
                color = Color(0xFF024F4D),
                shape = RoundedCornerShape(6.dp),
                border = androidx.compose.foundation.BorderStroke(0.7.dp, Color(0xFF2DD4BF)),
                modifier = Modifier.clickable {
                    val s = AmneziaConfigDecoder.generatePersonalServerAwgSetup(server, 22, portText.toIntOrNull() ?: 51820, true, awgMode = 2)
                    awgState.jc = s.jc.toString()
                    awgState.jmin = s.jmin.toString()
                    awgState.jmax = s.jmax.toString()
                    awgState.s1 = s.s1.toString()
                    awgState.s2 = s.s2.toString()
                    awgState.h1 = s.h1.toString()
                    awgState.h2 = s.h2.toString()
                    awgState.h3 = s.h3.toString()
                    awgState.h4 = s.h4.toString()
                    onNotify(if (isFa) "مقادیر تصادفی Amnezia 2.0 تولید شد" else "Random Amnezia 2.0 params generated")
                }
            ) {
                Text("🎲 2.0", color = Color.White, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 7.dp, vertical = 4.dp))
            }
            Surface(
                color = AppTheme.SurfaceDark,
                shape = RoundedCornerShape(6.dp),
                border = androidx.compose.foundation.BorderStroke(0.7.dp, AppTheme.BorderSubtle),
                modifier = Modifier.clickable {
                    awgState.h1 = "1"; awgState.h2 = "2"; awgState.h3 = "3"; awgState.h4 = "4"
                    onNotify("H1..H4 = 1..4")
                }
            ) {
                Text("1..4", color = Color(0xFF2DD4BF), fontSize = 9.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 7.dp, vertical = 4.dp))
            }
        }
    }
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        OutlinedTextField(value = awgState.jc, onValueChange = { awgState.jc = it.filter { c -> c.isDigit() } }, label = { Text("Jc (Junk Count)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
        OutlinedTextField(value = awgState.jmin, onValueChange = { awgState.jmin = it.filter { c -> c.isDigit() } }, label = { Text("Jmin (Bytes)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
        OutlinedTextField(value = awgState.jmax, onValueChange = { awgState.jmax = it.filter { c -> c.isDigit() } }, label = { Text("Jmax (Bytes)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
    }
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        OutlinedTextField(value = awgState.s1, onValueChange = { awgState.s1 = it.filter { c -> c.isDigit() } }, label = { Text("S1 (Init Pad)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
        OutlinedTextField(value = awgState.s2, onValueChange = { awgState.s2 = it.filter { c -> c.isDigit() } }, label = { Text("S2 (Resp Pad)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
        OutlinedTextField(value = awgState.s3, onValueChange = { awgState.s3 = it.filter { c -> c.isDigit() } }, label = { Text("S3 (Cookie Pad)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
        OutlinedTextField(value = awgState.s4, onValueChange = { awgState.s4 = it.filter { c -> c.isDigit() } }, label = { Text("S4 (Data Pad)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
    }
    val hasHpkWarn = awgState.hpk.isNotBlank() && listOf(awgState.s1, awgState.s2, awgState.s3, awgState.s4).any { (it.toIntOrNull() ?: 0) < 12 }
    if (hasHpkWarn) {
        Surface(
            color = Color(0x1AF59E0B),
            shape = RoundedCornerShape(7.dp),
            border = androidx.compose.foundation.BorderStroke(0.7.dp, Color(0xFFFBBF24)),
            modifier = Modifier.fillMaxWidth().clickable {
                if ((awgState.s1.toIntOrNull() ?: 0) < 12) awgState.s1 = "16"
                if ((awgState.s2.toIntOrNull() ?: 0) < 12) awgState.s2 = "16"
                if ((awgState.s3.toIntOrNull() ?: 0) < 12) awgState.s3 = "16"
                if ((awgState.s4.toIntOrNull() ?: 0) < 12) awgState.s4 = "16"
                onNotify(if (isFa) "S1..S4 روی 16 تنظیم شد" else "S1..S4 set to 16")
            }
        ) {
            Text(
                text = if (isFa) "⚠ با فعال بودن HeaderProtectionKey مقدار S1..S4 باید حداقل 12 باشد (لمس کنید = تنظیم خودکار روی 16)" else "⚠ HeaderProtectionKey requires S1..S4 >= 12 (tap to auto-fix to 16)",
                color = Color(0xFFFDE68A),
                fontSize = 9.5.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
            )
        }
    }
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        OutlinedTextField(value = awgState.h1, onValueChange = { awgState.h1 = it }, label = { Text("H1 (Init Header)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
        OutlinedTextField(value = awgState.h2, onValueChange = { awgState.h2 = it }, label = { Text("H2 (Resp Header)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
    }
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        OutlinedTextField(value = awgState.h3, onValueChange = { awgState.h3 = it }, label = { Text("H3 (Cookie Header)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
        OutlinedTextField(value = awgState.h4, onValueChange = { awgState.h4 = it }, label = { Text("H4 (Data Header)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
    }
    OutlinedTextField(value = awgState.i1, onValueChange = { awgState.i1 = it }, label = { Text("I1 (AWG 1.5/2.0/3.x CPS Signature - optional)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfCols)
    OutlinedTextField(
        value = awgState.hpk,
        onValueChange = { awgState.hpk = it },
        label = { Text("HeaderProtectionKey (AWG 3.x - Base64)", fontSize = 9.5.sp) },
        trailingIcon = {
            Surface(
                color = Color(0xFF024F4D),
                shape = RoundedCornerShape(5.dp),
                modifier = Modifier.padding(end = 6.dp).clickable {
                    awgState.hpk = AmneziaConfigDecoder.generateHeaderProtectionKeyBase64()
                    if ((awgState.s1.toIntOrNull() ?: 0) < 12) awgState.s1 = "16"
                    if ((awgState.s2.toIntOrNull() ?: 0) < 12) awgState.s2 = "16"
                    if ((awgState.s3.toIntOrNull() ?: 0) < 12) awgState.s3 = "16"
                    if ((awgState.s4.toIntOrNull() ?: 0) < 12) awgState.s4 = "16"
                    onNotify(if (isFa) "کلید HPK تولید و S1..S4 >= 16 شد" else "Generated HPK & ensured S1..S4 >= 12")
                }
            ) {
                Text("🔑", fontSize = 11.sp, modifier = Modifier.padding(horizontal = 6.dp, vertical = 3.dp))
            }
        },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
        colors = tfCols
    )
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(modifier = Modifier.weight(1f), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("RandomTrailers (3.1)", color = AppTheme.GrayLight, fontSize = 10.5.sp, fontWeight = FontWeight.Medium)
            Switch(checked = awgState.randomTrailers, onCheckedChange = { awgState.randomTrailers = it }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF024F4D)))
        }
        Row(modifier = Modifier.weight(1f), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("DisableCookies (3.1)", color = AppTheme.GrayLight, fontSize = 10.5.sp, fontWeight = FontWeight.Medium)
            Switch(checked = awgState.disableCookies, onCheckedChange = { awgState.disableCookies = it }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF024F4D)))
        }
    }

    Surface(
        color = if (AppTheme.isLight) Color(0xFFF5F5F5) else Color(0xFF010B13),
        shape = RoundedCornerShape(9.dp),
        border = androidx.compose.foundation.BorderStroke(0.8.dp, if (showAwg3AdvancedPanel) Color(0xFF2DD4BF) else AppTheme.BorderSubtle),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth().clickable { showAwg3AdvancedPanel = !showAwg3AdvancedPanel }.padding(horizontal = 12.dp, vertical = 9.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = if (isFa) "تنظیمات پیشرفته AWG 3.0 / 3.1 (ContentPadding • Timers • I2..I5)" else "AWG 3.0 / 3.1 Advanced (ContentPadding • Timers • I2..I5)",
                    color = Color(0xFF2DD4BF),
                    fontSize = 10.5.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f)
                )
                Icon(Icons.Default.KeyboardArrowDown, contentDescription = null, tint = Color(0xFF2DD4BF), modifier = Modifier.size(18.dp))
            }
            AnimatedVisibility(visible = showAwg3AdvancedPanel) {
                Column(modifier = Modifier.fillMaxWidth().padding(start = 10.dp, end = 10.dp, bottom = 10.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedTextField(value = awgState.cpa, onValueChange = { awgState.cpa = it }, label = { Text("ContentPadding (16-64)", fontSize = 9.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
                        OutlinedTextField(value = awgState.rat, onValueChange = { awgState.rat = it }, label = { Text("RekeyAfterTime (100-120)", fontSize = 9.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedTextField(value = awgState.rto, onValueChange = { awgState.rto = it }, label = { Text("RekeyTimeout (4-6)", fontSize = 9.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
                        OutlinedTextField(value = awgState.rjt, onValueChange = { awgState.rjt = it }, label = { Text("RejectAfterTime (160-200)", fontSize = 9.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedTextField(value = awgState.kat, onValueChange = { awgState.kat = it }, label = { Text("KeepaliveTimeout (5-15)", fontSize = 9.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
                        OutlinedTextField(value = awgState.mha, onValueChange = { awgState.mha = it }, label = { Text("MaxHandshakeAtt (15-25)", fontSize = 9.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
                    }
                    OutlinedTextField(value = awgState.i2, onValueChange = { awgState.i2 = it }, label = { Text("I2 (CPS Packet 2)", fontSize = 9.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfCols)
                    OutlinedTextField(value = awgState.i3, onValueChange = { awgState.i3 = it }, label = { Text("I3 (CPS Packet 3)", fontSize = 9.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfCols)
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedTextField(value = awgState.i4, onValueChange = { awgState.i4 = it }, label = { Text("I4 (CPS 4)", fontSize = 9.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
                        OutlinedTextField(value = awgState.i5, onValueChange = { awgState.i5 = it }, label = { Text("I5 (CPS 5)", fontSize = 9.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
                    }
                }
            }
        }
    }

    HorizontalDivider(color = AppTheme.BorderSubtle, modifier = Modifier.padding(vertical = 4.dp))
    OutlinedTextField(value = name, onValueChange = onNameChange, label = { Text(if (isFa) "نام کانفیگ" else "Remarks / Name", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfCols)
    OutlinedTextField(value = uuidOrKey, onValueChange = onUuidChange, label = { Text(if (isFa) "کلید خصوصی کلاینت (Private Key)" else "Client Private Key", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfCols)
    OutlinedTextField(value = publicKey, onValueChange = onPubKeyChange, label = { Text(if (isFa) "کلید عمومی سرور (Peer Public Key)" else "Peer Public Key", fontSize = 10.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth(), colors = tfCols)
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(value = wgAddress, onValueChange = onWgAddressChange, label = { Text(if (isFa) "آی‌پی محلی تانل" else "Local Address (10.8.1.2/32)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
        OutlinedTextField(value = wgPresharedKey, onValueChange = onWgPskChange, label = { Text("PSK (optional)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
    }
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(value = wgMtuText, onValueChange = { onWgMtuChange(it.filter { c -> c.isDigit() }.take(4)) }, label = { Text("MTU (1280-1360)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
        OutlinedTextField(value = wgKeepAliveText, onValueChange = { onWgKeepAliveChange(it.filter { c -> c.isDigit() || c == '-' }.take(9)) }, label = { Text("KeepAlive (25 or 20-35)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfCols)
    }
    Button(
        onClick = {
            val confStr = onBuildConf()
            val cm = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
            cm.setPrimaryClip(android.content.ClipData.newPlainText("awg3.conf", confStr))
            onNotify(if (isFa) "فایل .conf نسخه AWG 3.1 کپی شد" else "Copied AWG 3.1 .conf")
        },
        colors = ButtonDefaults.buttonColors(containerColor = if (AppTheme.isLight) Color(0xFFE3E8E5) else Color(0xFF051421)),
        shape = RoundedCornerShape(8.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(if (isFa) "📋 کپی کانفیگ استاندارد (.conf - AWG 3.1)" else "📋 Copy Official AWG 3.1 (.conf)", color = Color(0xFF2DD4BF), fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
    }
}
