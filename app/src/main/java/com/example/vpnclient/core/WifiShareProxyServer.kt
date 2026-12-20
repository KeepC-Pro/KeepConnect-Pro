package com.example.vpnclient.core

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.util.Base64
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.example.vpnclient.service.TunnelVpnService
import com.example.vpnclient.ui.AppTheme
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

data class WifiClientInfo(
    val ip: String,
    val activeConnections: Int,
    val bytesUp: Long,
    val bytesDown: Long,
    val lastSeenMs: Long
)

private class WifiClientRecord(val ip: String) {
    val activeConns = AtomicInteger(0)
    val bytesUp = AtomicLong(0L)
    val bytesDown = AtomicLong(0L)
    @Volatile var lastSeenMs: Long = System.currentTimeMillis()
}

object WifiShareProxyServer {
    private const val PREFS_WIFI_SHARE = "kpc_wifi_share_prefs"
    private const val KEY_HTTP_PORT = "wifi_http_port"
    private const val KEY_SOCKS_PORT = "wifi_socks_port"
    private const val KEY_MAX_USERS = "wifi_max_users"
    private const val KEY_REQUIRE_AUTH = "wifi_require_auth"
    private const val KEY_USERNAME = "wifi_username"
    private const val KEY_PASSWORD = "wifi_password"
    private const val KEY_SPEED_LIMIT_KBPS = "wifi_speed_limit_kbps"
    private const val KEY_DATA_LIMIT_MB = "wifi_data_limit_mb"
    private const val KEY_AUTO_START = "wifi_auto_start"
    private val SAFE_IFACE_REGEX = Regex("^[a-zA-Z0-9._-]{1,20}$")

    var isRunning by mutableStateOf(false)
        private set
    var isRootAvailable by mutableStateOf(false)
        private set
    var isRootChecked by mutableStateOf(false)
        private set
    var isRootHotspotActive by mutableStateOf(false)
        private set
    var activeRootInfo by mutableStateOf("")
        private set
    var activeHttpPort by mutableIntStateOf(10889)
        private set
    var activeSocksPort by mutableIntStateOf(10888)
        private set
    var totalSharedBytes by mutableLongStateOf(0L)
        private set
    var activeClientsSnapshot = mutableStateListOf<WifiClientInfo>()
        private set
    var blockedIpsSnapshot = mutableStateListOf<String>()
        private set
    var lastStatusMessage by mutableStateOf("")
        private set

    @Volatile private var httpServerSocket: ServerSocket? = null
    @Volatile private var socksServerSocket: ServerSocket? = null
    @Volatile private var appContext: Context? = null
    @Volatile private var activeRootHotspotIf: String = ""
    @Volatile private var activeRootTunIf: String = ""
    @Volatile private var activeRootTable: String = ""
    @Volatile private var activeRootSubnet: String = ""
    private val clientsMap = ConcurrentHashMap<String, WifiClientRecord>()
    private val blockedIps = ConcurrentHashMap.newKeySet<String>()
    private val totalCounter = AtomicLong(0L)
    private val mainHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private val lastBytesUiSyncMs = AtomicLong(0L)
    private val lastSnapshotUiSyncMs = AtomicLong(0L)
    @Volatile private var runningFlag = false
    @Volatile private var cachedDataLimitMb = 0
    @Volatile private var cachedSpeedLimitKbps = 0

    private fun runOnMain(block: () -> Unit) {
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            block()
        } else {
            mainHandler.post(block)
        }
    }

    private fun syncTotalBytesThrottled(curTotal: Long) {
        val now = System.currentTimeMillis()
        val prev = lastBytesUiSyncMs.get()
        if (now - prev >= 500L && lastBytesUiSyncMs.compareAndSet(prev, now)) {
            mainHandler.post { totalSharedBytes = curTotal }
        }
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_WIFI_SHARE, Context.MODE_PRIVATE)

    fun getHttpPort(context: Context): Int = prefs(context).getInt(KEY_HTTP_PORT, 10889).coerceIn(1024, 65535)
    fun getSocksPort(context: Context): Int = prefs(context).getInt(KEY_SOCKS_PORT, 10888).coerceIn(1024, 65535)
    fun getMaxUsers(context: Context): Int = prefs(context).getInt(KEY_MAX_USERS, 3).coerceIn(0, 50)
    fun isAuthRequired(context: Context): Boolean = prefs(context).getBoolean(KEY_REQUIRE_AUTH, false)
    fun getUsername(context: Context): String = prefs(context).getString(KEY_USERNAME, "kpc") ?: "kpc"
    fun getPassword(context: Context): String = prefs(context).getString(KEY_PASSWORD, "123456") ?: "123456"
    fun getSpeedLimitKbps(context: Context): Int = prefs(context).getInt(KEY_SPEED_LIMIT_KBPS, 0).coerceAtLeast(0)
    fun getDataLimitMb(context: Context): Int = prefs(context).getInt(KEY_DATA_LIMIT_MB, 0).coerceAtLeast(0)
    fun isAutoStartWithVpn(context: Context): Boolean = prefs(context).getBoolean(KEY_AUTO_START, false)

    fun saveSettings(
        context: Context,
        httpPort: Int,
        socksPort: Int,
        maxUsers: Int,
        requireAuth: Boolean,
        username: String,
        password: String,
        speedLimitKbps: Int,
        dataLimitMb: Int,
        autoStartWithVpn: Boolean
    ) {
        val cleanHttp = httpPort.coerceIn(1024, 65535)
        val cleanSocks = socksPort.coerceIn(1024, 65535).let {
            if (it == cleanHttp) (if (it < 65535) it + 1 else it - 1) else it
        }
        val cleanSpeed = speedLimitKbps.coerceAtLeast(0)
        val cleanData = dataLimitMb.coerceAtLeast(0)
        cachedSpeedLimitKbps = cleanSpeed
        cachedDataLimitMb = cleanData
        prefs(context).edit()
            .putInt(KEY_HTTP_PORT, cleanHttp)
            .putInt(KEY_SOCKS_PORT, cleanSocks)
            .putInt(KEY_MAX_USERS, maxUsers.coerceIn(0, 50))
            .putBoolean(KEY_REQUIRE_AUTH, requireAuth)
            .putString(KEY_USERNAME, username.trim().ifBlank { "kpc" })
            .putString(KEY_PASSWORD, password.trim().ifBlank { "123456" })
            .putInt(KEY_SPEED_LIMIT_KBPS, cleanSpeed)
            .putInt(KEY_DATA_LIMIT_MB, cleanData)
            .putBoolean(KEY_AUTO_START, autoStartWithVpn)
            .apply()
    }

    // ==================== Client URI Builders (Telegram & Full-Device VPN) ====================
    fun buildTelegramSocksUri(ip: String, socksPort: Int, requireAuth: Boolean, user: String, pass: String): String {
        val sb = StringBuilder("tg://socks?server=")
        sb.append(URLEncoder.encode(ip.trim(), "UTF-8"))
        sb.append("&port=").append(socksPort)
        if (requireAuth && user.isNotBlank()) {
            sb.append("&user=").append(URLEncoder.encode(user.trim(), "UTF-8"))
            sb.append("&pass=").append(URLEncoder.encode(pass, "UTF-8"))
        }
        return sb.toString()
    }

    fun buildSocksClientUri(ip: String, socksPort: Int, requireAuth: Boolean, user: String, pass: String): String {
        val authPart = if (requireAuth && user.isNotBlank()) {
            val raw = "${user.trim()}:$pass"
            Base64.encodeToString(raw.toByteArray(Charsets.UTF_8), Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING) + "@"
        } else ""
        return "socks://$authPart${ip.trim()}:$socksPort#KeepConnect-WiFi"
    }

    fun buildPacUrl(ip: String, httpPort: Int): String = "http://${ip.trim()}:$httpPort/proxy.pac"

    fun buildPortalUrl(ip: String, httpPort: Int): String = "http://${ip.trim()}:$httpPort/"

    // ==================== Root Transparent Hotspot Tethering (Zero-Setup Full Device) ====================
    private fun execSu(command: String, timeoutSec: Long = 4L): Pair<Int, String> {
        return try {
            val proc = ProcessBuilder("su", "-c", command)
                .redirectErrorStream(true)
                .start()
            val outSb = StringBuilder()
            val reader = thread(start = true, isDaemon = true) {
                try {
                    proc.inputStream.bufferedReader().useLines { lines ->
                        lines.take(80).forEach { outSb.appendLine(it) }
                    }
                } catch (_: Throwable) {}
            }
            val finished = proc.waitFor(timeoutSec, TimeUnit.SECONDS)
            if (!finished) {
                try { proc.destroyForcibly() } catch (_: Throwable) {}
                return -1 to "timeout"
            }
            reader.join(400)
            proc.exitValue() to outSb.toString().trim()
        } catch (e: Throwable) {
            -1 to (e.message ?: "su not found")
        }
    }

    fun checkRootAccessAsync() {
        if (isRootChecked) return
        thread(start = true, isDaemon = true, name = "KpcRootCheck") {
            val (code, out) = execSu("id", 3L)
            val avail = (code == 0 && out.contains("uid=0"))
            runOnMain {
                isRootAvailable = avail
                isRootChecked = true
            }
        }
    }

    private fun detectActiveTunInterface(): String? {
        return try {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return null
            var fallback: String? = null
            for (nif in ifaces) {
                if (!nif.isUp || nif.isLoopback) continue
                val n = nif.name
                if (!SAFE_IFACE_REGEX.matches(n)) continue
                if (n.startsWith("tun", true) || n.startsWith("xray", true)) {
                    if (n == "tun0" || n.startsWith("tun")) return n
                    fallback = n
                }
            }
            fallback
        } catch (_: Throwable) {
            null
        }
    }

    private fun detectHotspotInterfaceAndSubnet(): Pair<String, String>? {
        val list = detectLocalWifiOrHotspotIps()
        val chosen = list.firstOrNull { it.second.startsWith("Hotspot") } ?: list.firstOrNull() ?: return null
        val ip = chosen.first
        val ifName = chosen.second.substringAfter("(").substringBefore(")").trim()
        if (!SAFE_IFACE_REGEX.matches(ifName)) return null
        val octets = ip.split(".")
        if (octets.size != 4) return null
        val subnet = "${octets[0]}.${octets[1]}.${octets[2]}.0/24"
        return ifName to subnet
    }

    fun startRootTransparentHotspot(): Pair<Boolean, String> {
        val isFa = AppTheme.isFa
        if (!TunnelVpnService.isVpnActive) {
            return false to (if (isFa) "ابتدا VPN را متصل کنید" else "Connect VPN first")
        }
        val (idCode, idOut) = execSu("id", 3L)
        val rootOk = (idCode == 0 && idOut.contains("uid=0"))
        runOnMain {
            isRootAvailable = rootOk
            isRootChecked = true
        }
        if (!rootOk) {
            return false to (if (isFa) "دسترسی Root (su) روی این گوشی موجود نیست — از QR کد تلگرام یا Full-Device VPN استفاده کنید" else "Root (su) not available — use Telegram QR or Full-Device SOCKS5 QR")
        }
        val tunIf = detectActiveTunInterface()
            ?: return false to (if (isFa) "رابط tun فعال یافت نشد (حالت VPN TUN لازم است)" else "No active TUN interface found")
        val hsPair = detectHotspotInterfaceAndSubnet()
            ?: return false to (if (isFa) "ابتدا Hotspot گوشی را روشن کنید" else "Enable Android Hotspot first")
        val hsIf = hsPair.first
        val subnet = hsPair.second

        stopRootTransparentHotspot(async = false)

        val (_, tableOut) = execSu("ip route show table all | grep 'dev $tunIf' | head -n 6", 3L)
        val tableMatch = Regex("table\\s+([A-Za-z0-9_.-]+)").find(tableOut)?.groupValues?.get(1).orEmpty()
        val safeTable = tableMatch.takeIf { it.matches(Regex("^[A-Za-z0-9_.-]+$")) } ?: tunIf

        val setupScript = buildString {
            appendLine("sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true")
            appendLine("iptables -N KPC_TETHER 2>/dev/null || iptables -F KPC_TETHER")
            appendLine("iptables -D FORWARD -j KPC_TETHER 2>/dev/null || true")
            appendLine("iptables -I FORWARD 1 -j KPC_TETHER")
            appendLine("iptables -A KPC_TETHER -i $hsIf -o $tunIf -j ACCEPT")
            appendLine("iptables -A KPC_TETHER -i $tunIf -o $hsIf -m state --state RELATED,ESTABLISHED -j ACCEPT")
            appendLine("iptables -t nat -N KPC_TETHER_NAT 2>/dev/null || iptables -t nat -F KPC_TETHER_NAT")
            appendLine("iptables -t nat -D POSTROUTING -j KPC_TETHER_NAT 2>/dev/null || true")
            appendLine("iptables -t nat -I POSTROUTING 1 -j KPC_TETHER_NAT")
            appendLine("iptables -t nat -A KPC_TETHER_NAT -s $subnet -o $tunIf -j MASQUERADE")
            appendLine("ip rule del iif $hsIf priority 9000 2>/dev/null || true")
            appendLine("ip rule add iif $hsIf lookup $safeTable priority 9000")
            appendLine("echo KPC_ROOT_OK")
        }
        val (code, out) = execSu(setupScript, 6L)
        return if (code == 0 && out.contains("KPC_ROOT_OK")) {
            activeRootHotspotIf = hsIf
            activeRootTunIf = tunIf
            activeRootTable = safeTable
            activeRootSubnet = subnet
            val infoStr = "$hsIf -> $tunIf ($subnet)"
            runOnMain {
                isRootHotspotActive = true
                activeRootInfo = infoStr
            }
            AppLogger.log("WIFI-SHARE ROOT: Transparent hotspot active ($infoStr, table=$safeTable)")
            true to (if (isFa) "✓ تونل شفاف روت فعال شد: $hsIf ➔ $tunIf (همه برنامه‌ها خودکار!)" else "✓ Root Transparent Hotspot active: $hsIf -> $tunIf")
        } else {
            stopRootTransparentHotspot(async = false)
            false to "Root rule error: ${out.take(120)}"
        }
    }

    @JvmOverloads
    fun stopRootTransparentHotspot(async: Boolean = true) {
        val hsIf = activeRootHotspotIf
        activeRootHotspotIf = ""
        activeRootTunIf = ""
        activeRootTable = ""
        activeRootSubnet = ""
        val wasActive = isRootHotspotActive
        runOnMain {
            isRootHotspotActive = false
            activeRootInfo = ""
        }
        if (!wasActive && hsIf.isEmpty()) return

        val cleanTask = Runnable {
            val clean = buildString {
                if (hsIf.isNotEmpty() && SAFE_IFACE_REGEX.matches(hsIf)) {
                    appendLine("ip rule del iif $hsIf priority 9000 2>/dev/null || true")
                }
                appendLine("iptables -D FORWARD -j KPC_TETHER 2>/dev/null || true")
                appendLine("iptables -F KPC_TETHER 2>/dev/null || true")
                appendLine("iptables -X KPC_TETHER 2>/dev/null || true")
                appendLine("iptables -t nat -D POSTROUTING -j KPC_TETHER_NAT 2>/dev/null || true")
                appendLine("iptables -t nat -F KPC_TETHER_NAT 2>/dev/null || true")
                appendLine("iptables -t nat -X KPC_TETHER_NAT 2>/dev/null || true")
            }
            execSu(clean, 5L)
            AppLogger.log("WIFI-SHARE ROOT: Transparent hotspot rules removed")
        }
        if (async) {
            thread(start = true, isDaemon = true, name = "KpcRootTeardown") { cleanTask.run() }
        } else {
            cleanTask.run()
        }
    }

    // ==================== Network Helpers ====================
    fun detectLocalWifiOrHotspotIps(): List<Pair<String, String>> {
        val list = mutableListOf<Pair<String, String>>()
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return emptyList()
            for (nif in ifaces) {
                if (!nif.isUp || nif.isLoopback) continue
                val nLow = nif.name.lowercase()
                if (nLow.startsWith("tun") || nLow.startsWith("ppp") || nLow.startsWith("rmnet") ||
                    nLow.startsWith("ccmni") || nLow.startsWith("v4-") || nLow.startsWith("dummy")
                ) continue
                for (addr in nif.inetAddresses) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                        val ip = addr.hostAddress.orEmpty()
                        if (ip.isNotBlank() && !ip.startsWith("10.10.10.")) {
                            val tag = when {
                                nLow.contains("ap") || nLow.contains("softap") || nLow.contains("swlan") || ip == "192.168.43.1" -> "Hotspot (${nif.name})"
                                nLow.contains("wlan") -> "Wi-Fi (${nif.name})"
                                else -> nif.name
                            }
                            list.add(ip to tag)
                        }
                    }
                }
            }
        } catch (_: Throwable) {}
        return list.sortedWith(compareByDescending<Pair<String, String>> { it.second.startsWith("Hotspot") }.thenBy { it.first })
    }

    fun openHotspotSettings(context: Context) {
        try {
            context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (_: Throwable) {
            try {
                context.startActivity(Intent(Settings.ACTION_WIFI_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            } catch (_: Throwable) {}
        }
    }

    fun openTelegramSocksLink(context: Context, uriStr: String) {
        try {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(uriStr)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (_: Throwable) {}
    }

    fun blockClientIp(ip: String) {
        if (ip.isBlank()) return
        blockedIps.add(ip)
        clientsMap.remove(ip)
        refreshSnapshots()
        AppLogger.log("WIFI-SHARE: Blocked client $ip")
    }

    fun clearBlockedIps() {
        blockedIps.clear()
        refreshSnapshots()
    }

    fun resetQuotaStats() {
        totalCounter.set(0L)
        runOnMain { totalSharedBytes = 0L }
        clientsMap.values.forEach {
            it.bytesUp.set(0L)
            it.bytesDown.set(0L)
        }
        refreshSnapshots(force = true)
    }

    private fun refreshSnapshots(force: Boolean = false) {
        val now = System.currentTimeMillis()
        if (!force) {
            val prev = lastSnapshotUiSyncMs.get()
            if (now - prev < 400L || !lastSnapshotUiSyncMs.compareAndSet(prev, now)) return
        }
        val staleKeys = clientsMap.entries
            .filter { it.value.activeConns.get() <= 0 && (now - it.value.lastSeenMs) > 90_000L }
            .map { it.key }
        staleKeys.forEach { clientsMap.remove(it) }

        val snap = clientsMap.values.map {
            WifiClientInfo(
                ip = it.ip,
                activeConnections = it.activeConns.get().coerceAtLeast(0),
                bytesUp = it.bytesUp.get(),
                bytesDown = it.bytesDown.get(),
                lastSeenMs = it.lastSeenMs
            )
        }.sortedByDescending { it.activeConnections }
        val blockedList = blockedIps.toList()
        val curTotal = totalCounter.get()
        runOnMain {
            activeClientsSnapshot.clear()
            activeClientsSnapshot.addAll(snap)
            blockedIpsSnapshot.clear()
            blockedIpsSnapshot.addAll(blockedList)
            totalSharedBytes = curTotal
        }
    }

    private fun acquireClientSlot(context: Context, clientIp: String): Pair<WifiClientRecord?, String?> {
        if (blockedIps.contains(clientIp)) return null to "Blocked IP"
        val dataCapMb = getDataLimitMb(context)
        if (dataCapMb > 0 && totalCounter.get() >= dataCapMb.toLong() * 1024L * 1024L) {
            AppLogger.log("WIFI-SHARE: Data limit ($dataCapMb MB) reached. Stopping WiFi share.")
            stop()
            return null to "Data quota reached"
        }
        val now = System.currentTimeMillis()
        val existing = clientsMap[clientIp]
        if (existing != null) {
            existing.lastSeenMs = now
            existing.activeConns.incrementAndGet()
            refreshSnapshots()
            return existing to null
        }

        val stale = clientsMap.entries
            .filter { it.value.activeConns.get() <= 0 && (now - it.value.lastSeenMs) > 60_000L }
            .map { it.key }
        stale.forEach { clientsMap.remove(it) }

        val maxUsers = getMaxUsers(context)
        if (maxUsers > 0 && clientsMap.size >= maxUsers) {
            AppLogger.log("WIFI-SHARE: Rejected $clientIp (User limit $maxUsers reached)")
            return null to "Max user limit ($maxUsers) reached"
        }

        val rec = WifiClientRecord(clientIp)
        clientsMap[clientIp] = rec
        rec.activeConns.incrementAndGet()
        refreshSnapshots()
        return rec to null
    }

    private fun releaseClientSlot(rec: WifiClientRecord?) {
        if (rec == null) return
        rec.activeConns.decrementAndGet().coerceAtLeast(0)
        rec.lastSeenMs = System.currentTimeMillis()
    }

    @Synchronized
    fun start(context: Context): Pair<Boolean, String> {
        val ctx = context.applicationContext
        appContext = ctx
        val isFa = AppTheme.isFa

        val tunnelUp = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
        if (!tunnelUp) {
            val err = if (isFa) "⚠ ابتدا به یک سرور VPN متصل شوید" else "⚠ Connect to a VPN server first"
            runOnMain { lastStatusMessage = err }
            return false to err
        }
        if (OpenVpnEngine.isRunning) {
            val err = if (isFa) "⚠ در حالت OpenVPN پروکسی محلی وجود ندارد — از تب All Apps روی Root Transparent Hotspot بزنید یا از VLESS/HY2/AWG/Aether/FirefoxVPN استفاده کنید"
            else "⚠ OpenVPN TUN has no local SOCKS5; use Root Transparent Hotspot or VLESS/HY2/AWG/Aether/FirefoxVPN"
            runOnMain { lastStatusMessage = err }
            return false to err
        }

        stop()
        return try {
            val hPort = getHttpPort(ctx)
            val sPort = getSocksPort(ctx)
            cachedDataLimitMb = getDataLimitMb(ctx)
            cachedSpeedLimitKbps = getSpeedLimitKbps(ctx)
            val hSrv = ServerSocket(hPort, 256, InetAddress.getByName("0.0.0.0"))
            val sSrv = ServerSocket(sPort, 256, InetAddress.getByName("0.0.0.0"))
            httpServerSocket = hSrv
            socksServerSocket = sSrv
            totalCounter.set(0L)
            clientsMap.clear()
            runningFlag = true
            runOnMain {
                activeHttpPort = hPort
                activeSocksPort = sPort
                totalSharedBytes = 0L
                isRunning = true
            }

            thread(start = true, isDaemon = true, name = "WifiShareHttpAccept") {
                while (runningFlag && !hSrv.isClosed) {
                    try {
                        val client = hSrv.accept()
                        thread(start = true, isDaemon = true, name = "WifiShareHttpWorker") {
                            handleHttpProxyClient(ctx, client)
                        }
                    } catch (_: Throwable) {
                        if (!runningFlag) break
                    }
                }
            }

            thread(start = true, isDaemon = true, name = "WifiShareSocksAccept") {
                while (runningFlag && !sSrv.isClosed) {
                    try {
                        val client = sSrv.accept()
                        thread(start = true, isDaemon = true, name = "WifiShareSocksWorker") {
                            handleSocks5ProxyClient(ctx, client)
                        }
                    } catch (_: Throwable) {
                        if (!runningFlag) break
                    }
                }
            }

            val ipHint = detectLocalWifiOrHotspotIps().firstOrNull()?.first ?: "192.168.43.1"
            val msg = if (isFa) "✓ اشتراک WiFi فعال شد (TCP + UDP + Portal) • $ipHint:$hPort"
            else "✓ Share on WiFi Active (TCP + UDP + Portal) • $ipHint:$hPort"
            runOnMain { lastStatusMessage = msg }
            AppLogger.log("WIFI-SHARE STARTED: HTTP=0.0.0.0:$hPort | SOCKS5=0.0.0.0:$sPort (UDP enabled) | MaxUsers=${getMaxUsers(ctx)}")
            true to msg
        } catch (e: Throwable) {
            stop()
            val err = "ERR: ${e.message}"
            runOnMain { lastStatusMessage = err }
            false to err
        }
    }

    @Synchronized
    fun stop() {
        runningFlag = false
        try { httpServerSocket?.close() } catch (_: Throwable) {}
        try { socksServerSocket?.close() } catch (_: Throwable) {}
        httpServerSocket = null
        socksServerSocket = null
        clientsMap.clear()
        runOnMain {
            isRunning = false
            activeClientsSnapshot.clear()
        }
        stopRootTransparentHotspot()
    }

    private fun readHttpHeaderAndOverflow(inp: InputStream): Pair<String, ByteArray>? {
        val bos = ByteArrayOutputStream(1024)
        val buf = ByteArray(1024)
        var foundSep = -1
        while (bos.size() < 16384) {
            val n = inp.read(buf)
            if (n <= 0) break
            bos.write(buf, 0, n)
            val arr = bos.toByteArray()
            for (i in 0 until arr.size - 3) {
                if (arr[i] == 13.toByte() && arr[i + 1] == 10.toByte() && arr[i + 2] == 13.toByte() && arr[i + 3] == 10.toByte()) {
                    foundSep = i
                    break
                }
            }
            if (foundSep >= 0) {
                val hdr = String(arr, 0, foundSep, Charsets.ISO_8859_1)
                val overflow = if (foundSep + 4 < arr.size) arr.copyOfRange(foundSep + 4, arr.size) else ByteArray(0)
                return hdr to overflow
            }
        }
        return null
    }

    private fun readExact(inp: InputStream, len: Int): ByteArray? {
        if (len <= 0 || len > 1024) return null
        val b = ByteArray(len)
        var off = 0
        while (off < len) {
            val r = inp.read(b, off, len - off)
            if (r <= 0) return null
            off += r
        }
        return b
    }

    private fun isBlockedPrivateTarget(rawHost: String): Boolean {
        val h = rawHost.trim().lowercase().removeSurrounding("[", "]").substringBefore("%")
        if (h.isEmpty() || h == "localhost" || h.endsWith(".localhost") || h == "0.0.0.0" || h == "::1" || h == "::") {
            return true
        }
        // Block obfuscated integer or hex IPv4 literals (e.g. 2130706433, 0x7f000001)
        if (h.matches(Regex("^\\d+$")) || h.startsWith("0x")) return true
        if (h.contains(":")) {
            // IPv6 link-local / ULA (only checked when ':' is present so fc2.com / fdic.gov remain accessible!)
            if (h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true
            if (h.contains(":ffff:")) {
                val mappedV4 = h.substringAfterLast(":")
                if (mappedV4.contains(".")) return isBlockedPrivateTarget(mappedV4)
            }
            return false
        }
        if (h.startsWith("127.") || h.startsWith("10.") || h.startsWith("192.168.") || h.startsWith("169.254.") || h.startsWith("0.")) {
            return true
        }
        if (h.startsWith("172.")) {
            val second = h.substringAfter("172.").substringBefore(".").toIntOrNull()
            if (second != null && second in 16..31) return true
        }
        if (h.startsWith("100.")) {
            val second = h.substringAfter("100.").substringBefore(".").toIntOrNull()
            if (second != null && second in 64..127) return true
        }
        return false
    }

    private fun constantTimeEquals(a: String, b: String): Boolean {
        return MessageDigest.isEqual(a.toByteArray(Charsets.UTF_8), b.toByteArray(Charsets.UTF_8))
    }

    private fun dialUpstreamSocks5Domain(host: String, port: Int): Socket? {
        if (isBlockedPrivateTarget(host)) return null
        val upstreamPort = CoreBridge.getActiveSocks5Port()
        var s: Socket? = null
        return try {
            s = Socket()
            s.tcpNoDelay = true
            s.connect(InetSocketAddress("127.0.0.1", upstreamPort), 6000)
            s.soTimeout = 45000
            val out = s.getOutputStream()
            val inp = s.getInputStream()

            out.write(byteArrayOf(0x05, 0x01, 0x00)); out.flush()
            val g = readExact(inp, 2) ?: run { s.close(); return null }
            if (g[0] != 0x05.toByte() || g[1] != 0x00.toByte()) { s.close(); return null }

            val hBytes = host.toByteArray(Charsets.US_ASCII)
            if (hBytes.size > 250) { s.close(); return null }
            val req = ByteArray(4 + 1 + hBytes.size + 2)
            req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03
            req[4] = hBytes.size.toByte()
            System.arraycopy(hBytes, 0, req, 5, hBytes.size)
            req[5 + hBytes.size] = ((port ushr 8) and 0xFF).toByte()
            req[6 + hBytes.size] = (port and 0xFF).toByte()
            out.write(req); out.flush()

            val rep = readExact(inp, 4) ?: run { s.close(); return null }
            if (rep[1] != 0x00.toByte()) { s.close(); return null }
            when (rep[3].toInt() and 0xFF) {
                0x01 -> readExact(inp, 6) ?: run { s.close(); return null }
                0x04 -> readExact(inp, 18) ?: run { s.close(); return null }
                0x03 -> {
                    val l = inp.read()
                    if (l > 0) readExact(inp, l + 2) ?: run { s.close(); return null }
                }
            }
            s
        } catch (_: Throwable) {
            try { s?.close() } catch (_: Throwable) {}
            null
        }
    }

    private fun buildPacResponse(localIp: String, hPort: Int, sPort: Int): String {
        return """
function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || shExpMatch(host, "*.local") ||
      isInNet(host, "10.0.0.0", "255.0.0.0") ||
      isInNet(host, "172.16.0.0", "255.240.0.0") ||
      isInNet(host, "192.168.0.0", "255.255.0.0") ||
      isInNet(host, "127.0.0.0", "255.0.0.0")) {
    return "DIRECT";
  }
  return "PROXY $localIp:$hPort; SOCKS5 $localIp:$sPort; DIRECT";
}
""".trimIndent()
    }

    private fun buildPortalHtml(context: Context, localIp: String, hPort: Int, sPort: Int): String {
        val authOn = isAuthRequired(context)
        val tgLink = if (authOn) "tg://socks?server=$localIp&port=$sPort"
        else buildTelegramSocksUri(localIp, sPort, false, "", "")
        val socksLink = if (authOn) "socks://$localIp:$sPort#KeepConnect-WiFi"
        else buildSocksClientUri(localIp, sPort, false, "", "")
        val authNote = if (authOn) "<p class='note'>Auth is enabled — enter username &amp; password from host device.</p>" else ""
        return """<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
<title>KeepConnect WiFi Tunnel</title>
<style>body{margin:0;background:#010B13;color:#E2E8F0;font-family:system-ui,sans-serif;padding:20px}
.card{max-width:440px;margin:0 auto;background:#1B1B1B;border:1px solid #2DD4BF;border-radius:16px;padding:20px}
h2{margin:0 0 6px;color:#2DD4BF}p{color:#94A3B8;font-size:13px;line-height:1.5}
a.btn{display:block;text-align:center;text-decoration:none;padding:13px;border-radius:10px;font-weight:700;margin-top:10px}
.tg{background:#0284C7;color:#fff}.vp{background:#024F4D;color:#fff}.pac{background:#262626;color:#2DD4BF;border:1px solid #3A3A3A}
code{display:block;background:#0A1018;padding:10px;border-radius:8px;color:#4ADE80;margin-top:10px;font-size:12px;word-break:break-all}
.note{color:#FBBF24;font-size:12px}</style></head><body>
<div class='card'><h2>KeepConnect Pro</h2><p>Hotspot Tunnel Setup (All Apps &amp; Telegram)</p>$authNote
<a class='btn tg' href='$tgLink'>1. Enable in Telegram (1-Tap)</a>
<a class='btn vp' href='$socksLink'>2. Import Full-Device SOCKS5 VPN</a>
<a class='btn pac' href='/proxy.pac'>Download Auto-Config (proxy.pac)</a>
<code>HTTP Proxy: $localIp:$hPort&#10;SOCKS5 (TCP+UDP): $localIp:$sPort&#10;PAC URL: http://$localIp:$hPort/proxy.pac</code>
<p style='margin-top:12px;font-size:11.5px'>For ALL apps (Instagram, Games, YouTube) on non-rooted phones, paste the SOCKS5 link above into KeepConnect / v2rayNG / NekoBox / Shadowrocket and tap Connect.</p>
</div></body></html>"""
    }

    private fun handleHttpProxyClient(context: Context, client: Socket) {
        val clientIp = client.inetAddress?.hostAddress ?: "unknown"
        var rec: WifiClientRecord? = null
        var upstream: Socket? = null
        try {
            client.soTimeout = 45000
            client.tcpNoDelay = true
            val inp = client.getInputStream()
            val out = client.getOutputStream()

            val (recObj, rejReason) = acquireClientSlot(context, clientIp)
            rec = recObj
            if (rec == null) {
                val msg = rejReason ?: "Limit exceeded"
                val resp = "HTTP/1.1 429 Too Many Requests\r\nContent-Length: ${msg.length}\r\nConnection: close\r\n\r\n$msg"
                try { out.write(resp.toByteArray(Charsets.US_ASCII)); out.flush() } catch (_: Throwable) {}
                return
            }

            val parsedHdr = readHttpHeaderAndOverflow(inp) ?: return
            val rawHdr = parsedHdr.first
            val overflow = parsedHdr.second
            val lines = rawHdr.split("\r\n")
            val reqLine = lines.firstOrNull()?.trim().orEmpty()
            val parts = reqLine.split(" ")
            if (parts.size < 2) return
            val method = parts[0].uppercase()
            val targetRaw = parts[1].trim()

            // Direct origin-form portal & PAC file serving (no auth required for .pac / setup guide)
            if (method == "GET" && (targetRaw == "/" || targetRaw == "/index.html" || targetRaw == "/proxy.pac" || targetRaw == "/wpad.dat")) {
                val localIp = (client.localAddress?.hostAddress ?: detectLocalWifiOrHotspotIps().firstOrNull()?.first ?: "192.168.43.1")
                val isPac = targetRaw == "/proxy.pac" || targetRaw == "/wpad.dat"
                val bodyStr = if (isPac) buildPacResponse(localIp, activeHttpPort, activeSocksPort)
                else buildPortalHtml(context, localIp, activeHttpPort, activeSocksPort)
                val bodyBytes = bodyStr.toByteArray(Charsets.UTF_8)
                val contentType = if (isPac) "application/x-ns-proxy-autoconfig" else "text/html; charset=utf-8"
                val hdrOut = "HTTP/1.1 200 OK\r\nContent-Type: $contentType\r\nContent-Length: ${bodyBytes.size}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
                out.write(hdrOut.toByteArray(Charsets.US_ASCII))
                out.write(bodyBytes)
                out.flush()
                return
            }

            if (isAuthRequired(context)) {
                val authLine = lines.firstOrNull { it.startsWith("Proxy-Authorization:", ignoreCase = true) }
                var authOk = false
                if (authLine != null) {
                    val b64 = authLine.substringAfter("Basic", "").trim()
                    if (b64.isNotEmpty()) {
                        val decoded = try { String(Base64.decode(b64, Base64.DEFAULT), Charsets.UTF_8) } catch (_: Throwable) { "" }
                        val expected = "${getUsername(context)}:${getPassword(context)}"
                        authOk = constantTimeEquals(decoded, expected)
                    }
                }
                if (!authOk) {
                    val resp = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"KeepConnect WiFi Share\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    out.write(resp.toByteArray(Charsets.US_ASCII)); out.flush()
                    return
                }
            }

            if (method == "CONNECT") {
                val host = targetRaw.substringBeforeLast(":").removeSurrounding("[", "]").trim()
                val port = targetRaw.substringAfterLast(":", "443").toIntOrNull()?.takeIf { it in 1..65535 } ?: 443
                upstream = dialUpstreamSocks5Domain(host, port)
                if (upstream == null) {
                    out.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n".toByteArray()); out.flush()
                    return
                }
                out.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.US_ASCII)); out.flush()
                if (overflow.isNotEmpty()) {
                    upstream.getOutputStream().write(overflow)
                    upstream.getOutputStream().flush()
                }
                relayBidirectional(context, client, upstream, rec)
            } else {
                val u = URL(if (targetRaw.startsWith("http://", true) || targetRaw.startsWith("https://", true)) targetRaw else "http://$targetRaw")
                if (!u.protocol.equals("http", true) && !u.protocol.equals("https", true)) {
                    out.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".toByteArray()); out.flush()
                    return
                }
                val host = u.host
                val port = if (u.port > 0) u.port.coerceIn(1, 65535) else if (u.protocol.equals("https", true)) 443 else 80
                val pathQ = u.path.ifBlank { "/" } + (if (!u.query.isNullOrBlank()) "?${u.query}" else "")
                upstream = dialUpstreamSocks5Domain(host, port)
                if (upstream == null) {
                    out.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n".toByteArray()); out.flush()
                    return
                }
                val rebuilt = StringBuilder()
                rebuilt.append("$method $pathQ ${parts.getOrNull(2) ?: "HTTP/1.1"}\r\n")
                for (i in 1 until lines.size) {
                    val l = lines[i]
                    if (l.isBlank()) continue
                    if (l.startsWith("Proxy-Connection:", true) || l.startsWith("Proxy-Authorization:", true)) continue
                    rebuilt.append(l).append("\r\n")
                }
                rebuilt.append("\r\n")
                val upOut = upstream.getOutputStream()
                upOut.write(rebuilt.toString().toByteArray(Charsets.ISO_8859_1))
                if (overflow.isNotEmpty()) upOut.write(overflow)
                upOut.flush()
                relayBidirectional(context, client, upstream, rec)
            }
        } catch (_: Throwable) {
        } finally {
            releaseClientSlot(rec)
            try { upstream?.close() } catch (_: Throwable) {}
            try { client.close() } catch (_: Throwable) {}
        }
    }

    private fun extractSocks5UdpDestHost(data: ByteArray, len: Int): String? {
        if (len < 10 || data[0] != 0.toByte() || data[1] != 0.toByte() || data[2] != 0.toByte()) return null
        return try {
            when (data[3].toInt() and 0xFF) {
                0x01 -> if (len >= 10) InetAddress.getByAddress(data.copyOfRange(4, 8)).hostAddress else null
                0x03 -> {
                    val dLen = data[4].toInt() and 0xFF
                    if (len >= 7 + dLen) String(data, 5, dLen, Charsets.UTF_8) else null
                }
                0x04 -> if (len >= 22) InetAddress.getByAddress(data.copyOfRange(4, 20)).hostAddress else null
                else -> null
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun handleSocks5UdpAssociate(
        context: Context,
        clientTcp: Socket,
        clientIp: String,
        out: OutputStream,
        rec: WifiClientRecord
    ) {
        var upCtrl: Socket? = null
        var clientUdpSock: DatagramSocket? = null
        var upUdpSock: DatagramSocket? = null
        val alive = AtomicBoolean(true)
        try {
            val upstreamPort = CoreBridge.getActiveSocks5Port()
            upCtrl = Socket().apply {
                tcpNoDelay = true
                connect(InetSocketAddress("127.0.0.1", upstreamPort), 5000)
                soTimeout = 5000
            }
            val uOut = upCtrl.getOutputStream()
            val uIn = upCtrl.getInputStream()
            uOut.write(byteArrayOf(0x05, 0x01, 0x00)); uOut.flush()
            val g = readExact(uIn, 2) ?: return
            if (g[0] != 0x05.toByte() || g[1] != 0x00.toByte()) return

            // Request UDP ASSOCIATE from upstream Xray SOCKS5
            uOut.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); uOut.flush()
            val rep = readExact(uIn, 4) ?: return
            if (rep[1] != 0x00.toByte()) {
                out.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); out.flush()
                return
            }
            val upUdpPort = when (rep[3].toInt() and 0xFF) {
                0x01 -> {
                    val b = readExact(uIn, 6) ?: return
                    ((b[4].toInt() and 0xFF) shl 8) or (b[5].toInt() and 0xFF)
                }
                0x04 -> {
                    val b = readExact(uIn, 18) ?: return
                    ((b[16].toInt() and 0xFF) shl 8) or (b[17].toInt() and 0xFF)
                }
                0x03 -> {
                    val l = uIn.read()
                    if (l <= 0) return
                    val b = readExact(uIn, l + 2) ?: return
                    ((b[l].toInt() and 0xFF) shl 8) or (b[l + 1].toInt() and 0xFF)
                }
                else -> return
            }
            if (upUdpPort !in 1..65535) return
            upCtrl.soTimeout = 0

            val upUdpAddr = InetAddress.getByName("127.0.0.1")
            clientUdpSock = DatagramSocket(0)
            upUdpSock = DatagramSocket(0)

            val localIpBytes = (clientTcp.localAddress as? Inet4Address)?.address
                ?: InetAddress.getByName(detectLocalWifiOrHotspotIps().firstOrNull()?.first ?: "192.168.43.1").address
            val cPort = clientUdpSock.localPort
            val reply = byteArrayOf(
                0x05, 0x00, 0x00, 0x01,
                localIpBytes[0], localIpBytes[1], localIpBytes[2], localIpBytes[3],
                ((cPort ushr 8) and 0xFF).toByte(), (cPort and 0xFF).toByte()
            )
            out.write(reply); out.flush()

            val clientUdpEndpoint = java.util.concurrent.atomic.AtomicReference<InetSocketAddress?>(null)
            val upDone = CountDownLatch(1)

            // Client UDP -> Upstream Xray SOCKS5 UDP
            thread(start = true, isDaemon = true, name = "WifiShareUdpUp") {
                val buf = ByteArray(65535)
                try {
                    while (isRunning && alive.get() && !clientUdpSock.isClosed) {
                        val pkt = DatagramPacket(buf, buf.size)
                        clientUdpSock.receive(pkt)
                        if (pkt.address?.hostAddress != clientIp) continue
                        val dstHost = extractSocks5UdpDestHost(pkt.data, pkt.length) ?: continue
                        if (isBlockedPrivateTarget(dstHost)) continue
                        clientUdpEndpoint.set(InetSocketAddress(pkt.address, pkt.port))
                        val fwd = DatagramPacket(pkt.data, pkt.offset, pkt.length, upUdpAddr, upUdpPort)
                        upUdpSock.send(fwd)
                        rec.lastSeenMs = System.currentTimeMillis()
                        rec.bytesUp.addAndGet(pkt.length.toLong())
                        val cur = totalCounter.addAndGet(pkt.length.toLong())
                        syncTotalBytesThrottled(cur)
                        val capMb = cachedDataLimitMb
                        if (capMb > 0 && cur >= capMb.toLong() * 1024L * 1024L) { stop(); break }
                    }
                } catch (_: Throwable) {
                } finally {
                    alive.set(false)
                    upDone.countDown()
                }
            }

            // Upstream Xray SOCKS5 UDP -> Client UDP
            thread(start = true, isDaemon = true, name = "WifiShareUdpDown") {
                val buf = ByteArray(65535)
                try {
                    while (isRunning && alive.get() && !upUdpSock.isClosed) {
                        val pkt = DatagramPacket(buf, buf.size)
                        upUdpSock.receive(pkt)
                        val ep = clientUdpEndpoint.get() ?: continue
                        val fwd = DatagramPacket(pkt.data, pkt.offset, pkt.length, ep.address, ep.port)
                        clientUdpSock.send(fwd)
                        rec.lastSeenMs = System.currentTimeMillis()
                        rec.bytesDown.addAndGet(pkt.length.toLong())
                        val cur = totalCounter.addAndGet(pkt.length.toLong())
                        syncTotalBytesThrottled(cur)
                    }
                } catch (_: Throwable) {
                } finally {
                    alive.set(false)
                }
            }

            // Keep UDP association alive until client closes TCP control channel
            clientTcp.soTimeout = 0
            val tcpIn = clientTcp.getInputStream()
            val drain = ByteArray(64)
            while (isRunning && alive.get()) {
                val r = tcpIn.read(drain)
                if (r < 0) break
            }
            upDone.await(150, TimeUnit.MILLISECONDS)
        } catch (_: Throwable) {
        } finally {
            alive.set(false)
            try { clientUdpSock?.close() } catch (_: Throwable) {}
            try { upUdpSock?.close() } catch (_: Throwable) {}
            try { upCtrl?.close() } catch (_: Throwable) {}
        }
    }

    private fun handleSocks5ProxyClient(context: Context, client: Socket) {
        val clientIp = client.inetAddress?.hostAddress ?: "unknown"
        var rec: WifiClientRecord? = null
        var upstream: Socket? = null
        try {
            client.soTimeout = 45000
            client.tcpNoDelay = true
            val inp = client.getInputStream()
            val out = client.getOutputStream()

            val (recObj, _) = acquireClientSlot(context, clientIp)
            rec = recObj
            if (rec == null) return

            val ver = inp.read()
            if (ver != 0x05) return
            val nMethods = inp.read()
            if (nMethods !in 1..255) return
            val methods = readExact(inp, nMethods) ?: return

            if (isAuthRequired(context)) {
                if (!methods.contains(0x02.toByte())) {
                    out.write(byteArrayOf(0x05, 0xFF.toByte())); out.flush(); return
                }
                out.write(byteArrayOf(0x05, 0x02)); out.flush()
                val authVer = inp.read()
                if (authVer != 0x01) return
                val uLen = inp.read()
                val uBytes = if (uLen > 0) readExact(inp, uLen) ?: return else ByteArray(0)
                val pLen = inp.read()
                val pBytes = if (pLen > 0) readExact(inp, pLen) ?: return else ByteArray(0)
                val uStr = String(uBytes, Charsets.UTF_8)
                val pStr = String(pBytes, Charsets.UTF_8)
                if (!constantTimeEquals(uStr, getUsername(context)) || !constantTimeEquals(pStr, getPassword(context))) {
                    out.write(byteArrayOf(0x01, 0x01)); out.flush(); return
                }
                out.write(byteArrayOf(0x01, 0x00)); out.flush()
            } else {
                out.write(byteArrayOf(0x05, 0x00)); out.flush()
            }

            val reqHdr = readExact(inp, 4) ?: return
            if (reqHdr[0] != 0x05.toByte()) return
            val cmd = reqHdr[1].toInt() and 0xFF
            val atyp = reqHdr[3].toInt() and 0xFF
            val targetHost = when (atyp) {
                0x01 -> InetAddress.getByAddress(readExact(inp, 4) ?: return).hostAddress ?: return
                0x03 -> {
                    val l = inp.read()
                    String(readExact(inp, l) ?: return, Charsets.UTF_8)
                }
                0x04 -> InetAddress.getByAddress(readExact(inp, 16) ?: return).hostAddress ?: return
                else -> return
            }
            val pBytes = readExact(inp, 2) ?: return
            val targetPort = ((pBytes[0].toInt() and 0xFF) shl 8) or (pBytes[1].toInt() and 0xFF)

            if (cmd == 0x03) {
                handleSocks5UdpAssociate(context, client, clientIp, out, rec)
                return
            }
            if (cmd != 0x01) {
                out.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); out.flush(); return
            }

            upstream = dialUpstreamSocks5Domain(targetHost, targetPort)
            if (upstream == null) {
                out.write(byteArrayOf(0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); out.flush(); return
            }
            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); out.flush()
            relayBidirectional(context, client, upstream, rec)
        } catch (_: Throwable) {
        } finally {
            releaseClientSlot(rec)
            try { upstream?.close() } catch (_: Throwable) {}
            try { client.close() } catch (_: Throwable) {}
        }
    }

    private fun pipeWithLimits(
        context: Context,
        inp: InputStream,
        out: OutputStream,
        rec: WifiClientRecord,
        isUpload: Boolean
    ) {
        val buf = ByteArray(16384)
        var winStart = System.currentTimeMillis()
        var winBytes = 0L
        while (runningFlag) {
            val n = inp.read(buf)
            if (n <= 0) break
            out.write(buf, 0, n); out.flush()

            rec.lastSeenMs = System.currentTimeMillis()
            if (isUpload) rec.bytesUp.addAndGet(n.toLong()) else rec.bytesDown.addAndGet(n.toLong())
            val curTotal = totalCounter.addAndGet(n.toLong())
            syncTotalBytesThrottled(curTotal)

            val dataCapMb = cachedDataLimitMb
            if (dataCapMb > 0 && curTotal >= dataCapMb.toLong() * 1024L * 1024L) {
                stop(); break
            }

            val capKbps = cachedSpeedLimitKbps
            if (capKbps > 0) {
                winBytes += n
                val maxPerSec = capKbps.toLong() * 1024L
                val elapsed = System.currentTimeMillis() - winStart
                if (winBytes >= maxPerSec) {
                    val sleepMs = (1000L - elapsed).coerceIn(10L, 1000L)
                    try { Thread.sleep(sleepMs) } catch (_: Throwable) { break }
                    winStart = System.currentTimeMillis(); winBytes = 0L
                } else if (elapsed >= 1000L) {
                    winStart = System.currentTimeMillis(); winBytes = 0L
                }
            }
        }
    }

    private fun relayBidirectional(context: Context, client: Socket, upstream: Socket, rec: WifiClientRecord) {
        val downThread = thread(start = true, isDaemon = true, name = "WifiShareDown") {
            try {
                pipeWithLimits(context, upstream.getInputStream(), client.getOutputStream(), rec, isUpload = false)
            } catch (_: Throwable) {
            } finally {
                try { client.close() } catch (_: Throwable) {}
            }
        }
        try {
            pipeWithLimits(context, client.getInputStream(), upstream.getOutputStream(), rec, isUpload = true)
        } catch (_: Throwable) {
        } finally {
            try { upstream.close() } catch (_: Throwable) {}
            try { downThread.join(250) } catch (_: Throwable) {}
        }
    }
}