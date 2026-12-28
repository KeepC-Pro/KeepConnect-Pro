package com.example.vpnclient.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.content.res.Configuration
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.widget.RemoteViews
import android.widget.Toast
import androidx.core.app.NotificationCompat
import com.example.vpnclient.R
import com.example.vpnclient.core.AppLogger
import com.example.vpnclient.core.CoreBridge
import com.example.vpnclient.core.DnsCleanResolver
import com.example.vpnclient.core.VipConfigVault
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.utils.AppFilterManager
import org.json.JSONArray
import java.util.Locale
import kotlin.concurrent.thread
import kotlin.math.max

class TunnelVpnService : VpnService() {

    companion object {
        @Volatile
        private var activeInstance: TunnelVpnService? = null

        @Volatile
        var lastTunFd: Int = -1

        @JvmStatic
        fun forceCloseAllTunDescriptors() {
            lastTunFd = -1
            try {
                val pfd = activeInstance?.vpnInterface
                activeInstance?.vpnInterface = null
                pfd?.close()
            } catch (_: Throwable) {}
            try {
                CoreBridge.forceReleaseSafeFd()
            } catch (_: Throwable) {}
        }

        const val ACTION_CONNECT = "com.example.vpnclient.service.CONNECT"
        const val ACTION_DISCONNECT = "com.example.vpnclient.service.DISCONNECT"
        const val ACTION_RESET = "com.example.vpnclient.service.RESET"
        const val ACTION_SWITCH = "com.example.vpnclient.service.SWITCH"
        const val ACTION_REFRESH_UI = "com.example.vpnclient.service.REFRESH_UI"
        const val EXTRA_CONFIG = "CONFIG_JSON"
        const val LOCAL_PROXY_PORT = 10808
        private const val NOTIFICATION_CHANNEL_ID = "kpc_sync_channel_v4"
        private const val NOTIFICATION_ID = 1004

        @Volatile var isVpnActive: Boolean = false
        @Volatile var isConnecting: Boolean = false
        @Volatile var connectingIsDns: Boolean = false
        @Volatile var isProxyOnlyActive: Boolean = false
        @Volatile var isActiveServerVipLocked: Boolean = false
        @Volatile var isTunnelIpv6Capable: Boolean = false
        @Volatile var isKillSwitchEngaged: Boolean = false
        @Volatile var isSystemAlwaysOn: Boolean = false
        @Volatile var isSystemLockdownActive: Boolean = false
        @Volatile var userRequestedStop: Boolean = false
        @Volatile var currentServerLabel: String = "KeepConnect Pro"
        @Volatile var currentProtocolLabel: String = "VLESS"
        @Volatile var connectedIpAddress: String = ""
        @Volatile var connectedIpVersion: String = "IPv4"
        @Volatile var connectedLocation: String = ""
        @Volatile var connectedCountryCode: String = ""
        @Volatile var proxyUpSpeedText: String = "↑ 0 B/s"
        @Volatile var proxyDownSpeedText: String = "↓ 0 B/s"
        @Volatile var proxyTotalText: String = "0 B"
        @Volatile var directUpSpeedText: String = "↑ 0 B/s"
        @Volatile var directDownSpeedText: String = "↓ 0 B/s"
        @Volatile var directTotalText: String = "0 B"

        fun getActiveVpnService(): VpnService? = activeInstance

        fun protectFd(fd: Int): Boolean {
            if (fd <= 0) return false
            return try { activeInstance?.protect(fd) ?: false } catch (_: Throwable) { false }
        }

        fun formatBytes(bytes: Long): String {
            val b = max(0L, bytes)
            return when {
                b < 1024L -> "$b B"
                b < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", b / 1024.0)
                b < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f MB", b / (1024.0 * 1024.0))
                else -> String.format(Locale.US, "%.2f GB", b / (1024.0 * 1024.0 * 1024.0))
            }
        }

        fun start(context: Context, configJson: String, bypassLan: Boolean = false) {
            userRequestedStop = false
            isConnecting = true
            AppLogger.init(context)
            AppLogger.saveLastConfig(context, configJson)
            AppLogger.log("====================================")
            val isProxy = context.getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE)
                .getString("service_mode", "VPN") == "PROXY_ONLY"
            AppLogger.log(
                if (isProxy) "STEP 1: Starting KeepConnect (PROXY MODE - PORT: $LOCAL_PROXY_PORT)"
                else "STEP 1: Starting KeepConnect (VPN TUN MODE)"
            )
            val intent = Intent(context, TunnelVpnService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_CONFIG, configJson)
                putExtra("BYPASS_LAN", bypassLan)
            }
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
            } catch (e: Throwable) {
                isConnecting = false
                AppLogger.log("ERROR: startForegroundService failed: " + e.message)
            }
        }

        fun refreshNotification(context: Context) {
            if (!isVpnActive) return
            try {
                val intent = Intent(context, TunnelVpnService::class.java).apply {
                    action = ACTION_REFRESH_UI
                }
                context.startService(intent)
            } catch (_: Throwable) {}
        }

        fun stop(context: Context) {
            userRequestedStop = true
            isVpnActive = false
            isConnecting = false
            connectingIsDns = false
            isProxyOnlyActive = false
            isActiveServerVipLocked = false
            isKillSwitchEngaged = false
            connectedIpAddress = ""
            connectedLocation = ""
            connectedCountryCode = ""
            val inst = activeInstance
            if (inst != null) {
                try { inst.stopVpn() } catch (_: Throwable) {}
            } else {
                try { com.example.vpnclient.core.WifiShareProxyServer.stop() } catch (_: Throwable) {}
        try { CoreBridge.stopXray(false) } catch (_: Throwable) {}
        try {
            com.example.vpnclient.core.AetherBridge.protectActiveSocket(null)
            com.example.vpnclient.core.CleanIpScannerEngine.protectActiveSocket(null)
            com.example.vpnclient.core.RiseupVpnEngine.protectActiveSocket(null)
        } catch (_: Throwable) {}
                try {
                    val nm = context.getSystemService(NotificationManager::class.java)
                    nm?.cancel(NOTIFICATION_ID)
                } catch (_: Throwable) {}
                try {
                    context.stopService(Intent(context, TunnelVpnService::class.java))
                } catch (_: Throwable) {}
            }
        }
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private val mainHandler = Handler(Looper.getMainLooper())
    private val startLock = Any()
    private val connectSeq = java.util.concurrent.atomic.AtomicLong(0L)

    private val statsLoopActive = java.util.concurrent.atomic.AtomicBoolean(false)
    @Volatile
    private var statsThread: Thread? = null

    private fun stopStatsMonitorLoop() {
        statsLoopActive.set(false)
        val t = statsThread
        statsThread = null
        try { t?.interrupt() } catch (_: Throwable) {}
    }

    @Volatile
    private var receiverRegistered = false

    @Volatile
    private var activeNetworkCallback: android.net.ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var lastPhysicalNetHandle: Long = -1L

    private fun refreshSystemLockdownState() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                isSystemAlwaysOn = isAlwaysOn
                isSystemLockdownActive = isLockdownEnabled
            } catch (_: Throwable) {}
        }
    }

    private fun registerNetworkMonitor() {
        if (activeNetworkCallback != null) return
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager ?: return
            val cb = object : android.net.ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: android.net.Network) {
                    val h = network.networkHandle
                    if (lastPhysicalNetHandle != -1L && lastPhysicalNetHandle != h && (isVpnActive || isKillSwitchEngaged) && !isProxyOnlyActive) {
                        AppLogger.log("KILL-SWITCH NET: Network handover detected (Wi-Fi/Cell). Keeping TUN locked...")
                        if (isKillSwitchEngaged && !userRequestedStop) {
                            val raw = AppLogger.getLastConfig(this@TunnelVpnService)
                            val bypass = getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE)
                                .getBoolean("bypass_iran", false)
                            if (raw.isNotBlank()) startVpnAsync(raw, bypass)
                        }
                    }
                    lastPhysicalNetHandle = h
                }

                override fun onLost(network: android.net.Network) {
                    val ksOn = getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE)
                        .getBoolean("kill_switch_enabled", true)
                    if (ksOn && isVpnActive && !isProxyOnlyActive && !userRequestedStop) {
                        AppLogger.log("KILL-SWITCH NET: Physical network lost — TUN remains locked (zero leak).")
                    }
                }
            }
            cm.registerDefaultNetworkCallback(cb)
            activeNetworkCallback = cb
        } catch (_: Throwable) {}
    }

    private fun unregisterNetworkMonitor() {
        val cb = activeNetworkCallback ?: return
        activeNetworkCallback = null
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
            cm?.unregisterNetworkCallback(cb)
        } catch (_: Throwable) {}
    }

    private fun engageKillSwitchBlackhole(reason: String) {
        if (userRequestedStop) {
            stopVpn()
            return
        }
        try { CoreBridge.stopXray(false) } catch (_: Throwable) {}
        if (vpnInterface == null) {
            try {
                val b = Builder()
                    .setSession("KeepConnect Pro (Kill Switch)")
                    .setMtu(1420)
                    .addAddress("10.10.10.1", 24)
                    .addRoute("0.0.0.0", 0)
                    .addAddress("fd00:1::1", 126)
                    .addRoute("::", 0)
                    .addDnsServer("8.8.8.8")
                try { b.setBlocking(false) } catch (_: Throwable) {}
                try { b.addDisallowedApplication(packageName) } catch (_: Throwable) {}
                vpnInterface = b.establish()
            } catch (_: Throwable) {}
        }
        isVpnActive = false
        isKillSwitchEngaged = true
        stopStatsMonitorLoop()
        currentServerLabel = "🛡 KILL SWITCH (Blocked)"
        currentProtocolLabel = "LOCKED"
        proxyUpSpeedText = "↑ 0 B/s"
        proxyDownSpeedText = "↓ 0 B/s"
        AppLogger.log("KILL-SWITCH ENGAGED (Blackhole TUN Active): $reason")
        startSafeForeground()
        try {
            val nm = getSystemService(NotificationManager::class.java)
            nm?.notify(NOTIFICATION_ID, createNotification())
        } catch (_: Throwable) {}
        toast("🛡 Kill Switch Active — Traffic Blocked")
    }

    private val notifActionReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                ACTION_DISCONNECT -> {
                    toast("Disconnected")
                    stopVpn()
                }
                ACTION_RESET -> {
                    val savedBypass = getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE)
                        .getBoolean("bypass_iran", false)
                    val currentRaw = AppLogger.getLastConfig(this@TunnelVpnService)
                    toast("Restarting connection...")
                    startVpnAsync(currentRaw, savedBypass)
                }
                ACTION_SWITCH -> {
                    val savedBypass = getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE)
                        .getBoolean("bypass_iran", false)
                    switchAndStartAsync(savedBypass)
                }
            }
        }
    }

    private fun toast(msg: String) {
        AppLogger.log("Status: " + msg)
        mainHandler.post {
            try {
                com.example.vpnclient.core.KpcToast.makeText(applicationContext, msg, Toast.LENGTH_SHORT).show()
            } catch (_: Throwable) {}
        }
    }

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        AppLogger.init(this)
        ensureNotificationChannel()
        if (!receiverRegistered) {
            try {
                val filter = IntentFilter().apply {
                    addAction(ACTION_DISCONNECT)
                    addAction(ACTION_RESET)
                    addAction(ACTION_SWITCH)
                }
                if (Build.VERSION.SDK_INT >= 33) {
                    registerReceiver(notifActionReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
                } else {
                    registerReceiver(notifActionReceiver, filter)
                }
                receiverRegistered = true
            } catch (_: Throwable) {}
        }
    }

    override fun onDestroy() {
        connectSeq.incrementAndGet()
        userRequestedStop = true
        isVpnActive = false
        isConnecting = false
        isProxyOnlyActive = false
        isActiveServerVipLocked = false
        isKillSwitchEngaged = false
        stopStatsMonitorLoop()
        unregisterNetworkMonitor()
        if (receiverRegistered) {
            try { unregisterReceiver(notifActionReceiver) } catch (_: Throwable) {}
            receiverRegistered = false
        }
        try { com.example.vpnclient.core.WifiShareProxyServer.stop() } catch (_: Throwable) {}
        try { CoreBridge.stopXray(keepAwgProxy = false, waitForFinish = true) } catch (_: Throwable) {}
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
                setUnderlyingNetworks(null)
            }
        } catch (_: Throwable) {}
        try {
            val pfd = vpnInterface
            vpnInterface = null
            pfd?.close()
        } catch (_: Throwable) {}
        try { CoreBridge.forceReleaseAllTunFds() } catch (_: Throwable) {}
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
            cm?.bindProcessToNetwork(null)
        } catch (_: Throwable) {}
        try {
            com.example.vpnclient.core.AetherBridge.protectActiveSocket(null)
            com.example.vpnclient.core.CleanIpScannerEngine.protectActiveSocket(null)
            com.example.vpnclient.core.RiseupVpnEngine.protectActiveSocket(null)
        } catch (_: Throwable) {}
        if (activeInstance === this) activeInstance = null
        super.onDestroy()
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        if (!isVpnActive && !isConnecting && !isProxyOnlyActive) {
            stopVpn()
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        activeInstance = this
        if (intent?.action == ACTION_DISCONNECT) {
            toast("Disconnected")
            stopVpn()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_REFRESH_UI) {
            if (isVpnActive) updateNotificationBar()
            return START_STICKY
        }
        startSafeForeground()
        val prefs = getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE)
        val savedBypass = prefs.getBoolean("bypass_iran", false)
        when (intent?.action) {
            ACTION_RESET -> {
                val currentRaw = AppLogger.getLastConfig(this)
                toast("Restarting connection...")
                startVpnAsync(currentRaw, savedBypass)
            }
            ACTION_SWITCH -> {
                switchAndStartAsync(savedBypass)
            }
            else -> {
                val rawOrJson = intent?.getStringExtra(EXTRA_CONFIG)
                    ?: intent?.getStringExtra("RAW_CONFIG")
                    ?: AppLogger.getLastConfig(this)
                val bypassLan = intent?.getBooleanExtra("BYPASS_LAN", savedBypass) ?: savedBypass
                if (rawOrJson.isNotEmpty()) {
                    startVpnAsync(rawOrJson, bypassLan)
                } else {
                    stopVpn()
                    return START_NOT_STICKY
                }
            }
        }
        return START_STICKY
    }

    private fun switchAndStartAsync(savedBypass: Boolean) {
        Thread({
            val nextRaw = switchToNextServerInPrefs()
            startVpnAsync(nextRaw, savedBypass)
        }, "KpcSwitchServer").apply { isDaemon = true; start() }
    }

    private fun switchToNextServerInPrefs(): String {
        try {
            val prefs = getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE)
            val jsonStr = prefs.getString("saved_servers_json", null)
            val currentId = prefs.getString("selected_server_id", "") ?: ""
            if (!jsonStr.isNullOrBlank()) {
                val arr = JSONArray(jsonStr)
                val len = arr.length()
                if (len > 0) {
                    var currentIndex = 0
                    for (i in 0 until len) {
                        if (arr.getJSONObject(i).optString("id", "") == currentId) {
                            currentIndex = i
                            break
                        }
                    }
                    for (step in 1..len) {
                        val nextIndex = (currentIndex + step) % len
                        val nextObj = arr.getJSONObject(nextIndex)
                        val nextId = nextObj.optString("id", "")
                        val nextName = nextObj.optString("name", "Server")
                        val nextProto = nextObj.optString("protocol", "VLESS").uppercase()
                        val rawStored = nextObj.optString("rawConfig", "")
                        val nextRaw = if (rawStored.startsWith("vipenc://", ignoreCase = true)) {
                            VipConfigVault.decryptVipPayload(rawStored).ifBlank { rawStored }
                        } else rawStored
                        if (nextRaw.isNotBlank()) {
                            isConnecting = true
                            prefs.edit().putString("selected_server_id", nextId).apply()
                            AppLogger.saveLastConfig(this, nextRaw)
                            currentServerLabel = nextName
                            currentProtocolLabel = nextProto
                            toast("Switched to: " + nextName)
                            return nextRaw
                        }
                    }
                }
            }
        } catch (_: Throwable) {}
        toast("Switched / Reconnecting...")
        return AppLogger.getLastConfig(this)
    }

    private fun startSafeForeground() {
        try {
            val notif = createNotification()
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIFICATION_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIFICATION_ID, notif)
            }
        } catch (_: Throwable) {}
    }

    private fun updateNotificationBar() {
        if (!isVpnActive && !isKillSwitchEngaged) return
        try {
            val nm = getSystemService(NotificationManager::class.java)
            if (isVpnActive || isKillSwitchEngaged) {
                nm?.notify(NOTIFICATION_ID, createNotification())
            }
        } catch (_: Throwable) {}
    }

    private fun startTrafficMonitorLoop() {
        if (!statsLoopActive.compareAndSet(false, true)) return
        statsThread = thread(name = "KpcTrafficStatsThread", isDaemon = true) {
            var totalProxyUp = 0L
            var totalProxyDown = 0L
            var totalDirectUp = 0L
            var totalDirectDown = 0L
            var pendingSavedTraffic = 0L
            var lastTrafficFlushMs = System.currentTimeMillis()
            val uid = android.os.Process.myUid()
            var lastUidTx = TrafficStats.getUidTxBytes(uid).coerceAtLeast(0L)
            var lastUidRx = TrafficStats.getUidRxBytes(uid).coerceAtLeast(0L)
            val powerManager = getSystemService(Context.POWER_SERVICE) as? android.os.PowerManager
            var lastNotifSignature = ""
            var lastPushCheckMs = System.currentTimeMillis()
            val prefs = getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE)
            var lastSampleNs = System.nanoTime()
            try {
                while (isVpnActive && statsLoopActive.get()) {
                    try {
                        val isScreenOn = powerManager?.isInteractive ?: true
                        // Deep battery saver: 1.5s when screen active, 15s when screen off (allows Android Doze sleep)
                        Thread.sleep(if (isScreenOn) 1500L else 15_000L)
                        if (!isVpnActive || !statsLoopActive.get()) break
                        val nowMs = System.currentTimeMillis()
                        if (isScreenOn) {
                            val nowSampleNs = System.nanoTime()
                            val elapsedSec = ((nowSampleNs - lastSampleNs) / 1_000_000_000.0).coerceAtLeast(0.5)
                            lastSampleNs = nowSampleNs
                            val ovpnDelta = if (com.example.vpnclient.core.OpenVpnEngine.isRunning) com.example.vpnclient.core.OpenVpnEngine.pollSpeedDelta() else null
                            var pUpDelta = ovpnDelta?.first ?: CoreBridge.queryStats("proxy", "uplink")
                            var pDownDelta = ovpnDelta?.second ?: CoreBridge.queryStats("proxy", "downlink")
                            val dUpDelta = CoreBridge.queryStats("direct", "uplink")
                            val dDownDelta = CoreBridge.queryStats("direct", "downlink")
                            val nowUidTx = TrafficStats.getUidTxBytes(uid).coerceAtLeast(0L)
                            val nowUidRx = TrafficStats.getUidRxBytes(uid).coerceAtLeast(0L)
                            val uidDeltaTx = max(0L, nowUidTx - lastUidTx)
                            val uidDeltaRx = max(0L, nowUidRx - lastUidRx)
                            lastUidTx = nowUidTx
                            lastUidRx = nowUidRx
                            if (pUpDelta == 0L && pDownDelta == 0L && dUpDelta == 0L && dDownDelta == 0L) {
                                pUpDelta = uidDeltaTx
                                pDownDelta = uidDeltaRx
                            }
                            totalProxyUp += pUpDelta
                            totalProxyDown += pDownDelta
                            totalDirectUp += dUpDelta
                            totalDirectDown += dDownDelta
                            pendingSavedTraffic += (pUpDelta + pDownDelta)
                            val pUpRate = (pUpDelta / elapsedSec).toLong()
                            val pDownRate = (pDownDelta / elapsedSec).toLong()
                            val dUpRate = (dUpDelta / elapsedSec).toLong()
                            val dDownRate = (dDownDelta / elapsedSec).toLong()
                            proxyUpSpeedText = "\u2191 ${formatBytes(pUpRate)}/s"
                            proxyDownSpeedText = "\u2193 ${formatBytes(pDownRate)}/s"
                            proxyTotalText = formatBytes(totalProxyUp + totalProxyDown)
                            directUpSpeedText = "\u2191 ${formatBytes(dUpRate)}/s"
                            directDownSpeedText = "\u2193 ${formatBytes(dDownRate)}/s"
                            directTotalText = formatBytes(totalDirectUp + totalDirectDown)

                            if (pendingSavedTraffic > 0L && (nowMs - lastTrafficFlushMs) >= 30_000L) {
                                val activeSrvId = prefs.getString("selected_server_id", "") ?: ""
                                com.example.vpnclient.core.TunnelMonitorEngine.recordServerTraffic(
                                    this@TunnelVpnService, activeSrvId, pendingSavedTraffic
                                )
                                pendingSavedTraffic = 0L
                                lastTrafficFlushMs = nowMs
                            }
                        }

                        com.example.vpnclient.core.TunnelMonitorEngine.tickFailoverMonitor(this@TunnelVpnService)

                        if (nowMs - lastPushCheckMs >= 1_800_000L) {
                            lastPushCheckMs = nowMs
                            thread(start = true, isDaemon = true, name = "KpcVpnPushPoll") {
                                try {
                                    com.example.vpnclient.core.PushNotificationManager.checkAndDeliver(
                                        this@TunnelVpnService, forceShowLatest = false
                                    )
                                } catch (_: Throwable) {}
                            }
                        }

                        val ksWatch = prefs.getBoolean("kill_switch_enabled", true)
                        if (ksWatch && !isProxyOnlyActive && !userRequestedStop && !CoreBridge.isRunning()) {
                            AppLogger.log("KILL-SWITCH WATCHDOG: Core stopped unexpectedly! Locking TUN & recovering...")
                            engageKillSwitchBlackhole("Core stopped unexpectedly")
                            val recoveryRaw = AppLogger.getLastConfig(this@TunnelVpnService)
                            val recBypass = prefs.getBoolean("bypass_iran", false)
                            if (recoveryRaw.isNotBlank()) {
                                startVpnAsync(recoveryRaw, recBypass)
                            }
                            break
                        }
                        if (isScreenOn) {
                            val currentSig = "$currentServerLabel|$proxyUpSpeedText|$proxyDownSpeedText|$proxyTotalText"
                            if (currentSig != lastNotifSignature) {
                                lastNotifSignature = currentSig
                                updateNotificationBar()
                            }
                        }
                    } catch (_: InterruptedException) {
                        break
                    } catch (_: Throwable) {}
                }
            } finally {
                if (pendingSavedTraffic > 0L) {
                    val activeSrvId = prefs.getString("selected_server_id", "") ?: ""
                    com.example.vpnclient.core.TunnelMonitorEngine.recordServerTraffic(
                        this@TunnelVpnService, activeSrvId, pendingSavedTraffic
                    )
                }
                statsLoopActive.set(false)
            }
        }
    }
    private fun isBogusOrLocalIp(ip: String): Boolean {
        val t = ip.trim()
        if (t.isEmpty()) return true
        return t.startsWith("10.") ||
            t.startsWith("127.") ||
            t.startsWith("192.168.") ||
            t.startsWith("0.") ||
            t.startsWith("169.254.") ||
            t == "::1"
    }

    private fun resolveServerIpWithVersion(host: String, ipv6Enabled: Boolean, preferIpv6: Boolean): Pair<String, String> {
        val cleanHost = host.trim().removeSurrounding("[", "]")
        if (cleanHost.contains(":")) {
            return Pair(cleanHost, "IPv6")
        }
        if (cleanHost.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$"))) {
            return Pair(cleanHost, "IPv4")
        }
        val dohEnabled = getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE)
            .getBoolean("enable_doh", false)
        try {
            val allAddrs = java.net.InetAddress.getAllByName(cleanHost)
            if (ipv6Enabled && preferIpv6) {
                val v6 = allAddrs.firstOrNull {
                    it is java.net.Inet6Address && !it.isLoopbackAddress && !it.isSiteLocalAddress
                }?.hostAddress
                if (!v6.isNullOrBlank()) return Pair(v6.substringBefore("%"), "IPv6")
            }
            val v4 = allAddrs.firstOrNull {
                it is java.net.Inet4Address && !isBogusOrLocalIp(it.hostAddress ?: "")
            }?.hostAddress
            if (!v4.isNullOrBlank()) {
                return Pair(v4, "IPv4")
            }
            if (ipv6Enabled) {
                val v6Fallback = allAddrs.firstOrNull {
                    it is java.net.Inet6Address && !it.isLoopbackAddress && !it.isSiteLocalAddress
                }?.hostAddress
                if (!v6Fallback.isNullOrBlank()) return Pair(v6Fallback.substringBefore("%"), "IPv6")
            }
        } catch (_: Throwable) {}
        // Always fall back to DoH if system DNS failed or returned a poisoned IP (10.x / 127.x)
        try {
            val dohRes = DnsCleanResolver.resolveDohIpWithIpv6(cleanHost)
            if (dohRes != null && !isBogusOrLocalIp(dohRes.first)) {
                return Pair(dohRes.first, if (dohRes.second) "IPv6" else "IPv4")
            }
        } catch (_: Throwable) {}
        if (dohEnabled) {
            try {
                val dohIp = DnsCleanResolver.resolveDohIp(cleanHost)
                if (!dohIp.isNullOrBlank() && !isBogusOrLocalIp(dohIp)) {
                    return Pair(dohIp, if (dohIp.contains(":")) "IPv6" else "IPv4")
                }
            } catch (_: Throwable) {}
        }
        return Pair(cleanHost, "IPv4")
    }

    private fun inferLocationFromRemark(remark: String): String {
        val upper = remark.uppercase()
        return when {
            upper.contains("US") || upper.contains("AMERICA") || upper.contains("UNITED STATES") -> "US. California"
            upper.contains("DE") || upper.contains("GERMANY") || upper.contains("FALKENSTEIN") || upper.contains("FRANKFURT") -> "DE. Frankfurt"
            upper.contains("NL") || upper.contains("NETHERLANDS") || upper.contains("AMSTERDAM") -> "NL. Amsterdam"
            upper.contains("GB") || upper.contains("UK") || upper.contains("LONDON") -> "GB. London"
            upper.contains("FR") || upper.contains("FRANCE") || upper.contains("PARIS") -> "FR. Paris"
            upper.contains("TR") || upper.contains("TURKEY") || upper.contains("ISTANBUL") -> "TR. Istanbul"
            upper.contains("FI") || upper.contains("FINLAND") || upper.contains("HELSINKI") -> "FI. Helsinki"
            upper.contains("SG") || upper.contains("SINGAPORE") -> "SG. Singapore"
            upper.contains("JP") || upper.contains("JAPAN") || upper.contains("TOKYO") -> "JP. Tokyo"
            else -> ""
        }
    }

    private fun fetchConnectedGeoInfoAsync(targetIp: String, remark: String) {
        val cleanIp = targetIp.trim().removeSurrounding("[", "]")
        if (!isBogusOrLocalIp(cleanIp)) {
            connectedIpAddress = cleanIp
        }
        connectedIpVersion = if (cleanIp.contains(":")) "IPv6" else "IPv4"
        connectedLocation = inferLocationFromRemark(remark)
        if (!cleanIp.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$")) && !cleanIp.contains(":")) {
            return
        }
        val lookupSeq = connectSeq.get()
        thread(isDaemon = true, name = "KpcGeoIpLookupThread") {
            var conn1: java.net.HttpURLConnection? = null
            try {
                conn1 = java.net.URL("https://ipwho.is/$cleanIp").openConnection() as java.net.HttpURLConnection
                conn1.connectTimeout = 3500
                conn1.readTimeout = 3500
                conn1.setRequestProperty("User-Agent", "Mozilla/5.0")
                val body = conn1.inputStream.bufferedReader().use { it.readText() }
                if (lookupSeq != connectSeq.get()) return@thread
                val obj = org.json.JSONObject(body)
                if (obj.optBoolean("success", true)) {
                    val cc = obj.optString("country_code", "").trim().uppercase()
                    val region = obj.optString("region", "").trim()
                    val city = obj.optString("city", "").trim()
                    val locName = if (region.isNotBlank()) region else city
                    val latVal = if (obj.has("latitude")) obj.optDouble("latitude", 0.0) else null
                    val lngVal = if (obj.has("longitude")) obj.optDouble("longitude", 0.0) else null
                    if (cc.isNotBlank()) {
                        com.example.vpnclient.core.GpsSpoofManager.onVpnLocationUpdated(applicationContext, cc, locName, latVal, lngVal)
                    }
                    if (cc.isNotBlank() && locName.isNotBlank()) {
                        connectedCountryCode = cc
                        connectedLocation = "$cc. $locName"
                        if (isVpnActive) updateNotificationBar()
                        return@thread
                    } else if (cc.isNotBlank()) {
                        connectedLocation = cc
                        if (isVpnActive) updateNotificationBar()
                        return@thread
                    }
                }
            } catch (_: Throwable) {
            } finally {
                try { conn1?.disconnect() } catch (_: Throwable) {}
            }
            if (lookupSeq != connectSeq.get()) return@thread
            var conn2: java.net.HttpURLConnection? = null
            try {
                conn2 = java.net.URL("https://ipinfo.io/$cleanIp/json").openConnection() as java.net.HttpURLConnection
                conn2.connectTimeout = 3500
                conn2.readTimeout = 3500
                conn2.setRequestProperty("User-Agent", "KeepConnect/3.0")
                val body = conn2.inputStream.bufferedReader().use { it.readText() }
                if (lookupSeq != connectSeq.get()) return@thread
                val obj = org.json.JSONObject(body)
                val cc = obj.optString("country", "").trim().uppercase()
                val region = obj.optString("region", "").trim()
                val city = obj.optString("city", "").trim()
                val locName = if (region.isNotBlank()) region else city
                if (cc.isNotBlank() && locName.isNotBlank()) {
                    connectedCountryCode = cc
                    connectedLocation = "$cc. $locName"
                    if (isVpnActive) updateNotificationBar()
                    return@thread
                }
            } catch (_: Throwable) {
            } finally {
                try { conn2?.disconnect() } catch (_: Throwable) {}
            }
        }
    }

    private fun startVpnAsync(rawOrJson: String, bypassLan: Boolean) {
        val mySeq = connectSeq.incrementAndGet()
        isConnecting = true
        stopStatsMonitorLoop()
        // Immediately abort any slow previous engine start before waiting on startLock for fast config switching!
        if (mySeq > 1L) CoreBridge.abortPendingEnginesAsync()
        val decryptedInput = if (rawOrJson.trim().startsWith("vipenc://", ignoreCase = true)) {
            VipConfigVault.decryptVipPayload(rawOrJson.trim()).ifBlank { rawOrJson }
        } else rawOrJson
        val normalizedInput = com.example.vpnclient.parser.AmneziaConfigDecoder.normalizeInput(decryptedInput)
        CoreBridge.currentRawUri = normalizedInput
        CoreBridge.activeEngineLabel = CoreBridge.resolveTargetEngineLabel(normalizedInput)
        com.example.vpnclient.core.AwgLocalProxy.protectActiveSocket(this@TunnelVpnService)
        com.example.vpnclient.core.DnsTunnelLocalProxy.protectActiveSocket(this@TunnelVpnService)
        com.example.vpnclient.core.DpiBypassLocalProxy.protectActiveSocket(this@TunnelVpnService)
        com.example.vpnclient.core.AetherBridge.protectActiveSocket(this@TunnelVpnService)
        com.example.vpnclient.core.CleanIpScannerEngine.protectActiveSocket(this@TunnelVpnService)
        com.example.vpnclient.core.V2FlyBridge.protectActiveSocket(this@TunnelVpnService)
        com.example.vpnclient.core.PsiphonChainBridge.protectActiveSocket(this@TunnelVpnService)
        com.example.vpnclient.core.NetworkScannerEngine.protectActiveSocket(this@TunnelVpnService)
        com.example.vpnclient.core.FirefoxVpnEngine.protectActiveSocket(this@TunnelVpnService)
        com.example.vpnclient.core.RiseupVpnEngine.protectActiveSocket(this@TunnelVpnService)
        com.example.vpnclient.core.SshTunnelBridge.protectActiveSocket(this@TunnelVpnService)
        com.example.vpnclient.core.SniScannerEngine.protectActiveSocket(this@TunnelVpnService)
        ConfigGenerator.syncRoutingPrefs(this@TunnelVpnService)
        CoreBridge.useHevTunMode = com.example.vpnclient.ui.LocalSettings.getBoolean(this@TunnelVpnService, "pref_enable_tun_mode", false)
        CoreBridge.coreEngineMode = com.example.vpnclient.ui.LocalSettings.getString(this@TunnelVpnService, "pref_core_engine_mode", "auto")

        thread(name = "VpnStartThread") {
            if (mySeq != connectSeq.get()) return@thread
            synchronized(startLock) {
                if (mySeq != connectSeq.get()) return@synchronized
                try {
                    // If switching to Firefox VPN while another VPN is currently UP, pre-fetch/renew the
                    // Mozilla Guardian ProxyPass JWT BEFORE tearing down the active tunnel (avoids HTTP 451!).
                    if (CoreBridge.activeEngineLabel == "FIREFOX-VPN" && (isVpnActive || isProxyOnlyActive)) {
                        try {
                            com.example.vpnclient.core.FirefoxVpnEngine.preWarmProxyPassIfNeeded(this@TunnelVpnService)
                        } catch (_: Throwable) {}
                    }
                    isVpnActive = false
                    stopStatsMonitorLoop()
                    connectedIpAddress = ""
                    connectedLocation = ""
                    connectedCountryCode = ""
                    try { CoreBridge.stopXray(false) } catch (_: Throwable) {}
                    userRequestedStop = false
                    refreshSystemLockdownState()
                    val prefs = getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE)
                    if (!prefs.getBoolean("kill_switch_enabled", true)) {
                        try {
                            vpnInterface?.close()
                            vpnInterface = null
                        } catch (_: Throwable) {}
                    }
                    if (mySeq != connectSeq.get()) return@synchronized

                    CoreBridge.initAssets(this)
                    ConfigGenerator.syncRoutingPrefs(this)
                    val modeStr = prefs.getString("service_mode", "VPN") ?: "VPN"
                    val proxyOnlyMode = modeStr.equals("PROXY_ONLY", ignoreCase = true)
                    isProxyOnlyActive = proxyOnlyMode
                    val activeLocalPort = if (ConfigGenerator.enableLocalProxy || proxyOnlyMode) {
                        ConfigGenerator.localProxyPort.coerceIn(1024, 65535)
                    } else LOCAL_PROXY_PORT
                    val ipv6Enabled = prefs.getBoolean("enable_ipv6", false)
                    val configuredMtu = prefs.getInt("mtu_size", 1420).coerceIn(1280, 1500)
                    val trimmed = normalizedInput.trim()
                    var tunnelSupportsIpv6 = true

                    val vpnJson = if (trimmed.startsWith("{") &&
                        !com.example.vpnclient.parser.AmneziaConfigDecoder.isAmneziaJson(trimmed)
                    ) {
                        isActiveServerVipLocked = false
                        currentServerLabel = "Custom JSON"
                        currentProtocolLabel = if (proxyOnlyMode) "PROXY:$activeLocalPort" else "JSON"
                        ConfigGenerator.sanitizeRawJson(trimmed)
                    } else {
                        val parsed = ConfigParser.parse(trimmed)
                        if (parsed == null) {
                            toast("ERROR: Invalid configuration format")
                            stopVpn()
                            return@synchronized
                        }
                        ConfigParser.restoreAdvancedFields(parsed)
                        val pLow = parsed.protocol.lowercase()
                        if (pLow in listOf("domainfronting", "df", "mitm", "mitm-df") && !parsed.mode.equals("local-proxy", true)) {
                            com.example.vpnclient.core.MitmCertManager.ensureCertsExist(this@TunnelVpnService)
                            ConfigGenerator.syncRoutingPrefs(this@TunnelVpnService)
                        }
                        if (pLow in listOf("hydra", "wireguard", "wg", "amneziawg", "awg")) {
                            val validSec = ConfigGenerator.normalizeWgBase64Key(parsed.uuid)
                            val validPub = ConfigGenerator.normalizeWgBase64Key(parsed.publicKey)
                            if (validSec.isEmpty() || validPub.isEmpty()) {
                                val isFaMsg = com.example.vpnclient.ui.AppTheme.isFa
                                val hint = if (isFaMsg) "✗ کلید WireGuard/AmneziaWG نامعتبر است" else "✗ Invalid WireGuard/AmneziaWG key"
                                toast(hint)
                                stopVpn()
                                return@synchronized
                            }
                        }
                        val isVipLockedSrv = parsed.name.startsWith("KeepConfig •") || run {
                            val savedJson = prefs.getString("saved_servers_json", null)
                            var locked = false
                            if (!savedJson.isNullOrBlank()) {
                                try {
                                    val arr = JSONArray(savedJson)
                                    val selId = prefs.getString("selected_server_id", "") ?: ""
                                    for (i in 0 until arr.length()) {
                                        val o = arr.optJSONObject(i) ?: continue
                                        if (o.optString("id") == selId && o.optBoolean("isVipLocked", false)) {
                                            locked = true; break
                                        }
                                    }
                                } catch (_: Throwable) {}
                            }
                            locked
                        }
                        isActiveServerVipLocked = isVipLockedSrv
                        currentServerLabel = parsed.name.ifBlank { parsed.server.ifBlank { "KeepConnect Pro" } }
                        currentProtocolLabel = if (proxyOnlyMode) "PROXY:$activeLocalPort" else pLow.uppercase()
                        val isDnsTun = com.example.vpnclient.core.DnsTunnelLocalProxy.isDnsTunnelProtocol(pLow)
                        val isFxVpn = pLow in listOf("firefoxvpn", "fxvpn", "ffvpn")
                        tunnelSupportsIpv6 = !isDnsTun && !isFxVpn && (ipv6Enabled || parsed.server.contains(":"))
                        val preferV6 = prefs.getBoolean("prefer_ipv6", false)
                        val (resolvedSrvIp, resolvedVer) = if (isDnsTun || com.example.vpnclient.core.AetherBridge.isBlankOrAutoHost(parsed.server)) {
                            parsed.server to "IPv4"
                        } else {
                            resolveServerIpWithVersion(parsed.server, ipv6Enabled, preferV6)
                        }
                        val serverIp = resolvedSrvIp
                        connectedIpVersion = resolvedVer
                        if (isFxVpn) {
                            val fxCc = parsed.spiderX.trim().uppercase()
                            if (fxCc.length == 2 && fxCc != "RE") {
                                connectedCountryCode = fxCc
                                connectedLocation = if (parsed.serviceName.isNotBlank()) "$fxCc. ${parsed.serviceName}" else fxCc
                            }
                        } else if (!isVipLockedSrv && !isDnsTun && serverIp.isNotBlank() && !com.example.vpnclient.core.AetherBridge.isBlankOrAutoHost(serverIp)) {
                            fetchConnectedGeoInfoAsync(serverIp, parsed.name)
                        }
                        if (pLow == "openvpn" || pLow == "ovpn") {
                            val ovpnOk = com.example.vpnclient.core.OpenVpnEngine.startTunnel(
                                vpnService = this@TunnelVpnService,
                                cfg = parsed,
                                resolvedIp = serverIp,
                                onEstablishTun = { spec ->
                                    val b = Builder()
                                        .setSession("KeepConnect Pro (OpenVPN)")
                                        .setMtu(spec.mtu.coerceIn(1280, 1500))
                                        .addAddress(spec.localIpv4, spec.ipv4Prefix)
                                        .addRoute("0.0.0.0", 0)
                                    spec.dnsServers.forEach { d -> try { b.addDnsServer(d) } catch (_: Throwable) {} }
                                    isTunnelIpv6Capable = ipv6Enabled && spec.localIpv6.isNotBlank()
                                    if (isTunnelIpv6Capable) {
                                        try {
                                            b.addAddress(spec.localIpv6, spec.ipv6Prefix)
                                            b.addRoute("2000::", 3)
                                        } catch (_: Throwable) {}
                                    } else {
                                        try { b.addAddress("fd00:1::1", 126); b.addRoute("::", 0) } catch (_: Throwable) {}
                                    }
                                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false)
                                    // Always use non-blocking TUN fd on Android 14–17 so disconnect never deadlocks netd routes
                                    try { b.setBlocking(false) } catch (_: Throwable) {}
                                    val splitPkgs = AppFilterManager.getSelectedPackages(this@TunnelVpnService)
                                    if (AppFilterManager.isModeInclude(this@TunnelVpnService) && splitPkgs.isNotEmpty()) {
                                        splitPkgs.filter { it != packageName }.forEach { try { b.addAllowedApplication(it) } catch (_: Throwable) {} }
                                    } else {
                                        try { b.addDisallowedApplication(packageName) } catch (_: Throwable) {}
                                        splitPkgs.filter { it != packageName }.forEach { try { b.addDisallowedApplication(it) } catch (_: Throwable) {} }
                                    }
                                    try { vpnInterface?.close() } catch (_: Throwable) {}
                                    val established = b.establish()
                                    vpnInterface = established
                                    established
                                },
                                onStatus = { st -> AppLogger.log(st) }
                            )
                            if (!ovpnOk) {
                                toast("ERROR: OpenVPN connection failed (check DogLog)")
                                stopVpn()
                                return@synchronized
                            }
                            proxyUpSpeedText = "\u2191 0 B/s"
                            proxyDownSpeedText = "\u2193 0 B/s"
                            proxyTotalText = "0 B"
                            directUpSpeedText = "\u2191 0 B/s"
                            directDownSpeedText = "\u2193 0 B/s"
                            directTotalText = "0 B"
                            isVpnActive = true
                            isConnecting = false
                            isKillSwitchEngaged = false
                            registerNetworkMonitor()
                            com.example.vpnclient.core.TunnelMonitorEngine.markTunnelStarted()
                            try { com.example.vpnclient.core.KpcShortcutHelper.requestRefreshTiles(this@TunnelVpnService) } catch (_: Throwable) {}
                            updateNotificationBar()
                            startTrafficMonitorLoop()
                            toast("Connected (OpenVPN): $currentServerLabel")
                            return@synchronized
                        }
                        val needsAwgProxy = (pLow == "amneziawg" || pLow == "awg")
                        if (needsAwgProxy) {
                            com.example.vpnclient.core.AwgLocalProxy.start(this@TunnelVpnService, parsed, serverIp)
                        } else {
                            com.example.vpnclient.core.AwgLocalProxy.stop()
                        }
                        AppLogger.log(
                            "STEP 2: Config -> ${parsed.name} | Mode: ${if (proxyOnlyMode) "PROXY (127.0.0.1:$activeLocalPort)" else "VPN TUN"} | ServerIP: ${if (isVipLockedSrv) "*** (Protected)" else serverIp}"
                        )
                        ConfigGenerator.buildCoreJson(
                            parsed = parsed,
                            bypassIran = bypassLan,
                            minimal = false,
                            enableTun = !proxyOnlyMode,
                            forPingTest = false,
                            serverResolvedIp = serverIp
                        )
                    }

                    val tunFd: Int
                    if (proxyOnlyMode) {
                        try {
                            val oldPfd = vpnInterface
                            vpnInterface = null
                            oldPfd?.close()
                        } catch (_: Throwable) {}
                        tunFd = 0
                        AppLogger.log("STEP 3: Local Proxy active -> socks5://127.0.0.1:$activeLocalPort")
                    } else {
                        val builder = Builder()
                            .setSession("KeepConnect Pro")
                            .setMtu(configuredMtu)
                            .addAddress("10.10.10.1", 24)
                            .addRoute("0.0.0.0", 0)
                            .addDnsServer("8.8.8.8")
                            .addDnsServer("8.8.4.4")

                        isTunnelIpv6Capable = ipv6Enabled && tunnelSupportsIpv6
                        if (ipv6Enabled && tunnelSupportsIpv6) {
                            try {
                                try { builder.addAddress("fd00:1::1", 126) } catch (_: Throwable) {}
                                try { builder.addRoute("2000::", 3); builder.addRoute("fc00::", 7) } catch (_: Throwable) {}
                                try { builder.addDnsServer("2001:4860:4860::8888") } catch (_: Throwable) {}
                            } catch (_: Exception) {}
                        } else {
                            // Capture IPv6 into TUN (blocked in Xray) and keep IPv4-only DNS so v4-only WG/Hydra/AWG never drops DNS
                            try { builder.addAddress("fd00:1::1", 126) } catch (_: Throwable) {}
                            try { builder.addRoute("::", 0) } catch (_: Throwable) {}
                        }

                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                            builder.setMetered(false)
                        }
                        // Always use non-blocking TUN fd on Android 14–17 so native epoll/read loops
                        // never deadlock on disconnect and leave zombie tun0 routes blocking domestic apps.
                        try { builder.setBlocking(false) } catch (_: Throwable) {}

                        val splitPackages = AppFilterManager.getSelectedPackages(this@TunnelVpnService)
                        val splitIncludeMode = AppFilterManager.isModeInclude(this@TunnelVpnService)
                        if (splitIncludeMode && splitPackages.isNotEmpty()) {
                            for (pkg in splitPackages) {
                                if (pkg != packageName) {
                                    try { builder.addAllowedApplication(pkg) } catch (_: Throwable) {}
                                }
                            }
                        } else {
                            try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
                            for (pkg in splitPackages) {
                                if (pkg != packageName) {
                                    try { builder.addDisallowedApplication(pkg) } catch (_: Throwable) {}
                                }
                            }
                        }

                        if (mySeq != connectSeq.get() || userRequestedStop) return@synchronized
                        try { vpnInterface?.close() } catch (_: Throwable) {}
                        vpnInterface = builder.establish()
                        com.example.vpnclient.core.AwgLocalProxy.protectActiveSocket(this@TunnelVpnService)
                        val pfd = vpnInterface
                        if (pfd == null) {
                            toast("ERROR: VPN interface establish() returned null")
                            stopVpn()
                            return@synchronized
                        }
                        if (mySeq != connectSeq.get() || userRequestedStop) {
                            try {
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) setUnderlyingNetworks(null)
                            } catch (_: Throwable) {}
                            try { vpnInterface = null; pfd.close() } catch (_: Throwable) {}
                            try { CoreBridge.forceReleaseAllTunFds() } catch (_: Throwable) {}
                            return@synchronized
                        }
                        tunFd = pfd.fd
                        lastTunFd = tunFd
                    }

                    if (mySeq != connectSeq.get() || userRequestedStop) {
                        if (!proxyOnlyMode) {
                            try {
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) setUnderlyingNetworks(null)
                            } catch (_: Throwable) {}
                            try { val p = vpnInterface; vpnInterface = null; p?.close() } catch (_: Throwable) {}
                            try { CoreBridge.forceReleaseAllTunFds() } catch (_: Throwable) {}
                        }
                        return@synchronized
                    }
                    val started = CoreBridge.runXray(vpnJson, tunFd)
                    if (!started) {
                        toast("ERROR: Core engine failed: " + CoreBridge.lastError)
                        stopVpn()
                        return@synchronized
                    }
                    if (mySeq != connectSeq.get() || userRequestedStop) {
                        try { CoreBridge.stopXray(keepAwgProxy = false, waitForFinish = true) } catch (_: Throwable) {}
                        if (!proxyOnlyMode) {
                            try {
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) setUnderlyingNetworks(null)
                            } catch (_: Throwable) {}
                            try { val p = vpnInterface; vpnInterface = null; p?.close() } catch (_: Throwable) {}
                            try { CoreBridge.forceReleaseAllTunFds() } catch (_: Throwable) {}
                        }
                        return@synchronized
                    }

                    proxyUpSpeedText = "↑ 0 B/s"
                    proxyDownSpeedText = "↓ 0 B/s"
                    proxyTotalText = "0 B"
                    directUpSpeedText = "↑ 0 B/s"
                    directDownSpeedText = "↓ 0 B/s"
                    directTotalText = "0 B"
                    isVpnActive = true
                    isConnecting = false
                    isKillSwitchEngaged = false
                    if (!proxyOnlyMode) registerNetworkMonitor()
                    com.example.vpnclient.core.TunnelMonitorEngine.markTunnelStarted()
                    if (com.example.vpnclient.core.WifiShareProxyServer.isAutoStartWithVpn(this@TunnelVpnService) && !com.example.vpnclient.core.WifiShareProxyServer.isRunning) {
                        com.example.vpnclient.core.WifiShareProxyServer.start(this@TunnelVpnService)
                    }
                    try { com.example.vpnclient.core.KpcShortcutHelper.requestRefreshTiles(this@TunnelVpnService) } catch (_: Throwable) {}
                    updateNotificationBar()
                    startTrafficMonitorLoop()
                    if (proxyOnlyMode) {
                        toast("Proxy Active on 127.0.0.1:$activeLocalPort")
                    } else {
                        toast("Connected: $currentServerLabel")
                    }
                } catch (e: Throwable) {
                    AppLogger.log("ERROR: TunnelVpnService exception: " + e.javaClass.name + ": " + e.message)
                    stopVpn()
                }
            }
        }
    }

    fun stopVpn() {
        connectSeq.incrementAndGet()
        userRequestedStop = true
        isVpnActive = false
        isConnecting = false
        connectingIsDns = false
        isProxyOnlyActive = false
        isActiveServerVipLocked = false
        isKillSwitchEngaged = false
        stopStatsMonitorLoop()
        connectedIpAddress = ""
        connectedLocation = ""
        connectedCountryCode = ""
        proxyUpSpeedText = "↑ 0 B/s"
        proxyDownSpeedText = "↓ 0 B/s"
        proxyTotalText = "0 B"
        directUpSpeedText = "↑ 0 B/s"
        directDownSpeedText = "↓ 0 B/s"
        directTotalText = "0 B"
        lastTunFd = -1
        unregisterNetworkMonitor()
        try { com.example.vpnclient.core.WifiShareProxyServer.stop() } catch (_: Throwable) {}
        // Android 14–17 clean teardown order:
        // 1) Stop native cores & release duplicated /dev/tun fds synchronously (bounded wait)
        try { CoreBridge.stopXray(keepAwgProxy = false, waitForFinish = true) } catch (_: Throwable) {}
        // 2) Detach underlying physical network binding before closing TUN
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
                setUnderlyingNetworks(null)
            }
        } catch (_: Throwable) {}
        // 3) Close Android VpnService ParcelFileDescriptor
        try {
            val pfd = vpnInterface
            vpnInterface = null
            pfd?.close()
        } catch (_: Throwable) {}
        // 4) Final /proc/self/fd sweep so zero zombie tun0 fds keep netd routes alive
        try { CoreBridge.forceReleaseAllTunFds() } catch (_: Throwable) {}
        // 5) Reset any process network binding so domestic & banking apps immediately get clean default network/DNS
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
            cm?.bindProcessToNetwork(null)
        } catch (_: Throwable) {}
        try {
            com.example.vpnclient.core.AetherBridge.protectActiveSocket(null)
            com.example.vpnclient.core.CleanIpScannerEngine.protectActiveSocket(null)
            com.example.vpnclient.core.RiseupVpnEngine.protectActiveSocket(null)
        } catch (_: Throwable) {}
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        } catch (_: Throwable) {}
        try {
            val nm = getSystemService(NotificationManager::class.java)
            nm?.cancel(NOTIFICATION_ID)
        } catch (_: Throwable) {}
        try { com.example.vpnclient.core.KpcShortcutHelper.requestRefreshTiles(this) } catch (_: Throwable) {}
        try { stopSelf() } catch (_: Throwable) {}
    }

    @Volatile private var notifChannelReady = false
    private var cachedLaunchIntent: Intent? = null
    private var cachedContentPi: PendingIntent? = null
    private var cachedStopPi: PendingIntent? = null
    private var cachedResetPi: PendingIntent? = null
    private var cachedSwitchPi: PendingIntent? = null

    private fun ensureNotificationChannel() {
        if (notifChannelReady) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try {
                val manager = getSystemService(NotificationManager::class.java)
                try { manager?.deleteNotificationChannel("vpn_channel") } catch (_: Throwable) {}
                val chan = NotificationChannel(
                    NOTIFICATION_CHANNEL_ID,
                    "KeepConnect Pro Live Status",
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    setShowBadge(false)
                    lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                }
                manager?.createNotificationChannel(chan)
            } catch (_: Throwable) {}
        }
        notifChannelReady = true
    }

    private fun createNotification(): Notification {
        ensureNotificationChannel()
        val pFlags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val contentPendingIntent = cachedContentPi ?: run {
            val launchIntent = cachedLaunchIntent ?: (packageManager.getLaunchIntentForPackage(packageName) ?: Intent()).apply {
                addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            }.also { cachedLaunchIntent = it }
            PendingIntent.getActivity(this, 0, launchIntent, pFlags).also { cachedContentPi = it }
        }
        val stopPending = cachedStopPi ?: PendingIntent.getBroadcast(this, 203, Intent(ACTION_DISCONNECT).setPackage(packageName), pFlags).also { cachedStopPi = it }
        val resetPending = cachedResetPi ?: PendingIntent.getBroadcast(this, 202, Intent(ACTION_RESET).setPackage(packageName), pFlags).also { cachedResetPi = it }
        val switchPending = cachedSwitchPi ?: PendingIntent.getBroadcast(this, 201, Intent(ACTION_SWITCH).setPackage(packageName), pFlags).also { cachedSwitchPi = it }
        val collapsedViews = RemoteViews(packageName, R.layout.notif_kpc_collapsed)
        val remoteViews = RemoteViews(packageName, R.layout.notif_kpc_v4)
        fun applyBoth(block: RemoteViews.() -> Unit) {
            remoteViews.block()
            collapsedViews.block()
        }
        applyBoth {
            val pulseBright = ((System.currentTimeMillis() / 800L) % 2L == 0L)
            setImageViewResource(R.id.notif_pulse_img_a, if (pulseBright) R.drawable.bg_notif_dot_pulse_bright else R.drawable.bg_notif_dot_pulse_dim)
            setImageViewResource(R.id.notif_pulse_img_b, if (pulseBright) R.drawable.bg_notif_dot_pulse_dim else R.drawable.bg_notif_dot_pulse_bright)
            setTextViewText(R.id.notif_server_name, currentServerLabel)
            setTextViewText(R.id.notif_proto_badge, currentProtocolLabel.replace("●", "").replace("•", "").trim())
            setTextViewText(R.id.notif_proxy_up, proxyUpSpeedText)
            setTextViewText(R.id.notif_proxy_down, proxyDownSpeedText)
            setTextViewText(R.id.notif_proxy_total, "($proxyTotalText)")
            setTextViewText(R.id.notif_direct_up, directUpSpeedText)
            setTextViewText(R.id.notif_direct_down, directDownSpeedText)
            setTextViewText(R.id.notif_direct_total, "($directTotalText)")
            setOnClickPendingIntent(R.id.btn_notif_stop, stopPending)
            setOnClickPendingIntent(R.id.btn_notif_reset, resetPending)
            setOnClickPendingIntent(R.id.btn_notif_switch, switchPending)
        }
        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_kpc)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setCustomContentView(collapsedViews)
            .setCustomHeadsUpContentView(collapsedViews)
            .setCustomBigContentView(remoteViews)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(contentPendingIntent)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

}