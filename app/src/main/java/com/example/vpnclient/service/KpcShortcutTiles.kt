package com.example.vpnclient.service

import android.app.Activity
import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.example.vpnclient.R
import com.example.vpnclient.core.KpcShortcutHelper
import java.util.concurrent.Executors

private val tileWorkerExecutor = Executors.newSingleThreadExecutor { r ->
    Thread(r, "KpcTileWorker").apply { isDaemon = true }
}

class KpcVpnTileService : TileService() {
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onStartListening() {
        super.onStartListening()
        syncTileUi()
    }

    override fun onClick() {
        super.onClick()
        val ctx = applicationContext
        val currentlyActive = KpcShortcutHelper.isVpnTileActive(ctx)

        // Instant optimistic visual flip on frame 0 (zero UI lag!)
        qsTile?.let { t ->
            t.icon = Icon.createWithResource(this, R.drawable.ic_tile_vpn)
            t.label = "KeepConnect VPN"
            t.state = if (currentlyActive) Tile.STATE_INACTIVE else Tile.STATE_ACTIVE
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                t.subtitle = if (currentlyActive) "Off" else "Connecting..."
            }
            try { t.updateTile() } catch (_: Throwable) {}
        }

        tileWorkerExecutor.execute {
            val ok = KpcShortcutHelper.toggleVpn(ctx)
            mainHandler.post {
                if (!ok && KpcShortcutHelper.needsVpnPermission(ctx)) {
                    val permIntent = Intent(this, ShortcutToggleActivity::class.java).apply {
                        action = KpcShortcutHelper.ACTION_SHORTCUT_TOGGLE_VPN
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                    launchCollapsedCompat(permIntent, 5101)
                }
                syncTileUi()
            }
        }
    }

    private fun syncTileUi() {
        val tile = qsTile ?: return
        val ctx = applicationContext
        val active = KpcShortcutHelper.isVpnTileActive(ctx)
        val connecting = TunnelVpnService.isConnecting && !TunnelVpnService.connectingIsDns
        val srv = KpcShortcutHelper.resolveVpnServer(ctx)
        tile.icon = Icon.createWithResource(this, R.drawable.ic_tile_vpn)
        tile.label = "KeepConnect VPN"
        tile.state = when {
            srv == null && !active && !connecting -> Tile.STATE_UNAVAILABLE
            active || connecting -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                connecting -> "Connecting..."
                active -> TunnelVpnService.currentServerLabel.ifBlank { "Connected" }
                srv != null -> srv.name.ifBlank { srv.protocol }
                else -> "No Config"
            }
        }
        try { tile.updateTile() } catch (_: Throwable) {}
    }

    private fun launchCollapsedCompat(intent: Intent, reqCode: Int) {
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                val pi = PendingIntent.getActivity(
                    this, reqCode, intent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        } catch (_: Throwable) {
            try { startActivity(intent) } catch (_: Throwable) {}
        }
    }
}

class KpcDnsTunnelTileService : TileService() {
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onStartListening() {
        super.onStartListening()
        syncTileUi()
    }

    override fun onClick() {
        super.onClick()
        val ctx = applicationContext
        val currentlyActive = KpcShortcutHelper.isDnsTileActive(ctx)

        // Instant optimistic visual flip on frame 0
        qsTile?.let { t ->
            t.icon = Icon.createWithResource(this, R.drawable.ic_tile_dns)
            t.label = "DNS Tunnel"
            t.state = if (currentlyActive) Tile.STATE_INACTIVE else Tile.STATE_ACTIVE
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                t.subtitle = if (currentlyActive) "Off" else "Connecting..."
            }
            try { t.updateTile() } catch (_: Throwable) {}
        }

        tileWorkerExecutor.execute {
            val ok = KpcShortcutHelper.toggleDnsTunnel(ctx)
            mainHandler.post {
                if (!ok && KpcShortcutHelper.needsVpnPermission(ctx)) {
                    val permIntent = Intent(this, ShortcutToggleActivity::class.java).apply {
                        action = KpcShortcutHelper.ACTION_SHORTCUT_TOGGLE_DNS
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                    launchCollapsedCompat(permIntent, 5102)
                }
                syncTileUi()
            }
        }
    }

    private fun syncTileUi() {
        val tile = qsTile ?: return
        val ctx = applicationContext
        val active = KpcShortcutHelper.isDnsTileActive(ctx)
        val connecting = TunnelVpnService.isConnecting && TunnelVpnService.connectingIsDns
        val dnsSrv = KpcShortcutHelper.resolveDnsTunnelServer(ctx)
        tile.icon = Icon.createWithResource(this, R.drawable.ic_tile_dns)
        tile.label = "DNS Tunnel"
        tile.state = when {
            dnsSrv == null && !active && !connecting -> Tile.STATE_UNAVAILABLE
            active || connecting -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                connecting -> "Connecting..."
                active -> TunnelVpnService.currentServerLabel.ifBlank { "DNS Active" }
                dnsSrv != null -> dnsSrv.name.ifBlank { dnsSrv.protocol }
                else -> "No DNS Config"
            }
        }
        try { tile.updateTile() } catch (_: Throwable) {}
    }

    private fun launchCollapsedCompat(intent: Intent, reqCode: Int) {
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                val pi = PendingIntent.getActivity(
                    this, reqCode, intent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        } catch (_: Throwable) {
            try { startActivity(intent) } catch (_: Throwable) {}
        }
    }
}

class ShortcutToggleActivity : Activity() {
    companion object {
        private const val REQ_VPN_PERMIT = 9104
    }

    private var pendingMode: String = KpcShortcutHelper.ACTION_SHORTCUT_TOGGLE_VPN

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val act = intent?.action ?: KpcShortcutHelper.ACTION_SHORTCUT_TOGGLE_VPN
        pendingMode = if (act == KpcShortcutHelper.ACTION_SHORTCUT_TOGGLE_DNS) {
            KpcShortcutHelper.ACTION_SHORTCUT_TOGGLE_DNS
        } else {
            KpcShortcutHelper.ACTION_SHORTCUT_TOGGLE_VPN
        }

        val done = if (pendingMode == KpcShortcutHelper.ACTION_SHORTCUT_TOGGLE_DNS) {
            KpcShortcutHelper.toggleDnsTunnel(applicationContext)
        } else {
            KpcShortcutHelper.toggleVpn(applicationContext)
        }

        if (!done && KpcShortcutHelper.needsVpnPermission(applicationContext)) {
            val prep = try { VpnService.prepare(this) } catch (_: Throwable) { null }
            if (prep != null) {
                @Suppress("DEPRECATION")
                startActivityForResult(prep, REQ_VPN_PERMIT)
                return
            }
        }
        finish()
        @Suppress("DEPRECATION")
        overridePendingTransition(0, 0)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_PERMIT && resultCode == RESULT_OK) {
            if (pendingMode == KpcShortcutHelper.ACTION_SHORTCUT_TOGGLE_DNS) {
                KpcShortcutHelper.toggleDnsTunnel(applicationContext)
            } else {
                KpcShortcutHelper.toggleVpn(applicationContext)
            }
        }
        finish()
        @Suppress("DEPRECATION")
        overridePendingTransition(0, 0)
    }
}