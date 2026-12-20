package com.example.vpnclient.core

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.service.quicksettings.TileService
import android.widget.Toast
import com.example.vpnclient.MainActivity
import com.example.vpnclient.service.KpcDnsTunnelTileService
import com.example.vpnclient.service.KpcVpnTileService
import com.example.vpnclient.service.ServiceMode
import com.example.vpnclient.service.TunnelVpnService
import com.example.vpnclient.ui.AppTheme
import com.example.vpnclient.ui.LocalSettings
import com.example.vpnclient.ui.ServerNode
import org.json.JSONArray

object KpcShortcutHelper {
    const val ACTION_SHORTCUT_TOGGLE_VPN = "com.example.vpnclient.ACTION_SHORTCUT_TOGGLE_VPN"
    const val ACTION_SHORTCUT_TOGGLE_DNS = "com.example.vpnclient.ACTION_SHORTCUT_TOGGLE_DNS"
    private const val PREFS_NAME = "ngozar_settings_prefs"
    private const val KEY_LAST_VPN_ID = "last_non_dns_server_id"
    private const val KEY_LAST_DNS_ID = "last_dns_server_id"

    private val DNS_URI_PREFIXES = listOf(
        "stormdns://", "storm://", "sdns://", "cottendns://", "whitedns://", "soar://",
        "dnstt://", "dnst://", "slowdns://", "noizdns://", "dns://",
        "vaydns://", "slipnet://", "slipnet-enc://", "slipstream://",
        "masterdns://", "masterdnsvpn://", "mdns://"
    )

    fun isDnsServer(node: ServerNode?): Boolean {
        if (node == null) return false
        if (DnsTunnelLocalProxy.isDnsTunnelProtocol(node.protocol)) return true
        val rawLow = node.rawConfig.trim().lowercase()
        return DNS_URI_PREFIXES.any { rawLow.startsWith(it) }
    }

    fun isTunnelActive(): Boolean =
        TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive

    fun isVpnTileActive(context: Context): Boolean {
        if (TunnelVpnService.isConnecting && !TunnelVpnService.connectingIsDns) return true
        return isTunnelActive() && !isDnsTunnelCurrentlyActive(context)
    }

    fun isDnsTileActive(context: Context): Boolean {
        if (TunnelVpnService.isConnecting && TunnelVpnService.connectingIsDns) return true
        return isDnsTunnelCurrentlyActive(context)
    }

    fun isDnsTunnelCurrentlyActive(context: Context): Boolean {
        if (!isTunnelActive()) return false
        if (DnsTunnelLocalProxy.isActive()) return true
        if (DnsTunnelLocalProxy.isDnsTunnelProtocol(TunnelVpnService.currentProtocolLabel)) return true
        val selId = LocalSettings.getString(context, LocalSettings.KEY_SELECTED_SERVER_ID, "")
        val cur = loadServersFast(context).firstOrNull { it.id == selId }
        return isDnsServer(cur)
    }

    /**
     * Ultra-fast lightweight server list reader for SystemUI TileService (skips GeoIP & extra parsing).
     */
    private fun loadServersFast(context: Context): List<ServerNode> {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val jsonStr = prefs.getString("saved_servers_json", null) ?: return emptyList()
        val out = ArrayList<ServerNode>()
        try {
            val arr = JSONArray(jsonStr)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val id = o.optString("id", "").trim()
                if (id.isEmpty()) continue
                out.add(
                    ServerNode(
                        id = id,
                        name = o.optString("name", ""),
                        address = o.optString("address", ""),
                        port = o.optInt("port", 443),
                        protocol = o.optString("protocol", "VLESS"),
                        rawConfig = o.optString("rawConfig", ""),
                        countryFlag = o.optString("countryFlag", ""),
                        pingMs = o.optInt("pingMs", -1),
                        isVipLocked = o.optBoolean("isVipLocked", false)
                    )
                )
            }
        } catch (_: Throwable) {}
        return out
    }

    private fun decryptRawIfNeeded(rawStored: String): String {
        val t = rawStored.trim()
        return if (t.startsWith("vipenc://", ignoreCase = true)) {
            VipConfigVault.decryptVipPayload(t).ifBlank { t }
        } else t
    }

    fun rememberServerType(context: Context, node: ServerNode?) {
        if (node == null) return
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (isDnsServer(node)) {
            prefs.edit().putString(KEY_LAST_DNS_ID, node.id).apply()
        } else {
            prefs.edit().putString(KEY_LAST_VPN_ID, node.id).apply()
        }
    }

    fun resolveVpnServer(context: Context): ServerNode? {
        val list = loadServersFast(context)
        if (list.isEmpty()) return null
        val selId = LocalSettings.getString(context, LocalSettings.KEY_SELECTED_SERVER_ID, "")
        val selected = list.firstOrNull { it.id == selId }
        if (selected != null && !isDnsServer(selected)) return selected
        val lastVpnId = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_LAST_VPN_ID, "") ?: ""
        val lastVpn = list.firstOrNull { it.id == lastVpnId && !isDnsServer(it) }
        return lastVpn ?: list.firstOrNull { !isDnsServer(it) } ?: selected ?: list.first()
    }

    fun resolveDnsTunnelServer(context: Context): ServerNode? {
        val list = loadServersFast(context)
        if (list.isEmpty()) return null
        val selId = LocalSettings.getString(context, LocalSettings.KEY_SELECTED_SERVER_ID, "")
        val selected = list.firstOrNull { it.id == selId }
        if (selected != null && isDnsServer(selected)) return selected
        val lastDnsId = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_LAST_DNS_ID, "") ?: ""
        val lastDns = list.firstOrNull { it.id == lastDnsId && isDnsServer(it) }
        return lastDns ?: list.firstOrNull { isDnsServer(it) }
    }

    fun needsVpnPermission(context: Context): Boolean {
        val modeStr = LocalSettings.getString(context, LocalSettings.KEY_SERVICE_MODE, ServiceMode.VPN.name)
        if (modeStr.equals(ServiceMode.PROXY_ONLY.name, ignoreCase = true)) return false
        return try {
            VpnService.prepare(context.applicationContext) != null
        } catch (_: Throwable) {
            false
        }
    }

    fun toggleVpn(context: Context): Boolean {
        val ctx = context.applicationContext
        if (isVpnTileActive(ctx)) {
            TunnelVpnService.stop(ctx)
            requestRefreshTiles(ctx)
            return true
        }
        val target = resolveVpnServer(ctx)
        if (target == null) {
            openMainAppWithToast(
                ctx,
                if (AppTheme.isFa) "\u0644\u0637\u0641\u0627\u064b \u0627\u0628\u062a\u062f\u0627 \u06cc\u06a9 \u0633\u0631\u0648\u0631 VPN \u0627\u0636\u0627\u0641\u0647 \u06a9\u0646\u06cc\u062f" else "Add a VPN server first"
            )
            return false
        }
        if (needsVpnPermission(ctx)) return false
        LocalSettings.setString(ctx, LocalSettings.KEY_SELECTED_SERVER_ID, target.id)
        rememberServerType(ctx, target)
        val bypass = LocalSettings.getBoolean(ctx, LocalSettings.KEY_BYPASS_IR, false)
        return try {
            // Pre-populate telemetry BEFORE startForegroundService so notification shows exact server at 0ms
            TunnelVpnService.currentServerLabel = target.name.ifBlank { target.address.ifBlank { "KeepConnect Pro" } }
            TunnelVpnService.currentProtocolLabel = target.protocol.uppercase()
            TunnelVpnService.connectingIsDns = false
            TunnelVpnService.isConnecting = true
            TunnelVpnService.start(ctx, decryptRawIfNeeded(target.rawConfig), bypass)
            requestRefreshTiles(ctx)
            true
        } catch (_: Throwable) {
            TunnelVpnService.isConnecting = false
            false
        }
    }

    fun toggleDnsTunnel(context: Context): Boolean {
        val ctx = context.applicationContext
        if (isDnsTileActive(ctx)) {
            TunnelVpnService.stop(ctx)
            requestRefreshTiles(ctx)
            return true
        }
        val target = resolveDnsTunnelServer(ctx)
        if (target == null) {
            openMainAppWithToast(
                ctx,
                if (AppTheme.isFa) "\u0647\u06cc\u0686 \u06a9\u0627\u0646\u0641\u06cc\u06af DNS Tunnel (StormDNS/MasterDNS/DNSTT) \u06cc\u0627\u0641\u062a \u0646\u0634\u062f"
                else "No DNS Tunnel server found (add StormDNS/MasterDNS/DNSTT first)"
            )
            return false
        }
        if (needsVpnPermission(ctx)) return false
        LocalSettings.setString(ctx, LocalSettings.KEY_SELECTED_SERVER_ID, target.id)
        rememberServerType(ctx, target)
        val bypass = LocalSettings.getBoolean(ctx, LocalSettings.KEY_BYPASS_IR, false)
        return try {
            TunnelVpnService.currentServerLabel = target.name.ifBlank { target.address.ifBlank { "DNS Tunnel" } }
            TunnelVpnService.currentProtocolLabel = target.protocol.uppercase()
            TunnelVpnService.connectingIsDns = true
            TunnelVpnService.isConnecting = true
            TunnelVpnService.start(ctx, decryptRawIfNeeded(target.rawConfig), bypass)
            requestRefreshTiles(ctx)
            true
        } catch (_: Throwable) {
            TunnelVpnService.isConnecting = false
            false
        }
    }

    private fun openMainAppWithToast(context: Context, msg: String) {
        android.os.Handler(android.os.Looper.getMainLooper()).post {
            try { Toast.makeText(context, msg, Toast.LENGTH_SHORT).show() } catch (_: Throwable) {}
        }
        try {
            context.startActivity(Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (_: Throwable) {}
    }

    fun requestRefreshTiles(context: Context) {
        val ctx = context.applicationContext
        try {
            TileService.requestListeningState(ctx, ComponentName(ctx, KpcVpnTileService::class.java))
            TileService.requestListeningState(ctx, ComponentName(ctx, KpcDnsTunnelTileService::class.java))
        } catch (_: Throwable) {}
    }
}