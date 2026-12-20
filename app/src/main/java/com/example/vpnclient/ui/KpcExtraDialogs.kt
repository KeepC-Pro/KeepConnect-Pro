package com.example.vpnclient.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.vpnclient.core.CoreUpdaterManager
import com.example.vpnclient.parser.ConfigGenerator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun CheckForUpdateDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    val isFa = AppTheme.isFa
    val scope = rememberCoroutineScope()
    val appVer = remember { CoreUpdaterManager.getAppVersionName(context) }
    var isCheckingApp by remember { mutableStateOf(false) }
    var appUpdateResult by remember { mutableStateOf<com.example.vpnclient.core.AppUpdateCheckResult?>(null) }
    var isDownloadingApk by remember { mutableStateOf(false) }
    var dlPercent by remember { mutableIntStateOf(0) }
    var dlBytes by remember { mutableLongStateOf(0L) }
    var dlTotalBytes by remember { mutableLongStateOf(0L) }
    var readyApkFile by remember { mutableStateOf<java.io.File?>(null) }
    var apkMsg by remember { mutableStateOf("") }
    var xrayVer by remember { mutableStateOf(CoreUpdaterManager.getInstalledVersion(context, "xray")) }
    var v2flyVer by remember { mutableStateOf(CoreUpdaterManager.getInstalledVersion(context, "v2fly")) }
    var masterDnsVer by remember { mutableStateOf(CoreUpdaterManager.getInstalledVersion(context, "masterdns")) }
    var stormDnsVer by remember { mutableStateOf(CoreUpdaterManager.getInstalledVersion(context, "stormdns")) }
    var singboxVer by remember { mutableStateOf(CoreUpdaterManager.getInstalledVersion(context, "singbox")) }
    var aetherVer by remember { mutableStateOf(CoreUpdaterManager.getInstalledVersion(context, "aether")) }
    var selectXray by remember { mutableStateOf(true) }
    var selectV2Fly by remember { mutableStateOf(true) }
    var selectMasterDns by remember { mutableStateOf(true) }
    var selectStormDns by remember { mutableStateOf(true) }
    var selectSingbox by remember { mutableStateOf(true) }
    var selectAether by remember { mutableStateOf(true) }
    var showYesNoDialog by remember { mutableStateOf(false) }
    var isUpdating by remember { mutableStateOf(false) }
    var statusLines by remember { mutableStateOf<List<String>>(emptyList()) }

    fun formatVersionBadge(raw: String): String {
        val t = raw.trim()
        if (t.isEmpty()) return "v1.0.0"
        val semverMatch = Regex("""v?\d+(?:\.\d+)+""").findAll(t).lastOrNull()?.value
        if (!semverMatch.isNullOrBlank()) {
            return if (semverMatch.startsWith("v", ignoreCase = true)) semverMatch else "v$semverMatch"
        }
        val numMatch = Regex("""v?\d{3,}""").find(t)?.value
        if (!numMatch.isNullOrBlank()) {
            return if (numMatch.startsWith("v", ignoreCase = true)) numMatch else "v$numMatch"
        }
        return t.take(14)
    }

    @Composable
    fun KpcVersionBadge(versionText: String) {
        val dotColor = if (AppTheme.isLight) Color(0xFF059669) else Color(0xFF4ADE80)
        Box(
            modifier = Modifier
                .widthIn(min = 82.dp, max = 134.dp)
                .clip(RoundedCornerShape(9.dp))
                .background(S3D.cyan.copy(alpha = if (AppTheme.isLight) 0.12f else 0.16f))
                .border(0.85.dp, S3D.cyan.copy(alpha = 0.50f), RoundedCornerShape(9.dp))
                .padding(horizontal = 9.dp, vertical = 4.5.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.Center,
                modifier = Modifier.align(Alignment.Center)
            ) {
                KpcSculptedStatusDot(color = dotColor, size = 5.5.dp)
                Spacer(modifier = Modifier.width(5.dp))
                Text(
                    text = versionText,
                    color = S3D.cyan,
                    fontSize = 10.5.sp,
                    fontWeight = FontWeight.ExtraBold,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }

    @Composable
    fun CoreEngineRow(
        title: String,
        version: String,
        selected: Boolean,
        onToggle: (Boolean) -> Unit
    ) {
        val shape = RoundedCornerShape(13.dp)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(shape)
                .background(
                    if (selected) S3D.teal.copy(alpha = if (AppTheme.isLight) 0.09f else 0.12f)
                    else S3D.wellBg
                )
                .border(
                    width = 0.9.dp,
                    color = if (selected) S3D.teal.copy(alpha = 0.55f) else S3D.wellBorderBottom,
                    shape = shape
                )
                .clickable(enabled = !isUpdating) { onToggle(!selected) }
                .padding(horizontal = 11.dp, vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(9.dp),
                modifier = Modifier.weight(1f)
            ) {
                Settings3DSwitch(
                    checked = selected,
                    accentStart = Color(0xFF06B6D4),
                    accentEnd = Color(0xFF0D9488),
                    onCheckedChange = { if (!isUpdating) onToggle(it) }
                )
                Text(
                    text = title,
                    color = S3D.textPrimary,
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            KpcVersionBadge(formatVersionBadge(version))
        }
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
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                KpcSculptedHeaderCard(
                    title = if (isFa) "بررسی بروزرسانی" else "Check for Update",
                    subtitle = if (isFa) "آپدیت خودکار برنامه و هسته‌های شبکه" else "App & Core Engine Update Center",
                    icon = Icons.Rounded.SystemUpdate,
                    colorStart = Color(0xFF38BDF8),
                    colorEnd = Color(0xFF0284C7),
                    onDismiss = onDismiss
                )

                Column(
                    modifier = Modifier
                        .weight(1f)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    // === CARD 1: KeepConnect App Self-Update ===
                    Settings3DCard(accent = Color(0xFF38BDF8)) {
                        Settings3DSectionHeader(
                            title = if (isFa) "بروزرسانی برنامه (KeepConnect App)" else "KeepConnect App Update",
                            subtitle = "CPU ABI: ${CoreUpdaterManager.detectDeviceAbi()}",
                            icon = Icons.Rounded.RocketLaunch,
                            colorStart = Color(0xFF38BDF8),
                            colorEnd = Color(0xFF2563EB)
                        )
                        KpcSculptedWell(accent = Color(0xFF38BDF8)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = "KeepConnect Pro",
                                        color = S3D.textPrimary,
                                        fontSize = 13.5.sp,
                                        fontWeight = FontWeight.Black
                                    )
                                    Text(
                                        text = if (isFa) "نسخه نصب‌شده روی دستگاه" else "Installed on this device",
                                        color = S3D.textMuted,
                                        fontSize = 10.sp
                                    )
                                }
                                KpcVersionBadge(if (appVer == "v1.0") "v1.0.0" else formatVersionBadge(appVer))
                            }
                        }

                        appUpdateResult?.let { res ->
                            Text(
                                text = res.message,
                                color = when {
                                    res.hasUpdate -> if (AppTheme.isLight) Color(0xFF0284C7) else Color(0xFF38BDF8)
                                    res.message.startsWith("✓") -> if (AppTheme.isLight) Color(0xFF047857) else Color(0xFF4ADE80)
                                    else -> if (AppTheme.isLight) Color(0xFFB91C1C) else Color(0xFFF87171)
                                },
                                fontSize = 10.8.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold
                            )
                            if (res.hasUpdate) {
                                KpcWhatsNewBox(res.changelog)
                            }
                        }

                        if (isDownloadingApk) {
                            val mbDone = String.format(Locale.US, "%.1f", dlBytes / (1024.0 * 1024.0))
                            val mbTot = if (dlTotalBytes > 0L) " / " + String.format(Locale.US, "%.1f MB", dlTotalBytes / (1024.0 * 1024.0)) else " MB"
                            if (dlPercent in 0..100) {
                                LinearProgressIndicator(
                                    progress = { dlPercent / 100f },
                                    color = S3D.cyan,
                                    trackColor = S3D.wellBg,
                                    modifier = Modifier.fillMaxWidth().height(7.dp).clip(RoundedCornerShape(4.dp))
                                )
                            } else {
                                LinearProgressIndicator(
                                    color = S3D.cyan,
                                    trackColor = S3D.wellBg,
                                    modifier = Modifier.fillMaxWidth().height(7.dp).clip(RoundedCornerShape(4.dp))
                                )
                            }
                            Text(
                                text = if (isFa) "در حال دانلود: ${if (dlPercent >= 0) "$dlPercent% • " else ""}$mbDone$mbTot" else "Downloading: ${if (dlPercent >= 0) "$dlPercent% • " else ""}$mbDone$mbTot",
                                color = S3D.cyan,
                                fontSize = 10.5.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold
                            )
                        }

                        if (apkMsg.isNotBlank()) {
                            Text(
                                text = apkMsg,
                                color = if (apkMsg.startsWith("✓")) Color(0xFF4ADE80) else Color(0xFFF87171),
                                fontSize = 10.5.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }

                        val readyF = readyApkFile
                        val hasNew = appUpdateResult?.hasUpdate == true && !appUpdateResult?.downloadUrl.isNullOrBlank()
                        KpcSculptedPrimaryButton(
                            label = when {
                                isDownloadingApk -> if (isFa) "در حال دانلود آپدیت..." else "Downloading..."
                                isCheckingApp -> if (isFa) "در حال بررسی..." else "Checking..."
                                readyF != null && readyF.exists() -> if (isFa) "نصب آپدیت آماده" else "Install Ready Update"
                                hasNew -> if (isFa) "دانلود و نصب آپدیت (${appUpdateResult?.latestVersion})" else "Download & Install (${appUpdateResult?.latestVersion})"
                                else -> if (isFa) "بررسی و آپدیت خودکار برنامه" else "Check & Auto-Update App"
                            },
                            icon = if (hasNew || readyF != null) Icons.Rounded.Download else Icons.Rounded.SystemUpdate,
                            colorStart = if (hasNew || readyF != null) Color(0xFF10B981) else Color(0xFF38BDF8),
                            colorEnd = if (hasNew || readyF != null) Color(0xFF059669) else Color(0xFF0284C7),
                            enabled = !isCheckingApp && !isDownloadingApk,
                            isLoading = isCheckingApp || isDownloadingApk,
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                if (readyF != null && readyF.exists()) {
                                    apkMsg = CoreUpdaterManager.installApk(context, readyF).second
                                    return@KpcSculptedPrimaryButton
                                }
                                scope.launch {
                                    try {
                                        apkMsg = ""
                                        val res = if (hasNew) appUpdateResult else {
                                            isCheckingApp = true
                                            try {
                                                val r = withContext(Dispatchers.IO) { CoreUpdaterManager.checkAppUpdate(context) }
                                                appUpdateResult = r
                                                r
                                            } finally {
                                                isCheckingApp = false
                                            }
                                        }
                                        if (res != null && res.hasUpdate && res.downloadUrl.isNotBlank()) {
                                            isDownloadingApk = true; dlPercent = 0; dlBytes = 0L; dlTotalBytes = 0L
                                            val (apk, msg) = try {
                                                withContext(Dispatchers.IO) {
                                                    CoreUpdaterManager.downloadVpsApk(context, res.downloadUrl, res.sha256) { p, d, t ->
                                                        scope.launch(Dispatchers.Main) { dlPercent = p; dlBytes = d; dlTotalBytes = t }
                                                    }
                                                }
                                            } finally {
                                                isDownloadingApk = false
                                            }
                                            if (apk != null) {
                                                readyApkFile = apk
                                                apkMsg = CoreUpdaterManager.installApk(context, apk).second
                                            } else {
                                                apkMsg = msg
                                            }
                                        }
                                    } catch (ce: kotlinx.coroutines.CancellationException) {
                                        throw ce
                                    } catch (e: Throwable) {
                                        apkMsg = "✗ ${e.message ?: "Update failed"}"
                                    }
                                }
                            }
                        )
                    }

                    // === CARD 2: Core Engines ===
                    Settings3DCard(accent = Color(0xFF14B8A6)) {
                        Settings3DSectionHeader(
                            title = if (isFa) "هسته‌های KeepConnect" else "KeepConnect Core Engines",
                            subtitle = if (isFa) "هسته‌های مورد نظر را انتخاب و بروزرسانی کنید" else "Select engines to verify & update",
                            icon = Icons.Rounded.Memory,
                            colorStart = Color(0xFF14B8A6),
                            colorEnd = Color(0xFF059669)
                        )
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            verticalArrangement = Arrangement.spacedBy(7.dp)
                        ) {
                            CoreEngineRow("Xray Core", xrayVer, selectXray) { selectXray = it }
                            CoreEngineRow("V2Fly Core", v2flyVer, selectV2Fly) { selectV2Fly = it }
                            CoreEngineRow("MasterDnsVPN", masterDnsVer, selectMasterDns) { selectMasterDns = it }
                            CoreEngineRow("StormDNS", stormDnsVer, selectStormDns) { selectStormDns = it }
                            CoreEngineRow("Sing-box", singboxVer, selectSingbox) { selectSingbox = it }
                            CoreEngineRow("Aether", aetherVer, selectAether) { selectAether = it }
                        }

                        if (statusLines.isNotEmpty()) {
                            KpcSculptedWell(accent = S3D.teal) {
                                statusLines.forEach { line ->
                                    Text(
                                        text = line,
                                        color = when {
                                            line.startsWith("✓") -> if (AppTheme.isLight) Color(0xFF047857) else Color(0xFF4ADE80)
                                            line.startsWith("✗") -> if (AppTheme.isLight) Color(0xFFB91C1C) else Color(0xFFF87171)
                                            else -> S3D.cyan
                                        },
                                        fontSize = 10.5.sp,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                            }
                        }

                        KpcSculptedPrimaryButton(
                            label = if (isUpdating) (if (isFa) "در حال اتصال و آپدیت..." else "Updating...") else (if (isFa) "بررسی بروزرسانی هسته‌ها" else "Check Core Updates"),
                            icon = Icons.Rounded.CloudSync,
                            colorStart = Color(0xFF14B8A6),
                            colorEnd = Color(0xFF059669),
                            enabled = !isUpdating,
                            isLoading = isUpdating,
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                if (!isUpdating) {
                                    if (!selectXray && !selectV2Fly && !selectMasterDns && !selectStormDns && !selectSingbox && !selectAether) {
                                        statusLines = listOf(if (isFa) "✗ لطفاً حداقل یک هسته را انتخاب کنید" else "✗ Select at least one core engine")
                                    } else {
                                        showYesNoDialog = true
                                    }
                                }
                            }
                        )
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                }
            }
        }
    }

    if (showYesNoDialog) {
        KpcSculptedPopupDialog(
            onDismiss = { showYesNoDialog = false },
            accent = Color(0xFF14B8A6),
            title = if (isFa) "بروزرسانی خودکار هسته‌ها" else "Update Core Engines?",
            subtitle = if (isFa) "بررسی و دانلود جدیدترین نسخه هسته‌ها" else "Check & download latest selected engines",
            icon = Icons.Rounded.CloudSync,
            colorStart = Color(0xFF14B8A6),
            colorEnd = Color(0xFF059669)
        ) {
            Text(
                text = if (isFa) "آیا مایلید هسته‌های انتخاب‌شده به صورت خودکار بررسی و آپدیت شوند؟" else "Check and update selected core engines automatically?",
                color = S3D.textMuted,
                fontSize = 12.sp
            )
            KpcSculptedWell(accent = S3D.teal) {
                listOf(
                    Triple("Xray Core (${formatVersionBadge(xrayVer)})", selectXray) { v: Boolean -> selectXray = v },
                    Triple("V2Fly Core (${formatVersionBadge(v2flyVer)})", selectV2Fly) { v: Boolean -> selectV2Fly = v },
                    Triple("MasterDnsVPN (${formatVersionBadge(masterDnsVer)})", selectMasterDns) { v: Boolean -> selectMasterDns = v },
                    Triple("StormDNS (${formatVersionBadge(stormDnsVer)})", selectStormDns) { v: Boolean -> selectStormDns = v },
                    Triple("Sing-box (${formatVersionBadge(singboxVer)})", selectSingbox) { v: Boolean -> selectSingbox = v },
                    Triple("Aether (${formatVersionBadge(aetherVer)})", selectAether) { v: Boolean -> selectAether = v }
                ).forEach { (label, checked, onChange) ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onChange(!checked) }
                            .padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(label, color = S3D.textPrimary, fontSize = 11.8.sp, fontWeight = FontWeight.SemiBold)
                        Settings3DSwitch(
                            checked = checked,
                            accentStart = Color(0xFF14B8A6),
                            accentEnd = Color(0xFF059669),
                            onCheckedChange = onChange
                        )
                    }
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                KpcSculptedSecondaryButton(
                    label = if (isFa) "خیر" else "No",
                    accent = S3D.textMuted,
                    modifier = Modifier.weight(1f),
                    onClick = { showYesNoDialog = false }
                )
                KpcSculptedPrimaryButton(
                    label = if (isFa) "بله، شروع کن" else "Yes, Update",
                    icon = Icons.Rounded.Check,
                    colorStart = Color(0xFF14B8A6),
                    colorEnd = Color(0xFF059669),
                    modifier = Modifier.weight(1.3f),
                    onClick = {
                        showYesNoDialog = false
                        val targets = buildList {
                            if (selectXray) add("xray")
                            if (selectV2Fly) add("v2fly")
                            if (selectMasterDns) add("masterdns")
                            if (selectStormDns) add("stormdns")
                            if (selectSingbox) add("singbox")
                            if (selectAether) add("aether")
                        }
                        if (targets.isEmpty()) return@KpcSculptedPrimaryButton
                        isUpdating = true
                        val liveList = mutableListOf<String>()
                        statusLines = listOf(if (isFa) "⏳ در حال بررسی ${targets.size} هسته..." else "⏳ Checking ${targets.size} core(s)...")
                        scope.launch {
                            try {
                                for ((idx, key) in targets.withIndex()) {
                                    statusLines = liveList + (if (isFa) "⏳ [${idx + 1}/${targets.size}] در حال بررسی $key..." else "⏳ [${idx + 1}/${targets.size}] Checking $key...")
                                    val res = kotlinx.coroutines.withTimeoutOrNull(30_000L) {
                                        withContext(Dispatchers.IO) {
                                            CoreUpdaterManager.checkAndUpdateCore(context, key)
                                        }
                                    } ?: com.example.vpnclient.core.CoreUpdateResult(
                                        key, key, "", "", false,
                                        if (isFa) "✗ $key: زمان اتصال تمام شد (Timeout)" else "✗ $key: Timed out"
                                    )
                                    liveList.add(res.message)
                                    statusLines = liveList.toList()
                                }
                                val versions = withContext(Dispatchers.IO) {
                                    mapOf(
                                        "xray" to CoreUpdaterManager.getInstalledVersion(context, "xray"),
                                        "v2fly" to CoreUpdaterManager.getInstalledVersion(context, "v2fly"),
                                        "masterdns" to CoreUpdaterManager.getInstalledVersion(context, "masterdns"),
                                        "stormdns" to CoreUpdaterManager.getInstalledVersion(context, "stormdns"),
                                        "singbox" to CoreUpdaterManager.getInstalledVersion(context, "singbox"),
                                        "aether" to CoreUpdaterManager.getInstalledVersion(context, "aether")
                                    )
                                }
                                xrayVer = versions["xray"].orEmpty()
                                v2flyVer = versions["v2fly"].orEmpty()
                                masterDnsVer = versions["masterdns"].orEmpty()
                                stormDnsVer = versions["stormdns"].orEmpty()
                                singboxVer = versions["singbox"].orEmpty()
                                aetherVer = versions["aether"].orEmpty()
                            } catch (ce: kotlinx.coroutines.CancellationException) {
                                throw ce
                            } catch (e: Throwable) {
                                liveList.add("✗ ${e.message ?: "Error"}")
                                statusLines = liveList.toList()
                            } finally {
                                isUpdating = false
                            }
                        }
                    }
                )
            }
        }
    }
}

@Composable
fun BackupAndRestoreDialog(
    servers: MutableList<ServerNode>,
    onDismiss: () -> Unit,
    onRestored: () -> Unit
) {
    val context = LocalContext.current
    val isFa = AppTheme.isFa
    var statusMessage by remember { mutableStateOf("") }

    fun buildBackupJson(): String {
        val prefs = context.getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE)
        val root = JSONObject()
        root.put("app", "KeepConnect")
        root.put("timestamp", SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date()))
        val safeServersArr = JSONArray()
        try {
            val rawArr = JSONArray(prefs.getString("saved_servers_json", "[]") ?: "[]")
            for (i in 0 until rawArr.length()) {
                val obj = rawArr.optJSONObject(i) ?: continue
                if (!obj.optBoolean("isVipLocked", false)) {
                    safeServersArr.put(obj)
                }
            }
        } catch (_: Throwable) {}
        root.put("servers_json", safeServersArr.toString())
        root.put("subs_json", prefs.getString("saved_subscriptions_json", "[]") ?: "[]")

        val settingsObj = JSONObject().apply {
            put("routing_domain_strategy", prefs.getString("routing_domain_strategy", "IPIfNonMatch"))
            put("routing_udp_443_block", prefs.getBoolean("routing_udp_443_block", true))
            put("routing_geosite_google", prefs.getBoolean("routing_geosite_google", true))
            put("routing_geoip_private", prefs.getBoolean("routing_geoip_private", true))
            put("routing_geosite_private", prefs.getBoolean("routing_geosite_private", true))
            put("bypass_iran", prefs.getBoolean("bypass_iran", true))
            put("enable_doh", prefs.getBoolean("enable_doh", true))
            put("mtu_size", prefs.getInt("mtu_size", 1500))
        }
        root.put("settings", settingsObj)
        return root.toString(2)
    }

    fun applyRestoreJson(rawJson: String): Boolean {
        return try {
            val root = JSONObject(rawJson.trim())
            val prefs = context.getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE)
            val editor = prefs.edit()

            if (root.has("servers_json")) {
                editor.putString("saved_servers_json", root.getString("servers_json"))
            }
            if (root.has("subs_json")) {
                editor.putString("saved_subscriptions_json", root.getString("subs_json"))
            }
            if (root.has("settings")) {
                val s = root.getJSONObject("settings")
                editor.putString("routing_domain_strategy", s.optString("routing_domain_strategy", "IPIfNonMatch"))
                editor.putBoolean("routing_udp_443_block", s.optBoolean("routing_udp_443_block", true))
                editor.putBoolean("routing_geosite_google", s.optBoolean("routing_geosite_google", true))
                editor.putBoolean("routing_geoip_private", s.optBoolean("routing_geoip_private", true))
                editor.putBoolean("routing_geosite_private", s.optBoolean("routing_geosite_private", true))
                editor.putBoolean("bypass_iran", s.optBoolean("bypass_iran", true))
                editor.putBoolean("enable_doh", s.optBoolean("enable_doh", true))
                editor.putInt("mtu_size", s.optInt("mtu_size", 1500))
            }
            editor.commit()
            ConfigGenerator.syncRoutingPrefs(context)

            val reloaded = LocalSettings.loadServers(context)
            servers.clear()
            servers.addAll(reloaded)
            onRestored()
            true
        } catch (_: Exception) {
            false
        }
    }

    val saveFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri: Uri? ->
        uri?.let {
            try {
                LocalSettings.saveServers(context, servers)
                val data = buildBackupJson()
                context.contentResolver.openOutputStream(it)?.use { out ->
                    out.write(data.toByteArray(Charsets.UTF_8))
                }
                statusMessage = if (isFa) "✓ فایل پشتیبان با موفقیت ذخیره شد." else "✓ Backup saved to file successfully."
                com.example.vpnclient.core.KpcToast.makeText(context, if (isFa) "پشتیبان ذخیره شد ✓" else "Backup Saved", Toast.LENGTH_SHORT).show()
            } catch (_: Exception) {
                statusMessage = if (isFa) "✗ خطا در ذخیره فایل پشتیبان." else "✗ Failed to save backup file."
            }
        }
    }

    val openFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        uri?.let {
            try {
                context.contentResolver.openInputStream(it)?.use { stream ->
                    val content = BufferedReader(InputStreamReader(stream)).readText()
                    if (applyRestoreJson(content)) {
                        statusMessage = if (isFa) "✓ پشتیبان با موفقیت بازیابی شد (${servers.size} کانفیگ)." else "✓ Backup restored successfully (${servers.size} servers)."
                        com.example.vpnclient.core.KpcToast.makeText(context, if (isFa) "پشتیبان بازیابی شد ✓" else "Backup Restored", Toast.LENGTH_SHORT).show()
                    } else {
                        statusMessage = if (isFa) "✗ فرمت فایل پشتیبان نامعتبر است." else "✗ Invalid backup file format."
                    }
                }
            } catch (_: Exception) {
                statusMessage = if (isFa) "✗ خطا در خواندن فایل پشتیبان." else "✗ Error reading backup file."
            }
        }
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
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                KpcSculptedHeaderCard(
                    title = if (isFa) "پشتیبان‌گیری و بازیابی" else "Backup and Restore",
                    subtitle = if (isFa) "ذخیره و انتقال کامل کانفیگ‌ها و تنظیمات" else "Export & restore configs, groups & routing",
                    icon = Icons.Rounded.SettingsBackupRestore,
                    colorStart = Color(0xFF06B6D4),
                    colorEnd = Color(0xFF0D9488),
                    onDismiss = onDismiss
                )

                Column(
                    modifier = Modifier
                        .weight(1f)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    // Card 1: File Export / Restore
                    Settings3DCard(accent = Color(0xFF06B6D4)) {
                        Settings3DSectionHeader(
                            title = if (isFa) "پشتیبان‌گیری روی حافظه (JSON)" else "Local File Backup (.json)",
                            subtitle = if (isFa) "${servers.size} کانفیگ + اشتراک‌ها + مسیریابی" else "${servers.size} server(s) + subscriptions + routing",
                            icon = Icons.Rounded.Save,
                            colorStart = Color(0xFF06B6D4),
                            colorEnd = Color(0xFF0284C7)
                        )
                        KpcSculptedWell(accent = S3D.cyan) {
                            Text(
                                text = if (isFa) "فایل پشتیبان شامل تمام کانفیگ‌ها (${servers.size} مورد)، گروه‌های اشتراک (سابسکریپشن) و تنظیمات مسیریابی است." else "Full backup includes all servers (${servers.size}), subscription groups, and routing settings.",
                                color = S3D.textMuted,
                                fontSize = 11.5.sp,
                                lineHeight = 17.sp
                            )
                        }
                        KpcSculptedPrimaryButton(
                            label = if (isFa) "ذخیره فایل پشتیبان (.json)" else "Export Backup to File (.json)",
                            icon = Icons.Rounded.UploadFile,
                            colorStart = Color(0xFF06B6D4),
                            colorEnd = Color(0xFF0D9488),
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                val fileName = "KeepConnect_Backup_" + SimpleDateFormat("yyyyMMdd_HHmm", Locale.US).format(Date()) + ".json"
                                saveFileLauncher.launch(fileName)
                            }
                        )
                        KpcSculptedPrimaryButton(
                            label = if (isFa) "بازیابی پشتیبان از فایل" else "Restore Backup from File",
                            icon = Icons.Default.FolderOpen,
                            colorStart = Color(0xFF10B981),
                            colorEnd = Color(0xFF059669),
                            modifier = Modifier.fillMaxWidth(),
                            onClick = { openFileLauncher.launch(arrayOf("application/json", "text/plain", "*/*")) }
                        )
                    }

                    // Card 2: Clipboard Backup / Restore
                    Settings3DCard(accent = Color(0xFF6366F1)) {
                        Settings3DSectionHeader(
                            title = if (isFa) "انتقال سریع با کلیپ‌بورد" else "Quick Clipboard Sync",
                            subtitle = if (isFa) "کپی یا جای‌گذاری مستقیم متن JSON پشتیبان" else "Copy or restore raw backup JSON directly",
                            icon = Icons.Rounded.ContentCopy,
                            colorStart = Color(0xFF6366F1),
                            colorEnd = Color(0xFF8B5CF6)
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            KpcSculptedSecondaryButton(
                                label = if (isFa) "کپی پشتیبان" else "Copy Backup",
                                icon = Icons.Rounded.ContentCopy,
                                accent = S3D.textPrimary,
                                modifier = Modifier.weight(1f),
                                onClick = {
                                    LocalSettings.saveServers(context, servers)
                                    val data = buildBackupJson()
                                    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    clipboard.setPrimaryClip(ClipData.newPlainText("KeepConnect Backup", data))
                                    statusMessage = if (isFa) "✓ متن پشتیبان در کلیپ‌بورد کپی شد." else "✓ Backup JSON copied to clipboard."
                                }
                            )
                            KpcSculptedPrimaryButton(
                                label = if (isFa) "بازیابی کلیپ‌بورد" else "Restore Clipboard",
                                icon = Icons.Rounded.ContentPaste,
                                colorStart = Color(0xFF6366F1),
                                colorEnd = Color(0xFF4F46E5),
                                modifier = Modifier.weight(1f),
                                height = 44.dp,
                                onClick = {
                                    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    val clip = clipboard.primaryClip
                                    val clipText = if (clip != null && clip.itemCount > 0) clip.getItemAt(0).coerceToText(context)?.toString().orEmpty() else ""
                                    if (clipText.isNotBlank() && applyRestoreJson(clipText)) {
                                        statusMessage = if (isFa) "✓ بازیابی از کلیپ‌بورد انجام شد (${servers.size} کانفیگ)." else "✓ Restored from clipboard (${servers.size} servers)."
                                    } else {
                                        statusMessage = if (isFa) "✗ محتوای کلیپ‌بورد یک پشتیبان معتبر نیست." else "✗ Clipboard does not contain a valid KeepConnect backup."
                                    }
                                }
                            )
                        }
                    }

                    if (statusMessage.isNotEmpty()) {
                        val isOk = statusMessage.startsWith("✓")
                        KpcSculptedWell(accent = if (isOk) S3D.emerald else Color(0xFFEF4444)) {
                            Text(
                                text = statusMessage,
                                color = if (isOk) (if (AppTheme.isLight) Color(0xFF047857) else Color(0xFF4ADE80)) else Color(0xFFF87171),
                                fontSize = 11.8.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun KpcWhatsNewBox(changelog: String) {
    val isFa = AppTheme.isFa
    val raw = changelog.trim().ifBlank {
        if (isFa) "\u0631\u0641\u0639 \u0628\u0631\u062e\u06cc \u0628\u0627\u06af\u200c\u0647\u0627\n\u0628\u0647\u06cc\u0646\u0647\u200c\u0633\u0627\u0632\u06cc \u0645\u0635\u0631\u0641 \u0628\u0627\u062a\u0631\u06cc\n\u0628\u0647\u0628\u0648\u062f \u0633\u0631\u0639\u062a \u0648 \u067e\u0627\u06cc\u062f\u0627\u0631\u06cc"
        else "Fixes some bugs\nBattery optimization\nPerformance & stability improvements"
    }
    val bullets = remember(raw) {
        raw.split("\n", ",", "\u060C", ";", "|")
            .map { it.trim().removePrefix("-").removePrefix("*").removePrefix("\u2022").trim() }
            .filter { it.isNotEmpty() }
            .take(6)
    }
    KpcSculptedWell(accent = S3D.teal) {
        Text(
            text = if (isFa) "\u062a\u063a\u06cc\u06cc\u0631\u0627\u062a \u0627\u06cc\u0646 \u0646\u0633\u062e\u0647:" else "What's New:",
            color = S3D.teal,
            fontSize = 10.8.sp,
            fontWeight = FontWeight.ExtraBold
        )
        bullets.forEach { line ->
            Row(
                verticalAlignment = Alignment.Top,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    text = "\u2022",
                    color = Color(0xFF4ADE80),
                    fontSize = 11.sp,
                    fontWeight = FontWeight.ExtraBold
                )
                Text(
                    text = line,
                    color = S3D.textPrimary,
                    fontSize = 11.sp,
                    lineHeight = 15.sp
                )
            }
        }
    }
}

@Composable
fun InAppVpsUpdatePromptDialog(
    update: com.example.vpnclient.core.AppUpdateCheckResult,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val isFa = AppTheme.isFa
    val scope = rememberCoroutineScope()
    var isDownloading by remember { mutableStateOf(false) }
    var dlPercent by remember { mutableIntStateOf(0) }
    var dlBytes by remember { mutableLongStateOf(0L) }
    var dlTotalBytes by remember { mutableLongStateOf(0L) }
    var readyApk by remember { mutableStateOf<java.io.File?>(null) }
    var statusMsg by remember { mutableStateOf("") }

    KpcSculptedPopupDialog(
        onDismiss = { if (!isDownloading && !update.forceUpdate) onDismiss() },
        accent = Color(0xFF38BDF8),
        title = if (isFa) "آپدیت جدید (${update.latestVersion})" else "New Update (${update.latestVersion})",
        subtitle = "${update.currentVersion}  ➔  ${update.latestVersion}",
        icon = Icons.Rounded.SystemUpdate,
        colorStart = Color(0xFF38BDF8),
        colorEnd = Color(0xFF0284C7),
        showCloseButton = !update.forceUpdate && !isDownloading
    ) {
        KpcWhatsNewBox(update.changelog)
        if (isDownloading) {
            val mbDone = String.format(Locale.US, "%.1f", dlBytes / (1024.0 * 1024.0))
            val mbTot = if (dlTotalBytes > 0L) " / " + String.format(Locale.US, "%.1f MB", dlTotalBytes / (1024.0 * 1024.0)) else " MB"
            if (dlPercent in 0..100) {
                LinearProgressIndicator(
                    progress = { dlPercent / 100f },
                    color = S3D.cyan,
                    trackColor = S3D.wellBg,
                    modifier = Modifier.fillMaxWidth().height(7.dp).clip(RoundedCornerShape(4.dp))
                )
            } else {
                LinearProgressIndicator(
                    color = S3D.cyan,
                    trackColor = S3D.wellBg,
                    modifier = Modifier.fillMaxWidth().height(7.dp).clip(RoundedCornerShape(4.dp))
                )
            }
            Text(
                text = if (isFa) "در حال دانلود: ${if (dlPercent >= 0) "$dlPercent% • " else ""}$mbDone$mbTot" else "Downloading: ${if (dlPercent >= 0) "$dlPercent% • " else ""}$mbDone$mbTot",
                color = S3D.cyan,
                fontSize = 10.2.sp,
                fontFamily = FontFamily.Monospace
            )
        }
        if (statusMsg.isNotBlank()) {
            Text(
                text = statusMsg,
                color = if (statusMsg.startsWith("✓")) Color(0xFF4ADE80) else Color(0xFFF87171),
                fontSize = 10.5.sp
            )
        }
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            if (!update.forceUpdate && !isDownloading) {
                KpcSculptedSecondaryButton(
                    label = if (isFa) "بعداً" else "Later",
                    accent = S3D.textMuted,
                    modifier = Modifier.weight(0.85f),
                    onClick = onDismiss
                )
            }
            KpcSculptedPrimaryButton(
                label = if (isDownloading) (if (isFa) "در حال دانلود..." else "Downloading...") else if (readyApk != null) (if (isFa) "نصب آپدیت" else "Install") else (if (isFa) "دانلود و نصب" else "Download & Install"),
                icon = Icons.Rounded.Download,
                colorStart = Color(0xFF10B981),
                colorEnd = Color(0xFF059669),
                enabled = !isDownloading,
                isLoading = isDownloading,
                modifier = Modifier.weight(1.35f),
                onClick = {
                    val f = readyApk
                    if (f != null && f.exists()) {
                        statusMsg = CoreUpdaterManager.installApk(context, f).second
                        return@KpcSculptedPrimaryButton
                    }
                    isDownloading = true; dlPercent = 0; dlBytes = 0L; dlTotalBytes = 0L; statusMsg = ""
                    scope.launch {
                        try {
                            val (apk, msg) = withContext(Dispatchers.IO) {
                                CoreUpdaterManager.downloadVpsApk(context, update.downloadUrl, update.sha256) { p, d, t ->
                                    scope.launch(Dispatchers.Main) { dlPercent = p; dlBytes = d; dlTotalBytes = t }
                                }
                            }
                            if (apk != null) {
                                readyApk = apk
                                statusMsg = CoreUpdaterManager.installApk(context, apk).second
                            } else {
                                statusMsg = msg
                            }
                        } catch (ce: kotlinx.coroutines.CancellationException) {
                            throw ce
                        } catch (e: Throwable) {
                            statusMsg = "✗ ${e.message ?: "Download failed"}"
                        } finally {
                            isDownloading = false
                        }
                    }
                }
            )
        }
    }
}
