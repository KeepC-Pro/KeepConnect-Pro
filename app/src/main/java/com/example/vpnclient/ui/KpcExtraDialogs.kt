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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.core.CoreUpdaterManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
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
    val badgeBg = if (AppTheme.isLight) Color(0xFFE6F4F1) else Color(0xFF072124)
    val badgeBorder = if (AppTheme.isLight) Color(0xFF025352).copy(alpha = 0.45f) else Color(0xFF2DD4BF).copy(alpha = 0.55f)
    val dotColor = if (AppTheme.isLight) Color(0xFF059669) else Color(0xFF4ADE80)
    Surface(
      color = badgeBg,
      shape = RoundedCornerShape(8.dp),
      border = androidx.compose.foundation.BorderStroke(0.85.dp, badgeBorder),
      modifier = Modifier.widthIn(min = 86.dp, max = 136.dp)
    ) {
      Row(
        modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.5.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center
      ) {
        Box(
          modifier = Modifier
            .size(5.dp)
            .clip(androidx.compose.foundation.shape.CircleShape)
            .background(dotColor)
        )
        Spacer(modifier = Modifier.width(5.dp))
        Text(
          text = versionText,
          color = AppTheme.AccentTeal,
          fontSize = 10.5.sp,
          fontWeight = FontWeight.ExtraBold,
          fontFamily = FontFamily.Monospace,
          maxLines = 1,
          overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis
        )
      }
    }
  }

  Dialog(
    onDismissRequest = onDismiss,
    properties = DialogProperties(usePlatformDefaultWidth = false)
  ) {
    Surface(
      modifier = Modifier
        .fillMaxWidth()
        .padding(14.dp),
      shape = RoundedCornerShape(14.dp),
      color = AppTheme.SurfaceCard,
      border = androidx.compose.foundation.BorderStroke(1.1.dp, AppTheme.BorderSubtle)
    ) {
      Column(
        modifier = Modifier
          .fillMaxWidth()
          .padding(16.dp)
          .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally
      ) {
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically
        ) {
          Text(
            text = if (isFa) "بررسی بروزرسانی (Check for Update)" else "Check for Update",
            color = AppTheme.GrayLight,
            fontWeight = FontWeight.Bold,
            fontSize = 15.sp
          )
          IconButton(onClick = onDismiss, modifier = Modifier.size(26.dp)) {
            Icon(Icons.Default.Close, contentDescription = "Close", tint = AppTheme.GrayMuted)
          }
        }
        HorizontalDivider(color = AppTheme.BorderSubtle, modifier = Modifier.padding(vertical = 10.dp))
        // === SECTION 1: KeepConnect App Self-Update ===
        Text(
          text = if (isFa) "بروزرسانی خود برنامه (KeepConnect App)" else "KeepConnect App Update",
          color = AppTheme.AccentTeal,
          fontWeight = FontWeight.ExtraBold,
          fontSize = 12.5.sp,
          modifier = Modifier.fillMaxWidth()
        )
        Spacer(modifier = Modifier.height(6.dp))
        Surface(
          color = AppTheme.SurfaceDark,
          shape = RoundedCornerShape(10.dp),
          border = androidx.compose.foundation.BorderStroke(0.9.dp, AppTheme.BorderSubtle),
          modifier = Modifier.fillMaxWidth()
        ) {
          Column(
            modifier = Modifier.fillMaxWidth().padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
          ) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically
            ) {
              Column(modifier = Modifier.weight(1f)) {
                Text(
                  text = "KeepConnect Pro",
                  color = AppTheme.GrayLight,
                  fontSize = 13.sp,
                  fontWeight = FontWeight.ExtraBold
                )
                Text(
                  text = "CPU: ${CoreUpdaterManager.detectDeviceAbi()}",
                  color = AppTheme.GrayMuted,
                  fontSize = 9.5.sp,
                  fontFamily = FontFamily.Monospace
                )
              }
              KpcVersionBadge(if (appVer == "v1.0") "v1.0.0" else formatVersionBadge(appVer))
            }
            appUpdateResult?.let { res ->
              Text(
                text = res.message,
                color = when {
                  res.hasUpdate -> if (AppTheme.isLight) Color(0xFF025352) else Color(0xFF38BDF8)
                  res.message.startsWith("✓") -> if (AppTheme.isLight) Color(0xFF047857) else Color(0xFF4ADE80)
                  else -> if (AppTheme.isLight) Color(0xFFB91C1C) else Color(0xFFF87171)
                },
                fontSize = 10.5.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold
              )
              if (res.hasUpdate) {
                KpcWhatsNewBox(res.changelog)
              }
            }
            if (isDownloadingApk) {
              val mbDone = String.format(Locale.US, "%.1f", dlBytes / (1024.0 * 1024.0))
              val mbTot = if (dlTotalBytes > 0L) " / " + String.format(Locale.US, "%.1f MB", dlTotalBytes / (1024.0 * 1024.0)) else " MB"
              if (dlPercent in 0..100) {
                LinearProgressIndicator(progress = { dlPercent / 100f }, color = AppTheme.AccentTeal, modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(4.dp)))
              } else {
                LinearProgressIndicator(color = AppTheme.AccentTeal, modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(4.dp)))
              }
              Text(
                text = if (isFa) "در حال دانلود: ${if (dlPercent >= 0) "$dlPercent% • " else ""}$mbDone$mbTot" else "Downloading: ${if (dlPercent >= 0) "$dlPercent% • " else ""}$mbDone$mbTot",
                color = AppTheme.AccentTeal, fontSize = 10.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold
              )
            }
            if (apkMsg.isNotBlank()) {
              Text(text = apkMsg, color = if (apkMsg.startsWith("✓")) Color(0xFF4ADE80) else Color(0xFFFCA5A5), fontSize = 10.sp, fontFamily = FontFamily.Monospace)
            }
            val readyF = readyApkFile
            val hasNew = appUpdateResult?.hasUpdate == true && !appUpdateResult?.downloadUrl.isNullOrBlank()
            Button(
              enabled = !isCheckingApp && !isDownloadingApk,
              onClick = {
                if (readyF != null && readyF.exists()) {
                  apkMsg = CoreUpdaterManager.installApk(context, readyF).second
                  return@Button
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
                      } else { apkMsg = msg }
                    }
                  } catch (ce: kotlinx.coroutines.CancellationException) {
                    throw ce
                  } catch (e: Throwable) {
                    apkMsg = "✗ ${e.message ?: "Update failed"}"
                  }
                }
              },
              colors = ButtonDefaults.buttonColors(containerColor = if (hasNew || readyF != null) Color(0xFF059669) else Color(0xFF024F4D)),
              shape = RoundedCornerShape(8.dp),
              modifier = Modifier.fillMaxWidth()
            ) {
              if (isCheckingApp || isDownloadingApk) {
                CircularProgressIndicator(modifier = Modifier.size(14.dp), color = Color.White, strokeWidth = 2.dp)
                Spacer(modifier = Modifier.width(6.dp))
                Text(if (isDownloadingApk) (if (isFa) "در حال دانلود آپدیت..." else "Downloading...") else (if (isFa) "در حال بررسی..." else "Checking..."), color = Color.White, fontSize = 11.5.sp, fontWeight = FontWeight.Bold)
              } else {
                Text(
                  text = when {
                    readyF != null && readyF.exists() -> if (isFa) "📦 نصب آپدیت" else "📦 Install Update"
                    hasNew -> if (isFa) "⬇ دانلود و نصب آپدیت (${appUpdateResult?.latestVersion})" else "⬇ Download & Install (${appUpdateResult?.latestVersion})"
                    else -> if (isFa) "بررسی و آپدیت خودکار برنامه" else "Check & Auto-Update App"
                  },
                  color = Color.White, fontSize = 11.5.sp, fontWeight = FontWeight.ExtraBold
                )
              }
            }
          }
        }
        HorizontalDivider(color = AppTheme.BorderSubtle, modifier = Modifier.padding(vertical = 12.dp))
        // === SECTION 2: Core Engines ===
        Text(
          text = if (isFa) "هسته‌های KeepConnect" else "KeepConnect Core Engines",
          color = AppTheme.AccentTeal,
          fontWeight = FontWeight.ExtraBold,
          fontSize = 12.5.sp,
          modifier = Modifier.fillMaxWidth()
        )
        Spacer(modifier = Modifier.height(8.dp))
        @Composable
        fun CoreEngineRow(
          title: String,
          version: String,
          selected: Boolean,
          onToggle: (Boolean) -> Unit
        ) {
          Surface(
            color = AppTheme.SurfaceDark,
            shape = RoundedCornerShape(10.dp),
            border = androidx.compose.foundation.BorderStroke(
              0.9.dp,
              if (selected) Color(0xFF0F766E) else AppTheme.BorderSubtle
            ),
            modifier = Modifier
              .fillMaxWidth()
              .clickable(enabled = !isUpdating) { onToggle(!selected) }
          ) {
            Row(
              modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 9.dp),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.SpaceBetween
            ) {
              Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.weight(1f)
              ) {
                Checkbox(
                  checked = selected,
                  onCheckedChange = { if (!isUpdating) onToggle(it) },
                  colors = CheckboxDefaults.colors(
                    checkedColor = Color(0xFF024F4D),
                    checkmarkColor = Color.White,
                    uncheckedColor = AppTheme.GrayMuted
                  ),
                  modifier = Modifier.size(22.dp)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                  text = title,
                  color = AppTheme.GrayLight,
                  fontSize = 12.5.sp,
                  fontWeight = FontWeight.Bold
                )
              }
              KpcVersionBadge(formatVersionBadge(version))
            }
          }
        }
        Column(
          modifier = Modifier.fillMaxWidth(),
          verticalArrangement = Arrangement.spacedBy(7.dp)
        ) {
          CoreEngineRow(
            title = "Xray Core",
            version = xrayVer,
            selected = selectXray,
            onToggle = { selectXray = it }
          )
          CoreEngineRow(
            title = "V2Fly Core",
            version = v2flyVer,
            selected = selectV2Fly,
            onToggle = { selectV2Fly = it }
          )
          CoreEngineRow(
            title = "MasterDnsVPN",
            version = masterDnsVer,
            selected = selectMasterDns,
            onToggle = { selectMasterDns = it }
          )
          CoreEngineRow(
            title = "StormDNS",
            version = stormDnsVer,
            selected = selectStormDns,
            onToggle = { selectStormDns = it }
          )
          CoreEngineRow(
            title = "Sing-box",
            version = singboxVer,
            selected = selectSingbox,
            onToggle = { selectSingbox = it }
          )
          CoreEngineRow(
            title = "Aether",
            version = aetherVer,
            selected = selectAether,
            onToggle = { selectAether = it }
          )
        }
        Spacer(modifier = Modifier.height(12.dp))
        if (statusLines.isNotEmpty()) {
          Surface(
            color = AppTheme.SurfaceDark,
            shape = RoundedCornerShape(8.dp),
            border = androidx.compose.foundation.BorderStroke(0.8.dp, AppTheme.BorderSubtle),
            modifier = Modifier.fillMaxWidth()
          ) {
            Column(
              modifier = Modifier.padding(10.dp),
              verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
              statusLines.forEach { line ->
                Text(
                  text = line,
                  color = when {
                    line.startsWith("✓") -> if (AppTheme.isLight) Color(0xFF047857) else Color(0xFF4ADE80)
                    line.startsWith("✗") -> if (AppTheme.isLight) Color(0xFFB91C1C) else Color(0xFFF87171)
                    else -> AppTheme.AccentTeal
                  },
                  fontSize = 10.5.sp,
                  fontFamily = FontFamily.Monospace
                )
              }
            }
          }
          Spacer(modifier = Modifier.height(10.dp))
        }
        Button(
          onClick = {
            if (!isUpdating) {
              if (!selectXray && !selectV2Fly && !selectMasterDns && !selectStormDns && !selectSingbox && !selectAether) {
                statusLines = listOf(if (isFa) "✗ لطفاً حداقل یک هسته را انتخاب کنید" else "✗ Select at least one core engine")
              } else {
                showYesNoDialog = true
              }
            }
          },
          colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
          shape = RoundedCornerShape(8.dp),
          modifier = Modifier.fillMaxWidth()
        ) {
          if (isUpdating) {
            CircularProgressIndicator(
              modifier = Modifier.size(15.dp),
              color = Color.White,
              strokeWidth = 2.dp
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(if (isFa) "در حال اتصال و آپدیت..." else "Updating...", color = Color.White, fontWeight = FontWeight.Bold)
          } else {
            Text(if (isFa) "بررسی بروزرسانی هسته‌ها" else "Check Core Updates", color = Color.White, fontWeight = FontWeight.Bold)
          }
        }
      }
    }
  }
  if (showYesNoDialog) {
    AlertDialog(
      onDismissRequest = { showYesNoDialog = false },
      containerColor = AppTheme.SurfaceCard,
      title = {
        Text(
          text = if (isFa) "بروزرسانی خودکار هسته‌ها" else "Update Core Engines?",
          color = AppTheme.GrayLight,
          fontWeight = FontWeight.Bold,
          fontSize = 14.5.sp
        )
      },
      text = {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
          Text(
            text = if (isFa) "آیا مایلید هسته‌های انتخاب‌شده به صورت خودکار بررسی و آپدیت شوند؟" else "Check and update selected core engines automatically?",
            color = AppTheme.GrayMuted,
            fontSize = 12.sp
          )
          Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.clickable { selectXray = !selectXray }) {
            Checkbox(checked = selectXray, onCheckedChange = { selectXray = it }, colors = CheckboxDefaults.colors(checkedColor = Color(0xFF024F4D), checkmarkColor = Color.White))
            Text("Xray Core (${formatVersionBadge(xrayVer)})", color = AppTheme.GrayLight, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
          }
          Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.clickable { selectV2Fly = !selectV2Fly }) {
            Checkbox(checked = selectV2Fly, onCheckedChange = { selectV2Fly = it }, colors = CheckboxDefaults.colors(checkedColor = Color(0xFF024F4D), checkmarkColor = Color.White))
            Text("V2Fly Core (${formatVersionBadge(v2flyVer)})", color = AppTheme.GrayLight, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
          }
          Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.clickable { selectMasterDns = !selectMasterDns }) {
            Checkbox(checked = selectMasterDns, onCheckedChange = { selectMasterDns = it }, colors = CheckboxDefaults.colors(checkedColor = Color(0xFF024F4D), checkmarkColor = Color.White))
            Text("MasterDnsVPN (${formatVersionBadge(masterDnsVer)})", color = AppTheme.GrayLight, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
          }
          Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.clickable { selectStormDns = !selectStormDns }) {
            Checkbox(checked = selectStormDns, onCheckedChange = { selectStormDns = it }, colors = CheckboxDefaults.colors(checkedColor = Color(0xFF024F4D), checkmarkColor = Color.White))
            Text("StormDNS (${formatVersionBadge(stormDnsVer)})", color = AppTheme.GrayLight, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
          }
          Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.clickable { selectSingbox = !selectSingbox }) {
            Checkbox(checked = selectSingbox, onCheckedChange = { selectSingbox = it }, colors = CheckboxDefaults.colors(checkedColor = Color(0xFF024F4D), checkmarkColor = Color.White))
            Text("Sing-box (${formatVersionBadge(singboxVer)})", color = AppTheme.GrayLight, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
          }
          Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.clickable { selectAether = !selectAether }) {
            Checkbox(checked = selectAether, onCheckedChange = { selectAether = it }, colors = CheckboxDefaults.colors(checkedColor = Color(0xFF024F4D), checkmarkColor = Color.White))
            Text("Aether (${formatVersionBadge(aetherVer)})", color = AppTheme.GrayLight, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
          }
        }
      },
      confirmButton = {
        TextButton(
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
            if (targets.isEmpty()) return@TextButton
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
        ) {
          Text(if (isFa) "بله (Yes)" else "Yes", color = AppTheme.AccentTeal, fontWeight = FontWeight.ExtraBold)
        }
      },
      dismissButton = {
        TextButton(onClick = { showYesNoDialog = false }) {
          Text(if (isFa) "خیر (No)" else "No", color = AppTheme.GrayMuted, fontWeight = FontWeight.Bold)
        }
      }
    )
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
        Surface(
            modifier = Modifier.fillMaxSize(),
            shape = RoundedCornerShape(0.dp),
            color = AppTheme.SurfaceCard,
            border = androidx.compose.foundation.BorderStroke(1.dp, AppTheme.BorderSubtle)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(18.dp),
                verticalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (isFa) "پشتیبان‌گیری و بازیابی" else "Backup and Restore",
                        color = AppTheme.GrayLight,
                        fontWeight = FontWeight.Bold,
                        fontSize = 16.sp
                    )
                    IconButton(onClick = onDismiss, modifier = Modifier.size(28.dp)) {
                        Icon(Icons.Default.Close, contentDescription = "Close", tint = AppTheme.GrayMuted)
                    }
                }

                HorizontalDivider(color = AppTheme.BorderSubtle, modifier = Modifier.padding(vertical = 12.dp))

                Text(
                    text = if (isFa) "فایل پشتیبان شامل تمام کانفیگ‌ها (${servers.size} مورد)، گروه‌های اشتراک (سابسکریپشن) و تنظیمات مسیریابی است." else "Full backup includes all servers (${servers.size}), subscription groups, and routing settings.",
                    color = AppTheme.GrayMuted,
                    fontSize = 12.sp
                )

                Spacer(modifier = Modifier.height(14.dp))

                Button(
                    onClick = {
                        val fileName = "KeepConnect_Backup_" + SimpleDateFormat("yyyyMMdd_HHmm", Locale.US).format(Date()) + ".json"
                        saveFileLauncher.launch(fileName)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Share, contentDescription = null, tint = Color.White, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(if (isFa) "ذخیره فایل پشتیبان (.json)" else "Export Backup to File (.json)", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                }

                Spacer(modifier = Modifier.height(8.dp))

                Button(
                    onClick = { openFileLauncher.launch(arrayOf("application/json", "text/plain", "*/*")) },
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.FolderOpen, contentDescription = null, tint = Color.White, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(if (isFa) "بازیابی پشتیبان از فایل" else "Restore Backup from File", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                }

                HorizontalDivider(color = AppTheme.BorderSubtle, modifier = Modifier.padding(vertical = 12.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            LocalSettings.saveServers(context, servers)
                            val data = buildBackupJson()
                            val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            clipboard.setPrimaryClip(ClipData.newPlainText("KeepConnect Backup", data))
                            statusMessage = if (isFa) "✓ متن پشتیبان در کلیپ‌بورد کپی شد." else "✓ Backup JSON copied to clipboard."
                        },
                        shape = RoundedCornerShape(8.dp),
                        border = androidx.compose.foundation.BorderStroke(1.dp, AppTheme.BorderSubtle),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(if (isFa) "کپی پشتیبان" else "Copy Backup", color = AppTheme.GrayLight, fontSize = 11.5.sp)
                    }

                    OutlinedButton(
                        onClick = {
                            val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            val clip = clipboard.primaryClip
                            val clipText = if (clip != null && clip.itemCount > 0) clip.getItemAt(0).coerceToText(context)?.toString().orEmpty() else ""
                            if (clipText.isNotBlank() && applyRestoreJson(clipText)) {
                                statusMessage = if (isFa) "✓ بازیابی از کلیپ‌بورد انجام شد (${servers.size} کانفیگ)." else "✓ Restored from clipboard (${servers.size} servers)."
                            } else {
                                statusMessage = if (isFa) "✗ محتوای کلیپ‌بورد یک پشتیبان معتبر نیست." else "✗ Clipboard does not contain a valid KeepConnect backup."
                            }
                        },
                        shape = RoundedCornerShape(8.dp),
                        border = androidx.compose.foundation.BorderStroke(1.dp, AppTheme.BorderSubtle),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(if (isFa) "بازیابی از کلیپ‌بورد" else "Restore Clipboard", color = Color(0xFF2DD4BF), fontSize = 11.5.sp)
                    }
                }

                if (statusMessage.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(
                        text = statusMessage,
                        color = if (statusMessage.startsWith("✓")) Color(0xFF00E676) else Color(0xFFFF5252),
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.Medium
                    )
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
    Surface(
        color = AppTheme.SurfaceDark,
        shape = RoundedCornerShape(9.dp),
        border = androidx.compose.foundation.BorderStroke(0.8.dp, AppTheme.AccentTeal.copy(alpha = 0.45f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(
                text = if (isFa) "\u062a\u063a\u06cc\u06cc\u0631\u0627\u062a \u0627\u06cc\u0646 \u0646\u0633\u062e\u0647:" else "What's New:",
                color = AppTheme.AccentTeal,
                fontSize = 10.5.sp,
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
                        color = AppTheme.GrayLight,
                        fontSize = 10.8.sp,
                        lineHeight = 14.5.sp
                    )
                }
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

    AlertDialog(
        onDismissRequest = { if (!isDownloading && !update.forceUpdate) onDismiss() },
        containerColor = AppTheme.SurfaceCard,
        title = {
            Text(
                text = if (isFa) "آپدیت جدید (${update.latestVersion})" else "New Update (${update.latestVersion})",
                color = AppTheme.AccentTeal, fontWeight = FontWeight.ExtraBold, fontSize = 15.sp
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "${update.currentVersion}  ➔  ${update.latestVersion}",
                    color = AppTheme.GrayLight, fontSize = 11.5.sp,
                    fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold
                )
                KpcWhatsNewBox(update.changelog)
                if (isDownloading) {
                    val mbDone = String.format(Locale.US, "%.1f", dlBytes / (1024.0 * 1024.0))
                    val mbTot = if (dlTotalBytes > 0L) " / " + String.format(Locale.US, "%.1f MB", dlTotalBytes / (1024.0 * 1024.0)) else " MB"
                    if (dlPercent in 0..100) {
                        LinearProgressIndicator(progress = { dlPercent / 100f }, color = AppTheme.AccentTeal, modifier = Modifier.fillMaxWidth())
                    } else {
                        LinearProgressIndicator(color = AppTheme.AccentTeal, modifier = Modifier.fillMaxWidth())
                    }
                    Text(
                        text = if (isFa) "در حال دانلود: ${if (dlPercent >= 0) "$dlPercent% • " else ""}$mbDone$mbTot" else "Downloading: ${if (dlPercent >= 0) "$dlPercent% • " else ""}$mbDone$mbTot",
                        color = AppTheme.AccentTeal, fontSize = 10.sp, fontFamily = FontFamily.Monospace
                    )
                }
                if (statusMsg.isNotBlank()) {
                    Text(text = statusMsg, color = if (statusMsg.startsWith("✓")) Color(0xFF4ADE80) else Color(0xFFFCA5A5), fontSize = 10.5.sp)
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !isDownloading,
                onClick = {
                    val f = readyApk
                    if (f != null && f.exists()) {
                        statusMsg = CoreUpdaterManager.installApk(context, f).second
                        return@Button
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
                            } else { statusMsg = msg }
                        } catch (ce: kotlinx.coroutines.CancellationException) {
                            throw ce
                        } catch (e: Throwable) {
                            statusMsg = "✗ ${e.message ?: "Download failed"}"
                        } finally {
                            isDownloading = false
                        }
                    }
                },
                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                shape = RoundedCornerShape(8.dp)
            ) {
                Text(
                    text = if (isDownloading) (if (isFa) "در حال دانلود..." else "Downloading...") else if (readyApk != null) (if (isFa) "نصب آپدیت" else "Install") else (if (isFa) "دانلود و نصب" else "Download & Install"),
                    color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 12.sp
                )
            }
        },
        dismissButton = {
            if (!update.forceUpdate && !isDownloading) {
                TextButton(onClick = onDismiss) { Text(if (isFa) "بعداً" else "Later", color = AppTheme.GrayMuted) }
            }
        }
    )
}
