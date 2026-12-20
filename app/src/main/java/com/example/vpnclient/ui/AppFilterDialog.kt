package com.example.vpnclient.ui
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.graphics.drawable.toBitmap
import com.example.vpnclient.utils.AppFilterManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

data class AppInfoItem(
  val appName: String,
  val packageName: String,
  val iconBitmap: androidx.compose.ui.graphics.ImageBitmap?
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppFilterDialog(
  strings: Map<String, String>,
  onDismiss: () -> Unit
) {
  val context = LocalContext.current
  val isFa = AppTheme.isFa
  var searchQuery by remember { mutableStateOf("") }
  var appList by remember { mutableStateOf<List<AppInfoItem>>(emptyList()) }
  var selectedPackages by remember { mutableStateOf(AppFilterManager.getSelectedPackages(context)) }
  var isIncludeMode by remember { mutableStateOf(AppFilterManager.isModeInclude(context)) }
  var isLoading by remember { mutableStateOf(true) }

  LaunchedEffect(Unit) {
    withContext(Dispatchers.IO) {
      val pm = context.packageManager
      val saved = AppFilterManager.getSelectedPackages(context)
      val packages = pm.getInstalledApplications(PackageManager.GET_META_DATA)
      val filtered = packages
        .filter { ((it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 || it.packageName == "com.android.chrome") && it.packageName != context.packageName }
        .map {
          val imgBmp = try {
            pm.getApplicationIcon(it).toBitmap(96, 96).asImageBitmap()
          } catch (_: Throwable) { null }
          AppInfoItem(
            appName = pm.getApplicationLabel(it).toString(),
            packageName = it.packageName,
            iconBitmap = imgBmp
          )
        }
        .sortedWith(compareByDescending<AppInfoItem> { saved.contains(it.packageName) }.thenBy { it.appName.lowercase() })
      withContext(Dispatchers.Main) {
        appList = filtered
        isLoading = false
      }
    }
  }

  val displayApps = remember(searchQuery, appList) {
    if (searchQuery.isBlank()) appList
    else appList.filter { it.appName.contains(searchQuery, ignoreCase = true) || it.packageName.contains(searchQuery, ignoreCase = true) }
  }

  fun togglePackage(pkg: String, appName: String) {
    val updated = if (selectedPackages.contains(pkg)) selectedPackages - pkg else selectedPackages + pkg
    selectedPackages = updated
    AppFilterManager.saveSelectedPackages(context, updated)
    com.example.vpnclient.core.KpcToast.makeText(
      context,
      if (isFa) "$appName: ${if (updated.contains(pkg)) "فعال" else "غیرفعال"} ✓" else "$appName: ${if (updated.contains(pkg)) "ON" else "OFF"} ✓",
      android.widget.Toast.LENGTH_SHORT
    ).show()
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
          .padding(16.dp)
      ) {
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically
        ) {
          Column {
            Text(
              text = strings["split_tunnel"] ?: "App Split Tunneling",
              color = AppTheme.GrayLight,
              fontWeight = FontWeight.Bold,
              fontSize = 15.sp
            )
            Text(
              text = if (isFa) "${selectedPackages.size} برنامه انتخاب شده (پس از ذخیره، دوباره وصل شوید)" else "${selectedPackages.size} app(s) selected (reconnect VPN to apply)",
              color = AppTheme.GrayMuted,
              fontSize = 10.5.sp
            )
          }
          IconButton(onClick = onDismiss) {
            Icon(Icons.Default.Close, contentDescription = null, tint = AppTheme.GrayMuted)
          }
        }
        Spacer(modifier = Modifier.height(8.dp))
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
          listOf(
            false to (if (isFa) "دور زدن انتخابی‌ها (Bypass)" else "Exclude Selected (Bypass)"),
            true to (if (isFa) "فقط برنامه‌های انتخابی (Proxy)" else "Only Selected (Include)")
          ).forEach { (incMode, lbl) ->
            val sel = isIncludeMode == incMode
            Surface(
              color = if (sel) Color(0xFF024F4D) else AppTheme.SurfaceDark,
              shape = RoundedCornerShape(8.dp),
              border = androidx.compose.foundation.BorderStroke(0.9.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.BorderSubtle),
              modifier = Modifier
                .weight(1f)
                .clickable {
                  isIncludeMode = incMode
                  AppFilterManager.setModeInclude(context, incMode)
                }
            ) {
              Text(
                text = lbl,
                color = if (sel) Color.White else AppTheme.GrayLight,
                fontSize = 10.5.sp,
                fontWeight = FontWeight.Bold,
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(vertical = 8.dp, horizontal = 6.dp)
              )
            }
          }
        }
        Spacer(modifier = Modifier.height(8.dp))
        // 1-Tap Smart Iran Banking & Domestic App Bypass + Clear All
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
          Button(
            onClick = {
              val detected = AppFilterManager.detectInstalledIranBankingAndDomesticApps(context)
              isIncludeMode = false
              AppFilterManager.setModeInclude(context, false)
              val merged = selectedPackages + detected
              selectedPackages = merged
              AppFilterManager.saveSelectedPackages(context, merged)
              com.example.vpnclient.core.KpcToast.makeText(
                context,
                if (isFa) "✓ ${detected.size} اپ بانکی و ایرانی شناسایی و به لیست Bypass اضافه شد" else "✓ Detected & bypassed ${detected.size} Iranian banking/domestic app(s)",
                android.widget.Toast.LENGTH_LONG
              ).show()
            },
            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF064E3B)),
            shape = RoundedCornerShape(8.dp),
            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
            modifier = Modifier.weight(1.5f).height(36.dp)
          ) {
            Text(
              text = if (isFa) "دور زدن هوشمند اپ‌های بانکی و ایرانی" else "Smart Bypass Iran Banking Apps",
              color = Color(0xFF6EE7B7),
              fontSize = 10.5.sp,
              fontWeight = FontWeight.ExtraBold,
              maxLines = 1
            )
          }
          OutlinedButton(
            onClick = {
              selectedPackages = emptySet()
              AppFilterManager.saveSelectedPackages(context, emptySet())
              com.example.vpnclient.core.KpcToast.makeText(
                context,
                if (isFa) "لیست پاک شد" else "Selection cleared",
                android.widget.Toast.LENGTH_SHORT
              ).show()
            },
            shape = RoundedCornerShape(8.dp),
            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
            modifier = Modifier.weight(0.65f).height(36.dp)
          ) {
            Text(if (isFa) "پاک کردن" else "Clear", color = AppTheme.GrayMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold)
          }
        }
        Spacer(modifier = Modifier.height(8.dp))
        OutlinedTextField(
          value = searchQuery,
          onValueChange = { searchQuery = it },
          placeholder = { Text(if (isFa) "جستجوی برنامه‌ها..." else "Search installed apps...", color = AppTheme.GrayMuted, fontSize = 12.sp) },
          leadingIcon = { Icon(Icons.Default.Search, contentDescription = null, tint = AppTheme.GrayMuted) },
          singleLine = true,
          modifier = Modifier.fillMaxWidth(),
          colors = OutlinedTextFieldDefaults.colors(
            focusedTextColor = AppTheme.GrayLight,
            unfocusedTextColor = AppTheme.GrayLight,
            focusedBorderColor = AppTheme.AccentTeal,
            unfocusedBorderColor = AppTheme.BorderSubtle
          )
        )
        Spacer(modifier = Modifier.height(10.dp))
        if (isLoading) {
          Box(modifier = Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
            CircularProgressIndicator(color = AppTheme.AccentTeal)
          }
        } else {
          LazyColumn(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(6.dp)
          ) {
            items(displayApps, key = { it.packageName }) { app ->
              val checked = selectedPackages.contains(app.packageName)
              Row(
                modifier = Modifier
                  .fillMaxWidth()
                  .background(AppTheme.SurfaceDark, RoundedCornerShape(8.dp))
                  .clickable { togglePackage(app.packageName, app.appName) }
                  .padding(10.dp),
                verticalAlignment = Alignment.CenterVertically
              ) {
                app.iconBitmap?.let { bmp ->
                  Image(
                    bitmap = bmp,
                    contentDescription = null,
                    modifier = Modifier.size(36.dp)
                  )
                }
                Spacer(modifier = Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                  Text(app.appName, color = AppTheme.GrayLight, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                  Text(app.packageName, color = AppTheme.GrayMuted, fontSize = 10.sp)
                }
                Checkbox(
                  checked = checked,
                  onCheckedChange = { togglePackage(app.packageName, app.appName) },
                  colors = CheckboxDefaults.colors(
                    checkedColor = Color(0xFF024F4D),
                    checkmarkColor = Color.White,
                    uncheckedColor = AppTheme.BorderSubtle
                  )
                )
              }
            }
          }
        }
        Spacer(modifier = Modifier.height(10.dp))
        Button(
          onClick = {
            AppFilterManager.saveSelectedPackages(context, selectedPackages)
            AppFilterManager.setModeInclude(context, isIncludeMode)
            onDismiss()
          },
          colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
          modifier = Modifier.fillMaxWidth(),
          shape = RoundedCornerShape(8.dp)
        ) {
          Text(strings["save"] ?: (if (isFa) "ذخیره و بستن" else "Save & Close"), color = Color.White, fontWeight = FontWeight.Bold)
        }
      }
    }
  }
}