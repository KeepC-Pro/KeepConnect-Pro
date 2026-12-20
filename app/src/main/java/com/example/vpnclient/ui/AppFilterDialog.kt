package com.example.vpnclient.ui

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.AltRoute
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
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
        KpcSculptedBackdrop {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                KpcSculptedHeaderCard(
                    title = strings["split_tunnel"] ?: (if (isFa) "تفکیک برنامه‌ها (Split Tunnel)" else "App Split Tunneling"),
                    subtitle = if (isFa) "${selectedPackages.size} برنامه انتخاب شده (پس از ذخیره دوباره وصل شوید)" else "${selectedPackages.size} app(s) selected (reconnect VPN to apply)",
                    icon = Icons.AutoMirrored.Rounded.AltRoute,
                    colorStart = Color(0xFF38BDF8),
                    colorEnd = Color(0xFF2563EB),
                    onDismiss = onDismiss
                )

                // Control Deck Card: Mode + Smart Bypass + Search
                Settings3DCard(accent = Color(0xFF38BDF8)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Settings3DKeycap(
                            label = if (isFa) "دور زدن انتخابی‌ها" else "Bypass Selected",
                            subLabel = "EXCLUDE",
                            selected = !isIncludeMode,
                            accentStart = Color(0xFF06B6D4),
                            accentEnd = Color(0xFF0284C7),
                            modifier = Modifier.weight(1f)
                        ) {
                            isIncludeMode = false
                            AppFilterManager.setModeInclude(context, false)
                        }
                        Settings3DKeycap(
                            label = if (isFa) "فقط انتخابی‌ها" else "Only Selected",
                            subLabel = "INCLUDE",
                            selected = isIncludeMode,
                            accentStart = Color(0xFF6366F1),
                            accentEnd = Color(0xFF4F46E5),
                            modifier = Modifier.weight(1f)
                        ) {
                            isIncludeMode = true
                            AppFilterManager.setModeInclude(context, true)
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        KpcSculptedPrimaryButton(
                            label = if (isFa) "دور زدن هوشمند اپ‌های بانکی و ایرانی" else "Smart Bypass Iran Banking Apps",
                            icon = Icons.Rounded.AutoAwesome,
                            colorStart = Color(0xFF10B981),
                            colorEnd = Color(0xFF059669),
                            height = 40.dp,
                            modifier = Modifier.weight(1.65f)
                        ) {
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
                        }
                        KpcSculptedSecondaryButton(
                            label = if (isFa) "پاک کردن" else "Clear",
                            accent = Color(0xFFF87171),
                            height = 40.dp,
                            modifier = Modifier.weight(0.65f)
                        ) {
                            selectedPackages = emptySet()
                            AppFilterManager.saveSelectedPackages(context, emptySet())
                            com.example.vpnclient.core.KpcToast.makeText(
                                context,
                                if (isFa) "لیست پاک شد" else "Selection cleared",
                                android.widget.Toast.LENGTH_SHORT
                            ).show()
                        }
                    }

                    OutlinedTextField(
                        value = searchQuery,
                        onValueChange = { searchQuery = it },
                        placeholder = { Text(if (isFa) "جستجوی برنامه‌ها..." else "Search installed apps...", color = S3D.textMuted, fontSize = 12.sp) },
                        leadingIcon = { Icon(Icons.Default.Search, contentDescription = null, tint = S3D.textMuted) },
                        singleLine = true,
                        shape = RoundedCornerShape(13.dp),
                        modifier = Modifier.fillMaxWidth(),
                        colors = kpcSculptedTextFieldColors(Color(0xFF38BDF8))
                    )
                }

                // App List
                if (isLoading) {
                    Box(modifier = Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator(color = S3D.cyan)
                    }
                } else {
                    LazyColumn(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(7.dp)
                    ) {
                        items(displayApps, key = { it.packageName }) { app ->
                            val checked = selectedPackages.contains(app.packageName)
                            val rowShape = RoundedCornerShape(14.dp)
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(rowShape)
                                    .background(S3D.cardBaseDepth)
                                    .padding(bottom = 2.dp)
                                    .clickable { togglePackage(app.packageName, app.appName) }
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(rowShape)
                                        .background(
                                            if (checked) Brush.horizontalGradient(
                                                listOf(
                                                    S3D.cardFaceTop,
                                                    Color(0xFF38BDF8).copy(alpha = if (AppTheme.isLight) 0.10f else 0.14f)
                                                )
                                            ) else Brush.verticalGradient(listOf(S3D.cardFaceTop, S3D.cardFaceBottom))
                                        )
                                        .border(
                                            width = 0.85.dp,
                                            color = if (checked) Color(0xFF38BDF8).copy(alpha = 0.55f) else S3D.wellBorderBottom,
                                            shape = rowShape
                                        )
                                        .padding(horizontal = 12.dp, vertical = 9.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    app.iconBitmap?.let { bmp ->
                                        Image(
                                            bitmap = bmp,
                                            contentDescription = null,
                                            modifier = Modifier.size(36.dp).clip(RoundedCornerShape(9.dp))
                                        )
                                    }
                                    Spacer(modifier = Modifier.width(12.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            app.appName,
                                            color = S3D.textPrimary,
                                            fontSize = 13.sp,
                                            fontWeight = FontWeight.Bold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            app.packageName,
                                            color = S3D.textMuted,
                                            fontSize = 10.sp,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Settings3DSwitch(
                                        checked = checked,
                                        accentStart = Color(0xFF38BDF8),
                                        accentEnd = Color(0xFF2563EB),
                                        onCheckedChange = { togglePackage(app.packageName, app.appName) }
                                    )
                                }
                            }
                        }
                    }
                }

                KpcSculptedPrimaryButton(
                    label = strings["save"] ?: (if (isFa) "ذخیره و بستن" else "Save & Close"),
                    icon = Icons.Rounded.Check,
                    colorStart = Color(0xFF38BDF8),
                    colorEnd = Color(0xFF2563EB),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    AppFilterManager.saveSelectedPackages(context, selectedPackages)
                    AppFilterManager.setModeInclude(context, isIncludeMode)
                    onDismiss()
                }
            }
        }
    }
}
