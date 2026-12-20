package com.example.vpnclient.ui

import android.Manifest
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.vpnclient.core.GpsMoveMode
import com.example.vpnclient.core.GpsSpoofManager
import com.example.vpnclient.core.KpcToast
import java.util.Locale

@Composable
fun GpsSpoofConfigDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    val isFa = AppTheme.isFa
    var latText by remember { mutableStateOf(String.format(Locale.US, "%.5f", GpsSpoofManager.activeLat)) }
    var lngText by remember { mutableStateOf(String.format(Locale.US, "%.5f", GpsSpoofManager.activeLng)) }
    var altText by remember { mutableStateOf(GpsSpoofManager.activeAlt.toInt().toString()) }
    var accText by remember { mutableStateOf(String.format(Locale.US, "%.1f", GpsSpoofManager.activeAccuracy)) }
    var labelText by remember { mutableStateOf(GpsSpoofManager.activeLabel) }
    var autoSyncVpn by remember { mutableStateOf(GpsSpoofManager.isAutoSyncVpn(context)) }
    var microDrift by remember { mutableStateOf(GpsSpoofManager.isMicroDriftEnabled(context)) }
    var moveMode by remember { mutableStateOf(GpsSpoofManager.getMoveMode(context)) }
    var citySearch by remember { mutableStateOf("") }
    var mockPermReady by remember { mutableStateOf(GpsSpoofManager.isMockLocationAppSelected(context)) }
    var statusBanner by remember { mutableStateOf(GpsSpoofManager.lastErrorMsg) }

    LaunchedEffect(Unit) {
        GpsSpoofManager.loadState(context)
        latText = String.format(Locale.US, "%.5f", GpsSpoofManager.activeLat)
        lngText = String.format(Locale.US, "%.5f", GpsSpoofManager.activeLng)
        altText = GpsSpoofManager.activeAlt.toInt().toString()
        accText = String.format(Locale.US, "%.1f", GpsSpoofManager.activeAccuracy)
        labelText = GpsSpoofManager.activeLabel
    }

    val locPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) {
            KpcToast.makeText(context, "Location permission granted", Toast.LENGTH_SHORT).show()
        }
    }

    @Composable
    fun tfColors() = OutlinedTextFieldDefaults.colors(
        focusedTextColor = AppTheme.GrayLight,
        unfocusedTextColor = AppTheme.GrayLight,
        focusedBorderColor = Color(0xFF2DD4BF),
        unfocusedBorderColor = AppTheme.BorderSubtle
    )

    val filteredCities = remember(citySearch) {
        val q = citySearch.trim().lowercase()
        if (q.isEmpty()) GpsSpoofManager.PRESET_CITIES
        else GpsSpoofManager.PRESET_CITIES.filter {
            it.cityName.lowercase().contains(q) || it.countryCode.lowercase().contains(q)
        }
    }

    fun applyInputFields() {
        val la = latText.trim().replace(",", ".").toDoubleOrNull() ?: GpsSpoofManager.activeLat
        val ln = lngText.trim().replace(",", ".").toDoubleOrNull() ?: GpsSpoofManager.activeLng
        val al = altText.trim().toDoubleOrNull() ?: 45.0
        val ac = accText.trim().toFloatOrNull() ?: 4.2f
        GpsSpoofManager.updateTargetLocation(context, la, ln, al, ac, labelText.trim())
    }

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(modifier = Modifier.fillMaxSize(), color = AppTheme.PureBlack) {
            Column(modifier = Modifier.fillMaxSize().padding(14.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
                // Header
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (isFa) "\u062c\u0639\u0644 \u0645\u0648\u0642\u0639\u06cc\u062a GPS / GNSS Spoofing" else "GPS / GNSS Spoofing Pro",
                            color = Color(0xFF2DD4BF),
                            fontSize = 15.5.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                        Text(
                            text = if (GpsSpoofManager.isSpoofingActive) "ACTIVE • ${GpsSpoofManager.activeLabel} (${String.format(Locale.US, "%.4f, %.4f", GpsSpoofManager.activeLat, GpsSpoofManager.activeLng)})"
                            else (if (isFa) "\u062a\u063a\u06cc\u06cc\u0631 \u0648\u0627\u0642\u0639\u06cc GPS + Network + Fused \u06a9\u0644 \u0633\u06cc\u0633\u062a\u0645" else "System-wide GPS + Network + Fused GNSS Override"),
                            color = if (GpsSpoofManager.isSpoofingActive) Color(0xFF4ADE80) else AppTheme.GrayMuted,
                            fontSize = 9.5.sp,
                            fontFamily = FontFamily.Monospace,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    IconButton(onClick = onDismiss, modifier = Modifier.size(28.dp)) {
                        Icon(Icons.Default.Close, contentDescription = "Close", tint = AppTheme.GrayMuted)
                    }
                }

                Column(
                    modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(9.dp)
                ) {
                    // 1. Mock Location Setup Card (Android Developer Options)
                    Surface(
                        color = AppTheme.ConfigCardBg,
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(0.9.dp, if (mockPermReady) Color(0xFF34D399) else Color(0xFFFBBF24)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = if (isFa) "\u0648\u0636\u0639\u06cc\u062a \u0645\u062c\u0648\u0632 Mock Location \u0627\u0646\u062f\u0631\u0648\u06cc\u062f" else "Android Mock Location App Status",
                                    color = AppTheme.GrayLight, fontSize = 11.5.sp, fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = if (mockPermReady) (if (isFa) "\u0622\u0645\u0627\u062f\u0647 \u2713" else "READY \u2713") else (if (isFa) "\u0646\u06cc\u0627\u0632 \u0628\u0647 \u062a\u0646\u0638\u06cc\u0645" else "SETUP NEEDED"),
                                    color = if (mockPermReady) Color(0xFF4ADE80) else Color(0xFFFBBF24),
                                    fontSize = 10.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace
                                )
                            }
                            Text(
                                text = if (isFa) "\u0628\u0631\u0627\u06cc \u062a\u063a\u06cc\u06cc\u0631 \u0648\u0627\u0642\u0639\u06cc GPS \u0628\u062f\u0648\u0646 \u0631\u0648\u062a: Developer Options \u2190 Select mock location app \u2190 KeepConnect Pro" else "For rootless system-wide GPS spoofing: Developer Options -> Select mock location app -> KeepConnect Pro",
                                color = AppTheme.GrayMuted, fontSize = 9.5.sp, lineHeight = 13.5.sp
                            )
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Button(
                                    onClick = { GpsSpoofManager.openDeveloperOptions(context) },
                                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                    shape = RoundedCornerShape(7.dp),
                                    modifier = Modifier.weight(1.2f).height(36.dp)
                                ) {
                                    Text(if (isFa) "\u0628\u0627\u0632 \u06a9\u0631\u062f\u0646 Developer Options" else "Open Developer Options", color = Color.White, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                }
                                Button(
                                    onClick = {
                                        locPermLauncher.launch(Manifest.permission.ACCESS_FINE_LOCATION)
                                        mockPermReady = GpsSpoofManager.isMockLocationAppSelected(context)
                                    },
                                    colors = ButtonDefaults.buttonColors(containerColor = AppTheme.ActionBtnBg),
                                    shape = RoundedCornerShape(7.dp),
                                    modifier = Modifier.weight(0.8f).height(36.dp)
                                ) {
                                    Text(if (isFa) "\u0628\u0631\u0631\u0633\u06cc \u0645\u062c\u062f\u062f" else "Re-Check", color = Color(0xFF2DD4BF), fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                }
                            }
                        }
                    }

                    // 2. Interactive World Coordinate Tap-Map Radar
                    val previewLat = latText.toDoubleOrNull()?.coerceIn(-89.9, 89.9) ?: GpsSpoofManager.activeLat
                    val previewLng = lngText.toDoubleOrNull()?.coerceIn(-179.9, 179.9) ?: GpsSpoofManager.activeLng
                    Surface(
                        color = if (AppTheme.isLight) Color(0xFFEAF2F1) else Color(0xFF071622),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(0.9.dp, if (GpsSpoofManager.isSpoofingActive) Color(0xFF4ADE80) else AppTheme.ConfigCardBorder),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(132.dp)
                            .pointerInput(Unit) {
                                detectTapGestures { offset ->
                                    val newLng = ((offset.x / size.width.toFloat()) * 360.0) - 180.0
                                    val newLat = 90.0 - ((offset.y / size.height.toFloat()) * 180.0)
                                    latText = String.format(Locale.US, "%.5f", newLat)
                                    lngText = String.format(Locale.US, "%.5f", newLng)
                                    labelText = "Custom (${String.format(Locale.US, "%.2f, %.2f", newLat, newLng)})"
                                    val curAlt = altText.toDoubleOrNull() ?: GpsSpoofManager.activeAlt
                                    val curAcc = accText.toFloatOrNull() ?: GpsSpoofManager.activeAccuracy
                                    GpsSpoofManager.updateTargetLocation(context, newLat, newLng, alt = curAlt, acc = curAcc, label = labelText)
                                }
                            }
                    ) {
                        Box(modifier = Modifier.fillMaxSize()) {
                            Canvas(modifier = Modifier.fillMaxSize()) {
                                val w = size.width; val h = size.height
                                val gridCol = Color(0x282DD4BF)
                                for (i in 1..5) {
                                    val gy = h * i / 6f
                                    drawLine(gridCol, Offset(0f, gy), Offset(w, gy), 0.8.dp.toPx())
                                }
                                for (j in 1..11) {
                                    val gx = w * j / 12f
                                    drawLine(gridCol, Offset(gx, 0f), Offset(gx, h), 0.8.dp.toPx())
                                }
                                drawLine(Color(0x552DD4BF), Offset(0f, h / 2f), Offset(w, h / 2f), 1.dp.toPx())
                                drawLine(Color(0x552DD4BF), Offset(w / 2f, 0f), Offset(w / 2f, h), 1.dp.toPx())

                                val px = (((previewLng + 180.0) / 360.0) * w).toFloat().coerceIn(8f, w - 8f)
                                val py = (((90.0 - previewLat) / 180.0) * h).toFloat().coerceIn(8f, h - 8f)
                                val pinCol = if (GpsSpoofManager.isSpoofingActive) Color(0xFF4ADE80) else Color(0xFF2DD4BF)
                                drawCircle(
                                    brush = Brush.radialGradient(listOf(pinCol.copy(alpha = 0.55f), Color.Transparent), center = Offset(px, py), radius = 22.dp.toPx()),
                                    radius = 22.dp.toPx(), center = Offset(px, py)
                                )
                                drawCircle(color = pinCol, radius = 5.5.dp.toPx(), center = Offset(px, py))
                                drawCircle(color = Color.White, radius = 2.dp.toPx(), center = Offset(px, py))
                            }
                            Text(
                                text = "${String.format(Locale.US, "%.4f", previewLat)}, ${String.format(Locale.US, "%.4f", previewLng)}  •  $labelText",
                                color = Color(0xFF99F6E4),
                                fontSize = 9.5.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier
                                    .align(Alignment.BottomStart)
                                    .padding(7.dp)
                                    .clip(RoundedCornerShape(5.dp))
                                    .background(Color(0xBB010B13))
                                    .padding(horizontal = 7.dp, vertical = 2.5.dp)
                            )
                            Text(
                                text = if (isFa) "\u0644\u0645\u0633 \u0631\u0648\u06cc \u0646\u0642\u0634\u0647 = \u0627\u0646\u062a\u062e\u0627\u0628 \u0645\u062e\u062a\u0635\u0627\u062a" else "Tap map to pick Lat/Lng",
                                color = AppTheme.GrayMuted,
                                fontSize = 8.5.sp,
                                modifier = Modifier.align(Alignment.TopEnd).padding(6.dp)
                            )
                        }
                    }

                    // 3. Coordinates & Realism Controls
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedTextField(value = latText, onValueChange = { latText = it }, label = { Text("Latitude", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                        OutlinedTextField(value = lngText, onValueChange = { lngText = it }, label = { Text("Longitude", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(1f), colors = tfColors())
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(value = altText, onValueChange = { altText = it.filter { c -> c.isDigit() || c == '-' } }, label = { Text("Alt (m)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(0.8f), colors = tfColors())
                        OutlinedTextField(value = accText, onValueChange = { accText = it.filter { c -> c.isDigit() || c == '.' } }, label = { Text("Acc (m)", fontSize = 9.5.sp) }, singleLine = true, modifier = Modifier.weight(0.8f), colors = tfColors())
                        Button(
                            onClick = {
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                val clip = cm.primaryClip?.getItemAt(0)?.text?.toString().orEmpty()
                                val nums = Regex("-?\\d{1,3}\\.\\d+").findAll(clip).mapNotNull { it.value.toDoubleOrNull() }.toList()
                                if (nums.size >= 2) {
                                    latText = String.format(Locale.US, "%.5f", nums[0])
                                    lngText = String.format(Locale.US, "%.5f", nums[1])
                                    labelText = "Pasted (${String.format(Locale.US, "%.2f, %.2f", nums[0], nums[1])})"
                                    applyInputFields()
                                    KpcToast.makeText(context, "Coordinates pasted", Toast.LENGTH_SHORT).show()
                                } else {
                                    KpcToast.makeText(context, "Copy 'lat, lng' from Google Maps first", Toast.LENGTH_SHORT).show()
                                }
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = AppTheme.ActionBtnBg),
                            shape = RoundedCornerShape(7.dp),
                            modifier = Modifier.weight(1f).height(48.dp)
                        ) {
                            Text(if (isFa) "\u067e\u06cc\u0633\u062a \u0645\u062e\u062a\u0635\u0627\u062a" else "Paste Lat,Lng", color = Color(0xFF2DD4BF), fontSize = 10.sp, fontWeight = FontWeight.Bold)
                        }
                    }

                    Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(10.dp), border = BorderStroke(0.8.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(if (isFa) "\u0647\u0645\u06af\u0627\u0645\u200c\u0633\u0627\u0632\u06cc \u062e\u0648\u062f\u06a9\u0627\u0631 \u0628\u0627 \u0645\u0648\u0642\u0639\u06cc\u062a VPN" else "Auto-Sync GPS with VPN Server", color = AppTheme.GrayLight, fontSize = 11.5.sp, fontWeight = FontWeight.Bold)
                                    Text(if (isFa) "\u0647\u0645\u200c\u062e\u0648\u0627\u0646\u06cc \u062e\u0648\u062f\u06a9\u0627\u0631 GPS \u0628\u0627 \u0634\u0647\u0631 \u0648 \u06a9\u0634\u0648\u0631 \u062e\u0631\u0648\u062c\u06cc VPN" else "Automatically match GPS coordinates to VPN exit city", color = AppTheme.GrayMuted, fontSize = 9.5.sp)
                                }
                                Switch(checked = autoSyncVpn, onCheckedChange = { autoSyncVpn = it; GpsSpoofManager.setAutoSyncVpn(context, it) }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF024F4D)))
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(if (isFa) "\u0644\u0631\u0632\u0634 \u0637\u0628\u06cc\u0639\u06cc \u0633\u06cc\u06af\u0646\u0627\u0644 (Anti-Detection Drift)" else "Natural GNSS Micro-Drift", color = AppTheme.GrayLight, fontSize = 11.5.sp, fontWeight = FontWeight.Bold)
                                    Text(if (isFa) "\u062a\u063a\u06cc\u06cc\u0631 \u062c\u0632\u0626\u06cc \u06f1 \u062a\u0627 \u06f3 \u0645\u062a\u0631 \u0628\u0631\u0627\u06cc \u0637\u0628\u06cc\u0639\u06cc \u0628\u0648\u062f\u0646 \u0633\u06cc\u06af\u0646\u0627\u0644" else "Adds realistic +/-2m GNSS jitter & altitude variance", color = AppTheme.GrayMuted, fontSize = 9.5.sp)
                                }
                                Switch(checked = microDrift, onCheckedChange = { microDrift = it; GpsSpoofManager.setMicroDriftEnabled(context, it) }, colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = Color(0xFF024F4D)))
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(
                                    GpsMoveMode.STATIC to (if (isFa) "\u062b\u0627\u0628\u062a" else "Static"),
                                    GpsMoveMode.WALK to (if (isFa) "\u067e\u06cc\u0627\u062f\u0647\u200c\u0631\u0648\u06cc (5km/h)" else "Walk (5km/h)"),
                                    GpsMoveMode.DRIVE to (if (isFa) "\u0631\u0627\u0646\u0646\u062f\u06af\u06cc (40km/h)" else "Drive (40km/h)")
                                ).forEach { (m, lbl) ->
                                    val sel = moveMode == m
                                    Surface(
                                        color = if (sel) Color(0xFF024F4D) else AppTheme.ActionBtnBg,
                                        shape = RoundedCornerShape(6.dp),
                                        border = BorderStroke(0.8.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.ActionBtnBorder),
                                        modifier = Modifier.weight(1f).clickable { moveMode = m; GpsSpoofManager.setMoveMode(context, m) }
                                    ) {
                                        Text(lbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 6.dp))
                                    }
                                }
                            }
                        }
                    }

                    // 4. Quick City Presets (26+ Global Cities)
                    OutlinedTextField(
                        value = citySearch,
                        onValueChange = { citySearch = it },
                        label = { Text(if (isFa) "\u062c\u0633\u062a\u062c\u0648\u06cc \u0634\u0647\u0631 \u0627\u0632 \u06f2\u06f6 \u06a9\u0634\u0648\u0631..." else "Search 26+ global cities...", fontSize = 10.sp) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        colors = tfColors()
                    )
                    filteredCities.chunked(2).forEach { pair ->
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            pair.forEach { city ->
                                val isCur = labelText.contains(city.cityName, ignoreCase = true)
                                Surface(
                                    color = if (isCur) Color(0xFF024F4D) else AppTheme.ConfigCardBg,
                                    shape = RoundedCornerShape(7.dp),
                                    border = BorderStroke(0.8.dp, if (isCur) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder),
                                    modifier = Modifier.weight(1f).clickable {
                                        latText = String.format(Locale.US, "%.5f", city.lat)
                                        lngText = String.format(Locale.US, "%.5f", city.lng)
                                        altText = city.altitude.toInt().toString()
                                        labelText = "${city.cityName} (${city.countryCode})"
                                        GpsSpoofManager.updateTargetLocation(context, city.lat, city.lng, city.altitude, label = labelText)
                                    }
                                ) {
                                    Text(
                                        text = city.displayLabel,
                                        color = if (isCur) Color.White else AppTheme.GrayLight,
                                        fontSize = 10.5.sp,
                                        fontWeight = FontWeight.Bold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 7.dp)
                                    )
                                }
                            }
                            if (pair.size == 1) Spacer(modifier = Modifier.weight(1f))
                        }
                    }

                    if (statusBanner.isNotBlank()) {
                        Surface(
                            color = if (statusBanner.startsWith("\u2713")) Color(0x1F10B981) else Color(0x1FF59E0B),
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(0.8.dp, if (statusBanner.startsWith("\u2713")) Color(0xFF34D399) else Color(0xFFFBBF24)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = statusBanner,
                                color = if (statusBanner.startsWith("\u2713")) Color(0xFF4ADE80) else Color(0xFFFDE68A),
                                fontSize = 10.5.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(10.dp)
                            )
                        }
                    }
                }

                // Bottom Master Start / Stop Button
                val activeNow = GpsSpoofManager.isSpoofingActive
                Button(
                    onClick = {
                        if (activeNow) {
                            GpsSpoofManager.stop(context)
                            statusBanner = if (isFa) "\u2713 \u062c\u0639\u0644 \u0645\u0648\u0642\u0639\u06cc\u062a GPS \u0645\u062a\u0648\u0642\u0641 \u0634\u062f" else "\u2713 GPS Spoofing stopped"
                        } else {
                            applyInputFields()
                            val (ok, msg) = GpsSpoofManager.start(context)
                            mockPermReady = ok || GpsSpoofManager.isMockLocationAppSelected(context)
                            statusBanner = msg
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = if (activeNow) Color(0xFFB91C1C) else Color(0xFF024F4D)),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth().height(44.dp)
                ) {
                    Text(
                        text = if (activeNow) (if (isFa) "\u25a0 \u062a\u0648\u0642\u0641 GPS Spoofing (\u0628\u0627\u0632\u06af\u0634\u062a \u0628\u0647 GPS \u0648\u0627\u0642\u0639\u06cc)" else "\u25a0 Stop GPS Spoofing")
                        else (if (isFa) "\u25b6 \u0634\u0631\u0648\u0639 GPS / GNSS Spoofing" else "\u25b6 Start GPS / GNSS Spoofing"),
                        color = Color.White,
                        fontWeight = FontWeight.ExtraBold,
                        fontSize = 12.sp
                    )
                }
            }
        }
    }
}