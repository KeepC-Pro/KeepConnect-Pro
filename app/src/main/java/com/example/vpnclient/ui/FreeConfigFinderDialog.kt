package com.example.vpnclient.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.vpnclient.core.*
import com.example.vpnclient.utils.GeoIpHelper
import com.example.vpnclient.utils.QrCodeHelper
import kotlinx.coroutines.launch
import java.util.Locale

@Composable
fun FreeConfigFinderDialog(
    onImportNode: (ServerNode, Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val isFa = AppTheme.isFa
    val isLight = AppTheme.isLight
    val scope = rememberCoroutineScope()

    // 0 = Search & Results, 1 = Core Options, 2 = Sources & Presets
    var activeSection by remember { mutableIntStateOf(0) }

    var searchQuery by remember { mutableStateOf("") }
    var selectedProtocols by remember { mutableStateOf(setOf<String>()) }
    var selectedCountry by remember { mutableStateOf("ALL") }

    // Smart Engine Options
    var onlyVerifiedConnected by remember { mutableStateOf(true) }
    var autoCleanIpPatch by remember { mutableStateOf(true) }
    var autoDnsPatch by remember { mutableStateOf(true) }
    var verifyRealSpeed by remember { mutableStateOf(true) }
    var autoPilotEnabled by remember { mutableStateOf(FreeConfigFinderEngine.isAutoPilotEnabled(context)) }
    var maxTestDepth by remember { mutableIntStateOf(80) }

    // Crawler Source Toggles
    var enableGithubLive by remember { mutableStateOf(true) }
    var enableGistsLive by remember { mutableStateOf(true) }
    var enableTelegramLive by remember { mutableStateOf(true) }
    var enableVpnGateLive by remember { mutableStateOf(true) }
    var enableCdnMirrors by remember { mutableStateOf(true) }

    // Saved Presets & Custom Sources
    var savedPresets by remember { mutableStateOf(FreeConfigFinderEngine.loadSavedPresets(context)) }
    var customSources by remember { mutableStateOf(FreeConfigFinderEngine.loadCustomSources(context)) }
    var newSourceInput by remember { mutableStateOf("") }
    var showSavePresetDialog by remember { mutableStateOf(false) }
    var newPresetName by remember { mutableStateOf("") }

    val addedFreeRaws = remember {
        mutableStateMapOf<String, Boolean>().apply {
            LocalSettings.loadServers(context).forEach { put(it.rawConfig, true) }
        }
    }
    var freeFeedbackMsg by remember { mutableStateOf("") }
    var freeFeedbackTick by remember { mutableIntStateOf(0) }
    LaunchedEffect(freeFeedbackTick) {
        if (freeFeedbackTick > 0) {
            kotlinx.coroutines.delay(2000)
            freeFeedbackMsg = ""
        }
    }
    fun showFreeFeedback(msg: String) {
        freeFeedbackMsg = msg
        freeFeedbackTick++
    }
    var isSearching by remember { mutableStateOf(false) }
    var statusText by remember {
        mutableStateOf(
            if (isFa) "\u067e\u0631\u0648\u062a\u06a9\u0644 \u0645\u0648\u0631\u062f \u0646\u0638\u0631 \u0631\u0627 \u0627\u0646\u062a\u062e\u0627\u0628 \u06a9\u0631\u062f\u0647 \u0648 \u062c\u0633\u062a\u062c\u0648 \u0631\u0627 \u0628\u0632\u0646\u06cc\u062f"
            else "Select protocol(s) and tap Start Search"
        )
    }
    var discoveredCount by remember { mutableIntStateOf(0) }
    var testedCount by remember { mutableIntStateOf(0) }
    var allItems by remember { mutableStateOf<List<DiscoveredConfigItem>>(emptyList()) }

    DisposableEffect(Unit) {
        onDispose { FreeConfigFinderEngine.cancelSearch() }
    }

    val countryStats = remember(allItems) {
        allItems.groupBy { it.countryCode }
            .map { (cc, list) -> Triple(cc, list.first().countryFlag, list.size) }
            .sortedWith(compareBy<Triple<String, String, Int>> { if (it.first == "UN") 1 else 0 }.thenByDescending { it.third })
    }

    val filteredByCountry = remember(allItems, selectedCountry) {
        if (selectedCountry == "ALL") allItems
        else allItems.filter { it.countryCode == selectedCountry }
    }

    fun launchSearchNow() {
        activeSection = 0
        isSearching = true
        selectedCountry = "ALL"
        allItems = emptyList()
        discoveredCount = 0
        testedCount = 0
        statusText = if (isFa) "\u062f\u0631 \u062d\u0627\u0644 \u062c\u0633\u062a\u062c\u0648\u06cc \u0632\u0646\u062f\u0647 \u0627\u06cc\u0646\u062a\u0631\u0646\u062a \u0622\u0632\u0627\u062f..." else "Crawling open internet..."
        val opts = FreeConfigSearchOptions(
            selectedProtocols = selectedProtocols,
            searchQuery = searchQuery,
            onlyVerifiedConnected = onlyVerifiedConnected,
            maxTestCount = maxTestDepth,
            enableGithubLiveSearch = enableGithubLive,
            enableGistsSearch = enableGistsLive,
            enableTelegramChannels = enableTelegramLive,
            enableVpnGate = enableVpnGateLive,
            enableCdnMirrors = enableCdnMirrors,
            autoCleanIpPatch = autoCleanIpPatch,
            autoDnsResolverPatch = autoDnsPatch,
            verifyRealSpeedAndExit = verifyRealSpeed
        )
        scope.launch {
            val finalItems = FreeConfigFinderEngine.searchAndVerifyFreeConfigs(context, opts) { msg, disc, tst, live ->
                statusText = msg
                discoveredCount = disc
                testedCount = tst
                allItems = live
            }
            allItems = finalItems
            isSearching = false
            statusText = if (finalItems.isNotEmpty()) {
                if (isFa) "${finalItems.size} \u06a9\u0627\u0646\u0641\u06cc\u06af \u0633\u0627\u0644\u0645 \u0648 \u0622\u0645\u0627\u062f\u0647 \u0627\u062a\u0635\u0627\u0644 \u067e\u06cc\u062f\u0627 \u0634\u062f"
                else "${finalItems.size} verified working config(s) ready"
            } else {
                if (isFa) "\u06a9\u0627\u0646\u0641\u06cc\u06af \u0645\u062a\u0635\u0644\u06cc \u0628\u0627 \u0627\u06cc\u0646 \u0641\u06cc\u0644\u062a\u0631 \u067e\u06cc\u062f\u0627 \u0646\u0634\u062f"
                else "No reachable configs matched your filter"
            }
        }
    }

    @Composable
    fun ModernSwitchRow(
        icon: ImageVector,
        accent: Color,
        title: String,
        subtitle: String,
        checked: Boolean,
        onCheckedChange: (Boolean) -> Unit
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(10.dp))
                .clickable { onCheckedChange(!checked) }
                .padding(horizontal = 4.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(11.dp)
        ) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(accent.copy(alpha = if (isLight) 0.13f else 0.16f))
                    .border(0.8.dp, accent.copy(alpha = 0.38f), RoundedCornerShape(10.dp))
            ) {
                Icon(imageVector = icon, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
            }
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.5.dp)) {
                Text(title, color = AppTheme.GrayLight, fontSize = 12.2.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(subtitle, color = AppTheme.GrayMuted, fontSize = 10.sp, lineHeight = 13.5.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
            }
            Switch(
                checked = checked,
                onCheckedChange = onCheckedChange,
                thumbContent = {
                    if (checked) {
                        Icon(
                            imageVector = Icons.Rounded.Check,
                            contentDescription = null,
                            tint = Color(0xFF024F4D),
                            modifier = Modifier.size(13.dp)
                        )
                    }
                },
                colors = SwitchDefaults.colors(
                    checkedThumbColor = Color.White,
                    checkedTrackColor = Color(0xFF0F766E),
                    checkedBorderColor = Color(0xFF2DD4BF),
                    uncheckedThumbColor = AppTheme.GrayMuted,
                    uncheckedTrackColor = if (isLight) Color(0xFFE2E8F0) else Color(0xFF111827),
                    uncheckedBorderColor = AppTheme.ConfigCardBorder
                )
            )
        }
    }

    @Composable
    fun SectionCardTitle(icon: ImageVector, accent: Color, title: String) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(7.dp),
            modifier = Modifier.padding(bottom = 4.dp)
        ) {
            Box(modifier = Modifier.width(3.dp).height(13.dp).clip(RoundedCornerShape(2.dp)).background(accent))
            Icon(imageVector = icon, contentDescription = null, tint = accent, modifier = Modifier.size(15.dp))
            Text(title, color = AppTheme.GrayLight, fontSize = 12.sp, fontWeight = FontWeight.ExtraBold)
        }
    }

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        KpcSculptedBackdrop {
            Column(modifier = Modifier.fillMaxSize().padding(horizontal = 14.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                KpcSculptedHeaderCard(
                    title = "FreeCore",
                    subtitle = if (isFa) "\u0647\u0633\u062a\u0647 \u0645\u062c\u0632\u0627\u06cc \u06a9\u0634\u0641 \u0648 \u062a\u0633\u062a \u0632\u0646\u062f\u0647 \u06a9\u0627\u0646\u0641\u06cc\u06af\u200c\u0647\u0627\u06cc \u0622\u0632\u0627\u062f" else "Dedicated Open-Internet Discovery & Live Verifier",
                    icon = Icons.Rounded.Public,
                    colorStart = Color(0xFF22C55E),
                    colorEnd = Color(0xFF059669),
                    badgeText = "ENGINE",
                    onDismiss = onDismiss
                )

                // === 2. MODERN 3-SEGMENT NAVIGATION BAR ===
                Surface(
                    color = AppTheme.ConfigCardBg,
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(modifier = Modifier.fillMaxWidth().padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        listOf(
                            Triple(0, Icons.Rounded.TravelExplore, if (isFa) "\u062c\u0633\u062a\u062c\u0648 (${allItems.size})" else "Discover (${allItems.size})"),
                            Triple(1, Icons.Rounded.Tune, if (isFa) "\u062a\u0646\u0638\u06cc\u0645\u0627\u062a \u0647\u0633\u062a\u0647" else "Options"),
                            Triple(2, Icons.Rounded.Hub, if (isFa) "\u0645\u0646\u0627\u0628\u0639 \u0648 \u067e\u0631\u0648\u0641\u0627\u06cc\u0644" else "Sources")
                        ).forEach { (tabId, tabIcon, tabTitle) ->
                            val sel = activeSection == tabId
                            Surface(
                                color = if (sel) Color(0xFF024F4D) else Color.Transparent,
                                shape = RoundedCornerShape(9.dp),
                                border = if (sel) BorderStroke(0.8.dp, Color(0xFF2DD4BF).copy(alpha = 0.65f)) else null,
                                modifier = Modifier.weight(1f).height(36.dp).clickable { activeSection = tabId }
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxSize().padding(horizontal = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.Center
                                ) {
                                    Icon(tabIcon, contentDescription = null, tint = if (sel) Color(0xFF5EEAD4) else AppTheme.GrayMuted, modifier = Modifier.size(15.dp))
                                    Spacer(modifier = Modifier.width(5.dp))
                                    Text(tabTitle, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 10.5.sp, fontWeight = if (sel) FontWeight.ExtraBold else FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            }
                        }
                    }
                }

                KpcFeedbackBanner(message = freeFeedbackMsg)

                // === 3. TAB BODY ===
                when (activeSection) {
                    // ==================== TAB 0: DISCOVER & RESULTS ====================
                    0 -> {
                        // Sleek Modern Search Pill
                        Surface(
                            color = AppTheme.ConfigCardBg,
                            shape = RoundedCornerShape(13.dp),
                            border = BorderStroke(1.dp, if (searchQuery.isNotBlank()) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder),
                            modifier = Modifier.fillMaxWidth().height(46.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxSize().padding(horizontal = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(Icons.Rounded.Search, contentDescription = null, tint = Color(0xFF2DD4BF), modifier = Modifier.size(19.dp))
                                Box(modifier = Modifier.weight(1f), contentAlignment = Alignment.CenterStart) {
                                    if (searchQuery.isEmpty()) {
                                        Text(
                                            text = if (isFa) "\u062c\u0633\u062a\u062c\u0648 (Reality, Germany, soar, @Channel)..." else "Search keyword, country, URL or @Channel...",
                                            color = AppTheme.GrayMuted,
                                            fontSize = 11.5.sp,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    BasicTextField(
                                        value = searchQuery,
                                        onValueChange = { searchQuery = it },
                                        singleLine = true,
                                        textStyle = TextStyle(color = AppTheme.GrayLight, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold),
                                        cursorBrush = SolidColor(Color(0xFF2DD4BF)),
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                }
                                if (searchQuery.isNotEmpty()) {
                                    Icon(
                                        Icons.Rounded.Close,
                                        contentDescription = "Clear",
                                        tint = AppTheme.GrayMuted,
                                        modifier = Modifier.size(17.dp).clickable { searchQuery = "" }
                                    )
                                }
                                Surface(
                                    color = AppTheme.ActionBtnBg,
                                    shape = RoundedCornerShape(7.dp),
                                    border = BorderStroke(0.7.dp, AppTheme.ActionBtnBorder),
                                    modifier = Modifier.clickable { newPresetName = ""; showSavePresetDialog = true }
                                ) {
                                    Icon(Icons.Rounded.BookmarkAdd, contentDescription = "Save Preset", tint = Color(0xFF2DD4BF), modifier = Modifier.padding(5.dp).size(15.dp))
                                }
                            }
                        }

                        // Sleek Protocol Filter Chips with Modern Vector Checkmark
                        Row(
                            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            val allSelected = selectedProtocols.isEmpty()
                            Surface(
                                color = if (allSelected) Color(0xFF024F4D) else AppTheme.ConfigCardBg,
                                shape = RoundedCornerShape(20.dp),
                                border = BorderStroke(0.9.dp, if (allSelected) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder),
                                modifier = Modifier.clickable { selectedProtocols = emptySet() }
                            ) {
                                Row(modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                    if (allSelected) Icon(Icons.Rounded.Check, contentDescription = null, tint = Color(0xFF5EEAD4), modifier = Modifier.size(13.dp))
                                    Text(if (isFa) "\u0647\u0645\u0647" else "All", color = if (allSelected) Color.White else AppTheme.GrayLight, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                                }
                            }
                            FinderProtocol.values().forEach { fp ->
                                val chk = selectedProtocols.contains(fp.key)
                                Surface(
                                    color = if (chk) Color(0xFF024F4D) else AppTheme.ConfigCardBg,
                                    shape = RoundedCornerShape(20.dp),
                                    border = BorderStroke(0.9.dp, if (chk) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder),
                                    modifier = Modifier.clickable {
                                        selectedProtocols = if (chk) selectedProtocols - fp.key else selectedProtocols + fp.key
                                    }
                                ) {
                                    Row(modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                        if (chk) Icon(Icons.Rounded.Check, contentDescription = null, tint = Color(0xFF5EEAD4), modifier = Modifier.size(13.dp))
                                        Text(fp.label, color = if (chk) Color.White else AppTheme.GrayMuted, fontSize = 10.5.sp, fontWeight = if (chk) FontWeight.Bold else FontWeight.Medium)
                                    }
                                }
                            }
                        }

                        // Compact Active Smart Pipeline Summary Pill (taps directly to Options tab)
                        Surface(
                            color = AppTheme.ConfigCardBg,
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(0.8.dp, AppTheme.ConfigCardBorder),
                            modifier = Modifier.fillMaxWidth().clickable { activeSection = 1 }
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 7.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Row(
                                    modifier = Modifier.weight(1f).horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    @Composable
                                    fun MiniDotTag(active: Boolean, label: String, dotCol: Color) {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                            Box(modifier = Modifier.size(6.dp).clip(CircleShape).background(if (active) dotCol else AppTheme.GrayMuted.copy(alpha = 0.35f)))
                                            Text(label, color = if (active) AppTheme.GrayLight else AppTheme.GrayMuted.copy(alpha = 0.55f), fontSize = 9.5.sp, fontWeight = FontWeight.SemiBold)
                                        }
                                    }
                                    MiniDotTag(onlyVerifiedConnected, if (isFa) "\u0641\u0642\u0637 \u0645\u062a\u0635\u0644" else "Verified", Color(0xFF4ADE80))
                                    MiniDotTag(autoCleanIpPatch, "Clean-IP", Color(0xFF2DD4BF))
                                    MiniDotTag(autoDnsPatch, "Auto-DNS", Color(0xFF38BDF8))
                                    MiniDotTag(verifyRealSpeed, "Mbps", Color(0xFFC084FC))
                                    MiniDotTag(true, "Depth:$maxTestDepth", Color(0xFFFBBF24))
                                }
                                Icon(Icons.Rounded.Tune, contentDescription = "Options", tint = Color(0xFF2DD4BF), modifier = Modifier.padding(start = 6.dp).size(16.dp))
                            }
                        }

                        // Primary Search / Live Progress Bar
                        if (isSearching) {
                            val totalTarget = minOf(discoveredCount.coerceAtLeast(1), maxTestDepth)
                            val frac = if (testedCount > 0) (testedCount.toFloat() / totalTarget.toFloat()).coerceIn(0f, 1f) else 0f
                            val pct = (frac * 100f).toInt()
                            Surface(
                                color = AppTheme.ConfigCardBg,
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(1.dp, Color(0xFF2DD4BF).copy(alpha = 0.7f)),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.weight(1f)) {
                                            CircularProgressIndicator(modifier = Modifier.size(16.dp), color = Color(0xFF2DD4BF), strokeWidth = 2.dp)
                                            Column {
                                                Text(statusText, color = AppTheme.GrayLight, fontSize = 10.5.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                                Text("${if (pct > 0) "$pct% • " else ""}Found: $discoveredCount • Ready: ${allItems.size}", color = Color(0xFF2DD4BF), fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                                            }
                                        }
                                        Surface(
                                            color = Color(0xFF3A1215),
                                            shape = RoundedCornerShape(8.dp),
                                            border = BorderStroke(0.8.dp, Color(0xFFF87171)),
                                            modifier = Modifier.clickable { FreeConfigFinderEngine.cancelSearch() }
                                        ) {
                                            Row(modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                                                Icon(Icons.Rounded.Stop, contentDescription = null, tint = Color(0xFFFCA5A5), modifier = Modifier.size(13.dp))
                                                Text(if (isFa) "\u062a\u0648\u0642\u0641" else "Stop", color = Color(0xFFFCA5A5), fontSize = 10.sp, fontWeight = FontWeight.ExtraBold)
                                            }
                                        }
                                    }
                                    if (testedCount > 0) {
                                        LinearProgressIndicator(progress = { frac }, color = Color(0xFF2DD4BF), trackColor = Color(0xFF2B2B2B), modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(4.dp)))
                                    } else {
                                        LinearProgressIndicator(color = Color(0xFF2DD4BF), trackColor = Color(0xFF2B2B2B), modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(4.dp)))
                                    }
                                }
                            }
                        } else {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Button(
                                    onClick = { launchSearchNow() },
                                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                    shape = RoundedCornerShape(11.dp),
                                    modifier = Modifier.weight(1.4f).height(42.dp)
                                ) {
                                    Icon(Icons.Rounded.TravelExplore, contentDescription = null, tint = Color(0xFF5EEAD4), modifier = Modifier.size(17.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(if (isFa) "\u0634\u0631\u0648\u0639 \u062c\u0633\u062a\u062c\u0648 \u0648 \u062a\u0633\u062a" else "Start Search & Verify", color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 11.5.sp)
                                }
                                if (filteredByCountry.isNotEmpty()) {
                                    KpcActionFeedbackButton(
                                        label = "+${minOf(15, filteredByCountry.size)}",
                                        confirmedLabel = if (isFa) "\u0627\u0636\u0627\u0641\u0647 \u0634\u062f" else "Added",
                                        icon = Icons.Rounded.CloudDownload,
                                        autoFlash = true,
                                        containerColor = AppTheme.ConfigCardBg,
                                        contentColor = Color(0xFF4ADE80),
                                        borderColor = Color(0xFF4ADE80).copy(alpha = 0.5f),
                                        compact = false,
                                        modifier = Modifier.height(42.dp)
                                    ) {
                                        val toImport = filteredByCountry.take(15)
                                        toImport.forEach {
                                            onImportNode(it.toServerNode(), false)
                                            addedFreeRaws[it.rawConfig] = true
                                        }
                                        showFreeFeedback(if (isFa) "${toImport.size} \u06a9\u0627\u0646\u0641\u06cc\u06af \u0628\u0647 \u0644\u06cc\u0633\u062a \u0627\u0636\u0627\u0641\u0647 \u0634\u062f" else "Imported ${toImport.size} configs")
                                    }
                                    KpcActionFeedbackButton(
                                        label = if (isFa) "\u06a9\u067e\u06cc" else "Copy",
                                        confirmedLabel = if (isFa) "\u06a9\u067e\u06cc \u0634\u062f" else "Copied",
                                        icon = Icons.Rounded.ContentCopy,
                                        autoFlash = true,
                                        containerColor = AppTheme.ConfigCardBg,
                                        contentColor = Color(0xFF2DD4BF),
                                        borderColor = AppTheme.ConfigCardBorder,
                                        compact = false,
                                        modifier = Modifier.height(42.dp)
                                    ) {
                                        val joined = filteredByCountry.take(30).joinToString("\n") { it.rawConfig }
                                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                        cm.setPrimaryClip(ClipData.newPlainText("KeepConnect FreeCore", joined))
                                        showFreeFeedback(if (isFa) "${minOf(30, filteredByCountry.size)} \u06a9\u0627\u0646\u0641\u06cc\u06af \u06a9\u067e\u06cc \u0634\u062f" else "Copied ${minOf(30, filteredByCountry.size)} configs")
                                    }
                                    Surface(
                                        color = AppTheme.ConfigCardBg,
                                        shape = RoundedCornerShape(11.dp),
                                        border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder),
                                        modifier = Modifier.size(42.dp).clickable {
                                            val joined = filteredByCountry.take(25).joinToString("\n") { it.rawConfig }
                                            QrCodeHelper.shareConfigLink(context, "KeepConnect FreeCore", joined)
                                        }
                                    ) {
                                        Box(contentAlignment = Alignment.Center) {
                                            Icon(Icons.Rounded.Share, contentDescription = "Share", tint = Color(0xFF38BDF8), modifier = Modifier.size(17.dp))
                                        }
                                    }
                                }
                            }
                        }

                        // Country / Location Filter Chips
                        if (countryStats.isNotEmpty()) {
                            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                val allLocSel = selectedCountry == "ALL"
                                Surface(
                                    color = if (allLocSel) Color(0xFF024F4D) else AppTheme.ConfigCardBg,
                                    shape = RoundedCornerShape(20.dp),
                                    border = BorderStroke(0.85.dp, if (allLocSel) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder),
                                    modifier = Modifier.clickable { selectedCountry = "ALL" }
                                ) {
                                    Text("${GeoIpHelper.GLOBE_EMOJI} All (${allItems.size})", color = if (allLocSel) Color.White else AppTheme.GrayLight, fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp))
                                }
                                countryStats.forEach { (cc, flag, cnt) ->
                                    val sel = selectedCountry == cc
                                    Surface(
                                        color = if (sel) Color(0xFF024F4D) else AppTheme.ConfigCardBg,
                                        shape = RoundedCornerShape(20.dp),
                                        border = BorderStroke(0.85.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.ConfigCardBorder),
                                        modifier = Modifier.clickable { selectedCountry = cc }
                                    ) {
                                        Text("$flag $cc ($cnt)", color = if (sel) Color.White else AppTheme.GrayLight, fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp))
                                    }
                                }
                            }
                        }

                        // Results Stream or Empty Placeholder
                        if (filteredByCountry.isEmpty() && !isSearching) {
                            Box(modifier = Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                                Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(20.dp)) {
                                    Box(
                                        contentAlignment = Alignment.Center,
                                        modifier = Modifier.size(54.dp).clip(CircleShape).background(Color(0xFF024F4D).copy(alpha = 0.25f)).border(1.dp, Color(0xFF2DD4BF).copy(alpha = 0.4f), CircleShape)
                                    ) {
                                        Icon(Icons.Rounded.Public, contentDescription = null, tint = Color(0xFF2DD4BF), modifier = Modifier.size(28.dp))
                                    }
                                    Text(statusText, color = AppTheme.GrayMuted, fontSize = 11.5.sp, textAlign = TextAlign.Center)
                                }
                            }
                        } else {
                            LazyColumn(modifier = Modifier.weight(1f).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                                items(filteredByCountry, key = { it.id }) { item ->
                                    val pCol = when {
                                        item.pingMs in 1..250 -> Color(0xFF4ADE80)
                                        item.pingMs > 250 -> Color(0xFFFBBF24)
                                        else -> AppTheme.GrayMuted
                                    }
                                    val scoreCol = when {
                                        item.qualityScore >= 75 -> Color(0xFF4ADE80)
                                        item.qualityScore >= 50 -> Color(0xFF2DD4BF)
                                        else -> Color(0xFFFBBF24)
                                    }
                                    Surface(
                                        color = AppTheme.ConfigCardBg,
                                        shape = RoundedCornerShape(11.dp),
                                        border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.weight(1f)) {
                                                    Text(item.countryFlag, fontSize = 14.sp)
                                                    Surface(color = scoreCol.copy(alpha = 0.16f), shape = RoundedCornerShape(5.dp)) {
                                                        Text("${item.qualityScore}", color = scoreCol, fontSize = 8.8.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.5.dp))
                                                    }
                                                    Text(item.name, color = AppTheme.GrayLight, fontSize = 11.5.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                                }
                                                Row(horizontalArrangement = Arrangement.spacedBy(5.dp), verticalAlignment = Alignment.CenterVertically) {
                                                    if (item.speedMbps > 0.1) {
                                                        Surface(color = Color(0x2238BDF8), shape = RoundedCornerShape(5.dp)) {
                                                            Text("${String.format(Locale.US, "%.1f", item.speedMbps)}M", color = Color(0xFF38BDF8), fontSize = 8.5.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 5.dp, vertical = 2.dp))
                                                        }
                                                    }
                                                    Surface(color = pCol.copy(alpha = 0.14f), shape = RoundedCornerShape(5.dp), border = BorderStroke(0.65.dp, pCol.copy(alpha = 0.45f))) {
                                                        Row(modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                                                            Box(modifier = Modifier.size(4.5.dp).clip(CircleShape).background(pCol))
                                                            Text(if (item.pingMs > 0) "${item.pingMs}ms" else "--", color = pCol, fontSize = 8.5.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                                                        }
                                                    }
                                                }
                                            }
                                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                Row(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                                                    Surface(color = AppTheme.ActionBtnBg, shape = RoundedCornerShape(5.dp)) {
                                                        Text(item.protocol, color = Color(0xFF2DD4BF), fontSize = 8.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 5.5.dp, vertical = 2.dp))
                                                    }
                                                    Surface(color = AppTheme.ActionBtnBg, shape = RoundedCornerShape(5.dp)) {
                                                        Text(item.securityTag, color = AppTheme.GrayMuted, fontSize = 8.sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 5.5.dp, vertical = 2.dp))
                                                    }
                                                    if (item.isCleanIpPatched) {
                                                        Surface(color = Color(0x224ADE80), shape = RoundedCornerShape(5.dp)) {
                                                            Text("CF-IP", color = Color(0xFF4ADE80), fontSize = 7.8.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 4.5.dp, vertical = 2.dp))
                                                        }
                                                    }
                                                    if (item.isDnsPatched) {
                                                        Surface(color = Color(0x2238BDF8), shape = RoundedCornerShape(5.dp)) {
                                                            Text("DNS", color = Color(0xFF38BDF8), fontSize = 7.8.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 4.5.dp, vertical = 2.dp))
                                                        }
                                                    }
                                                }
                                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                                    val isAlreadyAdded = addedFreeRaws[item.rawConfig] == true
                                                    KpcActionFeedbackButton(
                                                        label = if (isFa) "\u0627\u0641\u0632\u0648\u062f\u0646" else "Add",
                                                        confirmedLabel = if (isFa) "\u0627\u0636\u0627\u0641\u0647 \u0634\u062f" else "Added",
                                                        icon = Icons.Rounded.AddCircleOutline,
                                                        isConfirmed = isAlreadyAdded,
                                                        containerColor = AppTheme.ActionBtnBg,
                                                        contentColor = Color(0xFF99F6E4),
                                                        borderColor = AppTheme.ActionBtnBorder
                                                    ) {
                                                        onImportNode(item.toServerNode(), false)
                                                        addedFreeRaws[item.rawConfig] = true
                                                        showFreeFeedback(if (isFa) "\u0627\u0636\u0627\u0641\u0647 \u0634\u062f: ${item.name}" else "Added: ${item.name}")
                                                    }
                                                    KpcActionFeedbackButton(
                                                        label = if (isFa) "\u0627\u062a\u0635\u0627\u0644" else "Connect",
                                                        confirmedLabel = if (isFa) "\u062f\u0631 \u062d\u0627\u0644 \u0627\u062a\u0635\u0627\u0644" else "Connecting",
                                                        icon = Icons.Rounded.Bolt,
                                                        autoFlash = true,
                                                        containerColor = Color(0xFF024F4D),
                                                        contentColor = Color.White,
                                                        borderColor = Color(0x665EEAD4)
                                                    ) {
                                                        addedFreeRaws[item.rawConfig] = true
                                                        onImportNode(item.toServerNode(), true)
                                                        onDismiss()
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ==================== TAB 1: DEDICATED CORE OPTIONS ====================
                    1 -> {
                        Column(
                            modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            // Card 1: Verification & Quality
                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(13.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    SectionCardTitle(Icons.Rounded.VerifiedUser, Color(0xFF4ADE80), if (isFa) "\u062a\u0623\u06cc\u06cc\u062f \u0627\u062a\u0635\u0627\u0644 \u0648 \u06a9\u06cc\u0641\u06cc\u062a" else "Verification & Quality")
                                    ModernSwitchRow(
                                        icon = Icons.Rounded.VerifiedUser,
                                        accent = Color(0xFF4ADE80),
                                        title = if (isFa) "\u0641\u0642\u0637 \u06a9\u0627\u0646\u0641\u06cc\u06af\u200c\u0647\u0627\u06cc \u0648\u0627\u0642\u0639\u0627\u064b \u0645\u062a\u0635\u0644" else "Only Verified Connected",
                                        subtitle = if (isFa) "\u0633\u0631\u0648\u0631\u0647\u0627\u06cc \u062e\u0631\u0627\u0628 \u0648 \u062a\u0627\u06cc\u0645\u200c\u0627\u0648\u062a \u062d\u0630\u0641 \u0645\u06cc\u200c\u0634\u0648\u0646\u062f" else "Filters out unreachable & timeout nodes",
                                        checked = onlyVerifiedConnected,
                                        onCheckedChange = { onlyVerifiedConnected = it }
                                    )
                                    HorizontalDivider(color = AppTheme.ConfigCardBorder, thickness = 0.6.dp)
                                    ModernSwitchRow(
                                        icon = Icons.Rounded.Speed,
                                        accent = Color(0xFFC084FC),
                                        title = if (isFa) "\u062a\u0633\u062a \u0633\u0631\u0639\u062a \u0648\u0627\u0642\u0639\u06cc \u0648 Exit IP" else "Real Speed & Exit-IP Audit",
                                        subtitle = if (isFa) "\u0633\u0646\u062c\u0634 \u0633\u0631\u0639\u062a Mbps \u0648 \u06a9\u0634\u0648\u0631 \u0648\u0627\u0642\u0639\u06cc \u0631\u0648\u06cc \u06f5 \u0633\u0631\u0648\u0631 \u0628\u0631\u062a\u0631" else "Benchmarks 256KB Mbps & real exit country on top 5 nodes",
                                        checked = verifyRealSpeed,
                                        onCheckedChange = { verifyRealSpeed = it }
                                    )
                                }
                            }

                            // Card 2: Smart Auto-Repair
                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(13.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    SectionCardTitle(Icons.Rounded.AutoFixHigh, Color(0xFF2DD4BF), if (isFa) "\u062a\u0631\u0645\u06cc\u0645 \u0647\u0648\u0634\u0645\u0646\u062f \u062e\u0648\u062f\u06a9\u0627\u0631" else "Smart Auto-Repair")
                                    ModernSwitchRow(
                                        icon = Icons.Rounded.AutoFixHigh,
                                        accent = Color(0xFF2DD4BF),
                                        title = if (isFa) "\u062a\u0632\u0631\u06cc\u0642 \u062e\u0648\u062f\u06a9\u0627\u0631 Clean IP (CDN)" else "Auto Clean-IP Patch (CDN)",
                                        subtitle = if (isFa) "\u062c\u0627\u06cc\u06af\u0632\u06cc\u0646\u06cc \u0622\u06cc\u200c\u067e\u06cc \u062a\u0645\u06cc\u0632 \u0631\u0648\u06cc \u06a9\u0627\u0646\u0641\u06cc\u06af\u200c\u0647\u0627\u06cc \u067e\u0634\u062a \u06a9\u0644\u0648\u062f\u0641\u0644\u0631" else "Rewrites Cloudflare CDN endpoints with your fastest clean IP",
                                        checked = autoCleanIpPatch,
                                        onCheckedChange = { autoCleanIpPatch = it }
                                    )
                                    HorizontalDivider(color = AppTheme.ConfigCardBorder, thickness = 0.6.dp)
                                    ModernSwitchRow(
                                        icon = Icons.Rounded.Dns,
                                        accent = Color(0xFF38BDF8),
                                        title = if (isFa) "\u062a\u0632\u0631\u06cc\u0642 \u062e\u0648\u062f\u06a9\u0627\u0631 DNS \u0633\u0627\u0644\u0645" else "Auto Healthy DNS Patch",
                                        subtitle = if (isFa) "\u062a\u0646\u0638\u06cc\u0645 \u0631\u06cc\u0633\u0627\u0644\u0648\u0631\u0647\u0627\u06cc \u0633\u0627\u0644\u0645 \u0631\u0648\u06cc StormDNS / Soar / Slipnet" else "Injects healthy ISP DNS resolvers into DNS Tunnel configs",
                                        checked = autoDnsPatch,
                                        onCheckedChange = { autoDnsPatch = it }
                                    )
                                }
                            }

                            // Card 3: Auto-Pilot & Depth
                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(13.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    SectionCardTitle(Icons.Rounded.Autorenew, Color(0xFFFBBF24), if (isFa) "\u0627\u062a\u0648\u0645\u0627\u0633\u06cc\u0648\u0646 \u0648 \u0639\u0645\u0642 \u0627\u0633\u06a9\u0646" else "Automation & Scan Depth")
                                    ModernSwitchRow(
                                        icon = Icons.Rounded.Autorenew,
                                        accent = Color(0xFFFBBF24),
                                        title = if (isFa) "\u067e\u0634\u062a\u06cc\u0628\u0627\u0646 \u062e\u0648\u062f\u06a9\u0627\u0631 Auto-Pilot" else "Auto-Pilot Failover Pool",
                                        subtitle = if (isFa) "\u0630\u062e\u06cc\u0631\u0647 \u06f5 \u0633\u0631\u0648\u0631 \u0628\u0631\u062a\u0631 \u0628\u0631\u0627\u06cc \u0627\u062a\u0635\u0627\u0644 \u0627\u0636\u0637\u0631\u0627\u0631\u06cc Auto-Failover" else "Keeps top 5 verified free nodes ready for Auto-Failover",
                                        checked = autoPilotEnabled,
                                        onCheckedChange = {
                                            autoPilotEnabled = it
                                            FreeConfigFinderEngine.setAutoPilotEnabled(context, it)
                                        }
                                    )
                                    HorizontalDivider(color = AppTheme.ConfigCardBorder, thickness = 0.6.dp)
                                    Text(if (isFa) "\u062a\u0639\u062f\u0627\u062f \u06a9\u0627\u0646\u0641\u06cc\u06af \u0645\u0648\u0631\u062f \u062a\u0633\u062a (\u0639\u0645\u0642 \u0627\u0633\u06a9\u0646):" else "Scan Depth (Max Candidates to Test):", color = AppTheme.GrayMuted, fontSize = 10.5.sp, fontWeight = FontWeight.SemiBold)
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf(
                                            40 to (if (isFa) "\u0633\u0631\u06cc\u0639 (40)" else "Fast (40)"),
                                            80 to (if (isFa) "\u0645\u062a\u0639\u0627\u062f\u0644 (80)" else "Balanced (80)"),
                                            140 to (if (isFa) "\u0639\u0645\u06cc\u0642 (140)" else "Deep (140)"),
                                            220 to (if (isFa) "\u0641\u0648\u0642\u200c\u0639\u0645\u06cc\u0642 (220)" else "Ultra (220)")
                                        ).forEach { (dVal, dLbl) ->
                                            val sel = maxTestDepth == dVal
                                            Surface(
                                                color = if (sel) Color(0xFF024F4D) else AppTheme.ActionBtnBg,
                                                shape = RoundedCornerShape(9.dp),
                                                border = BorderStroke(0.9.dp, if (sel) Color(0xFF2DD4BF) else AppTheme.ActionBtnBorder),
                                                modifier = Modifier.weight(1f).clickable { maxTestDepth = dVal }
                                            ) {
                                                Text(dLbl, color = if (sel) Color.White else AppTheme.GrayMuted, fontSize = 9.8.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, maxLines = 1, modifier = Modifier.padding(vertical = 9.dp, horizontal = 2.dp))
                                            }
                                        }
                                    }
                                }
                            }

                            Button(
                                onClick = { launchSearchNow() },
                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                                shape = RoundedCornerShape(11.dp),
                                modifier = Modifier.fillMaxWidth().height(44.dp)
                            ) {
                                Icon(Icons.Rounded.TravelExplore, contentDescription = null, tint = Color(0xFF5EEAD4), modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(if (isFa) "\u0627\u0639\u0645\u0627\u0644 \u0648 \u0634\u0631\u0648\u0639 \u062c\u0633\u062a\u062c\u0648" else "Apply & Start Search", color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 12.sp)
                            }
                        }
                    }

                    // ==================== TAB 2: SOURCES & SAVED PRESETS ====================
                    2 -> {
                        Column(
                            modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            // Card 1: Open-Internet Crawler Engines
                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(13.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        SectionCardTitle(Icons.Rounded.Hub, Color(0xFF38BDF8), if (isFa) "\u0645\u0648\u062a\u0648\u0631\u0647\u0627\u06cc \u062e\u0632\u0634 \u0627\u06cc\u0646\u062a\u0631\u0646\u062a \u0622\u0632\u0627\u062f" else "Open-Internet Crawler Sources")
                                        Surface(
                                            color = Color(0xFF06B6D4).copy(alpha = 0.14f),
                                            shape = RoundedCornerShape(7.dp),
                                            border = BorderStroke(0.75.dp, Color(0xFF06B6D4).copy(alpha = 0.45f))
                                        ) {
                                            Text(
                                                text = "${FreeConfigFinderEngine.curatedFeedCount} Feeds • ${FreeConfigFinderEngine.curatedTelegramCount} TG",
                                                color = Color(0xFF22D3EE),
                                                fontSize = 8.8.sp,
                                                fontWeight = FontWeight.ExtraBold,
                                                fontFamily = FontFamily.Monospace,
                                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.5.dp)
                                            )
                                        }
                                    }
                                    ModernSwitchRow(
                                        icon = Icons.Rounded.Public,
                                        accent = Color(0xFF2DD4BF),
                                        title = "GitHub Live Repositories",
                                        subtitle = if (isFa) "\u062c\u0633\u062a\u062c\u0648\u06cc \u0639\u0645\u06cc\u0642 \u0645\u062e\u0627\u0632\u0646 \u0639\u0645\u0648\u0645\u06cc \u062a\u0627\u0632\u0647\u200c\u0622\u067e\u062f\u06cc\u062a \u0628\u0631\u0627\u06cc \u0647\u0645\u0647 \u067e\u0631\u0648\u062a\u06a9\u0644\u200c\u0647\u0627" else "Deep search freshly updated GitHub repos across all protocols",
                                        checked = enableGithubLive,
                                        onCheckedChange = { enableGithubLive = it }
                                    )
                                    HorizontalDivider(color = AppTheme.ConfigCardBorder, thickness = 0.6.dp)
                                    ModernSwitchRow(
                                        icon = Icons.Rounded.Forum,
                                        accent = Color(0xFF38BDF8),
                                        title = if (isFa) "کانال‌های عمومی تلگرام (${FreeConfigFinderEngine.curatedTelegramCount} کانال)" else "Telegram Public Channels (${FreeConfigFinderEngine.curatedTelegramCount} Live)",
                                        subtitle = if (isFa) "استخراج زنده کانفیگ‌های VLESS، Hysteria2، Shadowsocks و WireGuard از تلگرام" else "Live-crawls public Telegram config channels via web preview",
                                        checked = enableTelegramLive,
                                        onCheckedChange = { enableTelegramLive = it }
                                    )
                                    HorizontalDivider(color = AppTheme.ConfigCardBorder, thickness = 0.6.dp)
                                    ModernSwitchRow(
                                        icon = Icons.Rounded.Bolt,
                                        accent = Color(0xFFF59E0B),
                                        title = "GitHub Public Gists",
                                        subtitle = if (isFa) "\u0627\u0633\u062a\u062e\u0631\u0627\u062c \u06a9\u0627\u0646\u0641\u06cc\u06af\u200c\u0647\u0627\u06cc \u062a\u0627\u0632\u0647 \u0627\u0632 Gist\u200c\u0647\u0627\u06cc \u0639\u0645\u0648\u0645\u06cc" else "Scans public Gists for fresh VLESS/AWG/OVPN drops",
                                        checked = enableGistsLive,
                                        onCheckedChange = { enableGistsLive = it }
                                    )
                                    HorizontalDivider(color = AppTheme.ConfigCardBorder, thickness = 0.6.dp)
                                    ModernSwitchRow(
                                        icon = Icons.Rounded.VerifiedUser,
                                        accent = Color(0xFF4ADE80),
                                        title = "VPNGate Global OpenVPN API",
                                        subtitle = if (isFa) "\u062f\u0631\u06cc\u0627\u0641\u062a \u0633\u0631\u0648\u0631\u0647\u0627\u06cc \u0631\u0627\u06cc\u06af\u0627\u0646 OpenVPN (.ovpn) \u0628\u0627 \u0633\u0631\u0639\u062a \u0648 \u06a9\u0634\u0648\u0631" else "Fetches live global free OpenVPN servers with Mbps & country",
                                        checked = enableVpnGateLive,
                                        onCheckedChange = { enableVpnGateLive = it }
                                    )
                                    HorizontalDivider(color = AppTheme.ConfigCardBorder, thickness = 0.6.dp)
                                    ModernSwitchRow(
                                        icon = Icons.Rounded.CloudSync,
                                        accent = Color(0xFF8B5CF6),
                                        title = if (isFa) "آینه خودکار jsDelivr CDN" else "jsDelivr CDN Mirror Fallback",
                                        subtitle = if (isFa) "در صورت محدودیت GitHub Raw، منابع را خودکار از CDN دانلود می‌کند" else "Auto-retries feeds via jsDelivr CDN when GitHub Raw is throttled",
                                        checked = enableCdnMirrors,
                                        onCheckedChange = { enableCdnMirrors = it }
                                    )
                                }
                            }

                            // Card 2: Custom @Telegram Channels & Feed URLs
                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(13.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    SectionCardTitle(Icons.Rounded.Add, Color(0xFF2DD4BF), if (isFa) "\u06a9\u0627\u0646\u0627\u0644\u200c\u0647\u0627\u06cc \u062a\u0644\u06af\u0631\u0627\u0645 (@Channel) \u0648 \u0644\u06cc\u0646\u06a9\u200c\u0647\u0627\u06cc \u0634\u062e\u0635\u06cc" else "Custom @Telegram Channels & Feed URLs")
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp), verticalAlignment = Alignment.CenterVertically) {
                                        Surface(
                                            color = AppTheme.ActionBtnBg,
                                            shape = RoundedCornerShape(10.dp),
                                            border = BorderStroke(0.8.dp, AppTheme.ActionBtnBorder),
                                            modifier = Modifier.weight(1f).height(42.dp)
                                        ) {
                                            Box(modifier = Modifier.fillMaxSize().padding(horizontal = 10.dp), contentAlignment = Alignment.CenterStart) {
                                                if (newSourceInput.isEmpty()) {
                                                    Text("@channel or https://...", color = AppTheme.GrayMuted, fontSize = 11.sp)
                                                }
                                                BasicTextField(
                                                    value = newSourceInput,
                                                    onValueChange = { newSourceInput = it },
                                                    singleLine = true,
                                                    textStyle = TextStyle(color = AppTheme.GrayLight, fontSize = 11.5.sp, fontFamily = FontFamily.Monospace),
                                                    cursorBrush = SolidColor(Color(0xFF2DD4BF)),
                                                    modifier = Modifier.fillMaxWidth()
                                                )
                                            }
                                        }
                                        Surface(
                                            color = Color(0xFF024F4D),
                                            shape = RoundedCornerShape(10.dp),
                                            modifier = Modifier.height(42.dp).clickable {
                                                val clean = newSourceInput.trim()
                                                if (clean.startsWith("@") || clean.startsWith("http", true)) {
                                                    val updated = (customSources + clean).distinct()
                                                    customSources = updated
                                                    FreeConfigFinderEngine.saveCustomSources(context, updated)
                                                    newSourceInput = ""
                                                }
                                            }
                                        ) {
                                            Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(horizontal = 14.dp)) {
                                                Icon(Icons.Rounded.Add, contentDescription = "Add", tint = Color.White, modifier = Modifier.size(19.dp))
                                            }
                                        }
                                    }
                                    if (customSources.isEmpty()) {
                                        Text(if (isFa) "\u0647\u0646\u0648\u0632 \u0645\u0646\u0628\u0639 \u0634\u062e\u0635\u06cc \u0627\u0636\u0627\u0641\u0647 \u0646\u0634\u062f\u0647 \u0627\u0633\u062a." else "No custom sources saved yet.", color = AppTheme.GrayMuted, fontSize = 10.sp)
                                    } else {
                                        customSources.forEach { src ->
                                            Row(
                                                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).background(AppTheme.ActionBtnBg).padding(horizontal = 10.dp, vertical = 7.dp),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Text(src, color = AppTheme.GrayLight, fontSize = 10.5.sp, fontFamily = FontFamily.Monospace, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                                                Icon(
                                                    Icons.Rounded.DeleteOutline,
                                                    contentDescription = "Remove",
                                                    tint = Color(0xFFFCA5A5),
                                                    modifier = Modifier.size(17.dp).clickable {
                                                        val updated = customSources.filter { it != src }
                                                        customSources = updated
                                                        FreeConfigFinderEngine.saveCustomSources(context, updated)
                                                    }
                                                )
                                            }
                                        }
                                    }
                                }
                            }

                            // Card 3: Saved Search Profiles
                            Surface(color = AppTheme.ConfigCardBg, shape = RoundedCornerShape(13.dp), border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        SectionCardTitle(Icons.Rounded.Bookmark, Color(0xFFC084FC), if (isFa) "\u067e\u0631\u0648\u0641\u0627\u06cc\u0644\u200c\u0647\u0627\u06cc \u062c\u0633\u062a\u062c\u0648\u06cc \u0630\u062e\u06cc\u0631\u0647\u200c\u0634\u062f\u0647" else "Saved Search Presets")
                                        Surface(
                                            color = Color(0xFF024F4D),
                                            shape = RoundedCornerShape(7.dp),
                                            modifier = Modifier.clickable { newPresetName = ""; showSavePresetDialog = true }
                                        ) {
                                            Text(if (isFa) "+ \u0630\u062e\u06cc\u0631\u0647 \u0641\u0639\u0644\u06cc" else "+ Save Current", color = Color.White, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp))
                                        }
                                    }
                                    savedPresets.forEach { preset ->
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .clip(RoundedCornerShape(9.dp))
                                                .background(AppTheme.ActionBtnBg)
                                                .clickable {
                                                    searchQuery = preset.query
                                                    selectedProtocols = preset.protocols
                                                    selectedCountry = preset.country
                                                    activeSection = 0
                                                }
                                                .padding(horizontal = 10.dp, vertical = 8.dp),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(preset.title, color = AppTheme.GrayLight, fontSize = 11.5.sp, fontWeight = FontWeight.Bold)
                                                val pDesc = preset.protocols.ifEmpty { setOf("ALL") }.joinToString(", ").uppercase()
                                                Text("$pDesc${if (preset.query.isNotBlank()) " • \"${preset.query}\"" else ""}", color = AppTheme.GrayMuted, fontSize = 9.5.sp, fontFamily = FontFamily.Monospace)
                                            }
                                            Icon(
                                                Icons.Rounded.DeleteOutline,
                                                contentDescription = "Delete",
                                                tint = AppTheme.GrayMuted,
                                                modifier = Modifier.size(17.dp).clickable {
                                                    val updated = savedPresets.filter { it.id != preset.id }
                                                    savedPresets = updated
                                                    FreeConfigFinderEngine.savePresets(context, updated)
                                                }
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showSavePresetDialog) {
        KpcSculptedPopupDialog(
            onDismiss = { showSavePresetDialog = false },
            accent = Color(0xFF14B8A6),
            title = if (isFa) "\u0630\u062e\u06cc\u0631\u0647 \u067e\u0631\u0648\u0641\u0627\u06cc\u0644 \u062c\u0633\u062a\u062c\u0648" else "Save Search Profile",
            subtitle = if (isFa) "فیلتر فعلی را برای دسترسی سریع ذخیره کنید" else "Save current filters for 1-tap reuse",
            icon = Icons.Rounded.BookmarkAdd,
            colorStart = Color(0xFF14B8A6),
            colorEnd = Color(0xFF059669)
        ) {
            OutlinedTextField(
                value = newPresetName,
                onValueChange = { newPresetName = it },
                label = { Text(if (isFa) "\u0646\u0627\u0645 \u067e\u0631\u0648\u0641\u0627\u06cc\u0644 (\u0645\u062b\u0644\u0627\u064b DE Reality)" else "Profile name (e.g. DE Reality)", fontSize = 10.5.sp) },
                singleLine = true,
                shape = RoundedCornerShape(13.dp),
                modifier = Modifier.fillMaxWidth(),
                colors = kpcSculptedTextFieldColors(Color(0xFF14B8A6))
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                KpcSculptedSecondaryButton(
                    label = if (isFa) "\u0627\u0646\u0635\u0631\u0627\u0641" else "Cancel",
                    accent = S3D.textMuted,
                    modifier = Modifier.weight(1f),
                    onClick = { showSavePresetDialog = false }
                )
                KpcSculptedPrimaryButton(
                    label = if (isFa) "\u0630\u062e\u06cc\u0631\u0647" else "Save",
                    icon = Icons.Rounded.Check,
                    colorStart = Color(0xFF14B8A6),
                    colorEnd = Color(0xFF059669),
                    modifier = Modifier.weight(1.2f)
                ) {
                    val t = newPresetName.trim().ifBlank { searchQuery.ifBlank { "Custom" } }
                    val newItem = SavedFinderPreset("p_${System.currentTimeMillis()}", t, searchQuery, selectedProtocols, selectedCountry)
                    val updated = (savedPresets + newItem).takeLast(12)
                    savedPresets = updated
                    FreeConfigFinderEngine.savePresets(context, updated)
                    showSavePresetDialog = false
                }
            }
        }
    }
}