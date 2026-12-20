package com.example.vpnclient.ui

import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.vpnclient.parser.ConfigGenerator

@Composable
fun RoutingSettingsDialog(
    onDismiss: () -> Unit,
    onSaved: () -> Unit
) {
    val context = LocalContext.current
  val isFa = AppTheme.isFa
    val prefs = remember { context.getSharedPreferences("ngozar_settings_prefs", Context.MODE_PRIVATE) }

    var domainStrategy by remember {
        mutableStateOf(prefs.getString("routing_domain_strategy", "IPIfNonMatch") ?: "IPIfNonMatch")
    }
    var blockUdp443 by remember {
        mutableStateOf(prefs.getBoolean("routing_udp_443_block", true))
    }
    var blockAds by remember {
        mutableStateOf(prefs.getBoolean("routing_block_ads", false))
    }
    var googleGeosite by remember {
        mutableStateOf(prefs.getBoolean("routing_geosite_google", true))
    }
    var privateGeoip by remember {
        mutableStateOf(prefs.getBoolean("routing_geoip_private", true))
    }
    var privateGeosite by remember {
        mutableStateOf(prefs.getBoolean("routing_geosite_private", true))
    }

    val strategies = listOf("AsIs", "IPIfNonMatch", "IPOnDemand")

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
                    .padding(18.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.SpaceBetween
            ) {
                // Header
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (isFa) "تنظیمات مسیریابی (Routing)" else "Routing Setting",
                        color = AppTheme.GrayLight,
                        fontWeight = FontWeight.Bold,
                        fontSize = 16.sp
                    )
                    IconButton(onClick = onDismiss, modifier = Modifier.size(28.dp)) {
                        Icon(Icons.Default.Close, contentDescription = "Close", tint = AppTheme.GrayMuted)
                    }
                }

                HorizontalDivider(color = AppTheme.BorderSubtle, modifier = Modifier.padding(vertical = 12.dp))

                // 1. Domain Strategy Section
                Text(
                    text = if (isFa) "استراتژی دامنه (Domain Strategy)" else "Domain Strategy",
                    color = Color(0xFF14B8A6),
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.5.sp
                )
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    strategies.forEach { strategy ->
                        val selected = domainStrategy == strategy
                        Surface(
                            color = if (selected) Color(0xFF024F4D) else AppTheme.SurfaceDark,
                            shape = RoundedCornerShape(8.dp),
                            border = androidx.compose.foundation.BorderStroke(
                                1.dp,
                                if (selected) Color(0xFF14B8A6) else AppTheme.BorderSubtle
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .clickable {
                                    domainStrategy = strategy
                                    com.example.vpnclient.core.KpcToast.makeText(context, if (AppTheme.isFa) "استراتژی دامنه: $strategy ✓" else "Domain Strategy: $strategy ✓", android.widget.Toast.LENGTH_SHORT).show()
                                }
                        ) {
                            Text(
                                text = strategy,
                                color = if (selected) Color.White else AppTheme.GrayMuted,
                                fontSize = 11.sp,
                                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                modifier = Modifier
                                    .padding(vertical = 10.dp)
                                    .fillMaxWidth(),
                                textAlign = androidx.compose.ui.text.style.TextAlign.Center
                            )
                        }
                    }
                }
                Spacer(modifier = Modifier.height(18.dp))
                // 2. Routing Rules Section
                Text(
                    text = if (isFa) "قوانین مسیریابی (Routing Rules)" else "Routing Rules",
                    color = Color(0xFF14B8A6),
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.5.sp
                )
                Spacer(modifier = Modifier.height(8.dp))
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(AppTheme.SurfaceDark)
                        .border(1.dp, AppTheme.BorderSubtle, RoundedCornerShape(10.dp))
                        .padding(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    // Rule A: UDP 443 [block]
                    RoutingRuleItemRow(
                        title = if (isFa) "مسدودسازی UDP 443 (QUIC)" else "UDP 443",
                        tagBadge = "[block]",
                        badgeColor = Color(0xFFFF5252),
                        checked = blockUdp443,
                        onCheckedChange = { blockUdp443 = it }
                    )
                    HorizontalDivider(color = AppTheme.BorderSubtle, thickness = 0.6.dp)

                    // Rule A2: AdBlock {geosite:category-ads-all} [block]
                    RoutingRuleItemRow(
                        title = if (isFa) "مسدودسازی تبلیغات {category-ads-all}" else "AdBlock {category-ads-all}",
                        tagBadge = "[block]",
                        badgeColor = Color(0xFFF59E0B),
                        checked = blockAds,
                        onCheckedChange = { blockAds = it }
                    )
                    HorizontalDivider(color = AppTheme.BorderSubtle, thickness = 0.6.dp)

                    // Rule B: Google {geosite:google}
                    RoutingRuleItemRow(
                        title = if (isFa) "گوگل {geosite:google}" else "Google {geosite:google}",
                        tagBadge = "[proxy]",
                        badgeColor = Color(0xFF2DD4BF),
                        checked = googleGeosite,
                        onCheckedChange = { googleGeosite = it }
                    )
                    HorizontalDivider(color = AppTheme.BorderSubtle, thickness = 0.6.dp)

                    // Rule C: IP {geoip:private}
                    RoutingRuleItemRow(
                        title = if (isFa) "آی‌پی محلی {geoip:private}" else "IP {geoip:private}",
                        tagBadge = "[direct]",
                        badgeColor = Color(0xFF00E676),
                        checked = privateGeoip,
                        onCheckedChange = { privateGeoip = it }
                    )
                    HorizontalDivider(color = AppTheme.BorderSubtle, thickness = 0.6.dp)

                    // Rule D: {geosite:private}
                    RoutingRuleItemRow(
                        title = if (isFa) "دامنه محلی {geosite:private}" else "{geosite:private}",
                        tagBadge = "[direct]",
                        badgeColor = Color(0xFF00E676),
                        checked = privateGeosite,
                        onCheckedChange = { privateGeosite = it }
                    )
                }

                Spacer(modifier = Modifier.height(18.dp))

                // Save & Cancel Buttons
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Button(
                        onClick = onDismiss,
                        colors = ButtonDefaults.buttonColors(containerColor = AppTheme.SurfaceHover),
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Text(if (isFa) "انصراف" else "Cancel", color = AppTheme.GrayMuted, fontWeight = FontWeight.SemiBold)
                    }
                    Button(
                        onClick = {
                            prefs.edit()
                                .putString("routing_domain_strategy", domainStrategy)
                                .putBoolean("routing_udp_443_block", blockUdp443)
                                .putBoolean("routing_block_ads", blockAds)
                                .putBoolean("routing_geosite_google", googleGeosite)
                                .putBoolean("routing_geoip_private", privateGeoip)
                                .putBoolean("routing_geosite_private", privateGeosite)
                                .apply()
                            ConfigGenerator.syncRoutingPrefs(context)
                            onSaved()
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF024F4D)),
                        modifier = Modifier.weight(1.3f),
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Text(if (isFa) "ذخیره" else "Save", color = Color.White, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }
}

@Composable
private fun RoutingRuleItemRow(
    title: String,
    tagBadge: String,
    badgeColor: Color,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.weight(1f)
        ) {
            Text(
                text = title,
                color = AppTheme.GrayLight,
                fontSize = 12.5.sp,
                fontWeight = FontWeight.Medium,
                fontFamily = FontFamily.Monospace
            )
            Spacer(modifier = Modifier.width(8.dp))
            Surface(
                color = badgeColor.copy(alpha = 0.14f),
                shape = RoundedCornerShape(5.dp),
                border = androidx.compose.foundation.BorderStroke(0.8.dp, badgeColor.copy(alpha = 0.45f))
            ) {
                Text(
                    text = tagBadge,
                    color = badgeColor,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                )
            }
        }
        val context = LocalContext.current
  val isFa = AppTheme.isFa
        Switch(
            checked = checked,
            onCheckedChange = {
                onCheckedChange(it)
                com.example.vpnclient.core.KpcToast.makeText(context, if (AppTheme.isFa) "$title $tagBadge: ${if (it) "روشن" else "خاموش"} ✓" else "$title $tagBadge: ${if (it) "ON" else "OFF"} ✓", android.widget.Toast.LENGTH_SHORT).show()
            },
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color.White,
                checkedTrackColor = Color(0xFF024F4D)
            )
        )
    }
}
