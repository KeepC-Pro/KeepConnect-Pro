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
import androidx.compose.material.icons.rounded.*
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
        KpcSculptedBackdrop {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                KpcSculptedHeaderCard(
                    title = if (isFa) "تنظیمات مسیریابی (Routing)" else "Routing Setting",
                    subtitle = if (isFa) "استراتژی دامنه و قوانین هوشمند ترافیک" else "Domain strategy & traffic routing rules",
                    icon = Icons.Rounded.Lan,
                    colorStart = Color(0xFF14B8A6),
                    colorEnd = Color(0xFF0F766E),
                    onDismiss = onDismiss
                )

                Column(
                    modifier = Modifier
                        .weight(1f)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    // Card 1: Domain Strategy
                    Settings3DCard(accent = Color(0xFF06B6D4)) {
                        Settings3DSectionHeader(
                            title = if (isFa) "استراتژی دامنه (Domain Strategy)" else "Domain Strategy",
                            subtitle = if (isFa) "نحوه تطبیق دامنه‌ها و آی‌پی‌ها در هسته" else "How hostnames & IPs match routing rules",
                            icon = Icons.Rounded.Dns,
                            colorStart = Color(0xFF06B6D4),
                            colorEnd = Color(0xFF0284C7)
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            strategies.forEach { strategy ->
                                Settings3DKeycap(
                                    label = strategy,
                                    selected = domainStrategy == strategy,
                                    accentStart = Color(0xFF14B8A6),
                                    accentEnd = Color(0xFF0F766E),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    domainStrategy = strategy
                                    com.example.vpnclient.core.KpcToast.makeText(
                                        context,
                                        if (AppTheme.isFa) "استراتژی دامنه: $strategy ✓" else "Domain Strategy: $strategy ✓",
                                        android.widget.Toast.LENGTH_SHORT
                                    ).show()
                                }
                            }
                        }
                    }

                    // Card 2: Routing Rules
                    Settings3DCard(accent = Color(0xFF14B8A6)) {
                        Settings3DSectionHeader(
                            title = if (isFa) "قوانین مسیریابی (Routing Rules)" else "Routing Rules",
                            subtitle = if (isFa) "کنترل QUIC، تبلیغات، گوگل و شبکه داخلی" else "Control QUIC, AdBlock, Google & private LAN",
                            icon = Icons.Rounded.Rule,
                            colorStart = Color(0xFF14B8A6),
                            colorEnd = Color(0xFF059669)
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            RoutingRuleItemRow(
                                title = if (isFa) "مسدودسازی UDP 443 (QUIC)" else "UDP 443",
                                tagBadge = "[block]",
                                badgeColor = Color(0xFFFF5252),
                                checked = blockUdp443,
                                onCheckedChange = { blockUdp443 = it }
                            )
                            Settings3DSubDivider()
                            RoutingRuleItemRow(
                                title = if (isFa) "مسدودسازی تبلیغات {category-ads-all}" else "AdBlock {category-ads-all}",
                                tagBadge = "[block]",
                                badgeColor = Color(0xFFF59E0B),
                                checked = blockAds,
                                onCheckedChange = { blockAds = it }
                            )
                            Settings3DSubDivider()
                            RoutingRuleItemRow(
                                title = if (isFa) "گوگل {geosite:google}" else "Google {geosite:google}",
                                tagBadge = "[proxy]",
                                badgeColor = Color(0xFF2DD4BF),
                                checked = googleGeosite,
                                onCheckedChange = { googleGeosite = it }
                            )
                            Settings3DSubDivider()
                            RoutingRuleItemRow(
                                title = if (isFa) "آی‌پی محلی {geoip:private}" else "IP {geoip:private}",
                                tagBadge = "[direct]",
                                badgeColor = Color(0xFF10B981),
                                checked = privateGeoip,
                                onCheckedChange = { privateGeoip = it }
                            )
                            Settings3DSubDivider()
                            RoutingRuleItemRow(
                                title = if (isFa) "دامنه محلی {geosite:private}" else "{geosite:private}",
                                tagBadge = "[direct]",
                                badgeColor = Color(0xFF10B981),
                                checked = privateGeosite,
                                onCheckedChange = { privateGeosite = it }
                            )
                        }
                    }
                }

                // Bottom Save & Cancel Bar
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    KpcSculptedSecondaryButton(
                        label = if (isFa) "انصراف" else "Cancel",
                        accent = S3D.textMuted,
                        modifier = Modifier.weight(1f),
                        onClick = onDismiss
                    )
                    KpcSculptedPrimaryButton(
                        label = if (isFa) "ذخیره تنظیمات" else "Save",
                        icon = Icons.Rounded.Check,
                        colorStart = Color(0xFF14B8A6),
                        colorEnd = Color(0xFF059669),
                        modifier = Modifier.weight(1.35f)
                    ) {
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
    val context = LocalContext.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(
                if (checked) badgeColor.copy(alpha = if (AppTheme.isLight) 0.08f else 0.10f)
                else Color.Transparent
            )
            .clickable {
                val next = !checked
                onCheckedChange(next)
                com.example.vpnclient.core.KpcToast.makeText(
                    context,
                    if (AppTheme.isFa) "$title $tagBadge: ${if (next) "روشن" else "خاموش"} ✓" else "$title $tagBadge: ${if (next) "ON" else "OFF"} ✓",
                    android.widget.Toast.LENGTH_SHORT
                ).show()
            }
            .padding(horizontal = 8.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(
            modifier = Modifier.weight(1f).padding(end = 10.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(
                text = title,
                color = S3D.textPrimary,
                fontSize = 12.2.sp,
                fontWeight = FontWeight.Bold
            )
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .background(badgeColor.copy(alpha = 0.15f))
                    .border(0.75.dp, badgeColor.copy(alpha = 0.45f), RoundedCornerShape(6.dp))
                    .padding(horizontal = 7.dp, vertical = 2.dp)
            ) {
                Text(
                    text = tagBadge,
                    color = badgeColor,
                    fontSize = 9.5.sp,
                    fontWeight = FontWeight.ExtraBold,
                    fontFamily = FontFamily.Monospace
                )
            }
        }
        Settings3DSwitch(
            checked = checked,
            accentStart = badgeColor,
            accentEnd = badgeColor.copy(alpha = 0.78f),
            onCheckedChange = {
                onCheckedChange(it)
                com.example.vpnclient.core.KpcToast.makeText(
                    context,
                    if (AppTheme.isFa) "$title $tagBadge: ${if (it) "روشن" else "خاموش"} ✓" else "$title $tagBadge: ${if (it) "ON" else "OFF"} ✓",
                    android.widget.Toast.LENGTH_SHORT
                ).show()
            }
        )
    }
}
