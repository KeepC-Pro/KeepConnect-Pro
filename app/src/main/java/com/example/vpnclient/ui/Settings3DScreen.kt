package com.example.vpnclient.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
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
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.vpnclient.core.CoreBridge
import com.example.vpnclient.core.GpsSpoofManager
import com.example.vpnclient.core.KpcToast
import com.example.vpnclient.core.TunnelMonitorEngine
import com.example.vpnclient.core.WifiShareProxyServer
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.service.ServiceMode
import com.example.vpnclient.service.TunnelVpnService
import java.util.Locale

// ==================== 3D PALETTE TOKENS ====================
private object S3D {
    val cyan = Color(0xFF06B6D4)
    val teal = Color(0xFF14B8A6)
    val emerald = Color(0xFF10B981)
    val indigo = Color(0xFF6366F1)
    val violet = Color(0xFF8B5CF6)
    val amber = Color(0xFFF59E0B)
    val coral = Color(0xFFF97316)

    val bgTop: Color get() = when {
        AppTheme.isKeepTheme -> Color.Transparent
        AppTheme.isLight -> Color(0xFFEEF3F8)
        else -> Color(0xFF060A13)
    }
    val bgBottom: Color get() = when {
        AppTheme.isKeepTheme -> Color.Transparent
        AppTheme.isLight -> Color(0xFFE3EAF2)
        else -> Color(0xFF0B1220)
    }

    val cardFaceTop: Color get() = when {
        AppTheme.isKeepTheme -> Color(0xEA1D1442)
        AppTheme.isLight -> Color(0xFFFFFFFF)
        else -> Color(0xFF151E30)
    }
    val cardFaceBottom: Color get() = when {
        AppTheme.isKeepTheme -> Color(0xEA100B29)
        AppTheme.isLight -> Color(0xFFF3F7FC)
        else -> Color(0xFF0C1220)
    }
    val cardBaseDepth: Color get() = when {
        AppTheme.isKeepTheme -> KeepThemePalette.CardDepthLip
        AppTheme.isLight -> Color(0xFFC8D4E3)
        else -> Color(0xFF03060C)
    }
    val cardSpecularTop: Color get() = when {
        AppTheme.isKeepTheme -> KeepThemePalette.SacredGold.copy(alpha = 0.42f)
        AppTheme.isLight -> Color(0xFFFFFFFF)
        else -> Color(0x38FFFFFF)
    }
    val cardSpecularBottom: Color get() = when {
        AppTheme.isKeepTheme -> Color(0x99000000)
        AppTheme.isLight -> Color(0x2864748B)
        else -> Color(0x88000000)
    }

    val wellBg: Color get() = when {
        AppTheme.isKeepTheme -> Color(0xD90A061C)
        AppTheme.isLight -> Color(0xFFE6EEF6)
        else -> Color(0xFF080D18)
    }
    val wellBorderTop: Color get() = when {
        AppTheme.isKeepTheme -> Color(0x77000000)
        AppTheme.isLight -> Color(0x4064748B)
        else -> Color(0x66000000)
    }
    val wellBorderBottom: Color get() = when {
        AppTheme.isKeepTheme -> KeepThemePalette.BorderAmethyst.copy(alpha = 0.72f)
        AppTheme.isLight -> Color(0xCCFFFFFF)
        else -> Color(0x22FFFFFF)
    }

    val textPrimary: Color get() = when {
        AppTheme.isKeepTheme -> KeepThemePalette.StarlightText
        AppTheme.isLight -> Color(0xFF0F172A)
        else -> Color(0xFFF1F5F9)
    }
    val textMuted: Color get() = when {
        AppTheme.isKeepTheme -> KeepThemePalette.LavenderMuted
        AppTheme.isLight -> Color(0xFF52627A)
        else -> Color(0xFF8FA3BF)
    }
}

// ==================== 3D REUSABLE PRIMITIVES ====================

@Composable
private fun Settings3DCard(
    accent: Color,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit
) {
    val shape = RoundedCornerShape(20.dp)
    Box(
        modifier = modifier
            .fillMaxWidth()
            .shadow(
                elevation = if (AppTheme.isLight) 10.dp else 16.dp,
                shape = shape,
                ambientColor = if (AppTheme.isLight) Color(0x55334155) else accent.copy(alpha = 0.25f),
                spotColor = if (AppTheme.isLight) Color(0x66334155) else Color(0xCC000000)
            )
            // Extruded 3D bottom lip
            .clip(shape)
            .background(S3D.cardBaseDepth)
            .padding(bottom = 3.5.dp)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(shape)
                .background(Brush.verticalGradient(listOf(S3D.cardFaceTop, S3D.cardFaceBottom)))
                .border(
                    width = 1.dp,
                    brush = Brush.verticalGradient(
                        listOf(
                            S3D.cardSpecularTop,
                            accent.copy(alpha = if (AppTheme.isLight) 0.16f else 0.22f),
                            S3D.cardSpecularBottom
                        )
                    ),
                    shape = shape
                )
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            content = content
        )
    }
}

@Composable
private fun Settings3DIconOrb(
    icon: ImageVector,
    colorStart: Color,
    colorEnd: Color,
    size: Dp = 34.dp,
    iconSize: Dp = 18.dp
) {
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .size(size)
            .shadow(
                elevation = 8.dp,
                shape = RoundedCornerShape(11.dp),
                ambientColor = colorStart.copy(alpha = 0.5f),
                spotColor = colorEnd.copy(alpha = 0.6f)
            )
            .clip(RoundedCornerShape(11.dp))
            .background(Brush.linearGradient(listOf(colorStart, colorEnd)))
            .border(
                width = 0.9.dp,
                brush = Brush.verticalGradient(listOf(Color.White.copy(alpha = 0.65f), Color.Transparent)),
                shape = RoundedCornerShape(11.dp)
            )
    ) {
        // Top-left 3D specular gloss dome
        Canvas(modifier = Modifier.fillMaxSize()) {
            drawOval(
                brush = Brush.verticalGradient(
                    colors = listOf(Color.White.copy(alpha = 0.34f), Color.Transparent)
                ),
                topLeft = Offset(this.size.width * 0.14f, this.size.height * 0.06f),
                size = Size(this.size.width * 0.72f, this.size.height * 0.42f)
            )
        }
        Icon(imageVector = icon, contentDescription = null, tint = Color.White, modifier = Modifier.size(iconSize))
    }
}

@Composable
private fun Settings3DSectionHeader(
    title: String,
    subtitle: String,
    icon: ImageVector,
    colorStart: Color,
    colorEnd: Color
) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 2.dp, vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Settings3DIconOrb(icon = icon, colorStart = colorStart, colorEnd = colorEnd, size = 32.dp, iconSize = 17.dp)
        Column(modifier = Modifier.weight(1f)) {
            Text(text = title, color = S3D.textPrimary, fontSize = 13.5.sp, fontWeight = FontWeight.Black)
            if (subtitle.isNotBlank()) {
                Text(text = subtitle, color = S3D.textMuted, fontSize = 9.8.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}

@Composable
private fun Settings3DSwitch(
    checked: Boolean,
    accentStart: Color,
    accentEnd: Color,
    onCheckedChange: (Boolean) -> Unit
) {
    val haptic = LocalHapticFeedback.current
    val thumbOffset by animateDpAsState(
        targetValue = if (checked) 22.dp else 2.dp,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMediumLow),
        label = "s3dThumb"
    )
    val trackBorder by animateColorAsState(
        targetValue = if (checked) accentStart.copy(alpha = 0.75f) else (if (AppTheme.isLight) Color(0xFFCBD5E1) else Color(0xFF28344B)),
        animationSpec = tween(220),
        label = "s3dTrackBorder"
    )

    Box(
        modifier = Modifier
            .width(48.dp)
            .height(28.dp)
            .shadow(
                elevation = if (checked) 6.dp else 1.dp,
                shape = CircleShape,
                ambientColor = accentStart.copy(alpha = 0.45f),
                spotColor = accentEnd.copy(alpha = 0.55f)
            )
            .clip(CircleShape)
            .background(
                if (checked) Brush.horizontalGradient(listOf(accentStart, accentEnd))
                else Brush.verticalGradient(listOf(S3D.wellBg, if (AppTheme.isLight) Color(0xFFDCE5F0) else Color(0xFF101828)))
            )
            .border(1.dp, trackBorder, CircleShape)
            .clickable {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onCheckedChange(!checked)
            }
            .padding(2.dp),
        contentAlignment = Alignment.CenterStart
    ) {
        // Glossy 3D sphere knob
        Box(
            modifier = Modifier
                .offset(x = thumbOffset)
                .size(22.dp)
                .shadow(4.dp, CircleShape)
                .clip(CircleShape)
                .background(
                    Brush.radialGradient(
                        colors = listOf(
                            Color.White,
                            if (checked) Color(0xFFE2FBF8) else Color(0xFFCBD5E1)
                        ),
                        center = Offset(14f, 12f),
                        radius = 38f
                    )
                )
                .border(0.7.dp, Color.White.copy(alpha = 0.85f), CircleShape)
        )
    }
}

@Composable
private fun Settings3DToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    icon: ImageVector,
    accentStart: Color,
    accentEnd: Color,
    titleColor: Color = S3D.textPrimary,
    onToggle: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(13.dp))
            .background(
                if (checked) accentStart.copy(alpha = if (AppTheme.isLight) 0.08f else 0.10f)
                else Color.Transparent
            )
            .clickable { onToggle(!checked) }
            .padding(horizontal = 8.dp, vertical = 7.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(
            modifier = Modifier.weight(1f).padding(end = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(30.dp)
                    .clip(RoundedCornerShape(9.dp))
                    .background(
                        if (checked) Brush.linearGradient(listOf(accentStart.copy(alpha = 0.25f), accentEnd.copy(alpha = 0.18f)))
                        else Brush.linearGradient(listOf(S3D.wellBg, S3D.wellBg))
                    )
                    .border(
                        0.8.dp,
                        if (checked) accentStart.copy(alpha = 0.55f) else S3D.wellBorderBottom,
                        RoundedCornerShape(9.dp)
                    )
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = if (checked) accentStart else S3D.textMuted,
                    modifier = Modifier.size(16.dp)
                )
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(text = title, color = titleColor, fontSize = 12.6.sp, fontWeight = FontWeight.Bold)
                if (subtitle.isNotBlank()) {
                    Text(text = subtitle, color = S3D.textMuted, fontSize = 10.sp, lineHeight = 13.5.sp)
                }
            }
        }
        Settings3DSwitch(checked = checked, accentStart = accentStart, accentEnd = accentEnd, onCheckedChange = onToggle)
    }
}

@Composable
private fun Settings3DKeycap(
    label: String,
    subLabel: String = "",
    selected: Boolean,
    accentStart: Color,
    accentEnd: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val haptic = LocalHapticFeedback.current
    val shape = RoundedCornerShape(11.dp)
    val depthPad by animateDpAsState(targetValue = if (selected) 1.dp else 3.dp, animationSpec = tween(140), label = "keyDepth")
    Box(
        modifier = modifier
            .shadow(
                elevation = if (selected) 7.dp else 2.dp,
                shape = shape,
                ambientColor = if (selected) accentStart.copy(alpha = 0.55f) else Color.Black.copy(alpha = 0.2f)
            )
            .clip(shape)
            .background(if (selected) accentEnd.copy(alpha = 0.8f) else S3D.cardBaseDepth)
            .padding(bottom = depthPad)
            .clickable {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onClick()
            }
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(shape)
                .background(
                    if (selected) Brush.linearGradient(listOf(accentStart, accentEnd))
                    else Brush.verticalGradient(listOf(S3D.cardFaceTop, S3D.wellBg))
                )
                .border(
                    width = 0.9.dp,
                    brush = Brush.verticalGradient(
                        if (selected) listOf(Color.White.copy(alpha = 0.55f), Color.Transparent)
                        else listOf(S3D.cardSpecularTop, S3D.cardSpecularBottom)
                    ),
                    shape = shape
                )
                .padding(horizontal = 6.dp, vertical = 7.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Text(
                text = label,
                color = if (selected) Color.White else S3D.textPrimary,
                fontSize = 10.8.sp,
                fontWeight = if (selected) FontWeight.Black else FontWeight.Bold,
                fontFamily = if (label.all { it.isDigit() }) FontFamily.Monospace else FontFamily.Default,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (subLabel.isNotBlank()) {
                Text(
                    text = subLabel,
                    color = if (selected) Color.White.copy(alpha = 0.85f) else S3D.textMuted,
                    fontSize = 8.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1
                )
            }
        }
    }
}

@Composable
private fun Settings3DSubDivider() {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(1.dp)
            .background(
                Brush.horizontalGradient(
                    listOf(
                        Color.Transparent,
                        if (AppTheme.isLight) Color(0x3364748B) else Color(0x28FFFFFF),
                        Color.Transparent
                    )
                )
            )
    )
}

// ==================== 3D INTERACTIVE MTU CONTROL DECK ====================
@Composable
private fun Settings3DMtuDeck(
    isFa: Boolean,
    title: String,
    mtuValue: Float,
    onApplyMtu: (Int, Boolean) -> Unit
) {
    val curMtu = mtuValue.toInt().coerceIn(1280, 1500)
    var sliderMtu by remember(curMtu) { mutableFloatStateOf(curMtu.toFloat()) }
    var mtuInputText by remember(curMtu) { mutableStateOf(curMtu.toString()) }
    val displayMtu = sliderMtu.toInt().coerceIn(1280, 1500)

    val profileTag = when {
        displayMtu <= 1280 -> if (isFa) "امن • WireGuard / ضد قطعی" else "Safe • WireGuard / Anti-Frag"
        displayMtu <= 1360 -> if (isFa) "بهینه شبکه موبایل 4G/5G" else "Mobile 4G/5G Optimal"
        displayMtu <= 1420 -> if (isFa) "متعادل • تانل استاندارد" else "Balanced • Standard Tunnel"
        displayMtu >= 1492 -> if (isFa) "حداکثر سرعت Wi-Fi" else "Max Wi-Fi Throughput"
        else -> if (isFa) "تنظیم دستی سفارشی" else "Custom Tuned"
    }

    val frac = ((displayMtu - 1280f) / (1500f - 1280f)).coerceIn(0f, 1f)
    val gaugeGlow = when {
        displayMtu <= 1320 -> S3D.emerald
        displayMtu <= 1420 -> S3D.cyan
        else -> S3D.violet
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(S3D.wellBg)
            .border(
                width = 1.dp,
                brush = Brush.verticalGradient(listOf(S3D.wellBorderTop, S3D.wellBorderBottom)),
                shape = RoundedCornerShape(16.dp)
            )
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Header + 3D Glowing Readout Capsule
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.weight(1f)
            ) {
                Settings3DIconOrb(
                    icon = Icons.Rounded.Straighten,
                    colorStart = S3D.cyan,
                    colorEnd = S3D.indigo,
                    size = 30.dp,
                    iconSize = 16.dp
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(text = title, color = S3D.textPrimary, fontSize = 12.2.sp, fontWeight = FontWeight.ExtraBold)
                    Text(text = profileTag, color = gaugeGlow, fontSize = 9.5.sp, fontWeight = FontWeight.Bold)
                }
            }
            // 3D Live Byte Capsule
            Box(
                modifier = Modifier
                    .shadow(6.dp, RoundedCornerShape(10.dp), ambientColor = gaugeGlow.copy(alpha = 0.55f))
                    .clip(RoundedCornerShape(10.dp))
                    .background(Brush.linearGradient(listOf(gaugeGlow, S3D.indigo)))
                    .border(0.8.dp, Color.White.copy(alpha = 0.45f), RoundedCornerShape(10.dp))
                    .padding(horizontal = 10.dp, vertical = 5.dp)
            ) {
                Text(
                    text = "$displayMtu B",
                    color = Color.White,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Black,
                    fontFamily = FontFamily.Monospace
                )
            }
        }

        // Visual 3D Gradient Packet Bar + Interactive Slider
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Box(modifier = Modifier.fillMaxWidth().height(10.dp), contentAlignment = Alignment.Center) {
                Canvas(modifier = Modifier.fillMaxWidth().height(7.dp)) {
                    val r = CornerRadius(size.height / 2f, size.height / 2f)
                    drawRoundRect(
                        color = if (AppTheme.isLight) Color(0xFFCBD5E1) else Color(0xFF1E293B),
                        cornerRadius = r
                    )
                    drawRoundRect(
                        brush = Brush.horizontalGradient(listOf(S3D.emerald, S3D.cyan, S3D.violet)),
                        size = Size(size.width * frac.coerceAtLeast(0.03f), size.height),
                        cornerRadius = r
                    )
                }
            }
            Slider(
                value = sliderMtu,
                onValueChange = { raw ->
                    val snapped = raw.toInt().coerceIn(1280, 1500)
                    sliderMtu = snapped.toFloat()
                    mtuInputText = snapped.toString()
                },
                onValueChangeFinished = {
                    onApplyMtu(sliderMtu.toInt().coerceIn(1280, 1500), true)
                },
                valueRange = 1280f..1500f,
                colors = SliderDefaults.colors(
                    thumbColor = Color.White,
                    activeTrackColor = Color.Transparent,
                    inactiveTrackColor = Color.Transparent
                ),
                modifier = Modifier.fillMaxWidth().height(26.dp)
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("1280", color = S3D.textMuted, fontSize = 8.5.sp, fontFamily = FontFamily.Monospace)
                Text("1360", color = S3D.textMuted, fontSize = 8.5.sp, fontFamily = FontFamily.Monospace)
                Text("1420", color = S3D.textMuted, fontSize = 8.5.sp, fontFamily = FontFamily.Monospace)
                Text("1500", color = S3D.textMuted, fontSize = 8.5.sp, fontFamily = FontFamily.Monospace)
            }
        }

        // 5 Tactile 3D Preset Keycaps
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf(
                1280 to "WG",
                1360 to "4G",
                1400 to "LTE",
                1420 to "STD",
                1500 to "MAX"
            ).forEach { (preset, tag) ->
                val isSel = displayMtu == preset
                Settings3DKeycap(
                    label = preset.toString(),
                    subLabel = tag,
                    selected = isSel,
                    accentStart = S3D.cyan,
                    accentEnd = S3D.indigo,
                    modifier = Modifier.weight(1f)
                ) {
                    sliderMtu = preset.toFloat()
                    mtuInputText = preset.toString()
                    onApplyMtu(preset, true)
                }
            }
        }

        // Clean Spacious Fine-Tune Stepper + Direct Input Bar (No squished labels!)
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Settings3DKeycap(
                label = "−10",
                selected = false,
                accentStart = S3D.cyan,
                accentEnd = S3D.indigo,
                modifier = Modifier.width(44.dp)
            ) {
                val n = (displayMtu - 10).coerceIn(1280, 1500)
                sliderMtu = n.toFloat(); mtuInputText = n.toString()
                onApplyMtu(n, true)
            }
            Settings3DKeycap(
                label = "−1",
                selected = false,
                accentStart = S3D.cyan,
                accentEnd = S3D.indigo,
                modifier = Modifier.width(38.dp)
            ) {
                val n = (displayMtu - 1).coerceIn(1280, 1500)
                sliderMtu = n.toFloat(); mtuInputText = n.toString()
                onApplyMtu(n, true)
            }
            // Centered clean recessed numeric field
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .weight(1f)
                    .height(36.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(S3D.cardFaceTop)
                    .border(1.dp, gaugeGlow.copy(alpha = 0.6f), RoundedCornerShape(10.dp))
                    .padding(horizontal = 8.dp)
            ) {
                BasicTextField(
                    value = mtuInputText,
                    onValueChange = { raw ->
                        val digits = raw.filter { it.isDigit() }.take(4)
                        mtuInputText = digits
                        val num = digits.toIntOrNull()
                        if (num != null && num in 1280..1500) {
                            sliderMtu = num.toFloat()
                            onApplyMtu(num, false)
                        }
                    },
                    singleLine = true,
                    textStyle = TextStyle(
                        color = gaugeGlow,
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.Black,
                        fontFamily = FontFamily.Monospace,
                        textAlign = TextAlign.Center
                    ),
                    cursorBrush = SolidColor(gaugeGlow),
                    modifier = Modifier.fillMaxWidth()
                )
            }
            Settings3DKeycap(
                label = "+1",
                selected = false,
                accentStart = S3D.cyan,
                accentEnd = S3D.indigo,
                modifier = Modifier.width(38.dp)
            ) {
                val n = (displayMtu + 1).coerceIn(1280, 1500)
                sliderMtu = n.toFloat(); mtuInputText = n.toString()
                onApplyMtu(n, true)
            }
            Settings3DKeycap(
                label = "+10",
                selected = false,
                accentStart = S3D.cyan,
                accentEnd = S3D.indigo,
                modifier = Modifier.width(44.dp)
            ) {
                val n = (displayMtu + 10).coerceIn(1280, 1500)
                sliderMtu = n.toFloat(); mtuInputText = n.toString()
                onApplyMtu(n, true)
            }
            Settings3DKeycap(
                label = if (isFa) "ثبت" else "Set",
                selected = true,
                accentStart = S3D.emerald,
                accentEnd = S3D.teal,
                modifier = Modifier.width(48.dp)
            ) {
                val target = (mtuInputText.toIntOrNull() ?: displayMtu).coerceIn(1280, 1500)
                sliderMtu = target.toFloat(); mtuInputText = target.toString()
                onApplyMtu(target, true)
            }
        }
    }
}

// ==================== 3D SETTINGS SAVED NOTIFICATION BANNER ====================
@Composable
fun Settings3DNotificationBanner(
    message: String?,
    seq: Int,
    isFa: Boolean,
    modifier: Modifier = Modifier,
    onDismiss: () -> Unit = {}
) {
    // Animate remaining-time bar smoothly whenever seq changes
    var progressTarget by remember { mutableFloatStateOf(1f) }
    LaunchedEffect(seq, message) {
        if (message != null) {
            progressTarget = 1f
            kotlinx.coroutines.delay(40)
            progressTarget = 0f
        }
    }
    val barFraction by animateFloatAsState(
        targetValue = progressTarget,
        animationSpec = if (progressTarget == 1f) tween(0) else tween(1750, easing = LinearEasing),
        label = "notifBar"
    )
    val badgePop by animateFloatAsState(
        targetValue = if (message != null) 1f else 0.4f,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMedium),
        label = "notifOrbPop"
    )

    AnimatedVisibility(
        visible = message != null,
        enter = slideInVertically(
            initialOffsetY = { it / 2 },
            animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMediumLow)
        ) + fadeIn(tween(150)) + scaleIn(initialScale = 0.90f, animationSpec = tween(170)),
        exit = slideOutVertically(
            targetOffsetY = { it / 2 },
            animationSpec = tween(180, easing = FastOutSlowInEasing)
        ) + fadeOut(tween(160)) + scaleOut(targetScale = 0.92f, animationSpec = tween(160)),
        modifier = modifier
    ) {
        val raw = message.orEmpty()
        val parts = raw.split("•", limit = 2).map { it.trim() }.filter { it.isNotBlank() }
        val detailLine = if (parts.size >= 2) parts[1] else raw
        val headerLine = if (isFa) "تنظیمات اعمال شد" else "SETTING UPDATED"

        val shape = RoundedCornerShape(18.dp)
        Box(
            modifier = Modifier
                .padding(horizontal = 18.dp)
                .widthIn(min = 210.dp, max = 340.dp)
                .shadow(
                    elevation = 18.dp,
                    shape = shape,
                    ambientColor = S3D.cyan.copy(alpha = 0.55f),
                    spotColor = S3D.indigo.copy(alpha = 0.65f)
                )
                .clip(shape)
                .background(if (AppTheme.isLight) Color(0xFFCBD5E1) else Color(0xFF030712))
                .padding(bottom = 3.dp)
                .clickable { onDismiss() }
        ) {
            Column(
                modifier = Modifier
                    .clip(shape)
                    .background(
                        Brush.linearGradient(
                            when {
                                AppTheme.isKeepTheme -> listOf(Color(0xF51E1444), Color(0xF50E0924))
                                AppTheme.isLight -> listOf(Color(0xFCFFFFFF), Color(0xF5EEF6FF))
                                else -> listOf(Color(0xF5131E33), Color(0xF50A1020))
                            }
                        )
                    )
                    .border(
                        width = 1.2.dp,
                        brush = Brush.linearGradient(
                            if (AppTheme.isKeepTheme) listOf(KeepThemePalette.SacredGold, KeepThemePalette.AuroraCyan, KeepThemePalette.RoyalAmethyst)
                            else listOf(S3D.cyan, S3D.emerald, S3D.violet)
                        ),
                        shape = shape
                    )
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 13.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    // 3D Glowing Checkmark Orb
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier
                            .size(32.dp)
                            .graphicsLayer { scaleX = badgePop; scaleY = badgePop }
                            .shadow(8.dp, CircleShape, ambientColor = S3D.emerald.copy(alpha = 0.7f))
                            .clip(CircleShape)
                            .background(Brush.linearGradient(listOf(S3D.emerald, S3D.cyan)))
                            .border(1.dp, Color.White.copy(alpha = 0.7f), CircleShape)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Check,
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                    Column(modifier = Modifier.weight(1f, fill = false), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                        Text(
                            text = headerLine,
                            color = S3D.cyan,
                            fontSize = 9.sp,
                            fontWeight = FontWeight.Black,
                            letterSpacing = 0.5.sp
                        )
                        Text(
                            text = detailLine,
                            color = S3D.textPrimary,
                            fontSize = 12.2.sp,
                            fontWeight = FontWeight.ExtraBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                // Live glowing countdown progress bar along bottom bevel
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(3.dp)
                        .background(if (AppTheme.isLight) Color(0x22000000) else Color(0x22FFFFFF))
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth(barFraction.coerceIn(0f, 1f))
                            .fillMaxHeight()
                            .background(Brush.horizontalGradient(listOf(S3D.emerald, S3D.cyan, S3D.violet)))
                    )
                }
            }
        }
    }
}

// ==================== MAIN 3D SETTINGS SCREEN ====================
@Composable
fun Settings3DScreen(
    strings: Map<String, String>,
    isFa: Boolean,
    serverSearchQuery: String,
    // State values
    enableIpv6: Boolean,
    preferIpv6: Boolean,
    localDns: Boolean,
    fakeDns: Boolean,
    mtuValue: Float,
    enableSniffing: Boolean,
    bypassDomestic: Boolean,
    enableDoH: Boolean,
    killSwitchEnabled: Boolean,
    autoFailoverEnabled: Boolean,
    allowLan: Boolean,
    selectedCoreEngine: String,
    tunModeEnabled: Boolean,
    enableLocalProxy: Boolean,
    currentServiceMode: ServiceMode,
    localProxyPortText: String,
    enableMux: Boolean,
    muxConcurrencyText: String,
    muxXudpConcurrencyText: String,
    muxQuicHandling: String,
    remoteDns: String,
    domesticDns: String,
    enableFragment: Boolean,
    fragmentPackets: String,
    fragmentLength: String,
    fragmentInterval: String,
    fragmentMaxSplit: String,
    useTwoColumnLayout: Boolean,
    currentLanguage: AppLanguage,
    currentThemeMode: ThemeMode,
    autoConnect: Boolean,
    // Callbacks
    onEnableIpv6Change: (Boolean) -> Unit,
    onPreferIpv6Change: (Boolean) -> Unit,
    onLocalDnsChange: (Boolean) -> Unit,
    onFakeDnsChange: (Boolean) -> Unit,
    onMtuChange: (Float) -> Unit,
    onEnableSniffingChange: (Boolean) -> Unit,
    onBypassDomesticChange: (Boolean) -> Unit,
    onEnableDoHChange: (Boolean) -> Unit,
    onKillSwitchChange: (Boolean) -> Unit,
    onAutoFailoverChange: (Boolean) -> Unit,
    onAllowLanChange: (Boolean) -> Unit,
    onOpenWifiShare: () -> Unit,
    onOpenGpsSpoof: () -> Unit,
    onCoreEngineChange: (String) -> Unit,
    onTunModeChange: (Boolean) -> Unit,
    onEnableLocalProxyChange: (Boolean) -> Unit,
    onServiceModeChange: (ServiceMode) -> Unit,
    onLocalProxyPortChange: (String) -> Unit,
    onEnableMuxChange: (Boolean) -> Unit,
    onMuxConcurrencyChange: (String) -> Unit,
    onMuxXudpConcurrencyChange: (String) -> Unit,
    onMuxQuicHandlingChange: (String) -> Unit,
    onRemoteDnsChange: (String) -> Unit,
    onDomesticDnsChange: (String) -> Unit,
    onEnableFragmentChange: (Boolean) -> Unit,
    onFragmentPacketsChange: (String) -> Unit,
    onFragmentLengthChange: (String) -> Unit,
    onFragmentIntervalChange: (String) -> Unit,
    onFragmentMaxSplitChange: (String) -> Unit,
    onTwoColChange: (Boolean) -> Unit,
    onLanguageChange: (AppLanguage) -> Unit,
    onThemeModeChange: (ThemeMode) -> Unit,
    onAutoConnectChange: (Boolean) -> Unit,
    onReconnectIfActive: (String) -> Unit,
    onShowSavedPill: (String) -> Unit
) {
    val context = LocalContext.current
    var activeCat by remember { mutableStateOf("ALL") }

    DisposableEffect(Unit) {
        KpcToast.isSettingsOpen = true
        onDispose { KpcToast.isSettingsOpen = false }
    }

    val sq = serverSearchQuery.trim().lowercase()
    fun matchSet(vararg terms: String): Boolean {
        if (sq.isEmpty()) return true
        return terms.any { it.lowercase().contains(sq) }
    }

    val showEnableIpv6 = matchSet("enable ipv6", "ipv6", strings["enable_ipv6"] ?: "", strings["enable_ipv6_sub"] ?: "")
    val showPreferIpv6 = matchSet("prefer ipv6", "ipv6", strings["prefer_ipv6"] ?: "", strings["prefer_ipv6_sub"] ?: "")
    val showLocalDns = matchSet("local dns", "dns", strings["local_dns"] ?: "", strings["local_dns_sub"] ?: "")
    val showFakeDns = matchSet("fake dns", "fakedns", "dns", strings["fake_dns"] ?: "", strings["fake_dns_sub"] ?: "")
    val showMtu = matchSet("mtu", "network interface mtu", "byte", strings["mtu_label"] ?: "")
    val showVpnSection = (sq.isNotEmpty() || activeCat == "ALL" || activeCat == "VPN") &&
        (showEnableIpv6 || showPreferIpv6 || showLocalDns || showFakeDns || showMtu)

    val showSniffing = matchSet("domain sniffing", "sniffing", "tls", "http", strings["sniffing"] ?: "")
    val showBypassIr = matchSet("bypass domestic lan", "bypass", "iran", "lan", "ir", strings["bypass_ir"] ?: "")
    val showDohShield = matchSet("doh shield", "doh", "dns", strings["doh_shield"] ?: "")
    val showKillSwitch = matchSet("kill switch", "kill", "block", "کیل سوییچ", strings["kill_switch"] ?: "")
    val showAutoFailover = matchSet("auto failover", "auto-failover", "failover", "backup", "switch", "سوییچ خودکار", strings["auto_failover"] ?: "", strings["auto_failover_sub"] ?: "")
    val showAllowLan = matchSet("allow lan sharing", "lan", "wifi", "hotspot", strings["allow_lan"] ?: "")
    val showGpsSpoof = matchSet("gps", "gnss", "spoof", "mock", "location", "fake gps")
    val showNetworkSection = (sq.isNotEmpty() || activeCat == "ALL" || activeCat == "NET") &&
        (showSniffing || showBypassIr || showDohShield || showKillSwitch || showAutoFailover || showAllowLan || showGpsSpoof)

    val showCoreEngine = matchSet("core engine", "xray", "v2fly", "v2ray", "sing-box", "singbox", "aether", "auto", strings["core_engine_title"] ?: "")
    val showTunMode = matchSet("tun mode", "hevsocks5", "tun", strings["tun_mode_title"] ?: "")
    val showLocalProxy = matchSet("local proxy", "socks5", "port", "10808", "service mode", "vpn", "proxy", strings["local_proxy_title"] ?: "", strings["service_mode_title"] ?: "")
    val showMux = matchSet("multiplexing", "mux", "quic", "xudp", "tcp", strings["mux"] ?: "", strings["mux_quic_label"] ?: "")
    val showRemoteDns = matchSet("remote dns", "dns", strings["remote_dns_label"] ?: "")
    val showDomesticDns = matchSet("domestic dns", "dns", strings["domestic_dns_label"] ?: "")
    val showFragment = matchSet("fragment setting", "fragment", "tlshello", "split", "dpi", strings["fragment_title"] ?: "")
    val showCoreSection = (sq.isNotEmpty() || activeCat == "ALL" || activeCat == "CORE") &&
        (showCoreEngine || showTunMode || showLocalProxy || showMux || showRemoteDns || showDomesticDns || showFragment)

    val showTwoCol = matchSet("use two column layout", "two column", "column", "grid", "دو ستونه", strings["two_col_title"] ?: "")
    val showLang = matchSet("language", "fa", "en", "زبان", strings["lang_label"] ?: "")
    val showTheme = matchSet("theme", "dark", "light", "auto", "keeptheme", "keep", "flower", "پوسته", strings["theme_label"] ?: "")
    val showAutoConn = matchSet("auto-connect on boot", "auto connect", "boot", strings["auto_connect"] ?: "")
    val showNotifPref = matchSet("notification", "alert", "toast", "اعلان", "نوتیفیکیشن")
    val showUiSection = (sq.isNotEmpty() || activeCat == "ALL" || activeCat == "UI") &&
        (showTwoCol || showLang || showTheme || showAutoConn || showNotifPref)

    @Composable
    fun s3dTfColors(accent: Color = S3D.cyan) = OutlinedTextFieldDefaults.colors(
        focusedTextColor = S3D.textPrimary,
        unfocusedTextColor = S3D.textPrimary,
        focusedBorderColor = accent,
        unfocusedBorderColor = if (AppTheme.isLight) Color(0xFFCBD5E1) else Color(0xFF28354D),
        focusedContainerColor = S3D.wellBg,
        unfocusedContainerColor = S3D.wellBg
    )

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Brush.verticalGradient(listOf(S3D.bgTop, S3D.bgBottom)))
    ) {
        // Atmospheric 3D radial lights behind cards (KeepTheme already renders KeepThemeSacredBackdrop behind Scaffold)
        if (!AppTheme.isLight && !AppTheme.isKeepTheme) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                drawCircle(
                    brush = Brush.radialGradient(listOf(S3D.cyan.copy(alpha = 0.14f), Color.Transparent)),
                    radius = size.width * 0.65f,
                    center = Offset(size.width * 0.15f, size.height * 0.08f)
                )
                drawCircle(
                    brush = Brush.radialGradient(listOf(S3D.violet.copy(alpha = 0.13f), Color.Transparent)),
                    radius = size.width * 0.65f,
                    center = Offset(size.width * 0.88f, size.height * 0.34f)
                )
            }
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // ==================== 0. 3D HERO STATUS DECK + CATEGORY PILLS ====================
            if (sq.isEmpty()) {
                Settings3DCard(accent = S3D.cyan) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Settings3DIconOrb(
                                icon = Icons.Rounded.Tune,
                                colorStart = S3D.cyan,
                                colorEnd = S3D.violet,
                                size = 38.dp,
                                iconSize = 20.dp
                            )
                            Column {
                                Text(
                                    text = if (isFa) "مرکز کنترل هوشمند 3D" else "KeepConnect 3D Control Deck",
                                    color = S3D.textPrimary,
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.Black
                                )
                                Text(
                                    text = if (isFa) "تنظیمات هسته، شبکه، MTU و ظاهر برنامه" else "Tunnel, Routing, MTU & Core Architecture",
                                    color = S3D.textMuted,
                                    fontSize = 10.sp
                                )
                            }
                        }
                    }

                    // Live 3D Telemetry Tiles (Core / MTU / Mode / Shield)
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                        listOf(
                            Triple(if (isFa) "هسته" else "CORE", selectedCoreEngine.uppercase(), S3D.violet),
                            Triple("MTU", "${mtuValue.toInt()}B", S3D.cyan),
                            Triple(if (isFa) "حالت" else "MODE", if (currentServiceMode == ServiceMode.VPN) "VPN" else "PROXY", S3D.emerald),
                            Triple(if (isFa) "سپر" else "SHIELD", if (killSwitchEnabled) "LOCK" else "OPEN", if (killSwitchEnabled) S3D.emerald else S3D.amber)
                        ).forEach { (k, v, col) ->
                            Column(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(11.dp))
                                    .background(S3D.wellBg)
                                    .border(0.85.dp, col.copy(alpha = 0.40f), RoundedCornerShape(11.dp))
                                    .padding(vertical = 7.dp, horizontal = 4.dp),
                                horizontalAlignment = Alignment.CenterHorizontally
                            ) {
                                Text(k, color = S3D.textMuted, fontSize = 8.sp, fontWeight = FontWeight.Bold)
                                Text(v, color = col, fontSize = 10.5.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace)
                            }
                        }
                    }

                    // 3D Category Quick Filter Bar
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(7.dp)
                    ) {
                        listOf(
                            Triple("ALL", if (isFa) "همه" else "All", S3D.cyan),
                            Triple("VPN", if (isFa) "تونل و MTU" else "VPN & MTU", S3D.teal),
                            Triple("NET", if (isFa) "شبکه و امنیت" else "Network", S3D.emerald),
                            Triple("CORE", if (isFa) "هسته و DPI" else "Core & DPI", S3D.violet),
                            Triple("UI", if (isFa) "ظاهر و اعلان" else "UI & Alerts", S3D.amber)
                        ).forEach { (cKey, cLabel, cAccent) ->
                            val isSel = activeCat == cKey
                            Settings3DKeycap(
                                label = cLabel,
                                selected = isSel,
                                accentStart = cAccent,
                                accentEnd = if (cAccent == S3D.amber) S3D.coral else S3D.indigo,
                                modifier = Modifier.widthIn(min = 68.dp)
                            ) {
                                activeCat = cKey
                            }
                        }
                    }
                }
            }

            if (!showVpnSection && !showNetworkSection && !showCoreSection && !showUiSection) {
                Settings3DCard(accent = S3D.cyan) {
                    Box(modifier = Modifier.fillMaxWidth().padding(vertical = 28.dp), contentAlignment = Alignment.Center) {
                        Text(
                            text = if (isFa) "موردی در تنظیمات برای «$serverSearchQuery» یافت نشد" else "No matching setting found for \"$serverSearchQuery\"",
                            color = S3D.textMuted,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }

            // ==================== 1. VPN & MTU SETTING ====================
            if (showVpnSection) {
                Settings3DSectionHeader(
                    title = strings["sec_vpn"] ?: "VPN Setting",
                    subtitle = if (isFa) "پروتکل IPv6، سیستم DNS و تنظیم دقیق بسته MTU" else "IPv6 Stack, DNS Engine & Precision MTU Deck",
                    icon = Icons.Rounded.VpnLock,
                    colorStart = S3D.cyan,
                    colorEnd = S3D.teal
                )
                Settings3DCard(accent = S3D.cyan) {
                    if (showEnableIpv6) {
                        Settings3DToggleRow(
                            title = strings["enable_ipv6"] ?: "Enable IPv6",
                            subtitle = strings["enable_ipv6_sub"] ?: "",
                            checked = enableIpv6,
                            icon = Icons.Rounded.Public,
                            accentStart = S3D.cyan,
                            accentEnd = S3D.teal
                        ) {
                            onEnableIpv6Change(it)
                            LocalSettings.setBoolean(context, LocalSettings.KEY_ENABLE_IPV6, it)
                            if (!it && preferIpv6) {
                                onPreferIpv6Change(false)
                                LocalSettings.setBoolean(context, LocalSettings.KEY_PREFER_IPV6, false)
                            }
                            onReconnectIfActive("IPv6: ${if (it) "ON" else "OFF"}")
                        }
                    }
                    if (showPreferIpv6) {
                        Settings3DToggleRow(
                            title = strings["prefer_ipv6"] ?: "Prefer IPv6",
                            subtitle = strings["prefer_ipv6_sub"] ?: "",
                            checked = preferIpv6,
                            icon = Icons.Rounded.SwapVert,
                            accentStart = S3D.cyan,
                            accentEnd = S3D.indigo
                        ) {
                            onPreferIpv6Change(it)
                            LocalSettings.setBoolean(context, LocalSettings.KEY_PREFER_IPV6, it)
                            if (it && !enableIpv6) {
                                onEnableIpv6Change(true)
                                LocalSettings.setBoolean(context, LocalSettings.KEY_ENABLE_IPV6, true)
                            }
                            onReconnectIfActive("Prefer IPv6: ${if (it) "ON" else "OFF"}")
                        }
                    }
                    if (showLocalDns) {
                        Settings3DToggleRow(
                            title = strings["local_dns"] ?: "Local DNS",
                            subtitle = strings["local_dns_sub"] ?: "",
                            checked = localDns,
                            icon = Icons.Rounded.Dns,
                            accentStart = S3D.teal,
                            accentEnd = S3D.emerald
                        ) {
                            onLocalDnsChange(it)
                            LocalSettings.setBoolean(context, LocalSettings.KEY_LOCAL_DNS, it)
                            onReconnectIfActive("Local DNS: ${if (it) "ON" else "OFF"}")
                        }
                    }
                    if (showFakeDns) {
                        Settings3DToggleRow(
                            title = strings["fake_dns"] ?: "Fake DNS",
                            subtitle = strings["fake_dns_sub"] ?: "",
                            checked = fakeDns,
                            icon = Icons.Rounded.Memory,
                            accentStart = S3D.indigo,
                            accentEnd = S3D.violet
                        ) {
                            onFakeDnsChange(it)
                            LocalSettings.setBoolean(context, LocalSettings.KEY_FAKE_DNS, it)
                            if (it && !enableSniffing) {
                                onEnableSniffingChange(true)
                                LocalSettings.setBoolean(context, LocalSettings.KEY_SNIFFING, true)
                            }
                            onReconnectIfActive("Fake DNS: ${if (it) "ON" else "OFF"}")
                        }
                    }
                    if (showMtu) {
                        Settings3DSubDivider()
                        Settings3DMtuDeck(
                            isFa = isFa,
                            title = strings["mtu_label"] ?: "Network Interface MTU",
                            mtuValue = mtuValue
                        ) { clamped, reconnect ->
                            onMtuChange(clamped.toFloat())
                            LocalSettings.setInt(context, LocalSettings.KEY_MTU, clamped)
                            LocalSettings.setString(context, "pref_custom_mtu", clamped.toString())
                            if (reconnect) {
                                onReconnectIfActive("MTU ${clamped}B")
                            } else {
                                ConfigGenerator.syncRoutingPrefs(context)
                                CoreBridge.customMtuSize = ConfigGenerator.customMtu
                                onShowSavedPill("MTU ${clamped}B")
                            }
                        }
                    }
                }
            }

            // ==================== 2. ROUTING, SECURITY & NETWORK ====================
            if (showNetworkSection) {
                Settings3DSectionHeader(
                    title = strings["sec_network"] ?: "Routing & Network",
                    subtitle = if (isFa) "کیل سوییچ دولایه، سوییچ خودکار، اشتراک WiFi و GPS" else "2-Layer Kill Switch, Failover, LAN Share & GPS",
                    icon = Icons.Rounded.Shield,
                    colorStart = S3D.emerald,
                    colorEnd = S3D.teal
                )
                Settings3DCard(accent = S3D.emerald) {
                    if (showSniffing) {
                        Settings3DToggleRow(
                            title = strings["sniffing"] ?: "Domain Sniffing",
                            subtitle = strings["sniffing_sub"] ?: "",
                            checked = enableSniffing,
                            icon = Icons.Rounded.Radar,
                            accentStart = S3D.emerald,
                            accentEnd = S3D.teal
                        ) {
                            onEnableSniffingChange(it)
                            LocalSettings.setBoolean(context, LocalSettings.KEY_SNIFFING, it)
                            onReconnectIfActive("Domain Sniffing: ${if (it) "ON" else "OFF"}")
                        }
                    }
                    if (showBypassIr) {
                        Settings3DToggleRow(
                            title = strings["bypass_ir"] ?: "Bypass Domestic LAN",
                            subtitle = strings["bypass_ir_sub"] ?: "",
                            checked = bypassDomestic,
                            icon = Icons.Rounded.CallSplit,
                            accentStart = S3D.emerald,
                            accentEnd = S3D.cyan
                        ) {
                            onBypassDomesticChange(it)
                            LocalSettings.setBoolean(context, LocalSettings.KEY_BYPASS_IR, it)
                            onReconnectIfActive("Bypass Domestic LAN: ${if (it) "ON" else "OFF"}")
                        }
                    }
                    if (showDohShield) {
                        Settings3DToggleRow(
                            title = strings["doh_shield"] ?: "DoH Shield",
                            subtitle = strings["doh_shield_sub"] ?: "",
                            checked = enableDoH,
                            icon = Icons.Rounded.VerifiedUser,
                            accentStart = S3D.cyan,
                            accentEnd = S3D.emerald
                        ) {
                            onEnableDoHChange(it)
                            LocalSettings.setBoolean(context, LocalSettings.KEY_ENABLE_DOH, it)
                            onReconnectIfActive("DoH Shield: ${if (it) "ON" else "OFF"}")
                        }
                    }
                    if (showKillSwitch) {
                        Settings3DToggleRow(
                            title = strings["kill_switch"] ?: "Kill Switch",
                            subtitle = strings["kill_switch_sub"] ?: "",
                            checked = killSwitchEnabled,
                            icon = Icons.Rounded.GppGood,
                            accentStart = S3D.emerald,
                            accentEnd = Color(0xFF059669)
                        ) {
                            onKillSwitchChange(it)
                            LocalSettings.setBoolean(context, LocalSettings.KEY_KILL_SWITCH, it)
                            onReconnectIfActive("Kill Switch: ${if (it) "ON" else "OFF"}")
                        }

                        val pmBattery = remember { context.getSystemService(Context.POWER_SERVICE) as? PowerManager }
                        var batteryExempt by remember {
                            mutableStateOf(pmBattery?.isIgnoringBatteryOptimizations(context.packageName) == true)
                        }
                        val sysLockdown = TunnelVpnService.isSystemLockdownActive
                        val sysAlwaysOn = TunnelVpnService.isSystemAlwaysOn

                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .background(S3D.wellBg)
                                .border(0.9.dp, if (killSwitchEnabled) S3D.emerald.copy(alpha = 0.45f) else S3D.wellBorderBottom, RoundedCornerShape(14.dp))
                                .padding(11.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = if (isFa) "لایه ۱ (Blackhole TUN + قفل IPv6)" else "Layer 1 (Blackhole TUN + IPv6 Lock)",
                                    color = S3D.textMuted,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    text = if (killSwitchEnabled) (if (isFa) "فعال ✓" else "ACTIVE ✓") else (if (isFa) "خاموش" else "OFF"),
                                    color = if (killSwitchEnabled) S3D.emerald else S3D.textMuted,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Black,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = if (isFa) "لایه ۲ (قفل کرنل اندروید — بدون روت)" else "Layer 2 (Android Kernel Lockdown)",
                                    color = S3D.textMuted,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    text = when {
                                        sysLockdown -> if (isFa) "قفل کامل ✓" else "LOCKDOWN ✓"
                                        sysAlwaysOn -> if (isFa) "Always-on ✓" else "ALWAYS-ON"
                                        else -> if (isFa) "تنظیم نشده" else "NOT SET"
                                    },
                                    color = when {
                                        sysLockdown -> S3D.emerald
                                        sysAlwaysOn -> S3D.amber
                                        else -> S3D.textMuted
                                    },
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Black,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Settings3DKeycap(
                                    label = if (isFa) "🛡 قفل سیستمی" else "🛡 System Lock",
                                    selected = true,
                                    accentStart = S3D.emerald,
                                    accentEnd = S3D.teal,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    try {
                                        context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                                        onShowSavedPill(if (isFa) "Always-on و Block without VPN را روشن کنید" else "Enable Always-on & Lockdown")
                                    } catch (_: Throwable) {}
                                }
                                Settings3DKeycap(
                                    label = if (batteryExempt) (if (isFa) "🔋 معافیت باتری ✓" else "🔋 Exempt ✓") else (if (isFa) "🔋 معافیت باتری" else "🔋 Battery"),
                                    selected = batteryExempt,
                                    accentStart = S3D.cyan,
                                    accentEnd = S3D.emerald,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    try {
                                        context.startActivity(
                                            Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                                                data = Uri.parse("package:${context.packageName}")
                                            }
                                        )
                                    } catch (_: Throwable) {
                                        try { context.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) } catch (_: Throwable) {}
                                    }
                                    batteryExempt = pmBattery?.isIgnoringBatteryOptimizations(context.packageName) == true
                                }
                            }
                        }
                    }
                    if (showAutoFailover) {
                        Settings3DToggleRow(
                            title = strings["auto_failover"] ?: "Auto-Failover",
                            subtitle = strings["auto_failover_sub"] ?: "",
                            checked = autoFailoverEnabled,
                            icon = Icons.Rounded.AutoMode,
                            accentStart = S3D.cyan,
                            accentEnd = S3D.emerald
                        ) {
                            onAutoFailoverChange(it)
                            LocalSettings.setBoolean(context, TunnelMonitorEngine.KEY_AUTO_FAILOVER, it)
                            onShowSavedPill("Auto-Failover: ${if (it) "ON" else "OFF"}")
                        }
                    }
                    if (showAllowLan) {
                        Settings3DSubDivider()
                        Settings3DToggleRow(
                            title = strings["allow_lan"] ?: "Allow LAN Sharing",
                            subtitle = strings["allow_lan_sub"] ?: "",
                            checked = allowLan,
                            icon = Icons.Rounded.WifiTethering,
                            accentStart = S3D.teal,
                            accentEnd = S3D.cyan
                        ) {
                            onAllowLanChange(it)
                            LocalSettings.setBoolean(context, LocalSettings.KEY_ALLOW_LAN, it)
                            onReconnectIfActive("LAN Sharing: ${if (it) "ON" else "OFF"}")
                        }
                        val wifiShareActive = WifiShareProxyServer.isRunning
                        val wifiMaxU = WifiShareProxyServer.getMaxUsers(context)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(13.dp))
                                .background(S3D.wellBg)
                                .border(0.9.dp, if (wifiShareActive) S3D.emerald else S3D.wellBorderBottom, RoundedCornerShape(13.dp))
                                .clickable { onOpenWifiShare() }
                                .padding(horizontal = 11.dp, vertical = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(9.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Settings3DIconOrb(
                                    icon = Icons.Rounded.Router,
                                    colorStart = if (wifiShareActive) S3D.emerald else S3D.cyan,
                                    colorEnd = S3D.teal,
                                    size = 30.dp,
                                    iconSize = 16.dp
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = if (isFa) "اشتراک روی WiFi (محدودیت کاربر و رمز)" else "Share on WiFi (User Limits & Auth)",
                                        color = if (wifiShareActive) S3D.emerald else S3D.cyan,
                                        fontSize = 11.4.sp,
                                        fontWeight = FontWeight.ExtraBold
                                    )
                                    Text(
                                        text = if (wifiShareActive) "ACTIVE :${WifiShareProxyServer.activeHttpPort} • Users: ${WifiShareProxyServer.activeClientsSnapshot.size}/${if (wifiMaxU == 0) "∞" else wifiMaxU}"
                                        else (if (isFa) "محدودیت تعداد کاربر، سرعت، حجم و رمز" else "Max users, speed cap, data quota & password"),
                                        color = S3D.textMuted,
                                        fontSize = 9.4.sp,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                            }
                            Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = S3D.cyan, modifier = Modifier.size(19.dp))
                        }
                    }
                    if (showGpsSpoof) {
                        Settings3DSubDivider()
                        val gpsActive = GpsSpoofManager.isSpoofingActive
                        val gpsSub = if (gpsActive) {
                            "ACTIVE • ${GpsSpoofManager.activeLabel} (${String.format(Locale.US, "%.3f, %.3f", GpsSpoofManager.activeLat, GpsSpoofManager.activeLng)})"
                        } else {
                            if (isFa) "تغییر واقعی موقعیت GPS/GNSS + همگام‌سازی با VPN" else "Real system GPS/GNSS Spoofing + Auto-Sync with VPN"
                        }
                        Settings3DToggleRow(
                            title = if (isFa) "جعل موقعیت (GPS / GNSS Spoofing)" else "GPS / GNSS Spoofing",
                            subtitle = gpsSub,
                            checked = gpsActive,
                            icon = Icons.Rounded.MyLocation,
                            accentStart = S3D.cyan,
                            accentEnd = S3D.indigo
                        ) { wantOn ->
                            if (wantOn) {
                                val (ok, msg) = GpsSpoofManager.start(context)
                                onShowSavedPill(msg)
                                if (!ok) onOpenGpsSpoof()
                            } else {
                                GpsSpoofManager.stop(context)
                                onShowSavedPill("GPS Spoof: OFF")
                            }
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(13.dp))
                                .background(S3D.wellBg)
                                .border(0.9.dp, if (gpsActive) S3D.cyan else S3D.wellBorderBottom, RoundedCornerShape(13.dp))
                                .clickable { onOpenGpsSpoof() }
                                .padding(horizontal = 11.dp, vertical = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(9.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Settings3DIconOrb(
                                    icon = Icons.Rounded.Map,
                                    colorStart = S3D.indigo,
                                    colorEnd = S3D.cyan,
                                    size = 30.dp,
                                    iconSize = 16.dp
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = if (isFa) "تنظیم مختصات، نقشه و ۲۶ شهر جهان" else "Configure GPS Coordinates, Map & 26+ Cities",
                                        color = S3D.cyan,
                                        fontSize = 11.4.sp,
                                        fontWeight = FontWeight.ExtraBold
                                    )
                                    Text(
                                        text = "${GpsSpoofManager.activeLabel} • ${if (GpsSpoofManager.isAutoSyncVpn(context)) "VPN Auto-Sync ON" else "Manual Location"}",
                                        color = S3D.textMuted,
                                        fontSize = 9.4.sp,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                            }
                            Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = S3D.cyan, modifier = Modifier.size(19.dp))
                        }
                    }
                }
            }

            // ==================== 3. CORE ENGINE, PROXY, MUX & FRAGMENT ====================
            if (showCoreSection) {
                Settings3DSectionHeader(
                    title = strings["sec_core"] ?: "Core Setting",
                    subtitle = if (isFa) "موتور اتصال، پورت SOCKS5، مالتی‌پلکس و فرگمنت ضد DPI" else "Engine Selector, SOCKS5 Port, Mux & Anti-DPI Fragment",
                    icon = Icons.Rounded.DeveloperBoard,
                    colorStart = S3D.violet,
                    colorEnd = S3D.indigo
                )
                Settings3DCard(accent = S3D.violet) {
                    if (showCoreEngine) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(15.dp))
                                .background(S3D.wellBg)
                                .border(0.9.dp, S3D.violet.copy(alpha = 0.35f), RoundedCornerShape(15.dp))
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(9.dp)
                        ) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text(text = strings["core_engine_title"] ?: "Core Engine", color = S3D.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.ExtraBold)
                                Box(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(7.dp))
                                        .background(Brush.horizontalGradient(listOf(S3D.violet, S3D.indigo)))
                                        .padding(horizontal = 8.dp, vertical = 3.dp)
                                ) {
                                    Text(text = selectedCoreEngine.uppercase(), color = Color.White, fontSize = 9.2.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace)
                                }
                            }
                            val desc = strings["core_engine_desc"] ?: ""
                            if (desc.isNotBlank()) {
                                Text(text = desc, color = S3D.textMuted, fontSize = 10.2.sp, lineHeight = 14.sp)
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf("auto" to "Auto", "xray" to "Xray", "v2fly" to "V2Fly", "singbox" to "Sing", "aether" to "Aether").forEach { (modeKey, modeLabel) ->
                                    val isSel = selectedCoreEngine.equals(modeKey, ignoreCase = true)
                                    Settings3DKeycap(
                                        label = modeLabel,
                                        selected = isSel,
                                        accentStart = S3D.violet,
                                        accentEnd = S3D.indigo,
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        onCoreEngineChange(modeKey)
                                        LocalSettings.setString(context, "pref_core_engine_mode", modeKey)
                                        CoreBridge.coreEngineMode = modeKey
                                        onReconnectIfActive(modeLabel)
                                    }
                                }
                            }
                        }
                    }

                    if (showTunMode) {
                        Settings3DToggleRow(
                            title = strings["tun_mode_title"] ?: "TUN Mode (HevSocks5)",
                            subtitle = strings["tun_mode_desc"] ?: "",
                            checked = tunModeEnabled,
                            icon = Icons.Rounded.Lan,
                            accentStart = S3D.violet,
                            accentEnd = S3D.cyan
                        ) { nv ->
                            onTunModeChange(nv)
                            LocalSettings.setBoolean(context, "pref_enable_tun_mode", nv)
                            CoreBridge.useHevTunMode = nv
                            onReconnectIfActive("TUN Mode: ${if (nv) "ON" else "OFF"}")
                        }
                    }

                    if (showLocalProxy) {
                        Settings3DSubDivider()
                        Settings3DToggleRow(
                            title = strings["local_proxy_title"] ?: "Local Proxy",
                            subtitle = "${strings["local_proxy_sub"] ?: "Listen on local SOCKS5 port"} (127.0.0.1:${localProxyPortText.ifBlank { "10808" }})",
                            checked = enableLocalProxy,
                            icon = Icons.Rounded.SettingsEthernet,
                            accentStart = S3D.cyan,
                            accentEnd = S3D.indigo
                        ) {
                            onEnableLocalProxyChange(it)
                            LocalSettings.setBoolean(context, LocalSettings.KEY_ENABLE_LOCAL_PROXY, it)
                            onReconnectIfActive("Local Proxy: ${if (it) "ON" else "OFF"}")
                        }

                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                Text(text = strings["service_mode_title"] ?: "Service Mode (VPN / Proxy)", color = S3D.textPrimary, fontSize = 12.2.sp, fontWeight = FontWeight.Bold)
                                Text(
                                    text = if (currentServiceMode == ServiceMode.VPN) (strings["service_mode_vpn_sub"] ?: "System-wide VPN Tunnel (TUN)")
                                    else "${strings["service_mode_proxy_sub"] ?: "Local Proxy Only"} (127.0.0.1:${localProxyPortText.ifBlank { "10808" }})",
                                    color = S3D.textMuted,
                                    fontSize = 10.sp
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(ServiceMode.VPN to (strings["mode_vpn"] ?: "VPN"), ServiceMode.PROXY_ONLY to (strings["mode_proxy"] ?: "Proxy")).forEach { (modeObj, modeTitle) ->
                                    val isSel = currentServiceMode == modeObj
                                    Settings3DKeycap(
                                        label = modeTitle,
                                        selected = isSel,
                                        accentStart = S3D.cyan,
                                        accentEnd = S3D.indigo,
                                        modifier = Modifier.width(64.dp)
                                    ) {
                                        if (currentServiceMode != modeObj) {
                                            onServiceModeChange(modeObj)
                                            LocalSettings.setString(context, LocalSettings.KEY_SERVICE_MODE, modeObj.name)
                                            if (modeObj == ServiceMode.PROXY_ONLY && !enableLocalProxy) {
                                                onEnableLocalProxyChange(true)
                                                LocalSettings.setBoolean(context, LocalSettings.KEY_ENABLE_LOCAL_PROXY, true)
                                            }
                                            onReconnectIfActive(modeTitle)
                                        }
                                    }
                                }
                            }
                        }

                        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = localProxyPortText,
                                onValueChange = { input ->
                                    val filtered = input.filter { it.isDigit() }.take(5)
                                    onLocalProxyPortChange(filtered)
                                    val portNum = filtered.toIntOrNull()
                                    if (portNum != null && portNum in 1024..65535) {
                                        LocalSettings.setInt(context, LocalSettings.KEY_LOCAL_PROXY_PORT, portNum)
                                        ConfigGenerator.syncRoutingPrefs(context)
                                    }
                                },
                                label = { Text(strings["local_proxy_port_label"] ?: "Local Proxy Port (Default: 10808)", color = S3D.textMuted, fontSize = 10.sp) },
                                singleLine = true,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f),
                                colors = s3dTfColors(S3D.cyan)
                            )
                            Settings3DKeycap(
                                label = strings["save"] ?: "Set",
                                selected = true,
                                accentStart = S3D.cyan,
                                accentEnd = S3D.indigo,
                                modifier = Modifier.width(62.dp).height(48.dp)
                            ) {
                                val portNum = localProxyPortText.toIntOrNull()
                                if (portNum != null && portNum in 1024..65535) {
                                    LocalSettings.setInt(context, LocalSettings.KEY_LOCAL_PROXY_PORT, portNum)
                                    onReconnectIfActive("Port $portNum")
                                } else {
                                    KpcToast.makeText(context, if (isFa) "پورت نامعتبر (1024..65535)" else "Invalid port (1024..65535)", Toast.LENGTH_SHORT).show()
                                }
                            }
                        }
                    }

                    if (showMux) {
                        Settings3DSubDivider()
                        Settings3DToggleRow(
                            title = strings["mux"] ?: "Multiplexing (Mux)",
                            subtitle = strings["mux_sub"] ?: "",
                            checked = enableMux,
                            icon = Icons.Rounded.DynamicFeed,
                            accentStart = S3D.violet,
                            accentEnd = S3D.cyan
                        ) {
                            onEnableMuxChange(it)
                            LocalSettings.setBoolean(context, LocalSettings.KEY_MUX, it)
                            onReconnectIfActive("Mux: ${if (it) "ON" else "OFF"}")
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = muxConcurrencyText,
                                onValueChange = { input ->
                                    val filtered = input.filter { it.isDigit() || it == '-' }
                                    onMuxConcurrencyChange(filtered)
                                    val v = filtered.toIntOrNull()
                                    if (v != null && v in -1..1024) {
                                        LocalSettings.setInt(context, LocalSettings.KEY_MUX_CONCURRENCY, v)
                                        ConfigGenerator.syncRoutingPrefs(context)
                                        onShowSavedPill("Mux TCP: $v")
                                    }
                                },
                                label = { Text(strings["mux_tcp_label"] ?: "TCP (-1..1024)", color = S3D.textMuted, fontSize = 9.8.sp) },
                                singleLine = true,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f),
                                colors = s3dTfColors(S3D.violet)
                            )
                            OutlinedTextField(
                                value = muxXudpConcurrencyText,
                                onValueChange = { input ->
                                    val filtered = input.filter { it.isDigit() }
                                    onMuxXudpConcurrencyChange(filtered)
                                    val v = filtered.toIntOrNull()
                                    if (v != null && v in 1..1024) {
                                        LocalSettings.setInt(context, LocalSettings.KEY_MUX_XUDP_CONCURRENCY, v)
                                        ConfigGenerator.syncRoutingPrefs(context)
                                        onShowSavedPill("Mux XUDP: $v")
                                    }
                                },
                                label = { Text(strings["mux_xudp_label"] ?: "XUDP (1..1024)", color = S3D.textMuted, fontSize = 9.8.sp) },
                                singleLine = true,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f),
                                colors = s3dTfColors(S3D.cyan)
                            )
                        }
                        Text(text = strings["mux_quic_label"] ?: "Handling of QUIC in Mux Tunnel", color = S3D.textMuted, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                            listOf("reject", "allow", "skip").forEach { mode ->
                                Settings3DKeycap(
                                    label = mode,
                                    selected = muxQuicHandling == mode,
                                    accentStart = S3D.violet,
                                    accentEnd = S3D.indigo,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    onMuxQuicHandlingChange(mode)
                                    LocalSettings.setString(context, LocalSettings.KEY_MUX_QUIC_HANDLING, mode)
                                    ConfigGenerator.syncRoutingPrefs(context)
                                    onShowSavedPill("QUIC: $mode")
                                }
                            }
                        }
                    }

                    if (showRemoteDns) {
                        Settings3DSubDivider()
                        Text(text = strings["remote_dns_label"] ?: "Remote DNS (optional)", color = S3D.cyan, fontSize = 11.5.sp, fontWeight = FontWeight.ExtraBold)
                        OutlinedTextField(
                            value = remoteDns,
                            onValueChange = {
                                onRemoteDnsChange(it)
                                LocalSettings.setString(context, LocalSettings.KEY_REMOTE_DNS, it.trim())
                                ConfigGenerator.syncRoutingPrefs(context)
                                onShowSavedPill("Remote DNS")
                            },
                            placeholder = { Text("https://dns.google/dns-query  or  tcp://8.8.8.8", color = S3D.textMuted, fontSize = 10.5.sp) },
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth(),
                            colors = s3dTfColors(S3D.cyan)
                        )
                    }

                    if (showDomesticDns) {
                        Text(text = strings["domestic_dns_label"] ?: "Domestic DNS (optional)", color = S3D.emerald, fontSize = 11.5.sp, fontWeight = FontWeight.ExtraBold)
                        OutlinedTextField(
                            value = domesticDns,
                            onValueChange = {
                                onDomesticDnsChange(it)
                                LocalSettings.setString(context, LocalSettings.KEY_DOMESTIC_DNS, it.trim())
                                ConfigGenerator.syncRoutingPrefs(context)
                                onShowSavedPill("Domestic DNS")
                            },
                            placeholder = { Text("e.g. 178.22.122.100  or  1.1.1.1", color = S3D.textMuted, fontSize = 10.5.sp) },
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth(),
                            colors = s3dTfColors(S3D.emerald)
                        )
                    }

                    if (showFragment) {
                        Settings3DSubDivider()
                        Settings3DToggleRow(
                            title = strings["fragment_title"] ?: "Fragment Setting",
                            subtitle = strings["fragment_sub"] ?: "",
                            checked = enableFragment,
                            icon = Icons.Rounded.ContentCut,
                            accentStart = S3D.coral,
                            accentEnd = S3D.violet
                        ) {
                            onEnableFragmentChange(it)
                            LocalSettings.setBoolean(context, LocalSettings.KEY_ENABLE_FRAGMENT, it)
                            onReconnectIfActive("Fragment: ${if (it) "ON" else "OFF"}")
                        }
                        Text(text = strings["fragment_packets_label"] ?: "Fragment Packets", color = S3D.textMuted, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                            listOf("tlshello", "1-1", "1-2", "1-3", "1-5").forEach { pkt ->
                                Settings3DKeycap(
                                    label = pkt,
                                    selected = fragmentPackets == pkt,
                                    accentStart = S3D.coral,
                                    accentEnd = S3D.violet,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    onFragmentPacketsChange(pkt)
                                    LocalSettings.setString(context, LocalSettings.KEY_FRAGMENT_PACKETS, pkt)
                                    ConfigGenerator.syncRoutingPrefs(context)
                                    onShowSavedPill("Fragment $pkt")
                                }
                            }
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = fragmentLength,
                                onValueChange = {
                                    onFragmentLengthChange(it)
                                    LocalSettings.setString(context, LocalSettings.KEY_FRAGMENT_LENGTH, it.trim())
                                    ConfigGenerator.syncRoutingPrefs(context)
                                    onShowSavedPill("Fragment Length")
                                },
                                label = { Text(strings["fragment_length_label"] ?: "Length", color = S3D.textMuted, fontSize = 9.8.sp) },
                                singleLine = true,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f),
                                colors = s3dTfColors(S3D.coral)
                            )
                            OutlinedTextField(
                                value = fragmentInterval,
                                onValueChange = {
                                    onFragmentIntervalChange(it)
                                    LocalSettings.setString(context, LocalSettings.KEY_FRAGMENT_INTERVAL, it.trim())
                                    ConfigGenerator.syncRoutingPrefs(context)
                                    onShowSavedPill("Fragment Interval")
                                },
                                label = { Text(strings["fragment_interval_label"] ?: "Interval", color = S3D.textMuted, fontSize = 9.8.sp) },
                                singleLine = true,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f),
                                colors = s3dTfColors(S3D.coral)
                            )
                        }
                        OutlinedTextField(
                            value = fragmentMaxSplit,
                            onValueChange = {
                                onFragmentMaxSplitChange(it)
                                LocalSettings.setString(context, LocalSettings.KEY_FRAGMENT_MAX_SPLIT, it.trim())
                                ConfigGenerator.syncRoutingPrefs(context)
                                onShowSavedPill("Max Split")
                            },
                            label = { Text(strings["fragment_max_split_label"] ?: "Fragment Max Split", color = S3D.textMuted, fontSize = 10.sp) },
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth(),
                            colors = s3dTfColors(S3D.violet)
                        )
                    }
                }
            }

            // ==================== 4. APPEARANCE, SYSTEM & 3D NOTIFICATIONS ====================
            if (showUiSection) {
                Settings3DSectionHeader(
                    title = strings["sec_ui"] ?: "UI Setting",
                    subtitle = if (isFa) "پوسته 3D، زبان برنامه، اعلان‌ها و اتصال خودکار" else "3D Theme, Language, Notifications & Auto-Boot",
                    icon = Icons.Rounded.Palette,
                    colorStart = S3D.amber,
                    colorEnd = S3D.coral
                )
                Settings3DCard(accent = S3D.amber) {
                    if (showTheme) {
                        Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
                            Text(text = strings["theme_label"] ?: "Theme", color = S3D.textPrimary, fontSize = 12.4.sp, fontWeight = FontWeight.ExtraBold)

                            // Featured Custom KeepTheme 3D Flower-of-Life Showcase Card
                            val isKeepSel = currentThemeMode == ThemeMode.KEEP_THEME
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .shadow(
                                        elevation = if (isKeepSel) 12.dp else 4.dp,
                                        shape = RoundedCornerShape(15.dp),
                                        ambientColor = KeepThemePalette.SacredGold.copy(alpha = 0.55f),
                                        spotColor = KeepThemePalette.RoyalAmethyst.copy(alpha = 0.65f)
                                    )
                                    .clip(RoundedCornerShape(15.dp))
                                    .background(KeepThemePalette.CardDepthLip)
                                    .padding(bottom = if (isKeepSel) 1.5.dp else 3.dp)
                                    .clickable {
                                        onThemeModeChange(ThemeMode.KEEP_THEME)
                                        LocalSettings.setString(context, LocalSettings.KEY_THEME_MODE, ThemeMode.KEEP_THEME.name)
                                        TunnelVpnService.refreshNotification(context)
                                        onShowSavedPill("KeepTheme 3D ✦")
                                    }
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(15.dp))
                                        .background(
                                            Brush.horizontalGradient(
                                                listOf(
                                                    Color(0xFF21154A),
                                                    Color(0xFF140D32),
                                                    Color(0xFF0C1530)
                                                )
                                            )
                                        )
                                        .border(
                                            width = if (isKeepSel) 1.5.dp else 0.95.dp,
                                            brush = Brush.horizontalGradient(
                                                listOf(
                                                    KeepThemePalette.SacredGold,
                                                    KeepThemePalette.AuroraCyan,
                                                    KeepThemePalette.RoyalAmethyst
                                                )
                                            ),
                                            shape = RoundedCornerShape(15.dp)
                                        )
                                        .padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(11.dp)
                                ) {
                                    KeepThemeFlowerMedallionMini(modifier = Modifier.size(40.dp))
                                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            Text(
                                                text = "KeepTheme",
                                                color = KeepThemePalette.SacredGoldSoft,
                                                fontSize = 13.5.sp,
                                                fontWeight = FontWeight.Black
                                            )
                                            Box(
                                                modifier = Modifier
                                                    .clip(RoundedCornerShape(5.dp))
                                                    .background(Brush.horizontalGradient(listOf(KeepThemePalette.SacredGold, KeepThemePalette.RoyalAmethyst)))
                                                    .padding(horizontal = 5.5.dp, vertical = 1.5.dp)
                                            ) {
                                                Text(
                                                    text = "3D FLOWER",
                                                    color = Color(0xFF0A0618),
                                                    fontSize = 7.8.sp,
                                                    fontWeight = FontWeight.Black,
                                                    fontFamily = FontFamily.Monospace
                                                )
                                            }
                                        }
                                        Text(
                                            text = if (isFa) "تم اختصاصی سه‌بعدی با هندسه زنده گل حیات و رنگ طلایی-آمتیست" else "Custom 3D Sacred Flower of Life × Gold & Aurora Theme",
                                            color = KeepThemePalette.LavenderMuted,
                                            fontSize = 9.5.sp
                                        )
                                    }
                                    Box(
                                        contentAlignment = Alignment.Center,
                                        modifier = Modifier
                                            .size(26.dp)
                                            .clip(CircleShape)
                                            .background(if (isKeepSel) KeepThemePalette.SacredGold else Color(0x33FFFFFF))
                                    ) {
                                        Icon(
                                            imageVector = if (isKeepSel) Icons.Rounded.Check else Icons.Rounded.AutoAwesome,
                                            contentDescription = null,
                                            tint = if (isKeepSel) Color(0xFF09061A) else KeepThemePalette.SacredGoldSoft,
                                            modifier = Modifier.size(15.dp)
                                        )
                                    }
                                }
                            }

                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                listOf(
                                    Triple(ThemeMode.LIGHT, if (isFa) "☀ روشن" else "☀ Light", Color(0xFFF59E0B)),
                                    Triple(ThemeMode.DARK, if (isFa) "🌙 تاریک" else "🌙 Dark", S3D.indigo),
                                    Triple(ThemeMode.AUTO, if (isFa) "✨ خودکار" else "✨ Auto", S3D.cyan)
                                ).forEach { (mode, lbl, col) ->
                                    Settings3DKeycap(
                                        label = lbl,
                                        selected = currentThemeMode == mode,
                                        accentStart = col,
                                        accentEnd = S3D.violet,
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        onThemeModeChange(mode)
                                        LocalSettings.setString(context, LocalSettings.KEY_THEME_MODE, mode.name)
                                        TunnelVpnService.refreshNotification(context)
                                        onShowSavedPill("Theme: ${mode.label}")
                                    }
                                }
                            }
                        }
                    }

                    if (showLang) {
                        Settings3DSubDivider()
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(text = strings["lang_label"] ?: "Language", color = S3D.textPrimary, fontSize = 12.4.sp, fontWeight = FontWeight.ExtraBold)
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                listOf(AppLanguage.FA to "🇮🇷 فارسی (FA)", AppLanguage.EN to "🇺🇸 English (EN)").forEach { (lang, langTitle) ->
                                    Settings3DKeycap(
                                        label = langTitle,
                                        selected = currentLanguage == lang,
                                        accentStart = S3D.amber,
                                        accentEnd = S3D.coral,
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        onLanguageChange(lang)
                                        LocalSettings.setString(context, LocalSettings.KEY_LANGUAGE, lang.name)
                                        onShowSavedPill("Language: ${lang.name}")
                                    }
                                }
                            }
                        }
                    }

                    if (showTwoCol) {
                        Settings3DSubDivider()
                        Settings3DToggleRow(
                            title = strings["two_col_title"] ?: "Use two column layout",
                            subtitle = strings["two_col_sub"] ?: "",
                            checked = useTwoColumnLayout,
                            icon = Icons.Rounded.GridView,
                            accentStart = S3D.amber,
                            accentEnd = S3D.coral
                        ) {
                            onTwoColChange(it)
                            LocalSettings.setBoolean(context, "use_two_column_layout", it)
                            onShowSavedPill(if (isFa) "نمایش دو ستونه: ${if (it) "روشن" else "خاموش"}" else "Two-Column: ${if (it) "ON" else "OFF"}")
                        }
                    }

                    if (showAutoConn) {
                        Settings3DToggleRow(
                            title = strings["auto_connect"] ?: "Auto-connect on Boot",
                            subtitle = strings["auto_connect_sub"] ?: "",
                            checked = autoConnect,
                            icon = Icons.Rounded.PowerSettingsNew,
                            accentStart = S3D.emerald,
                            accentEnd = S3D.cyan
                        ) {
                            onAutoConnectChange(it)
                            LocalSettings.setBoolean(context, LocalSettings.KEY_AUTO_CONNECT, it)
                            onShowSavedPill(if (isFa) "اتصال خودکار: ${if (it) "روشن" else "خاموش"}" else "Auto-Connect: ${if (it) "ON" else "OFF"}")
                        }
                    }

                    if (showNotifPref) {
                        Settings3DSubDivider()
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(13.dp))
                                .background(S3D.wellBg)
                                .border(0.9.dp, S3D.amber.copy(alpha = 0.4f), RoundedCornerShape(13.dp))
                                .padding(horizontal = 11.dp, vertical = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(9.dp),
                                modifier = Modifier.weight(1f).padding(end = 6.dp)
                            ) {
                                Settings3DIconOrb(
                                    icon = Icons.Rounded.NotificationsActive,
                                    colorStart = S3D.amber,
                                    colorEnd = S3D.coral,
                                    size = 30.dp,
                                    iconSize = 16.dp
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = if (isFa) "اعلان‌های 3D و نوتیفیکیشن سیستم" else "3D Alerts & System Notification",
                                        color = S3D.textPrimary,
                                        fontSize = 11.4.sp,
                                        fontWeight = FontWeight.ExtraBold
                                    )
                                    Text(
                                        text = if (isFa) "مدیریت کانال اعلان اندروید یا پیش‌نمایش اعلان 3D" else "Manage Android channel or preview 3D toast",
                                        color = S3D.textMuted,
                                        fontSize = 9.4.sp
                                    )
                                }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Settings3DKeycap(
                                    label = if (isFa) "تست" else "Test",
                                    selected = true,
                                    accentStart = S3D.cyan,
                                    accentEnd = S3D.emerald,
                                    modifier = Modifier.width(46.dp)
                                ) {
                                    onShowSavedPill(if (isFa) "اعلان 3D جدید فعال است" else "3D Notification Active")
                                }
                                Settings3DKeycap(
                                    label = if (isFa) "سیستم" else "OS",
                                    selected = false,
                                    accentStart = S3D.amber,
                                    accentEnd = S3D.coral,
                                    modifier = Modifier.width(50.dp)
                                ) {
                                    try {
                                        val intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                                            Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
                                                putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                                            }
                                        } else {
                                            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                                data = Uri.parse("package:${context.packageName}")
                                            }
                                        }
                                        context.startActivity(intent)
                                    } catch (_: Throwable) {}
                                }
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(64.dp))
        }
    }
}
