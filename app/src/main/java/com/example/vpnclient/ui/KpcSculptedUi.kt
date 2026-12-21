package com.example.vpnclient.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

/**
 * Shared sculpted UI surfaces, headers, buttons, wells, and sheets matching
 * the visual language of Settings across Aurora, Dark, and Light themes.
 */
@Composable
internal fun KpcSculptedBackdrop(
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit
) {
    Box(
        modifier = modifier
            .fillMaxSize()
            .then(
                if (AppTheme.isKeepTheme) Modifier.background(KeepThemePalette.ObsidianDeep)
                else Modifier.background(Brush.verticalGradient(listOf(S3D.bgTop, S3D.bgBottom)))
            )
    ) {
        if (AppTheme.isKeepTheme) {
            KeepThemeSacredBackdrop(modifier = Modifier.fillMaxSize())
        } else {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val r1 = (size.minDimension * 0.68f).coerceAtLeast(1f)
                val r2 = (size.minDimension * 0.58f).coerceAtLeast(1f)
                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(
                            S3D.cyan.copy(alpha = if (AppTheme.isLight) 0.08f else 0.12f),
                            Color.Transparent
                        ),
                        center = Offset(size.width * 0.14f, size.height * 0.08f),
                        radius = r1
                    ),
                    radius = r1,
                    center = Offset(size.width * 0.14f, size.height * 0.08f)
                )
                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(
                            S3D.indigo.copy(alpha = if (AppTheme.isLight) 0.06f else 0.10f),
                            Color.Transparent
                        ),
                        center = Offset(size.width * 0.88f, size.height * 0.72f),
                        radius = r2
                    ),
                    radius = r2,
                    center = Offset(size.width * 0.88f, size.height * 0.72f)
                )
            }
        }
        content()
    }
}

@Composable
internal fun KpcSculptedCloseButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val shape = RoundedCornerShape(11.dp)
    Box(
        propagateMinConstraints = true,
        contentAlignment = Alignment.Center,
        modifier = modifier
            .size(34.dp)
            .clip(shape)
            .background(S3D.cardBaseDepth)
            .padding(bottom = 2.dp)
            .clickable(onClick = onClick)
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .fillMaxSize()
                .clip(shape)
                .background(Brush.verticalGradient(listOf(S3D.cardFaceTop, S3D.wellBg)))
                .border(
                    width = 0.85.dp,
                    brush = Brush.verticalGradient(listOf(S3D.cardSpecularTop, S3D.cardSpecularBottom)),
                    shape = shape
                )
        ) {
            Icon(
                imageVector = Icons.Rounded.Close,
                contentDescription = "Close",
                tint = S3D.textMuted,
                modifier = Modifier.size(17.dp)
            )
        }
    }
}

@Composable
internal fun KpcSculptedHeaderCard(
    title: String,
    subtitle: String = "",
    icon: ImageVector,
    colorStart: Color,
    colorEnd: Color,
    onDismiss: (() -> Unit)? = null,
    badgeText: String? = null,
    trailing: (@Composable () -> Unit)? = null
) {
    Settings3DCard(accent = colorStart) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(11.dp)
        ) {
            Settings3DIconOrb(
                icon = icon,
                colorStart = colorStart,
                colorEnd = colorEnd,
                size = 38.dp,
                iconSize = 20.dp
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    color = S3D.textPrimary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Black,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (subtitle.isNotBlank()) {
                    Text(
                        text = subtitle,
                        color = S3D.textMuted,
                        fontSize = 10.2.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            if (!badgeText.isNullOrBlank()) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .background(colorStart.copy(alpha = if (AppTheme.isLight) 0.14f else 0.18f))
                        .border(0.8.dp, colorStart.copy(alpha = 0.55f), RoundedCornerShape(8.dp))
                        .padding(horizontal = 8.dp, vertical = 3.5.dp)
                ) {
                    Text(
                        text = badgeText,
                        color = colorStart,
                        fontSize = 9.5.sp,
                        fontWeight = FontWeight.ExtraBold,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
            if (trailing != null) {
                trailing()
            }
            if (onDismiss != null) {
                KpcSculptedCloseButton(onClick = onDismiss)
            }
        }
    }
}

@Composable
internal fun KpcSculptedWell(
    modifier: Modifier = Modifier,
    accent: Color = S3D.cyan,
    cornerRadius: Dp = 14.dp,
    padding: PaddingValues = PaddingValues(12.dp),
    content: @Composable ColumnScope.() -> Unit
) {
    val shape = RoundedCornerShape(cornerRadius)
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .background(S3D.wellBg)
            .border(
                width = 0.9.dp,
                brush = Brush.verticalGradient(
                    listOf(
                        S3D.wellBorderTop,
                        accent.copy(alpha = if (AppTheme.isLight) 0.14f else 0.18f),
                        S3D.wellBorderBottom
                    )
                ),
                shape = shape
            )
            .padding(padding),
        verticalArrangement = Arrangement.spacedBy(8.dp),
        content = content
    )
}

@Composable
internal fun KpcSculptedPrimaryButton(
    label: String,
    icon: ImageVector? = null,
    colorStart: Color = Color(0xFF06B6D4),
    colorEnd: Color = Color(0xFF0D9488),
    enabled: Boolean = true,
    isLoading: Boolean = false,
    modifier: Modifier = Modifier,
    height: Dp = 46.dp,
    onClick: () -> Unit
) {
    val haptic = LocalHapticFeedback.current
    val shape = RoundedCornerShape(13.dp)
    val effectiveStart = if (enabled) colorStart else colorStart.copy(alpha = 0.45f)
    val effectiveEnd = if (enabled) colorEnd else colorEnd.copy(alpha = 0.45f)
    Box(
        propagateMinConstraints = true,
        modifier = modifier
            .height(height)
            .shadow(
                elevation = if (enabled) 8.dp else 1.dp,
                shape = shape,
                ambientColor = effectiveStart.copy(alpha = 0.45f),
                spotColor = effectiveEnd.copy(alpha = 0.55f)
            )
            .clip(shape)
            .background(effectiveEnd.copy(alpha = 0.85f))
            .padding(bottom = if (enabled) 3.dp else 1.5.dp)
            .clickable(enabled = enabled && !isLoading) {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onClick()
            }
    ) {
        Row(
            modifier = Modifier
                .clip(shape)
                .background(Brush.horizontalGradient(listOf(effectiveStart, effectiveEnd)))
                .border(
                    width = 0.9.dp,
                    brush = Brush.verticalGradient(listOf(Color.White.copy(alpha = 0.52f), Color.Transparent)),
                    shape = shape
                )
                .padding(horizontal = if (label.isBlank()) 0.dp else 11.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
        ) {
            if (isLoading) {
                CircularProgressIndicator(
                    modifier = Modifier.size(16.dp),
                    color = Color.White,
                    strokeWidth = 2.dp
                )
                if (label.isNotBlank()) Spacer(modifier = Modifier.width(7.dp))
            } else if (icon != null) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier.size(16.dp)
                )
                if (label.isNotBlank()) Spacer(modifier = Modifier.width(6.dp))
            }
            if (label.isNotBlank()) {
                Text(
                    text = label,
                    color = Color.White,
                    fontSize = 11.8.sp,
                    fontWeight = FontWeight.ExtraBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
internal fun KpcSculptedSecondaryButton(
    label: String,
    icon: ImageVector? = null,
    accent: Color = S3D.textPrimary,
    enabled: Boolean = true,
    modifier: Modifier = Modifier,
    height: Dp = 44.dp,
    onClick: () -> Unit
) {
    val haptic = LocalHapticFeedback.current
    val shape = RoundedCornerShape(13.dp)
    Box(
        propagateMinConstraints = true,
        modifier = modifier
            .height(height)
            .clip(shape)
            .background(S3D.cardBaseDepth)
            .padding(bottom = 2.5.dp)
            .clickable(enabled = enabled) {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onClick()
            }
    ) {
        Row(
            modifier = Modifier
                .clip(shape)
                .background(Brush.verticalGradient(listOf(S3D.cardFaceTop, S3D.wellBg)))
                .border(
                    width = 0.9.dp,
                    brush = Brush.verticalGradient(
                        listOf(
                            S3D.cardSpecularTop,
                            accent.copy(alpha = if (AppTheme.isLight) 0.18f else 0.25f),
                            S3D.cardSpecularBottom
                        )
                    ),
                    shape = shape
                )
                .padding(horizontal = if (label.isBlank()) 0.dp else 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
        ) {
            if (icon != null) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = if (enabled) accent else S3D.textMuted.copy(alpha = 0.5f),
                    modifier = Modifier.size(16.dp)
                )
                if (label.isNotBlank()) Spacer(modifier = Modifier.width(6.dp))
            }
            if (label.isNotBlank()) {
                Text(
                    text = label,
                    color = if (enabled) accent else S3D.textMuted.copy(alpha = 0.5f),
                    fontSize = 11.4.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
internal fun KpcSculptedActionRow(
    icon: ImageVector,
    colorStart: Color,
    colorEnd: Color,
    title: String,
    subtitle: String = "",
    enabled: Boolean = true,
    isMonoSubtitle: Boolean = false,
    trailing: (@Composable () -> Unit)? = null,
    onClick: () -> Unit
) {
    val shape = RoundedCornerShape(15.dp)
    Box(
        propagateMinConstraints = true,
        modifier = Modifier
            .fillMaxWidth()
            .shadow(
                elevation = if (AppTheme.isLight) 4.dp else 8.dp,
                shape = shape,
                ambientColor = colorStart.copy(alpha = 0.20f)
            )
            .clip(shape)
            .background(S3D.cardBaseDepth)
            .padding(bottom = 2.5.dp)
            .clickable(enabled = enabled, onClick = onClick)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(shape)
                .background(Brush.verticalGradient(listOf(S3D.cardFaceTop, S3D.cardFaceBottom)))
                .border(
                    width = 0.9.dp,
                    brush = Brush.verticalGradient(
                        listOf(
                            S3D.cardSpecularTop,
                            colorStart.copy(alpha = if (AppTheme.isLight) 0.16f else 0.24f),
                            S3D.cardSpecularBottom
                        )
                    ),
                    shape = shape
                )
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Settings3DIconOrb(
                icon = icon,
                colorStart = colorStart,
                colorEnd = colorEnd,
                size = 36.dp,
                iconSize = 18.dp
            )
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.Center
            ) {
                Text(
                    text = title,
                    color = S3D.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (subtitle.isNotBlank()) {
                    Spacer(modifier = Modifier.height(1.5.dp))
                    Text(
                        text = subtitle,
                        color = S3D.textMuted,
                        fontSize = 10.3.sp,
                        fontFamily = if (isMonoSubtitle) FontFamily.Monospace else FontFamily.Default,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            if (trailing != null) {
                trailing()
            } else {
                Icon(
                    imageVector = Icons.Rounded.ChevronRight,
                    contentDescription = null,
                    tint = S3D.textMuted,
                    modifier = Modifier.size(18.dp)
                )
            }
        }
    }
}

@Composable
internal fun KpcSculptedPopupDialog(
    onDismiss: () -> Unit,
    accent: Color = S3D.cyan,
    title: String,
    subtitle: String = "",
    icon: ImageVector,
    colorStart: Color = accent,
    colorEnd: Color = S3D.teal,
    showCloseButton: Boolean = true,
    content: @Composable ColumnScope.() -> Unit
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp, vertical = 24.dp),
            contentAlignment = Alignment.Center
        ) {
            Settings3DCard(accent = accent) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Settings3DIconOrb(
                        icon = icon,
                        colorStart = colorStart,
                        colorEnd = colorEnd,
                        size = 34.dp,
                        iconSize = 18.dp
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = title,
                            color = S3D.textPrimary,
                            fontSize = 14.5.sp,
                            fontWeight = FontWeight.Black,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (subtitle.isNotBlank()) {
                            Text(
                                text = subtitle,
                                color = S3D.textMuted,
                                fontSize = 10.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    if (showCloseButton) {
                        KpcSculptedCloseButton(onClick = onDismiss)
                    }
                }
                Settings3DSubDivider()
                content()
            }
        }
    }
}

@Composable
internal fun kpcSculptedSheetContainerColor(): Color = when {
    AppTheme.isKeepTheme -> Color(0xFF0E0924)
    AppTheme.isLight -> Color(0xFFEEF3F8)
    else -> Color(0xFF090E1A)
}

@Composable
internal fun kpcSculptedTextFieldColors(accent: Color = S3D.cyan) = OutlinedTextFieldDefaults.colors(
    focusedTextColor = S3D.textPrimary,
    unfocusedTextColor = S3D.textPrimary,
    focusedBorderColor = accent,
    unfocusedBorderColor = if (AppTheme.isLight) Color(0xFFCBD5E1) else Color(0xFF28344B),
    focusedContainerColor = S3D.wellBg,
    unfocusedContainerColor = S3D.wellBg,
    cursorColor = accent,
    focusedLabelColor = accent,
    unfocusedLabelColor = S3D.textMuted
)

@Composable
internal fun KpcSculptedStatusDot(
    color: Color,
    size: Dp = 7.dp
) {
    Box(
        modifier = Modifier
            .size(size)
            .shadow(4.dp, CircleShape, ambientColor = color, spotColor = color)
            .clip(CircleShape)
            .background(color)
    )
}
