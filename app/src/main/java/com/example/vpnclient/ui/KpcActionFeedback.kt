package com.example.vpnclient.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay

@Composable
fun KpcActionFeedbackButton(
    label: String,
    confirmedLabel: String = label,
    icon: ImageVector? = null,
    confirmedIcon: ImageVector = Icons.Rounded.CheckCircle,
    isConfirmed: Boolean = false,
    autoFlash: Boolean = false,
    flashDurationMs: Long = 1500L,
    containerColor: Color = Color(0xFF024F4D),
    contentColor: Color = Color.White,
    borderColor: Color = Color(0x662DD4BF),
    confirmedBgColor: Color = Color(0xFF064E3B),
    confirmedContentColor: Color = Color(0xFF4ADE80),
    confirmedBorderColor: Color = Color(0xFF4ADE80),
    compact: Boolean = true,
    enabled: Boolean = true,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val haptic = LocalHapticFeedback.current
    var pulsing by remember { mutableStateOf(false) }
    var flashed by remember { mutableStateOf(false) }
    var clickSeq by remember { mutableIntStateOf(0) }

    LaunchedEffect(autoFlash) {
        if (!autoFlash) flashed = false
    }

    LaunchedEffect(clickSeq) {
        if (clickSeq > 0) {
            try {
                delay(230)
                pulsing = false
                if (autoFlash && flashed) {
                    delay((flashDurationMs - 230L).coerceAtLeast(300L))
                    flashed = false
                }
            } finally {
                pulsing = false
                if (autoFlash) flashed = false
            }
        }
    }

    val showDone = isConfirmed || flashed
    val scale by animateFloatAsState(
        targetValue = if (pulsing) 1.12f else 1.0f,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMedium),
        label = "kpcBtnScale"
    )
    val bgCol by animateColorAsState(
        targetValue = if (showDone) confirmedBgColor else containerColor,
        animationSpec = tween(200),
        label = "kpcBtnBg"
    )
    val fgCol by animateColorAsState(
        targetValue = if (showDone) confirmedContentColor else contentColor,
        animationSpec = tween(200),
        label = "kpcBtnFg"
    )
    val brdCol by animateColorAsState(
        targetValue = if (showDone) confirmedBorderColor else borderColor,
        animationSpec = tween(200),
        label = "kpcBtnBrd"
    )

    val shape = RoundedCornerShape(if (compact) 7.dp else 9.dp)
    Surface(
        color = bgCol,
        shape = shape,
        border = BorderStroke(if (showDone) 0.95.dp else 0.75.dp, brdCol),
        modifier = modifier
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
                alpha = if (enabled) 1f else 0.55f
            }
            .clip(shape)
            .clickable(enabled = enabled) {
                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                pulsing = true
                if (autoFlash) flashed = true
                clickSeq++
                onClick()
            }
    ) {
        Row(
            modifier = Modifier.padding(
                horizontal = if (compact) 8.5.dp else 12.dp,
                vertical = if (compact) 5.dp else 8.5.dp
            ),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically
        ) {
            val activeIcon = if (showDone) confirmedIcon else icon
            if (activeIcon != null) {
                Icon(
                    imageVector = activeIcon,
                    contentDescription = null,
                    tint = fgCol,
                    modifier = Modifier.size(if (compact) 12.5.dp else 15.dp)
                )
                Spacer(modifier = Modifier.width(3.5.dp))
            }
            Text(
                text = if (showDone) confirmedLabel else label,
                color = fgCol,
                fontSize = if (compact) 9.4.sp else 11.sp,
                fontWeight = FontWeight.ExtraBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
fun KpcFeedbackBanner(
    message: String,
    modifier: Modifier = Modifier
) {
    AnimatedVisibility(
        visible = message.isNotBlank(),
        enter = expandVertically(tween(170)) + fadeIn(tween(150)),
        exit = shrinkVertically(tween(150)) + fadeOut(tween(130)),
        modifier = modifier
    ) {
        Surface(
            color = Color(0xFF063A2E),
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(1.dp, Color(0xFF4ADE80)),
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 11.dp, vertical = 7.5.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.CheckCircle,
                    contentDescription = null,
                    tint = Color(0xFF4ADE80),
                    modifier = Modifier.size(16.dp)
                )
                Text(
                    text = message,
                    color = Color(0xFFECFDF5),
                    fontSize = 10.8.sp,
                    fontWeight = FontWeight.ExtraBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}