package com.example.vpnclient.ui

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

/**
 * KeepTheme — Flagship Custom 3D Sacred Geometry Theme
 * Inspired by the Flower of Life connect medallion:
 * Celestial Obsidian × Sacred Gold × Aurora Cyan × Royal Amethyst.
 */
object KeepThemePalette {
    val ObsidianDeep = Color(0xFF060412)
    val NebulaMidnight = Color(0xFF0C0722)
    val CosmosNavy = Color(0xFF070F24)

    val CardTop = Color(0xFF1A133A)
    val CardBottom = Color(0xFF0E0A24)
    val CardSelectedTop = Color(0xFF271B54)
    val CardSelectedBottom = Color(0xFF120D2D)
    val CardDepthLip = Color(0xFF04020C)

    val SurfaceHover = Color(0xFF261A52)
    val BorderAmethyst = Color(0xFF3A2875)
    val BorderGlowGold = Color(0xFFFBBF24)
    val SacredGold = Color(0xFFFBBF24)
    val SacredGoldSoft = Color(0xFFFDE68A)
    val AuroraCyan = Color(0xFF22D3EE)
    val AuroraTeal = Color(0xFF2DD4BF)
    val RoyalAmethyst = Color(0xFFA855F7)
    val RoyalViolet = Color(0xFF7C3AED)
    val StarlightText = Color(0xFFF5F3FF)
    val LavenderMuted = Color(0xFFA89CC8)
    val WellDeep = Color(0xFF09061A)
}

/**
 * Full-screen living 3D Celestial Flower-of-Life backdrop rendered behind KeepTheme screens.
 * Uses subtle low-alpha sacred geometry, nebula lights, and gentle starlight dust so cards pop in 3D.
 */
@Composable
fun KeepThemeSacredBackdrop(
    isConnected: Boolean = false,
    modifier: Modifier = Modifier
) {
    val isVisible = com.example.vpnclient.core.KpcToast.isAppVisible
    val slowSpin: Float
    val auraBreath: Float
    if (isVisible) {
        val inf = rememberInfiniteTransition(label = "KeepThemeBackdrop")
        val s by inf.animateFloat(
            initialValue = 0f,
            targetValue = 360f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = if (isConnected) 48_000 else 72_000, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "mandalaSpin"
        )
        val b by inf.animateFloat(
            initialValue = 0.78f,
            targetValue = 1.12f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 3600, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "auraBreath"
        )
        slowSpin = s
        auraBreath = b
    } else {
        slowSpin = 0f
        auraBreath = 0.92f
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    listOf(
                        KeepThemePalette.ObsidianDeep,
                        KeepThemePalette.NebulaMidnight,
                        KeepThemePalette.CosmosNavy,
                        KeepThemePalette.ObsidianDeep
                    )
                )
            )
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val w = size.width
            val h = size.height

            // 1. Layered Cosmic Aurora Nebula Clouds
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        KeepThemePalette.RoyalAmethyst.copy(alpha = 0.22f * auraBreath),
                        KeepThemePalette.RoyalViolet.copy(alpha = 0.08f),
                        Color.Transparent
                    ),
                    center = Offset(w * 0.14f, h * 0.12f),
                    radius = w * 0.78f
                ),
                radius = w * 0.78f,
                center = Offset(w * 0.14f, h * 0.12f)
            )

            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        KeepThemePalette.AuroraCyan.copy(alpha = (if (isConnected) 0.22f else 0.15f) * auraBreath),
                        KeepThemePalette.AuroraTeal.copy(alpha = 0.06f),
                        Color.Transparent
                    ),
                    center = Offset(w * 0.88f, h * 0.42f),
                    radius = w * 0.74f
                ),
                radius = w * 0.74f,
                center = Offset(w * 0.88f, h * 0.42f)
            )

            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        KeepThemePalette.SacredGold.copy(alpha = (if (isConnected) 0.18f else 0.11f) * auraBreath),
                        KeepThemePalette.RoyalAmethyst.copy(alpha = 0.06f),
                        Color.Transparent
                    ),
                    center = Offset(w * 0.50f, h * 0.88f),
                    radius = w * 0.72f
                ),
                radius = w * 0.72f,
                center = Offset(w * 0.50f, h * 0.88f)
            )

            // 2. Living 19-Circle Sacred Flower of Life Watermark Mandala
            val mandalaCenter = Offset(w * 0.50f, h * 0.46f)
            val petalR = minOf(w, h) * 0.135f
            val strokePx = 0.9.dp.toPx()

            rotate(degrees = slowSpin, pivot = mandalaCenter) {
                // Outer dual containment rings
                drawCircle(
                    brush = Brush.sweepGradient(
                        colors = listOf(
                            KeepThemePalette.SacredGold.copy(alpha = 0.14f),
                            KeepThemePalette.AuroraCyan.copy(alpha = 0.14f),
                            KeepThemePalette.RoyalAmethyst.copy(alpha = 0.16f),
                            KeepThemePalette.SacredGold.copy(alpha = 0.14f)
                        ),
                        center = mandalaCenter
                    ),
                    radius = petalR * 3.06f,
                    center = mandalaCenter,
                    style = Stroke(width = strokePx * 1.4f)
                )
                drawCircle(
                    color = KeepThemePalette.SacredGold.copy(alpha = 0.08f),
                    radius = petalR * 3.22f,
                    center = mandalaCenter,
                    style = Stroke(width = strokePx * 0.8f)
                )

                // Center seed circle
                drawCircle(
                    color = KeepThemePalette.SacredGold.copy(alpha = 0.13f),
                    radius = petalR,
                    center = mandalaCenter,
                    style = Stroke(width = strokePx)
                )

                // Ring 1: 6 interlocking circles
                for (i in 0 until 6) {
                    val ang = i * (PI / 3.0)
                    val cx = mandalaCenter.x + (petalR * cos(ang)).toFloat()
                    val cy = mandalaCenter.y + (petalR * sin(ang)).toFloat()
                    drawCircle(
                        color = if (i % 2 == 0) KeepThemePalette.AuroraCyan.copy(alpha = 0.10f)
                        else KeepThemePalette.SacredGold.copy(alpha = 0.10f),
                        radius = petalR,
                        center = Offset(cx, cy),
                        style = Stroke(width = strokePx)
                    )
                }

                // Ring 2: 12 outer sacred circles (vertices + midpoints at 2*R and sqrt(3)*R)
                for (i in 0 until 6) {
                    val a1 = i * (PI / 3.0)
                    val cx1 = mandalaCenter.x + (petalR * 2f * cos(a1)).toFloat()
                    val cy1 = mandalaCenter.y + (petalR * 2f * sin(a1)).toFloat()
                    drawCircle(
                        color = KeepThemePalette.RoyalAmethyst.copy(alpha = 0.085f),
                        radius = petalR,
                        center = Offset(cx1, cy1),
                        style = Stroke(width = strokePx * 0.85f)
                    )

                    val a2 = a1 + (PI / 6.0)
                    val dist = petalR * 1.7320508f
                    val cx2 = mandalaCenter.x + (dist * cos(a2)).toFloat()
                    val cy2 = mandalaCenter.y + (dist * sin(a2)).toFloat()
                    drawCircle(
                        color = KeepThemePalette.AuroraCyan.copy(alpha = 0.075f),
                        radius = petalR,
                        center = Offset(cx2, cy2),
                        style = Stroke(width = strokePx * 0.8f)
                    )
                }
            }

            // 3. Subtle Micro-Starfield Dust Particles
            val stars = listOf(
                Triple(0.12f, 0.18f, 1.4f),
                Triple(0.84f, 0.15f, 1.8f),
                Triple(0.72f, 0.28f, 1.2f),
                Triple(0.22f, 0.36f, 1.5f),
                Triple(0.91f, 0.56f, 1.6f),
                Triple(0.08f, 0.64f, 1.3f),
                Triple(0.32f, 0.78f, 1.7f),
                Triple(0.76f, 0.82f, 1.5f),
                Triple(0.55f, 0.22f, 1.1f),
                Triple(0.45f, 0.68f, 1.2f)
            )
            stars.forEachIndexed { idx, (sx, sy, rDp) ->
                val col = when (idx % 3) {
                    0 -> KeepThemePalette.SacredGoldSoft
                    1 -> KeepThemePalette.AuroraCyan
                    else -> KeepThemePalette.StarlightText
                }
                val alpha = ((if (idx % 2 == 0) 0.42f else 0.26f) * auraBreath).coerceIn(0.1f, 0.65f)
                drawCircle(
                    color = col.copy(alpha = alpha),
                    radius = rDp.dp.toPx(),
                    center = Offset(w * sx, h * sy)
                )
            }
        }
    }
}

/**
 * Miniature animated 3D Flower of Life Medallion icon used in KeepTheme cards, headers & previews.
 */
@Composable
fun KeepThemeFlowerMedallionMini(
    modifier: Modifier = Modifier,
    animate: Boolean = true
) {
    val spinAngle = if (animate && com.example.vpnclient.core.KpcToast.isAppVisible) {
        val inf = rememberInfiniteTransition(label = "KeepMiniFlower")
        val a by inf.animateFloat(
            initialValue = 0f,
            targetValue = 360f,
            animationSpec = infiniteRepeatable(tween(14_000, easing = LinearEasing), RepeatMode.Restart),
            label = "miniSpin"
        )
        a
    } else 0f

    Canvas(modifier = modifier) {
        val c = Offset(size.width / 2f, size.height / 2f)
        val outerR = size.minDimension * 0.47f
        val r = outerR * 0.42f

        // 3D Sculpted Jewel Base
        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(Color(0xFF2B1C5E), Color(0xFF140C30), Color(0xFF070414)),
                center = Offset(c.x - outerR * 0.25f, c.y - outerR * 0.25f),
                radius = outerR * 1.35f
            ),
            radius = outerR,
            center = c
        )
        // Gold-Cyan-Violet Sweep Ring
        drawCircle(
            brush = Brush.sweepGradient(
                colors = listOf(
                    KeepThemePalette.SacredGold,
                    KeepThemePalette.AuroraCyan,
                    KeepThemePalette.RoyalAmethyst,
                    KeepThemePalette.SacredGold
                ),
                center = c
            ),
            radius = outerR,
            center = c,
            style = Stroke(width = 1.6.dp.toPx())
        )
        // Rotating 7-Circle Seed of Life
        rotate(degrees = spinAngle, pivot = c) {
            val st = Stroke(width = 0.95.dp.toPx())
            drawCircle(color = KeepThemePalette.SacredGoldSoft.copy(alpha = 0.95f), radius = r, center = c, style = st)
            for (i in 0 until 6) {
                val ang = i * (PI / 3.0)
                val px = c.x + (r * cos(ang)).toFloat()
                val py = c.y + (r * sin(ang)).toFloat()
                drawCircle(
                    color = if (i % 2 == 0) KeepThemePalette.AuroraCyan.copy(alpha = 0.92f)
                    else KeepThemePalette.SacredGold.copy(alpha = 0.90f),
                    radius = r,
                    center = Offset(px, py),
                    style = st
                )
            }
        }
        // Center star core
        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(Color.White, KeepThemePalette.SacredGold, Color.Transparent),
                center = c,
                radius = r * 0.45f
            ),
            radius = r * 0.45f,
            center = c
        )
    }
}
