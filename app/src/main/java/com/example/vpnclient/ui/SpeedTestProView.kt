package com.example.vpnclient.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.Typeface
import android.widget.Toast
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import com.example.vpnclient.core.*
import com.example.vpnclient.service.TunnelVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.cos
import kotlin.math.ln
import kotlin.math.sin

object SpeedTestShareHelper {
    fun buildShareCaption(st: LiveSpeedTestState): String {
        val dl = String.format(Locale.US, "%.2f", st.downloadMbps)
        val ul = String.format(Locale.US, "%.2f", st.uploadMbps)
        val pk = String.format(Locale.US, "%.1f", st.peakMbps)
        val pingStr = if (st.pingMs > 0) "${st.pingMs} ms" else "--"
        val jitStr = if (st.jitterMs >= 0) "${st.jitterMs} ms" else "--"
        val mode = if (st.viaTunnel) "VPN Tunnel" else "Direct Network"
        val srv = st.serverName.ifBlank { mode }
        val loc = if (st.exitLocation.isNotBlank()) " (${st.exitLocation})" else ""
        return buildString {
            appendLine("⚡ KeepConnect Pro — Speed Test")
            appendLine("Server: $srv$loc [$mode]")
            appendLine("↓ Download : $dl Mbps (Peak $pk Mbps)")
            appendLine("↑ Upload   : $ul Mbps")
            appendLine("◉ Ping     : $pingStr  |  Jitter: $jitStr")
            if (st.qualityGrade.isNotBlank()) {
                appendLine("★ Grade    : ${st.qualityGrade} • Video: ${st.streamingCapable} • Gaming: ${st.gamingRating}")
            }
        }.trim()
    }

    fun generateAndShareImageCard(context: Context, st: LiveSpeedTestState) {
        try {
            val w = 1080
            val h = 680
            val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
            val c = android.graphics.Canvas(bmp)

            // 1. Deep Ink Black background with subtle radial ambient glow
            val bgPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                shader = LinearGradient(
                    0f, 0f, w.toFloat(), h.toFloat(),
                    intArrayOf(0xFF010B13.toInt(), 0xFF061A26.toInt(), 0xFF010B13.toInt()),
                    null, Shader.TileMode.CLAMP
                )
            }
            c.drawRect(0f, 0f, w.toFloat(), h.toFloat(), bgPaint)

            // Outer rounded card border
            val cardRect = RectF(28f, 28f, w - 28f, h - 28f)
            val cardFill = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = 0xFF14181F.toInt() }
            c.drawRoundRect(cardRect, 34f, 34f, cardFill)
            val borderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                style = Paint.Style.STROKE
                strokeWidth = 3f
                shader = LinearGradient(0f, 0f, w.toFloat(), 0f, 0xFF22D3EE.toInt(), 0xFFA855F7.toInt(), Shader.TileMode.CLAMP)
            }
            c.drawRoundRect(cardRect, 34f, 34f, borderPaint)

            // Header: KeepConnect Pro + Grade Badge
            val titlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = 0xFF2DD4BF.toInt()
                textSize = 40f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            }
            c.drawText("KeepConnect Pro  •  SPEEDTEST", 66f, 96f, titlePaint)

            val subPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = 0xFF94A3B8.toInt()
                textSize = 24f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.NORMAL)
            }
            val modeTag = if (st.viaTunnel) "VPN TUNNEL" else "DIRECT"
            val tsStr = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date())
            val locPart = if (st.exitLocation.isNotBlank()) " • ${st.exitLocation}" else ""
            c.drawText("${st.serverName.ifBlank { modeTag }}$locPart  [$modeTag]  •  $tsStr", 66f, 136f, subPaint)

            if (st.qualityGrade.isNotBlank()) {
                val badgeRect = RectF(w - 300f, 58f, w - 62f, 114f)
                val badgeBg = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = 0xFF064E3B.toInt() }
                c.drawRoundRect(badgeRect, 18f, 18f, badgeBg)
                val badgeTxt = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                    color = 0xFF4ADE80.toInt()
                    textSize = 25f
                    textAlign = Paint.Align.CENTER
                    typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                }
                c.drawText(st.qualityGrade, badgeRect.centerX(), badgeRect.centerY() + 9f, badgeTxt)
            }

            // Hero Download & Upload boxes
            fun drawHeroBox(rect: RectF, title: String, value: String, sub: String, accent: Int) {
                val fillP = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = 0xFF1B1F27.toInt() }
                c.drawRoundRect(rect, 24f, 24f, fillP)
                val stP = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                    style = Paint.Style.STROKE; strokeWidth = 2.5f; color = accent
                }
                c.drawRoundRect(rect, 24f, 24f, stP)
                val lblP = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                    color = accent; textSize = 24f; typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                }
                val valP = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                    color = 0xFFFFFFFF.toInt(); textSize = 72f; typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                }
                val unitP = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                    color = 0xFF94A3B8.toInt(); textSize = 23f; typeface = Typeface.create(Typeface.MONOSPACE, Typeface.NORMAL)
                }
                c.drawText(title, rect.left + 28f, rect.top + 44f, lblP)
                c.drawText(value, rect.left + 28f, rect.top + 128f, valP)
                c.drawText(sub, rect.left + 28f, rect.top + 166f, unitP)
            }

            drawHeroBox(
                RectF(66f, 168f, 524f, 360f),
                "↓ DOWNLOAD",
                String.format(Locale.US, "%.2f", st.downloadMbps),
                "Mbps  •  Peak ${String.format(Locale.US, "%.1f", maxOf(st.peakDownloadMbps, st.downloadMbps))}",
                0xFF22D3EE.toInt()
            )
            drawHeroBox(
                RectF(556f, 168f, 1014f, 360f),
                "↑ UPLOAD",
                String.format(Locale.US, "%.2f", st.uploadMbps),
                "Mbps  •  Peak ${String.format(Locale.US, "%.1f", maxOf(st.peakUploadMbps, st.uploadMbps))}",
                0xFFC084FC.toInt()
            )

            // 4 Mini Metrics Row
            val tiles = listOf(
                Triple("PING", if (st.pingMs > 0) "${st.pingMs} ms" else "--", 0xFFFBBF24.toInt()),
                Triple("JITTER", if (st.jitterMs >= 0) "${st.jitterMs} ms" else "--", 0xFFFBBF24.toInt()),
                Triple("VIDEO", st.streamingCapable.ifBlank { "--" }, 0xFF4ADE80.toInt()),
                Triple("GAMING", st.gamingRating.ifBlank { "--" }, 0xFF38BDF8.toInt())
            )
            val tileW = (948f - 36f) / 4f
            tiles.forEachIndexed { i, (tLbl, tVal, tCol) ->
                val x0 = 66f + i * (tileW + 12f)
                val r = RectF(x0, 384f, x0 + tileW, 474f)
                c.drawRoundRect(r, 16f, 16f, Paint(Paint.ANTI_ALIAS_FLAG).apply { color = 0xFF1B1F27.toInt() })
                c.drawText(tLbl, x0 + 18f, r.top + 32f, Paint(Paint.ANTI_ALIAS_FLAG).apply {
                    color = tCol; textSize = 19f; typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                })
                c.drawText(tVal, x0 + 18f, r.top + 70f, Paint(Paint.ANTI_ALIAS_FLAG).apply {
                    color = 0xFFFFFFFF.toInt(); textSize = 27f; typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                })
            }

            // Live Sparkline Curve Box
            val chartRect = RectF(66f, 496f, 1014f, 622f)
            c.drawRoundRect(chartRect, 18f, 18f, Paint(Paint.ANTI_ALIAS_FLAG).apply { color = 0xFF0E131B.toInt() })
            val maxV = maxOf(st.downloadHistory.maxOrNull() ?: 1.0, st.uploadHistory.maxOrNull() ?: 1.0, 1.0)
            fun drawCurveOnCanvas(pts: List<Double>, strokeColor: Int) {
                if (pts.size < 2) return
                val p = android.graphics.Path()
                val cw = chartRect.width() - 32f
                val ch = chartRect.height() - 28f
                val step = cw / (pts.size - 1).coerceAtLeast(1)
                pts.forEachIndexed { idx, v ->
                    val x = chartRect.left + 16f + idx * step
                    val y = chartRect.bottom - 14f - ((v / maxV).toFloat().coerceIn(0f, 1f) * ch)
                    if (idx == 0) p.moveTo(x, y) else p.lineTo(x, y)
                }
                c.drawPath(p, Paint(Paint.ANTI_ALIAS_FLAG).apply {
                    style = Paint.Style.STROKE; strokeWidth = 4.5f; color = strokeColor; strokeCap = Paint.Cap.ROUND; strokeJoin = Paint.Join.ROUND
                })
            }
            drawCurveOnCanvas(st.downloadHistory, 0xFF22D3EE.toInt())
            drawCurveOnCanvas(st.uploadHistory, 0xFFC084FC.toInt())

            val sharesDir = File(context.cacheDir, "shares").apply { mkdirs() }
            val outFile = File(sharesDir, "KeepConnect_SpeedTest.png")
            try {
                FileOutputStream(outFile).use { fos ->
                    bmp.compress(Bitmap.CompressFormat.PNG, 95, fos)
                }
            } finally {
                try { bmp.recycle() } catch (_: Throwable) {}
            }

            val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", outFile)
            val shareIntent = Intent(Intent.ACTION_SEND).apply {
                type = "image/png"
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_TEXT, buildShareCaption(st))
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            val chooser = Intent.createChooser(shareIntent, "Share Speed Test Result").apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            android.os.Handler(android.os.Looper.getMainLooper()).post {
                try { context.startActivity(chooser) } catch (_: Throwable) {}
            }
        } catch (e: Throwable) {
            // Fallback to plain text share if image share fails
            val txtIntent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_TEXT, buildShareCaption(st))
            }
            android.os.Handler(android.os.Looper.getMainLooper()).post {
                try {
                    context.startActivity(Intent.createChooser(txtIntent, "Share Speed Test").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                } catch (_: Throwable) {
                    KpcToast.makeText(context, "Share error: ${e.message}", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }
}

@Composable
fun SpeedTestProPanel(
    liveSpeed: LiveSpeedTestState,
    onUpdate: (LiveSpeedTestState) -> Unit
) {
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val isFa = AppTheme.isFa
    val isLight = AppTheme.isLight
    val scope = rememberCoroutineScope()

    var historyList by remember { mutableStateOf(TunnelMonitorEngine.loadSpeedTestHistory(context)) }
    val phase = liveSpeed.phase
    val isActive = phase == SpeedTestPhase.PING || phase == SpeedTestPhase.DOWNLOAD || phase == SpeedTestPhase.UPLOAD

    LaunchedEffect(phase) {
        if (phase == SpeedTestPhase.DONE) {
            historyList = TunnelMonitorEngine.loadSpeedTestHistory(context)
        }
    }

    val dlColor = if (isLight) Color(0xFF0891B2) else Color(0xFF22D3EE)
    val dlEndColor = if (isLight) Color(0xFF059669) else Color(0xFF34D399)
    val ulColor = if (isLight) Color(0xFF7C3AED) else Color(0xFFC084FC)
    val ulEndColor = if (isLight) Color(0xFFDB2777) else Color(0xFFF472B6)
    val pingColor = if (isLight) Color(0xFFD97706) else Color(0xFFFBBF24)

    val activePrimary = when (phase) {
        SpeedTestPhase.PING -> pingColor
        SpeedTestPhase.UPLOAD -> ulColor
        else -> dlColor
    }
    val activeSecondary = when (phase) {
        SpeedTestPhase.PING -> pingColor
        SpeedTestPhase.UPLOAD -> ulEndColor
        else -> dlEndColor
    }

    val displayMbps = when (phase) {
        SpeedTestPhase.DOWNLOAD, SpeedTestPhase.UPLOAD -> liveSpeed.currentMbps
        SpeedTestPhase.DONE -> liveSpeed.downloadMbps
        else -> 0.0
    }
    val targetNeedleFrac = if (displayMbps <= 0.0) 0f
    else (ln(1.0 + displayMbps) / ln(1.0 + 350.0)).toFloat().coerceIn(0f, 1f)
    val animNeedleFrac by animateFloatAsState(
        targetValue = targetNeedleFrac,
        animationSpec = tween(durationMillis = 200, easing = FastOutSlowInEasing),
        label = "proSpeedNeedle"
    )

    val shouldPulseGo = phase == SpeedTestPhase.IDLE || isActive
    val goPulse = if (shouldPulseGo) {
        val inf = rememberInfiniteTransition(label = "SpeedPulse")
        inf.animateFloat(
            initialValue = 0.94f,
            targetValue = 1.08f,
            animationSpec = infiniteRepeatable(tween(1150, easing = FastOutSlowInEasing), RepeatMode.Reverse),
            label = "goPulse"
        ).value
    } else 1.0f

    fun startSpeedTest() {
        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
        scope.launch(Dispatchers.IO) {
            TunnelMonitorEngine.runProSpeedTest(context, 10_000L, 8_000L) { st ->
                scope.launch(Dispatchers.Main) { onUpdate(st) }
            }
        }
    }

    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        // 1. 4-Tile Live Telemetry Header
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            @Composable
            fun MetricBox(title: String, value: String, unit: String, accent: Color, active: Boolean, mod: Modifier) {
                Surface(
                    color = AppTheme.ConfigCardBg,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(if (active) 1.1.dp else 0.8.dp, if (active) accent else AppTheme.ConfigCardBorder),
                    modifier = mod
                ) {
                    Column(modifier = Modifier.padding(vertical = 8.dp, horizontal = 5.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(title, color = accent, fontSize = 8.4.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                        Text(value, color = AppTheme.GrayLight, fontSize = 14.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace, maxLines = 1)
                        Text(unit, color = AppTheme.GrayMuted, fontSize = 8.sp, fontFamily = FontFamily.Monospace)
                    }
                }
            }
            MetricBox(if (isFa) "\u067e\u06cc\u0646\u06af" else "PING", if (liveSpeed.pingMs > 0) "${liveSpeed.pingMs}" else "--", "ms", pingColor, phase == SpeedTestPhase.PING, Modifier.weight(1f))
            MetricBox(if (isFa) "\u062c\u06cc\u062a\u0631" else "JITTER", if (liveSpeed.jitterMs >= 0) "${liveSpeed.jitterMs}" else "--", "ms", pingColor, phase == SpeedTestPhase.PING, Modifier.weight(1f))
            MetricBox(if (isFa) "\u2193 \u062f\u0627\u0646\u0644\u0648\u062f" else "\u2193 DOWN", if (liveSpeed.downloadMbps > 0.0) String.format(Locale.US, "%.1f", liveSpeed.downloadMbps) else "--", "Mbps", dlColor, phase == SpeedTestPhase.DOWNLOAD, Modifier.weight(1f))
            MetricBox(if (isFa) "\u2191 \u0622\u067e\u0644\u0648\u062f" else "\u2191 UP", if (liveSpeed.uploadMbps > 0.0) String.format(Locale.US, "%.1f", liveSpeed.uploadMbps) else "--", "Mbps", ulColor, phase == SpeedTestPhase.UPLOAD, Modifier.weight(1f))
        }

        // 2. Main Cyber Neon Speedometer Card
        Surface(
            color = AppTheme.ConfigCardBg,
            shape = RoundedCornerShape(16.dp),
            border = BorderStroke(1.dp, if (isActive) activePrimary.copy(alpha = 0.65f) else AppTheme.ConfigCardBorder),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 14.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                // Server & Tunnel Badge Row
                val tunnelUp = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
                val srvTitle = liveSpeed.serverName.ifBlank {
                    if (tunnelUp) TunnelVpnService.currentServerLabel.ifBlank { "VPN Tunnel" }
                    else (if (isFa) "\u0634\u0628\u06a9\u0647 \u0645\u0633\u062a\u0642\u06cc\u0645" else "Direct Network")
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.weight(1f)) {
                        Box(modifier = Modifier.size(7.dp).clip(CircleShape).background(if (tunnelUp) Color(0xFF4ADE80) else pingColor))
                        Text(srvTitle, color = AppTheme.GrayLight, fontSize = 11.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    Surface(
                        color = activePrimary.copy(alpha = 0.14f),
                        shape = RoundedCornerShape(6.dp),
                        border = BorderStroke(0.75.dp, activePrimary.copy(alpha = 0.5f))
                    ) {
                        Text(
                            text = if (liveSpeed.qualityGrade.isNotBlank() && phase == SpeedTestPhase.DONE) liveSpeed.qualityGrade
                            else if (tunnelUp) "VPN TUNNEL" else "DIRECT",
                            color = activePrimary,
                            fontSize = 8.8.sp,
                            fontWeight = FontWeight.Black,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.5.dp)
                        )
                    }
                }

                // Glowing Speedometer Gauge / Breathing GO Orb
                Box(contentAlignment = Alignment.Center, modifier = Modifier.size(242.dp)) {
                    if (phase == SpeedTestPhase.IDLE) {
                        Canvas(modifier = Modifier.fillMaxSize()) {
                            val center = Offset(size.width / 2f, size.height / 2f)
                            drawCircle(
                                brush = Brush.radialGradient(
                                    listOf(dlColor.copy(alpha = 0.24f), dlEndColor.copy(alpha = 0.08f), Color.Transparent),
                                    center = center,
                                    radius = size.minDimension * 0.48f * goPulse
                                ),
                                radius = size.minDimension * 0.48f * goPulse,
                                center = center
                            )
                            drawCircle(
                                color = dlColor.copy(alpha = 0.28f),
                                radius = size.minDimension * 0.39f * goPulse,
                                center = center,
                                style = Stroke(width = 1.6.dp.toPx())
                            )
                        }
                        Box(
                            contentAlignment = Alignment.Center,
                            modifier = Modifier
                                .size(156.dp)
                                .clip(CircleShape)
                                .background(
                                    Brush.verticalGradient(
                                        listOf(Color(0xFF063A3B), Color(0xFF02262A), Color(0xFF01161C))
                                    )
                                )
                                .border(2.5.dp, Brush.linearGradient(listOf(dlColor, dlEndColor)), CircleShape)
                                .clickable { startSpeedTest() }
                        ) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text("GO", color = Color.White, fontSize = 38.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace, letterSpacing = 3.sp)
                                Text(if (isFa) "\u0634\u0631\u0648\u0639 \u062a\u0633\u062a \u062d\u0631\u0641\u0647\u200c\u0627\u06cc" else "START PRO TEST", color = dlColor, fontSize = 9.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                            }
                        }
                    } else {
                        Canvas(modifier = Modifier.fillMaxSize()) {
                            val w = size.width; val h = size.height
                            val strokeW = 16.dp.toPx(); val pad = strokeW + 16.dp.toPx()
                            val arcTopLeft = Offset(pad / 2f, pad / 2f); val arcSize = Size(w - pad, h - pad)
                            val center = Offset(w / 2f, h / 2f); val radius = (w - pad) / 2f

                            // Soft center ambient glow
                            drawCircle(
                                brush = Brush.radialGradient(
                                    listOf(activePrimary.copy(alpha = if (isActive) 0.18f * goPulse else 0.10f), Color.Transparent),
                                    center = center,
                                    radius = radius * 0.95f
                                ),
                                radius = radius * 0.95f,
                                center = center
                            )

                            // Background track arc
                            drawArc(
                                color = if (isLight) Color(0xFFD9E1DC) else Color(0xFF252A34),
                                startAngle = 145f,
                                sweepAngle = 250f,
                                useCenter = false,
                                topLeft = arcTopLeft,
                                size = arcSize,
                                style = Stroke(width = strokeW, cap = StrokeCap.Round)
                            )

                            // Active gradient arc
                            val sweep = (250f * animNeedleFrac).coerceAtLeast(if (isActive) 5f else 0f)
                            drawArc(
                                brush = Brush.sweepGradient(listOf(activePrimary, activeSecondary, activePrimary)),
                                startAngle = 145f,
                                sweepAngle = sweep,
                                useCenter = false,
                                topLeft = arcTopLeft,
                                size = arcSize,
                                style = Stroke(width = strokeW, cap = StrokeCap.Round)
                            )

                            // Calibrated tick marks (0..10)
                            for (t in 0..10) {
                                val deg = 145.0 + (t * 25.0)
                                val rad = Math.toRadians(deg)
                                val isMajor = t % 2 == 0
                                val rIn = radius - (if (isMajor) 20.dp.toPx() else 15.dp.toPx())
                                val rOut = radius - 10.dp.toPx()
                                val lit = (t / 10f) <= animNeedleFrac
                                drawLine(
                                    color = if (lit) activeSecondary else Color(0xFF475569),
                                    start = Offset(center.x + cos(rad).toFloat() * rIn, center.y + sin(rad).toFloat() * rIn),
                                    end = Offset(center.x + cos(rad).toFloat() * rOut, center.y + sin(rad).toFloat() * rOut),
                                    strokeWidth = (if (isMajor) 2.4.dp else 1.4.dp).toPx(),
                                    cap = StrokeCap.Round
                                )
                            }

                            // Glowing needle
                            val needleRad = Math.toRadians(145.0 + (250.0 * animNeedleFrac))
                            val needleLen = radius - 26.dp.toPx()
                            drawLine(
                                color = activePrimary.copy(alpha = 0.35f),
                                start = center,
                                end = Offset(center.x + cos(needleRad).toFloat() * needleLen, center.y + sin(needleRad).toFloat() * needleLen),
                                strokeWidth = 7.dp.toPx(),
                                cap = StrokeCap.Round
                            )
                            drawLine(
                                color = Color.White,
                                start = center,
                                end = Offset(center.x + cos(needleRad).toFloat() * needleLen, center.y + sin(needleRad).toFloat() * needleLen),
                                strokeWidth = 2.8.dp.toPx(),
                                cap = StrokeCap.Round
                            )
                            drawCircle(color = activePrimary, radius = 8.dp.toPx(), center = center)
                            drawCircle(color = if (isLight) Color.White else Color(0xFF14181F), radius = 3.5.dp.toPx(), center = center)
                        }

                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            modifier = Modifier.align(Alignment.BottomCenter).padding(bottom = 14.dp)
                        ) {
                            Text(
                                text = when (phase) {
                                    SpeedTestPhase.PING -> "PING & JITTER"
                                    SpeedTestPhase.DOWNLOAD -> if (isFa) "\u2193 \u062f\u0627\u0646\u0644\u0648\u062f (3x)" else "\u2193 DOWNLOAD"
                                    SpeedTestPhase.UPLOAD -> if (isFa) "\u2191 \u0622\u067e\u0644\u0648\u062f (2x)" else "\u2191 UPLOAD"
                                    SpeedTestPhase.DONE -> if (isFa) "\u0645\u06cc\u0627\u0646\u06af\u06cc\u0646 \u062f\u0627\u0646\u0644\u0648\u062f" else "AVG DOWNLOAD"
                                    else -> "ERROR"
                                },
                                color = activePrimary,
                                fontSize = 9.5.sp,
                                fontWeight = FontWeight.ExtraBold,
                                fontFamily = FontFamily.Monospace
                            )
                            Text(
                                text = String.format(Locale.US, "%.2f", displayMbps),
                                color = AppTheme.GrayLight,
                                fontSize = 30.sp,
                                fontWeight = FontWeight.Black,
                                fontFamily = FontFamily.Monospace
                            )
                            Text(
                                text = "Mbps • Peak ${String.format(Locale.US, "%.1f", liveSpeed.peakMbps)}",
                                color = AppTheme.GrayMuted,
                                fontSize = 9.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                }

                // Live Progress Bar + Status Text
                if (phase != SpeedTestPhase.IDLE) {
                    LinearProgressIndicator(
                        progress = { liveSpeed.progress.coerceIn(0f, 1f) },
                        color = activePrimary,
                        trackColor = if (isLight) Color(0xFFD9E1DC) else Color(0xFF252A34),
                        modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(4.dp))
                    )
                }
                if (liveSpeed.statusText.isNotBlank()) {
                    Text(
                        text = liveSpeed.statusText,
                        color = if (phase == SpeedTestPhase.ERROR) Color(0xFFF87171) else AppTheme.GrayMuted,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        textAlign = TextAlign.Center
                    )
                }

                // Dual Gradient Area Live Sparkline Chart
                if (liveSpeed.downloadHistory.size >= 2 || liveSpeed.uploadHistory.size >= 2) {
                    Surface(
                        color = if (isLight) Color(0xFFF2F5F4) else Color(0xFF0E131B),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(0.8.dp, AppTheme.ConfigCardBorder),
                        modifier = Modifier.fillMaxWidth().height(84.dp)
                    ) {
                        Box(modifier = Modifier.fillMaxSize()) {
                            Canvas(modifier = Modifier.fillMaxSize().padding(horizontal = 8.dp, vertical = 10.dp)) {
                                val w = size.width; val h = size.height
                                for (g in 1..2) {
                                    val gy = h * g / 3f
                                    drawLine(Color(0x2294A3B8), Offset(0f, gy), Offset(w, gy), 0.8.dp.toPx())
                                }
                                val maxVal = maxOf(liveSpeed.downloadHistory.maxOrNull() ?: 1.0, liveSpeed.uploadHistory.maxOrNull() ?: 1.0, 1.0)
                                fun drawFilledArea(pts: List<Double>, lineCol: Color) {
                                    if (pts.size < 2) return
                                    val stepX = w / (pts.size - 1).coerceAtLeast(1)
                                    val linePath = Path()
                                    val areaPath = Path()
                                    pts.forEachIndexed { idx, v ->
                                        val x = idx * stepX
                                        val y = h - ((v / maxVal).toFloat().coerceIn(0f, 1f) * h)
                                        if (idx == 0) {
                                            linePath.moveTo(x, y)
                                            areaPath.moveTo(x, h)
                                            areaPath.lineTo(x, y)
                                        } else {
                                            linePath.lineTo(x, y)
                                            areaPath.lineTo(x, y)
                                        }
                                    }
                                    areaPath.lineTo((pts.size - 1) * stepX, h)
                                    areaPath.close()
                                    drawPath(
                                        path = areaPath,
                                        brush = Brush.verticalGradient(listOf(lineCol.copy(alpha = 0.28f), Color.Transparent))
                                    )
                                    drawPath(
                                        path = linePath,
                                        color = lineCol,
                                        style = Stroke(width = 2.2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                                    )
                                }
                                drawFilledArea(liveSpeed.downloadHistory, dlColor)
                                drawFilledArea(liveSpeed.uploadHistory, ulColor)
                            }
                            Row(
                                modifier = Modifier.align(Alignment.TopEnd).padding(horizontal = 8.dp, vertical = 4.dp),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text("● DL", color = dlColor, fontSize = 8.5.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                                Text("● UL", color = ulColor, fontSize = 8.5.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                            }
                        }
                    }
                }

                // 3. Quality Capabilities Summary (shown when DONE)
                if (phase == SpeedTestPhase.DONE) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        @Composable
                        fun CapChip(lbl: String, valStr: String, col: Color, mod: Modifier) {
                            Surface(color = AppTheme.ActionBtnBg, shape = RoundedCornerShape(8.dp), border = BorderStroke(0.75.dp, col.copy(alpha = 0.45f)), modifier = mod) {
                                Column(modifier = Modifier.padding(vertical = 6.dp, horizontal = 6.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                                    Text(lbl, color = AppTheme.GrayMuted, fontSize = 8.sp, fontFamily = FontFamily.Monospace)
                                    Text(valStr, color = col, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, maxLines = 1)
                                }
                            }
                        }
                        CapChip("VIDEO", liveSpeed.streamingCapable.ifBlank { "--" }, Color(0xFF4ADE80), Modifier.weight(1f))
                        CapChip("GAMING", liveSpeed.gamingRating.ifBlank { "--" }, Color(0xFF38BDF8), Modifier.weight(1f))
                        CapChip("MIN/MAX", if (liveSpeed.minPingMs > 0) "${liveSpeed.minPingMs}/${liveSpeed.maxPingMs}" else "--", pingColor, Modifier.weight(1f))
                        CapChip("LOSS", "${liveSpeed.packetLossPct}%", if (liveSpeed.packetLossPct == 0) Color(0xFF4ADE80) else Color(0xFFF87171), Modifier.weight(0.8f))
                    }
                }

                // 4. Primary Action Row: Stop / Re-Test + Share Card (PNG) + Copy Text
                if (phase != SpeedTestPhase.IDLE) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                        Button(
                            onClick = {
                                if (isActive) TunnelMonitorEngine.cancelSpeedTest()
                                else startSpeedTest()
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = if (isActive) Color(0xFFB91C1C) else Color(0xFF024F4D)),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.weight(1.1f).height(42.dp)
                        ) {
                            Icon(if (isActive) Icons.Rounded.Stop else Icons.Rounded.Refresh, contentDescription = null, tint = Color.White, modifier = Modifier.size(17.dp))
                            Spacer(modifier = Modifier.width(5.dp))
                            Text(
                                text = if (isActive) (if (isFa) "\u062a\u0648\u0642\u0641" else "Stop") else (if (isFa) "\u062a\u0633\u062a \u0645\u062c\u062f\u062f" else "Test Again"),
                                color = Color.White,
                                fontWeight = FontWeight.ExtraBold,
                                fontSize = 11.sp
                            )
                        }
                        if (phase == SpeedTestPhase.DONE) {
                            Button(
                                onClick = {
                                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                    val snap = liveSpeed
                                    scope.launch(Dispatchers.IO) {
                                        SpeedTestShareHelper.generateAndShareImageCard(context, snap)
                                    }
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF0E7490)),
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.weight(1f).height(42.dp)
                            ) {
                                Icon(Icons.Rounded.Share, contentDescription = "Share", tint = Color.White, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(5.dp))
                                Text(if (isFa) "\u0627\u0634\u062a\u0631\u0627\u06a9\u200c\u06af\u0630\u0627\u0631\u06cc" else "Share", color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 11.sp)
                            }
                            Surface(
                                color = AppTheme.ActionBtnBg,
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(0.85.dp, AppTheme.ActionBtnBorder),
                                modifier = Modifier.size(42.dp).clickable {
                                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    cm.setPrimaryClip(ClipData.newPlainText("KeepConnect SpeedTest", SpeedTestShareHelper.buildShareCaption(liveSpeed)))
                                    KpcToast.makeText(context, if (isFa) "\u0646\u062a\u06cc\u062c\u0647 \u06a9\u067e\u06cc \u0634\u062f" else "Speed test copied", Toast.LENGTH_SHORT).show()
                                }
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy", tint = dlColor, modifier = Modifier.size(17.dp))
                                }
                            }
                        }
                    }
                }
            }
        }

        // 5. Recent Speed Tests History
        if (historyList.isNotEmpty()) {
            Surface(
                color = AppTheme.ConfigCardBg,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(0.85.dp, AppTheme.ConfigCardBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text(if (isFa) "\u062a\u0627\u0631\u06cc\u062e\u0686\u0647 \u062a\u0633\u062a\u200c\u0647\u0627\u06cc \u0627\u062e\u06cc\u0631 (${historyList.size})" else "Recent Speed Tests (${historyList.size})", color = Color(0xFF2DD4BF), fontSize = 11.sp, fontWeight = FontWeight.ExtraBold)
                        Icon(
                            Icons.Rounded.DeleteOutline,
                            contentDescription = "Clear History",
                            tint = Color(0xFFFCA5A5),
                            modifier = Modifier.size(17.dp).clickable {
                                TunnelMonitorEngine.clearSpeedTestHistory(context)
                                historyList = emptyList()
                            }
                        )
                    }
                    historyList.forEach { item ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(AppTheme.ActionBtnBg)
                                .padding(horizontal = 9.dp, vertical = 6.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f).padding(end = 6.dp)) {
                                Text(item.serverName, color = AppTheme.GrayLight, fontSize = 10.5.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text("${item.timestamp} • Ping ${if (item.pingMs > 0) "${item.pingMs}ms" else "--"}", color = AppTheme.GrayMuted, fontSize = 8.8.sp, fontFamily = FontFamily.Monospace)
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                Text("↓${String.format(Locale.US, "%.1f", item.downloadMbps)}", color = dlColor, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                                Text("↑${String.format(Locale.US, "%.1f", item.uploadMbps)}", color = ulColor, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                                if (item.grade.isNotBlank()) {
                                    Surface(color = Color(0x224ADE80), shape = RoundedCornerShape(4.dp)) {
                                        Text(item.grade.substringBefore(" "), color = Color(0xFF4ADE80), fontSize = 8.5.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.5.dp))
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