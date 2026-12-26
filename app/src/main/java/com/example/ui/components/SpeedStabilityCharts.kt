package com.example.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.model.NetworkSyncStatus
import com.example.data.model.SpeedSample
import com.example.data.model.TunnelConnectionState
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.CyanSecondary
import com.example.ui.theme.EmeraldPrimary
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RoseError
import java.util.Locale
import kotlin.math.max

@Composable
fun RealTimeSpeedChart(
    samples: List<SpeedSample>,
    currentDownKbps: Float,
    currentUpKbps: Float,
    modifier: Modifier = Modifier
) {
    val surfaceBorder = MaterialTheme.colorScheme.outline
    val textSecondary = MaterialTheme.colorScheme.onSurfaceVariant

    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(0.6.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "نمودار سرعت لحظه‌ای",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    SpeedLegendChip(label = "دانلود", value = formatSpeedKbps(currentDownKbps), color = CyanSecondary)
                    SpeedLegendChip(label = "آپلود", value = formatSpeedKbps(currentUpKbps), color = EmeraldPrimary)
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            val maxVal = max(
                10f,
                samples.maxOfOrNull { max(it.downloadKbps, it.uploadKbps) } ?: 10f
            ) * 1.15f

            val dashEffect = androidx.compose.runtime.remember {
                PathEffect.dashPathEffect(floatArrayOf(8f, 8f), 0f)
            }
            val linePath = androidx.compose.runtime.remember { Path() }
            val fillPath = androidx.compose.runtime.remember { Path() }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(84.dp)
            ) {
                Canvas(modifier = Modifier.fillMaxSize()) {
                    val w = size.width
                    val h = size.height
                    val gridStroke = 1.dp.toPx()
                    for (i in 1..4) {
                        val y = h * (i * 0.25f)
                        drawLine(
                            color = surfaceBorder.copy(alpha = 0.55f),
                            start = Offset(0f, y),
                            end = Offset(w, y),
                            strokeWidth = gridStroke,
                            pathEffect = dashEffect
                        )
                    }

                    if (samples.size >= 2) {
                        drawSmoothSeriesIndexed(
                            samples = samples,
                            isDownload = true,
                            maxVal = maxVal,
                            strokeColor = CyanSecondary,
                            w = w,
                            h = h,
                            linePath = linePath,
                            fillPath = fillPath
                        )
                        drawSmoothSeriesIndexed(
                            samples = samples,
                            isDownload = false,
                            maxVal = maxVal,
                            strokeColor = EmeraldPrimary,
                            w = w,
                            h = h,
                            linePath = linePath,
                            fillPath = fillPath
                        )
                    }
                }

                if (samples.size < 2) {
                    Text(
                        text = "با برقراری اتصال، نمودار ترافیک زنده ترسیم می‌شود",
                        style = MaterialTheme.typography.bodyMedium,
                        color = textSecondary,
                        modifier = Modifier.align(Alignment.Center)
                    )
                }
            }
        }
    }
}

private fun androidx.compose.ui.graphics.drawscope.DrawScope.drawSmoothSeriesIndexed(
    samples: List<SpeedSample>,
    isDownload: Boolean,
    maxVal: Float,
    strokeColor: Color,
    w: Float,
    h: Float,
    linePath: Path,
    fillPath: Path
) {
    val n = samples.size
    if (n < 2) return
    val padY = 3.dp.toPx()
    val usableH = (h - 6.dp.toPx()).coerceAtLeast(1f)
    val stepX = w / (n - 1).coerceAtLeast(1)

    fun yAt(i: Int): Float {
        val v = if (isDownload) samples[i].downloadKbps else samples[i].uploadKbps
        return h - ((v / maxVal).coerceIn(0f, 1f) * usableH) - padY
    }

    linePath.reset()
    val firstY = yAt(0)
    linePath.moveTo(0f, firstY)
    var prevX = 0f
    var prevY = firstY
    for (i in 1 until n) {
        val x = i * stepX
        val y = yAt(i)
        val cx = (prevX + x) * 0.5f
        linePath.cubicTo(cx, prevY, cx, y, x, y)
        prevX = x
        prevY = y
    }

    fillPath.reset()
    fillPath.addPath(linePath)
    fillPath.lineTo(prevX, h)
    fillPath.lineTo(0f, h)
    fillPath.close()

    drawPath(
        path = fillPath,
        brush = Brush.verticalGradient(
            colors = listOf(strokeColor.copy(alpha = 0.28f), strokeColor.copy(alpha = 0.0f)),
            startY = 0f,
            endY = h
        )
    )
    drawPath(
        path = linePath,
        color = strokeColor,
        style = Stroke(width = 2.2.dp.toPx(), cap = StrokeCap.Round)
    )
}

@Composable
private fun SpeedLegendChip(label: String, value: String, color: Color) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color)
        )
        Spacer(modifier = Modifier.width(5.dp))
        Text(
            text = "$label ",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface
        )
    }
}

@Composable
fun StabilityArcGauge(
    score: Float,
    latencyMs: Int,
    jitterMs: Int,
    lossPercent: Float,
    modifier: Modifier = Modifier
) {
    val gaugeColor = when {
        score >= 80f -> EmeraldPrimary
        score >= 55f -> AmberWarning
        else -> RoseError
    }
    val trackColor = MaterialTheme.colorScheme.surfaceVariant
    val animatedSweep by animateFloatAsState(
        targetValue = (score.coerceIn(0f, 100f) / 100f) * 240f,
        animationSpec = tween(450),
        label = "stabilitySweep"
    )

    Row(
        modifier = modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Box(
            modifier = Modifier.size(94.dp),
            contentAlignment = Alignment.Center
        ) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val stroke = 8.dp.toPx()
                val arcSize = Size(size.width - stroke, size.height - stroke)
                val topLeft = Offset(stroke / 2f, stroke / 2f)
                drawArc(
                    color = trackColor,
                    startAngle = 150f,
                    sweepAngle = 240f,
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(width = stroke, cap = StrokeCap.Round)
                )
                drawArc(
                    color = gaugeColor,
                    startAngle = 150f,
                    sweepAngle = animatedSweep,
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(width = stroke, cap = StrokeCap.Round)
                )
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                    text = "${score.toInt()}%",
                    style = MaterialTheme.typography.titleLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                    fontWeight = FontWeight.Bold,
                    color = gaugeColor
                )
                Text(
                    text = "پایداری",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            MetricMiniRow("پینگ تاخیر", if (latencyMs > 0) "${latencyMs} ms" else "—")
            MetricMiniRow("نوسان (Jitter)", if (jitterMs > 0) "${jitterMs} ms" else "0 ms")
            MetricMiniRow("اتلاف بسته", String.format(Locale.US, "%.1f%%", lossPercent))
        }
    }
}

@Composable
private fun MetricMiniRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelLarge.copy(fontFamily = JetBrainsMonoFontFamily),
            color = MaterialTheme.colorScheme.onSurface
        )
    }
}

fun formatSpeedKbps(kbps: Float): String {
    return if (kbps >= 1024f) {
        String.format(Locale.US, "%.1f MB/s", kbps / 1024f)
    } else {
        String.format(Locale.US, "%.1f KB/s", kbps)
    }
}

fun formatBytesHuman(bytes: Long): String {
    return when {
        bytes < 1024L -> "$bytes B"
        bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024f)
        bytes < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f MB", bytes / (1024f * 1024f))
        else -> String.format(Locale.US, "%.2f GB", bytes / (1024f * 1024f * 1024f))
    }
}
