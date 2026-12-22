package io.aimobix.vpn.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.aimobix.vpn.service.LiveTelemetryTracker
import io.aimobix.vpn.service.TelemetrySnapshot
import io.aimobix.vpn.ui.strings.AimobixCopy
import io.aimobix.vpn.ui.theme.AimobixColors
import kotlin.math.PI
import kotlin.math.sin

/**
 * 100% REAL live traffic & ping telemetry card shown on HomeScreen:
 *  - Plots real per-second `TrafficStats.getUidRxBytes/TxBytes` deltas (peaks, steady speed,
 *    and drops all the way to 0 B/s when traffic stops!).
 *  - Shows real live Ping RTT in `ms` (green/amber/red `Timeout`).
 */
@Composable
fun LiveTelemetryChart(
    snapshot: TelemetrySnapshot,
    isConnected: Boolean,
    copy: AimobixCopy,
    modifier: Modifier = Modifier,
) {
    val neonEnabled = rememberNeonEnabled()
    val neonShape = rememberNeonShape()
    val tick = rememberNeonTick()
    // Sea-swell phase: the waveform drifts like water instead of sitting still.
    val waveTransition = rememberInfiniteTransition(label = "seaSwell")
    val wavePhase by waveTransition.animateFloat(
        initialValue = 0f,
        targetValue = (2f * Math.PI).toFloat(),
        animationSpec = infiniteRepeatable(
            animation = tween(3000, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "seaSwellPhase",
    )

    val pingColor = when {
        !isConnected || snapshot.currentPingMs == 0L -> AimobixColors.TextSecondary
        snapshot.currentPingMs < 0L -> AimobixColors.ErrorRed
        snapshot.currentPingMs <= 260L -> AimobixColors.ConnectedGreen
        snapshot.currentPingMs <= 650L -> AimobixColors.AmberGold
        else -> AimobixColors.ErrorRed
    }
    val pingText = when {
        !isConnected -> "—"
        snapshot.currentPingMs > 0L -> "${snapshot.currentPingMs} ms"
        snapshot.currentPingMs < 0L -> copy.telemetryStalled
        else -> "…"
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .glassSurface(
                shape = RoundedCornerShape(22.dp),
                topAlpha = 0.14f,
                bottomAlpha = 0.04f,
                borderTopAlpha = 0.30f,
                borderBottomAlpha = 0.10f,
                accentTint = if (snapshot.isStalled) AimobixColors.ErrorRed else AimobixColors.ConnectedGreen,
                borderWidth = 0.9.dp,
                tintColor = Color(0xFF0E1220),
                tintAlpha = 0.62f,
            )
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        // Live metrics row: ↓ Download | ↑ Upload | Ping ms
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                // Light-dance rings around ↓ download and ↑ upload — a new
                // colour every second, same beat as the connect ring.
                NeonRing(
                    shape = neonShape,
                    enabled = neonEnabled,
                    strokeWidth = 1.3.dp,
                    offset = 1,
                ) {
                    MetricChip(
                        dotColor = AimobixColors.ConnectedGreen,
                        label = "↓ ${LiveTelemetryTracker.formatRate(snapshot.currentRxBps)}",
                    )
                }
                NeonRing(
                    shape = neonShape,
                    enabled = neonEnabled,
                    strokeWidth = 1.3.dp,
                    offset = 5,
                ) {
                    MetricChip(
                        dotColor = AimobixColors.AmberGold,
                        label = "↑ ${LiveTelemetryTracker.formatRate(snapshot.currentTxBps)}",
                    )
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    modifier = Modifier
                        .clip(RoundedCornerShape(percent = 50))
                        .background(pingColor.copy(alpha = 0.14f))
                        .border(0.6.dp, pingColor.copy(alpha = 0.38f), RoundedCornerShape(percent = 50))
                        .padding(horizontal = 7.dp, vertical = 2.5.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(5.5.dp)
                            .clip(CircleShape)
                            .background(pingColor),
                    )
                    Text(
                        text = pingText,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = pingColor,
                    )
                }
            }
        }

        // Real Canvas waveform (always left-to-right time axis)
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(64.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(Color.Black.copy(alpha = 0.28f)),
        ) {
            val samples = snapshot.samples
            if (samples.size < 2) {
                Text(
                    text = if (isConnected) "…" else copy.telemetryIdle,
                    fontSize = 10.sp,
                    color = AimobixColors.TextSecondary.copy(alpha = 0.72f),
                    modifier = Modifier.align(Alignment.Center),
                )
            } else {
                Canvas(modifier = Modifier.fillMaxSize().padding(vertical = 4.dp)) {
                    val w = size.width
                    val h = size.height
                    // Faint horizontal guide lines
                    for (step in 1..2) {
                        val y = h * step / 3f
                        drawLine(
                            color = Color.White.copy(alpha = 0.08f),
                            start = Offset(0f, y),
                            end = Offset(w, y),
                            strokeWidth = 1f,
                        )
                    }

                    val maxVal = maxOf(
                        samples.maxOfOrNull { maxOf(it.rxBytesPerSec, it.txBytesPerSec) } ?: 1L,
                        1024L, // minimum 1 KB/s scale so tiny noise doesn't look like a storm
                    ).toFloat()

                    val dx = w / (samples.size - 1).coerceAtLeast(1)

                    // Sea-swell: a slow sine drifts under the real samples so the
                    // trace moves like water instead of sitting still.
                    val swellAmp = h * 0.055f

                    fun swell(x: Float): Float =
                        sin((x / w) * (2f * PI.toFloat()) * 1.6f + wavePhase) * swellAmp

                    fun buildPath(selector: (io.aimobix.vpn.service.TelemetrySample) -> Long): Path {
                        val p = Path()
                        samples.forEachIndexed { idx, s ->
                            val x = idx * dx
                            val norm = (selector(s).toFloat() / maxVal).coerceIn(0f, 1f)
                            val y = h - norm * (h * 0.90f) - h * 0.04f + swell(x)
                            if (idx == 0) {
                                p.moveTo(x, y)
                            } else {
                                val prevNorm = (selector(samples[idx - 1]).toFloat() / maxVal).coerceIn(0f, 1f)
                                val prevY = h - prevNorm * (h * 0.90f) - h * 0.04f + swell((idx - 1) * dx)
                                val cx = (idx - 0.5f) * dx
                                p.cubicTo(cx, prevY, cx, y, x, y)
                            }
                        }
                        return p
                    }

                    // Download area fill — colour follows the 1-second beat.
                    val rxC = NeonDanceStore.colorAt(tick, 0)
                    val txC = NeonDanceStore.colorAt(tick, 3)
                    val rxPath = buildPath { it.rxBytesPerSec }
                    val rxArea = Path().apply {
                        addPath(rxPath)
                        lineTo(w, h)
                        lineTo(0f, h)
                        close()
                    }
                    drawPath(
                        path = rxArea,
                        brush = Brush.verticalGradient(
                            colors = listOf(
                                rxC.copy(alpha = 0.34f),
                                Color.Transparent,
                            )
                        ),
                    )
                    drawPath(
                        path = rxPath,
                        color = rxC,
                        style = Stroke(width = 2.6f, cap = StrokeCap.Round, join = StrokeJoin.Round),
                    )

                    // Upload line
                    val txPath = buildPath { it.txBytesPerSec }
                    drawPath(
                        path = txPath,
                        color = txC.copy(alpha = 0.92f),
                        style = Stroke(width = 2.0f, cap = StrokeCap.Round, join = StrokeJoin.Round),
                    )
                }
            }
        }

        // Peak & total footer row
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "${copy.telemetryPeak}: ↓${LiveTelemetryTracker.formatRate(snapshot.peakRxBps)}  ↑${LiveTelemetryTracker.formatRate(snapshot.peakTxBps)}",
                    fontSize = 9.sp,
                    fontFamily = FontFamily.Monospace,
                    color = AimobixColors.TextSecondary.copy(alpha = 0.82f),
                )
                Spacer(modifier = Modifier.size(4.dp))
                Text(
                    text = "${formatTotalBytes(snapshot.totalRxBytes)}↓  ${formatTotalBytes(snapshot.totalTxBytes)}↑",
                    fontSize = 9.sp,
                    fontFamily = FontFamily.Monospace,
                    color = AimobixColors.TextSecondary.copy(alpha = 0.72f),
                )
            }
        }
    }
}

@Composable
private fun MetricChip(dotColor: Color, label: String) {
    Row(
        modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Box(
            modifier = Modifier
                .size(6.dp)
                .clip(CircleShape)
                .background(dotColor),
        )
        Text(
            text = label,
            fontSize = 10.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.SemiBold,
            color = AimobixColors.TextPrimary,
        )
    }
}

private fun formatTotalBytes(bytes: Long): String = when {
    bytes >= 1_073_741_824L -> String.format(java.util.Locale.US, "%.2fGB", bytes / 1_073_741_824.0)
    bytes >= 1_048_576L -> String.format(java.util.Locale.US, "%.1fMB", bytes / 1_048_576.0)
    bytes >= 1_024L -> String.format(java.util.Locale.US, "%.0fKB", bytes / 1_024.0)
    else -> "${bytes}B"
}
