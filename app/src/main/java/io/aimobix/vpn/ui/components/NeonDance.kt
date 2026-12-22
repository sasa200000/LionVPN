package io.aimobix.vpn.ui.components

import android.content.Context
import android.content.SharedPreferences
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin

/**
 * LionVPN "رقص نور" (light-dance) system.
 *
 * One shared 1-second ticker drives every consumer, so the connect ring,
 * the download/upload chips, the protocol pill and the sea-wave chart all
 * change colour on the same beat. The user can turn the whole effect off
 * and pick the outline shape from Settings.
 */
object NeonDanceStore {

    enum class NeonShape(val key: String, val labelFa: String, val labelEn: String) {
        CIRCLE("circle", "دایره", "Circle"),
        ROUNDED("rounded", "گرد", "Rounded"),
        CUT("cut", "گوشه‌بر", "Cut corners"),
        HEX("hex", "شش‌ضلعی", "Hexagon"),
        STAR("star", "ستاره", "Star"),
        WAVE("wave", "موجی", "Wave");

        companion object {
            fun fromKey(key: String?): NeonShape =
                entries.firstOrNull { it.key == key } ?: CIRCLE
        }
    }

    /** Rainbow palette; index 0 is the canary yellow used before connecting. */
    val Palette: List<Color> = listOf(
        Color(0xFFFFD400), // canary yellow — pre-connect ring
        Color(0xFFFF8A00), // amber
        Color(0xFFFF3B30), // red
        Color(0xFFFF2D95), // pink
        Color(0xFFB967FF), // violet
        Color(0xFF3D8BFF), // blue
        Color(0xFF00E5A8), // mint
        Color(0xFF9BE800), // lime
    )

    const val PREFS_NAME = "lion_neon"
    const val KEY_ENABLED = "neon_enabled"
    const val KEY_SHAPE = "neon_shape"

    private val _enabled = androidx.compose.runtime.mutableStateOf(true)
    val enabled: State<Boolean> get() = _enabled

    private val _shape = androidx.compose.runtime.mutableStateOf(NeonShape.CIRCLE)
    val shape: State<NeonShape> get() = _shape

    private val _tick = androidx.compose.runtime.mutableStateOf(0)
    /** Increments once per second; every neon element keys off it. */
    val tick: State<Int> get() = _tick

    @Volatile
    private var loaded = false
    private var ticker: Thread? = null

    /** Idempotent; safe to call from any composable. */
    fun ensureLoaded(context: Context) {
        if (loaded) return
        synchronized(this) {
            if (loaded) return
            val prefs = context.applicationContext
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            _enabled.value = prefs.getBoolean(KEY_ENABLED, true)
            _shape.value = NeonShape.fromKey(prefs.getString(KEY_SHAPE, null))
            loaded = true
            startTicker()
        }
    }

    private fun startTicker() {
        if (ticker?.isAlive == true) return
        ticker = Thread {
            while (true) {
                try {
                    Thread.sleep(1000L)
                } catch (_: InterruptedException) {
                    return@Thread
                }
                _tick.value = (_tick.value + 1) % 100_000
            }
        }.apply {
            isDaemon = true
            name = "lion-neon-tick"
            start()
        }
    }

    fun prefs(context: Context): SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun setEnabled(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_ENABLED, value).apply()
        _enabled.value = value
    }

    fun setShape(context: Context, shape: NeonShape) {
        prefs(context).edit().putString(KEY_SHAPE, shape.key).apply()
        _shape.value = shape
    }

    /** Colour for [tick] with an optional per-element offset so elements differ. */
    fun colorAt(tick: Int, offset: Int = 0): Color {
        val n = Palette.size
        val i = (((tick + offset) % n) + n) % n
        return Palette[i]
    }
}

/** Reads the shared ticker; recomposes every second. */
@Composable
fun rememberNeonTick(): Int {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    LaunchedEffect(Unit) { NeonDanceStore.ensureLoaded(ctx) }
    return NeonDanceStore.tick.value
}

@Composable
fun rememberNeonEnabled(): Boolean {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    LaunchedEffect(Unit) { NeonDanceStore.ensureLoaded(ctx) }
    return NeonDanceStore.enabled.value
}

@Composable
fun rememberNeonShape(): NeonDanceStore.NeonShape {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    LaunchedEffect(Unit) { NeonDanceStore.ensureLoaded(ctx) }
    return NeonDanceStore.shape.value
}

/** Continuous rotation angle for the sweeping highlight (0f..360f). */
@Composable
fun rememberNeonSweep(): Float {
    val transition = rememberInfiniteTransition(label = "neonSweep")
    val angle by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(
                durationMillis = 3200,
                easing = LinearEasing,
            ),
        ),
        label = "neonSweepAngle",
    )
    return angle
}

/** Outline path for the selected shape, inset so the stroke stays inside. */
fun neonPath(shape: NeonDanceStore.NeonShape, size: Size, inset: Float): Path {
    val path = Path()
    val w = size.width
    val h = size.height
    val left = inset
    val top = inset
    val right = w - inset
    val bottom = h - inset
    val cw = right - left
    val ch = bottom - top
    when (shape) {
        NeonDanceStore.NeonShape.CIRCLE -> {
            val d = min(cw, ch)
            val ox = left + (cw - d) / 2f
            val oy = top + (ch - d) / 2f
            path.addOval(androidx.compose.ui.geometry.Rect(ox, oy, ox + d, oy + d))
        }
        NeonDanceStore.NeonShape.ROUNDED -> {
            val r = min(cw, ch) * 0.30f
            path.addRoundRect(
                androidx.compose.ui.geometry.RoundRect(
                    left, top, right, bottom,
                    androidx.compose.ui.geometry.CornerRadius(r, r),
                ),
            )
        }
        NeonDanceStore.NeonShape.CUT -> {
            val c = min(cw, ch) * 0.26f
            path.moveTo(left + c, top)
            path.lineTo(right - c, top)
            path.lineTo(right, top + c)
            path.lineTo(right, bottom - c)
            path.lineTo(right - c, bottom)
            path.lineTo(left + c, bottom)
            path.lineTo(left, bottom - c)
            path.lineTo(left, top + c)
            path.close()
        }
        NeonDanceStore.NeonShape.HEX -> {
            val cx = left + cw / 2f
            val cy = top + ch / 2f
            val rx = cw / 2f
            val ry = ch / 2f
            for (i in 0 until 6) {
                val a = (PI / 3.0) * i - PI / 2.0
                val x = cx + (rx * cos(a)).toFloat()
                val y = cy + (ry * sin(a)).toFloat()
                if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
            }
            path.close()
        }
        NeonDanceStore.NeonShape.STAR -> {
            val cx = left + cw / 2f
            val cy = top + ch / 2f
            val rx = cw / 2f
            val ry = ch / 2f
            for (i in 0 until 10) {
                val outer = i % 2 == 0
                val a = (PI / 5.0) * i - PI / 2.0
                val rr = if (outer) 1.0 else 0.52
                val x = cx + (rx * rr * cos(a)).toFloat()
                val y = cy + (ry * rr * sin(a)).toFloat()
                if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
            }
            path.close()
        }
        NeonDanceStore.NeonShape.WAVE -> {
            // Rounded rect whose edges ripple like a small sea swell.
            val steps = 96
            val amp = min(cw, ch) * 0.035f
            for (i in 0..steps) {
                val t = i / steps.toFloat()
                val a = t * (2f * PI.toFloat())
                val x = left + cw * t
                val y = top + amp * sin(a * 3f)
                if (i == 0) path.moveTo(x, y + amp) else path.lineTo(x, y + amp)
            }
            for (i in 0..steps) {
                val t = i / steps.toFloat()
                val a = t * (2f * PI.toFloat())
                val x = right - amp * sin(a * 3f)
                val y = top + ch * t
                path.lineTo(x, y)
            }
            for (i in 0..steps) {
                val t = i / steps.toFloat()
                val a = t * (2f * PI.toFloat())
                val x = right - cw * t
                val y = bottom - amp * sin(a * 3f)
                path.lineTo(x, y)
            }
            for (i in 0..steps) {
                val t = i / steps.toFloat()
                val a = t * (2f * PI.toFloat())
                val x = left + amp * sin(a * 3f)
                val y = bottom - ch * t
                path.lineTo(x, y)
            }
            path.close()
        }
    }
    return path
}

/**
 * Draws a glowing light-dance outline around [content].
 *  - [baseColor] set  -> fixed colour (canary yellow before connecting).
 *  - [baseColor] null -> colour cycles once per second from the palette.
 *  - [enabled] false  -> no ring at all (content still renders).
 */
@Composable
fun NeonRing(
    shape: NeonDanceStore.NeonShape,
    enabled: Boolean,
    modifier: Modifier = Modifier,
    strokeWidth: Dp = 2.4.dp,
    glow: Boolean = true,
    baseColor: Color? = null,
    offset: Int = 0,
    contentAlignment: Alignment = Alignment.Center,
    content: @Composable BoxScope.() -> Unit,
) {
    val tick = rememberNeonTick()
    val sweep = rememberNeonSweep()
    Box(modifier = modifier, contentAlignment = contentAlignment) {
        if (enabled) {
            Canvas(modifier = Modifier.matchParentSize()) {
                val strokePx = strokeWidth.toPx()
                val pad = if (glow) strokePx * 2.8f else strokePx * 1.5f
                val path = neonPath(shape, Size(size.width, size.height), pad)
                val color = baseColor ?: NeonDanceStore.colorAt(tick, offset)
                val pivot = Offset(size.width / 2f, size.height / 2f)
                rotate(degrees = sweep, pivot = pivot) {
                    val brush = Brush.sweepGradient(
                        colors = listOf(
                            color,
                            color.copy(alpha = 0.16f),
                            color,
                            color.copy(alpha = 0.28f),
                            color,
                        ),
                        center = pivot,
                    )
                    if (glow) {
                        drawPath(
                            path = path,
                            brush = brush,
                            style = Stroke(
                                width = strokePx * 2.6f,
                                cap = StrokeCap.Round,
                                join = StrokeJoin.Round,
                            ),
                            alpha = 0.14f,
                        )
                        drawPath(
                            path = path,
                            brush = brush,
                            style = Stroke(
                                width = strokePx * 1.7f,
                                cap = StrokeCap.Round,
                                join = StrokeJoin.Round,
                            ),
                            alpha = 0.30f,
                        )
                    }
                    drawPath(
                        path = path,
                        brush = brush,
                        style = Stroke(
                            width = strokePx,
                            cap = StrokeCap.Round,
                            join = StrokeJoin.Round,
                        ),
                    )
                }
            }
        }
        content()
    }
}

