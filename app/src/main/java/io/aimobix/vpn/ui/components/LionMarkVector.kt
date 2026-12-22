package io.aimobix.vpn.ui.components

import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathFillType

/**
 * LionVPN mark as vector paths on the same 100x100 grid the theme swatches and
 * connect medallion scale with (see [AimobixLogoVector] for the original).
 *
 * The mark is a stylised lion's head drawn as a closed mane outline plus the
 * inner face, so an EvenOdd fill renders the mane ring with a hollow face -
 * exactly the silhouette of the launcher icon.
 */
object LionMarkVector {

    /** Outer mane outline (100x100 design grid). */
    val unitOuterPath: Path by lazy { buildOuter(1f) }

    /** Inner face cut-out. */
    val unitInnerPath: Path by lazy { buildInner(1f) }

    /** Mane ring filled with EvenOdd: outer minus inner. */
    val unitFullPath: Path by lazy {
        Path().apply {
            fillType = PathFillType.EvenOdd
            addPath(unitOuterPath)
            addPath(unitInnerPath)
        }
    }

    fun buildOuter(scale: Float = 1f): Path = Path().apply {
        val s = scale
        // Mane: 12 rounded spikes around a circle, drawn as one smooth path.
        val cx = 50f * s
        val cy = 50f * s
        val outer = 46f * s
        val inner = 33f * s
        val spikes = 12
        var first = true
        for (i in 0 until spikes * 2) {
            val r = if (i % 2 == 0) outer else inner
            val a = (Math.PI * i / spikes) - Math.PI / 2
            val x = cx + (r * Math.cos(a)).toFloat()
            val y = cy + (r * Math.sin(a)).toFloat()
            if (first) {
                moveTo(x, y)
                first = false
            } else {
                lineTo(x, y)
            }
        }
        close()
        // Ears: two triangles on top of the mane.
        moveTo(30f * s, 24f * s)
        lineTo(24f * s, 6f * s)
        lineTo(43f * s, 17f * s)
        close()
        moveTo(70f * s, 24f * s)
        lineTo(76f * s, 6f * s)
        lineTo(57f * s, 17f * s)
        close()
    }

    fun buildInner(scale: Float = 1f): Path = Path().apply {
        val s = scale
        // Face: a rounded muzzle with a brow, cut out of the mane.
        moveTo(50f * s, 20f * s)
        cubicTo(66f * s, 20f * s, 76f * s, 32f * s, 76f * s, 48f * s)
        cubicTo(76f * s, 64f * s, 64f * s, 76f * s, 50f * s, 76f * s)
        cubicTo(36f * s, 76f * s, 24f * s, 64f * s, 24f * s, 48f * s)
        cubicTo(24f * s, 32f * s, 34f * s, 20f * s, 50f * s, 20f * s)
        close()
        // Eyes.
        moveTo(41f * s, 42f * s)
        lineTo(45f * s, 42f * s)
        lineTo(45f * s, 46f * s)
        lineTo(41f * s, 46f * s)
        close()
        moveTo(55f * s, 42f * s)
        lineTo(59f * s, 42f * s)
        lineTo(59f * s, 46f * s)
        lineTo(55f * s, 46f * s)
        close()
        // Muzzle / nose.
        moveTo(46f * s, 56f * s)
        lineTo(54f * s, 56f * s)
        lineTo(50f * s, 61f * s)
        close()
    }
}
