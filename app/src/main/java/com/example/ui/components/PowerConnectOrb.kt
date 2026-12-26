package com.example.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Fill
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.example.data.model.TunnelConnectionState
import kotlin.math.cos
import kotlin.math.sin

/**
 * Azarakhsh signature connect button: a glass "plasma sphere" with a lightning bolt.
 * Reproduces the approved "Plasma" web demo layer by layer:
 *   ambient glow -> drop shadow -> ripples -> rim -> sphere (dark base, bottom-lit gradient,
 *   two soft rotating plasma lobes, inner bottom glow, edge ring) -> glass highlights -> bolt.
 *
 * Colour handling: every fade goes to the SAME colour with alpha 0 (never Color.Transparent).
 * Android interpolates gradients without premultiplying, so fading to transparent black turns
 * every glow muddy/grey; fading to the same hue with alpha 0 is what CSS does and looks right.
 *
 * Performance (no jank):
 * - 3 small canvases, every animated value is a State read ONLY inside draw lambdas, so
 *   nothing recomposes per frame
 * - no blur, no offscreen layers: plasma = a few radial gradients, clipped by the cheap
 *   CircleShape outline clip of the sphere's own Box
 * - the idle state reads no infinite animation at all, so it costs nothing per frame
 * - the bolt Path is built once; press scale and shake use graphicsLayer (GPU)
 */
private class OrbPalette(
    val c1: Color,
    val c2: Color,
    val base: Color,
    val baseA: Float,
    val inner: Float,
    val swirlSlow: Float,
    val swirlFast: Float,
    val rim: Float,
    val glow: Float,
    val waves: Float,
    val glyph: Color,
    val glyphShadow: Float
)

private val IdlePalette = OrbPalette(
    c1 = Color(0xFFD3D9E6), c2 = Color(0xFF5E687C),
    base = Color(0xFFF5B83D), baseA = 0.38f, inner = 0.14f,
    swirlSlow = 0f, swirlFast = 0f, rim = 0f, glow = 0f, waves = 0f,
    glyph = Color(0xFFFFE3A0), glyphShadow = 0f
)
private val BusyPalette = OrbPalette(
    c1 = Color(0xFFFFD36B), c2 = Color(0xFFF59E0B),
    base = Color(0xFFF59E0B), baseA = 0.90f, inner = 0.35f,
    swirlSlow = 0f, swirlFast = 0.75f, rim = 1f, glow = 0.22f, waves = 0f,
    glyph = Color.White, glyphShadow = 0.22f
)
private val ConnectedPalette = OrbPalette(
    c1 = Color(0xFF5BF0B0), c2 = Color(0xFF12B76A),
    base = Color(0xFF12B76A), baseA = 0.90f, inner = 0.35f,
    swirlSlow = 0.60f, swirlFast = 0f, rim = 1f, glow = 0.22f, waves = 1f,
    glyph = Color.White, glyphShadow = 0.22f
)
private val ErrorPalette = OrbPalette(
    c1 = Color(0xFFFF8A8A), c2 = Color(0xFFE5484D),
    base = Color(0xFFE5484D), baseA = 0.90f, inner = 0.35f,
    swirlSlow = 0.60f, swirlFast = 0f, rim = 1f, glow = 0.22f, waves = 0f,
    glyph = Color.White, glyphShadow = 0.22f
)

private val SphereDark = Color(0xFF0B0D11)

// Bespoke light-mode palettes so the orb looks like tactile luminous glass on warm paper (#EDEAE2)
// instead of a harsh pitch-black disc.
private val LightIdlePalette = OrbPalette(
    c1 = Color(0xFFFFFFFF), c2 = Color(0xFFD9C7A3),
    base = Color(0xFFE8A317), baseA = 0.24f, inner = 0.16f,
    swirlSlow = 0f, swirlFast = 0f, rim = 0.45f, glow = 0.08f, waves = 0f,
    glyph = Color(0xFF9A6200), glyphShadow = 0.08f
)
private val LightBusyPalette = OrbPalette(
    c1 = Color(0xFFFDE68A), c2 = Color(0xFFF59E0B),
    base = Color(0xFFD97706), baseA = 0.92f, inner = 0.38f,
    swirlSlow = 0f, swirlFast = 0.72f, rim = 1f, glow = 0.26f, waves = 0f,
    glyph = Color.White, glyphShadow = 0.20f
)
private val LightConnectedPalette = OrbPalette(
    c1 = Color(0xFF6EE7B7), c2 = Color(0xFF10B981),
    base = Color(0xFF059669), baseA = 0.92f, inner = 0.38f,
    swirlSlow = 0.62f, swirlFast = 0f, rim = 1f, glow = 0.26f, waves = 1f,
    glyph = Color.White, glyphShadow = 0.20f
)
private val LightErrorPalette = OrbPalette(
    c1 = Color(0xFFFCA5A5), c2 = Color(0xFFEF4444),
    base = Color(0xFFDC2626), baseA = 0.90f, inner = 0.36f,
    swirlSlow = 0.58f, swirlFast = 0f, rim = 1f, glow = 0.24f, waves = 0f,
    glyph = Color.White, glyphShadow = 0.20f
)

private val LightSphereTop = Color(0xFFFFFEFA)
private val LightSphereBottom = Color(0xFFE7E2D8)
private val LightShadowTint = Color(0xFF2B2620)

/** Lightning bolt in a 24x24 box (sharp corners, same path as the web demo). */
private val BoltPath24: Path = Path().apply {
    moveTo(13.6f, 1.5f)
    lineTo(4.6f, 13.4f)
    lineTo(10.5f, 13.4f)
    lineTo(9.2f, 22.5f)
    lineTo(19.0f, 10.1f)
    lineTo(12.9f, 10.1f)
    close()
}

private const val DEG2RAD = 0.017453292f

/** Two soft, opposite colour lobes that orbit the centre: the "plasma". */
private fun DrawScope.drawLobes(
    c: Offset,
    d: Float,
    angleDeg: Float,
    alpha: Float,
    c1: Color,
    c2: Color
) {
    if (alpha < 0.02f) return
    val reach = 0.34f * d
    val rad = 0.60f * d
    for (i in 0..1) {
        val b = (angleDeg + if (i == 0) 0f else 173f) * DEG2RAD
        val col = if (i == 0) c1 else c2
        val o = Offset(c.x + sin(b) * reach, c.y - cos(b) * reach)
        drawCircle(
            brush = Brush.radialGradient(
                listOf(col.copy(alpha = alpha * 0.8f), col.copy(alpha = 0f)),
                center = o,
                radius = rad
            ),
            radius = rad,
            center = o
        )
    }
}

@Composable
fun PowerConnectOrb(
    state: TunnelConnectionState,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val isConnected = state == TunnelConnectionState.CONNECTED
    val isBusy = state == TunnelConnectionState.CONNECTING || state == TunnelConnectionState.RECONNECTING
    val isError = state == TunnelConnectionState.ERROR

    val isLightTheme = MaterialTheme.colorScheme.background.luminance() > 0.5f
    val palette = if (isLightTheme) {
        when {
            isConnected -> LightConnectedPalette
            isBusy -> LightBusyPalette
            isError -> LightErrorPalette
            else -> LightIdlePalette
        }
    } else {
        when {
            isConnected -> ConnectedPalette
            isBusy -> BusyPalette
            isError -> ErrorPalette
            else -> IdlePalette
        }
    }
    val shadowScale = if (isLightTheme) 0.28f else 1f

    // ----- state transitions (States are read only inside draw lambdas) -----
    val c1 = animateColorAsState(palette.c1, tween(500), label = "c1")
    val c2 = animateColorAsState(palette.c2, tween(500), label = "c2")
    val base = animateColorAsState(palette.base, tween(500), label = "base")
    val glyph = animateColorAsState(palette.glyph, tween(400), label = "glyph")
    val baseA = animateFloatAsState(palette.baseA, tween(600), label = "baseA")
    val inner = animateFloatAsState(palette.inner, tween(600), label = "inner")
    val swirlSlow = animateFloatAsState(palette.swirlSlow, tween(600), label = "swirlSlow")
    val swirlFast = animateFloatAsState(palette.swirlFast, tween(600), label = "swirlFast")
    val rim = animateFloatAsState(palette.rim, tween(500), label = "rim")
    val glow = animateFloatAsState(palette.glow, tween(700), label = "glow")
    val waves = animateFloatAsState(palette.waves, tween(500), label = "waves")
    val glyphShadow = animateFloatAsState(palette.glyphShadow, tween(400), label = "glyphShadow")

    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val btnScale = animateFloatAsState(
        targetValue = if (pressed) 0.94f else 1f,
        animationSpec = spring(dampingRatio = 0.6f, stiffness = 320f),
        label = "btnScale"
    )

    // Short horizontal shake when the connection fails.
    val shake = remember { Animatable(0f) }
    LaunchedEffect(isError) {
        if (isError) {
            for (v in floatArrayOf(-5f, 5f, -3f, 3f, -1f, 0f)) {
                shake.animateTo(v, tween(80, easing = LinearEasing))
            }
        }
    }

    // ----- continuous animations (only allocated when active so idle costs zero CPU/frames) -----
    val isActiveVisual = isConnected || isBusy || isError
    val zeroState = remember { androidx.compose.runtime.mutableFloatStateOf(0f) }
    val inf = if (isActiveVisual) rememberInfiniteTransition(label = "azOrb") else null
    val spinSlow = inf?.animateFloat(
        0f, 360f,
        infiniteRepeatable(tween(9000, easing = LinearEasing), RepeatMode.Restart),
        label = "spinSlow"
    ) ?: zeroState
    val spinFast = inf?.animateFloat(
        0f, 360f,
        infiniteRepeatable(tween(1300, easing = LinearEasing), RepeatMode.Restart),
        label = "spinFast"
    ) ?: zeroState
    val wave = inf?.animateFloat(
        0f, 1f,
        infiniteRepeatable(tween(3000, easing = LinearEasing), RepeatMode.Restart),
        label = "wave"
    ) ?: zeroState
    val pulse = inf?.animateFloat(
        0f, 1f,
        infiniteRepeatable(tween(450, easing = FastOutSlowInEasing), RepeatMode.Reverse),
        label = "pulse"
    ) ?: zeroState

    val density = LocalDensity.current.density

    Box(
        modifier = modifier
            .size(214.dp)
            .graphicsLayer {
                val s = btnScale.value
                scaleX = s
                scaleY = s
                translationX = shake.value * density
            },
        contentAlignment = Alignment.Center
    ) {
        // ===== 1. Outside the sphere: ambient glow, drop shadow, ripples, rim =====
        Canvas(modifier = Modifier.fillMaxSize()) {
            val c = Offset(size.width / 2f, size.height / 2f)
            val d = 152.dp.toPx()
            val r = d / 2f
            val c1v = c1.value
            val c2v = c2.value

            val g = glow.value
            if (g > 0.01f) {
                val maxR = size.minDimension / 2f
                drawCircle(
                    brush = Brush.radialGradient(
                        listOf(c2v.copy(alpha = g), c2v.copy(alpha = 0f)),
                        center = c,
                        radius = maxR
                    ),
                    radius = maxR,
                    center = c
                )
            }

            // soft drop shadow (a blurred disc moved down), approximated by a stepped radial gradient
            val sc = Offset(c.x, c.y + (if (isLightTheme) 0.12f else 0.153f) * d)
            val sr = r + (if (isLightTheme) 0.18f else 0.21f) * d
            val a = 0.7f * shadowScale
            val shadowColor = if (isLightTheme) LightShadowTint else Color.Black
            drawCircle(
                brush = Brush.radialGradient(
                    0.00f to shadowColor.copy(alpha = a * 0.85f),
                    0.50f to shadowColor.copy(alpha = a * 0.65f),
                    0.72f to shadowColor.copy(alpha = a * 0.35f),
                    0.90f to shadowColor.copy(alpha = a * 0.08f),
                    1.00f to shadowColor.copy(alpha = 0f),
                    center = sc,
                    radius = sr
                ),
                radius = sr,
                center = sc
            )

            // ripples (connected)
            val wf = waves.value
            if (wf > 0.01f) {
                val w = wave.value
                for (k in 0..1) {
                    val p = (w + k * 0.5f) % 1f
                    val e = 1f - (1f - p) * (1f - p)
                    drawCircle(
                        color = c1v.copy(alpha = 0.5f * (1f - e) * wf),
                        radius = r * (0.90f + 0.55f * e),
                        center = c,
                        style = Stroke(width = 1.5.dp.toPx())
                    )
                }
            }

            // rim: thin line + soft outer glow, nothing painted inside the line
            val rm = rim.value
            if (rm > 0.01f) {
                val rr = r + 0.0306f * d
                val rad = rr + 22.dp.toPx()
                drawCircle(
                    brush = Brush.radialGradient(
                        0f to c2v.copy(alpha = 0f),
                        ((rr - 0.7.dp.toPx()) / rad) to c2v.copy(alpha = 0f),
                        (rr / rad) to c2v.copy(alpha = 0.55f * rm),
                        ((rr + 1.2.dp.toPx()) / rad) to c2v.copy(alpha = 0.22f * rm),
                        ((rr + 9.dp.toPx()) / rad) to c2v.copy(alpha = 0.09f * rm),
                        1f to c2v.copy(alpha = 0f),
                        center = c,
                        radius = rad
                    ),
                    radius = rad,
                    center = c
                )
            }
        }

        // ===== 2. The sphere itself (also the touch target) =====
        Box(
            modifier = Modifier
                .size(152.dp)
                .clip(CircleShape)
                .clickable(interactionSource = interaction, indication = null, onClick = onClick)
                .semantics { contentDescription = "دکمه اتصال یا قطع آذرخش" }
                .testTag("power_connect_button")
        ) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val d = size.minDimension
                val r = d / 2f
                val c = Offset(size.width / 2f, size.height / 2f)
                val baseC = base.value
                val c1v = c1.value
                val c2v = c2.value

                // sphere body: deep glass in dark mode, luminous porcelain/tinted glass in light mode
                if (isLightTheme) {
                    val activeMix = baseA.value.coerceIn(0f, 1f)
                    val topColor = Color(
                        red = LightSphereTop.red + (baseC.red * 0.78f - LightSphereTop.red) * (if (isConnected || isBusy || isError) activeMix * 0.92f else 0f),
                        green = LightSphereTop.green + (baseC.green * 0.78f - LightSphereTop.green) * (if (isConnected || isBusy || isError) activeMix * 0.92f else 0f),
                        blue = LightSphereTop.blue + (baseC.blue * 0.78f - LightSphereTop.blue) * (if (isConnected || isBusy || isError) activeMix * 0.92f else 0f),
                        alpha = 1f
                    )
                    val bottomColor = Color(
                        red = LightSphereBottom.red + (baseC.red * 0.55f - LightSphereBottom.red) * (if (isConnected || isBusy || isError) activeMix * 0.92f else 0f),
                        green = LightSphereBottom.green + (baseC.green * 0.55f - LightSphereBottom.green) * (if (isConnected || isBusy || isError) activeMix * 0.92f else 0f),
                        blue = LightSphereBottom.blue + (baseC.blue * 0.55f - LightSphereBottom.blue) * (if (isConnected || isBusy || isError) activeMix * 0.92f else 0f),
                        alpha = 1f
                    )
                    drawRect(
                        brush = Brush.verticalGradient(listOf(topColor, bottomColor))
                    )
                } else {
                    drawRect(SphereDark)
                }

                // bottom-lit gradient: same-colour alpha fade == CSS premultiplied result over dark
                val bc = Offset(c.x, c.y - r + 1.18f * d)
                val br = 1.2817f * d
                drawRect(
                    brush = Brush.radialGradient(
                        0.0f to baseC.copy(alpha = baseA.value),
                        0.6f to baseC.copy(alpha = 0f),
                        1.0f to baseC.copy(alpha = 0f),
                        center = bc,
                        radius = br
                    )
                )

                // plasma lobes (slow layer and fast layer cross-fade with the state)
                val ss = swirlSlow.value
                if (ss > 0.02f) drawLobes(c, d, spinSlow.value, ss, c1v, c2v)
                val sf = swirlFast.value
                if (sf > 0.02f) drawLobes(c, d, spinFast.value, sf, c1v, c2v)

                // inner glow hugging the bottom edge
                val ir = 0.27f * d
                val ic = Offset(c.x, c.y + r)
                drawCircle(
                    brush = Brush.radialGradient(
                        listOf(baseC.copy(alpha = inner.value), baseC.copy(alpha = 0f)),
                        center = ic,
                        radius = ir
                    ),
                    radius = ir,
                    center = ic
                )

                // fine light ring on the edge
                drawCircle(
                    color = if (isLightTheme) {
                        if (isConnected || isBusy || isError) Color.White.copy(alpha = 0.28f)
                        else LightShadowTint.copy(alpha = 0.10f)
                    } else {
                        Color.White.copy(alpha = 0.10f)
                    },
                    radius = r - 0.5.dp.toPx(),
                    center = c,
                    style = Stroke(width = 1.dp.toPx())
                )
            }
        }

        // ===== 3. Glass highlights + bolt, above the sphere (no touch handling) =====
        Canvas(modifier = Modifier.fillMaxSize()) {
            val c = Offset(size.width / 2f, size.height / 2f)
            val d = 152.dp.toPx()
            val r = d / 2f

            // big top reflection
            val specW = 0.745f * d
            val specH = 0.383f * d
            val specTop = c.y - r - 0.005f * d
            drawOval(
                brush = Brush.verticalGradient(
                    listOf(Color.White.copy(alpha = if (isLightTheme) 0.52f else 0.34f), Color.White.copy(alpha = 0f)),
                    startY = specTop,
                    endY = specTop + specH
                ),
                topLeft = Offset(c.x - specW / 2f, specTop),
                size = Size(specW, specH)
            )

            // small bottom reflection (a flattened radial gradient)
            val s2w = 0.449f * d
            val s2h = 0.1347f * d
            val s2y = c.y - r + 0.9155f * d
            withTransform({
                translate(c.x, s2y)
                scale(1f, s2h / s2w, Offset.Zero)
            }) {
                drawCircle(
                    brush = Brush.radialGradient(
                        listOf(Color.White.copy(alpha = 0.28f), Color.White.copy(alpha = 0f)),
                        center = Offset.Zero,
                        radius = s2w / 2f * 0.99f
                    ),
                    radius = s2w / 2f,
                    center = Offset.Zero
                )
            }

            // lightning bolt (78 of 196 units of the demo sphere)
            val k = d * (78f / 196f) / 24f
            val pv = if (isBusy) pulse.value else 0f
            val ps = if (isBusy) 1f + 0.06f * pv else 1f
            val op = if (isBusy) 0.75f + 0.25f * pv else 1f
            withTransform({
                translate(c.x, c.y)
                scale(ps, ps, Offset.Zero)
                translate(-12f * k, -12f * k)
                scale(k, k, Offset.Zero)
            }) {
                val gs = glyphShadow.value
                if (gs > 0.01f) {
                    withTransform({ translate(0f, 1.23f) }) {
                        drawPath(BoltPath24, color = Color.Black, alpha = gs * op, style = Fill)
                    }
                }
                drawPath(BoltPath24, color = glyph.value, alpha = op, style = Fill)
            }
        }
    }
}
