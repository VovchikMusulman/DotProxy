package com.dotproxy.app.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import com.dotproxy.app.data.ConnectionState
import com.dotproxy.app.data.ParticleShape
import com.dotproxy.app.ui.theme.DotifyColors
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.sin
import kotlin.random.Random

private data class FloatingNode(
    val normX: Float,
    val normY: Float,
    val baseRadius: Float,
    val driftAmpX: Float,
    val driftAmpY: Float,
    val speedFactor: Float,
    val phase: Float,
    val isCircleInMix: Boolean
)

/**
 * Dotify-inspired OLED background with floating, breathing rounded squares / circles
 * that dynamically react to connection state and ripple outward on toggle.
 * Lightweight Compose Canvas optimized for 60fps on both phones and budget Android TVs.
 */
@Composable
fun DotifyPulseCanvas(
    state: ConnectionState,
    shape: ParticleShape,
    togglePulseCount: Int,
    modifier: Modifier = Modifier
) {
    val nodes = remember {
        val rng = Random(20261217)
        List(44) { idx ->
            FloatingNode(
                normX = rng.nextFloat(),
                normY = rng.nextFloat(),
                baseRadius = 5f + rng.nextFloat() * 14f,
                driftAmpX = 10f + rng.nextFloat() * 26f,
                driftAmpY = 10f + rng.nextFloat() * 26f,
                speedFactor = 0.65f + rng.nextFloat() * 0.9f,
                phase = rng.nextFloat() * (2f * PI.toFloat()),
                isCircleInMix = idx % 2 == 0
            )
        }
    }

    val targetColor = when (state) {
        ConnectionState.DISCONNECTED -> DotifyColors.StatusIdle
        ConnectionState.PROBING, ConnectionState.CONNECTING -> DotifyColors.StatusProbing
        ConnectionState.CONNECTED -> DotifyColors.StatusConnected
        ConnectionState.ERROR -> DotifyColors.StatusError
    }

    val accentColor by animateColorAsState(
        targetValue = targetColor,
        animationSpec = tween(durationMillis = 650, easing = FastOutSlowInEasing),
        label = "dotifyAccent"
    )

    val infiniteTransition = rememberInfiniteTransition(label = "dotifyClock")
    val clock by infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = (2.0 * PI).toFloat(),
        animationSpec = infiniteRepeatable(
            animation = tween(
                durationMillis = when (state) {
                    ConnectionState.PROBING, ConnectionState.CONNECTING -> 3800
                    ConnectionState.CONNECTED -> 7600
                    ConnectionState.ERROR -> 5200
                    ConnectionState.DISCONNECTED -> 11500
                },
                easing = LinearEasing
            ),
            repeatMode = RepeatMode.Restart
        ),
        label = "dotifyPhase"
    )

    // Shockwave burst animation whenever user toggles ON / OFF
    val burstProgress = remember { Animatable(1f) }
    LaunchedEffect(togglePulseCount) {
        if (togglePulseCount > 0) {
            burstProgress.snapTo(0f)
            burstProgress.animateTo(
                targetValue = 1f,
                animationSpec = tween(durationMillis = 950, easing = FastOutSlowInEasing)
            )
        }
    }

    Canvas(modifier = modifier.fillMaxSize()) {
        val w = size.width
        val h = size.height
        val cx = w / 2f
        val cy = h / 2f
        val maxDist = hypot(cx, cy).coerceAtLeast(1f)
        val burst = burstProgress.value

        // Subtle radial ambient glow behind center button
        val glowAlpha = when (state) {
            ConnectionState.DISCONNECTED -> 0.05f
            ConnectionState.PROBING, ConnectionState.CONNECTING -> 0.22f + 0.08f * sin(clock * 2f)
            ConnectionState.CONNECTED -> 0.19f + 0.05f * sin(clock)
            ConnectionState.ERROR -> 0.16f + 0.06f * sin(clock * 2f)
        }
        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(
                    accentColor.copy(alpha = glowAlpha.coerceIn(0f, 0.35f)),
                    Color.Transparent
                ),
                center = Offset(cx, cy),
                radius = maxDist * 0.68f
            ),
            radius = maxDist * 0.68f,
            center = Offset(cx, cy)
        )

        // Draw floating pulsing geometric nodes
        for (node in nodes) {
            val angle = clock * node.speedFactor + node.phase
            val x = node.normX * w + cos(angle) * node.driftAmpX
            val y = node.normY * h + sin(angle * 0.9f) * node.driftAmpY

            val distNorm = hypot(x - cx, y - cy) / maxDist

            // Radial wave pulse depending on state
            val wave = when (state) {
                ConnectionState.PROBING, ConnectionState.CONNECTING ->
                    0.5f + 0.5f * sin(clock * 3f - distNorm * 7f)
                ConnectionState.CONNECTED ->
                    0.5f + 0.5f * sin(clock * 1.5f - distNorm * 4f + node.phase)
                ConnectionState.ERROR ->
                    0.5f + 0.5f * sin(clock * 2.5f + node.phase)
                ConnectionState.DISCONNECTED ->
                    0.5f + 0.5f * sin(clock + node.phase)
            }

            // Toggle shockwave boost when wave front passes this node
            val burstDelta = kotlin.math.abs(distNorm - burst)
            val burstBoost = if (burst < 0.99f && burstDelta < 0.18f) {
                (1f - burstDelta / 0.18f) * (1f - burst)
            } else {
                0f
            }

            // Soft center clearing mask (like dotify.fun's .nx-wave radial mask) so text stays crisp
            val centerMask = ((distNorm - 0.16f) / 0.28f).coerceIn(0.18f, 1f)

            val baseAlpha = when (state) {
                ConnectionState.DISCONNECTED -> 0.07f + 0.11f * wave
                ConnectionState.PROBING, ConnectionState.CONNECTING -> 0.16f + 0.36f * wave
                ConnectionState.CONNECTED -> 0.14f + 0.28f * wave
                ConnectionState.ERROR -> 0.14f + 0.26f * wave
            }
            val finalAlpha = ((baseAlpha + burstBoost * 0.45f) * centerMask).coerceIn(0.02f, 0.85f)

            val scale = 0.78f + 0.42f * wave + burstBoost * 0.65f
            val r = node.baseRadius * scale * (density / 2.2f).coerceIn(0.75f, 1.5f)
            val drawColor = accentColor.copy(alpha = finalAlpha)

            val drawCircle = when (shape) {
                ParticleShape.CIRCLES -> true
                ParticleShape.SQUARES -> false
                ParticleShape.MIXED -> node.isCircleInMix
            }

            if (drawCircle) {
                drawCircle(
                    color = drawColor,
                    radius = r,
                    center = Offset(x, y)
                )
            } else {
                val side = r * 1.85f
                val corner = side * 0.28f
                drawRoundRect(
                    color = drawColor,
                    topLeft = Offset(x - side / 2f, y - side / 2f),
                    size = Size(side, side),
                    cornerRadius = CornerRadius(corner, corner)
                )
            }
        }

        // Expanding crisp ring on toggle burst
        if (burst < 0.98f) {
            val ringRadius = maxDist * 0.12f + burst * maxDist * 0.75f
            drawCircle(
                color = accentColor.copy(alpha = (1f - burst) * 0.4f),
                radius = ringRadius,
                center = Offset(cx, cy),
                style = androidx.compose.ui.graphics.drawscope.Stroke(width = 3f)
            )
        }
    }
}
