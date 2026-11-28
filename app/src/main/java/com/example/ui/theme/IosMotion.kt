package com.example.ui.theme

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.AnimatedVisibilityScope
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.unit.IntSize

/**
 * iOS-calibrated motion tokens (SwiftUI .spring / UISpringTimingParameters).
 * GPU-friendly: scale/alpha/translation run in graphicsLayer without re-layout jank.
 */
object IosMotion {
    val EaseOut = CubicBezierEasing(0.22f, 1f, 0.36f, 1f)

    fun <T> silkySpring() = spring<T>(
        dampingRatio = 0.84f,
        stiffness = 380f
    )

    fun <T> bouncySpring() = spring<T>(
        dampingRatio = 0.68f,
        stiffness = 420f
    )

    fun <T> sizeSpring() = spring<T>(
        dampingRatio = Spring.DampingRatioNoBouncy,
        stiffness = 360f
    )

    val expandEnter = fadeIn(tween(220, easing = EaseOut)) +
        expandVertically(
            animationSpec = spring(dampingRatio = 0.86f, stiffness = 360f),
            expandFrom = Alignment.Top
        )

    val collapseExit = fadeOut(tween(160, easing = EaseOut)) +
        shrinkVertically(
            animationSpec = spring(dampingRatio = 0.9f, stiffness = 420f),
            shrinkTowards = Alignment.Top
        )
}

fun Modifier.iosPressScale(
    pressedScale: Float = 0.965f,
    haptic: Boolean = false,
    enabled: Boolean = true,
    onClick: () -> Unit
): Modifier = composed {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed && enabled) pressedScale else 1f,
        animationSpec = IosMotion.bouncySpring(),
        label = "iosPressScale"
    )
    val alpha by animateFloatAsState(
        targetValue = if (pressed && enabled) 0.88f else 1f,
        animationSpec = tween(120, easing = IosMotion.EaseOut),
        label = "iosPressAlpha"
    )
    val haptics = LocalHapticFeedback.current

    this
        .graphicsLayer {
            scaleX = scale
            scaleY = scale
            this.alpha = alpha
        }
        .clickable(
            interactionSource = interaction,
            indication = null,
            enabled = enabled
        ) {
            if (haptic) {
                haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            }
            onClick()
        }
}

@Composable
fun IosExpandVisibility(
    visible: Boolean,
    modifier: Modifier = Modifier,
    content: @Composable AnimatedVisibilityScope.() -> Unit
) {
    AnimatedVisibility(
        visible = visible,
        modifier = modifier,
        enter = IosMotion.expandEnter,
        exit = IosMotion.collapseExit,
        content = content
    )
}
