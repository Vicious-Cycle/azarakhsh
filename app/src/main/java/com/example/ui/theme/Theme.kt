package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp

private val DarkColorScheme = darkColorScheme(
    primary = EmeraldPrimary,
    onPrimary = EmeraldOnPrimary,
    primaryContainer = EmeraldContainer,
    onPrimaryContainer = DarkTextPrimary,
    secondary = AmberWarning,
    onSecondary = ObsidianBg,
    secondaryContainer = Color(0xFF282012),
    onSecondaryContainer = AmberWarning,
    tertiary = CyanSecondary,
    onTertiary = CyanOnSecondary,
    tertiaryContainer = CyanContainer,
    onTertiaryContainer = CyanSecondary,
    background = ObsidianBg,
    onBackground = DarkTextPrimary,
    surface = ObsidianSurface,
    onSurface = DarkTextPrimary,
    surfaceVariant = ObsidianSurfaceVariant,
    onSurfaceVariant = DarkTextSecondary,
    surfaceContainerLowest = ObsidianBg,
    surfaceContainerLow = ObsidianSurface,
    surfaceContainer = ObsidianSurface,
    surfaceContainerHigh = ObsidianSurfaceVariant,
    surfaceContainerHighest = Color(0xFF2B303C),
    outline = ObsidianBorder,
    outlineVariant = Color(0xFF262A34),
    error = RoseError,
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFF311418),
    onErrorContainer = RoseError
)

private val LightColorScheme = lightColorScheme(
    primary = LightEmeraldPrimary,
    onPrimary = LightSurface,
    primaryContainer = LightEmeraldContainer,
    onPrimaryContainer = LightEmeraldPrimary,
    secondary = LightCyanSecondary,
    onSecondary = LightSurface,
    secondaryContainer = LightCyanContainer,
    onSecondaryContainer = LightCyanSecondary,
    tertiary = VioletTertiary,
    onTertiary = LightSurface,
    background = LightBg,
    onBackground = LightTextPrimary,
    surface = LightSurface,
    onSurface = LightTextPrimary,
    surfaceVariant = LightSurfaceVariant,
    onSurfaceVariant = LightTextSecondary,
    surfaceContainerLowest = LightSurface,
    surfaceContainerLow = LightBg,
    surfaceContainer = LightBg,
    surfaceContainerHigh = LightSurfaceVariant,
    surfaceContainerHighest = Color(0xFFDDD8CE),
    outline = LightBorder,
    outlineVariant = Color(0xFFE0DBD0),
    error = RoseError,
    onError = LightSurface,
    errorContainer = Color(0xFFFFE4E6),
    onErrorContainer = Color(0xFFBE123C)
)

val AppShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(20.dp),
    extraLarge = RoundedCornerShape(26.dp)
)

@Composable
fun ScriptTunnelTheme(
    darkTheme: Boolean = true,
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme

    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = AppTypography,
            shapes = AppShapes,
            content = content
        )
    }
}
