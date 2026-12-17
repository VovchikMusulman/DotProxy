package com.dotproxy.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

object DotifyColors {
    val Background = Color(0xFF000000)
    val SurfaceGlass = Color(0xCC121214)
    val SurfacePill = Color(0xFF141417)
    val BorderHairline = Color(0x26FFFFFF)
    val BorderFocused = Color(0xFFFFFFFF)
    val TextPrimary = Color(0xFFFFFFFF)
    val TextMuted = Color(0x99FFFFFF)
    val TextFaint = Color(0x52FFFFFF)

    val StatusIdle = Color(0xFFFFFFFF)
    val StatusProbing = Color(0xFFF59E0B)
    val StatusConnected = Color(0xFF22C55E)
    val StatusConnectedAlt = Color(0xFF10B981)
    val StatusError = Color(0xFFEF4444)
}

private val DotifyColorScheme = darkColorScheme(
    primary = DotifyColors.TextPrimary,
    onPrimary = DotifyColors.Background,
    secondary = DotifyColors.StatusConnected,
    onSecondary = DotifyColors.Background,
    background = DotifyColors.Background,
    onBackground = DotifyColors.TextPrimary,
    surface = DotifyColors.SurfacePill,
    onSurface = DotifyColors.TextPrimary,
    error = DotifyColors.StatusError
)

private val DotifyTypography = Typography(
    displayLarge = TextStyle(
        fontWeight = FontWeight.Bold,
        fontSize = 40.sp,
        lineHeight = 44.sp,
        letterSpacing = (-1.4).sp,
        color = DotifyColors.TextPrimary
    ),
    headlineMedium = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 24.sp,
        lineHeight = 30.sp,
        letterSpacing = (-0.6).sp,
        color = DotifyColors.TextPrimary
    ),
    titleMedium = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 16.sp,
        lineHeight = 22.sp,
        letterSpacing = (-0.2).sp,
        color = DotifyColors.TextPrimary
    ),
    bodyMedium = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        color = DotifyColors.TextMuted
    ),
    labelMedium = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 13.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.2.sp,
        color = DotifyColors.TextMuted
    )
)

@Composable
fun DotProxyTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = DotifyColorScheme,
        typography = DotifyTypography,
        content = content
    )
}
