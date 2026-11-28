package com.bugtracex.app.ui.theme

import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.graphics.Color

// Brand fallback palette (Android 12 se neeche ya dynamic color OFF ho tab)
val LightBrandColors = lightColorScheme(
    primary = Color(0xFF6C1A8C),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFF6D9FF),
    onPrimaryContainer = Color(0xFF2B0040),
    secondary = Color(0xFF00727F),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFB8EDF5),
    onSecondaryContainer = Color(0xFF001F24),
    tertiary = Color(0xFF9C3F73),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFFFD8EB),
    onTertiaryContainer = Color(0xFF3B0027),
    background = Color(0xFFFFF7FC),
    onBackground = Color(0xFF1E1A20),
    surface = Color(0xFFFFF7FC),
    onSurface = Color(0xFF1E1A20),
    surfaceVariant = Color(0xFFEBDFEC),
    onSurfaceVariant = Color(0xFF4C444D),
    outline = Color(0xFF7E747F),
    outlineVariant = Color(0xFFCFC3D0),
    surfaceDim = Color(0xFFE0D7E0),
    surfaceBright = Color(0xFFFFF7FC),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFAEFF8),
    surfaceContainer = Color(0xFFF4E9F3),
    surfaceContainerHigh = Color(0xFFEEE3EE),
    surfaceContainerHighest = Color(0xFFE8DDE8),
    inverseSurface = Color(0xFF332F35),
    inverseOnSurface = Color(0xFFF6EEF6),
    inversePrimary = Color(0xFFE5B5FF)
)

val DarkBrandColors = darkColorScheme(
    primary = Color(0xFFE5B5FF),
    onPrimary = Color(0xFF4A0E62),
    primaryContainer = Color(0xFF5B1778),
    onPrimaryContainer = Color(0xFFF6D9FF),
    secondary = Color(0xFF4FD8EB),
    onSecondary = Color(0xFF00363D),
    secondaryContainer = Color(0xFF004F58),
    onSecondaryContainer = Color(0xFFB8EDF5),
    tertiary = Color(0xFFFFAFD6),
    onTertiary = Color(0xFF5B0F3E),
    tertiaryContainer = Color(0xFF7B2655),
    onTertiaryContainer = Color(0xFFFFD8EB),
    background = Color(0xFF151216),
    onBackground = Color(0xFFE8E0E8),
    surface = Color(0xFF151216),
    onSurface = Color(0xFFE8E0E8),
    surfaceVariant = Color(0xFF4C444D),
    onSurfaceVariant = Color(0xFFCFC3D0),
    outline = Color(0xFF988E99),
    outlineVariant = Color(0xFF4C444D),
    surfaceDim = Color(0xFF151216),
    surfaceBright = Color(0xFF3C373D),
    surfaceContainerLowest = Color(0xFF100D11),
    surfaceContainerLow = Color(0xFF1D1A1E),
    surfaceContainer = Color(0xFF211E22),
    surfaceContainerHigh = Color(0xFF2C282D),
    surfaceContainerHighest = Color(0xFF373338),
    inverseSurface = Color(0xFFE8E0E8),
    inverseOnSurface = Color(0xFF332F35),
    inversePrimary = Color(0xFF6C1A8C)
)

// Fixed semantic colors (scan status, CDN / IP tags) - dynamic theme me bhi same rahenge
object SemanticColors {
    val success = Color(0xFF4CAF50)
    val warning = Color(0xFFFF9800)
    val error = Color(0xFFF44336)
    val info = Color(0xFF2196F3)
    val cdn = Color(0xFFE91E63)
    val ip = Color(0xFF009688)

    fun forHttp(code: Int): Color = when (code) {
        in 200..299 -> success
        in 300..399 -> info
        in 400..499 -> warning
        in 500..599 -> error
        else -> Color(0xFF9E9E9E)
    }
}
