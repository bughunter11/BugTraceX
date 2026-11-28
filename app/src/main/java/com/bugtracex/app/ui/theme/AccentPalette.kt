package com.bugtracex.app.ui.theme

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.core.graphics.ColorUtils

/**
 * Accent color palette. "brand" = purani purple brand palette (Color.kt) jaisi ki taisi.
 * Baaki accents ek seed color se HSL tones generate karke poori M3 ColorScheme banate hain
 * (primary / secondary / tertiary containers + tinted surfaces), light aur dark dono.
 * Wallpaper (dynamic color) alag se ThemePrefs.isDynamic se handle hota hai.
 */
object AccentPalette {

    const val ID_WALLPAPER = "wallpaper"
    const val ID_BRAND = "brand"

    data class Accent(val id: String, val name: String, val seed: Color)

    val accents: List<Accent> = listOf(
        Accent(ID_BRAND, "Purple", Color(0xFF6C1A8C)),
        Accent("blue", "Blue", Color(0xFF1E6FE0)),
        Accent("indigo", "Indigo", Color(0xFF3F51B5)),
        Accent("teal", "Teal", Color(0xFF00897B)),
        Accent("green", "Green", Color(0xFF2E9E4F)),
        Accent("orange", "Orange", Color(0xFFF57C00)),
        Accent("red", "Red", Color(0xFFD32F2F)),
        Accent("pink", "Pink", Color(0xFFD81B60)),
    )

    fun find(id: String): Accent? = accents.firstOrNull { it.id == id }

    fun scheme(accent: Accent, dark: Boolean): ColorScheme = when {
        accent.id == ID_BRAND -> if (dark) DarkBrandColors else LightBrandColors
        else -> generate(accent.seed, dark)
    }

    private fun tone(hue: Float, sat: Float, light: Float): Color =
        Color(
            ColorUtils.HSLToColor(
                floatArrayOf(
                    ((hue % 360f) + 360f) % 360f,
                    sat.coerceIn(0f, 1f),
                    light.coerceIn(0f, 1f)
                )
            )
        )

    private fun generate(seed: Color, dark: Boolean): ColorScheme {
        val hsl = FloatArray(3)
        ColorUtils.colorToHSL(seed.toArgb(), hsl)
        val h = hsl[0]
        val ht = h + 50f // tertiary: thoda shifted hue

        return if (!dark) {
            lightColorScheme(
                primary = tone(h, 0.62f, 0.36f),
                onPrimary = Color.White,
                primaryContainer = tone(h, 0.90f, 0.90f),
                onPrimaryContainer = tone(h, 0.80f, 0.11f),
                secondary = tone(h, 0.28f, 0.38f),
                onSecondary = Color.White,
                secondaryContainer = tone(h, 0.45f, 0.88f),
                onSecondaryContainer = tone(h, 0.50f, 0.10f),
                tertiary = tone(ht, 0.40f, 0.38f),
                onTertiary = Color.White,
                tertiaryContainer = tone(ht, 0.70f, 0.90f),
                onTertiaryContainer = tone(ht, 0.70f, 0.11f),
                background = tone(h, 0.30f, 0.98f),
                onBackground = tone(h, 0.15f, 0.11f),
                surface = tone(h, 0.30f, 0.98f),
                onSurface = tone(h, 0.15f, 0.11f),
                surfaceVariant = tone(h, 0.20f, 0.90f),
                onSurfaceVariant = tone(h, 0.12f, 0.30f),
                outline = tone(h, 0.08f, 0.46f),
                outlineVariant = tone(h, 0.14f, 0.80f),
                surfaceDim = tone(h, 0.18f, 0.87f),
                surfaceBright = tone(h, 0.30f, 0.98f),
                surfaceContainerLowest = Color.White,
                surfaceContainerLow = tone(h, 0.30f, 0.96f),
                surfaceContainer = tone(h, 0.28f, 0.94f),
                surfaceContainerHigh = tone(h, 0.25f, 0.92f),
                surfaceContainerHighest = tone(h, 0.22f, 0.90f),
                inverseSurface = tone(h, 0.12f, 0.20f),
                inverseOnSurface = tone(h, 0.20f, 0.95f),
                inversePrimary = tone(h, 0.90f, 0.80f)
            )
        } else {
            darkColorScheme(
                primary = tone(h, 0.85f, 0.80f),
                onPrimary = tone(h, 0.80f, 0.18f),
                primaryContainer = tone(h, 0.60f, 0.27f),
                onPrimaryContainer = tone(h, 0.90f, 0.90f),
                secondary = tone(h, 0.45f, 0.78f),
                onSecondary = tone(h, 0.50f, 0.17f),
                secondaryContainer = tone(h, 0.30f, 0.26f),
                onSecondaryContainer = tone(h, 0.50f, 0.88f),
                tertiary = tone(ht, 0.70f, 0.80f),
                onTertiary = tone(ht, 0.70f, 0.18f),
                tertiaryContainer = tone(ht, 0.45f, 0.27f),
                onTertiaryContainer = tone(ht, 0.70f, 0.90f),
                background = tone(h, 0.12f, 0.08f),
                onBackground = tone(h, 0.12f, 0.90f),
                surface = tone(h, 0.12f, 0.08f),
                onSurface = tone(h, 0.12f, 0.90f),
                surfaceVariant = tone(h, 0.10f, 0.26f),
                onSurfaceVariant = tone(h, 0.14f, 0.78f),
                outline = tone(h, 0.08f, 0.60f),
                outlineVariant = tone(h, 0.10f, 0.28f),
                surfaceDim = tone(h, 0.12f, 0.08f),
                surfaceBright = tone(h, 0.10f, 0.24f),
                surfaceContainerLowest = tone(h, 0.12f, 0.06f),
                surfaceContainerLow = tone(h, 0.12f, 0.10f),
                surfaceContainer = tone(h, 0.12f, 0.12f),
                surfaceContainerHigh = tone(h, 0.11f, 0.16f),
                surfaceContainerHighest = tone(h, 0.10f, 0.20f),
                inverseSurface = tone(h, 0.12f, 0.90f),
                inverseOnSurface = tone(h, 0.12f, 0.20f),
                inversePrimary = tone(h, 0.62f, 0.36f)
            )
        }
    }
}
