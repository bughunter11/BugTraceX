package com.bugtracex.app.ui.theme

import android.content.Context
import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalContext

/**
 * Theme preferences.
 *  - dynamic color: default ON (Android 12+ pe wallpaper se colors)
 *  - accent: dynamic OFF ho (ya Android 12 se neeche) tab ye accent use hota hai,
 *    default "brand" (purani purple palette)
 */
object ThemePrefs {
    private const val PREFS = "bugtracex_settings"
    private const val KEY_DYNAMIC = "dynamic_color"
    private const val KEY_ACCENT = "accent_color"

    fun isDynamic(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_DYNAMIC, true)

    fun setDynamic(context: Context, value: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_DYNAMIC, value).apply()
    }

    fun getAccent(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_ACCENT, AccentPalette.ID_BRAND) ?: AccentPalette.ID_BRAND

    fun setAccent(context: Context, id: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString(KEY_ACCENT, id).apply()
    }
}

/**
 * Light / Dark / System ThemeManager (AppCompatDelegate) se hi control hota hai,
 * isliye yaha sirf isSystemInDarkTheme() kaafi hai.
 */
@Composable
fun BugTraceXTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = ThemePrefs.isDynamic(LocalContext.current),
    backdrop: Boolean = true,   // GLASSKIT: false = dialog / sheet window (full-screen backdrop nahi chahiye)
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        else -> {
            val accent = AccentPalette.find(ThemePrefs.getAccent(context))
                ?: AccentPalette.accents.first()
            AccentPalette.scheme(accent, darkTheme)
        }
    }

    // GLASSKIT: liquid glass = transparent background + frosted containers + behta backdrop
    val glass = remember(colorScheme, darkTheme) { glassScheme(colorScheme, darkTheme) }
    CompositionLocalProvider(LocalGlassBase provides colorScheme, LocalGlassDark provides darkTheme) {
        MaterialTheme(
            colorScheme = glass,
            typography = AppTypography,
            shapes = AppShapes,
        ) {
            if (backdrop) {
                LiquidBackdrop(
                    base = colorScheme.background,
                    accent = colorScheme.primary,
                    dark = darkTheme,
                ) { content() }
            } else {
                content()
            }
        }
    }
}
