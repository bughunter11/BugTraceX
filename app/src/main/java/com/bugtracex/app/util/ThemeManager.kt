package com.bugtracex.app.util

import android.content.Context
import androidx.appcompat.app.AppCompatDelegate

/**
 * Handles saving and applying the user's chosen app theme:
 * Light / Dark / System Default.
 */
object ThemeManager {

    private const val PREFS = "bugtracex_settings"
    private const val KEY_THEME_MODE = "theme_mode"

    const val MODE_LIGHT = "light"
    const val MODE_DARK = "dark"
    const val MODE_SYSTEM = "system"

    /** Call once, as early as possible (Application.onCreate) */
    fun applySavedTheme(context: Context) {
        applyMode(getSavedMode(context))
    }

    fun getSavedMode(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return prefs.getString(KEY_THEME_MODE, MODE_SYSTEM) ?: MODE_SYSTEM
    }

    fun setMode(context: Context, mode: String) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_THEME_MODE, mode).apply()
        applyMode(mode)
    }

    private fun applyMode(mode: String) {
        val nightMode = when (mode) {
            MODE_LIGHT -> AppCompatDelegate.MODE_NIGHT_NO
            MODE_DARK -> AppCompatDelegate.MODE_NIGHT_YES
            else -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
        }
        AppCompatDelegate.setDefaultNightMode(nightMode)
    }

    fun getDisplayName(mode: String): String = when (mode) {
        MODE_LIGHT -> "Light"
        MODE_DARK -> "Dark"
        else -> "System Default"
    }
}
