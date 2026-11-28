package com.bugtracex.app

import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import com.bugtracex.app.ui.about.showAboutBottomSheet
import com.bugtracex.app.ui.settings.SettingsScreen
import com.bugtracex.app.ui.theme.BugTraceXTheme
import com.bugtracex.app.ui.theme.ThemePrefs
import com.bugtracex.app.util.ThemeManager

/** Thin Compose shell. Screen: ui/settings/SettingsScreen. Theme logic: util.ThemeManager. */
class SettingsActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            BugTraceXTheme {
                com.bugtracex.app.update.UpdateHost(checkOnOpen = false)   // UPDATEKIT
                SettingsScreen(
                    onBack = { finish() },
                    onOpenLanguage = { startActivity(Intent(this, LanguageSettingsActivity::class.java)) },
                    onOpenHistory = { startActivity(Intent(this, HistoryActivity::class.java)) },
                    onOpenLogs = { startActivity(Intent(this, ErrorLogsActivity::class.java)) },
                    onOpenAbout = { showAboutBottomSheet(this) },
                    onThemeChosen = { mode ->
                        ThemeManager.setMode(this, mode)
                        restartApp()
                    },
                    onAccentChosen = { id ->
                        ThemePrefs.setAccent(this, id)
                        ThemePrefs.setDynamic(this, false)
                        restartApp()
                    },
                    onDynamicColorChanged = { enabled ->
                        ThemePrefs.setDynamic(this, enabled)
                        restartApp()
                    },
                )
            }
        }
    }

    /**
     * Poora task restart: back-stack ki saari activities (MainActivity, scanners...) naye
     * theme ke saath dobara bante hain - recreate() sirf Settings ko badalta.
     */
    private fun restartApp() {
        startActivity(
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
            }
        )
    }
}
