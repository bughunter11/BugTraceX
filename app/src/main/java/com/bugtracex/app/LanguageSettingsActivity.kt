package com.bugtracex.app

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import com.bugtracex.app.ui.language.LanguageScreen
import com.bugtracex.app.ui.theme.BugTraceXTheme

/**
 * Thin Compose shell. AppCompatActivity zaroori hai: AppCompatDelegate.setApplicationLocales
 * isi ko recreate karke naya locale apply karta hai.
 * Language list ab ui/language/LanguageScreen.kt (APP_LANGUAGES) me hai.
 */
class LanguageSettingsActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            BugTraceXTheme {
                LanguageScreen(onBack = { finish() })
            }
        }
    }
}
