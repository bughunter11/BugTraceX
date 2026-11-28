package com.bugtracex.app

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import com.bugtracex.app.ui.favorites.FavoritesScreen
import com.bugtracex.app.ui.theme.BugTraceXTheme

/** Thin Compose shell. Logic: ui/favorites/FavoritesViewModel (Room) + util.ExportUtils. */
class FavoritesActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            BugTraceXTheme {
                FavoritesScreen(onBack = { finish() })
            }
        }
    }
}
