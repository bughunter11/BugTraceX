package com.bugtracex.app

import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import com.bugtracex.app.ui.history.HistoryScreen
import com.bugtracex.app.ui.theme.BugTraceXTheme

/**
 * Thin Compose shell. Logic: ui/history/HistoryViewModel (Room).
 * SessionDetailActivity abhi XML hai (Step 3) - isliye navigation Intent se.
 */
class HistoryActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            BugTraceXTheme {
                HistoryScreen(
                    onBack = { finish() },
                    onOpenSession = { id ->
                        startActivity(
                            Intent(this, SessionDetailActivity::class.java)
                                .putExtra(SessionDetailActivity.EXTRA_SESSION_ID, id)
                        )
                    },
                    onOpenFavorites = {
                        startActivity(Intent(this, FavoritesActivity::class.java))
                    },
                )
            }
        }
    }
}
