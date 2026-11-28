package com.bugtracex.app

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import com.bugtracex.app.ui.sessiondetail.SessionDetailScreen
import com.bugtracex.app.ui.theme.BugTraceXTheme

/**
 * Thin Compose shell. HistoryActivity EXTRA_SESSION_ID bhejti hai;
 * SessionDetailViewModel use SavedStateHandle se padhta hai.
 */
class SessionDetailActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_SESSION_ID = "extra_session_id"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (intent.getLongExtra(EXTRA_SESSION_ID, -1L) <= 0L) {
            finish()
            return
        }
        enableEdgeToEdge()
        setContent {
            BugTraceXTheme {
                SessionDetailScreen(onBack = { finish() })
            }
        }
    }
}
