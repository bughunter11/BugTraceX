package com.bugtracex.app

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import com.bugtracex.app.ui.errorlogs.ErrorLogsScreen
import com.bugtracex.app.ui.theme.BugTraceXTheme

/** Thin Compose shell. Logic: ErrorLogsViewModel + util.CrashLogger. */
class ErrorLogsActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            BugTraceXTheme {
                ErrorLogsScreen(onBack = { finish() })
            }
        }
    }
}
