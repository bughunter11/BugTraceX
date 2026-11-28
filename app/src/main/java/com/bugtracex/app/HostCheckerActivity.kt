package com.bugtracex.app

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import com.bugtracex.app.ui.hostchecker.HostCheckerScreen
import com.bugtracex.app.ui.theme.BugTraceXTheme

/** Thin Compose shell. Check logic HostCheckEngine + HostCheckerViewModel me hai. */
class HostCheckerActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!com.bugtracex.app.license.LicenseManager.isAllowed(this)) { finish(); return }
        if (!com.bugtracex.app.gate.GateGuard.install(this)) return   // TGGATE
        enableEdgeToEdge()
        setContent {
            BugTraceXTheme {
                HostCheckerScreen(onBack = { finish() })
            }
        }
    }
}
