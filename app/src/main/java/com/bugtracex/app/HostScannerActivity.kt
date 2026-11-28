package com.bugtracex.app

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import com.bugtracex.app.ui.scanner.HostScannerScreen
import com.bugtracex.app.ui.theme.BugTraceXTheme

/** Thin Compose shell. Scan logic ScanViewModel + ScanService me hai. */
class HostScannerActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!com.bugtracex.app.license.LicenseManager.isAllowed(this)) { finish(); return }
        if (!com.bugtracex.app.gate.GateGuard.install(this)) return   // TGGATE
        enableEdgeToEdge()
        setContent {
            BugTraceXTheme {
                HostScannerScreen(onBack = { finish() })
            }
        }
    }
}
