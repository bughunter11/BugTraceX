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
        enableEdgeToEdge()
        setContent {
            BugTraceXTheme {
                HostScannerScreen(onBack = { finish() })
            }
        }
    }
}
