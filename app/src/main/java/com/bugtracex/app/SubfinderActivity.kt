package com.bugtracex.app

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import com.bugtracex.app.ui.subfinder.SubfinderScreen
import com.bugtracex.app.ui.theme.BugTraceXTheme
import com.bugtracex.app.util.FileUtils
import com.bugtracex.app.util.PermissionManager

/** Thin Compose shell. Scan logic SubfinderViewModel me hai. */
class SubfinderActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!com.bugtracex.app.license.LicenseManager.isAllowed(this)) { finish(); return }
        if (!com.bugtracex.app.gate.GateGuard.install(this)) return   // TGGATE
        enableEdgeToEdge()
        PermissionManager.requestStoragePermission(
            activity = this,
            onGranted = { FileUtils.ensureDirs() },
            onDenied = {},
        )
        setContent {
            BugTraceXTheme {
                SubfinderScreen(onBack = { finish() })
            }
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        PermissionManager.handlePermissionResult(
            activity = this, requestCode = requestCode, grantResults = grantResults,
            onGranted = { FileUtils.ensureDirs() },
            onDenied = {},
        )
    }
}
