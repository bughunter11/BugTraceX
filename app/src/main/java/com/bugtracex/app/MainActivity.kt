package com.bugtracex.app

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.IBinder
import android.provider.Settings
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.runtime.getValue
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.bugtracex.app.service.ScanService
import com.bugtracex.app.gate.GateWatcher   // TGGATE
import com.bugtracex.app.gate.TelegramGateHost   // TGGATE
import com.bugtracex.app.ui.home.EngineKind
import com.bugtracex.app.ui.home.EngineState
import com.bugtracex.app.ui.home.HomeScreen
import com.bugtracex.app.ui.home.HomeViewModel
import com.bugtracex.app.ui.theme.BugTraceXTheme
import com.bugtracex.app.util.CrashLogger

class MainActivity : AppCompatActivity() {

    private val homeVm: HomeViewModel by viewModels()

    private var scanService: ScanService? = null
    private var serviceBound = false

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            scanService = (binder as ScanService.LocalBinder).getService()
            serviceBound = true
            homeVm.refresh()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            scanService = null
            serviceBound = false
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        requestAllPermissions()

        GateWatcher.start(this)   // TGGATE: background membership watcher (Telegram gate)

        // NOTE: global crash handler App.onCreate() me install hota hai.

        try {
            bindToScanService()
        } catch (e: Exception) {
            CrashLogger.logError("MainActivity", "onCreate failed: ${e.message}", e)
        }

        setContent {
            BugTraceXTheme {
                com.bugtracex.app.update.UpdateHost()   // UPDATEKIT
                TelegramGateHost {   // TGGATE: step 1 = Telegram gate, step 2 = LicenseGate (Zoho admin approval)
                com.bugtracex.app.license.LicenseGate {
                val engines by homeVm.engines.collectAsStateWithLifecycle()
                HomeScreen(
                    engines = engines,
                    onOpenHostScanner = { open(HostScannerActivity::class.java) },
                    onOpenCidrScanner = { open(CidrScannerActivity::class.java) },
                    onOpenHostChecker = { open(HostCheckerActivity::class.java) },
                    onOpenSubfinder = { open(SubfinderActivity::class.java) },
                    onOpenSettings = { open(SettingsActivity::class.java) },
                    onOpenEngine = { kind -> openEngine(kind) },
                    onTogglePause = { kind -> togglePause(kind) }
                )
                }
                }   // TGGATE end
            }
        }
    }

    override fun onResume() {
        super.onResume()
        // Scanner screen se wapas aate hi engine card turant sahi dikhe
        homeVm.refresh()
        GateWatcher.foreground = true   // TGGATE
        GateWatcher.kick()   // TGGATE
    }

    override fun onPause() {   // TGGATE
        super.onPause()
        GateWatcher.foreground = false
    }

    override fun onDestroy() {
        super.onDestroy()
        if (serviceBound) {
            try {
                unbindService(serviceConnection)
            } catch (_: Exception) {
            }
            serviceBound = false
        }
        scanService = null
    }

    private fun open(target: Class<*>) {
        startActivity(Intent(this, target))
    }

    private fun openEngine(kind: EngineKind) {
        open(
            when (kind) {
                EngineKind.HOST -> HostScannerActivity::class.java
                EngineKind.CIDR -> CidrScannerActivity::class.java
                EngineKind.SUBFINDER -> SubfinderActivity::class.java
            }
        )
    }

    private fun togglePause(kind: EngineKind) {
        // Subfinder me pause nahi hai (card pe button bhi nahi dikhta)
        if (kind == EngineKind.SUBFINDER) return
        val state = homeVm.engines.value.firstOrNull { it.kind == kind } ?: return
        if (!state.running) return
        val host = kind == EngineKind.HOST
        if (state.paused) {
            if (host) scanService?.resumeHostScan() else scanService?.resumeCidrScan()
            Toast.makeText(this, "Scan resumed", Toast.LENGTH_SHORT).show()
        } else {
            if (host) scanService?.pauseHostScan() else scanService?.pauseCidrScan()
            Toast.makeText(this, "Scan paused", Toast.LENGTH_SHORT).show()
        }
        homeVm.refresh()
    }

    private fun bindToScanService() {
        try {
            val intent = Intent(this, ScanService::class.java)
            bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)
        } catch (e: Exception) {
            CrashLogger.logError("MainActivity", "bindService error: ${e.message}", e)
        }
    }

    private fun requestAllPermissions() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                if (!Environment.isExternalStorageManager() && shouldPromptStorageOnce()) {
                    try {
                        startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
                    } catch (e: Exception) {
                    }
                }
            } else {
                val permsNeeded = mutableListOf<String>()
                if (ContextCompat.checkSelfPermission(this, Manifest.permission.READ_EXTERNAL_STORAGE)
                    != PackageManager.PERMISSION_GRANTED
                ) {
                    permsNeeded.add(Manifest.permission.READ_EXTERNAL_STORAGE)
                }
                if (ContextCompat.checkSelfPermission(this, Manifest.permission.WRITE_EXTERNAL_STORAGE)
                    != PackageManager.PERMISSION_GRANTED
                ) {
                    permsNeeded.add(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                }
                if (permsNeeded.isNotEmpty()) {
                    ActivityCompat.requestPermissions(this, permsNeeded.toTypedArray(), 100)
                }
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                    != PackageManager.PERMISSION_GRANTED
                ) {
                    ActivityCompat.requestPermissions(
                        this,
                        arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                        101
                    )
                }
            }
        } catch (e: Exception) {
            CrashLogger.logError("MainActivity", "requestAllPermissions error: ${e.message}", e)
        }
    }

    /** All-files-access settings screen har launch pe nahi, sirf pehli baar kholo. */
    private fun shouldPromptStorageOnce(): Boolean {
        val prefs = getSharedPreferences("bugtracex_settings", Context.MODE_PRIVATE)
        if (prefs.getBoolean("storage_prompted", false)) return false
        prefs.edit().putBoolean("storage_prompted", true).apply()
        return true
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == 100 && grantResults.isNotEmpty()
            && grantResults[0] == PackageManager.PERMISSION_GRANTED
        ) {
            Toast.makeText(this, "Storage permission granted", Toast.LENGTH_SHORT).show()
        }
    }
}
