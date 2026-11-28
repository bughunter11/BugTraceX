package com.bugtracex.app

import android.app.Application
import com.bugtracex.app.data.BugTraceDatabase
import com.bugtracex.app.util.CrashLogger
import com.bugtracex.app.util.FileUtils
import com.bugtracex.app.util.ScanStateManager
import com.bugtracex.app.util.ThemeManager

class App : Application() {

    val database: BugTraceDatabase by lazy { BugTraceDatabase.getInstance(this) }

    override fun onCreate() {
        super.onCreate()
        // Install crash logger FIRST — catches crashes from anything after this point,
        // including FileUtils.init() itself.
        CrashLogger.installGlobalHandler(this)
        // Apply saved theme (Light/Dark/System) before any Activity is created
        // Naya process = koi scan nahi chal raha; purane (stale) running flags saaf
        ScanStateManager.clearAll(this)
        ThemeManager.applySavedTheme(this)
        // Initialize FileUtils EARLY — guaranteed before any Activity
        FileUtils.init(this)
    }
}


