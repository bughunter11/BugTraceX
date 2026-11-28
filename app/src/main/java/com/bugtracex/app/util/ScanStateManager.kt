package com.bugtracex.app.util

import android.content.Context
import android.content.SharedPreferences

object ScanStateManager {
    private const val PREFS = "scan_engine_state_v5"

    // Host Scanner keys
    private const val KEY_HOST_RUNNING    = "host_running"
    private const val KEY_HOST_PAUSED     = "host_paused"
    private const val KEY_HOST_HITS       = "host_hits"
    private const val KEY_HOST_TOTAL      = "host_total"
    private const val KEY_HOST_SCANNED    = "host_scanned"
    private const val KEY_HOST_START_TIME = "host_start_time"

    // CIDR Scanner keys
    private const val KEY_CIDR_RUNNING    = "cidr_running"
    private const val KEY_CIDR_PAUSED     = "cidr_paused"
    private const val KEY_CIDR_HITS       = "cidr_hits"
    private const val KEY_CIDR_TOTAL      = "cidr_total"
    private const val KEY_CIDR_SCANNED    = "cidr_scanned"
    private const val KEY_CIDR_START_TIME = "cidr_start_time"

    // ─────────────────────────────────────────────────────────────────────────
    // FIX — Progress write throttle
    //
    // Pehle: updateHostProgress() / updateCidrProgress() onProgress callback se
    // call hote the — jo har ek scanned item pe fire hota hai.
    // 100 threads = potentially 100s of SharedPreferences disk writes/second.
    //
    // SharedPreferences.apply() async hai lekin fir bhi:
    //   - Har call ek naya Editor object banata hai
    //   - Background thread pe file write queue hoti hai
    //   - Battery drain + unnecessary I/O
    //
    // Fix: 500ms se pehle agar dobara call aaye to skip karo.
    // State accurate rehti hai — sirf disk write rate limit hoti hai.
    // ─────────────────────────────────────────────────────────────────────────
    private const val PROGRESS_WRITE_INTERVAL_MS = 500L

    @Volatile private var lastHostProgressWrite = 0L
    @Volatile private var lastCidrProgressWrite = 0L

    // ── HOST SCANNER ──────────────────────────────────────────────────────────

    fun setHostRunning(context: Context, running: Boolean) =
        prefs(context).edit().putBoolean(KEY_HOST_RUNNING, running).apply()

    fun setHostPaused(context: Context, paused: Boolean) =
        prefs(context).edit().putBoolean(KEY_HOST_PAUSED, paused).apply()

    fun isHostRunning(context: Context): Boolean =
        prefs(context).getBoolean(KEY_HOST_RUNNING, false)

    fun isHostPaused(context: Context): Boolean =
        prefs(context).getBoolean(KEY_HOST_PAUSED, false)

    // FIX: 500ms throttle — har item pe disk write nahi, sirf har 500ms mein
    fun updateHostProgress(context: Context, hits: Int, total: Int, scanned: Int) {
        val now = System.currentTimeMillis()
        if (now - lastHostProgressWrite < PROGRESS_WRITE_INTERVAL_MS) return
        lastHostProgressWrite = now
        prefs(context).edit()
            .putInt(KEY_HOST_HITS, hits)
            .putInt(KEY_HOST_TOTAL, total)
            .putInt(KEY_HOST_SCANNED, scanned)
            .apply()
    }

    fun getHostHits(context: Context): Int    = prefs(context).getInt(KEY_HOST_HITS, 0)
    fun getHostTotal(context: Context): Int   = prefs(context).getInt(KEY_HOST_TOTAL, 0)
    fun getHostScanned(context: Context): Int = prefs(context).getInt(KEY_HOST_SCANNED, 0)

    fun saveHostStartTime(context: Context, startTime: Long) =
        prefs(context).edit().putLong(KEY_HOST_START_TIME, startTime).apply()

    fun getHostStartTime(context: Context): Long =
        prefs(context).getLong(KEY_HOST_START_TIME, 0L)

    fun clearHost(context: Context) {
        lastHostProgressWrite = 0L   // FIX: Reset throttle so next scan writes immediately
        prefs(context).edit()
            .putBoolean(KEY_HOST_RUNNING, false)
            .putBoolean(KEY_HOST_PAUSED, false)
            .remove(KEY_HOST_HITS)
            .remove(KEY_HOST_TOTAL)
            .remove(KEY_HOST_SCANNED)
            .remove(KEY_HOST_START_TIME)
            .apply()
    }

    // ── CIDR SCANNER ──────────────────────────────────────────────────────────

    fun setCidrRunning(context: Context, running: Boolean) =
        prefs(context).edit().putBoolean(KEY_CIDR_RUNNING, running).apply()

    fun setCidrPaused(context: Context, paused: Boolean) =
        prefs(context).edit().putBoolean(KEY_CIDR_PAUSED, paused).apply()

    fun isCidrRunning(context: Context): Boolean =
        prefs(context).getBoolean(KEY_CIDR_RUNNING, false)

    fun isCidrPaused(context: Context): Boolean =
        prefs(context).getBoolean(KEY_CIDR_PAUSED, false)

    // FIX: 500ms throttle — same as HOST
    fun updateCidrProgress(context: Context, hits: Int, total: Int, scanned: Int) {
        val now = System.currentTimeMillis()
        if (now - lastCidrProgressWrite < PROGRESS_WRITE_INTERVAL_MS) return
        lastCidrProgressWrite = now
        prefs(context).edit()
            .putInt(KEY_CIDR_HITS, hits)
            .putInt(KEY_CIDR_TOTAL, total)
            .putInt(KEY_CIDR_SCANNED, scanned)
            .apply()
    }

    fun getCidrHits(context: Context): Int    = prefs(context).getInt(KEY_CIDR_HITS, 0)
    fun getCidrTotal(context: Context): Int   = prefs(context).getInt(KEY_CIDR_TOTAL, 0)
    fun getCidrScanned(context: Context): Int = prefs(context).getInt(KEY_CIDR_SCANNED, 0)

    fun saveCidrStartTime(context: Context, startTime: Long) =
        prefs(context).edit().putLong(KEY_CIDR_START_TIME, startTime).apply()

    fun getCidrStartTime(context: Context): Long =
        prefs(context).getLong(KEY_CIDR_START_TIME, 0L)

    fun clearCidr(context: Context) {
        lastCidrProgressWrite = 0L   // FIX: Reset throttle so next scan writes immediately
        prefs(context).edit()
            .putBoolean(KEY_CIDR_RUNNING, false)
            .putBoolean(KEY_CIDR_PAUSED, false)
            .remove(KEY_CIDR_HITS)
            .remove(KEY_CIDR_TOTAL)
            .remove(KEY_CIDR_SCANNED)
            .remove(KEY_CIDR_START_TIME)
            .apply()
    }

    // ── UTILS ─────────────────────────────────────────────────────────────────

    // ── SUBFINDER ─────────────────────────────────────────────────────────────
    private const val KEY_SUB_RUNNING = "sub_running"
    private const val KEY_SUB_FOUND   = "sub_found"
    private const val KEY_SUB_TOTAL   = "sub_total"
    private const val KEY_SUB_DONE    = "sub_done"
    private const val KEY_SUB_CURRENT = "sub_current"

    fun setSubRunning(context: Context, running: Boolean) =
        prefs(context).edit().putBoolean(KEY_SUB_RUNNING, running).apply()

    fun isSubRunning(context: Context): Boolean =
        prefs(context).getBoolean(KEY_SUB_RUNNING, false)

    // Subfinder me update domain-level par hota hai (kam frequency), isliye throttle nahi chahiye
    fun updateSubProgress(context: Context, found: Int, total: Int, done: Int, current: String) {
        prefs(context).edit()
            .putInt(KEY_SUB_FOUND, found)
            .putInt(KEY_SUB_TOTAL, total)
            .putInt(KEY_SUB_DONE, done)
            .putString(KEY_SUB_CURRENT, current)
            .apply()
    }

    fun getSubFound(context: Context): Int = prefs(context).getInt(KEY_SUB_FOUND, 0)
    fun getSubTotal(context: Context): Int = prefs(context).getInt(KEY_SUB_TOTAL, 0)
    fun getSubDone(context: Context): Int = prefs(context).getInt(KEY_SUB_DONE, 0)
    fun getSubCurrent(context: Context): String = prefs(context).getString(KEY_SUB_CURRENT, "") ?: ""

    fun clearSub(context: Context) {
        prefs(context).edit()
            .putBoolean(KEY_SUB_RUNNING, false)
            .remove(KEY_SUB_FOUND)
            .remove(KEY_SUB_TOTAL)
            .remove(KEY_SUB_DONE)
            .remove(KEY_SUB_CURRENT)
            .apply()
    }

    fun isAnyScanRunning(context: Context): Boolean =
        isHostRunning(context) || isCidrRunning(context) || isSubRunning(context)

    fun clearAll(context: Context) {
        lastHostProgressWrite = 0L
        lastCidrProgressWrite = 0L
        prefs(context).edit().clear().apply()
    }

    private fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}

