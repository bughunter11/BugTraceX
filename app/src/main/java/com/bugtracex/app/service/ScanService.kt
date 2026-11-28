package com.bugtracex.app.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import com.bugtracex.app.MainActivity
import com.bugtracex.app.R
import com.bugtracex.app.engine.ScanEngine
import com.bugtracex.app.engine.ScanRecord
import com.bugtracex.app.engine.ScanTarget
import com.bugtracex.app.util.FileUtils
import com.bugtracex.app.util.ScanStateManager
import com.bugtracex.app.data.entity.ScanResultEntity
import com.bugtracex.app.data.entity.ScanSessionEntity
import com.bugtracex.app.engine.SubfinderEngine
import com.bugtracex.app.model.SourceItem
import kotlinx.coroutines.*
import java.io.File
import java.util.Collections

private const val RESULT_CACHE_MAX = 10_000

class ScanService : Service() {

    @Volatile var isHostRunning = false
    @Volatile var isHostPaused  = false
    @Volatile var hostScanned   = 0
    @Volatile var hostTotal     = 0
    @Volatile var hostLive      = 0
    @Volatile var hostSpeed     = 0.0
    @Volatile var hostFileName: String? = null
    private var hostStartTime   = 0L
    private var hostPausedAt    = 0L
    private var hostPausedTotal = 0L
    private var hostEngine      = ScanEngine()
    private var hostJob: Job?   = null
    private var hostWakeLock: PowerManager.WakeLock? = null

    @Volatile var isCidrRunning = false
    @Volatile var isCidrPaused  = false
    @Volatile var cidrScanned   = 0
    @Volatile var cidrTotal     = 0
    @Volatile var cidrLive      = 0
    @Volatile var cidrSpeed     = 0.0
    @Volatile var cidrFileName: String? = null
    private var cidrStartTime   = 0L
    private var cidrPausedAt    = 0L
    private var cidrPausedTotal = 0L
    private var cidrEngine      = ScanEngine()
    private var cidrJob: Job?   = null
    private var cidrWakeLock: PowerManager.WakeLock? = null

    val isRunning: Boolean get() = isHostRunning || isCidrRunning || isSubRunning

    // ── Subfinder state (Host/CIDR ki tarah service me chalta hai) ────────
    @Volatile var isSubRunning = false
    @Volatile var subScanned = 0          // poore ho chuke domains
    @Volatile var subTotal = 0
    @Volatile var subFound = 0
    @Volatile var subCurrent = ""
    @Volatile private var subStopRequested = false
    private var subEngine = SubfinderEngine()
    private var subJob: Job? = null
    private var subWakeLock: PowerManager.WakeLock? = null
    private val subRunId = java.util.concurrent.atomic.AtomicInteger(0)
    private val subFinished = java.util.concurrent.atomic.AtomicBoolean(true)
    private val SUB_CACHE_MAX = 200_000
    val subResultCache: MutableList<String> = Collections.synchronizedList(mutableListOf())

    @Volatile var onSubProgressCallback: ((done: Int, total: Int, domain: String, found: Int) -> Unit)? = null
    @Volatile var onSubResultCallback: ((fresh: List<String>) -> Unit)? = null
    @Volatile var onSubCompleteCallback: ((stopped: Boolean, found: Int, fileOk: Boolean) -> Unit)? = null

    val hostResultCache: MutableList<ScanRecord> = Collections.synchronizedList(mutableListOf())
    val cidrResultCache: MutableList<ScanRecord> = Collections.synchronizedList(mutableListOf())

    @Volatile var onHostProgressCallback: ((scanned: Int, total: Int, live: Int, speed: Double) -> Unit)? = null
    @Volatile var onHostCompleteCallback: ((success: Boolean, savedPath: String?) -> Unit)? = null
    @Volatile var onHostResultCallback:   ((record: ScanRecord) -> Unit)? = null

    @Volatile var onCidrProgressCallback: ((scanned: Int, total: Int, live: Int, speed: Double) -> Unit)? = null
    @Volatile var onCidrCompleteCallback: ((success: Boolean, savedPath: String?) -> Unit)? = null
    @Volatile var onCidrResultCallback:   ((record: ScanRecord) -> Unit)? = null

    private val binder = LocalBinder()
    private lateinit var serviceScope: CoroutineScope

    companion object {
        const val CHANNEL_ID      = "scan_service_channel"
        const val NOTIFICATION_ID = 1001
    }

    inner class LocalBinder : Binder() {
        fun getService(): ScanService = this@ScanService
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForegroundNotification()
        // System ne restart kiya (intent == null) aur koi scan nahi chal raha -> ghost notification na rahe
        if (intent == null && !isRunning) {
            try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) {}
            stopSelf()
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    override fun onDestroy() {
        stopHostInternal()
        stopCidrInternal()
        stopSubfinder()
        try { hostWakeLock?.let { if (it.isHeld) it.release() } } catch (_: Exception) {}
        try { cidrWakeLock?.let { if (it.isHeld) it.release() } } catch (_: Exception) {}
        super.onDestroy()
    }

    // ── Total pre-calculation helpers ─────────────────────────────────────

    /** CIDR se total IPs calculate karo — 192.168.1.0/24 = 256 IPs */
    private fun calcCidrIpCount(cidr: String): Long {
        return try {
            val prefix = cidr.trim().substringAfter("/").toInt()
            if (prefix >= 32) 1L else (1L shl (32 - prefix))
        } catch (_: Exception) { 0L }
    }

    /** Multiple CIDRs ka total */
    private fun calcMultiCidrTotal(cidrs: List<String>, ports: List<Int>): Int {
        val ipCount = cidrs.sumOf { calcCidrIpCount(it) }
        return (ipCount * ports.size).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }

    /** File ki lines count karo (non-empty, non-comment) */
    private fun countFileLines(context: Context, fileInfo: FileUtils.FileInfo): Int {
        return try {
            fileInfo.uri?.let { uri ->
                context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { reader ->
                    reader.lineSequence()
                        .filter { it.trim().isNotEmpty() && !it.trim().startsWith("#") }
                        .count()
                }
            } ?: 0
        } catch (_: Exception) { 0 }
    }

    // ── Thermal stats ─────────────────────────────────────────────────────
    @Volatile private var thermalCache = ""
    @Volatile private var thermalAt = 0L

    private fun getThermalStats(): String {
        val now = android.os.SystemClock.elapsedRealtime()
        if (thermalAt != 0L && now - thermalAt < 5000L) return thermalCache
        thermalCache = readThermalStats()
        thermalAt = now
        return thermalCache
    }

    private fun readThermalStats(): String {
        val stats = mutableListOf<String>()
        val batteryIntent = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val batTemp = (batteryIntent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0) ?: 0) / 10.0
        stats.add("BAT: ${batTemp}°C")
        try {
            val thermalDir = File("/sys/class/thermal/")
            if (thermalDir.exists()) {
                val zones = thermalDir.listFiles { file -> file.name.startsWith("thermal_zone") }
                var cpuTemp = 0.0; var gpuTemp = 0.0
                zones?.forEach { zone ->
                    try {
                        val typeFile = File(zone, "type"); val tempFile = File(zone, "temp")
                        if (typeFile.exists() && tempFile.exists()) {
                            val type = typeFile.readText().lowercase()
                            val temp = tempFile.readText().trim().toDouble() / 1000.0
                            if (temp > 0 && temp < 110) {
                                if (type.contains("cpu") || type.contains("cluster")) { if (temp > cpuTemp) cpuTemp = temp }
                                else if (type.contains("gpu")) { if (temp > gpuTemp) gpuTemp = temp }
                            }
                        }
                    } catch (_: Exception) {}
                }
                if (cpuTemp > 0) stats.add("CPU: ${String.format("%.1f", cpuTemp)}°C")
                if (gpuTemp > 0) stats.add("GPU: ${String.format("%.1f", gpuTemp)}°C")
            }
        } catch (_: Exception) {}
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            val status = when (pm.currentThermalStatus) {
                PowerManager.THERMAL_STATUS_NONE     -> "OK"
                PowerManager.THERMAL_STATUS_LIGHT    -> "WARM"
                PowerManager.THERMAL_STATUS_MODERATE -> "MOD"
                PowerManager.THERMAL_STATUS_SEVERE   -> "HIGH"
                PowerManager.THERMAL_STATUS_CRITICAL -> "CRIT"
                else -> ""
            }
            if (status.isNotEmpty()) stats.add("SYS: $status")
        }
        return stats.joinToString(" | ")
    }

    // ── Notification ──────────────────────────────────────────────────────
    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID, "Scan Progress", NotificationManager.IMPORTANCE_LOW
            ).apply { setSound(null, null); enableVibration(false); setShowBadge(false) }
            (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager)
                .createNotificationChannel(channel)
        }
    }

    private fun startForegroundNotification(hits: Int = 0, progress: Int = 0, total: Int = 0, eta: String = "...") {
        val pendingIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val percentage  = if (total > 0) (progress * 100 / total) else 0
        val thermalInfo = getThermalStats()

        // Dono chal rahe hain to dono dikhao
        val scanLabel = listOfNotNull(
            if (isHostRunning) "HOST" else null,
            if (isCidrRunning) "CIDR" else null,
            if (isSubRunning) "SUB" else null
        ).joinToString("+").ifEmpty { "ENGINE" }
        val mainLine = "[$scanLabel] $percentage% | ETA: $eta | $hits HITS"

        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("BugTraceX: ENGINE ACTIVE")
            .setContentText(mainLine)
            .setSubText("THERMAL TELEMETRY")
            .setStyle(NotificationCompat.BigTextStyle().bigText("$mainLine\n$thermalInfo"))
            .setSmallIcon(R.drawable.ic_copy)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setSilent(true)
            .setShowWhen(false)
            .setProgress(total, progress, false)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, notification,
                android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    @Volatile private var lastNotifyAt = 0L

    @Suppress("UNUSED_PARAMETER")
    private fun updateNotification(hits: Int, scanned: Int, total: Int) {
        val now = System.currentTimeMillis()
        if (now - lastNotifyAt < 1000L) return
        lastNotifyAt = now

        // Teeno engines ka combined view (alag-alag numbers aapas me na ladein)
        var allHits = 0
        var fracSum = 0.0
        var running = 0
        var etaSec = -1L

        if (isHostRunning) {
            running++
            allHits += hostLive
            if (hostTotal > 0) fracSum += (hostScanned.toDouble() / hostTotal).coerceIn(0.0, 1.0)
            if (hostSpeed > 0.0 && hostTotal > hostScanned) {
                etaSec = maxOf(etaSec, ((hostTotal - hostScanned) / hostSpeed).toLong())
            }
        }
        if (isCidrRunning) {
            running++
            allHits += cidrLive
            if (cidrTotal > 0) fracSum += (cidrScanned.toDouble() / cidrTotal).coerceIn(0.0, 1.0)
            if (cidrSpeed > 0.0 && cidrTotal > cidrScanned) {
                etaSec = maxOf(etaSec, ((cidrTotal - cidrScanned) / cidrSpeed).toLong())
            }
        }
        if (isSubRunning) {
            running++
            allHits += subFound
            if (subTotal > 0) fracSum += (subScanned.toDouble() / subTotal).coerceIn(0.0, 1.0)
        }
        if (running == 0) return

        val eta = when {
            etaSec < 0 -> "..."
            etaSec < 60 -> "${etaSec}s"
            etaSec < 3600 -> "${etaSec / 60}m"
            else -> "${etaSec / 3600}h"
        }
        val permille = ((fracSum / running) * 1000).toInt().coerceIn(0, 1000)
        startForegroundNotification(allHits, permille, 1000, eta)
    }

    // ── WakeLock ──────────────────────────────────────────────────────────
    private fun acquireHostWakeLock() {
        if (hostWakeLock == null) {
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            hostWakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "BugTraceX::HostWakeLock")
            hostWakeLock!!.setReferenceCounted(false)
        }
        if (!hostWakeLock!!.isHeld) hostWakeLock!!.acquire()
    }

    private fun acquireCidrWakeLock() {
        if (cidrWakeLock == null) {
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            cidrWakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "BugTraceX::CidrWakeLock")
            cidrWakeLock!!.setReferenceCounted(false)
        }
        if (!cidrWakeLock!!.isHeld) cidrWakeLock!!.acquire()
    }

    // ── Stop helpers ──────────────────────────────────────────────────────
    private fun stopHostInternal() {
        isHostRunning = false; isHostPaused = false
        hostJob?.cancel(); hostJob = null
        try { hostEngine.terminate() } catch (_: Exception) {}
        hostWakeLock?.let { if (it.isHeld) it.release() }; hostWakeLock = null
        hostResultCache.clear()
        ScanStateManager.clearHost(this)
        if (!isCidrRunning && !isSubRunning) {
            try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) {}
            stopSelf()
        }
    }

    private fun stopCidrInternal() {
        isCidrRunning = false; isCidrPaused = false
        cidrJob?.cancel(); cidrJob = null
        try { cidrEngine.terminate() } catch (_: Exception) {}
        cidrWakeLock?.let { if (it.isHeld) it.release() }; cidrWakeLock = null
        cidrResultCache.clear()
        ScanStateManager.clearCidr(this)
        if (!isHostRunning && !isSubRunning) {
            try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) {}
            stopSelf()
        }
    }

    // ── Public API ────────────────────────────────────────────────────────
    fun stopHostScan()  { stopHostInternal() }

    // ── Subfinder ─────────────────────────────────────────────────────────
    private fun acquireSubWakeLock() {
        if (subWakeLock == null) {
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            subWakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "BugTraceX::SubWakeLock")
            subWakeLock!!.setReferenceCounted(false)
        }
        if (!subWakeLock!!.isHeld) subWakeLock!!.acquire(12L * 60L * 60L * 1000L)
    }

    private fun subOutputFile(): File = File(
        File(
            android.os.Environment.getExternalStoragePublicDirectory(android.os.Environment.DIRECTORY_DOWNLOADS),
            "BugTraceX"
        ),
        "subfinder_results.txt"
    )

    private fun appendSubLines(file: File, lines: List<String>): Boolean = try {
        file.parentFile?.mkdirs()
        file.appendText(lines.joinToString("\n", postfix = "\n"), Charsets.UTF_8)
        true
    } catch (_: Exception) {
        false
    }

    /** Ek run ko sirf ek baar khatam karta hai (runId purane run ko naye run se takrane nahi deta). */
    private fun finishSub(runId: Int, stopped: Boolean, fileOk: Boolean) {
        if (runId != subRunId.get() || !subFinished.compareAndSet(false, true)) return
        isSubRunning = false
        ScanStateManager.clearSub(this)
        try { subWakeLock?.let { if (it.isHeld) it.release() } } catch (_: Exception) {}
        subWakeLock = null
        onSubCompleteCallback?.invoke(stopped, subFound, fileOk)
        subResultCache.clear()
        if (!isHostRunning && !isCidrRunning) {
            try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) {}
            stopSelf()
        }
    }

    fun stopSubfinder() {
        if (!isSubRunning) return
        subStopRequested = true
        try { subJob?.cancel() } catch (_: Exception) {}
        try { subEngine.cancel() } catch (_: Exception) {}
        finishSub(subRunId.get(), true, true)
    }

    fun startSubfinder(domains: List<String>, sources: List<SourceItem>, timeoutSec: Long, threads: Int = 3) {
        if (!com.bugtracex.app.license.LicenseManager.isAllowed(this)) return
        if (isSubRunning || domains.isEmpty()) return
        val myRun = subRunId.incrementAndGet()
        subFinished.set(false)
        subStopRequested = false
        isSubRunning = true
        subScanned = 0; subTotal = domains.size; subFound = 0; subCurrent = ""
        subResultCache.clear()
        val startedAt = System.currentTimeMillis()
        ScanStateManager.setSubRunning(this, true)
        ScanStateManager.updateSubProgress(this, 0, domains.size, 0, "")
        acquireSubWakeLock()
        startForegroundNotification()

        val engine = SubfinderEngine()
        subEngine = engine
        val db = (application as com.bugtracex.app.App).database
        val query = if (domains.size <= 3) domains.joinToString(", ")
        else domains.take(3).joinToString(", ") + " (+${domains.size - 3} more)"
        val out = subOutputFile()

        subJob = serviceScope.launch {
            var sessionId = -1L
            var fileOk = true
            var found = 0
            try {
                sessionId = try {
                    db.scanSessionDao().insert(
                        ScanSessionEntity(scanType = "SUBFINDER", query = query, startedAt = startedAt)
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    -1L
                }
                withContext(Dispatchers.IO) {
                    try { out.parentFile?.mkdirs(); if (out.exists()) out.delete() } catch (_: Exception) {}
                }

                engine.run(
                    domains = domains,
                    sources = sources,
                    timeoutSec = timeoutSec,
                    threads = threads,
                    onStart = { d, done, total ->
                        if (subRunId.get() == myRun) {
                            subCurrent = d; subScanned = done; subTotal = total
                            ScanStateManager.updateSubProgress(this@ScanService, found, total, done, d)
                            onSubProgressCallback?.invoke(done, total, d, found)
                            updateNotification(found, done, total)
                        }
                    },
                    onDone = { done, total ->
                        if (subRunId.get() == myRun) {
                            subScanned = done; subTotal = total
                            ScanStateManager.updateSubProgress(this@ScanService, found, total, done, subCurrent)
                            onSubProgressCallback?.invoke(done, total, subCurrent, found)
                            updateNotification(found, done, total)
                        }
                    },
                    onFresh = fresh@{ d, list ->
                        if (subRunId.get() != myRun) return@fresh
                        val ok = withContext(Dispatchers.IO) { appendSubLines(out, list) }
                        if (!ok) fileOk = false
                        if (sessionId > 0) {
                            try {
                                val now = System.currentTimeMillis()
                                for (chunk in list.chunked(1000)) {
                                    db.scanResultDao().insertAll(
                                        chunk.map { sub ->
                                            ScanResultEntity(
                                                sessionId = sessionId, target = sub, ip = "", statusCode = 0,
                                                cdn = "", server = d, port = 0, timestamp = now
                                            )
                                        }
                                    )
                                }
                            } catch (e: CancellationException) {
                                throw e
                            } catch (_: Exception) {
                            }
                        }
                        synchronized(subResultCache) {
                            val room = SUB_CACHE_MAX - subResultCache.size
                            if (room > 0) subResultCache.addAll(if (list.size <= room) list else list.subList(0, room))
                        }
                        found += list.size
                        subFound = found
                        ScanStateManager.updateSubProgress(this@ScanService, found, subTotal, subScanned, subCurrent)
                        onSubResultCallback?.invoke(list)
                    }
                )
            } catch (_: CancellationException) {
            } catch (e: Exception) {
                android.util.Log.e("ScanService", "Subfinder error: ${e.message}", e)
            } finally {
                withContext(NonCancellable) {
                    if (sessionId > 0) {
                        try {
                            db.scanSessionDao().markFinished(sessionId, System.currentTimeMillis(), found)
                        } catch (_: Exception) {
                        }
                    }
                }
                finishSub(myRun, subStopRequested, fileOk)
            }
        }
    }
    fun stopCidrScan()  { stopCidrInternal() }
    fun stopScan()      { stopHostInternal(); stopCidrInternal() }

    fun pauseHostScan() {
        if (isHostPaused) return
        hostPausedAt = System.currentTimeMillis()
        isHostPaused = true; hostEngine.pause(); ScanStateManager.setHostPaused(this, true)
    }
    fun resumeHostScan() {
        if (!isHostPaused) return
        if (hostPausedAt > 0L) hostPausedTotal += System.currentTimeMillis() - hostPausedAt
        hostPausedAt = 0L
        isHostPaused = false; hostEngine.resume(); ScanStateManager.setHostPaused(this, false)
    }
    fun pauseCidrScan() {
        if (isCidrPaused) return
        cidrPausedAt = System.currentTimeMillis()
        isCidrPaused = true; cidrEngine.pause(); ScanStateManager.setCidrPaused(this, true)
    }
    fun resumeCidrScan() {
        if (!isCidrPaused) return
        if (cidrPausedAt > 0L) cidrPausedTotal += System.currentTimeMillis() - cidrPausedAt
        cidrPausedAt = 0L
        isCidrPaused = false; cidrEngine.resume(); ScanStateManager.setCidrPaused(this, false)
    }

    fun pauseScan()  { if (isHostRunning) pauseHostScan();  if (isCidrRunning) pauseCidrScan() }
    fun resumeScan() { if (isHostRunning) resumeHostScan(); if (isCidrRunning) resumeCidrScan() }

    // ── CIDR engine setup ─────────────────────────────────────────────────
    private fun setupCidrEngine(skipEnabled: Boolean, skipText: String, threads: Int) {
        cidrEngine             = ScanEngine()
        cidrEngine.scanMode    = ScanEngine.ScanMode.CIDR
        cidrEngine.skipEnabled = skipEnabled
        cidrEngine.skipText    = skipText
        cidrEngine.threadCount = threads

        cidrEngine.onResultFound = { record ->
            if (!isCidrPaused && isCidrRunning) {
                if (cidrResultCache.size < RESULT_CACHE_MAX) cidrResultCache.add(record)
                onCidrResultCallback?.invoke(record)
            }
        }
        cidrEngine.onProgress = { scanned, total, live ->
            if (!isCidrPaused && isCidrRunning) {
                cidrScanned = scanned
                // Engine se jo total aaye wo set karo, sirf agar pehle se known total nahi hai
                if (total > cidrTotal) cidrTotal = total
                cidrLive = live
                val elapsed = (System.currentTimeMillis() - cidrStartTime - cidrPausedTotal).coerceAtLeast(1L)
                cidrSpeed   = if (elapsed > 0) scanned * 1000.0 / elapsed else 0.0
                ScanStateManager.updateCidrProgress(this, live, cidrTotal, scanned)
                onCidrProgressCallback?.invoke(scanned, cidrTotal, live, cidrSpeed)
                updateNotification(live, scanned, cidrTotal)
            }
        }
        cidrEngine.onComplete = { success, savedPath ->
            if (isCidrRunning) {
                isCidrRunning = false
                ScanStateManager.clearCidr(this)
                onCidrCompleteCallback?.invoke(success, savedPath)
                stopCidrInternal()
            }
        }
    }

    private fun initCidrState(fileName: String, preCalcTotal: Int = 0) {
        isCidrRunning = true; isCidrPaused = false
        cidrScanned = 0; cidrLive = 0
        // ✅ FIX: Pre-calculated total set karo immediately
        cidrTotal     = preCalcTotal
        cidrStartTime = System.currentTimeMillis(); cidrPausedAt = 0L; cidrPausedTotal = 0L
        cidrFileName  = fileName
        cidrResultCache.clear()
        ScanStateManager.setCidrRunning(this, true)
        ScanStateManager.saveCidrStartTime(this, cidrStartTime)
        // ✅ FIX: State manager mein bhi total pehle se set karo
        if (preCalcTotal > 0) {
            ScanStateManager.updateCidrProgress(this, 0, preCalcTotal, 0)
        }
    }

    // ── startHostScan ─────────────────────────────────────────────────────
    fun startHostScan(
        context: Context, targets: List<ScanTarget>, timeout: Float,
        skipEnabled: Boolean = false, skipText: String = "", threads: Int = 100
    ) {
        if (!com.bugtracex.app.license.LicenseManager.isAllowed(this)) return
        if (isHostRunning) return
        isHostRunning = true; isHostPaused = false
        hostScanned = 0; hostLive = 0
        hostTotal     = targets.size  // ✅ FIX: Already known — set immediately
        hostStartTime = System.currentTimeMillis(); hostPausedAt = 0L; hostPausedTotal = 0L
        hostFileName  = "host_scan"; hostResultCache.clear()
        ScanStateManager.setHostRunning(this, true)
        ScanStateManager.saveHostStartTime(this, hostStartTime)
        // ✅ FIX: State manager mein bhi total set karo
        ScanStateManager.updateHostProgress(this, 0, hostTotal, 0)

        hostEngine             = ScanEngine()
        hostEngine.scanMode    = ScanEngine.ScanMode.HOST
        hostEngine.skipEnabled = skipEnabled
        hostEngine.skipText    = skipText
        hostEngine.threadCount = threads

        hostEngine.onResultFound = { record ->
            if (!isHostPaused && isHostRunning) {
                if (hostResultCache.size < RESULT_CACHE_MAX) hostResultCache.add(record)
                onHostResultCallback?.invoke(record)
            }
        }
        hostEngine.onProgress = { scanned, total, live ->
            if (!isHostPaused && isHostRunning) {
                hostScanned = scanned
                if (total > hostTotal) hostTotal = total
                hostLive = live
                val elapsed = (System.currentTimeMillis() - hostStartTime - hostPausedTotal).coerceAtLeast(1L)
                hostSpeed   = if (elapsed > 0) scanned * 1000.0 / elapsed else 0.0
                ScanStateManager.updateHostProgress(this, live, hostTotal, scanned)
                onHostProgressCallback?.invoke(scanned, hostTotal, live, hostSpeed)
                updateNotification(live, scanned, hostTotal)
            }
        }
        hostEngine.onComplete = { success, savedPath ->
            if (isHostRunning) {
                isHostRunning = false
                ScanStateManager.clearHost(this)
                onHostCompleteCallback?.invoke(success, savedPath)
                stopHostInternal()
            }
        }

        hostJob = serviceScope.launch {
            try {
                acquireHostWakeLock(); startForegroundNotification()
                hostEngine.scanTargets(context, targets, timeout)
            } catch (_: CancellationException) {
            } catch (e: Exception) {
                android.util.Log.e("ScanService", "Host scan error: ${e.message}", e)
            } finally { if (isHostRunning) stopHostInternal() }
        }
    }

    // ── startFileScan (Host) ──────────────────────────────────────────────
    fun startFileScan(
        context: Context, fileInfo: FileUtils.FileInfo, prefix: String?,
        ports: List<Int>, timeout: Float,
        skipEnabled: Boolean = false, skipText: String = "", threads: Int = 100
    ) {
        if (!com.bugtracex.app.license.LicenseManager.isAllowed(this)) return
        if (isHostRunning) return
        isHostRunning = true; isHostPaused = false
        hostScanned = 0; hostLive = 0
        hostStartTime = System.currentTimeMillis(); hostPausedAt = 0L; hostPausedTotal = 0L
        hostFileName  = fileInfo.name; hostResultCache.clear()

        // ✅ FIX: File lines count karo — total pehle se set karo
        hostTotal = 0 // line count background me hota hai

        ScanStateManager.setHostRunning(this, true)
        ScanStateManager.saveHostStartTime(this, hostStartTime)
        if (hostTotal > 0) ScanStateManager.updateHostProgress(this, 0, hostTotal, 0)

        hostEngine             = ScanEngine()
        hostEngine.scanMode    = ScanEngine.ScanMode.HOST
        hostEngine.skipEnabled = skipEnabled
        hostEngine.skipText    = skipText
        hostEngine.threadCount = threads

        hostEngine.onResultFound = { record ->
            if (!isHostPaused && isHostRunning) {
                if (hostResultCache.size < RESULT_CACHE_MAX) hostResultCache.add(record)
                onHostResultCallback?.invoke(record)
            }
        }
        hostEngine.onProgress = { scanned, total, live ->
            if (!isHostPaused && isHostRunning) {
                hostScanned = scanned
                if (total > hostTotal) hostTotal = total
                hostLive = live
                val elapsed = (System.currentTimeMillis() - hostStartTime - hostPausedTotal).coerceAtLeast(1L)
                hostSpeed   = if (elapsed > 0) scanned * 1000.0 / elapsed else 0.0
                ScanStateManager.updateHostProgress(this, live, hostTotal, scanned)
                onHostProgressCallback?.invoke(scanned, hostTotal, live, hostSpeed)
                updateNotification(live, scanned, hostTotal)
            }
        }
        hostEngine.onComplete = { success, savedPath ->
            if (isHostRunning) {
                isHostRunning = false
                ScanStateManager.clearHost(this)
                onHostCompleteCallback?.invoke(success, savedPath)
                stopHostInternal()
            }
        }

        hostJob = serviceScope.launch {
            try {
                acquireHostWakeLock(); startForegroundNotification()
                serviceScope.launch {
                    val lines = countFileLines(context, fileInfo)
                    if (isHostRunning && lines > 0) {
                        hostTotal = maxOf(
                            hostTotal,
                            (lines.toLong() * ports.size).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                        )
                        ScanStateManager.updateHostProgress(this@ScanService, 0, hostTotal, 0)
                    }
                }
                hostEngine.scanFile(context, fileInfo, prefix, ports, timeout)
            } catch (_: CancellationException) {
            } catch (e: Exception) {
                android.util.Log.e("ScanService", "File scan error: ${e.message}", e)
            } finally { if (isHostRunning) stopHostInternal() }
        }
    }

    // ── startCidrScan ─────────────────────────────────────────────────────
    fun startCidrScan(
        context: Context, cidr: String, ports: List<Int>, timeout: Float,
        randomMode: Boolean, skipEnabled: Boolean = false, skipText: String = "", threads: Int = 100
    ) {
        if (!com.bugtracex.app.license.LicenseManager.isAllowed(this)) return
        if (isCidrRunning) return
        // ✅ FIX: CIDR se total calculate karo pehle
        val preTotal = (calcCidrIpCount(cidr) * ports.size).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        initCidrState("cidr_scan", preTotal)
        setupCidrEngine(skipEnabled, skipText, threads)
        cidrJob = serviceScope.launch {
            try {
                acquireCidrWakeLock(); startForegroundNotification()
                if (randomMode) cidrEngine.scanRandomCidr(context, cidr, ports, timeout)
                else cidrEngine.scanCidr(context, cidr, ports, timeout)
            } catch (_: CancellationException) {
            } catch (e: Exception) {
                android.util.Log.e("ScanService", "CIDR scan error: ${e.message}", e)
            } finally { if (isCidrRunning) stopCidrInternal() }
        }
    }

    // ── startMultiCidrScan ────────────────────────────────────────────────
    fun startMultiCidrScan(
        context: Context, cidrs: List<String>, ports: List<Int>, timeout: Float,
        randomMode: Boolean, skipEnabled: Boolean = false, skipText: String = "", threads: Int = 100
    ) {
        if (!com.bugtracex.app.license.LicenseManager.isAllowed(this)) return
        if (isCidrRunning) return
        // ✅ FIX: Multiple CIDRs ka combined total
        val preTotal = calcMultiCidrTotal(cidrs, ports)
        initCidrState("cidr_scan", preTotal)
        setupCidrEngine(skipEnabled, skipText, threads)
        cidrJob = serviceScope.launch {
            try {
                acquireCidrWakeLock(); startForegroundNotification()
                cidrEngine.scanMultiCidr(context, cidrs, ports, timeout, randomMode)
            } catch (_: CancellationException) {
            } catch (e: Exception) {
                android.util.Log.e("ScanService", "Multi-CIDR error: ${e.message}", e)
            } finally { if (isCidrRunning) stopCidrInternal() }
        }
    }

    // ── startCidrFileScan ─────────────────────────────────────────────────
    fun startCidrFileScan(
        context: Context, fileInfo: FileUtils.FileInfo, ports: List<Int>, timeout: Float,
        skipEnabled: Boolean = false, skipText: String = "", threads: Int = 100
    ) {
        if (!com.bugtracex.app.license.LicenseManager.isAllowed(this)) return
        if (isCidrRunning) return
        // ✅ FIX: File lines count karo for CIDR file scan
        initCidrState(fileInfo.name, 0)
        setupCidrEngine(skipEnabled, skipText, threads)
        cidrJob = serviceScope.launch {
            try {
                acquireCidrWakeLock(); startForegroundNotification()
                serviceScope.launch {
                    val lines = countFileLines(context, fileInfo)
                    if (isCidrRunning && lines > 0) {
                        cidrTotal = maxOf(
                            cidrTotal,
                            (lines.toLong() * ports.size).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                        )
                        ScanStateManager.updateCidrProgress(this@ScanService, 0, cidrTotal, 0)
                    }
                }
                cidrEngine.scanFile(context, fileInfo, null, ports, timeout)
            } catch (_: CancellationException) {
            } catch (e: Exception) {
                android.util.Log.e("ScanService", "CIDR file error: ${e.message}", e)
            } finally { if (isCidrRunning) stopCidrInternal() }
        }
    }
}

