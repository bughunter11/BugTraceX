package com.bugtracex.app.ui.scanner

import android.app.Application
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.Uri
import android.os.IBinder
import android.provider.OpenableColumns
import android.util.Log
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.bugtracex.app.data.BugTraceDatabase
import com.bugtracex.app.data.entity.ScanResultEntity
import com.bugtracex.app.data.entity.ScanSessionEntity
import com.bugtracex.app.engine.ScanRecord
import com.bugtracex.app.engine.ScanTarget
import com.bugtracex.app.model.ScannerResult
import com.bugtracex.app.service.ScanService
import com.bugtracex.app.util.FileUtils
import com.bugtracex.app.util.ScanStateManager
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentLinkedQueue

/**
 * Host + CIDR scanner ka ViewModel (ScanKind se decide hota hai).
 *
 *  - ScanService se khud bind hota hai, callbacks yahi set hote hain
 *  - Progress / results 250ms me batch hoke StateFlow me jaate hain
 *  - Room history (session + results) purane Activities jaisa hi save hota hai
 *  - Screen dobara khule to chalta hua scan restore ho jata hai
 */
class ScanViewModel(app: Application, val kind: ScanKind) : AndroidViewModel(app) {

    private enum class Finish { NONE, COMPLETE, STOPPED }

    private val ctx: Context get() = getApplication<Application>()
    private val key: String = if (kind == ScanKind.HOST) "host" else "cidr"

    private val db by lazy { BugTraceDatabase.getInstance(ctx) }
    private val filePrefs by lazy { ctx.getSharedPreferences("bugtracex_file", Context.MODE_PRIVATE) }
    private val uiPrefs by lazy { ctx.getSharedPreferences("bugtracex_scan_ui", Context.MODE_PRIVATE) }

    private val _state = MutableStateFlow(ScanUiState(kind = kind, form = loadSavedForm()))
    val state: StateFlow<ScanUiState> = _state.asStateFlow()

    private val _events = MutableSharedFlow<ScanEvent>(extraBufferCapacity = 16)
    val events: SharedFlow<ScanEvent> = _events.asSharedFlow()

    // ---- service-thread se aane wala data (batch karke publish hota hai) ----
    private val pendingResults = ConcurrentLinkedQueue<ScannerResult>()
    @Volatile private var pScanned = 0
    @Volatile private var pTotal = 0
    @Volatile private var pLive = 0
    @Volatile private var pSpeed = 0.0
    @Volatile private var finish = Finish.NONE
    @Volatile private var savedPath: String? = null
    @Volatile private var sessionId = -1L

    private var ticker: Job? = null
    private var service: ScanService? = null
    private var pendingStart: (() -> Unit)? = null
    private var bound = false

    private val conn = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val svc = (binder as? ScanService.LocalBinder)?.getService() ?: return
            service = svc
            attachCallbacks(svc)
            restoreFromService(svc)
            _state.update { it.copy(serviceReady = true) }
            pendingStart?.let { action ->
                pendingStart = null
                action()
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            service = null
            _state.update { it.copy(serviceReady = false) }
        }
    }

    init {
        bind()
    }

    // =====================================================================
    // Service bind / callbacks / restore
    // =====================================================================

    private fun bind() {
        if (bound) return
        try {
            bound = ctx.bindService(
                Intent(ctx, ScanService::class.java), conn, Context.BIND_AUTO_CREATE
            )
        } catch (e: Exception) {
            Log.e(TAG, "bindService failed: ${e.message}")
        }
    }

    private fun withService(block: (ScanService) -> Unit) {
        val s = service
        if (s != null) {
            block(s)
        } else {
            pendingStart = { service?.let(block) }
            bind()
        }
    }

    private fun attachCallbacks(s: ScanService) {
        if (kind == ScanKind.HOST) {
            s.onHostProgressCallback = { scanned, total, live, speed ->
                onProgress(scanned, total, live, speed)
            }
            s.onHostResultCallback = { record -> onRecord(record) }
            s.onHostCompleteCallback = { _, path -> onComplete(path) }
        } else {
            s.onCidrProgressCallback = { scanned, total, live, speed ->
                onProgress(scanned, total, live, speed)
            }
            s.onCidrResultCallback = { record -> onRecord(record) }
            s.onCidrCompleteCallback = { _, path -> onComplete(path) }
        }
    }

    private fun detachCallbacks(s: ScanService) {
        if (kind == ScanKind.HOST) {
            s.onHostProgressCallback = null
            s.onHostResultCallback = null
            s.onHostCompleteCallback = null
        } else {
            s.onCidrProgressCallback = null
            s.onCidrResultCallback = null
            s.onCidrCompleteCallback = null
        }
    }

    private fun svcRunning(s: ScanService) = if (kind == ScanKind.HOST) s.isHostRunning else s.isCidrRunning
    private fun svcPaused(s: ScanService) = if (kind == ScanKind.HOST) s.isHostPaused else s.isCidrPaused
    private fun svcScanned(s: ScanService) = if (kind == ScanKind.HOST) s.hostScanned else s.cidrScanned
    private fun svcTotal(s: ScanService) = if (kind == ScanKind.HOST) s.hostTotal else s.cidrTotal
    private fun svcLive(s: ScanService) = if (kind == ScanKind.HOST) s.hostLive else s.cidrLive
    private fun svcSpeed(s: ScanService) = if (kind == ScanKind.HOST) s.hostSpeed else s.cidrSpeed

    /** Scan pehle se chal raha ho (screen dobara khula) to UI state wapas banao. */
    private fun restoreFromService(s: ScanService) {
        if (!svcRunning(s)) return
        val cache = if (kind == ScanKind.HOST) s.hostResultCache else s.cidrResultCache
        val snapshot = synchronized(cache) { cache.toList() }.map { it.toResult() }
        val startedAt = if (kind == ScanKind.HOST) ScanStateManager.getHostStartTime(ctx)
        else ScanStateManager.getCidrStartTime(ctx)

        sessionId = uiPrefs.getLong("session_$key", -1L)
        finish = Finish.NONE
        pScanned = svcScanned(s); pTotal = svcTotal(s); pLive = svcLive(s); pSpeed = svcSpeed(s)

        _state.update { cur ->
            cur.copy(
                running = true,
                paused = svcPaused(s),
                scanned = pScanned, total = pTotal, live = pLive, speed = pSpeed,
                startedAt = if (startedAt > 0) startedAt else cur.startedAt,
                results = if (cur.results.isEmpty()) snapshot.asReversed().take(RESULT_MAX) else cur.results
            )
        }
        startTicker()
    }

    private fun onProgress(scanned: Int, total: Int, live: Int, speed: Double) {
        pScanned = scanned; pTotal = total; pLive = live; pSpeed = speed
    }

    private fun onRecord(r: ScanRecord) {
        pendingResults.add(r.toResult())
    }

    private fun onComplete(path: String?) {
        savedPath = path
        if (finish == Finish.NONE) finish = Finish.COMPLETE
    }

    // =====================================================================
    // 250ms ticker: batch publish + DB insert + finish handling
    // =====================================================================

    // watchdog: service band/crash ho gayi aur onComplete nahi aaya to UI running me atka na rahe
    private var idleTicks = 0
    private fun serviceIdleTooLong(running: Boolean): Boolean {
        if (service == null || running) { idleTicks = 0; return false }
        idleTicks++
        return idleTicks >= 12 // 12 x 250ms = 3 sec
    }

    private fun startTicker() {
        if (ticker?.isActive == true) return
        ticker = viewModelScope.launch {
            while (true) {
                delay(FLUSH_MS)
                flush()
                val sv = service
                if (finish == Finish.NONE && serviceIdleTooLong(sv != null && svcRunning(sv))) {
                    finish = Finish.COMPLETE
                }
                if (finish != Finish.NONE) {
                    flush() // bache hue results
                    finishScan()
                    break
                }
            }
        }
    }

    private suspend fun flush() {
        val batch = ArrayList<ScannerResult>()
        while (batch.size < 2000) {
            val r = pendingResults.poll() ?: break
            batch.add(r)
        }
        val sid = sessionId
        if (batch.isNotEmpty() && sid > 0) {
            try {
                db.scanResultDao().insertAll(batch.map { ScanResultEntity.fromScannerResult(it, sid) })
            } catch (e: Exception) {
                Log.e(TAG, "result insert failed: ${e.message}")
            }
        }
        _state.update { cur ->
            val merged = if (batch.isEmpty()) cur.results
            else (batch.asReversed().take(RESULT_MAX) + cur.results).take(RESULT_MAX)
            cur.copy(
                scanned = pScanned, total = pTotal, live = pLive, speed = pSpeed,
                results = merged
            )
        }
    }

    private suspend fun finishScan() {
        val sid = sessionId
        if (sid > 0) {
            try {
                val count = db.scanResultDao().countForSession(sid)
                db.scanSessionDao().markFinished(sid, System.currentTimeMillis(), count)
            } catch (e: Exception) {
                Log.e(TAG, "session finish failed: ${e.message}")
            }
        }
        sessionId = -1L
        uiPrefs.edit().remove("session_$key").apply()

        val stopped = finish == Finish.STOPPED
        val hits = _state.value.live
        _state.update { it.copy(running = false, paused = false) }
        _events.tryEmit(ScanEvent.Finished(stopped, hits, savedPath))
    }

    // =====================================================================
    // Public actions
    // =====================================================================

    fun updateForm(transform: (ScanForm) -> ScanForm) {
        val before = _state.value.form
        _state.update { it.copy(form = transform(it.form)) }
        val after = _state.value.form
        // 302 skip + Location filter save (Host / CIDR ki alag-alag)
        if (after.skipEnabled != before.skipEnabled || after.skipText != before.skipText) {
            uiPrefs.edit()
                .putBoolean("skip_enabled_$key", after.skipEnabled)
                .putString("skip_text_$key", after.skipText)
                .apply()
        }
    }

    /** Naye targets neeche jodo (random CIDR generator / paste ke liye). */
    fun appendTargets(text: String) {
        if (text.isBlank()) return
        updateForm {
            it.copy(targets = if (it.targets.isBlank()) text else it.targets.trimEnd() + "\n" + text)
        }
    }

    fun start() {
        val st = _state.value
        if (st.running) return
        val form = st.form

        val ports = ScanParser.ports(form.ports)
        val timeout = ScanParser.timeout(form.timeout)
        val threads = ScanParser.threads(form.threads)
        val skipEnabled = form.skipEnabled
        val skipText = form.skipText.trim()
        val fileInfo = fileInfoOrNull(form)

        if (kind == ScanKind.HOST) {
            val hosts = ScanParser.hosts(form.targets)
            if (fileInfo == null && hosts.isEmpty()) {
                message("Select a file OR enter targets in text box")
                return
            }
            val prefix = form.prefix.trim().ifEmpty { null }
            val query = fileInfo?.name ?: hosts.joinToString(", ").ifEmpty { "Host scan" }
            begin(query) { svc ->
                if (fileInfo != null) {
                    svc.startFileScan(ctx, fileInfo, prefix, ports, timeout, skipEnabled, skipText, threads)
                } else {
                    val targets = hosts.flatMap { h ->
                        val finalHost = if (prefix != null) "$prefix.$h" else h
                        ports.map { p -> ScanTarget(finalHost, p) }
                    }
                    svc.startHostScan(ctx, targets, timeout, skipEnabled, skipText, threads)
                }
            }
        } else {
            val cidrs = ScanParser.cidrs(form.targets)
            if (fileInfo == null && cidrs.isEmpty()) {
                message("Select a file OR enter CIDR in text box")
                return
            }
            if (fileInfo == null) {
                val bad = cidrs.firstOrNull { !ScanParser.isValidCidr(it) }
                if (bad != null) {
                    message("Invalid CIDR: $bad")
                    return
                }
            }
            val randomMode = form.randomMode
            val query = fileInfo?.name ?: cidrs.joinToString(", ").ifEmpty { "CIDR scan" }
            begin(query) { svc ->
                when {
                    fileInfo != null ->
                        svc.startCidrFileScan(ctx, fileInfo, ports, timeout, skipEnabled, skipText, threads)
                    cidrs.size == 1 ->
                        svc.startCidrScan(ctx, cidrs.first(), ports, timeout, randomMode, skipEnabled, skipText, threads)
                    else ->
                        svc.startMultiCidrScan(ctx, cidrs, ports, timeout, randomMode, skipEnabled, skipText, threads)
                }
            }
        }
    }

    fun stop() {
        if (!_state.value.running) return
        finish = Finish.STOPPED
        service?.let { if (kind == ScanKind.HOST) it.stopHostScan() else it.stopCidrScan() }
        startTicker() // ticker band tha to bhi finish handle ho jaye
    }

    fun togglePause() {
        val s = service ?: return
        val st = _state.value
        if (!st.running) return
        if (kind == ScanKind.HOST) {
            if (st.paused) s.resumeHostScan() else s.pauseHostScan()
        } else {
            if (st.paused) s.resumeCidrScan() else s.pauseCidrScan()
        }
        _state.update { it.copy(paused = !st.paused) }
    }

    fun clearResults() {
        pendingResults.clear()
        _state.update { it.copy(results = emptyList()) }
    }

    // ---------------- file selection ----------------

    /** SAF picker (OpenDocument) se mili Uri. */
    fun onFilePicked(uri: Uri) {
        try {
            ctx.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        } catch (_: Exception) {
        }
        val name = try {
            ctx.contentResolver
                .query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { c -> if (c.moveToFirst()) c.getString(0) else null }
        } catch (_: Exception) {
            null
        } ?: uri.lastPathSegment ?: "file.txt"
        saveFile(uri.toString(), name)
    }

    /** BugTraceX folder ki .txt list me se choose ki gayi file. */
    fun onFileInfoSelected(info: FileUtils.FileInfo) {
        val uri = info.uri ?: return
        saveFile(uri.toString(), info.name)
    }

    fun clearFile() {
        filePrefs.edit()
            .remove("selected_txt_uri_$key")
            .remove("selected_file_name_$key")
            .apply()
        updateForm { it.copy(fileUri = null, fileName = null) }
    }

    /** App folder ki .txt files (picker sheet me dikhane ke liye). Background thread se call karo. */
    fun appFolderFiles(): List<FileUtils.FileInfo> =
        try {
            FileUtils.listTxtFiles()
        } catch (_: Exception) {
            emptyList()
        }

    // =====================================================================
    // Internals
    // =====================================================================

    private fun begin(query: String, launchScan: (ScanService) -> Unit) {
        pendingResults.clear()
        pScanned = 0; pTotal = 0; pLive = 0; pSpeed = 0.0
        finish = Finish.NONE
        savedPath = null
        val startedAt = System.currentTimeMillis()

        _state.update {
            it.copy(
                running = true, paused = false,
                scanned = 0, total = 0, live = 0, speed = 0.0,
                startedAt = startedAt, results = emptyList()
            )
        }

        viewModelScope.launch {
            // History session row (purane Activities jaisa)
            sessionId = try {
                db.scanSessionDao().insert(
                    ScanSessionEntity(scanType = kind.name, query = query, startedAt = startedAt)
                )
            } catch (e: Exception) {
                Log.e(TAG, "session insert failed: ${e.message}")
                -1L
            }
            if (sessionId > 0) uiPrefs.edit().putLong("session_$key", sessionId).apply()

            withService { svc ->
                try {
                    ContextCompat.startForegroundService(ctx, Intent(ctx, ScanService::class.java))
                } catch (e: Exception) {
                    Log.e(TAG, "startForegroundService failed: ${e.message}")
                }
                launchScan(svc)
                pTotal = svcTotal(svc) // service total turant set kar deta hai
            }
            startTicker()
        }
    }

    private fun fileInfoOrNull(form: ScanForm): FileUtils.FileInfo? {
        val u = form.fileUri ?: return null
        val n = form.fileName ?: return null
        return try {
            FileUtils.FileInfo(n, Uri.parse(u), 0)
        } catch (_: Exception) {
            null
        }
    }

    private fun saveFile(uri: String, name: String) {
        filePrefs.edit()
            .putString("selected_txt_uri_$key", uri)
            .putString("selected_file_name_$key", name)
            .apply()
        updateForm { it.copy(fileUri = uri, fileName = name) }
    }

    private fun loadSavedForm(): ScanForm {
        val u = filePrefs.getString("selected_txt_uri_$key", null)
        val n = filePrefs.getString("selected_file_name_$key", null)
        val hasFile = u != null && n != null
        return ScanForm(
            fileUri = if (hasFile) u else null,
            fileName = if (hasFile) n else null,
            skipEnabled = uiPrefs.getBoolean("skip_enabled_$key", true),
            skipText = uiPrefs.getString("skip_text_$key", "jio.com/BalanceExhaust") ?: ""
        )
    }

    private fun message(text: String) {
        _events.tryEmit(ScanEvent.Message(text))
    }

    private fun ScanRecord.toResult() = ScannerResult(host, ip, statusCode, cdn, server, port)

    override fun onCleared() {
        service?.let { detachCallbacks(it) }
        if (bound) {
            try {
                ctx.unbindService(conn)
            } catch (_: Exception) {
            }
            bound = false
        }
        service = null
        super.onCleared()
    }

    class Factory(
        private val app: Application,
        private val kind: ScanKind
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T = ScanViewModel(app, kind) as T
    }

    companion object {
        private const val TAG = "ScanViewModel"
        const val RESULT_MAX = 100
        private const val FLUSH_MS = 250L

        fun factory(app: Application, kind: ScanKind): ViewModelProvider.Factory = Factory(app, kind)
    }
}
