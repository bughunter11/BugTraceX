package com.bugtracex.app.ui.subfinder

import android.app.Application
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import android.util.Log
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.bugtracex.app.model.SourceItem
import com.bugtracex.app.service.ScanService
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue

/**
 * Subfinder ViewModel v3.
 * Scan ab ScanService me chalta hai (Host/CIDR jaisa) - screen band karo ya bahar jao,
 * scan chalta rehta hai. Wapas aao to progress + results service se restore hote hain.
 * Sources / timeout / last domains SharedPreferences me (purane keys same).
 */
class SubfinderViewModel(app: Application) : AndroidViewModel(app) {

    private enum class Finish { NONE, COMPLETE, STOPPED }

    private val ctx: Context get() = getApplication<Application>()
    private val prefs by lazy { ctx.getSharedPreferences("subfinder_sources", Context.MODE_PRIVATE) }

    private val _state = MutableStateFlow(
        SubfinderUiState(
            sources = loadSources(),
            domainsInput = prefs.getString(PREF_LAST_DOMAINS, "") ?: "",
            timeoutSeconds = prefs.getLong(PREF_TIMEOUT, DEFAULT_TIMEOUT_SECONDS).toString(),
            threads = prefs.getInt(PREF_THREADS, DEFAULT_THREADS).toString(),
        )
    )
    val state: StateFlow<SubfinderUiState> = _state.asStateFlow()

    // ---- service-thread se aane wala data (250ms me batch hoke UI me jata hai) ----
    private val pendingFresh = ConcurrentLinkedQueue<List<String>>()
    @Volatile private var pIndex = 0
    @Volatile private var pTotal = 0
    @Volatile private var pCurrent = ""
    @Volatile private var finish = Finish.NONE
    @Volatile private var finalFound = 0
    @Volatile private var finalFileOk = true
    private val seen = HashSet<String>()   // sirf main thread se (duplicate LazyColumn key = crash, isliye dedupe)

    private var ticker: Job? = null
    private var service: ScanService? = null
    private var pendingStart: (() -> Unit)? = null
    private var bound = false

    private val cbProgress: (Int, Int, String, Int) -> Unit = { done, total, domain, _ ->
        pIndex = done
        pTotal = total
        pCurrent = domain
    }
    private val cbResult: (List<String>) -> Unit = { list -> pendingFresh.add(list) }
    private val cbComplete: (Boolean, Int, Boolean) -> Unit = { stopped, found, fileOk ->
        finalFound = found
        finalFileOk = fileOk
        if (finish == Finish.NONE) finish = if (stopped) Finish.STOPPED else Finish.COMPLETE
    }

    private val conn = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val svc = (binder as? ScanService.LocalBinder)?.getService() ?: return
            service = svc
            attachCallbacks(svc)
            restoreFromService(svc)
            pendingStart?.let { action ->
                pendingStart = null
                action()
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            service = null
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
            bound = ctx.bindService(Intent(ctx, ScanService::class.java), conn, Context.BIND_AUTO_CREATE)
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
        s.onSubProgressCallback = cbProgress
        s.onSubResultCallback = cbResult
        s.onSubCompleteCallback = cbComplete
    }

    private fun detachCallbacks(s: ScanService) {
        if (s.onSubProgressCallback === cbProgress) s.onSubProgressCallback = null
        if (s.onSubResultCallback === cbResult) s.onSubResultCallback = null
        if (s.onSubCompleteCallback === cbComplete) s.onSubCompleteCallback = null
    }

    /** Scan pehle se chal raha ho (screen dobara khula) to UI state wapas banao. */
    private fun restoreFromService(s: ScanService) {
        if (!s.isSubRunning) return
        val snapshot = synchronized(s.subResultCache) { s.subResultCache.toList() }
        val cur = _state.value.results
        seen.clear()
        seen.addAll(cur)
        val extra = snapshot.filter { seen.add(it) }

        finish = Finish.NONE
        pIndex = s.subScanned
        pTotal = s.subTotal
        pCurrent = s.subCurrent
        _state.update {
            it.copy(
                running = true,
                currentDomain = pCurrent,
                scannedIndex = pIndex,
                totalDomains = pTotal,
                results = cur + extra
            )
        }
        startTicker()
    }

    // =====================================================================
    // 250ms ticker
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
                if (finish == Finish.NONE && serviceIdleTooLong(service?.isSubRunning == true)) {
                    finish = Finish.COMPLETE
                }
                if (finish != Finish.NONE) {
                    flush()
                    finishRun()
                    break
                }
            }
        }
    }

    private fun flush() {
        val merged = ArrayList<String>()
        while (true) {
            val list = pendingFresh.poll() ?: break
            for (s in list) if (seen.add(s)) merged.add(s)
        }
        val idx = pIndex
        val tot = pTotal
        val cur = pCurrent
        _state.update { st ->
            st.copy(
                scannedIndex = idx,
                totalDomains = tot,
                currentDomain = cur,
                results = if (merged.isEmpty()) st.results else st.results + merged
            )
        }
    }

    private fun finishRun() {
        val stopped = finish == Finish.STOPPED
        val found = finalFound
        val msg = when {
            stopped -> "Stopped ($found found)"
            found == 0 -> "No subdomains found"
            !finalFileOk -> "$found subdomains found (file save failed - allow All files access)"
            else -> "$found subdomains saved to Downloads/BugTraceX/"
        }
        _state.update { it.copy(running = false, currentDomain = "", message = msg) }
    }

    // =====================================================================
    // Public actions
    // =====================================================================

    fun setDomains(v: String) = _state.update { it.copy(domainsInput = v) }

    fun setTimeout(v: String) {
        val digits = v.filter(Char::isDigit)
        _state.update { it.copy(timeoutSeconds = digits) }
        digits.toLongOrNull()?.takeIf { it > 0 }?.let { seconds ->
            prefs.edit().putLong(PREF_TIMEOUT, seconds).apply()
        }
    }

    fun setThreads(v: String) {
        val digits = v.filter(Char::isDigit).take(2)
        _state.update { it.copy(threads = digits) }
        digits.toIntOrNull()?.takeIf { it > 0 }?.let { n ->
            prefs.edit().putInt(PREF_THREADS, n.coerceIn(1, MAX_THREADS)).apply()
        }
    }

    fun openSourcesDialog() = _state.update { it.copy(showSourcesDialog = true) }
    fun closeSourcesDialog() = _state.update { it.copy(showSourcesDialog = false) }

    fun toggleSource(id: String, enabled: Boolean) {
        _state.update { st ->
            st.copy(sources = st.sources.map { if (it.id == id) it.copy(enabled = enabled) else it })
        }
        saveSources()
    }

    fun deleteSource(id: String) {
        _state.update { st -> st.copy(sources = st.sources.filterNot { it.id == id }) }
        saveSources()
    }

    fun editSource(id: String, newName: String, newUrlPattern: String?) {
        _state.update { st ->
            val updated = st.sources.map {
                if (it.id == id) it.copy(name = newName, urlPattern = newUrlPattern ?: it.urlPattern) else it
            }
            st.copy(sources = updated)
        }
        saveSources()
    }

    fun addCustomSource(name: String, urlPattern: String): String? {
        if (name.isBlank()) return "Enter a source name"
        if (!urlPattern.contains("%s")) return "URL must include %s as the domain placeholder"
        if (_state.value.sources.any { it.name.equals(name, ignoreCase = true) }) {
            return "A source with this name already exists"
        }
        val item = SourceItem(
            id = UUID.randomUUID().toString(), name = name, urlPattern = urlPattern,
            isCustom = true, enabled = true,
        )
        _state.update { it.copy(sources = it.sources + item) }
        saveSources()
        return null
    }

    fun start() {
        val st = _state.value
        if (st.running) return
        val domains = parseDomains(st.domainsInput)
        if (domains.isEmpty()) {
            message("Enter at least one domain")
            return
        }
        if (st.sources.none { it.enabled }) {
            message("Enable at least one source")
            return
        }
        prefs.edit().putString(PREF_LAST_DOMAINS, st.domainsInput).apply()

        val timeout = st.timeoutSeconds.toLongOrNull()?.coerceIn(3L, 120L) ?: DEFAULT_TIMEOUT_SECONDS
        val sources = st.sources.map { it.copy() }
        val threads = st.threads.toIntOrNull()?.coerceIn(1, MAX_THREADS) ?: DEFAULT_THREADS

        pendingFresh.clear()
        seen.clear()
        pIndex = 0
        pTotal = domains.size
        pCurrent = ""
        finish = Finish.NONE
        finalFound = 0
        finalFileOk = true

        _state.update {
            it.copy(
                running = true, results = emptyList(), message = null,
                scannedIndex = 0, totalDomains = domains.size, currentDomain = ""
            )
        }

        withService { svc ->
            try {
                ContextCompat.startForegroundService(ctx, Intent(ctx, ScanService::class.java))
            } catch (e: Exception) {
                Log.e(TAG, "startForegroundService failed: ${e.message}")
            }
            svc.startSubfinder(domains, sources, timeout, threads)
        }
        startTicker()
    }

    fun stop() {
        if (!_state.value.running) return
        service?.stopSubfinder()
        // service pehle se band ho chuka ho to callback nahi aata - UI atke nahi
        if (finish == Finish.NONE) finish = Finish.STOPPED
        startTicker()
    }

    fun clearResults() {
        pendingFresh.clear()
        seen.clear()
        _state.update { it.copy(results = emptyList()) }
    }

    fun consumeMessage() = _state.update { it.copy(message = null) }

    // =====================================================================
    // Internals
    // =====================================================================

    private fun message(text: String) {
        _state.update { it.copy(message = text) }
    }

    private fun parseDomains(raw: String): List<String> =
        raw.split('\n')
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .map {
                it.lowercase()
                    .removePrefix("https://").removePrefix("http://").removePrefix("*.")
                    .substringBefore('/').substringBefore(':').trim()
            }
            .filter { it.contains('.') }
            .distinct()

    private fun loadSources(): List<SourceItem> {
        val list = mutableListOf<SourceItem>()
        BUILTIN_SUBFINDER_SOURCES.forEach { (id, name) ->
            val enabled = prefs.getBoolean(PREF_ENABLED_PREFIX + id, true)
            list.add(SourceItem(id = id, name = name, urlPattern = "", isCustom = false, enabled = enabled))
        }
        try {
            val raw = prefs.getString(PREF_CUSTOM_SOURCES, null)
            if (!raw.isNullOrBlank()) {
                val arr = JSONArray(raw)
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: continue
                    list.add(
                        SourceItem(
                            id = obj.optString("id", UUID.randomUUID().toString()),
                            name = obj.optString("name", "Custom"),
                            urlPattern = obj.optString("urlPattern", ""),
                            isCustom = true,
                            enabled = obj.optBoolean("enabled", true),
                        )
                    )
                }
            }
        } catch (_: Exception) { /* corrupt prefs ignore */ }
        return list
    }

    private fun saveSources() {
        val editor = prefs.edit()
        val sources = _state.value.sources
        sources.filter { !it.isCustom }.forEach { editor.putBoolean(PREF_ENABLED_PREFIX + it.id, it.enabled) }
        val customArr = JSONArray()
        sources.filter { it.isCustom }.forEach {
            customArr.put(JSONObject().apply {
                put("id", it.id); put("name", it.name); put("urlPattern", it.urlPattern); put("enabled", it.enabled)
            })
        }
        editor.putString(PREF_CUSTOM_SOURCES, customArr.toString())
        editor.apply()
    }

    override fun onCleared() {
        try { prefs.edit().putString(PREF_LAST_DOMAINS, _state.value.domainsInput).apply() } catch (_: Exception) {}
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

    companion object {
        private const val TAG = "SubfinderViewModel"
        private const val FLUSH_MS = 250L
        private const val DEFAULT_TIMEOUT_SECONDS = 20L
        private const val PREF_ENABLED_PREFIX = "enabled_"
        private const val PREF_CUSTOM_SOURCES = "custom_sources"
        private const val PREF_TIMEOUT = "timeout_seconds"
        private const val PREF_THREADS = "threads"
        private const val DEFAULT_THREADS = 3
        private const val MAX_THREADS = 8
        private const val PREF_LAST_DOMAINS = "last_domains"
    }
}
