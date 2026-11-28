package com.bugtracex.app.ui.hostchecker

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.bugtracex.app.App
import com.bugtracex.app.data.entity.ScanResultEntity
import com.bugtracex.app.data.entity.ScanSessionEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class HostCheckerViewModel(app: Application) : AndroidViewModel(app) {

    private val db by lazy { (getApplication<Application>() as App).database }
    private val engine = HostCheckEngine()

    private val _state = MutableStateFlow(HostCheckUiState())
    val state: StateFlow<HostCheckUiState> = _state.asStateFlow()

    private var job: kotlinx.coroutines.Job? = null

    fun setUrl(v: String) = _state.update { it.copy(url = v) }
    fun setMethod(v: CheckMethod) = _state.update { it.copy(method = v) }
    fun setMode(v: CheckMode) = _state.update { it.copy(mode = v) }
    fun setForceHttp(v: Boolean) = _state.update { it.copy(forceHttp = v) }
    fun setHideHost(v: Boolean) = _state.update { it.copy(hideHost = v) }
    fun setMultiIpResolve(v: Boolean) = _state.update { it.copy(multiIpResolve = v) }

    fun start() {
        val st = _state.value
        if (st.running || st.url.isBlank()) return
        if (!com.bugtracex.app.license.LicenseManager.isAllowed(getApplication<Application>())) return

        _state.update { it.copy(running = true, lines = emptyList()) }
        engine.onLine = { line -> _state.update { it.copy(lines = it.lines + line) } }

        val startedAt = System.currentTimeMillis()
        val domain = st.url.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]

        job = viewModelScope.launch(Dispatchers.IO) {
            val sessionId = try {
                db.scanSessionDao().insert(
                    ScanSessionEntity(scanType = "HOSTCHECK", query = "${st.mode.label} \u00bb ${st.url}", startedAt = startedAt)
                )
            } catch (_: Exception) { -1L }

            try {
                engine.run(st.url, st.method, st.mode, st.forceHttp, st.hideHost, st.multiIpResolve)
            } finally {
                if (sessionId > 0) {
                    try {
                        db.scanResultDao().insert(
                            ScanResultEntity(
                                sessionId = sessionId, target = domain, ip = "", statusCode = 0,
                                cdn = "", server = st.mode.label, port = 0, timestamp = System.currentTimeMillis(),
                            )
                        )
                        db.scanSessionDao().markFinished(sessionId, System.currentTimeMillis(), 1)
                    } catch (_: Exception) {}
                }
                withContext(Dispatchers.Main) {
                    _state.update { it.copy(running = false) }
                }
            }
        }
    }

    fun stop() {
        engine.cancel()
        job?.cancel()
        _state.update { it.copy(running = false) }
    }

    override fun onCleared() {
        engine.cancel()
        super.onCleared()
    }
}
