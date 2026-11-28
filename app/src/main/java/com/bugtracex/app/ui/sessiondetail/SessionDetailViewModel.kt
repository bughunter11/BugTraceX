package com.bugtracex.app.ui.sessiondetail

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.viewModelScope
import com.bugtracex.app.App
import com.bugtracex.app.SessionDetailActivity
import com.bugtracex.app.data.entity.ScanResultEntity
import com.bugtracex.app.data.entity.ScanSessionEntity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class SessionDetailUiState(
    val loaded: Boolean = false,
    val session: ScanSessionEntity? = null,
    val totalCount: Int = 0,
    val results: List<ScanResultEntity> = emptyList(),   // filter ke baad
    val filter: String = "",
)

/**
 * sessionId Intent extra (EXTRA_SESSION_ID) se aati hai - ComponentActivity ke default
 * SavedStateViewModelFactory intent extras ko SavedStateHandle me daal deta hai.
 */
class SessionDetailViewModel(app: Application, handle: SavedStateHandle) : AndroidViewModel(app) {

    private val db = (app as App).database
    private val sessionId: Long = handle.get<Long>(SessionDetailActivity.EXTRA_SESSION_ID) ?: -1L

    private val filter = MutableStateFlow("")
    private val session = MutableStateFlow<ScanSessionEntity?>(null)

    init {
        viewModelScope.launch { session.value = db.scanSessionDao().getSessionById(sessionId) }
    }

    val state: StateFlow<SessionDetailUiState> = combine(
        session, db.scanResultDao().getResultsForSession(sessionId), filter
    ) { s, all, f ->
        val q = f.trim().lowercase()
        SessionDetailUiState(
            loaded = true,
            session = s,
            totalCount = all.size,
            results = if (q.isEmpty()) all else all.filter {
                it.target.lowercase().contains(q) || it.ip.lowercase().contains(q) ||
                    it.cdn.lowercase().contains(q) || it.server.lowercase().contains(q)
            },
            filter = f,
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), SessionDetailUiState())

    fun setFilter(value: String) { filter.value = value }

    fun toggleFavorite(result: ScanResultEntity) {
        viewModelScope.launch { db.scanResultDao().setFavorite(result.id, !result.isFavorite) }
    }

    /** "Copy to clipboard" ka text - purane format jaisa. */
    fun clipboardText(items: List<ScanResultEntity>): String = items.joinToString("\n") { r ->
        if (r.statusCode > 0) "${r.target}:${r.port} \u2014 ${r.statusCode} \u2014 ${r.cdn}/${r.server}"
        else r.target
    }
}
