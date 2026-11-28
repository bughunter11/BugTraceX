package com.bugtracex.app.ui.history

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import androidx.room.withTransaction
import com.bugtracex.app.App
import com.bugtracex.app.data.entity.ScanSessionEntity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** label to scanType (jo har tool ScanSessionEntity.scanType me likhta hai). "" = All. */
val HISTORY_TYPE_FILTERS = listOf(
    "All" to "",
    "Host" to "HOST",
    "CIDR" to "CIDR",
    "Subfinder" to "SUBFINDER",
    "Host Check" to "HOSTCHECK",
)

data class HistoryUiState(
    val loaded: Boolean = false,
    val totalCount: Int = 0,
    val sessions: List<ScanSessionEntity> = emptyList(),
    val typeFilter: String = "",
    val query: String = "",
)

class HistoryViewModel(app: Application) : AndroidViewModel(app) {

    private val db = (app as App).database
    private val typeFilter = MutableStateFlow("")
    private val query = MutableStateFlow("")

    val state: StateFlow<HistoryUiState> = combine(
        db.scanSessionDao().getAllSessions(), typeFilter, query
    ) { all, type, q ->
        val needle = q.trim().lowercase()
        HistoryUiState(
            loaded = true,
            totalCount = all.size,
            sessions = all.filter {
                (type.isEmpty() || it.scanType == type) &&
                    (needle.isEmpty() || it.query.lowercase().contains(needle))
            },
            typeFilter = type,
            query = q,
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), HistoryUiState())

    fun setTypeFilter(value: String) { typeFilter.value = value }
    fun setQuery(value: String) { query.value = value }

    fun deleteSession(id: Long) {
        viewModelScope.launch {
            db.withTransaction {
                db.scanSessionDao().deleteById(id)
                db.scanResultDao().deleteResultsForSession(id)
            }
        }
    }

    /** scan_results me cascading FK nahi hai, isliye dono tables saath me clear. */
    fun clearAll() {
        viewModelScope.launch {
            db.withTransaction {
                db.scanSessionDao().clearAll()
                db.scanResultDao().clearAll()
            }
        }
    }
}
