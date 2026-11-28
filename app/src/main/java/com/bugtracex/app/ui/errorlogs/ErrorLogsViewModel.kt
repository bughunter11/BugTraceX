package com.bugtracex.app.ui.errorlogs

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.bugtracex.app.util.CrashLogger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** CrashLogger (JSON file) ke upar thin wrapper - file IO hamesha Dispatchers.IO pe. */
class ErrorLogsViewModel : ViewModel() {

    private val _logs = MutableStateFlow<List<CrashLogger.LogEntry>>(emptyList())
    val logs: StateFlow<List<CrashLogger.LogEntry>> = _logs.asStateFlow()

    fun refresh() {
        viewModelScope.launch {
            _logs.value = withContext(Dispatchers.IO) { CrashLogger.getAllLogs() }
        }
    }

    fun delete(timestamp: Long) {
        viewModelScope.launch {
            _logs.value = withContext(Dispatchers.IO) {
                CrashLogger.deleteLog(timestamp)
                CrashLogger.getAllLogs()
            }
        }
    }

    fun clearAll() {
        viewModelScope.launch {
            _logs.value = withContext(Dispatchers.IO) {
                CrashLogger.clearAll()
                CrashLogger.getAllLogs()
            }
        }
    }

    suspend fun allAsText(): String = withContext(Dispatchers.IO) { CrashLogger.formatLogsAsText() }
}
