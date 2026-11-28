package com.bugtracex.app.ui.home

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.bugtracex.app.util.ScanStateManager
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

enum class EngineKind { HOST, CIDR, SUBFINDER }

/** Ek chal rahe engine ka snapshot (ScanStateManager se). */
data class EngineState(
    val kind: EngineKind = EngineKind.HOST,
    val running: Boolean = false,
    val paused: Boolean = false,
    val scanned: Int = 0,
    val total: Int = 0,
    val hits: Int = 0,
    val detail: String = ""
) {
    val isHost: Boolean get() = kind == EngineKind.HOST

    val progress: Float
        get() = if (total > 0) (scanned.toFloat() / total).coerceIn(0f, 1f) else 0f

    val title: String
        get() = when (kind) {
            EngineKind.HOST -> "Host Scanner"
            EngineKind.CIDR -> "CIDR Scanner"
            EngineKind.SUBFINDER ->
                if (detail.isNotBlank()) "Subfinder \u00B7 $detail" else "Subfinder"
        }
}

class HomeViewModel(app: Application) : AndroidViewModel(app) {

    private val refreshTick = MutableSharedFlow<Unit>(extraBufferCapacity = 1)

    /** Pause/Resume ya screen wapas aane ke turant baad UI ko jaldi update karne ke liye. */
    fun refresh() {
        refreshTick.tryEmit(Unit)
    }

    /** Jo engines abhi chal rahe hain (Host, CIDR, Subfinder - fixed order). */
    private fun read(): List<EngineState> {
        val ctx = getApplication<Application>()
        val list = ArrayList<EngineState>(3)
        if (ScanStateManager.isHostRunning(ctx)) {
            list.add(
                EngineState(
                    kind = EngineKind.HOST,
                    running = true,
                    paused = ScanStateManager.isHostPaused(ctx),
                    scanned = ScanStateManager.getHostScanned(ctx),
                    total = ScanStateManager.getHostTotal(ctx),
                    hits = ScanStateManager.getHostHits(ctx)
                )
            )
        }
        if (ScanStateManager.isCidrRunning(ctx)) {
            list.add(
                EngineState(
                    kind = EngineKind.CIDR,
                    running = true,
                    paused = ScanStateManager.isCidrPaused(ctx),
                    scanned = ScanStateManager.getCidrScanned(ctx),
                    total = ScanStateManager.getCidrTotal(ctx),
                    hits = ScanStateManager.getCidrHits(ctx)
                )
            )
        }
        if (ScanStateManager.isSubRunning(ctx)) {
            list.add(
                EngineState(
                    kind = EngineKind.SUBFINDER,
                    running = true,
                    scanned = ScanStateManager.getSubDone(ctx),
                    total = ScanStateManager.getSubTotal(ctx),
                    hits = ScanStateManager.getSubFound(ctx),
                    detail = ScanStateManager.getSubCurrent(ctx)
                )
            )
        }
        return list
    }

    // Sirf tab poll hota hai jab screen visible ho (WhileSubscribed + collectAsStateWithLifecycle)
    val engines: StateFlow<List<EngineState>> = channelFlow {
        launch { refreshTick.collect { send(read()) } }
        while (true) {
            val s = read()
            send(s)
            delay(if (s.isNotEmpty()) 800L else 2000L)
        }
    }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())
}
