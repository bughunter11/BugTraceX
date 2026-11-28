package com.bugtracex.app.adapter

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import com.bugtracex.app.R
import com.bugtracex.app.model.ScannerResult
import com.bugtracex.app.util.ResultColors
import java.util.ArrayDeque

/**
 * Optimized ScanResultAdapter for high-throughput scanning
 *
 * Key Fixes:
 * 1. Capped display at 30 latest results (memory safe)
 * 2. Batched updates using pending queue + flushPending()
 * 3. New results added at TOP (latest first)
 * 4. Oldest result removed from BOTTOM when full
 * 5. Minimal main thread work
 * 6. Thread-safe pending queue
 */

class ScanResultAdapter : RecyclerView.Adapter<ScanResultAdapter.ViewHolder>() {

    companion object {
        private const val MAX_DISPLAY_RESULTS = 30
    }

    // Raw, live-streaming source of truth — never touched by filtering.
    private val results: ArrayDeque<ScannerResult> = ArrayDeque(MAX_DISPLAY_RESULTS + 5)

    private val pendingResults: ArrayDeque<ScannerResult> = ArrayDeque()
    private val pendingLock = Any()

    var onItemClickListener: ((ScannerResult) -> Unit)? = null

    // ================================================
    // Filtering
    // ================================================

    /** When non-null, only results matching this predicate are shown/counted. */
    private var filterPredicate: ((ScannerResult) -> Boolean)? = null

    // Lazily rebuilt view over `results` whenever the filter or the data changes.
    private var filteredView: List<ScannerResult> = emptyList()
    private var filteredDirty = true

    /** Set (or clear with null) the active filter and refresh the visible list. */
    fun setFilter(predicate: ((ScannerResult) -> Boolean)?) {
        filterPredicate = predicate
        filteredDirty = true
        notifyDataSetChanged()
    }

    private fun currentView(): List<ScannerResult> {
        val predicate = filterPredicate
        if (predicate == null) return results.toList()
        if (filteredDirty) {
            filteredView = results.filter(predicate)
            filteredDirty = false
        }
        return filteredView
    }

    // ================================================
    // Public API for Service / Background Threads
    // ================================================

    fun enqueue(result: ScannerResult) {
        synchronized(pendingLock) {
            pendingResults.addLast(result)
        }
    }

    fun flushPending(recyclerView: RecyclerView? = null) {
        val snapshot: List<ScannerResult>

        synchronized(pendingLock) {
            if (pendingResults.isEmpty()) return
            snapshot = ArrayList(pendingResults)
            pendingResults.clear()
        }

        if (snapshot.isEmpty()) return

        var needsNotify = false

        for (item in snapshot) {
            if (results.size >= MAX_DISPLAY_RESULTS) {
                results.removeLast()
            }
            results.addFirst(item)
            needsNotify = true
        }

        if (needsNotify) {
            filteredDirty = true
            notifyDataSetChanged()
            recyclerView?.scrollToPosition(0)
        }
    }

    // ✅ FIX 3: addResult — flushPending hata diya, sirf enqueue karo (thread-safe)
    fun addResult(result: ScannerResult, recyclerView: RecyclerView? = null) {
        enqueue(result)
        // flushPending caller ki zimmedari — main thread pe call karo
    }

    fun clearAll() {
        results.clear()
        synchronized(pendingLock) {
            pendingResults.clear()
        }
        filteredDirty = true
        notifyDataSetChanged()
    }

    // ================================================
    // RecyclerView.Adapter Implementation
    // ================================================

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_scan_result, parent, false)
        return ViewHolder(view)
    }

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        val item = currentView()[position]
        holder.bind(item)
    }

    override fun getItemCount(): Int = currentView().size

    // ================================================
    // ViewHolder
    // ================================================

    inner class ViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        private val txtTarget: TextView = itemView.findViewById(R.id.txtTarget)
        private val txtSub: TextView = itemView.findViewById(R.id.txtSub)
        private val txtStatus: TextView = itemView.findViewById(R.id.txtStatus)
        private val txtDetail: TextView = itemView.findViewById(R.id.txtDetail)
        private val colorBar: View = itemView.findViewById(R.id.colorBar)

        fun bind(result: ScannerResult) {
            txtTarget.text = "${result.target}:${result.port}"
            txtSub.text = result.ip.ifEmpty { "—" }

            txtStatus.text = result.statusCode.toString()

            val cdn = result.cdn.ifEmpty { "" }
            val server = result.server.ifEmpty { "" }
            txtDetail.text = when {
                cdn.isNotEmpty() && server.isNotEmpty() -> "$cdn • $server"
                cdn.isNotEmpty() -> cdn
                server.isNotEmpty() -> server
                else -> "—"
            }

            // ✅ Granular 2xx/3xx/4xx/5xx status coloring, theme-aware (dark mode safe)
            val statusColor = ResultColors.getStatusColor(itemView.context, result.statusCode)
            colorBar.setBackgroundColor(statusColor)
            txtStatus.setTextColor(statusColor)

            itemView.setOnClickListener {
                onItemClickListener?.invoke(result)
            }
        }
    }
}




