package com.bugtracex.app.adapter

import android.graphics.Color
import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.RecyclerView
import com.bugtracex.app.databinding.ItemErrorLogBinding
import com.bugtracex.app.util.CrashLogger
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class ErrorLogAdapter(
    private val onItemClick: (CrashLogger.LogEntry) -> Unit,
    private val onDeleteClick: (CrashLogger.LogEntry) -> Unit
) : RecyclerView.Adapter<ErrorLogAdapter.ViewHolder>() {

    private var logs: List<CrashLogger.LogEntry> = emptyList()
    private val sdf = SimpleDateFormat("dd MMM yyyy, HH:mm:ss", Locale.getDefault())

    fun submitList(newLogs: List<CrashLogger.LogEntry>) {
        logs = newLogs
        notifyDataSetChanged()
    }

    inner class ViewHolder(val binding: ItemErrorLogBinding) : RecyclerView.ViewHolder(binding.root)

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
        val binding = ItemErrorLogBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return ViewHolder(binding)
    }

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        val entry = logs[position]
        with(holder.binding) {
            txtSeverityBadge.text = entry.severity.name
            txtSeverityBadge.background.setTint(colorForSeverity(entry.severity))
            txtTag.text = entry.tag
            txtMessage.text = entry.message
            txtTimestamp.text = sdf.format(Date(entry.timestamp))

            root.setOnClickListener { onItemClick(entry) }
            btnDeleteLog.setOnClickListener { onDeleteClick(entry) }
        }
    }

    override fun getItemCount(): Int = logs.size

    private fun colorForSeverity(severity: CrashLogger.Severity): Int {
        return when (severity) {
            CrashLogger.Severity.FATAL -> Color.parseColor("#F44336")
            CrashLogger.Severity.ERROR -> Color.parseColor("#FF9800")
            CrashLogger.Severity.WARNING -> Color.parseColor("#2196F3")
        }
    }
}


