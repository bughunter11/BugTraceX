package com.bugtracex.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.view.View
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import com.bugtracex.app.adapter.ErrorLogAdapter
import com.bugtracex.app.databinding.ActivityErrorLogsBinding
import com.bugtracex.app.util.CrashLogger
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Shows every crash (fatal) and handled error (non-fatal) logged via
 * [CrashLogger], newest first. Lets the user copy a single entry, copy
 * everything, delete one entry, or clear the whole log.
 */
class ErrorLogsActivity : AppCompatActivity() {

    private lateinit var binding: ActivityErrorLogsBinding
    private lateinit var adapter: ErrorLogAdapter

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityErrorLogsBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupRecyclerView()
        setupToolbarActions()
    }

    override fun onResume() {
        super.onResume()
        // Refresh every time the screen is shown, in case a new crash/error was logged.
        refreshLogs()
    }

    private fun setupRecyclerView() {
        adapter = ErrorLogAdapter(
            onItemClick = { entry -> showLogDetail(entry) },
            onDeleteClick = { entry -> confirmDeleteLog(entry) }
        )
        binding.recyclerErrorLogs.apply {
            layoutManager = LinearLayoutManager(this@ErrorLogsActivity)
            adapter = this@ErrorLogsActivity.adapter
        }
    }

    private fun setupToolbarActions() {
        binding.btnBack.setOnClickListener { finish() }
        binding.btnCopyAll.setOnClickListener { copyAllToClipboard() }
        binding.btnClearAll.setOnClickListener { confirmClearAll() }
    }

    private fun refreshLogs() {
        val logs = CrashLogger.getAllLogs()
        adapter.submitList(logs)
        val isEmpty = logs.isEmpty()
        binding.emptyState.visibility = if (isEmpty) View.VISIBLE else View.GONE
        binding.recyclerErrorLogs.visibility = if (isEmpty) View.GONE else View.VISIBLE
    }

    private fun showLogDetail(entry: CrashLogger.LogEntry) {
        val sdf = SimpleDateFormat("dd MMM yyyy, HH:mm:ss", Locale.getDefault())
        val details = buildString {
            append("Severity: ${entry.severity}\n")
            append("Time: ${sdf.format(Date(entry.timestamp))}\n")
            append("Thread: ${entry.threadName}\n\n")
            append("${entry.message}\n")
            if (entry.stackTrace.isNotBlank()) {
                append("\n${entry.stackTrace}")
            }
        }
        AlertDialog.Builder(this)
            .setTitle(entry.tag)
            .setMessage(details)
            .setPositiveButton("Copy") { _, _ ->
                copyToClipboard(details)
                Toast.makeText(this, "Copied to clipboard", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun confirmDeleteLog(entry: CrashLogger.LogEntry) {
        AlertDialog.Builder(this)
            .setTitle("Delete this log?")
            .setMessage("This entry will be permanently removed.")
            .setPositiveButton("Delete") { _, _ ->
                CrashLogger.deleteLog(entry.timestamp)
                refreshLogs()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun confirmClearAll() {
        val logs = CrashLogger.getAllLogs()
        if (logs.isEmpty()) {
            Toast.makeText(this, "No logs to clear", Toast.LENGTH_SHORT).show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Clear all logs?")
            .setMessage("This will permanently delete every saved error and crash log.")
            .setPositiveButton("Clear All") { _, _ ->
                CrashLogger.clearAll()
                refreshLogs()
                Toast.makeText(this, "Logs cleared", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun copyAllToClipboard() {
        val text = CrashLogger.formatLogsAsText()
        copyToClipboard(text)
        Toast.makeText(this, "All logs copied", Toast.LENGTH_SHORT).show()
    }

    private fun copyToClipboard(text: String) {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("BugTraceX Error Logs", text))
    }
}


