package com.bugtracex.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.View
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.bugtracex.app.adapter.HistoryResultAdapter
import com.bugtracex.app.data.entity.ScanResultEntity
import com.bugtracex.app.databinding.ActivitySessionDetailBinding
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Read-only view of everything saved for one [com.bugtracex.app.data.entity.ScanSessionEntity].
 * Opened by tapping a row in [HistoryActivity].
 */
class SessionDetailActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_SESSION_ID = "extra_session_id"
    }

    private lateinit var binding: ActivitySessionDetailBinding
    private lateinit var adapter: HistoryResultAdapter
    private val db by lazy { (application as App).database }
    private val dateFormat = SimpleDateFormat("dd MMM yyyy, hh:mm a", Locale.getDefault())

    // Full, un-filtered list as loaded from Room — the search box filters a view over this.
    private var allResults: List<ScanResultEntity> = emptyList()
    private var sessionFilterText = ""
    private var sessionBaseName: String = "session"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySessionDetailBinding.inflate(layoutInflater)
        setContentView(binding.root)

        val sessionId = intent.getLongExtra(EXTRA_SESSION_ID, -1L)
        if (sessionId <= 0) {
            finish()
            return
        }

        setupRecyclerView()
        setupSearchBox()
        binding.btnBack.setOnClickListener { finish() }
        binding.btnExport.setOnClickListener { exportVisibleResults() }

        loadSession(sessionId)
        observeResults(sessionId)
    }

    private fun setupRecyclerView() {
        adapter = HistoryResultAdapter(
            onItemClick = { result ->
                val clip = ClipData.newPlainText("target", "${result.target}:${result.port}")
                (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(clip)
                Toast.makeText(this, "Copied: ${result.target}", Toast.LENGTH_SHORT).show()
            },
            onFavoriteClick = { result ->
                lifecycleScope.launch {
                    db.scanResultDao().setFavorite(result.id, !result.isFavorite)
                }
            }
        )
        binding.recyclerView.apply {
            layoutManager = LinearLayoutManager(this@SessionDetailActivity)
            adapter = this@SessionDetailActivity.adapter
        }
    }

    private fun setupSearchBox() {
        binding.edtSessionFilter.addTextChangedListener(object : android.text.TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                sessionFilterText = s?.toString()?.trim().orEmpty()
                submitFiltered()
            }
            override fun afterTextChanged(s: android.text.Editable?) {}
        })
    }

    private fun submitFiltered() {
        val query = sessionFilterText.lowercase(Locale.getDefault())
        val filtered = if (query.isEmpty()) {
            allResults
        } else {
            allResults.filter { r ->
                r.target.lowercase(Locale.getDefault()).contains(query) ||
                    r.ip.lowercase(Locale.getDefault()).contains(query) ||
                    r.cdn.lowercase(Locale.getDefault()).contains(query) ||
                    r.server.lowercase(Locale.getDefault()).contains(query)
            }
        }
        adapter.submitList(filtered)
        val trulyEmpty = allResults.isEmpty()
        binding.txtEmpty.visibility = if (trulyEmpty) View.VISIBLE else View.GONE
        binding.recyclerView.visibility = if (trulyEmpty) View.GONE else View.VISIBLE
    }

    private fun loadSession(sessionId: Long) {
        lifecycleScope.launch {
            val session = db.scanSessionDao().getSessionById(sessionId) ?: return@launch
            binding.txtSessionQuery.text = session.query.ifBlank { "(no target)" }
            sessionBaseName = session.query.ifBlank { "session" }
            val finished = session.finishedAt
            binding.txtSessionMeta.text = if (finished != null) {
                "${session.scanType} • ${dateFormat.format(Date(session.startedAt))}"
            } else {
                "${session.scanType} • ${dateFormat.format(Date(session.startedAt))} • in progress"
            }
        }
    }

    private fun observeResults(sessionId: Long) {
        lifecycleScope.launch {
            db.scanResultDao().getResultsForSession(sessionId).collect { results ->
                allResults = results
                submitFiltered()
            }
        }
    }

    private fun exportVisibleResults() {
        val items = adapter.currentList
        if (items.isEmpty()) {
            Toast.makeText(this, "No results to export", Toast.LENGTH_SHORT).show()
            return
        }
        val options = arrayOf("Copy to clipboard", "Export as CSV", "Export as JSON")
        androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle("Export ${items.size} results")
            .setItems(options) { _, which ->
                when (which) {
                    0 -> copyResultsToClipboard(items)
                    1 -> com.bugtracex.app.util.ExportUtils.exportToFile(
                        this, items, com.bugtracex.app.util.ExportUtils.Format.CSV, sessionBaseName
                    )
                    2 -> com.bugtracex.app.util.ExportUtils.exportToFile(
                        this, items, com.bugtracex.app.util.ExportUtils.Format.JSON, sessionBaseName
                    )
                }
            }
            .show()
    }

    private fun copyResultsToClipboard(items: List<ScanResultEntity>) {
        val text = items.joinToString("\n") { r ->
            if (r.statusCode > 0) "${r.target}:${r.port} — ${r.statusCode} — ${r.cdn}/${r.server}"
            else "${r.target}"
        }
        val clip = ClipData.newPlainText("Session results", text)
        (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(clip)
        Toast.makeText(this, "Copied ${items.size} results", Toast.LENGTH_SHORT).show()
    }
}



