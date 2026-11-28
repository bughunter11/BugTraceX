package com.bugtracex.app

import android.content.Intent
import android.os.Bundle
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.bugtracex.app.adapter.SessionAdapter
import com.bugtracex.app.data.entity.ScanSessionEntity
import com.bugtracex.app.databinding.ActivityHistoryBinding
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

/**
 * Lists every saved [ScanSessionEntity] (from Host/CIDR/Subfinder/HostCheck
 * runs), newest first. Supports filtering by scan type, free-text search
 * over the session's query/target, per-session delete, and clear-all.
 */
class HistoryActivity : AppCompatActivity() {

    private lateinit var binding: ActivityHistoryBinding
    private lateinit var adapter: SessionAdapter
    private val db by lazy { (application as App).database }

    // "" = all types. Matches the scanType values written by each activity.
    private val typeOptions = listOf("All" to "", "Host" to "HOST", "CIDR" to "CIDR",
        "Subfinder" to "SUBFINDER", "Host Check" to "HOSTCHECK")

    private var allSessions: List<ScanSessionEntity> = emptyList()
    private var currentTypeFilter: String = ""
    private var currentSearchQuery: String = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityHistoryBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupRecyclerView()
        setupTypeFilterSpinner()
        setupSearch()
        setupToolbarActions()
        observeSessions()
    }

    private fun setupRecyclerView() {
        adapter = SessionAdapter(
            onItemClick = { session ->
                startActivity(
                    Intent(this, SessionDetailActivity::class.java)
                        .putExtra(SessionDetailActivity.EXTRA_SESSION_ID, session.id)
                )
            },
            onDeleteClick = { session -> confirmDeleteSession(session) }
        )
        binding.recyclerSessions.apply {
            layoutManager = LinearLayoutManager(this@HistoryActivity)
            adapter = this@HistoryActivity.adapter
        }
    }

    private fun setupTypeFilterSpinner() {
        val labels = typeOptions.map { it.first }
        val spinnerAdapter = ArrayAdapter(this, android.R.layout.simple_spinner_item, labels)
        spinnerAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        binding.spinnerTypeFilter.adapter = spinnerAdapter
        binding.spinnerTypeFilter.onItemSelectedListener =
            object : android.widget.AdapterView.OnItemSelectedListener {
                override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: View?, pos: Int, id: Long) {
                    currentTypeFilter = typeOptions[pos].second
                    applyFilters()
                }
                override fun onNothingSelected(parent: android.widget.AdapterView<*>?) {}
            }
    }

    private fun setupSearch() {
        binding.inputSearch.addTextChangedListener(object : android.text.TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: android.text.Editable?) {
                currentSearchQuery = s?.toString()?.trim()?.lowercase() ?: ""
                applyFilters()
            }
        })
    }

    private fun setupToolbarActions() {
        binding.btnBack.setOnClickListener { finish() }
        binding.btnClearAll.setOnClickListener { confirmClearAll() }
        binding.btnFavorites.setOnClickListener {
            startActivity(Intent(this, FavoritesActivity::class.java))
        }
    }

    private fun observeSessions() {
        lifecycleScope.launch {
            val flow: Flow<List<ScanSessionEntity>> = db.scanSessionDao().getAllSessions()
            flow.collectLatest { sessions ->
                allSessions = sessions
                applyFilters()
            }
        }
    }

    private fun applyFilters() {
        var filtered = allSessions
        if (currentTypeFilter.isNotEmpty()) {
            filtered = filtered.filter { it.scanType == currentTypeFilter }
        }
        if (currentSearchQuery.isNotEmpty()) {
            filtered = filtered.filter { it.query.lowercase().contains(currentSearchQuery) }
        }
        adapter.submitList(filtered)
        binding.txtEmpty.visibility = if (filtered.isEmpty()) View.VISIBLE else View.GONE
        binding.recyclerSessions.visibility = if (filtered.isEmpty()) View.GONE else View.VISIBLE
    }

    private fun confirmDeleteSession(session: ScanSessionEntity) {
        AlertDialog.Builder(this)
            .setTitle("Delete this session?")
            .setMessage("\"${session.query}\" and all its saved results will be removed.")
            .setPositiveButton("Delete") { _, _ ->
                lifecycleScope.launch {
                    db.scanSessionDao().deleteById(session.id)
                    db.scanResultDao().deleteResultsForSession(session.id)
                    Toast.makeText(this@HistoryActivity, "Session deleted", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun confirmClearAll() {
        if (allSessions.isEmpty()) {
            Toast.makeText(this, "History is already empty", Toast.LENGTH_SHORT).show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Clear all history?")
            .setMessage("This will permanently delete every saved scan session and result.")
            .setPositiveButton("Clear All") { _, _ ->
                lifecycleScope.launch {
                    db.scanSessionDao().clearAll()
                    db.scanResultDao().clearAll()
                    Toast.makeText(this@HistoryActivity, "History cleared", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }
}



