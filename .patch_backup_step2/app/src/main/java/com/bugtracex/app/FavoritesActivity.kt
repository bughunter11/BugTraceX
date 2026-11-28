package com.bugtracex.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.view.View
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.bugtracex.app.adapter.HistoryResultAdapter
import com.bugtracex.app.databinding.ActivityFavoritesBinding
import kotlinx.coroutines.launch

/**
 * Shows every [com.bugtracex.app.data.entity.ScanResultEntity] with
 * isFavorite = true, across all sessions. Tapping the star again un-favorites
 * a row — Room's Flow re-emits automatically so it just disappears from
 * this list, no manual refresh needed.
 */
class FavoritesActivity : AppCompatActivity() {

    private lateinit var binding: ActivityFavoritesBinding
    private lateinit var adapter: HistoryResultAdapter
    private val db by lazy { (application as App).database }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityFavoritesBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupRecyclerView()
        binding.btnBack.setOnClickListener { finish() }
        binding.btnExport.setOnClickListener { exportFavorites() }

        observeFavorites()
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
            layoutManager = LinearLayoutManager(this@FavoritesActivity)
            adapter = this@FavoritesActivity.adapter
        }
    }

    private fun observeFavorites() {
        lifecycleScope.launch {
            db.scanResultDao().getFavorites().collect { results ->
                adapter.submitList(results)
                binding.txtEmpty.visibility = if (results.isEmpty()) View.VISIBLE else View.GONE
                binding.recyclerView.visibility = if (results.isEmpty()) View.GONE else View.VISIBLE
            }
        }
    }

    private fun exportFavorites() {
        val items = adapter.currentList
        if (items.isEmpty()) {
            Toast.makeText(this, "No favorites to export", Toast.LENGTH_SHORT).show()
            return
        }
        val options = arrayOf("Export as CSV", "Export as JSON")
        androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle("Export ${items.size} favorites")
            .setItems(options) { _, which ->
                val format = if (which == 0) com.bugtracex.app.util.ExportUtils.Format.CSV
                             else com.bugtracex.app.util.ExportUtils.Format.JSON
                com.bugtracex.app.util.ExportUtils.exportToFile(this, items, format, "favorites")
            }
            .show()
    }
}


