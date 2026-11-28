package com.bugtracex.app.adapter

import android.view.LayoutInflater
import android.view.ViewGroup
import android.widget.ImageButton
import android.widget.TextView
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.bugtracex.app.R
import com.bugtracex.app.data.entity.ScanSessionEntity
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Shows one row per [ScanSessionEntity] in the History screen.
 * Tapping a row opens its results; the trash icon deletes just that session.
 */
class SessionAdapter(
    private val onItemClick: (ScanSessionEntity) -> Unit,
    private val onDeleteClick: (ScanSessionEntity) -> Unit
) : ListAdapter<ScanSessionEntity, SessionAdapter.SessionViewHolder>(DIFF_CALLBACK) {

    private val dateFormat = SimpleDateFormat("dd MMM yyyy, hh:mm a", Locale.getDefault())

    companion object {
        private val DIFF_CALLBACK = object : DiffUtil.ItemCallback<ScanSessionEntity>() {
            override fun areItemsTheSame(old: ScanSessionEntity, new: ScanSessionEntity) =
                old.id == new.id

            override fun areContentsTheSame(old: ScanSessionEntity, new: ScanSessionEntity) =
                old == new
        }
    }

    class SessionViewHolder(view: android.view.View) : RecyclerView.ViewHolder(view) {
        val txtScanType: TextView = view.findViewById(R.id.txtScanType)
        val txtQuery: TextView = view.findViewById(R.id.txtQuery)
        val txtTimestamp: TextView = view.findViewById(R.id.txtTimestamp)
        val txtResultCount: TextView = view.findViewById(R.id.txtResultCount)
        val btnDeleteSession: ImageButton = view.findViewById(R.id.btnDeleteSession)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): SessionViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_session, parent, false)
        return SessionViewHolder(view)
    }

    override fun onBindViewHolder(holder: SessionViewHolder, position: Int) {
        val session = getItem(position)

        holder.txtScanType.text = session.scanType
        holder.txtQuery.text = session.query.ifBlank { "(no target)" }
        holder.txtTimestamp.text = dateFormat.format(Date(session.startedAt))

        val count = session.resultCount
        holder.txtResultCount.text = when {
            session.finishedAt == null -> "…"
            count == 1 -> "1 result"
            else -> "$count results"
        }

        holder.itemView.setOnClickListener { onItemClick(session) }
        holder.btnDeleteSession.setOnClickListener { onDeleteClick(session) }
    }
}


