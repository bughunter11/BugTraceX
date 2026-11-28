package com.bugtracex.app.adapter

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageButton
import android.widget.TextView
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.bugtracex.app.R
import com.bugtracex.app.data.entity.ScanResultEntity
import com.bugtracex.app.util.ResultColors

/**
 * Shows the full, un-capped list of saved [ScanResultEntity] rows for one
 * session in the History detail screen. Reuses item_scan_result.xml so it
 * looks identical to the live scan lists, but — unlike [ScanResultAdapter],
 * which caps at 30 for live-scan memory safety — this shows everything
 * that was saved, since history should never silently drop older rows.
 */
class HistoryResultAdapter(
    private val onItemClick: (ScanResultEntity) -> Unit,
    private val onFavoriteClick: ((ScanResultEntity) -> Unit)? = null
) : ListAdapter<ScanResultEntity, HistoryResultAdapter.ViewHolder>(DIFF_CALLBACK) {

    companion object {
        private val DIFF_CALLBACK = object : DiffUtil.ItemCallback<ScanResultEntity>() {
            override fun areItemsTheSame(old: ScanResultEntity, new: ScanResultEntity) =
                old.id == new.id

            override fun areContentsTheSame(old: ScanResultEntity, new: ScanResultEntity) =
                old == new
        }
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_scan_result, parent, false)
        return ViewHolder(view)
    }

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        holder.bind(getItem(position), onItemClick, onFavoriteClick)
    }

    class ViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        private val txtTarget: TextView = itemView.findViewById(R.id.txtTarget)
        private val txtSub: TextView = itemView.findViewById(R.id.txtSub)
        private val txtStatus: TextView = itemView.findViewById(R.id.txtStatus)
        private val txtDetail: TextView = itemView.findViewById(R.id.txtDetail)
        private val colorBar: View = itemView.findViewById(R.id.colorBar)
        private val btnFavorite: ImageButton = itemView.findViewById(R.id.btnFavorite)

        fun bind(
            entity: ScanResultEntity,
            onItemClick: (ScanResultEntity) -> Unit,
            onFavoriteClick: ((ScanResultEntity) -> Unit)?
        ) {
            txtTarget.text = if (entity.port > 0) "${entity.target}:${entity.port}" else entity.target
            txtSub.text = entity.ip.ifEmpty { "—" }

            // Subfinder rows have statusCode=0 (no HTTP check) — show a dash instead of "0"
            txtStatus.text = if (entity.statusCode > 0) entity.statusCode.toString() else "—"

            val cdn = entity.cdn
            val server = entity.server
            txtDetail.text = when {
                cdn.isNotEmpty() && server.isNotEmpty() -> "$cdn • $server"
                cdn.isNotEmpty() -> cdn
                server.isNotEmpty() -> server
                else -> "—"
            }

            val statusColor = ResultColors.getStatusColor(itemView.context, entity.statusCode)
            colorBar.setBackgroundColor(statusColor)
            txtStatus.setTextColor(statusColor)

            btnFavorite.visibility = View.VISIBLE
            btnFavorite.setImageResource(
                if (entity.isFavorite) R.drawable.ic_star_filled else R.drawable.ic_star_outline
            )
            btnFavorite.setColorFilter(
                androidx.core.content.ContextCompat.getColor(
                    itemView.context,
                    if (entity.isFavorite) R.color.warning else R.color.text_hint
                )
            )
            btnFavorite.setOnClickListener { onFavoriteClick?.invoke(entity) }

            itemView.setOnClickListener { onItemClick(entity) }
        }
    }
}



