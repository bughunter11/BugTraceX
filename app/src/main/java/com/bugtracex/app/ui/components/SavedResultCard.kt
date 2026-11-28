package com.bugtracex.app.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Star
import com.bugtracex.app.ui.theme.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.bugtracex.app.data.entity.ScanResultEntity
import com.bugtracex.app.ui.theme.SemanticColors

/**
 * Saved (Room) scan result row - target:port, IP, CDN/server, HTTP status chip, favorite star.
 * onToggleFavorite = null => star hidden.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SavedResultCard(
    entity: ScanResultEntity,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    onToggleFavorite: (() -> Unit)? = null,
) {
    val title = if (entity.port > 0) "${entity.target}:${entity.port}" else entity.target
    val detail = when {
        entity.cdn.isNotEmpty() && entity.server.isNotEmpty() -> "${entity.cdn} \u2022 ${entity.server}"
        entity.cdn.isNotEmpty() -> entity.cdn
        entity.server.isNotEmpty() -> entity.server
        else -> "\u2014"
    }

    ElevatedCard(
        onClick = onClick,
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
    ) {
        Row(
            modifier = Modifier.padding(start = 14.dp, top = 10.dp, bottom = 10.dp, end = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    title,
                    style = MaterialTheme.typography.bodyLarge,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    entity.ip.ifEmpty { "\u2014" },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    detail,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            // Subfinder rows me statusCode = 0 (HTTP check nahi hota) -> dash
            StatusChip(
                text = if (entity.statusCode > 0) entity.statusCode.toString() else "\u2014",
                color = SemanticColors.forHttp(entity.statusCode),
                modifier = Modifier.padding(horizontal = 6.dp),
            )
            if (onToggleFavorite != null) {
                IconButton(onClick = onToggleFavorite) {
                    Icon(
                        Icons.Filled.Star,
                        contentDescription = if (entity.isFavorite) "Remove from favorites" else "Add to favorites",
                        tint = if (entity.isFavorite) SemanticColors.warning
                        else MaterialTheme.colorScheme.outlineVariant,
                    )
                }
            }
        }
    }
}
