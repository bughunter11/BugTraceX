package com.bugtracex.app.ui.history

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import com.bugtracex.app.ui.theme.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.bugtracex.app.data.entity.ScanSessionEntity
import com.bugtracex.app.ui.components.AppTextField
import com.bugtracex.app.ui.components.StatusChip
import com.bugtracex.app.ui.theme.SemanticColors
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
private fun typeColor(type: String): Color = when (type) {
    "HOST" -> SemanticColors.info
    "CIDR" -> SemanticColors.ip
    "SUBFINDER" -> SemanticColors.cdn
    "HOSTCHECK" -> SemanticColors.warning
    else -> MaterialTheme.colorScheme.outline
}

private fun formatDate(ts: Long): String =
    SimpleDateFormat("dd MMM yyyy, hh:mm a", Locale.getDefault()).format(Date(ts))

/**
 * Scan History - har saved ScanSessionEntity, newest first.
 * Type filter chips + search + per-session delete + clear all.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HistoryScreen(
    onBack: () -> Unit = {},
    onOpenSession: (Long) -> Unit = {},
    onOpenFavorites: () -> Unit = {},
    vm: HistoryViewModel = viewModel(),
) {
    val state by vm.state.collectAsState()
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    var toDelete by remember { mutableStateOf<ScanSessionEntity?>(null) }
    var confirmClear by remember { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("Scan History")
                        Text(
                            "Sessions \u00B7 Favorites \u00B7 Export",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    IconButton(onClick = onOpenFavorites) {
                        Icon(Icons.Filled.Star, contentDescription = "Favorites")
                    }
                    IconButton(onClick = {
                        if (state.totalCount == 0) {
                            scope.launch { snackbar.showSnackbar("History is already empty") }
                        } else confirmClear = true
                    }) {
                        Icon(Icons.Filled.Delete, contentDescription = "Clear all")
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
            LazyRow(
                contentPadding = PaddingValues(horizontal = 16.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(HISTORY_TYPE_FILTERS) { (label, value) ->
                    FilterChip(
                        selected = state.typeFilter == value,
                        onClick = { vm.setTypeFilter(value) },
                        label = { Text(label) },
                    )
                }
            }

            val clearButton: (@Composable () -> Unit)? = if (state.query.isNotEmpty()) {
                {
                    IconButton(onClick = { vm.setQuery("") }) {
                        Icon(Icons.Filled.Clear, contentDescription = "Clear search")
                    }
                }
            } else null

            AppTextField(
                value = state.query,
                onValueChange = vm::setQuery,
                label = "Search by target",
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                trailing = clearButton,
            )

            when {
                !state.loaded -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator()
                }
                state.sessions.isEmpty() -> EmptyState(
                    title = if (state.totalCount == 0) "No scans yet" else "No matching sessions",
                    body = if (state.totalCount == 0)
                        "Run a scan and it'll show up here for quick review and export."
                    else "Try a different filter or search.",
                )
                else -> LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 16.dp, top = 4.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    items(state.sessions, key = { it.id }) { session ->
                        SessionItem(
                            session = session,
                            onClick = { onOpenSession(session.id) },
                            onDelete = { toDelete = session },
                        )
                    }
                }
            }
        }
    }

    toDelete?.let { session ->
        AlertDialog(
            containerColor = com.bugtracex.app.ui.theme.glassDialogFill(),
            onDismissRequest = { toDelete = null },
            title = { Text("Delete this session?") },
            text = { Text("\"${session.query}\" and all its saved results will be removed.") },
            confirmButton = {
                TextButton(onClick = {
                    vm.deleteSession(session.id)
                    toDelete = null
                    scope.launch { snackbar.showSnackbar("Session deleted") }
                }) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { toDelete = null }) { Text("Cancel") } },
        )
    }

    if (confirmClear) {
        AlertDialog(
            containerColor = com.bugtracex.app.ui.theme.glassDialogFill(),
            onDismissRequest = { confirmClear = false },
            title = { Text("Clear all history?") },
            text = { Text("This will permanently delete every saved scan session and result.") },
            confirmButton = {
                TextButton(onClick = {
                    vm.clearAll()
                    confirmClear = false
                    scope.launch { snackbar.showSnackbar("History cleared") }
                }) { Text("Clear All") }
            },
            dismissButton = { TextButton(onClick = { confirmClear = false }) { Text("Cancel") } },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SessionItem(
    session: ScanSessionEntity,
    onClick: () -> Unit,
    onDelete: () -> Unit,
) {
    ElevatedCard(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
    ) {
        Row(
            modifier = Modifier.padding(start = 14.dp, top = 10.dp, bottom = 10.dp, end = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            StatusChip(text = session.scanType, color = typeColor(session.scanType))
            Column(Modifier.weight(1f).padding(horizontal = 12.dp)) {
                Text(
                    session.query.ifBlank { "(no target)" },
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    formatDate(session.startedAt),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                when {
                    session.finishedAt == null -> "\u2026"
                    session.resultCount == 1 -> "1 result"
                    else -> "${session.resultCount} results"
                },
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            IconButton(onClick = onDelete) {
                Icon(
                    Icons.Filled.Delete,
                    contentDescription = "Delete session",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
internal fun EmptyState(title: String, body: String) {
    Box(Modifier.fillMaxSize().padding(32.dp), contentAlignment = Alignment.Center) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(
                body,
                modifier = Modifier.padding(top = 6.dp),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
        }
    }
}