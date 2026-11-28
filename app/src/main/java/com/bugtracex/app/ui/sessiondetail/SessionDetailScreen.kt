package com.bugtracex.app.ui.sessiondetail

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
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
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.bugtracex.app.ui.components.AppTextField
import com.bugtracex.app.ui.components.SavedResultCard
import com.bugtracex.app.ui.history.EmptyState
import com.bugtracex.app.util.ExportUtils
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Session Detail - ek session ke saare saved results (kabhi cap nahi).
 * Search (host/IP/CDN/server), tap = copy, star = favorite, Export = clipboard / CSV / JSON
 * (jo list abhi filter ke baad dikh rahi hai wahi export hoti hai).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SessionDetailScreen(
    onBack: () -> Unit = {},
    vm: SessionDetailViewModel = viewModel(),
) {
    val state by vm.state.collectAsState()
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    var showExport by remember { mutableStateOf(false) }

    val session = state.session
    val meta = session?.let {
        val date = SimpleDateFormat("dd MMM yyyy, hh:mm a", Locale.getDefault()).format(Date(it.startedAt))
        "${it.scanType} \u2022 $date" + if (it.finishedAt == null) " \u2022 in progress" else ""
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            session?.query?.ifBlank { "(no target)" } ?: "Session",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        if (meta != null) {
                            Text(
                                meta,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    TextButton(onClick = {
                        if (state.results.isEmpty()) {
                            scope.launch { snackbar.showSnackbar("No results to export") }
                        } else showExport = true
                    }) { Text("Export") }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
            val clearButton: (@Composable () -> Unit)? = if (state.filter.isNotEmpty()) {
                {
                    IconButton(onClick = { vm.setFilter("") }) {
                        Icon(Icons.Filled.Clear, contentDescription = "Clear search")
                    }
                }
            } else null

            AppTextField(
                value = state.filter,
                onValueChange = vm::setFilter,
                label = "Search host, IP, CDN\u2026",
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                trailing = clearButton,
            )

            when {
                !state.loaded -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator()
                }
                state.results.isEmpty() -> EmptyState(
                    title = if (state.totalCount == 0) "No results" else "No matching results",
                    body = if (state.totalCount == 0) "No results saved for this session."
                    else "Try a different search.",
                )
                else -> LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 16.dp, top = 4.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    items(state.results, key = { it.id }) { result ->
                        SavedResultCard(
                            entity = result,
                            onClick = {
                                val text = if (result.port > 0) "${result.target}:${result.port}" else result.target
                                clipboard.setText(AnnotatedString(text))
                                scope.launch { snackbar.showSnackbar("Copied: ${result.target}") }
                            },
                            onToggleFavorite = { vm.toggleFavorite(result) },
                        )
                    }
                }
            }
        }
    }

    if (showExport && state.results.isNotEmpty()) {
        val items = state.results
        val baseName = session?.query?.ifBlank { "session" } ?: "session"
        AlertDialog(
            containerColor = com.bugtracex.app.ui.theme.glassDialogFill(),
            onDismissRequest = { showExport = false },
            title = { Text("Export ${items.size} results") },
            text = {
                Column {
                    TextButton(onClick = {
                        showExport = false
                        clipboard.setText(AnnotatedString(vm.clipboardText(items)))
                        scope.launch { snackbar.showSnackbar("Copied ${items.size} results") }
                    }) { Text("Copy to clipboard") }
                    TextButton(onClick = {
                        showExport = false
                        ExportUtils.exportToFile(context, items, ExportUtils.Format.CSV, baseName)
                    }) { Text("Export as CSV") }
                    TextButton(onClick = {
                        showExport = false
                        ExportUtils.exportToFile(context, items, ExportUtils.Format.JSON, baseName)
                    }) { Text("Export as JSON") }
                }
            },
            confirmButton = {},
            dismissButton = { TextButton(onClick = { showExport = false }) { Text("Cancel") } },
        )
    }
}
