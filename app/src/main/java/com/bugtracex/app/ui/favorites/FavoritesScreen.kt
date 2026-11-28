package com.bugtracex.app.ui.favorites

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
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.bugtracex.app.ui.components.SavedResultCard
import com.bugtracex.app.ui.history.EmptyState
import com.bugtracex.app.util.ExportUtils
import kotlinx.coroutines.launch

/**
 * Favorites - saari sessions ke starred results. Tap = "target:port" copy,
 * star = un-favorite, Export = CSV / JSON (ExportUtils).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FavoritesScreen(
    onBack: () -> Unit = {},
    vm: FavoritesViewModel = viewModel(),
) {
    val favorites by vm.favorites.collectAsState()
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    var showExport by remember { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Favorites") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    TextButton(onClick = {
                        if (favorites.isNullOrEmpty()) {
                            scope.launch { snackbar.showSnackbar("No favorites to export") }
                        } else showExport = true
                    }) { Text("Export") }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        val items = favorites
        when {
            items == null -> Box(
                Modifier.fillMaxSize().padding(padding),
                contentAlignment = Alignment.Center,
            ) { CircularProgressIndicator() }

            items.isEmpty() -> Box(Modifier.fillMaxSize().padding(padding)) {
                EmptyState(
                    title = "No favorites yet",
                    body = "Tap the star on any result to save it here.",
                )
            }

            else -> LazyColumn(
                modifier = Modifier.fillMaxSize().padding(padding),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(items, key = { it.id }) { result ->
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

    val exportItems = favorites.orEmpty()
    if (showExport && exportItems.isNotEmpty()) {
        AlertDialog(
            containerColor = com.bugtracex.app.ui.theme.glassDialogFill(),
            onDismissRequest = { showExport = false },
            title = { Text("Export ${exportItems.size} favorites") },
            text = {
                Column {
                    TextButton(onClick = {
                        showExport = false
                        ExportUtils.exportToFile(context, exportItems, ExportUtils.Format.CSV, "favorites")
                    }) { Text("Export as CSV") }
                    TextButton(onClick = {
                        showExport = false
                        ExportUtils.exportToFile(context, exportItems, ExportUtils.Format.JSON, "favorites")
                    }) { Text("Export as JSON") }
                }
            },
            confirmButton = {},
            dismissButton = { TextButton(onClick = { showExport = false }) { Text("Cancel") } },
        )
    }
}
