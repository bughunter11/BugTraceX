package com.bugtracex.app.ui.errorlogs

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.AlertDialog
import com.bugtracex.app.ui.theme.ElevatedCard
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.viewmodel.compose.viewModel
import com.bugtracex.app.ui.components.StatusChip
import com.bugtracex.app.ui.theme.SemanticColors
import com.bugtracex.app.util.CrashLogger
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private fun severityColor(s: CrashLogger.Severity): Color = when (s) {
    CrashLogger.Severity.FATAL -> SemanticColors.error
    CrashLogger.Severity.ERROR -> SemanticColors.warning
    CrashLogger.Severity.WARNING -> SemanticColors.info
}

private fun formatTime(ts: Long): String =
    SimpleDateFormat("dd MMM yyyy, HH:mm:ss", Locale.getDefault()).format(Date(ts))

private fun detailText(e: CrashLogger.LogEntry): String = buildString {
    append("Severity: ${e.severity}\n")
    append("Time: ${formatTime(e.timestamp)}\n")
    append("Thread: ${e.threadName}\n\n")
    append(e.message).append('\n')
    if (e.stackTrace.isNotBlank()) append('\n').append(e.stackTrace)
}

/**
 * Error Logs - CrashLogger me saved crashes (FATAL) + handled errors (ERROR/WARNING),
 * newest first. Item tap = detail + copy, delete icon = single delete,
 * top bar = copy all / clear all.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ErrorLogsScreen(
    onBack: () -> Unit = {},
    vm: ErrorLogsViewModel = viewModel(),
) {
    val logs by vm.logs.collectAsState()
    val clipboard = LocalClipboardManager.current
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    var detail by remember { mutableStateOf<CrashLogger.LogEntry?>(null) }
    var toDelete by remember { mutableStateOf<CrashLogger.LogEntry?>(null) }
    var confirmClear by remember { mutableStateOf(false) }

    // Naya crash/error log hua ho to screen wapas aate hi refresh.
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { vm.refresh() }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("App Logger")
                        Text(
                            "${logs.size} crash & error events",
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
                    TextButton(
                        enabled = logs.isNotEmpty(),
                        onClick = {
                            scope.launch {
                                clipboard.setText(AnnotatedString(vm.allAsText()))
                                snackbar.showSnackbar("All logs copied")
                            }
                        },
                    ) { Text("Copy all") }
                    IconButton(onClick = {
                        if (logs.isEmpty()) scope.launch { snackbar.showSnackbar("No logs to clear") }
                        else confirmClear = true
                    }) {
                        Icon(Icons.Filled.Delete, contentDescription = "Clear all")
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        if (logs.isEmpty()) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                Text(
                    "No errors logged",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize().padding(padding),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(logs) { entry ->
                    LogItem(
                        entry = entry,
                        onClick = { detail = entry },
                        onDelete = { toDelete = entry },
                    )
                }
            }
        }
    }

    detail?.let { entry ->
        val text = detailText(entry)
        AlertDialog(
            containerColor = com.bugtracex.app.ui.theme.glassDialogFill(),
            onDismissRequest = { detail = null },
            title = { Text(entry.tag) },
            text = {
                SelectionContainer {
                    Text(
                        text,
                        modifier = Modifier
                            .heightIn(max = 420.dp)
                            .verticalScroll(rememberScrollState()),
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    clipboard.setText(AnnotatedString(text))
                    scope.launch { snackbar.showSnackbar("Copied to clipboard") }
                    detail = null
                }) { Text("Copy") }
            },
            dismissButton = { TextButton(onClick = { detail = null }) { Text("Close") } },
        )
    }

    toDelete?.let { entry ->
        AlertDialog(
            containerColor = com.bugtracex.app.ui.theme.glassDialogFill(),
            onDismissRequest = { toDelete = null },
            title = { Text("Delete this log?") },
            text = { Text("This entry will be permanently removed.") },
            confirmButton = {
                TextButton(onClick = { vm.delete(entry.timestamp); toDelete = null }) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { toDelete = null }) { Text("Cancel") } },
        )
    }

    if (confirmClear) {
        AlertDialog(
            containerColor = com.bugtracex.app.ui.theme.glassDialogFill(),
            onDismissRequest = { confirmClear = false },
            title = { Text("Clear all logs?") },
            text = { Text("This will permanently delete every saved error and crash log.") },
            confirmButton = {
                TextButton(onClick = {
                    vm.clearAll()
                    confirmClear = false
                    scope.launch { snackbar.showSnackbar("Logs cleared") }
                }) { Text("Clear All") }
            },
            dismissButton = { TextButton(onClick = { confirmClear = false }) { Text("Cancel") } },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LogItem(
    entry: CrashLogger.LogEntry,
    onClick: () -> Unit,
    onDelete: () -> Unit,
) {
    ElevatedCard(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                StatusChip(text = entry.severity.name, color = severityColor(entry.severity))
                Text(
                    entry.tag,
                    modifier = Modifier.weight(1f).padding(horizontal = 8.dp),
                    style = MaterialTheme.typography.labelLarge,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    formatTime(entry.timestamp),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                IconButton(onClick = onDelete, modifier = Modifier.size(32.dp)) {
                    Icon(
                        Icons.Filled.Delete,
                        contentDescription = "Delete",
                        modifier = Modifier.size(18.dp),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Text(
                entry.message,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 4,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}
