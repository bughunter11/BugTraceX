package com.bugtracex.app.ui.subfinder

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.bugtracex.app.model.SourceItem
import com.bugtracex.app.ui.components.AppTextField
import com.bugtracex.app.ui.components.ProgressCard
import com.bugtracex.app.ui.components.ResultCard

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SubfinderScreen(onBack: () -> Unit = {}) {
    val context = LocalContext.current
    val app = context.applicationContext as android.app.Application
    val vm: SubfinderViewModel = viewModel()
    val state by vm.state.collectAsState()
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(state.message) {
        state.message?.let {
            snackbarHostState.showSnackbar(it)
            vm.consumeMessage()
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Subfinder") },
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, contentDescription = "Back") }
                },
                actions = {
                    IconButton(onClick = vm::openSourcesDialog) {
                        Icon(Icons.Filled.Settings, contentDescription = "Sources")
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item(key = "inputs") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    AppTextField(
                        value = state.domainsInput,
                        onValueChange = vm::setDomains,
                        label = "Domains (ek line me ek)",
                        helper = "${state.domainCount} domains - ${state.activeSourceCount}/${state.sources.size} sources active",
                        singleLine = false,
                        enabled = !state.running,
                    )
                    AppTextField(
                        value = state.timeoutSeconds,
                        onValueChange = vm::setTimeout,
                        label = "Timeout (s)",
                        keyboardType = KeyboardType.Number,
                        enabled = !state.running,
                    )
                }
            }

            item(key = "actions") {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (state.running) {
                        Button(onClick = vm::stop) { Text("Stop") }
                    } else {
                        Button(onClick = vm::start) { Text("Start find") }
                    }
                    OutlinedButton(onClick = vm::openSourcesDialog) { Text("Sources") }
                    if (state.results.isNotEmpty()) {
                        OutlinedButton(onClick = {
                            val text = state.results.joinToString("\n")
                            val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cb.setPrimaryClip(ClipData.newPlainText("Subdomains", text))
                        }) { Icon(Icons.Filled.ContentCopy, contentDescription = null); Text(" Copy") }
                    }
                }
            }

            if (state.running) {
                item(key = "progress") {
                    ProgressCard(
                        title = "Finding subdomains",
                        progress = if (state.totalDomains > 0) state.scannedIndex.toFloat() / state.totalDomains else null,
                        message = "${state.results.size} found - ${state.currentDomain}",
                        onCancel = vm::stop,
                    )
                }
            }

            items(state.results, key = { it }) { sub ->
                ResultCard(
                    title = sub,
                    body = "Tap copy icon to copy all results",
                )
            }
        }
    }

    if (state.showSourcesDialog) {
        SourcesDialog(
            sources = state.sources,
            onDismiss = vm::closeSourcesDialog,
            onToggle = vm::toggleSource,
            onDelete = vm::deleteSource,
            onEdit = vm::editSource,
            onAdd = vm::addCustomSource,
        )
    }
}

@Composable
private fun SourcesDialog(
    sources: List<SourceItem>,
    onDismiss: () -> Unit,
    onToggle: (String, Boolean) -> Unit,
    onDelete: (String) -> Unit,
    onEdit: (String, String, String?) -> Unit,
    onAdd: (String, String) -> String?,
) {
    var editing by remember { mutableStateOf<SourceItem?>(null) }
    var newName by remember { mutableStateOf("") }
    var newUrl by remember { mutableStateOf("") }
    var addError by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Sources (${sources.count { it.enabled }}/${sources.size} active)") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                LazyColumn(modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp)) {
                    items(sources, key = { it.id }) { item ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(checked = item.enabled, onCheckedChange = { onToggle(item.id, it) })
                                Text(item.name, style = MaterialTheme.typography.bodyMedium)
                            }
                            Row {
                                IconButton(onClick = { editing = item }) {
                                    Icon(Icons.Filled.Edit, contentDescription = "Edit")
                                }
                                if (item.isCustom) {
                                    IconButton(onClick = { onDelete(item.id) }) {
                                        Icon(Icons.Filled.Delete, contentDescription = "Delete")
                                    }
                                }
                            }
                        }
                    }
                }
                Text("Add new source", style = MaterialTheme.typography.labelLarge)
                AppTextField(value = newName, onValueChange = { newName = it; addError = null }, label = "Name")
                AppTextField(
                    value = newUrl,
                    onValueChange = { newUrl = it; addError = null },
                    label = "URL pattern (use %s for domain)",
                    error = addError,
                )
                Button(onClick = {
                    val err = onAdd(newName, newUrl)
                    if (err != null) { addError = err } else { newName = ""; newUrl = "" }
                }) { Text("Add source") }
            }
        },
        confirmButton = { Button(onClick = onDismiss) { Text("Done") } },
    )

    editing?.let { item ->
        var name by remember(item.id) { mutableStateOf(item.name) }
        var url by remember(item.id) { mutableStateOf(item.urlPattern) }
        AlertDialog(
            onDismissRequest = { editing = null },
            title = { Text("Edit source") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    AppTextField(value = name, onValueChange = { name = it }, label = "Name")
                    if (item.isCustom) {
                        AppTextField(value = url, onValueChange = { url = it }, label = "URL pattern (%s = domain)")
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    onEdit(item.id, name, if (item.isCustom) url else null)
                    editing = null
                }) { Text("Save") }
            },
            dismissButton = { OutlinedButton(onClick = { editing = null }) { Text("Cancel") } },
        )
    }
}
