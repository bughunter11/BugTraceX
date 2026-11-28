package com.bugtracex.app.ui.subfinder

import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.bugtracex.app.model.SourceItem
import com.bugtracex.app.ui.components.BtxIcons
import com.bugtracex.app.ui.components.ToolActionBar
import com.bugtracex.app.ui.components.ToolEmptyState
import com.bugtracex.app.ui.components.ToolHero
import com.bugtracex.app.ui.components.ToolIcons
import com.bugtracex.app.ui.components.ToolListHeader
import com.bugtracex.app.ui.components.ToolProgressCard
import com.bugtracex.app.ui.components.ToolScreenFrame
import com.bugtracex.app.ui.components.copyToClipboard
import com.bugtracex.app.ui.scanner.ScanField
import com.bugtracex.app.ui.scanner.ScanIcons
import com.bugtracex.app.ui.scanner.ScanSectionCard
import kotlinx.coroutines.launch

/**
 * Subfinder v2 - SubfinderViewModel same, sirf UI naya.
 * Layout: hero/progress -> Domains card -> Settings card -> results (per-row copy),
 * neeche sticky Sources + Start bar.
 */
@Composable
fun SubfinderScreen(onBack: () -> Unit = {}) {
    val context = LocalContext.current
    val vm: SubfinderViewModel = viewModel()
    val state by vm.state.collectAsState()
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    LaunchedEffect(state.message) {
        state.message?.let {
            snackbar.showSnackbar(it)
            vm.consumeMessage()
        }
    }

    val copyAll: () -> Unit = {
        if (state.results.isNotEmpty()) {
            copyToClipboard(context, "Subdomains", state.results.joinToString("\n"))
            scope.launch { snackbar.showSnackbar("${state.results.size} subdomains copied") }
        }
    }

    ToolScreenFrame(
        title = "Subfinder",
        onBack = onBack,
        snackbarHostState = snackbar,
        actions = {
            if (state.results.isNotEmpty()) {
                IconButton(onClick = copyAll) {
                    Icon(BtxIcons.ContentCopy, contentDescription = "Copy all")
                }
            }
            IconButton(onClick = vm::openSourcesDialog) {
                Icon(Icons.Filled.Settings, contentDescription = "Sources")
            }
        },
        bottomBar = {
            ToolActionBar(
                running = state.running,
                startLabel = "Start find",
                startEnabled = state.domainCount > 0,
                onStart = vm::start,
                onStop = vm::stop,
                leading = {
                    FilledTonalButton(
                        onClick = vm::openSourcesDialog,
                        modifier = Modifier.height(48.dp)
                    ) {
                        Icon(
                            Icons.Filled.Settings,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("Sources")
                    }
                }
            )
        }
    ) {
        item(key = "status") {
            AnimatedContent(targetState = state.running, label = "findStatus") { running ->
                if (running) {
                    ToolProgressCard(
                        title = "Finding subdomains",
                        subtitle = state.currentDomain,
                        progress = if (state.totalDomains > 0) {
                            (state.scannedIndex.toFloat() / state.totalDomains).coerceIn(0f, 1f)
                        } else {
                            null
                        },
                        stats = listOf(
                            "Found" to state.results.size.toString(),
                            "Domain" to "${state.scannedIndex}/${state.totalDomains}",
                            "Sources" to "${state.activeSourceCount}/${state.sources.size}"
                        )
                    )
                } else {
                    ToolHero(
                        title = "Ready to find",
                        subtitle = "Subdomain enumeration",
                        icon = ToolIcons.Branch,
                        pills = listOf(
                            "${state.domainCount} domain(s)",
                            "${state.activeSourceCount}/${state.sources.size} sources"
                        ),
                        gradientStart = MaterialTheme.colorScheme.secondaryContainer,
                        gradientEnd = MaterialTheme.colorScheme.primaryContainer,
                        onGradient = MaterialTheme.colorScheme.onSecondaryContainer
                    )
                }
            }
        }

        item(key = "domains") {
            ScanSectionCard(title = "Domains") {
                ScanField(
                    value = state.domainsInput,
                    onValueChange = vm::setDomains,
                    label = "Domains (one per line, # = comment)",
                    placeholder = "example.com",
                    singleLine = false,
                    minLines = 3,
                    monospace = true,
                    enabled = !state.running
                )
                Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalAlignment = Alignment.Top
                ) {
                    ScanField(
                        value = state.timeoutSeconds,
                        onValueChange = vm::setTimeout,
                        label = "Timeout (s)",
                        keyboardType = KeyboardType.Number,
                        enabled = !state.running,
                        modifier = Modifier.weight(1f)
                    )
                    ScanField(
                        value = state.threads,
                        onValueChange = vm::setThreads,
                        label = "Threads (1-8)",
                        keyboardType = KeyboardType.Number,
                        enabled = !state.running,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(modifier = Modifier.fillMaxWidth()) {
                    FilledTonalButton(
                        onClick = vm::openSourcesDialog,
                        enabled = !state.running,
                        modifier = Modifier.fillMaxWidth().height(56.dp)
                    ) {
                        Icon(
                            Icons.Filled.Settings,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("Sources ${state.activeSourceCount}/${state.sources.size}")
                    }
                }
            }
        }

        if (state.results.isNotEmpty() || state.running) {
            item(key = "results_header") {
                ToolListHeader(
                    title = "Subdomains",
                    count = state.results.size,
                    action = if (state.results.isNotEmpty()) {
                        {
                            TextButton(onClick = copyAll) {
                                Icon(
                                    BtxIcons.ContentCopy,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(6.dp))
                                Text("Copy all")
                            }
                        }
                    } else {
                        null
                    }
                )
            }
        }

        if (state.results.isEmpty()) {
            item(key = "empty") {
                ToolEmptyState(
                    icon = ToolIcons.Branch,
                    title = if (state.running) "Searching sources\u2026" else "No subdomains yet",
                    message = if (state.running) "Mile hue subdomains yaha live dikhenge."
                    else "Domains daalo aur Start find dabao."
                )
            }
        } else {
            items(state.results, key = { it }) { sub ->
                SubdomainRow(
                    name = sub,
                    onCopy = {
                        copyToClipboard(context, "Subdomain", sub)
                        scope.launch { snackbar.showSnackbar("Copied $sub") }
                    }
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
            onAdd = vm::addCustomSource
        )
    }
}

@Composable
private fun SubdomainRow(name: String, onCopy: () -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Row(
            modifier = Modifier.padding(start = 16.dp, end = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = name,
                modifier = Modifier.weight(1f).padding(vertical = 12.dp),
                style = MaterialTheme.typography.bodyLarge,
                fontFamily = FontFamily.Monospace,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            IconButton(onClick = onCopy) {
                Icon(
                    BtxIcons.ContentCopy,
                    contentDescription = "Copy",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp)
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Sources dialog
// ---------------------------------------------------------------------------------------------

@Composable
private fun SourcesDialog(
    sources: List<SourceItem>,
    onDismiss: () -> Unit,
    onToggle: (String, Boolean) -> Unit,
    onDelete: (String) -> Unit,
    onEdit: (String, String, String?) -> Unit,
    onAdd: (String, String) -> String?
) {
    val cs = MaterialTheme.colorScheme
    var editing by remember { mutableStateOf<SourceItem?>(null) }
    var newName by remember { mutableStateOf("") }
    var newUrl by remember { mutableStateOf("") }
    var addError by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        containerColor = com.bugtracex.app.ui.theme.glassDialogFill(),
        onDismissRequest = onDismiss,
        title = {
            Column {
                Text("Sources")
                Text(
                    text = "${sources.count { it.enabled }}/${sources.size} active",
                    style = MaterialTheme.typography.bodyMedium,
                    color = cs.onSurfaceVariant
                )
            }
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                sources.forEach { item ->
                    SourceRow(
                        item = item,
                        onToggle = { onToggle(item.id, it) },
                        onEdit = { editing = item },
                        onDelete = { onDelete(item.id) }
                    )
                }

                HorizontalDivider(modifier = Modifier.padding(vertical = 6.dp))

                Text(
                    text = "Add new source",
                    style = MaterialTheme.typography.labelLarge,
                    color = cs.primary
                )
                ScanField(
                    value = newName,
                    onValueChange = { newName = it; addError = null },
                    label = "Name"
                )
                OutlinedTextField(
                    value = newUrl,
                    onValueChange = { newUrl = it; addError = null },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("URL pattern (%s = domain)") },
                    placeholder = { Text("https://api.example.com/?d=%s") },
                    isError = addError != null,
                    supportingText = addError?.let { { Text(it) } },
                    singleLine = true,
                    shape = MaterialTheme.shapes.large
                )
                Button(
                    onClick = {
                        val err = onAdd(newName, newUrl)
                        if (err != null) {
                            addError = err
                        } else {
                            newName = ""
                            newUrl = ""
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Add source") }
            }
        },
        confirmButton = { Button(onClick = onDismiss) { Text("Done") } }
    )

    editing?.let { item ->
        var name by remember(item.id) { mutableStateOf(item.name) }
        var url by remember(item.id) { mutableStateOf(item.urlPattern) }
        AlertDialog(
            containerColor = com.bugtracex.app.ui.theme.glassDialogFill(),
            onDismissRequest = { editing = null },
            title = { Text("Edit source") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    ScanField(value = name, onValueChange = { name = it }, label = "Name")
                    if (item.isCustom) {
                        ScanField(
                            value = url,
                            onValueChange = { url = it },
                            label = "URL pattern (%s = domain)"
                        )
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    onEdit(item.id, name, if (item.isCustom) url else null)
                    editing = null
                }) { Text("Save") }
            },
            dismissButton = { OutlinedButton(onClick = { editing = null }) { Text("Cancel") } }
        )
    }
}

@Composable
private fun SourceRow(
    item: SourceItem,
    onToggle: (Boolean) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = cs.surfaceContainerHigh
    ) {
        Row(
            modifier = Modifier.padding(start = 14.dp, end = 8.dp, top = 4.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = item.name,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = if (item.isCustom) item.urlPattern else "Built-in",
                    style = MaterialTheme.typography.bodySmall,
                    color = cs.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            IconButton(onClick = onEdit) {
                Icon(
                    Icons.Filled.Edit,
                    contentDescription = "Edit",
                    modifier = Modifier.size(20.dp)
                )
            }
            if (item.isCustom) {
                IconButton(onClick = onDelete) {
                    Icon(
                        ScanIcons.Trash,
                        contentDescription = "Delete",
                        modifier = Modifier.size(20.dp)
                    )
                }
            }
            Switch(checked = item.enabled, onCheckedChange = onToggle)
        }
    }
}
