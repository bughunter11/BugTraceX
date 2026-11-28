package com.bugtracex.app.ui.hostchecker

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.bugtracex.app.ui.components.AppTextField

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HostCheckerScreen(onBack: () -> Unit = {}) {
    val context = LocalContext.current
    val vm: HostCheckerViewModel = viewModel()
    val state by vm.state.collectAsState()

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Host Checker") },
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, contentDescription = "Back") }
                },
                actions = {
                    if (state.lines.isNotEmpty()) {
                        IconButton(onClick = {
                            val text = state.lines.joinToString("\n") { it.text }
                            val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cb.setPrimaryClip(ClipData.newPlainText("HostChecker", text))
                        }) { Icon(Icons.Filled.ContentCopy, contentDescription = "Copy") }
                    }
                },
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item(key = "inputs") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    AppTextField(
                        value = state.url,
                        onValueChange = vm::setUrl,
                        label = "URL / host",
                        enabled = !state.running,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        EnumDropdown(
                            label = "Method",
                            options = CheckMethod.entries.toList(),
                            selected = state.method,
                            display = { it.name },
                            onSelect = vm::setMethod,
                            enabled = !state.running,
                            modifier = Modifier.weight(1f),
                        )
                        EnumDropdown(
                            label = "Mode",
                            options = CheckMode.entries.toList(),
                            selected = state.mode,
                            display = { it.label },
                            onSelect = vm::setMode,
                            enabled = !state.running,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    CheckboxRow("Force HTTP", state.forceHttp, vm::setForceHttp, !state.running)
                    CheckboxRow("Hide host (raw socket)", state.hideHost, vm::setHideHost, !state.running)
                    if (state.mode == CheckMode.HEADER) {
                        CheckboxRow("Multi IP resolve", state.multiIpResolve, vm::setMultiIpResolve, !state.running)
                    }
                }
            }

            item(key = "actions") {
                if (state.running) {
                    Button(
                        onClick = vm::stop,
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                    ) { Text("Stop") }
                } else {
                    Button(onClick = vm::start) { Text("Start check") }
                }
            }

            items(state.lines, key = { System.identityHashCode(it) }) { line ->
                Text(
                    text = line.text,
                    color = Color(line.color or 0xFF000000),
                    fontWeight = if (line.bold) FontWeight.Bold else FontWeight.Normal,
                    style = if (line.small) MaterialTheme.typography.bodySmall else MaterialTheme.typography.bodyMedium,
                )
            }
        }
    }
}

@Composable
private fun CheckboxRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit, enabled: Boolean) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Checkbox(checked = checked, onCheckedChange = onChange, enabled = enabled)
        Text(label, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun <T> EnumDropdown(
    label: String,
    options: List<T>,
    selected: T,
    display: (T) -> String,
    onSelect: (T) -> Unit,
    enabled: Boolean,
    modifier: Modifier = Modifier,
) {
    var expanded by remember { mutableStateOf(false) }
    Column(modifier = modifier) {
        OutlinedButton(onClick = { if (enabled) expanded = true }, enabled = enabled) {
            Text("$label: ${display(selected)}")
        }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            options.forEach { opt ->
                DropdownMenuItem(text = { Text(display(opt)) }, onClick = { onSelect(opt); expanded = false })
            }
        }
    }
}
