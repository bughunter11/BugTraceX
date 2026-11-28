package com.bugtracex.app.ui.scanner

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.flow.collectLatest

/**
 * Host Scanner screen v2 - real ScanViewModel(HOST) se wired (logic same, UI naya).
 * Layout: hero/progress -> Targets card -> Configuration card -> results, neeche sticky Start/Stop bar.
 */
@Composable
fun HostScannerScreen(onBack: () -> Unit = {}) {
    val context = LocalContext.current
    val app = context.applicationContext as android.app.Application
    val vm: ScanViewModel = viewModel(
        factory = ScanViewModel.factory(app, ScanKind.HOST)
    )
    val state by vm.state.collectAsState()
    val snackbarHostState = remember { SnackbarHostState() }

    val filePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? -> uri?.let(vm::onFilePicked) }

    LaunchedEffect(Unit) {
        vm.events.collectLatest { event ->
            when (event) {
                is ScanEvent.Message -> snackbarHostState.showSnackbar(event.text)
                is ScanEvent.Finished -> snackbarHostState.showSnackbar(
                    if (event.stopped) "Scan stopped (${event.hits} open)"
                    else "Scan complete (${event.hits} open)"
                )
            }
        }
    }

    val hostCount = remember(state.form.targets) { ScanParser.hosts(state.form.targets).size }
    val portCount = remember(state.form.ports) { ScanParser.ports(state.form.ports).size }
    val pills = when {
        hostCount > 0 -> listOf("$hostCount host(s)", "$portCount port(s)")
        state.form.hasFile -> listOf("File loaded", "$portCount port(s)")
        else -> listOf("Add hosts to begin")
    }

    ScannerScreenFrame(
        title = "Host Scanner",
        subtitle = "CDN, WAF and real-IP detection",
        icon = ScanIcons.Radar,
        pills = pills,
        state = state,
        snackbarHostState = snackbarHostState,
        onBack = onBack,
        onStart = vm::start,
        onStop = vm::stop,
        onTogglePause = vm::togglePause,
        onClearResults = vm::clearResults
    ) {
        item(key = "inputs") {
            ScanSectionCard(title = "Scan setup") {
                ScanField(
                    value = state.form.targets,
                    onValueChange = { v -> vm.updateForm { it.copy(targets = v) } },
                    label = "Hosts (one per line)",
                    placeholder = "example.com\n1.1.1.1",
                    singleLine = false,
                    minLines = 3,
                    monospace = true,
                    enabled = !state.running
                )
                FilePickerRow(
                    hasFile = state.form.hasFile,
                    fileName = state.form.fileName,
                    enabled = !state.running,
                    onPick = { filePicker.launch(arrayOf("text/plain", "*/*")) },
                    onClear = vm::clearFile
                )
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    ScanField(
                        value = state.form.prefix,
                        onValueChange = { v -> vm.updateForm { it.copy(prefix = v) } },
                        label = "Prefix",
                        placeholder = "www",
                        enabled = !state.running,
                        modifier = Modifier.weight(1f)
                    )
                    ScanField(
                        value = state.form.ports,
                        onValueChange = { v -> vm.updateForm { it.copy(ports = v) } },
                        label = "Ports",
                        placeholder = "80,443",
                        enabled = !state.running,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    ScanField(
                        value = state.form.timeout,
                        onValueChange = { v -> vm.updateForm { it.copy(timeout = v) } },
                        label = "Timeout (s)",
                        keyboardType = KeyboardType.Number,
                        enabled = !state.running,
                        modifier = Modifier.weight(1f)
                    )
                    ScanField(
                        value = state.form.threads,
                        onValueChange = { v -> vm.updateForm { it.copy(threads = v) } },
                        label = "Threads",
                        keyboardType = KeyboardType.Number,
                        enabled = !state.running,
                        modifier = Modifier.weight(1f)
                    )
                }

                LocationFilterBlock(
                    enabled = state.form.skipEnabled,
                    text = state.form.skipText,
                    locked = state.running,
                    onEnabledChange = { v -> vm.updateForm { it.copy(skipEnabled = v) } },
                    onTextChange = { v -> vm.updateForm { it.copy(skipText = v) } }
                )
            }
        }
    }
}
