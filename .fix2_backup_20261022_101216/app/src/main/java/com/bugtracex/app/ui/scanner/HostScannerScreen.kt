package com.bugtracex.app.ui.scanner

import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.IconButton
import androidx.compose.material3.Icon
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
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
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.viewmodel.compose.viewModel
import com.bugtracex.app.ui.components.AppTextField
import com.bugtracex.app.ui.components.ProgressCard
import com.bugtracex.app.ui.components.ResultCard
import kotlinx.coroutines.flow.collectLatest

/**
 * Host Scanner screen - real ScanViewModel(HOST) se wired, jo seedha
 * ScanService (foreground service) ko bind karta hai.
 */
@OptIn(ExperimentalMaterial3Api::class)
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

    val results = state.results

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Host Scanner") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.Filled.ArrowBack, contentDescription = "Back")
                    }
                }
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
                        value = state.form.targets,
                        onValueChange = { v -> vm.updateForm { it.copy(targets = v) } },
                        label = "Hosts (ek line me ek domain/IP)",
                        helper = state.form.fileName?.let { "File: $it" },
                        singleLine = false,
                        enabled = !state.running,
                    )
                    AppTextField(
                        value = state.form.prefix,
                        onValueChange = { v -> vm.updateForm { it.copy(prefix = v) } },
                        label = "Prefix (optional, e.g. www)",
                        enabled = !state.running,
                    )
                    AppTextField(
                        value = state.form.ports,
                        onValueChange = { v -> vm.updateForm { it.copy(ports = v) } },
                        label = "Ports (comma separated, e.g. 80,443)",
                        enabled = !state.running,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        AppTextField(
                            value = state.form.timeout,
                            onValueChange = { v -> vm.updateForm { it.copy(timeout = v) } },
                            label = "Timeout (s)",
                            keyboardType = KeyboardType.Number,
                            enabled = !state.running,
                            modifier = Modifier.weight(1f),
                        )
                        AppTextField(
                            value = state.form.threads,
                            onValueChange = { v -> vm.updateForm { it.copy(threads = v) } },
                            label = "Threads",
                            keyboardType = KeyboardType.Number,
                            enabled = !state.running,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }

            item(key = "actions") {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { filePicker.launch(arrayOf("text/plain", "*/*")) },
                        enabled = !state.running,
                    ) { Text(if (state.form.hasFile) "Change file" else "Load file") }
                    if (state.form.hasFile) {
                        OutlinedButton(onClick = vm::clearFile, enabled = !state.running) {
                            Text("Clear file")
                        }
                    }
                }
            }

            item(key = "start_stop") {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (state.running) {
                        Button(
                            onClick = vm::stop,
                            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                        ) { Text("Stop") }
                        OutlinedButton(onClick = vm::togglePause) {
                            Text(if (state.paused) "Resume" else "Pause")
                        }
                    } else {
                        Button(onClick = vm::start) { Text("Start scan") }
                    }
                    if (results.isNotEmpty() && !state.running) {
                        OutlinedButton(onClick = vm::clearResults) { Text("Clear results") }
                    }
                }
            }

            if (state.running) {
                item(key = "progress") {
                    ProgressCard(
                        title = if (state.paused) "Paused" else "Scanning",
                        progress = if (state.total > 0) state.progress else null,
                        message = "${state.scanned}/${state.total} checked - ${state.live} open" +
                            if (state.speed > 0) " - %.0f/s".format(state.speed) else "",
                        onCancel = vm::stop,
                    )
                }
            }

            items(results, key = { "${it.target}:${it.port}:${it.timestamp}" }) { r ->
                val extra = buildString {
                    if (r.server.isNotBlank()) append("  Server: ${r.server}")
                    if (r.cdn.isNotBlank()) append("  CDN: ${r.cdn}")
                }
                ResultCard(
                    title = "${r.target}:${r.port}",
                    body = "IP: ${r.ip}  Status: ${r.statusCode}$extra",
                )
            }
        }
    }
}
