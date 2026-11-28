package com.bugtracex.app.ui.scanner

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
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
import com.bugtracex.app.util.RandomCidrGenerator
import java.text.NumberFormat
import kotlinx.coroutines.flow.collectLatest

/**
 * CIDR Scanner screen v2 - real ScanViewModel(CIDR) se wired (logic same, UI naya).
 * "Random CIDR" RandomCidrGenerator se random public IPs targets me daalta hai.
 */
@Composable
fun CidrScannerScreen(onBack: () -> Unit = {}) {
    val context = LocalContext.current
    val app = context.applicationContext as android.app.Application
    val vm: ScanViewModel = viewModel(
        factory = ScanViewModel.factory(app, ScanKind.CIDR)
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

    val numbers = remember { NumberFormat.getIntegerInstance() }
    val stats = remember(state.form.targets) { ScanParser.cidrStats(state.form.targets) }
    val portCount = remember(state.form.ports) { ScanParser.ports(state.form.ports).size }
    val pills = when {
        stats.ranges > 0 -> listOf(
            "${stats.ranges} range(s)",
            "~${numbers.format(stats.totalIps)} IPs",
            "$portCount port(s)"
        )
        state.form.hasFile -> listOf("File loaded", "$portCount port(s)")
        else -> listOf("Add CIDR ranges to begin")
    }

    ScannerScreenFrame(
        title = "CIDR Scanner",
        subtitle = "IP ranges and network sweeps",
        icon = ScanIcons.Network,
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
                    label = "CIDR ranges (one per line)",
                    placeholder = "192.168.1.0/24",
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
                    onClear = vm::clearFile,
                    extra = {
                        OutlinedButton(
                            onClick = {
                                val cidr = "${(0..255).random()}.${(0..255).random()}.0.0/16"
                                val ips = RandomCidrGenerator.generateRandomIPs(cidr, maxCount = 256)
                                if (ips.isNotEmpty()) {
                                    vm.appendTargets(ips.joinToString("\n") { "$it/32" })
                                }
                            },
                            enabled = !state.running
                        ) {
                            Icon(
                                ScanIcons.Shuffle,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text("Random CIDR")
                        }
                    }
                )
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    ScanField(
                        value = state.form.ports,
                        onValueChange = { v -> vm.updateForm { it.copy(ports = v) } },
                        label = "Ports",
                        placeholder = "80,443",
                        enabled = !state.running,
                        modifier = Modifier.weight(1.6f)
                    )
                    ScanField(
                        value = state.form.timeout,
                        onValueChange = { v -> vm.updateForm { it.copy(timeout = v) } },
                        label = "Timeout",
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
                SwitchRow(
                    title = "Random order",
                    subtitle = "Shuffle IPs inside each range",
                    checked = state.form.randomMode,
                    enabled = !state.running,
                    onCheckedChange = { v -> vm.updateForm { it.copy(randomMode = v) } }
                )
            }
        }
    }
}
