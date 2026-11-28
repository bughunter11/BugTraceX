package com.bugtracex.app.ui.hostchecker

import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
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
import com.bugtracex.app.ui.scanner.ScanSectionCard
import com.bugtracex.app.ui.scanner.SwitchRow
import kotlinx.coroutines.launch

/**
 * Host Checker v2 - HostCheckerViewModel / HostCheckEngine same, sirf UI naya.
 * Engine ki line colors dark console ke liye bani hain, isliye output hamesha
 * fixed dark panel me dikhta hai (light theme me bhi readable).
 */
@Composable
fun HostCheckerScreen(onBack: () -> Unit = {}) {
    val context = LocalContext.current
    val vm: HostCheckerViewModel = viewModel()
    val state by vm.state.collectAsState()
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    val copyAll: () -> Unit = {
        if (state.lines.isNotEmpty()) {
            copyToClipboard(context, "HostChecker", state.lines.joinToString("\n") { it.text })
            scope.launch { snackbar.showSnackbar("Output copied") }
        }
    }

    ToolScreenFrame(
        title = "Host Checker",
        onBack = onBack,
        snackbarHostState = snackbar,
        actions = {
            if (state.lines.isNotEmpty()) {
                IconButton(onClick = copyAll) {
                    Icon(BtxIcons.ContentCopy, contentDescription = "Copy")
                }
            }
        },
        bottomBar = {
            ToolActionBar(
                running = state.running,
                startLabel = "Start check",
                startEnabled = state.url.isNotBlank(),
                onStart = vm::start,
                onStop = vm::stop
            )
        }
    ) {
        item(key = "status") {
            AnimatedContent(targetState = state.running, label = "checkStatus") { running ->
                if (running) {
                    ToolProgressCard(
                        title = "Checking\u2026",
                        subtitle = state.url,
                        progress = null,
                        stats = listOf(
                            "Mode" to state.mode.label,
                            "Output" to "${state.lines.size} lines"
                        )
                    )
                } else {
                    ToolHero(
                        title = "Ready to check",
                        subtitle = "HTTP, CDN and header analysis",
                        icon = ToolIcons.ShieldCheck,
                        pills = listOf(state.mode.label, state.method.name),
                        gradientStart = MaterialTheme.colorScheme.tertiaryContainer,
                        gradientEnd = MaterialTheme.colorScheme.primaryContainer,
                        onGradient = MaterialTheme.colorScheme.onTertiaryContainer
                    )
                }
            }
        }

        item(key = "check") {
            ScanSectionCard(title = "Check") {
                ScanField(
                    value = state.url,
                    onValueChange = vm::setUrl,
                    label = "URL / host",
                    placeholder = "example.com or https://example.com",
                    keyboardType = KeyboardType.Uri,
                    monospace = true,
                    enabled = !state.running
                )
                ChipGroup(
                    label = "Mode",
                    options = CheckMode.entries.toList(),
                    selected = state.mode,
                    display = { it.label },
                    onSelect = vm::setMode,
                    enabled = !state.running
                )
                if (state.mode == CheckMode.HEADER) {
                    ChipGroup(
                        label = "Method",
                        options = CheckMethod.entries.toList(),
                        selected = state.method,
                        display = { it.name },
                        onSelect = vm::setMethod,
                        enabled = !state.running
                    )
                }
                OptionChips(
                    forceHttp = state.forceHttp,
                    hideHost = state.hideHost,
                    multiIp = state.multiIpResolve,
                    showMultiIp = state.mode == CheckMode.HEADER,
                    enabled = !state.running,
                    onForceHttp = vm::setForceHttp,
                    onHideHost = vm::setHideHost,
                    onMultiIp = vm::setMultiIpResolve
                )
            }
        }

        if (state.lines.isNotEmpty() || state.running) {
            item(key = "output_header") {
                ToolListHeader(
                    title = "Output",
                    count = state.lines.size,
                    action = if (state.lines.isNotEmpty()) {
                        {
                            TextButton(onClick = copyAll) {
                                Icon(
                                    BtxIcons.ContentCopy,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(6.dp))
                                Text("Copy")
                            }
                        }
                    } else {
                        null
                    }
                )
            }
        }

        if (state.lines.isEmpty()) {
            item(key = "empty") {
                ToolEmptyState(
                    icon = ToolIcons.ShieldCheck,
                    title = if (state.running) "Waiting for output\u2026" else "No output yet",
                    message = if (state.running) "Result lines yaha live aayengi."
                    else "URL daalo aur Start check dabao."
                )
            }
        } else {
            item(key = "console") { ConsolePanel(state.lines) }
        }
    }
}

@Composable
private fun ConsolePanel(lines: List<CheckLine>) {
    val shape = MaterialTheme.shapes.large
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f), shape),
        shape = shape,
        color = Color(0xFF0D141F)
    ) {
        SelectionContainer {
            Column(
                modifier = Modifier.fillMaxWidth().padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(3.dp)
            ) {
                lines.forEach { line ->
                    Text(
                        text = line.text,
                        color = Color(line.color or 0xFF000000),
                        fontFamily = FontFamily.Monospace,
                        fontWeight = if (line.bold) FontWeight.Bold else FontWeight.Normal,
                        fontSize = if (line.small) 11.sp else 13.sp,
                        lineHeight = if (line.small) 15.sp else 18.sp
                    )
                }
            }
        }
    }
}

@Composable
private fun <T> ChipGroup(
    label: String,
    options: List<T>,
    selected: T,
    display: (T) -> String,
    onSelect: (T) -> Unit,
    enabled: Boolean
) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        androidx.compose.foundation.layout.Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            options.forEach { opt ->
                FilterChip(
                    selected = opt == selected,
                    onClick = { onSelect(opt) },
                    label = { Text(display(opt)) },
                    enabled = enabled
                )
            }
        }
    }
}

@Composable
private fun OptionChips(
    forceHttp: Boolean,
    hideHost: Boolean,
    multiIp: Boolean,
    showMultiIp: Boolean,
    enabled: Boolean,
    onForceHttp: (Boolean) -> Unit,
    onHideHost: (Boolean) -> Unit,
    onMultiIp: (Boolean) -> Unit
) {
    androidx.compose.foundation.layout.Row(
        modifier = Modifier.horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        FilterChip(
            selected = forceHttp,
            onClick = { onForceHttp(!forceHttp) },
            label = { Text("Force HTTP") },
            enabled = enabled
        )
        FilterChip(
            selected = hideHost,
            onClick = { onHideHost(!hideHost) },
            label = { Text("Hide host") },
            enabled = enabled
        )
        if (showMultiIp) {
            FilterChip(
                selected = multiIp,
                onClick = { onMultiIp(!multiIp) },
                label = { Text("Multi IP") },
                enabled = enabled
            )
        }
    }
}