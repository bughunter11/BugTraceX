@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)

package com.bugtracex.app.ui.scanner

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import com.bugtracex.app.ui.theme.Card
import androidx.compose.material3.CardDefaults
import com.bugtracex.app.ui.theme.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.bugtracex.app.model.ScannerResult
import com.bugtracex.app.R
import com.bugtracex.app.ui.components.StatusChip
import com.bugtracex.app.ui.theme.SemanticColors
import java.text.NumberFormat

// ---------------------------------------------------------------------------------------------
// Icons (custom paths - material-icons-extended ki zarurat nahi)
// ---------------------------------------------------------------------------------------------

internal object ScanIcons {
    private fun build(name: String, path: String, filled: Boolean): ImageVector =
        ImageVector.Builder(
            name = name,
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f
        ).addPath(
            pathData = PathParser().parsePathString(path).toNodes(),
            fill = if (filled) SolidColor(Color.Black) else null,
            stroke = if (filled) null else SolidColor(Color.Black),
            strokeLineWidth = 2f,
            strokeLineCap = StrokeCap.Round,
            strokeLineJoin = StrokeJoin.Round
        ).build()

    val Play: ImageVector by lazy { build("Play", "M8,5L19,12L8,19z", true) }
    val Pause: ImageVector by lazy { build("Pause", "M6,5L10,5L10,19L6,19z M14,5L18,5L18,19L14,19z", true) }
    val Stop: ImageVector by lazy { build("Stop", "M6,6L18,6L18,18L6,18z", true) }

    val Radar: ImageVector by lazy {
        build(
            "Radar",
            "M12,3a9,9 0 1,0 0,18a9,9 0 1,0 0,-18z " +
                "M12,7.5a4.5,4.5 0 1,0 0,9a4.5,4.5 0 1,0 0,-9z " +
                "M12,12L18.5,5.5",
            false
        )
    }

    val Network: ImageVector by lazy {
        build(
            "Network",
            "M6,3.8a2.2,2.2 0 1,0 0,4.4a2.2,2.2 0 1,0 0,-4.4z " +
                "M18,3.8a2.2,2.2 0 1,0 0,4.4a2.2,2.2 0 1,0 0,-4.4z " +
                "M12,15.8a2.2,2.2 0 1,0 0,4.4a2.2,2.2 0 1,0 0,-4.4z " +
                "M8.2,6L15.8,6 M7,8L11,16 M17,8L13,16",
            false
        )
    }

    val File: ImageVector by lazy {
        build(
            "File",
            "M14,3L7,3a2,2 0 0,0 -2,2L5,19a2,2 0 0,0 2,2L17,21a2,2 0 0,0 2,-2L19,8z " +
                "M14,3L14,8L19,8 M9,13L15,13 M9,17L15,17",
            false
        )
    }

    val Shuffle: ImageVector by lazy {
        build(
            "Shuffle",
            "M16,3L21,3L21,8 M4,20L21,3 M21,16L21,21L16,21 M15,15L21,21 M4,4L9,9",
            false
        )
    }

    val Close: ImageVector by lazy { build("Close", "M6,6L18,18 M18,6L6,18", false) }

    val Trash: ImageVector by lazy {
        build(
            "Trash",
            "M4,7L20,7 M10,11L10,17 M14,11L14,17 " +
                "M6,7L7,19a2,2 0 0,0 2,2L15,21a2,2 0 0,0 2,-2L18,7 M9,7L9,4L15,4L15,7",
            false
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Frame: top bar + status (hero / progress) + inputs slot + results + sticky action bar
// ---------------------------------------------------------------------------------------------

@Composable
internal fun ScannerScreenFrame(
    title: String,
    subtitle: String,
    icon: ImageVector,
    pills: List<String>,
    state: ScanUiState,
    snackbarHostState: SnackbarHostState,
    onBack: () -> Unit,
    onStart: () -> Unit,
    onStop: () -> Unit,
    onTogglePause: () -> Unit,
    onClearResults: () -> Unit,
    inputs: LazyListScope.() -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val scrollBehavior = TopAppBarDefaults.pinnedScrollBehavior()
    val results = state.results

    Scaffold(
        modifier = Modifier.nestedScroll(scrollBehavior.nestedScrollConnection),
        containerColor = cs.surface,
        contentColor = cs.onSurface,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = cs.surface,
                    scrolledContainerColor = com.bugtracex.app.ui.theme.glassBarFill(),
                    titleContentColor = cs.onSurface,
                    navigationIconContentColor = cs.onSurface
                ),
                scrollBehavior = scrollBehavior
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            ScanActionBar(
                running = state.running,
                paused = state.paused,
                onStart = onStart,
                onStop = onStop,
                onTogglePause = onTogglePause
            )
        }
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(
                start = 16.dp,
                end = 16.dp,
                top = padding.calculateTopPadding() + 8.dp,
                bottom = padding.calculateBottomPadding() + 16.dp
            ),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item(key = "status") {
                AnimatedContent(targetState = state.running, label = "scanStatus") { running ->
                    if (running) {
                        ScanProgressPanel(state)
                    } else {
                        ScannerHero(
                            title = stringResource(R.string.scan_ready),
                            subtitle = subtitle,
                            icon = icon,
                            pills = pills
                        )
                    }
                }
            }

            inputs()

            if (results.isNotEmpty() || state.running) {
                item(key = "results_header") {
                    ResultsHeader(
                        count = maxOf(results.size, state.live),
                        canClear = !state.running && results.isNotEmpty(),
                        onClear = onClearResults
                    )
                }
            }

            if (results.isEmpty()) {
                item(key = "empty") { EmptyResults(running = state.running) }
            } else {
                items(results, key = { it.uid }) { r ->
                    ScanResultItem(r, Modifier.animateItemPlacement())
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Hero (idle) + progress panel (running)
// ---------------------------------------------------------------------------------------------

@Composable
private fun ScannerHero(
    title: String,
    subtitle: String,
    icon: ImageVector,
    pills: List<String>
) {
    val cs = MaterialTheme.colorScheme
    val on = cs.onPrimaryContainer
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.large)
            .background(Brush.linearGradient(listOf(cs.primaryContainer, cs.tertiaryContainer)))
    ) {
        // Decorative rings - hero ko signature depth dete hain, on-tone aur shaant.
        Canvas(modifier = Modifier.matchParentSize()) {
            val r = size.height * 0.9f
            val hair = 1.dp.toPx()
            repeat(3) { i ->
                drawCircle(
                    color = on.copy(alpha = 0.07f - i * 0.02f),
                    radius = r * (0.45f + i * 0.28f),
                    center = Offset(size.width - r * 0.15f, -r * 0.1f),
                    style = Stroke(hair)
                )
            }
        }
        Row(
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(on.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(icon, contentDescription = null, tint = on, modifier = Modifier.size(24.dp))
            }
            Spacer(Modifier.width(14.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = on,
                    maxLines = 1
                )
                Text(
                    text = if (pills.isEmpty()) subtitle else pills.joinToString("  \u2022  "),
                    style = MaterialTheme.typography.bodySmall,
                    color = on.copy(alpha = 0.8f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun HeroPill(text: String, onColor: Color) {
    Surface(shape = CircleShape, color = onColor.copy(alpha = 0.12f)) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
            style = MaterialTheme.typography.labelMedium,
            color = onColor,
            maxLines = 1
        )
    }
}

@Composable
private fun ScanProgressPanel(state: ScanUiState) {
    val cs = MaterialTheme.colorScheme
    val on = cs.onSecondaryContainer
    val numbers = remember { NumberFormat.getIntegerInstance() }
    val progress by animateFloatAsState(
        targetValue = state.progress,
        animationSpec = tween(400),
        label = "scanProgress"
    )

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.extraLarge,
        colors = CardDefaults.cardColors(containerColor = cs.secondaryContainer, contentColor = on)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (state.paused) stringResource(R.string.scan_state_paused) else stringResource(R.string.scan_state_scanning),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = on
                    )
                    Text(
                        text = "${numbers.format(state.scanned)} / ${numbers.format(state.total)} checked",
                        style = MaterialTheme.typography.bodySmall,
                        color = on.copy(alpha = 0.8f)
                    )
                }
                if (state.total > 0) {
                    Text(
                        text = "${(progress * 100).toInt()}%",
                        style = MaterialTheme.typography.headlineMedium,
                        color = on
                    )
                }
            }

            Spacer(Modifier.height(10.dp))

            if (state.total > 0) {
                LinearProgressIndicator(
                    progress = { progress },
                    modifier = Modifier.fillMaxWidth().height(8.dp).clip(CircleShape),
                    color = cs.primary,
                    trackColor = on.copy(alpha = 0.15f)
                )
            } else {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth().height(8.dp).clip(CircleShape),
                    color = cs.primary,
                    trackColor = on.copy(alpha = 0.15f)
                )
            }

            Spacer(Modifier.height(10.dp))

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MiniStat("Live", numbers.format(state.live), on, Modifier.weight(1f))
                MiniStat(
                    "Speed",
                    if (state.speed > 0) "%.0f/s".format(state.speed) else "\u2014",
                    on,
                    Modifier.weight(1f)
                )
                MiniStat("ETA", formatEta(state.etaSeconds), on, Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun MiniStat(label: String, value: String, color: Color, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        shape = MaterialTheme.shapes.medium,
        color = color.copy(alpha = 0.10f)
    ) {
        Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = color.copy(alpha = 0.75f)
            )
            Text(
                text = value,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = color,
                maxLines = 1
            )
        }
    }
}

private fun formatEta(sec: Long): String = when {
    sec < 0 -> "\u2014"
    sec < 60 -> "${sec}s"
    sec < 3600 -> "${sec / 60}m ${sec % 60}s"
    else -> "${sec / 3600}h ${(sec % 3600) / 60}m"
}

// ---------------------------------------------------------------------------------------------
// Input building blocks
// ---------------------------------------------------------------------------------------------

@Composable
internal fun ScanSectionCard(
    title: String,
    content: @Composable ColumnScope.() -> Unit
) {
    val cs = MaterialTheme.colorScheme
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.extraLarge,
        colors = CardDefaults.cardColors(containerColor = cs.surfaceContainer)
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.labelLarge,
                color = cs.primary
            )
            content()
        }
    }
}

@Composable
internal fun ScanField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    placeholder: String? = null,
    helper: String? = null,
    singleLine: Boolean = true,
    minLines: Int = 1,
    enabled: Boolean = true,
    keyboardType: KeyboardType = KeyboardType.Text,
    monospace: Boolean = false
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = modifier.fillMaxWidth(),
        label = { Text(label) },
        placeholder = placeholder?.let { { Text(it) } },
        supportingText = helper?.let { { Text(it) } },
        singleLine = singleLine,
        minLines = if (singleLine) 1 else minLines,
        maxLines = if (singleLine) 1 else 8,
        enabled = enabled,
        shape = MaterialTheme.shapes.large,
        textStyle = if (monospace) {
            LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace)
        } else {
            LocalTextStyle.current
        },
        keyboardOptions = KeyboardOptions(keyboardType = keyboardType)
    )
}

/** Load / change file + (optional) extra buttons, aur loaded file ka chip-row. */
@Composable
internal fun FilePickerRow(
    hasFile: Boolean,
    fileName: String?,
    enabled: Boolean,
    onPick: () -> Unit,
    onClear: () -> Unit,
    extra: @Composable RowScope.() -> Unit = {}
) {
    val cs = MaterialTheme.colorScheme
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            FilledTonalButton(
                onClick = onPick,
                enabled = enabled,
                contentPadding = PaddingValues(start = 14.dp, end = 18.dp)
            ) {
                Icon(ScanIcons.File, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(if (hasFile) "Change file" else "Load file")
            }
            extra()
        }
        if (hasFile && fileName != null) {
            Surface(
                shape = MaterialTheme.shapes.medium,
                color = cs.surfaceContainerHighest
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(start = 12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        ScanIcons.File,
                        contentDescription = null,
                        tint = cs.primary,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = fileName,
                        modifier = Modifier.weight(1f),
                        style = MaterialTheme.typography.bodyMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    IconButton(onClick = onClear, enabled = enabled) {
                        Icon(
                            ScanIcons.Close,
                            contentDescription = "Clear file",
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
internal fun SwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Spacer(Modifier.width(12.dp))
        Switch(checked = checked, onCheckedChange = onCheckedChange, enabled = enabled)
    }
}

// ---------------------------------------------------------------------------------------------
// Sticky bottom action bar
// ---------------------------------------------------------------------------------------------

@Composable
private fun ScanActionBar(
    running: Boolean,
    paused: Boolean,
    onStart: () -> Unit,
    onStop: () -> Unit,
    onTogglePause: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    Surface(
        color = cs.surfaceContainer,
        tonalElevation = 3.dp,
        shadowElevation = 8.dp
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .windowInsetsPadding(WindowInsets.navigationBars)
                .padding(horizontal = 16.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (running) {
                Button(
                    onClick = onStop,
                    modifier = Modifier.weight(1f).height(52.dp),
                    shape = MaterialTheme.shapes.extraLarge,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = cs.errorContainer,
                        contentColor = cs.onErrorContainer
                    )
                ) {
                    Icon(ScanIcons.Stop, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(stringResource(R.string.btn_stop))
                }
                FilledTonalButton(
                    onClick = onTogglePause,
                    modifier = Modifier.weight(1f).height(52.dp),
                    shape = MaterialTheme.shapes.extraLarge
                ) {
                    Icon(
                        if (paused) ScanIcons.Play else ScanIcons.Pause,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(if (paused) stringResource(R.string.btn_resume) else stringResource(R.string.btn_pause))
                }
            } else {
                Button(
                    onClick = onStart,
                    modifier = Modifier.fillMaxWidth().height(52.dp),
                    shape = MaterialTheme.shapes.extraLarge
                ) {
                    Icon(ScanIcons.Play, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(stringResource(R.string.btn_start_scan), style = MaterialTheme.typography.labelLarge)
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------------------------

@Composable
private fun ResultsHeader(count: Int, canClear: Boolean, onClear: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(stringResource(R.string.results_title), style = MaterialTheme.typography.titleMedium)
        if (count > 0) {
            Spacer(Modifier.width(8.dp))
            TagChip(text = count.toString(), color = cs.primary)
        }
        Spacer(Modifier.weight(1f))
        if (canClear) {
            TextButton(onClick = onClear) {
                Icon(ScanIcons.Trash, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text(stringResource(R.string.btn_clear))
            }
        }
    }
}

@Composable
private fun EmptyResults(running: Boolean) {
    val cs = MaterialTheme.colorScheme
    Column(
        modifier = Modifier.fillMaxWidth().padding(vertical = 14.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Box(
            modifier = Modifier
                .size(64.dp)
                .clip(CircleShape)
                .background(cs.surfaceContainerHigh),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                ScanIcons.Radar,
                contentDescription = null,
                tint = cs.onSurfaceVariant,
                modifier = Modifier.size(30.dp)
            )
        }
        Text(
            text = if (running) "Waiting for hits\u2026" else "No results yet",
            style = MaterialTheme.typography.titleMedium
        )
        Text(
            text = if (running) "Open hosts will show up here live."
            else "Add your targets and tap Start scan.",
            style = MaterialTheme.typography.bodyMedium,
            color = cs.onSurfaceVariant,
            textAlign = TextAlign.Center
        )
    }
}

@Composable
private fun TagChip(text: String, color: Color, modifier: Modifier = Modifier) {
    Surface(modifier = modifier, shape = CircleShape, color = color.copy(alpha = 0.14f)) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color = color,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun ScanResultItem(r: ScannerResult, modifier: Modifier = Modifier) {
    val cs = MaterialTheme.colorScheme
    val accent = SemanticColors.forHttp(r.statusCode)

    ElevatedCard(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.elevatedCardColors(
            containerColor = cs.surfaceContainerLow,
            contentColor = cs.onSurface
        )
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            // Leading status disc - HTTP code ya dash, accent-tinted.
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(CircleShape)
                    .background(accent.copy(alpha = 0.16f)),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = if (r.statusCode > 0) r.statusCode.toString() else "\u2014",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold,
                    color = accent,
                    maxLines = 1
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(3.dp)
            ) {
                Text(
                    text = "${r.target}:${r.port}",
                    style = MaterialTheme.typography.titleSmall,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                SelectionContainer {
                    Text(
                        text = r.ip.ifBlank { "\u2014" },
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = cs.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                if (r.server.isNotBlank() || r.cdn.isNotBlank()) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (r.server.isNotBlank()) {
                            TagChip(
                                text = r.server,
                                color = cs.primary,
                                modifier = Modifier.weight(1f, fill = false)
                            )
                        }
                        if (r.cdn.isNotBlank()) {
                            TagChip(
                                text = "CDN: ${r.cdn}",
                                color = SemanticColors.cdn,
                                modifier = Modifier.weight(1f, fill = false)
                            )
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// 302 skip + Location filter (Host / CIDR dono me)
// ---------------------------------------------------------------------------------------------

/**
 * Toggle ON + text bhara ho => jis host ka response 302 ho aur Location header me ye text mile,
 * wo hide ho jata hai. Baaki sab hosts result me dikhte hain.
 * Dono values ScanViewModel me save hoti hain.
 */
@Composable
internal fun LocationFilterBlock(
    enabled: Boolean,
    text: String,
    locked: Boolean,
    onEnabledChange: (Boolean) -> Unit,
    onTextChange: (String) -> Unit
) {
    SwitchRow(
        title = "Skip 302 by location",
        subtitle = "ON: is location par redirect karne wale hosts hide",
        checked = enabled,
        enabled = !locked,
        onCheckedChange = onEnabledChange
    )
    ScanField(
        value = text,
        onValueChange = onTextChange,
        label = "Filter location",
        placeholder = "jio.com/BalanceExhaust",
        helper = if (enabled && text.isBlank()) "Text khali hai - kuch skip nahi hoga" else null,
        enabled = !locked,
        monospace = true
    )
}