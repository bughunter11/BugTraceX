package com.bugtracex.app.ui.settings

import android.os.Build
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import com.bugtracex.app.ui.theme.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.bugtracex.app.R
import com.bugtracex.app.ui.theme.AccentPalette
import com.bugtracex.app.ui.theme.ThemePrefs
import com.bugtracex.app.util.ThemeManager

/**
 * Settings v2 - grouped cards (iOS/Material You style), app hero, theme picker tiles.
 * Function signature same hai, isliye SettingsActivity me koi change nahi.
 * Navigation / restart logic SettingsActivity shell me hai.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    onBack: () -> Unit = {},
    onOpenLanguage: () -> Unit = {},
    onOpenHistory: () -> Unit = {},
    onOpenLogs: () -> Unit = {},
    onOpenAbout: () -> Unit = {},
    onThemeChosen: (String) -> Unit = {},
    onDynamicColorChanged: (Boolean) -> Unit = {},
    onAccentChosen: (String) -> Unit = {},
) {
    val context = LocalContext.current
    val themeMode = remember { ThemeManager.getSavedMode(context) }
    var dynamic by remember { mutableStateOf(ThemePrefs.isDynamic(context)) }
    var showThemePicker by remember { mutableStateOf(false) }
    var showAccentPicker by remember { mutableStateOf(false) }
    var accentId by remember { mutableStateOf(ThemePrefs.getAccent(context)) }
    val dynamicActive = dynamic && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
    val versionName = remember {
        runCatching { context.packageManager.getPackageInfo(context.packageName, 0).versionName }
            .getOrNull() ?: "1.0"
    }

    val scheme = MaterialTheme.colorScheme
    val scrollBehavior = TopAppBarDefaults.pinnedScrollBehavior()

    Scaffold(
        modifier = Modifier.nestedScroll(scrollBehavior.nestedScrollConnection),
        containerColor = scheme.surface,
        contentColor = scheme.onSurface,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = stringResource(R.string.settings_title),
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                    )
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = scheme.surface,
                    scrolledContainerColor = com.bugtracex.app.ui.theme.glassBarFill(),
                    titleContentColor = scheme.onSurface,
                    navigationIconContentColor = scheme.onSurface,
                ),
                scrollBehavior = scrollBehavior,
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(20.dp),
        ) {
            AppHeroCard(versionName = versionName, onClick = onOpenAbout)

            SettingsGroup(title = stringResource(R.string.settings_general)) {
                SettingsRow(
                    icon = R.drawable.ic_globe,
                    badge = scheme.primaryContainer to scheme.onPrimaryContainer,
                    title = stringResource(R.string.settings_language),
                    subtitle = stringResource(R.string.settings_language_sub),
                    onClick = onOpenLanguage,
                )
                GroupDivider()
                SettingsRow(
                    icon = R.drawable.ic_theme_palette,
                    badge = scheme.secondaryContainer to scheme.onSecondaryContainer,
                    title = stringResource(R.string.settings_theme),
                    subtitle = ThemeManager.getDisplayName(themeMode),
                    onClick = { showThemePicker = true },
                )
                GroupDivider()
                SettingsRow(
                    icon = R.drawable.ic_accent_color,
                    badge = scheme.primaryContainer to scheme.onPrimaryContainer,
                    title = stringResource(R.string.settings_accent),
                    subtitle = if (dynamicActive) "Wallpaper"
                    else (AccentPalette.find(accentId)?.name ?: "Purple"),
                    onClick = { showAccentPicker = true },
                    trailing = {
                        Box(
                            modifier = Modifier
                                .size(26.dp)
                                .clip(CircleShape)
                                .background(scheme.primary)
                                .border(2.dp, scheme.outlineVariant, CircleShape),
                        )
                        Spacer(Modifier.width(8.dp))
                        Icon(
                            painter = painterResource(R.drawable.ic_chevron_right),
                            contentDescription = null,
                            tint = scheme.onSurfaceVariant,
                            modifier = Modifier.size(22.dp),
                        )
                    },
                )
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    GroupDivider()
                    SettingsRow(
                        icon = R.drawable.ic_theme_system,
                        badge = scheme.tertiaryContainer to scheme.onTertiaryContainer,
                        title = stringResource(R.string.settings_dynamic),
                        subtitle = stringResource(R.string.settings_dynamic_sub),
                        onClick = {
                            dynamic = !dynamic
                            onDynamicColorChanged(dynamic)
                        },
                        trailing = {
                            Switch(
                                checked = dynamic,
                                onCheckedChange = {
                                    dynamic = it
                                    onDynamicColorChanged(it)
                                },
                            )
                        },
                    )
                }
            }

            SettingsGroup(title = stringResource(R.string.settings_data)) {
                SettingsRow(
                    icon = R.drawable.ic_history_clock,
                    badge = scheme.primaryContainer to scheme.onPrimaryContainer,
                    title = stringResource(R.string.settings_history),
                    subtitle = stringResource(R.string.settings_history_sub),
                    onClick = onOpenHistory,
                )
                GroupDivider()
                SettingsRow(
                    icon = R.drawable.ic_app_logger,
                    badge = scheme.secondaryContainer to scheme.onSecondaryContainer,
                    title = stringResource(R.string.settings_logger),
                    subtitle = stringResource(R.string.settings_logger_sub),
                    onClick = onOpenLogs,
                )
            }


            Text(
                "BugTraceX \u00B7 Built with \u2764\uFE0F by RAJ_Maker",
                modifier = Modifier.fillMaxWidth().padding(top = 4.dp, bottom = 12.dp),
                style = MaterialTheme.typography.bodySmall,
                color = scheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
        }
    }

    if (showAccentPicker) {
        AccentPickerSheet(
            selectedId = if (dynamicActive) AccentPalette.ID_WALLPAPER else accentId,
            showWallpaper = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S,
            onDismiss = { showAccentPicker = false },
            onChoose = { id ->
                showAccentPicker = false
                if (id == AccentPalette.ID_WALLPAPER) {
                    if (!dynamicActive) {
                        dynamic = true
                        onDynamicColorChanged(true)
                    }
                } else if (dynamicActive || id != accentId) {
                    accentId = id
                    dynamic = false
                    onAccentChosen(id)
                }
            },
        )
    }

    if (showThemePicker) {
        ThemePickerSheet(
            current = themeMode,
            onDismiss = { showThemePicker = false },
            onChoose = { mode ->
                showThemePicker = false
                if (mode != themeMode) onThemeChosen(mode)
            },
        )
    }
}

// ---------------------------------------------------------------------------------------------
// App hero
// ---------------------------------------------------------------------------------------------

@Composable
private fun AppHeroCard(versionName: String, onClick: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    val on = cs.onPrimaryContainer
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.extraLarge)
            .background(Brush.linearGradient(listOf(cs.primaryContainer, cs.tertiaryContainer)))
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier.padding(18.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Image(
                painter = painterResource(R.drawable.ic_logo_full),
                contentDescription = "BugTraceX logo",
                modifier = Modifier
                    .size(60.dp)
                    .clip(MaterialTheme.shapes.large),
            )
            Spacer(Modifier.width(16.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    "BugTraceX",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = on,
                )
                Text(
                    "Network recon toolkit",
                    style = MaterialTheme.typography.bodyMedium,
                    color = on.copy(alpha = 0.85f),
                )
                Spacer(Modifier.height(8.dp))
                Surface(shape = CircleShape, color = on.copy(alpha = 0.12f)) {
                    Text(
                        "v$versionName",
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
                        style = MaterialTheme.typography.labelMedium,
                        color = on,
                    )
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Grouped list
// ---------------------------------------------------------------------------------------------

@Composable
private fun SettingsGroup(title: String, content: @Composable ColumnScope.() -> Unit) {
    val cs = MaterialTheme.colorScheme
    Column {
        Text(
            text = title,
            modifier = Modifier.padding(start = 8.dp, bottom = 8.dp),
            style = MaterialTheme.typography.labelLarge,
            color = cs.primary,
        )
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = MaterialTheme.shapes.extraLarge,
            colors = CardDefaults.cardColors(containerColor = cs.surfaceContainer),
        ) {
            Column(content = content)
        }
    }
}

@Composable
private fun GroupDivider() {
    HorizontalDivider(
        modifier = Modifier.padding(start = 76.dp, end = 16.dp),
        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f),
    )
}

@Composable
private fun SettingsRow(
    icon: Int,
    badge: Pair<Color, Color>,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
    trailing: @Composable () -> Unit = {
        Icon(
            painter = painterResource(R.drawable.ic_chevron_right),
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(22.dp),
        )
    },
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(44.dp)
                .clip(RoundedCornerShape(14.dp))
                .background(badge.first),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                painter = painterResource(icon),
                contentDescription = null,
                tint = badge.second,
                modifier = Modifier.size(22.dp),
            )
        }
        Spacer(Modifier.width(16.dp))
        Column(Modifier.weight(1f)) {
            Text(
                title,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.Medium,
            )
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.width(8.dp))
        trailing()
    }
}

// ---------------------------------------------------------------------------------------------
// Theme picker
// ---------------------------------------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ThemePickerSheet(
    current: String,
    onDismiss: () -> Unit,
    onChoose: (String) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val options = listOf(
        Triple(ThemeManager.MODE_LIGHT, "Light", R.drawable.ic_theme_light),
        Triple(ThemeManager.MODE_DARK, "Dark", R.drawable.ic_theme_dark),
        Triple(ThemeManager.MODE_SYSTEM, "System", R.drawable.ic_theme_system),
    )
    ModalBottomSheet(
        containerColor = com.bugtracex.app.ui.theme.glassDialogFill(),
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 20.dp).padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Column {
                Text("Choose theme", style = MaterialTheme.typography.titleLarge)
                Text(
                    "App restart hoke naya theme apply hoga",
                    style = MaterialTheme.typography.bodySmall,
                    color = cs.onSurfaceVariant,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                options.forEach { (mode, label, icon) ->
                    ThemeTile(
                        label = label,
                        icon = icon,
                        selected = mode == current,
                        onClick = { onChoose(mode) },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }
}

@Composable
private fun ThemeTile(
    label: String,
    icon: Int,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val cs = MaterialTheme.colorScheme
    val shape = MaterialTheme.shapes.large
    Column(
        modifier = modifier
            .clip(shape)
            .background(if (selected) cs.primaryContainer else cs.surfaceContainerHigh)
            .border(
                width = 2.dp,
                color = if (selected) cs.primary else Color.Transparent,
                shape = shape,
            )
            .clickable(onClick = onClick)
            .padding(vertical = 18.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Box(
            modifier = Modifier
                .size(48.dp)
                .clip(CircleShape)
                .background(
                    if (selected) cs.primary.copy(alpha = 0.16f) else cs.surfaceContainerHighest
                ),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                painter = painterResource(icon),
                contentDescription = null,
                modifier = Modifier.size(24.dp),
                tint = if (selected) cs.onPrimaryContainer else cs.onSurfaceVariant,
            )
        }
        Text(
            text = label,
            style = MaterialTheme.typography.titleSmall,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
            color = if (selected) cs.onPrimaryContainer else cs.onSurface,
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Accent picker
// ---------------------------------------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AccentPickerSheet(
    selectedId: String,
    showWallpaper: Boolean,
    onDismiss: () -> Unit,
    onChoose: (String) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val items = buildList<Triple<String, String, Brush>> {
        if (showWallpaper) {
            add(
                Triple(
                    AccentPalette.ID_WALLPAPER,
                    "Wallpaper",
                    Brush.sweepGradient(
                        listOf(
                            Color(0xFF4285F4),
                            Color(0xFFEA4335),
                            Color(0xFFFBBC05),
                            Color(0xFF34A853),
                            Color(0xFF4285F4),
                        )
                    ),
                )
            )
        }
        AccentPalette.accents.forEach { add(Triple(it.id, it.name, SolidColor(it.seed))) }
    }

    ModalBottomSheet(
        containerColor = com.bugtracex.app.ui.theme.glassDialogFill(),
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 20.dp).padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Column(modifier = Modifier.padding(bottom = 4.dp)) {
                Text("Accent color", style = MaterialTheme.typography.titleLarge)
                Text(
                    "App restart hoke naya color apply hoga",
                    style = MaterialTheme.typography.bodySmall,
                    color = cs.onSurfaceVariant,
                )
            }
            items.chunked(4).forEach { rowItems ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    rowItems.forEach { (id, name, brush) ->
                        AccentSwatch(
                            name = name,
                            brush = brush,
                            selected = id == selectedId,
                            onClick = { onChoose(id) },
                            modifier = Modifier.weight(1f),
                        )
                    }
                    repeat(4 - rowItems.size) { Spacer(Modifier.weight(1f)) }
                }
            }
        }
    }
}

@Composable
private fun AccentSwatch(
    name: String,
    brush: Brush,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val cs = MaterialTheme.colorScheme
    Column(
        modifier = modifier
            .clip(MaterialTheme.shapes.medium)
            .clickable(onClick = onClick)
            .padding(vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Box(
            modifier = Modifier
                .size(52.dp)
                .clip(CircleShape)
                .background(brush)
                .border(
                    width = if (selected) 3.dp else 1.dp,
                    color = if (selected) cs.onSurface else cs.outlineVariant,
                    shape = CircleShape,
                ),
            contentAlignment = Alignment.Center,
        ) {
            if (selected) {
                Text(
                    "\u2713",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = Color.White,
                )
            }
        }
        Text(
            text = name,
            style = MaterialTheme.typography.labelMedium,
            color = if (selected) cs.onSurface else cs.onSurfaceVariant,
            maxLines = 1,
        )
    }
}
