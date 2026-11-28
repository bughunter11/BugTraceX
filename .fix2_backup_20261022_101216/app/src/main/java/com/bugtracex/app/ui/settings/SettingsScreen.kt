package com.bugtracex.app.ui.settings

import android.os.Build
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import com.bugtracex.app.R
import com.bugtracex.app.ui.components.SectionLabel
import com.bugtracex.app.ui.theme.ThemePrefs
import com.bugtracex.app.util.ThemeManager

/**
 * Settings - Language, Theme (picker sheet), Dynamic color, Scan History, App Logger, About.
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
) {
    val context = LocalContext.current
    val themeMode = remember { ThemeManager.getSavedMode(context) }
    var dynamic by remember { mutableStateOf(ThemePrefs.isDynamic(context)) }
    var showThemePicker by remember { mutableStateOf(false) }
    val versionName = remember {
        runCatching { context.packageManager.getPackageInfo(context.packageName, 0).versionName }
            .getOrNull() ?: "1.0"
    }

    val scheme = MaterialTheme.colorScheme

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("Settings")
                        Text(
                            "Preferences \u00B7 Data \u00B7 About",
                            style = MaterialTheme.typography.bodySmall,
                            color = scheme.onSurfaceVariant,
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            SectionLabel("GENERAL")
            SettingsRow(
                icon = R.drawable.ic_globe,
                badge = scheme.primaryContainer to scheme.onPrimaryContainer,
                title = "Language",
                subtitle = "Change app language",
                onClick = onOpenLanguage,
            )
            SettingsRow(
                icon = R.drawable.ic_theme_palette,
                badge = scheme.secondaryContainer to scheme.onSecondaryContainer,
                title = "Theme",
                subtitle = ThemeManager.getDisplayName(themeMode),
                onClick = { showThemePicker = true },
            )
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                SettingsRow(
                    icon = R.drawable.ic_theme_system,
                    badge = scheme.tertiaryContainer to scheme.onTertiaryContainer,
                    title = "Dynamic color",
                    subtitle = "Use wallpaper colors (Android 12+)",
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

            SectionLabel("DATA", Modifier.padding(top = 6.dp))
            SettingsRow(
                icon = R.drawable.ic_history_clock,
                badge = scheme.primaryContainer to scheme.onPrimaryContainer,
                title = "Scan History",
                subtitle = "Past sessions \u00B7 Favorites \u00B7 Export",
                onClick = onOpenHistory,
            )
            SettingsRow(
                icon = R.drawable.ic_app_logger,
                badge = scheme.secondaryContainer to scheme.onSecondaryContainer,
                title = "App Logger",
                subtitle = "View crash and error logs",
                onClick = onOpenLogs,
            )

            SectionLabel("ABOUT", Modifier.padding(top = 6.dp))
            SettingsRow(
                icon = R.drawable.ic_about_info,
                badge = scheme.tertiaryContainer to scheme.onTertiaryContainer,
                title = "About",
                subtitle = "BugTraceX v$versionName",
                onClick = onOpenAbout,
            )

            Text(
                "BugTraceX \u00B7 Built with \u2764\uFE0F by RAJ_Maker",
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                style = MaterialTheme.typography.bodySmall,
                color = scheme.onSurfaceVariant,
                textAlign = androidx.compose.ui.text.style.TextAlign.Center,
            )
        }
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

@OptIn(ExperimentalMaterial3Api::class)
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
    ElevatedCard(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(52.dp)
                    .clip(RoundedCornerShape(16.dp))
                    .background(badge.first),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    painter = painterResource(icon),
                    contentDescription = null,
                    tint = badge.second,
                    modifier = Modifier.size(24.dp),
                )
            }
            Spacer(Modifier.width(16.dp))
            Column(Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(
                    subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            trailing()
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ThemePickerSheet(
    current: String,
    onDismiss: () -> Unit,
    onChoose: (String) -> Unit,
) {
    val options = listOf(
        Triple(ThemeManager.MODE_LIGHT, "Light", R.drawable.ic_theme_light),
        Triple(ThemeManager.MODE_DARK, "Dark", R.drawable.ic_theme_dark),
        Triple(ThemeManager.MODE_SYSTEM, "System Default", R.drawable.ic_theme_system),
    )
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 16.dp).padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                "Choose Theme",
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.padding(start = 4.dp, bottom = 4.dp),
            )
            options.forEach { (mode, label, icon) ->
                val selected = mode == current
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(MaterialTheme.shapes.medium)
                        .background(
                            if (selected) MaterialTheme.colorScheme.primaryContainer
                            else MaterialTheme.colorScheme.surfaceContainer
                        )
                        .clickable { onChoose(mode) }
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        painter = painterResource(icon),
                        contentDescription = null,
                        modifier = Modifier.size(24.dp),
                        tint = if (selected) MaterialTheme.colorScheme.onPrimaryContainer
                        else MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        label,
                        modifier = Modifier.weight(1f).padding(start = 16.dp),
                        style = MaterialTheme.typography.titleMedium,
                    )
                    RadioButton(selected = selected, onClick = { onChoose(mode) })
                }
            }
            TextButton(onClick = onDismiss, modifier = Modifier.align(Alignment.End)) {
                Text("Cancel")
            }
        }
    }
}
