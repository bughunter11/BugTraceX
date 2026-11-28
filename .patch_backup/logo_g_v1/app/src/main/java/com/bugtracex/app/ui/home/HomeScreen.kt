@file:OptIn(ExperimentalMaterial3Api::class)

package com.bugtracex.app.ui.home

import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.TopAppBarScrollBehavior
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.bugtracex.app.R

/**
 * Home screen - Material 3 / dynamic color.
 *
 * Sab colors sirf MaterialTheme.colorScheme ke roles se aate hain (container + onContainer
 * pairs), isliye light, dark aur wallpaper-based dynamic color teeno me text readable rehta hai.
 * Koi hard-coded text color nahi hai.
 */
@Composable
fun HomeScreen(
    engine: EngineState,
    onOpenHostScanner: () -> Unit,
    onOpenCidrScanner: () -> Unit,
    onOpenHostChecker: () -> Unit,
    onOpenSubfinder: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenEngine: () -> Unit,
    onTogglePause: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val scrollBehavior = TopAppBarDefaults.pinnedScrollBehavior()

    Scaffold(
        modifier = Modifier.nestedScroll(scrollBehavior.nestedScrollConnection),
        containerColor = cs.background,
        contentColor = cs.onBackground,
        topBar = {
            HomeTopBar(
                onOpenSettings = onOpenSettings,
                scrollBehavior = scrollBehavior
            )
        }
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(
                start = 16.dp,
                end = 16.dp,
                top = padding.calculateTopPadding() + 8.dp,
                bottom = padding.calculateBottomPadding() + 24.dp
            ),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item { HeroCard() }

            item {
                Column(modifier = Modifier.animateContentSize()) {
                    if (engine.running) {
                        EngineActiveCard(
                            state = engine,
                            onOpen = onOpenEngine,
                            onTogglePause = onTogglePause
                        )
                    } else {
                        EngineIdleCard()
                    }
                }
            }

            item { SectionHeader("Tools") }

            item {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    ToolTile(
                        title = "Host Scanner",
                        subtitle = "CDN · WAF · Real-IP Detection",
                        icon = Icons.Default.Search,
                        badgeContainer = cs.primaryContainer,
                        badgeContent = cs.onPrimaryContainer,
                        onClick = onOpenHostScanner,
                        modifier = Modifier.weight(1f)
                    )
                    ToolTile(
                        title = "CIDR Scanner",
                        subtitle = "IP Range · Network Scan",
                        icon = Icons.AutoMirrored.Filled.List,
                        badgeContainer = cs.secondaryContainer,
                        badgeContent = cs.onSecondaryContainer,
                        onClick = onOpenCidrScanner,
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            item {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    ToolTile(
                        title = "Host Checker",
                        subtitle = "HTTP · CDN · Header Analysis",
                        icon = Icons.Default.CheckCircle,
                        badgeContainer = cs.tertiaryContainer,
                        badgeContent = cs.onTertiaryContainer,
                        onClick = onOpenHostChecker,
                        modifier = Modifier.weight(1f)
                    )
                    ToolTile(
                        title = "Subfinder",
                        subtitle = "Subdomain Enumeration",
                        icon = Icons.Default.Share,
                        badgeContainer = cs.inverseSurface,
                        badgeContent = cs.inverseOnSurface,
                        onClick = onOpenSubfinder,
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            item { Footer() }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Top bar (header) - logo + app name + tagline, settings action
// ---------------------------------------------------------------------------------------------

@Composable
private fun HomeTopBar(
    onOpenSettings: () -> Unit,
    scrollBehavior: TopAppBarScrollBehavior
) {
    val cs = MaterialTheme.colorScheme
    TopAppBar(
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                LogoBadge(size = 40.dp)
                Spacer(Modifier.width(12.dp))
                Column {
                    Text(
                        text = "BugTraceX",
                        style = MaterialTheme.typography.titleLarge,
                        color = cs.onSurface,
                        maxLines = 1
                    )
                    Text(
                        text = "Network recon toolkit",
                        style = MaterialTheme.typography.labelMedium,
                        color = cs.onSurfaceVariant,
                        maxLines = 1
                    )
                }
            }
        },
        actions = {
            FilledTonalIconButton(onClick = onOpenSettings) {
                Icon(Icons.Default.Settings, contentDescription = "Settings")
            }
            Spacer(Modifier.width(8.dp))
        },
        colors = TopAppBarDefaults.topAppBarColors(
            containerColor = cs.background,
            scrolledContainerColor = cs.surfaceContainer,
            titleContentColor = cs.onSurface
        ),
        scrollBehavior = scrollBehavior
    )
}

@Composable
private fun LogoBadge(size: Dp, modifier: Modifier = Modifier) {
    val cs = MaterialTheme.colorScheme
    Box(
        modifier = modifier
            .size(size)
            .clip(MaterialTheme.shapes.medium)
            .background(cs.primaryContainer),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            painter = painterResource(R.drawable.ic_logo_mark),
            contentDescription = "BugTraceX logo",
            tint = cs.onPrimaryContainer,
            modifier = Modifier.size(size * 0.72f)
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Hero
// ---------------------------------------------------------------------------------------------

@Composable
private fun HeroCard() {
    val cs = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.extraLarge,
        color = cs.primaryContainer,
        contentColor = cs.onPrimaryContainer
    ) {
        Box {
            // Soft watermark logo (decoration only)
            Icon(
                painter = painterResource(R.drawable.ic_logo_mark),
                contentDescription = null,
                tint = cs.onPrimaryContainer.copy(alpha = 0.08f),
                modifier = Modifier
                    .align(Alignment.TopEnd)
                    .offset(x = 40.dp, y = (-28).dp)
                    .size(190.dp)
            )
            Column(modifier = Modifier.padding(20.dp)) {
                Text(
                    text = "Professional Network Recon",
                    style = MaterialTheme.typography.titleLarge,
                    color = cs.onPrimaryContainer
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Hosts · IP Ranges · Subdomains",
                    style = MaterialTheme.typography.bodyMedium,
                    color = cs.onPrimaryContainer.copy(alpha = 0.85f)
                )
                Spacer(Modifier.height(16.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    HeroPill("Fast")
                    HeroPill("Lightweight")
                    HeroPill("Private")
                }
            }
        }
    }
}

@Composable
private fun HeroPill(text: String) {
    val onContainer = MaterialTheme.colorScheme.onPrimaryContainer
    Surface(
        shape = CircleShape,
        color = onContainer.copy(alpha = 0.10f)
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
            style = MaterialTheme.typography.labelMedium,
            color = onContainer
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Engine status
// ---------------------------------------------------------------------------------------------

@Composable
private fun EngineActiveCard(
    state: EngineState,
    onOpen: () -> Unit,
    onTogglePause: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val pulse = rememberInfiniteTransition(label = "pulse")
    val dotAlpha by pulse.animateFloat(
        initialValue = 0.3f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(900), RepeatMode.Reverse),
        label = "dotAlpha"
    )

    Card(
        onClick = onOpen,
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(
            containerColor = cs.secondaryContainer,
            contentColor = cs.onSecondaryContainer
        )
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .alpha(if (state.paused) 1f else dotAlpha)
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(if (state.paused) cs.outline else cs.primary)
                )
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (state.paused) "Engine paused" else "Engine active",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = cs.onSecondaryContainer
                    )
                    Text(
                        text = "${state.title} · ${state.scanned}/${state.total} · Live: ${state.hits}",
                        style = MaterialTheme.typography.bodySmall,
                        color = cs.onSecondaryContainer.copy(alpha = 0.8f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.width(8.dp))
                Button(
                    onClick = onTogglePause,
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 0.dp),
                    modifier = Modifier.height(36.dp)
                ) {
                    Text(
                        text = if (state.paused) "Resume" else "Pause",
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
            LinearProgressIndicator(
                progress = { state.progress },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(6.dp)
                    .clip(CircleShape),
                color = cs.primary,
                trackColor = cs.onSecondaryContainer.copy(alpha = 0.15f)
            )
        }
    }
}

@Composable
private fun EngineIdleCard() {
    val cs = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = cs.surfaceContainerHigh,
        contentColor = cs.onSurface
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(10.dp)
                    .clip(CircleShape)
                    .background(cs.outline)
            )
            Spacer(Modifier.width(12.dp))
            Column {
                Text(
                    text = "Engine idle",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = cs.onSurface
                )
                Text(
                    text = "Pick a tool below to start scanning",
                    style = MaterialTheme.typography.bodySmall,
                    color = cs.onSurfaceVariant
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------------------------

@Composable
private fun SectionHeader(text: String) {
    Text(
        text = text,
        modifier = Modifier.padding(start = 4.dp, top = 4.dp),
        style = MaterialTheme.typography.labelLarge,
        color = MaterialTheme.colorScheme.primary
    )
}

@Composable
private fun ToolTile(
    title: String,
    subtitle: String,
    icon: ImageVector,
    badgeContainer: Color,
    badgeContent: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val cs = MaterialTheme.colorScheme
    Card(
        onClick = onClick,
        modifier = modifier.height(160.dp),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(
            containerColor = cs.surfaceContainerHigh,
            contentColor = cs.onSurface
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(16.dp),
            verticalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.Top
            ) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(MaterialTheme.shapes.medium)
                        .background(badgeContainer),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(imageVector = icon, contentDescription = null, tint = badgeContent)
                }
                Icon(
                    imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                    contentDescription = null,
                    tint = cs.onSurfaceVariant
                )
            }
            Column {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    color = cs.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = cs.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Footer
// ---------------------------------------------------------------------------------------------

@Composable
private fun Footer() {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text = "Built for Professionals · Made with ❤️ in India",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = "by RAJ_Maker · @BugTraceX",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.8f),
            textAlign = TextAlign.Center
        )
    }
}
