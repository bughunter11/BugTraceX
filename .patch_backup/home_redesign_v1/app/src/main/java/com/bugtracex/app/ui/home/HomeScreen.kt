package com.bugtracex.app.ui.home

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LargeTopAppBar
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.bugtracex.app.R
import com.bugtracex.app.ui.components.SectionLabel
import com.bugtracex.app.ui.components.ToolCard
import com.bugtracex.app.ui.theme.SemanticColors

@OptIn(ExperimentalMaterial3Api::class)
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
    val scrollBehavior = TopAppBarDefaults.exitUntilCollapsedScrollBehavior()

    Scaffold(
        modifier = Modifier.nestedScroll(scrollBehavior.nestedScrollConnection),
        containerColor = cs.background,
        topBar = {
            LargeTopAppBar(
                title = { Text("BugTraceX") },
                actions = {
                    IconButton(onClick = onOpenSettings) {
                        Icon(Icons.Default.Settings, contentDescription = "Settings")
                    }
                },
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
            )
        ) {
            item {
                HeroCard()
                Spacer(Modifier.height(12.dp))
            }

            item {
                AnimatedVisibility(
                    visible = engine.running,
                    enter = expandVertically() + fadeIn(),
                    exit = shrinkVertically() + fadeOut()
                ) {
                    Column {
                        EngineBanner(
                            state = engine,
                            onOpen = onOpenEngine,
                            onTogglePause = onTogglePause
                        )
                        Spacer(Modifier.height(12.dp))
                    }
                }
            }

            item { SectionLabel("Tools") }

            item {
                ToolCard(
                    title = "Host Scanner",
                    subtitle = "CDN · WAF · Real-IP Detection",
                    icon = Icons.Default.Search,
                    badgeContainer = cs.primaryContainer,
                    badgeContent = cs.onPrimaryContainer,
                    onClick = onOpenHostScanner
                )
                Spacer(Modifier.height(12.dp))
            }
            item {
                ToolCard(
                    title = "CIDR Scanner",
                    subtitle = "IP Range · Network Scan",
                    icon = Icons.AutoMirrored.Filled.List,
                    badgeContainer = cs.secondaryContainer,
                    badgeContent = cs.onSecondaryContainer,
                    onClick = onOpenCidrScanner
                )
                Spacer(Modifier.height(12.dp))
            }
            item {
                ToolCard(
                    title = "Host Checker",
                    subtitle = "HTTP · CDN · Header Analysis",
                    icon = Icons.Default.CheckCircle,
                    badgeContainer = cs.tertiaryContainer,
                    badgeContent = cs.onTertiaryContainer,
                    onClick = onOpenHostChecker
                )
                Spacer(Modifier.height(12.dp))
            }
            item {
                ToolCard(
                    title = "Subfinder",
                    subtitle = "Subdomain Enumeration",
                    icon = Icons.Default.Share,
                    badgeContainer = cs.inverseSurface,
                    badgeContent = cs.inverseOnSurface,
                    onClick = onOpenSubfinder
                )
                Spacer(Modifier.height(16.dp))
            }

            item {
                FeatureRow()
                Spacer(Modifier.height(20.dp))
            }

            item { Footer() }
        }
    }
}

@Composable
private fun HeroCard() {
    val cs = MaterialTheme.colorScheme
    Card(
        shape = MaterialTheme.shapes.extraLarge,
        colors = CardDefaults.cardColors(containerColor = Color.Transparent)
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(Brush.linearGradient(listOf(cs.primary, cs.tertiary)))
                .padding(20.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(56.dp)
                        .clip(CircleShape)
                        .background(cs.onPrimary.copy(alpha = 0.18f)),
                    contentAlignment = Alignment.Center
                ) {
                    Image(
                        painter = painterResource(R.drawable.ic_bug_shield),
                        contentDescription = "BugTraceX logo",
                        modifier = Modifier.size(36.dp)
                    )
                }
                Spacer(Modifier.width(16.dp))
                Column {
                    Text(
                        text = "Professional Network Recon",
                        style = MaterialTheme.typography.titleMedium,
                        color = cs.onPrimary
                    )
                    Text(
                        text = "Hosts · IP Ranges · Subdomains",
                        style = MaterialTheme.typography.bodySmall,
                        color = cs.onPrimary.copy(alpha = 0.85f)
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun EngineBanner(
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

    ElevatedCard(
        onClick = onOpen,
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.elevatedCardColors(containerColor = cs.primaryContainer)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .alpha(if (state.paused) 1f else dotAlpha)
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(if (state.paused) cs.outline else SemanticColors.success)
                )
                Spacer(Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (state.paused) "Engine Paused" else "Engine Active",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = cs.onPrimaryContainer
                    )
                    Text(
                        text = "${state.title} · ${state.scanned}/${state.total} · Live: ${state.hits}",
                        style = MaterialTheme.typography.bodySmall,
                        color = cs.onPrimaryContainer.copy(alpha = 0.8f)
                    )
                }
                Button(
                    onClick = onTogglePause,
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 0.dp),
                    modifier = Modifier.height(36.dp)
                ) {
                    Text(
                        text = if (state.paused) "RESUME" else "PAUSE",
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
                trackColor = cs.onPrimaryContainer.copy(alpha = 0.15f)
            )
        }
    }
}

@Composable
private fun FeatureRow() {
    val items = listOf(
        "⚡" to "Lightning\nFast",
        "🪶" to "No Heavy\nLoad",
        "🔒" to "Privacy\nFocused"
    )
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        items.forEach { (emoji, label) ->
            Surface(
                modifier = Modifier.weight(1f),
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.secondaryContainer
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 14.dp, horizontal = 8.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Text(text = emoji, style = MaterialTheme.typography.titleLarge)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = label,
                        textAlign = TextAlign.Center,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSecondaryContainer
                    )
                }
            }
        }
    }
}

@Composable
private fun Footer() {
    Column(
        modifier = Modifier.fillMaxWidth(),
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
            color = MaterialTheme.colorScheme.outline,
            textAlign = TextAlign.Center
        )
    }
}
