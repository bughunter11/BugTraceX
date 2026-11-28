@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)

package com.bugtracex.app.ui.home

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Button
import com.bugtracex.app.ui.theme.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.TopAppBarScrollBehavior
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.bugtracex.app.R
import java.text.NumberFormat
import kotlinx.coroutines.delay

/**
 * Home screen v2 - Material 3, full dynamic color.
 *
 * Har color MaterialTheme.colorScheme ke roles se aata hai (container / onContainer pairs).
 * Android 12+ pe BugTraceXTheme wallpaper se dynamic scheme banata hai, isliye poori screen
 * wallpaper ke saath badalti hai; light, dark aur brand fallback teeno me text readable rehta hai.
 * Koi hard-coded color nahi hai.
 */
@Composable
fun HomeScreen(
    engines: List<EngineState>,
    onOpenHostScanner: () -> Unit,
    onOpenCidrScanner: () -> Unit,
    onOpenHostChecker: () -> Unit,
    onOpenSubfinder: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenEngine: (EngineKind) -> Unit,
    onTogglePause: (EngineKind) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val scrollBehavior = TopAppBarDefaults.pinnedScrollBehavior()

    val tools = listOf(
        Tool(
            title = stringResource(R.string.host_scanner),
            subtitle = stringResource(R.string.tool_host_sub),
            icon = HomeIcons.Radar,
            container = cs.primaryContainer,
            onContainer = cs.onPrimaryContainer,
            onClick = onOpenHostScanner
        ),
        Tool(
            title = stringResource(R.string.cidr_scanner),
            subtitle = stringResource(R.string.tool_cidr_sub),
            icon = HomeIcons.Network,
            container = cs.secondaryContainer,
            onContainer = cs.onSecondaryContainer,
            onClick = onOpenCidrScanner
        ),
        Tool(
            title = stringResource(R.string.tool_checker_title),
            subtitle = stringResource(R.string.tool_checker_sub),
            icon = HomeIcons.ShieldCheck,
            container = cs.tertiaryContainer,
            onContainer = cs.onTertiaryContainer,
            onClick = onOpenHostChecker
        ),
        Tool(
            title = stringResource(R.string.tool_subfinder_title),
            subtitle = stringResource(R.string.tool_subfinder_sub),
            icon = HomeIcons.Branch,
            container = cs.surfaceVariant,
            onContainer = cs.onSurfaceVariant,
            onClick = onOpenSubfinder
        )
    )

    Scaffold(
        modifier = Modifier.nestedScroll(scrollBehavior.nestedScrollConnection),
        containerColor = cs.surface,
        contentColor = cs.onSurface,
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
                bottom = padding.calculateBottomPadding() + 28.dp
            ),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            item(key = "hero") {
                Reveal(index = 0) { HeroCard() }
            }
            item(key = "engine") {
                Reveal(index = 1) {
                    EngineSection(
                        engines = engines,
                        onOpen = onOpenEngine,
                        onTogglePause = onTogglePause
                    )
                }
            }
            item(key = "tools_title") {
                Reveal(index = 2) { SectionTitle(stringResource(R.string.tools_title)) }
            }
            itemsIndexed(
                items = tools.chunked(2),
                key = { _, row -> row.first().title }
            ) { index, row ->
                Reveal(index = 3 + index) { ToolRow(row) }
            }
            item(key = "footer") {
                Reveal(index = 5) { Footer() }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Models + small helpers
// ---------------------------------------------------------------------------------------------

private data class Tool(
    val title: String,
    val subtitle: String,
    val icon: ImageVector,
    val container: Color,
    val onContainer: Color,
    val onClick: () -> Unit
)

/** Pehli baar screen khulne par hi fade + slide-up (rememberSaveable, to dobara replay nahi hota). */
@Composable
private fun Reveal(index: Int, content: @Composable () -> Unit) {
    var shown by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        if (!shown) {
            delay(index * 20L)
            shown = true
        }
    }
    AnimatedVisibility(
        visible = shown,
        enter = fadeIn(tween(180)) + slideInVertically(tween(180)) { it / 10 }
    ) {
        content()
    }
}

// ---------------------------------------------------------------------------------------------
// Top bar
// ---------------------------------------------------------------------------------------------

@Composable
private fun HomeTopBar(
    onOpenSettings: () -> Unit,
    scrollBehavior: TopAppBarScrollBehavior
) {
    val cs = MaterialTheme.colorScheme
    TopAppBar(
        title = {
            Column {
                Text(
                    text = "BugTraceX",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = stringResource(R.string.home_subtitle),
                    style = MaterialTheme.typography.bodyMedium,
                    color = cs.onSurfaceVariant,
                    maxLines = 1
                )
            }
        },
        navigationIcon = {
            LogoBadge(
                size = 40.dp,
                modifier = Modifier.padding(start = 16.dp, end = 4.dp)
            )
        },
        actions = {
            FilledTonalIconButton(onClick = onOpenSettings) {
                Icon(Icons.Default.Settings, contentDescription = "Settings")
            }
            Spacer(Modifier.width(8.dp))
        },
        colors = TopAppBarDefaults.topAppBarColors(
            containerColor = cs.surface,
            scrolledContainerColor = com.bugtracex.app.ui.theme.glassBarFill(),
            titleContentColor = cs.onSurface,
            actionIconContentColor = cs.onSurfaceVariant
        ),
        scrollBehavior = scrollBehavior
    )
}

@Composable
private fun LogoBadge(size: Dp, modifier: Modifier = Modifier) {
    Image(
        painter = painterResource(R.drawable.ic_logo_full),
        contentDescription = "BugTraceX logo",
        modifier = modifier
            .size(size)
            .clip(MaterialTheme.shapes.medium)
    )
}

// ---------------------------------------------------------------------------------------------
// Hero
// ---------------------------------------------------------------------------------------------

@Composable
private fun HeroCard() {
    val cs = MaterialTheme.colorScheme
    val on = cs.onPrimaryContainer

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.extraLarge)
            .background(
                Brush.linearGradient(
                    listOf(cs.primaryContainer, lerp(cs.primaryContainer, cs.tertiaryContainer, 0.35f))
                )
            )
    ) {
        RadarMotif(
            color = on,
            modifier = Modifier
                .align(Alignment.TopEnd)
                .offset(x = 44.dp, y = (-28).dp)
                .size(184.dp)
        )
        Column(modifier = Modifier.padding(horizontal = 20.dp, vertical = 22.dp)) {
            Text(
                text = stringResource(R.string.home_hero_title),
                style = MaterialTheme.typography.titleLarge,
                color = on,
                softWrap = false,
                maxLines = 2,
                modifier = Modifier.fillMaxWidth(0.62f)
            )
            Spacer(Modifier.height(8.dp))
            Text(
                text = stringResource(R.string.home_hero_sub),
                style = MaterialTheme.typography.bodyMedium,
                color = on.copy(alpha = 0.85f),
                modifier = Modifier.fillMaxWidth(0.6f)
            )
            Spacer(Modifier.height(18.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                HeroPill(stringResource(R.string.pill_fast), on)
                HeroPill(stringResource(R.string.pill_light), on)
                HeroPill(stringResource(R.string.pill_private), on)
            }
        }
    }
}

@Composable
private fun HeroPill(text: String, onColor: Color) {
    Surface(
        shape = CircleShape,
        color = onColor.copy(alpha = 0.12f)
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
            style = MaterialTheme.typography.labelMedium,
            color = onColor
        )
    }
}

/** Decorative radar: 3 rings + ghoomta sweep + logo mark. Sab ek hi color (alpha ke saath). */
@Composable
private fun RadarMotif(color: Color, modifier: Modifier = Modifier) {
    val transition = rememberInfiniteTransition(label = "radar")
    val angle by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(7000, easing = LinearEasing)),
        label = "radarAngle"
    )
    Box(modifier = modifier, contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val r = size.minDimension / 2f
            val hair = 1.dp.toPx()
            drawCircle(color.copy(alpha = 0.16f), radius = r - hair, style = Stroke(hair))
            drawCircle(color.copy(alpha = 0.12f), radius = r * 0.66f, style = Stroke(hair))
            drawCircle(color.copy(alpha = 0.09f), radius = r * 0.33f, style = Stroke(hair))
            rotate(degrees = angle) {
                drawCircle(
                    brush = Brush.sweepGradient(
                        0f to Color.Transparent,
                        0.72f to Color.Transparent,
                        1f to color.copy(alpha = 0.30f)
                    ),
                    radius = r
                )
            }
        }
        Icon(
            painter = painterResource(R.drawable.ic_logo_mark),
            contentDescription = null,
            tint = color.copy(alpha = 0.9f),
            modifier = Modifier.size(52.dp)
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Engine status
// ---------------------------------------------------------------------------------------------

@Composable
private fun EngineSection(
    engines: List<EngineState>,
    onOpen: (EngineKind) -> Unit,
    onTogglePause: (EngineKind) -> Unit
) {
    AnimatedContent(
        targetState = engines.isNotEmpty(),
        transitionSpec = {
            (fadeIn(tween(220)) togetherWith fadeOut(tween(160)))
                .using(SizeTransform(clip = false))
        },
        label = "engineSection"
    ) { any ->
        if (any) {
            EnginePager(engines = engines, onOpen = onOpen, onTogglePause = onTogglePause)
        } else {
            EngineIdleCard()
        }
    }
}

/** Chal rahe engines (Host / CIDR / Subfinder) ke beech swipe left-right. */
@Composable
private fun EnginePager(
    engines: List<EngineState>,
    onOpen: (EngineKind) -> Unit,
    onTogglePause: (EngineKind) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val count by rememberUpdatedState(engines.size)
    val pagerState = rememberPagerState(pageCount = { count })

    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        HorizontalPager(
            state = pagerState,
            modifier = Modifier.fillMaxWidth(),
            pageSpacing = 12.dp,
            verticalAlignment = Alignment.Top,
            key = { index -> engines.getOrNull(index)?.kind?.ordinal ?: (100 + index) }
        ) { page ->
            val e = engines.getOrNull(page)
            if (e != null) {
                EngineActiveCard(
                    state = e,
                    onOpen = { onOpen(e.kind) },
                    onTogglePause = { onTogglePause(e.kind) }
                )
            }
        }
        if (engines.size > 1) {
            Row(
                modifier = Modifier.padding(top = 10.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                repeat(engines.size) { i ->
                    val selected = pagerState.currentPage == i
                    Box(
                        modifier = Modifier
                            .size(if (selected) 8.dp else 6.dp)
                            .clip(CircleShape)
                            .background(if (selected) cs.primary else cs.outlineVariant)
                    )
                }
            }
        }
    }
}

@Composable
private fun EngineActiveCard(
    state: EngineState,
    onOpen: () -> Unit,
    onTogglePause: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val progress by animateFloatAsState(
        targetValue = state.progress,
        animationSpec = tween(500),
        label = "engineProgress"
    )
    val pulse = rememberInfiniteTransition(label = "pulse")
    val dotAlpha by pulse.animateFloat(
        initialValue = 0.35f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(900), RepeatMode.Reverse),
        label = "dotAlpha"
    )
    val numbers = remember { NumberFormat.getIntegerInstance() }
    val isSub = state.kind == EngineKind.SUBFINDER
    val unitLabel = if (isSub) "domains" else "scanned"
    val hitLabel = if (isSub) "Found" else "Live"

    Card(
        onClick = onOpen,
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.extraLarge,
        colors = CardDefaults.cardColors(
            containerColor = cs.secondaryContainer,
            contentColor = cs.onSecondaryContainer
        )
    ) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(10.dp)
                        .graphicsLayer { alpha = if (state.paused) 1f else dotAlpha }
                        .clip(CircleShape)
                        .background(if (state.paused) cs.outline else cs.primary)
                )
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (state.paused) stringResource(R.string.engine_paused) else stringResource(R.string.engine_active),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = cs.onSecondaryContainer
                    )
                    Text(
                        text = state.title,
                        style = MaterialTheme.typography.bodySmall,
                        color = cs.onSecondaryContainer.copy(alpha = 0.8f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                if (!isSub) {
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = onTogglePause,
                        shape = MaterialTheme.shapes.extraLarge,
                        contentPadding = PaddingValues(horizontal = 18.dp, vertical = 0.dp),
                        modifier = Modifier.height(44.dp)
                    ) {
                        Text(
                            text = if (state.paused) stringResource(R.string.btn_resume) else stringResource(R.string.btn_pause),
                            style = MaterialTheme.typography.labelLarge
                        )
                    }
                }
            }

            Spacer(Modifier.height(16.dp))

            Row(verticalAlignment = Alignment.Bottom) {
                Text(
                    text = "${(progress * 100).toInt()}%",
                    style = MaterialTheme.typography.headlineMedium,
                    color = cs.onSecondaryContainer
                )
                Spacer(Modifier.weight(1f))
                Text(
                    text = "${numbers.format(state.scanned)} / ${numbers.format(state.total)} $unitLabel",
                    style = MaterialTheme.typography.bodySmall,
                    color = cs.onSecondaryContainer.copy(alpha = 0.8f),
                    modifier = Modifier.padding(bottom = 6.dp)
                )
            }

            Spacer(Modifier.height(6.dp))

            LinearProgressIndicator(
                progress = { progress },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(8.dp)
                    .clip(CircleShape),
                color = cs.primary,
                trackColor = cs.onSecondaryContainer.copy(alpha = 0.15f)
            )

            Spacer(Modifier.height(12.dp))

            Row(verticalAlignment = Alignment.CenterVertically) {
                Surface(
                    shape = CircleShape,
                    color = cs.onSecondaryContainer.copy(alpha = 0.12f)
                ) {
                    Text(
                        text = "$hitLabel: ${numbers.format(state.hits)}",
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                        style = MaterialTheme.typography.labelMedium,
                        color = cs.onSecondaryContainer
                    )
                }
                Spacer(Modifier.weight(1f))
                Text(
                    text = stringResource(R.string.tap_to_open),
                    style = MaterialTheme.typography.labelMedium,
                    color = cs.onSecondaryContainer.copy(alpha = 0.7f)
                )
                Icon(
                    imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                    contentDescription = null,
                    tint = cs.onSecondaryContainer.copy(alpha = 0.7f),
                    modifier = Modifier.size(18.dp)
                )
            }
        }
    }
}

@Composable
private fun EngineIdleCard() {
    val cs = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.extraLarge,
        color = cs.surfaceContainerHigh,
        contentColor = cs.onSurface
    ) {
        Row(
            modifier = Modifier.padding(18.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .background(cs.surfaceContainerHighest),
                contentAlignment = Alignment.Center
            ) {
                Box(
                    modifier = Modifier
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(cs.outline)
                )
            }
            Spacer(Modifier.width(14.dp))
            Column {
                Text(
                    text = stringResource(R.string.engine_idle),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = cs.onSurface
                )
                Text(
                    text = stringResource(R.string.engine_idle_sub),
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
private fun SectionTitle(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.titleMedium,
        color = MaterialTheme.colorScheme.onSurface,
        modifier = Modifier.padding(horizontal = 4.dp)
    )
}

@Composable
private fun ToolRow(row: List<Tool>) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min),
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        row.forEach { tool ->
            ToolTile(
                tool = tool,
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
            )
        }
        if (row.size < 2) Spacer(Modifier.weight(1f))
    }
}

@Composable
private fun ToolTile(tool: Tool, modifier: Modifier = Modifier) {
    val cs = MaterialTheme.colorScheme
    Card(
        onClick = tool.onClick,
        modifier = modifier,
        shape = MaterialTheme.shapes.extraLarge,
        colors = CardDefaults.cardColors(
            containerColor = cs.surfaceContainerHigh,
            contentColor = cs.onSurface
        )
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(48.dp)
                        .clip(MaterialTheme.shapes.medium)
                        .background(tool.container),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = tool.icon,
                        contentDescription = null,
                        tint = tool.onContainer,
                        modifier = Modifier.size(26.dp)
                    )
                }
                Spacer(Modifier.weight(1f))
                Icon(
                    imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                    contentDescription = null,
                    tint = cs.onSurfaceVariant
                )
            }
            Spacer(Modifier.height(18.dp))
            Text(
                text = tool.title,
                style = MaterialTheme.typography.titleMedium,
                color = cs.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = tool.subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = cs.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun Footer() {
    Text(
        text = stringResource(R.string.footer_auth),
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = TextAlign.Center,
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 6.dp, start = 12.dp, end = 12.dp)
    )
}

// ---------------------------------------------------------------------------------------------
// Icons (24dp, stroke style) - material-icons-extended ki jagah chhote custom paths
// ---------------------------------------------------------------------------------------------

private object HomeIcons {
    private fun stroke(name: String, path: String): ImageVector =
        ImageVector.Builder(
            name = name,
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f
        ).addPath(
            pathData = PathParser().parsePathString(path).toNodes(),
            fill = null,
            stroke = SolidColor(Color.Black),
            strokeLineWidth = 2f,
            strokeLineCap = StrokeCap.Round,
            strokeLineJoin = StrokeJoin.Round
        ).build()

    val Radar: ImageVector by lazy {
        stroke(
            "Radar",
            "M12,3a9,9 0 1,0 0,18a9,9 0 1,0 0,-18z " +
                "M12,7.5a4.5,4.5 0 1,0 0,9a4.5,4.5 0 1,0 0,-9z " +
                "M12,12L18.5,5.5"
        )
    }

    val Network: ImageVector by lazy {
        stroke(
            "Network",
            "M6,3.8a2.2,2.2 0 1,0 0,4.4a2.2,2.2 0 1,0 0,-4.4z " +
                "M18,3.8a2.2,2.2 0 1,0 0,4.4a2.2,2.2 0 1,0 0,-4.4z " +
                "M12,15.8a2.2,2.2 0 1,0 0,4.4a2.2,2.2 0 1,0 0,-4.4z " +
                "M8.2,6L15.8,6 M7,8L11,16 M17,8L13,16"
        )
    }

    val ShieldCheck: ImageVector by lazy {
        stroke(
            "ShieldCheck",
            "M12,3L20,6L20,12C20,17 16.5,20 12,21C7.5,20 4,17 4,12L4,6z " +
                "M8.5,12L11,14.5L15.5,9.5"
        )
    }

    val Branch: ImageVector by lazy {
        stroke(
            "Branch",
            "M6,3.3a2.2,2.2 0 1,0 0,4.4a2.2,2.2 0 1,0 0,-4.4z " +
                "M6,16.3a2.2,2.2 0 1,0 0,4.4a2.2,2.2 0 1,0 0,-4.4z " +
                "M18,9.8a2.2,2.2 0 1,0 0,4.4a2.2,2.2 0 1,0 0,-4.4z " +
                "M6,7.7L6,16.3 M6,12L15.8,12"
        )
    }
}