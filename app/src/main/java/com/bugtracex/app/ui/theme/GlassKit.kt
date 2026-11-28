package com.bugtracex.app.ui.theme

// GLASSKIT: BugTraceX ka liquid-glass look. Ek hi file, poori app par lagta hai.
//  - glassScheme(): background/surface transparent, cards frosted (translucent) -> peeche ka backdrop dikhta hai
//  - LiquidBackdrop(): behte glass ribbons + halke bulbule (sirf draw phase me chalta hai)
//  - Card / ElevatedCard: material3 jaise hi, bas default me glass kinara (rim) aur 0 elevation
//  - GlassSurface / GlassButton / ...: update dialog aur baaki naye UI ke liye
//  - glassDialogFill(): dialog / sheet ke liye lagbhag opaque frosted rang (padhne layak)

import android.provider.Settings
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonColors
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CardColors
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CardElevation
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.TextButton
import androidx.compose.material3.contentColorFor
import androidx.compose.runtime.Composable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin

/* ============================== THEME LOCALS + SCHEME ============================== */

/** Asli (opaque) color scheme: dialog / sheet fill isi se banta hai. */
internal val LocalGlassBase = compositionLocalOf<ColorScheme?> { null }
internal val LocalGlassDark = compositionLocalOf { true }

/**
 * Scheme ko glass scheme banata hai. background + surface = transparent (screen ke peeche backdrop dikhe),
 * container colors = "frost": dark me halki safedi, light me dudhiya safedi (translucent).
 * Error / primary / tertiary containers opaque hi rehte hain.
 */
internal fun glassScheme(base: ColorScheme, dark: Boolean): ColorScheme {
    val tint = lerp(Color.White, base.primary, if (dark) 0.14f else 0.06f)
    fun g(a: Float) = tint.copy(alpha = a)
    return if (dark) {
        base.copy(
            background = Color.Transparent,
            surface = Color.Transparent,
            surfaceContainerLowest = g(0.035f),
            surfaceContainerLow = g(0.06f),
            surfaceContainer = g(0.085f),
            surfaceContainerHigh = g(0.105f),
            surfaceContainerHighest = g(0.16f),
            surfaceVariant = g(0.13f),
            secondaryContainer = base.primary.copy(alpha = 0.30f),
        )
    } else {
        base.copy(
            background = Color.Transparent,
            surface = Color.Transparent,
            surfaceContainerLowest = g(0.34f),
            surfaceContainerLow = g(0.44f),
            surfaceContainer = g(0.50f),
            surfaceContainerHigh = g(0.56f),
            surfaceContainerHighest = g(0.68f),
            surfaceVariant = g(0.52f),
            secondaryContainer = base.primary.copy(alpha = 0.22f),
        )
    }
}

/* ============================== BACKDROP (ribbons + bubbles) ============================== */

private class Ribbon(
    val y: Float,       // screen height ka fraction (center line)
    val amp: Float,     // wave ki unchai
    val freq: Float,    // screen par kitni lehren
    val phase: Float,
    val thick: Float,   // ribbon ki motai
    val speed: Int,     // phase ka multiplier
    val a: Color,
    val b: Color,
)

private class Bubble(val x: Float, val y: Float, val r: Float, val speed: Int, val phase: Float)

@Composable
private fun rememberReduceMotion(): Boolean {
    val ctx = LocalContext.current
    return remember {
        runCatching {
            Settings.Global.getFloat(ctx.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f
        }.getOrDefault(false)
    }
}

/** Behte glass ribbons + bulbule. Sirf draw phase me chalta hai (recomposition nahi). */
@Composable
internal fun LiquidBackdrop(
    base: Color,
    accent: Color,
    dark: Boolean,
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit,
) {
    val reduce = rememberReduceMotion()
    val phase = rememberInfiniteTransition(label = "ribbon").animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(48000, easing = LinearEasing), RepeatMode.Restart),
        label = "ribbonPhase",
    )
    val ribbons = remember(accent, dark) {
        val hsv = FloatArray(3)
        android.graphics.Color.colorToHSV(accent.toArgb(), hsv)
        val h = hsv[0]
        fun c(dh: Float, a: Float): Color {
            val hh = (((h + dh) % 360f) + 360f) % 360f
            return if (dark) Color.hsv(hh, 0.78f, 0.95f, a.coerceIn(0f, 1f))
            else Color.hsv(hh, 0.42f, 1f, (a * 1.15f).coerceIn(0f, 1f))
        }
        listOf(
            Ribbon(0.20f, 0.060f, 1.3f, 0.00f, 0.20f, 1, c(0f, 0.40f), c(48f, 0.05f)),
            Ribbon(0.52f, 0.075f, 0.9f, 0.37f, 0.24f, 1, c(-58f, 0.30f), c(150f, 0.04f)),
            Ribbon(0.84f, 0.055f, 1.6f, 0.71f, 0.20f, 2, c(48f, 0.28f), c(0f, 0.04f)),
        )
    }
    val bubbles = remember {
        listOf(
            Bubble(0.14f, 0.30f, 0.050f, 1, 0.00f),
            Bubble(0.82f, 0.18f, 0.034f, 1, 0.30f),
            Bubble(0.70f, 0.62f, 0.070f, 2, 0.55f),
            Bubble(0.24f, 0.74f, 0.040f, 1, 0.80f),
            Bubble(0.90f, 0.88f, 0.046f, 1, 0.15f),
        )
    }
    Box(
        modifier = modifier
            .fillMaxSize()
            .background(base)
            .drawBehind {
                val w = size.width
                val h = size.height
                if (w <= 0f || h <= 0f) return@drawBehind
                val t = if (reduce) 0.1f else phase.value
                val tau = 2f * PI.toFloat()
                for (r in ribbons) {
                    val a0 = (t * r.speed + r.phase) * tau
                    val p = Path()
                    val steps = 28
                    for (i in 0..steps) {
                        val x = w * i / steps
                        val y = h * (r.y + r.amp * sin(x / w * r.freq * tau + a0))
                        if (i == 0) p.moveTo(x, y) else p.lineTo(x, y)
                    }
                    for (i in steps downTo 0) {
                        val x = w * i / steps
                        val y = h * (r.y + r.thick + r.amp * 0.8f * sin(x / w * r.freq * tau + a0 + 0.9f))
                        p.lineTo(x, y)
                    }
                    p.close()
                    drawPath(
                        p,
                        Brush.horizontalGradient(
                            listOf(r.a, r.b, r.a.copy(alpha = r.a.alpha * 0.6f)),
                            startX = 0f,
                            endX = w,
                        ),
                    )
                }
                val ring = if (dark) 0.16f else 0.55f
                for (b in bubbles) {
                    val a = (t * b.speed + b.phase) * tau
                    val cx = w * (b.x + 0.03f * sin(a))
                    val cy = h * (b.y + 0.05f * cos(a))
                    val rad = min(w, h) * b.r * 1.6f
                    drawCircle(color = Color.White.copy(alpha = ring * 0.30f), radius = rad, center = Offset(cx, cy))
                    drawCircle(
                        color = Color.White.copy(alpha = ring),
                        radius = rad,
                        center = Offset(cx, cy),
                        style = Stroke(width = 1.dp.toPx()),
                    )
                    drawCircle(
                        color = Color.White.copy(alpha = ring * 1.8f),
                        radius = rad * 0.16f,
                        center = Offset(cx - rad * 0.38f, cy - rad * 0.40f),
                    )
                }
            },
        propagateMinConstraints = true,
        content = content,
    )
}

/* ============================== GLASS FILLS + RIM ============================== */

/** Patla glass kinara: upar safed chamak, neeche accent ki halki jhalak. */
@Composable
internal fun glassRimStroke(): BorderStroke {
    val dark = LocalGlassDark.current
    val primary = MaterialTheme.colorScheme.primary
    return BorderStroke(
        1.dp,
        Brush.verticalGradient(
            listOf(
                Color.White.copy(alpha = if (dark) 0.26f else 0.75f),
                primary.copy(alpha = if (dark) 0.16f else 0.22f),
            )
        ),
    )
}

@Composable
private fun glassFill(alpha: Float): Color {
    val base = LocalGlassBase.current ?: MaterialTheme.colorScheme
    val dark = LocalGlassDark.current
    return lerp(base.surface, base.primary, if (dark) 0.12f else 0.05f).copy(alpha = alpha)
}

/** Dialog / bottom sheet ka fill: lagbhag opaque frosted, taaki text hamesha padha jaye. */
@Composable
fun glassDialogFill(): Color = glassFill(0.96f)

/** Scrolled top bar ka fill (content neeche se guzre to bar ke piche text na dikhe). */
@Composable
fun glassBarFill(): Color = glassFill(0.90f)

/* ============================== GLASS COMPONENTS ============================== */

@Composable
fun GlassSurface(
    modifier: Modifier = Modifier,
    shape: Shape = RoundedCornerShape(0.dp),
    color: Color = MaterialTheme.colorScheme.surfaceContainer,
    contentColor: Color = contentColorFor(color),
    shadowElevation: Dp = 0.dp,
    content: @Composable () -> Unit,
) {
    Surface(
        modifier = modifier,
        shape = shape,
        color = color,
        contentColor = contentColor,
        shadowElevation = shadowElevation,
        border = if (color.alpha == 0f) null else glassRimStroke(),
        content = content,
    )
}

@Composable
fun GlassButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    shape: Shape = CircleShape,
    colors: ButtonColors = ButtonDefaults.buttonColors(),
    contentPadding: PaddingValues = ButtonDefaults.ContentPadding,
    interactionSource: MutableInteractionSource? = null,
    content: @Composable RowScope.() -> Unit,
) {
    Button(
        onClick = onClick,
        modifier = modifier,
        enabled = enabled,
        shape = shape,
        colors = colors,
        elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp, 0.dp, 0.dp, 0.dp),
        contentPadding = contentPadding,
        interactionSource = interactionSource ?: remember { MutableInteractionSource() },
        content = content,
    )
}

@Composable
fun GlassTonalButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    shape: Shape = CircleShape,
    content: @Composable RowScope.() -> Unit,
) {
    FilledTonalButton(onClick = onClick, modifier = modifier, enabled = enabled, shape = shape, content = content)
}

@Composable
fun GlassTextButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    contentPadding: PaddingValues = ButtonDefaults.TextButtonContentPadding,
    contentColor: Color = MaterialTheme.colorScheme.primary,
    content: @Composable RowScope.() -> Unit,
) {
    TextButton(
        onClick = onClick,
        modifier = modifier,
        contentPadding = contentPadding,
        colors = ButtonDefaults.textButtonColors(contentColor = contentColor),
        content = content,
    )
}

/* ============================== Card / ElevatedCard (drop-in) ============================== */
// Files me `import androidx.compose.material3.Card` ki jagah `import com.bugtracex.app.ui.theme.Card` lagta hai
// (patch script ye apne aap karti hai). Signature material3 jaisi hi hai.

@Composable
fun Card(
    modifier: Modifier = Modifier,
    shape: Shape = CardDefaults.shape,
    colors: CardColors = CardDefaults.cardColors(),
    elevation: CardElevation = CardDefaults.cardElevation(),
    border: BorderStroke? = glassRimStroke(),
    content: @Composable ColumnScope.() -> Unit,
) {
    androidx.compose.material3.Card(
        modifier = modifier,
        shape = shape,
        colors = colors,
        elevation = elevation,
        border = border,
        content = content,
    )
}

@Composable
fun Card(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    shape: Shape = CardDefaults.shape,
    colors: CardColors = CardDefaults.cardColors(),
    elevation: CardElevation = CardDefaults.cardElevation(),
    border: BorderStroke? = glassRimStroke(),
    interactionSource: MutableInteractionSource? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    androidx.compose.material3.Card(
        onClick = onClick,
        modifier = modifier,
        enabled = enabled,
        shape = shape,
        colors = colors,
        elevation = elevation,
        border = border,
        interactionSource = interactionSource ?: remember { MutableInteractionSource() },
        content = content,
    )
}

@Composable
fun ElevatedCard(
    modifier: Modifier = Modifier,
    shape: Shape = CardDefaults.elevatedShape,
    colors: CardColors = CardDefaults.elevatedCardColors(),
    elevation: CardElevation = CardDefaults.cardElevation(defaultElevation = 0.dp),
    content: @Composable ColumnScope.() -> Unit,
) {
    androidx.compose.material3.Card(
        modifier = modifier,
        shape = shape,
        colors = colors,
        elevation = elevation,
        border = glassRimStroke(),
        content = content,
    )
}

@Composable
fun ElevatedCard(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    shape: Shape = CardDefaults.elevatedShape,
    colors: CardColors = CardDefaults.elevatedCardColors(),
    elevation: CardElevation = CardDefaults.cardElevation(defaultElevation = 0.dp),
    interactionSource: MutableInteractionSource? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    androidx.compose.material3.Card(
        onClick = onClick,
        modifier = modifier,
        enabled = enabled,
        shape = shape,
        colors = colors,
        elevation = elevation,
        border = glassRimStroke(),
        interactionSource = interactionSource ?: remember { MutableInteractionSource() },
        content = content,
    )
}
