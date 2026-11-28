#!/usr/bin/env python3
"""
patch_bugtracex.py  -  BugTraceX ke liye 2 cheezein ek saath:
  1) Liquid-glass UI (transparent background + frosted cards + behta glass backdrop)
  2) In-app update (GitHub Releases -> download -> verify -> install), Islandify wale updater se port kiya

Chalane ka tarika (BugTraceX project ke root me, jahan app/ folder hai):
    python patch_bugtracex.py                 # sab kuch
    python patch_bugtracex.py --dry-run       # bas dikhao kya badlega
    python patch_bugtracex.py --only glass    # sirf liquid glass
    python patch_bugtracex.py --only update   # sirf updater
    python patch_bugtracex.py --owner NAAM --repo BugTraceX --no-bump

Do baar chalane se kuch nahi bigadta (marker check). Har badli hui file ka backup
.patch_backups/<time>/ me jaata hai.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import time

FILES = {
    'app/src/main/java/com/bugtracex/app/ui/theme/GlassKit.kt': r'''package com.bugtracex.app.ui.theme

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
''',
    'app/src/main/java/com/bugtracex/app/update/UpdateManager.kt': r'''package com.bugtracex.app.update

import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.annotation.StringRes
import androidx.core.content.FileProvider
import com.bugtracex.app.R
import com.bugtracex.app.util.CrashLogger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

// UPDATEKIT: in-app update from GitHub Releases.
// Release rules: tag = "v1.4" (or "1.4"), and the APK must be attached to the release as an asset (.apk).
// PATCHKIT15B: optional line "SHA256: <64 hex>" in the release notes -> the download is verified against it.
// The new APK must have a HIGHER versionCode and the SAME signing key as the installed app (see README > Releasing).
//
// UPDATEUI3 adds:
//  - auto-install: the installer opens by itself when the download is done (app in front)
//  - "Skip this version": no more pop-up for that version (manual check still shows it)
//  - resume: a broken / cancelled download continues from where it stopped (HTTP Range)
//  - background: the dialog can be hidden while the download keeps running
//  - "What's new" welcome after the app was updated (shown once per version)
//  - ETag cache: GitHub answers "304 not modified" (does not count against the API limit),
//    and when the limit is hit the last known release is used instead of an error

object UpdateConfig {
    const val OWNER = "__OWNER__"
    const val REPO = "__REPO__"

    /** false = dialog has a "Later" button, but it comes back every time the app is opened.
     *  true  = no "Later" button, the user must update to get rid of the dialog. */
    const val FORCE_UPDATE = false

    /** Open the installer by itself when the download is finished (only while the app is in front). */
    const val AUTO_INSTALL = true

    /** Do not ask GitHub again within this time when we already know we are up to date. */
    const val RECHECK_MS = 15 * 60 * 1000L

    /** A half-downloaded file older than this is thrown away instead of resumed. */
    const val PART_MAX_AGE_MS = 3L * 24 * 60 * 60 * 1000
}

data class UpdateInfo(
    val version: String,
    val notes: String,
    val apkUrl: String,
    val sizeBytes: Long,
    val sha256: String? = null,
)

/** Shown once after the app was updated. */
data class WhatsNew(val version: String, val notes: String)

sealed interface UpdateState {
    data object Idle : UpdateState
    data object Checking : UpdateState
    data class UpToDate(val version: String) : UpdateState
    data class Available(val info: UpdateInfo) : UpdateState
    /** [resumedFrom] > 0 = this download continued an earlier one from that many bytes. */
    data class Downloading(val info: UpdateInfo, val done: Long, val total: Long, val resumedFrom: Long = 0L) : UpdateState
    data class Ready(val info: UpdateInfo, val file: File) : UpdateState
    /** [info] is null when only the version check failed (no dialog), set when a download failed. */
    data class Failed(val info: UpdateInfo?, @StringRes val reason: Int) : UpdateState
}

private class InvalidApk(@StringRes val reason: Int) : Exception()

private class RateLimited : Exception()

object UpdateManager {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private val _state = MutableStateFlow<UpdateState>(UpdateState.Idle)
    val state: StateFlow<UpdateState> = _state

    /** True after the user taps "Later" / "Hide" / "Skip". Reset every time the app is opened. */
    private val _hidden = MutableStateFlow(false)
    val hidden: StateFlow<Boolean> = _hidden

    /** Set once after an update: what changed in the version the user is now running. */
    private val _welcome = MutableStateFlow<WhatsNew?>(null)
    val welcome: StateFlow<WhatsNew?> = _welcome

    private var job: Job? = null
    private var lastCheck = 0L
    private var waitingForInstallPermission = false
    private var welcomeFetch = false

    /** Set by UpdateHost (app screen visible or not). Android blocks opening the installer from the background. */
    @Volatile
    private var foreground = false

    private const val PREFS = "bugtracex_update"
    private const val K_SKIP = "skip_version"
    private const val K_SEEN = "seen_version"
    private const val K_PENDING_VER = "pending_version"
    private const val K_PENDING_NOTES = "pending_notes"
    private const val K_ETAG = "etag"
    private const val K_BODY = "etag_body"

    /** A line like "SHA256: 3f2a..." (64 hex) in the release notes. The line is hidden from the dialog. */
    private val SHA_LINE = Regex("""(?im)^[^\n]*sha-?256[^\n]*?([0-9a-fA-F]{64})[^\n]*$""")

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun installedVersion(ctx: Context): String =
        runCatching { ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName }.getOrNull() ?: "0"

    private fun sameVersion(a: String, b: String) = !isNewerVersion(a, b) && !isNewerVersion(b, a)

    private val fgTokens = HashSet<Any>()

    /** Each UpdateHost (one per screen) reports here. The app counts as "in front" while any host is started. */
    fun setForeground(token: Any, value: Boolean) {
        synchronized(fgTokens) {
            if (value) fgTokens.add(token) else fgTokens.remove(token)
            foreground = fgTokens.isNotEmpty()
        }
    }

    /** "Install unknown apps" is an Android 8+ (API 26) permission. Android 7 (our minSdk 24) installs without it. */
    fun canInstallApks(ctx: Context): Boolean =
        Build.VERSION.SDK_INT < 26 || ctx.packageManager.canRequestPackageInstalls()

    /** Call when the app is opened. Checks GitHub and brings the dialog back if the user had hidden it. */
    fun onAppOpened(ctx: Context) {
        val app = ctx.applicationContext
        _hidden.value = false
        val s = _state.value
        val busy = s is UpdateState.Checking || s is UpdateState.Downloading
        scope.launch(Dispatchers.IO) { cleanOldFiles(app, keepPart = busy) }

        prepareWelcome(app)

        // The user chose "Skip this version": keep the pop-up away (About tab still shows it)
        if (s is UpdateState.Available && prefs(app).getString(K_SKIP, null) == s.info.version) _hidden.value = true

        val have = s is UpdateState.Available || s is UpdateState.Ready
        val fresh = s is UpdateState.UpToDate && System.currentTimeMillis() - lastCheck < UpdateConfig.RECHECK_MS
        if (!busy && !have && !fresh) checkNow(app, manual = false)
    }

    /** Call when the app comes back to the front (for example from the "install unknown apps" screen). */
    fun onResume(ctx: Context) {
        if (waitingForInstallPermission && _state.value is UpdateState.Ready &&
            canInstallApks(ctx)
        ) install(ctx)
    }

    /** "Later" or "Hide": only closes the dialog. A running download keeps going. */
    fun later() { _hidden.value = true }

    fun showDialog() { _hidden.value = false }

    /** "Skip this version": no pop-up for this version any more. A newer version asks again. */
    fun skipVersion(ctx: Context) {
        val info = when (val s = _state.value) {
            is UpdateState.Available -> s.info
            is UpdateState.Failed -> s.info
            else -> null
        } ?: return
        prefs(ctx).edit().putString(K_SKIP, info.version).apply()
        _hidden.value = true
    }

    /** [manual] = the user tapped "Check for updates" (then the dialog is shown even if it was hidden or skipped). */
    fun checkNow(ctx: Context, manual: Boolean = true) {
        val app = ctx.applicationContext
        val s = _state.value
        if (s is UpdateState.Checking || s is UpdateState.Downloading) return
        _state.value = UpdateState.Checking
        job = scope.launch {
            val current = installedVersion(app)
            val result = withContext(Dispatchers.IO) { runCatching { fetchLatest(app) } }
            lastCheck = System.currentTimeMillis()
            val info = result.getOrNull()
            val failure = result.exceptionOrNull()

            if (welcomeFetch && info != null) {
                welcomeFetch = false
                if (sameVersion(info.version, current) && info.notes.isNotBlank()) {
                    _welcome.value = WhatsNew(current, info.notes)
                } else {
                    markSeen(app)
                }
            }

            when {
                failure is RateLimited -> _state.value = UpdateState.Failed(null, R.string.update_err_rate_limit)
                info == null -> {
                    CrashLogger.logError("update", "version check failed", failure)
                    _state.value = UpdateState.Failed(null, R.string.update_err_network)
                }
                !isNewerVersion(info.version, current) -> _state.value = UpdateState.UpToDate(current)
                info.apkUrl.isEmpty() -> _state.value = UpdateState.Failed(null, R.string.update_err_no_apk)
                else -> {
                    val skipped = prefs(app).getString(K_SKIP, null) == info.version
                    _hidden.value = skipped && !manual
                    if (manual) _hidden.value = false
                    _state.value = UpdateState.Available(info)
                }
            }
        }
    }

    fun download(ctx: Context) {
        val app = ctx.applicationContext
        val info = when (val s = _state.value) {
            is UpdateState.Available -> s.info
            is UpdateState.Failed -> s.info
            else -> null
        } ?: return
        val target = apkFile(app, info.version)
        val part = File(target.parentFile, target.name + ".part")
        val resumeFrom = if (part.exists()) part.length() else 0L

        // Remember the notes so the "What's new" welcome works even when offline after the update
        prefs(app).edit().putString(K_PENDING_VER, info.version).putString(K_PENDING_NOTES, info.notes).apply()

        job?.cancel()
        job = scope.launch {
            _state.value = UpdateState.Downloading(info, resumeFrom, info.sizeBytes, resumeFrom)
            val outcome = withContext(Dispatchers.IO) {
                runCatching {
                    if (apkProblem(app, target, info.sha256) != null) {
                        downloadTo(info, target)
                        val problem = apkProblem(app, target, info.sha256)
                        if (problem != null) {
                            target.delete()
                            throw InvalidApk(problem)
                        }
                    }
                }
            }
            val err = outcome.exceptionOrNull()
            if (err != null && err !is InvalidApk) CrashLogger.logError("update", "download failed", err)
            val result: UpdateState = when {
                err == null -> UpdateState.Ready(info, target)
                err is InvalidApk -> UpdateState.Failed(info, err.reason)
                else -> UpdateState.Failed(info, R.string.update_err_download)
            }
            _state.value = result
            // The user hid the dialog while it was downloading: bring it back with the result
            if (_hidden.value) _hidden.value = false

            if (result is UpdateState.Ready && UpdateConfig.AUTO_INSTALL) {
                delay(700)   // let the "Ready" moment be seen, then open the installer
                if (_state.value is UpdateState.Ready && foreground) install(app)
            }
        }
    }

    /** Stops the download. The half file stays on disk, so the next "Update now" resumes from there. */
    fun cancel() {
        val s = _state.value as? UpdateState.Downloading ?: return
        job?.cancel()
        _state.value = UpdateState.Available(s.info)
    }

    fun install(ctx: Context) {
        val ready = _state.value as? UpdateState.Ready ?: return
        if (!canInstallApks(ctx)) {
            // Android asks the user once: "Allow from this source". We continue in onResume().
            waitingForInstallPermission = true
            val opened = runCatching {
                ctx.startActivity(
                    Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${ctx.packageName}"))
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                )
            }.onFailure { CrashLogger.logError("update", "unknown-sources screen failed", it) }.isSuccess
            if (!opened) {
                waitingForInstallPermission = false
                _state.value = UpdateState.Failed(ready.info, R.string.update_err_install)
            }
            return
        }
        waitingForInstallPermission = false
        val started = runCatching {
            val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.updates", ready.file)
            ctx.startActivity(
                Intent(Intent.ACTION_VIEW)
                    .setDataAndType(uri, "application/vnd.android.package-archive")
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            )
        }.onFailure { CrashLogger.logError("update", "installer intent failed", it) }.isSuccess
        // Retry = download() sees the valid APK on disk and goes straight back to Ready.
        if (!started) _state.value = UpdateState.Failed(ready.info, R.string.update_err_install)
    }

    // ---------------------------------------------------------------- "what's new" after an update

    /** Decides if the welcome sheet is due: the installed version differs from the one we saw last time. */
    private fun prepareWelcome(app: Context) {
        val p = prefs(app)
        val current = installedVersion(app)
        val seen = p.getString(K_SEEN, null)
        if (seen == null) {
            p.edit().putString(K_SEEN, current).apply()   // first run: nothing to show
        } else if (!sameVersion(seen, current) && _welcome.value == null) {
            val pendingVer = p.getString(K_PENDING_VER, null)
            val pendingNotes = p.getString(K_PENDING_NOTES, null).orEmpty()
            if (pendingVer != null && sameVersion(pendingVer, current) && pendingNotes.isNotBlank()) {
                _welcome.value = WhatsNew(current, pendingNotes)
            } else {
                welcomeFetch = true   // updated outside the app: read the notes from GitHub on the next check
            }
        }
    }

    private fun markSeen(app: Context) {
        prefs(app).edit()
            .putString(K_SEEN, installedVersion(app))
            .remove(K_PENDING_VER).remove(K_PENDING_NOTES)
            .apply()
    }

    fun dismissWelcome(ctx: Context) {
        markSeen(ctx.applicationContext)
        _welcome.value = null
    }

    // ---------------------------------------------------------------- network

    private fun parseRelease(text: String): UpdateInfo {
        val json = JSONObject(text)
        var apkUrl = ""
        var size = 0L
        val assets = json.optJSONArray("assets")
        if (assets != null) {
            for (i in 0 until assets.length()) {
                val a = assets.getJSONObject(i)
                if (a.optString("name").endsWith(".apk", ignoreCase = true)) {
                    apkUrl = a.optString("browser_download_url")
                    size = a.optLong("size")
                    break
                }
            }
        }
        val rawNotes = json.optString("body")
        val sha = SHA_LINE.find(rawNotes)?.groupValues?.get(1)?.lowercase()
        return UpdateInfo(
            version = json.optString("tag_name").trimStart('v', 'V'),
            notes = rawNotes.replace(SHA_LINE, "").trim(),
            apkUrl = apkUrl,
            sizeBytes = size,
            sha256 = sha,
        )
    }

    private fun fetchLatest(app: Context): UpdateInfo {
        val p = prefs(app)
        val cachedEtag = p.getString(K_ETAG, null)
        val cachedBody = p.getString(K_BODY, null)
        val url = URL("https://api.github.com/repos/${UpdateConfig.OWNER}/${UpdateConfig.REPO}/releases/latest")
        val conn = url.openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = 10_000
            conn.readTimeout = 15_000
            conn.setRequestProperty("Accept", "application/vnd.github+json")
            conn.setRequestProperty("User-Agent", "BugTraceX-Updater")
            // A 304 answer is free: it does not count against the 60 requests / hour limit
            if (cachedEtag != null && cachedBody != null) conn.setRequestProperty("If-None-Match", cachedEtag)
            val code = conn.responseCode
            if (code == 404) return UpdateInfo("0", "", "", 0L)   // no release published yet
            if (code == 304 && cachedBody != null) return parseRelease(cachedBody)
            if (code == 403 || code == 429) {   // GitHub API rate limit (60 / hour / IP)
                if (cachedBody != null) return parseRelease(cachedBody)   // use the last known release instead of an error
                throw RateLimited()
            }
            if (code != 200) error("HTTP $code")
            val text = conn.inputStream.bufferedReader().use { it.readText() }
            val info = parseRelease(text)   // parse first: never cache something we cannot read
            val etag = conn.getHeaderField("ETag")
            if (etag != null) p.edit().putString(K_ETAG, etag).putString(K_BODY, text).apply()
            return info
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Downloads to "<apk>.part" and renames when complete. If a .part file is already there, only the
     * missing bytes are requested (HTTP Range). A network failure or cancel keeps the .part file.
     */
    private suspend fun downloadTo(info: UpdateInfo, target: File) {
        target.parentFile?.mkdirs()
        val part = File(target.parentFile, target.name + ".part")
        var have = if (part.exists()) part.length() else 0L
        if (info.sizeBytes > 0 && have > info.sizeBytes) {
            part.delete()
            have = 0L
        }
        if (info.sizeBytes > 0 && have == info.sizeBytes) {   // everything was already downloaded
            target.delete()
            if (!part.renameTo(target)) error("rename failed")
            return
        }
        val conn = URL(info.apkUrl).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = 15_000
            conn.readTimeout = 20_000
            conn.setRequestProperty("User-Agent", "BugTraceX-Updater")
            if (have > 0) conn.setRequestProperty("Range", "bytes=$have-")
            val code = conn.responseCode
            if (code == 416) {   // the half file does not fit the server file: start again from zero
                part.delete()
                return downloadTo(info, target)
            }
            val resumed = code == 206 && have > 0
            if (code != 200 && !resumed) error("HTTP $code")
            if (!resumed) have = 0L   // the server sent the whole file (or this is a fresh start)
            val len = conn.contentLengthLong
            val total = if (len > 0) len + have else info.sizeBytes
            var done = have
            var lastEmit = 0L
            _state.value = UpdateState.Downloading(info, done, total, have)
            conn.inputStream.use { input ->
                FileOutputStream(part, resumed).use { out ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        out.write(buf, 0, n)
                        done += n
                        val now = System.currentTimeMillis()
                        if (now - lastEmit > 120) {
                            lastEmit = now
                            currentCoroutineContext().ensureActive()
                            _state.value = UpdateState.Downloading(info, done, total, have)
                        }
                    }
                }
            }
            if (total > 0 && done != total) throw IOException("size mismatch")   // cut connection: .part is kept
            target.delete()
            if (!part.renameTo(target)) error("rename failed")
        } catch (t: Throwable) {
            // Network trouble and cancel keep the bytes we already have; anything else starts clean next time
            if (t !is IOException && t !is CancellationException) part.delete()
            throw t
        } finally {
            conn.disconnect()
        }
    }

    // ---------------------------------------------------------------- files

    private fun updatesDir(ctx: Context) = File(ctx.cacheDir, "updates")

    private fun apkFile(ctx: Context, version: String): File {
        val safe = version.replace(Regex("[^0-9A-Za-z._-]"), "_")
        return File(updatesDir(ctx), "BugTraceX-$safe.apk")
    }

    private fun codeOf(pi: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= 28) pi.longVersionCode
        else @Suppress("DEPRECATION") pi.versionCode.toLong()

    private fun signerSet(pi: PackageInfo): Set<String>? {
        val sigs = if (Build.VERSION.SDK_INT >= 28) pi.signingInfo?.apkContentsSigners
        else @Suppress("DEPRECATION") pi.signatures
        return sigs?.map { it.toCharsString() }?.toSet()?.takeIf { it.isNotEmpty() }
    }

    private fun sha256Of(f: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        f.inputStream().use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    /**
     * null = the file is a complete BugTraceX APK that is newer than the installed one, signed with the
     * same key (and matches the SHA-256 from the release notes, when there is one).
     * Otherwise the string resource that explains what is wrong.
     */
    @StringRes
    private fun apkProblem(ctx: Context, f: File, sha256: String?): Int? {
        if (!f.exists() || f.length() == 0L) return R.string.update_err_invalid
        val pm = ctx.packageManager
        val flags = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
        else @Suppress("DEPRECATION") PackageManager.GET_SIGNATURES
        val archive = pm.getPackageArchiveInfo(f.absolutePath, flags) ?: return R.string.update_err_invalid
        if (archive.packageName != ctx.packageName) return R.string.update_err_invalid
        val installed = runCatching { pm.getPackageInfo(ctx.packageName, flags) }.getOrNull()
        if (installed != null) {
            if (codeOf(archive) <= codeOf(installed)) return R.string.update_err_not_newer
            val a = signerSet(archive)
            val b = signerSet(installed)
            if (a != null && b != null && a != b) return R.string.update_err_signature
        }
        if (sha256 != null && !sha256.equals(sha256Of(f), ignoreCase = true)) return R.string.update_err_checksum
        return null
    }

    /**
     * Removes APKs that are not newer than the installed version any more, and half downloads that are
     * stale (old, or for a version that is not newer). A fresh half download is kept so it can resume.
     */
    private fun cleanOldFiles(ctx: Context, keepPart: Boolean) {
        val files = updatesDir(ctx).listFiles() ?: return
        val installed = installedVersion(ctx)
        for (f in files) {
            when {
                f.name.endsWith(".part") -> {
                    if (keepPart) continue
                    val ver = f.name.removePrefix("BugTraceX-").removeSuffix(".apk.part")
                    val stale = System.currentTimeMillis() - f.lastModified() > UpdateConfig.PART_MAX_AGE_MS
                    if (stale || !isNewerVersion(ver, installed)) f.delete()
                }
                f.name.endsWith(".apk") -> if (apkProblem(ctx, f, null) != null) f.delete()
            }
        }
    }
}
''',
    'app/src/main/java/com/bugtracex/app/update/UpdateUi.kt': r'''package com.bugtracex.app.update


import android.content.Context
import android.content.ContextWrapper
import android.os.SystemClock
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.LinearOutSlowInEasing
import androidx.compose.animation.core.MutableTransitionState
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import com.bugtracex.app.R
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.runtime.mutableIntStateOf
import com.bugtracex.app.ui.theme.Card
import com.bugtracex.app.ui.theme.GlassButton
import com.bugtracex.app.ui.theme.GlassSurface
import com.bugtracex.app.ui.theme.GlassTextButton
import com.bugtracex.app.ui.theme.GlassTonalButton
import com.bugtracex.app.ui.theme.glassDialogFill

// UPDATEUI3 (ported from BugTraceX; BugTraceX glass kit): premium update flow (dialog -> download -> install) + About card.
// Look: the app's own "island" pill is the hero. It morphs: version -> live % -> ready.
// All colors come from MaterialTheme, so it follows Material You / custom accent / AMOLED.
// UpdateManager (logic) is untouched; this file only draws the states.

private const val UPDATE_HAPTICS = true

private const val PH_AVAILABLE = 0
private const val PH_DOWNLOADING = 1
private const val PH_READY = 2
private const val PH_FAILED = 3
private const val PH_WELCOME = 4   // after an update: "you are on the new version"

private val IslandBlack = Color(0xFF0B0B0C)
private val IslandGreen = Color(0xFF30D158)
private val IslandRed = Color(0xFFFF453A)

/**
 * Put this once inside BugTraceXTheme { } of every screen that may show the update dialog.
 * [checkOnOpen] = false for secondary screens (Settings): they only show the dialog, they do not re-check / un-hide it.
 */
@Composable
fun UpdateHost(checkOnOpen: Boolean = true) {
    val ctx = LocalContext.current
    val state by UpdateManager.state.collectAsState()
    val hidden by UpdateManager.hidden.collectAsState()
    val welcome by UpdateManager.welcome.collectAsState()
    val tickState = remember { mutableIntStateOf(0) }
    val tick = tickState.intValue

    LaunchedEffect(checkOnOpen) { if (checkOnOpen) UpdateManager.onAppOpened(ctx) }

    // Android only lets an app open the installer while it is in front; ON_RESUME = back from "install unknown apps"
    DisposableEffect(ctx) {
        val token = Any()
        val lifecycle = ctx.findLifecycleOwner()?.lifecycle
        UpdateManager.setForeground(token, lifecycle?.currentState?.isAtLeast(Lifecycle.State.STARTED) == true)
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_START -> UpdateManager.setForeground(token, true)
                Lifecycle.Event.ON_STOP -> UpdateManager.setForeground(token, false)
                Lifecycle.Event.ON_RESUME -> {
                    tickState.intValue++
                    UpdateManager.onResume(ctx)
                }
                else -> Unit
            }
        }
        lifecycle?.addObserver(observer)
        onDispose {
            lifecycle?.removeObserver(observer)
            UpdateManager.setForeground(token, false)
        }
    }

    val s = state
    val info = when (s) {
        is UpdateState.Available -> s.info
        is UpdateState.Downloading -> s.info
        is UpdateState.Ready -> s.info
        is UpdateState.Failed -> s.info
        else -> null
    }
    val w = welcome
    if (info != null && !hidden) {
        UpdateDialog(info, s, tick)
    } else if (w != null) {
        WelcomeDialog(w)   // only when no update dialog is on screen
    }
}

private tailrec fun Context.findLifecycleOwner(): LifecycleOwner? = when (this) {
    is LifecycleOwner -> this
    is ContextWrapper -> baseContext.findLifecycleOwner()
    else -> null
}

// ====================================================================== dialog

@Composable
private fun UpdateDialog(info: UpdateInfo, s: UpdateState, tick: Int) {
    val ctx = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val cs = MaterialTheme.colorScheme
    val current = remember { UpdateManager.installedVersion(ctx) }
    val force = UpdateConfig.FORCE_UPDATE
    val downloading = s as? UpdateState.Downloading
    val failed = s as? UpdateState.Failed
    val phase = when (s) {
        is UpdateState.Downloading -> PH_DOWNLOADING
        is UpdateState.Ready -> PH_READY
        is UpdateState.Failed -> PH_FAILED
        else -> PH_AVAILABLE
    }
    // tick changes when the app comes back from the "install unknown apps" screen
    val needsPermission = remember(tick, phase) {
        phase == PH_READY && !UpdateManager.canInstallApks(ctx)
    }

    // The old content keeps its last values while it fades out
    val lastDownload = remember { arrayOfNulls<UpdateState.Downloading>(1) }
    if (downloading != null) lastDownload[0] = downloading
    val lastReason = remember { intArrayOf(0) }
    if (failed != null) lastReason[0] = failed.reason
    val fraction = (downloading ?: lastDownload[0])?.let { fractionOf(it) } ?: 0f

    LaunchedEffect(phase) {
        if (UPDATE_HAPTICS) {
            if (phase == PH_READY) haptic.performHapticFeedback(HapticFeedbackType.LongPress)
            if (phase == PH_FAILED) haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        }
    }

    val sections = remember(info.notes) { parseNotes(info.notes) }

    // Back / outside: only "hides" the dialog. A running download keeps going in the background.
    DialogShell(canDismiss = !force, onDismiss = { UpdateManager.later() }) {
        UpdateStage(phase, info.version, fraction)
        Column(
            Modifier.fillMaxWidth().padding(start = 22.dp, end = 22.dp, top = 20.dp, bottom = 14.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            // Title + version change + size
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Crossfade(targetState = phase, label = "updTitle") { p ->
                    Text(
                        stringResource(
                            when (p) {
                                PH_DOWNLOADING -> R.string.update_downloading_label
                                PH_READY -> R.string.update_ready_title
                                PH_FAILED -> R.string.update_failed_title
                                else -> R.string.update_title
                            }
                        ),
                        style = MaterialTheme.typography.titleLarge
                    )
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    InfoChip("v$current", cs.surfaceContainerHighest, cs.onSurfaceVariant)
                    Icon(
                        UpdateGlyph.ArrowForward, null,
                        Modifier.size(16.dp), tint = cs.onSurfaceVariant
                    )
                    InfoChip("v${info.version}", cs.primaryContainer, cs.onPrimaryContainer)
                    if (info.sizeBytes > 0) {
                        InfoChip(formatSize(info.sizeBytes), Color.Transparent, cs.onSurfaceVariant, UpdateGlyph.Download)
                    }
                }
            }

            // Body changes with the phase
            AnimatedContent(
                targetState = phase,
                transitionSpec = { fadeIn(tween(220, delayMillis = 90)) togetherWith fadeOut(tween(90)) },
                modifier = Modifier.fillMaxWidth(),
                label = "updBody"
            ) { p ->
                when (p) {
                    PH_DOWNLOADING -> DownloadBlock(lastDownload[0])
                    PH_READY -> ReadyBlock(needsPermission)
                    PH_FAILED -> Callout(
                        icon = UpdateGlyph.ErrorOutline,
                        container = cs.errorContainer,
                        content = cs.onErrorContainer,
                        text = stringResource(lastReason[0].takeIf { it != 0 } ?: R.string.update_err_download)
                    )
                    else -> NotesBlock(sections, stringResource(R.string.update_body, info.version, current))
                }
            }

            // Actions
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                PrimaryAction(phase) {
                    when (phase) {
                        PH_READY -> UpdateManager.install(ctx)
                        PH_DOWNLOADING -> {}
                        else -> UpdateManager.download(ctx)
                    }
                }
                if (!force) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        when (phase) {
                            PH_DOWNLOADING -> {
                                SecondaryAction(R.string.update_btn_cancel, Modifier.weight(1f)) { UpdateManager.cancel() }
                                SecondaryAction(R.string.update_btn_background, Modifier.weight(1f)) { UpdateManager.later() }
                            }
                            PH_AVAILABLE -> {
                                SecondaryAction(R.string.update_btn_later, Modifier.weight(1f)) { UpdateManager.later() }
                                SecondaryAction(R.string.update_btn_skip, Modifier.weight(1f), muted = true) {
                                    UpdateManager.skipVersion(ctx)
                                }
                            }
                            else -> SecondaryAction(R.string.update_btn_later, Modifier.weight(1f)) { UpdateManager.later() }
                        }
                    }
                } else if (phase == PH_DOWNLOADING) {
                    SecondaryAction(R.string.update_btn_cancel, Modifier.fillMaxWidth()) { UpdateManager.cancel() }
                }
            }
        }
    }
}

/** After an update: the island says "v1.6", with what changed. Shown once per version. */
@Composable
private fun WelcomeDialog(w: WhatsNew) {
    val ctx = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val cs = MaterialTheme.colorScheme
    val sections = remember(w.notes) { parseNotes(w.notes) }
    LaunchedEffect(Unit) {
        if (UPDATE_HAPTICS) haptic.performHapticFeedback(HapticFeedbackType.LongPress)
    }
    DialogShell(canDismiss = true, onDismiss = { UpdateManager.dismissWelcome(ctx) }) {
        UpdateStage(PH_WELCOME, w.version, 1f)
        Column(
            Modifier.fillMaxWidth().padding(start = 22.dp, end = 22.dp, top = 20.dp, bottom = 18.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(stringResource(R.string.update_welcome_title), style = MaterialTheme.typography.titleLarge)
                Text(
                    stringResource(R.string.update_welcome_sub, w.version),
                    style = MaterialTheme.typography.bodyMedium,
                    color = cs.onSurfaceVariant
                )
            }
            if (sections.isNotEmpty()) NotesBlock(sections, "")
            GlassButton(
                onClick = { UpdateManager.dismissWelcome(ctx) },
                shape = CircleShape,
                modifier = Modifier.fillMaxWidth().height(54.dp)
            ) {
                Icon(UpdateGlyph.Check, null, Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text(stringResource(R.string.update_btn_gotit), style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

/** Shared dialog window: spring-in card, no outside-tap dismiss, scrolls on small screens. */
@Composable
private fun DialogShell(canDismiss: Boolean, onDismiss: () -> Unit, content: @Composable () -> Unit) {
    val appear = remember { MutableTransitionState(false).apply { targetState = true } }
    Dialog(
        onDismissRequest = { if (canDismiss) onDismiss() },
        properties = DialogProperties(
            dismissOnBackPress = canDismiss,
            dismissOnClickOutside = false,
            usePlatformDefaultWidth = false
        )
    ) {
        AnimatedVisibility(
            visibleState = appear,
            enter = fadeIn(tween(220)) +
                scaleIn(initialScale = 0.92f, animationSpec = spring(dampingRatio = 0.75f, stiffness = 420f)) +
                slideInVertically(animationSpec = spring(dampingRatio = 0.8f, stiffness = 400f)) { it / 14 },
            exit = fadeOut(tween(120))
        ) {
            GlassSurface(
                shape = RoundedCornerShape(34.dp),
                color = glassDialogFill(),
                shadowElevation = 0.dp,
                modifier = Modifier.padding(horizontal = 20.dp).widthIn(max = 400.dp).fillMaxWidth()
            ) {
                Column(Modifier.verticalScroll(rememberScrollState())) { content() }
            }
        }
    }
}

@Composable
private fun SecondaryAction(@androidx.annotation.StringRes label: Int, modifier: Modifier, muted: Boolean = false, onClick: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    GlassTextButton(
        onClick = onClick,
        modifier = modifier,
        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp),
        contentColor = if (muted) cs.onSurfaceVariant else cs.primary
    ) {
        Text(stringResource(label), maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

// ====================================================================== hero: the island pill

/** Dark "phone screen" stage with the island pill in the middle. Same look as the Home preview card. */
@Composable
private fun UpdateStage(phase: Int, version: String, fraction: Float) {
    val primary = MaterialTheme.colorScheme.primary
    val inf = rememberInfiniteTransition(label = "stageGlow")
    val glow = inf.animateFloat(
        0.25f, 0.55f, infiniteRepeatable(tween(1900, easing = FastOutSlowInEasing), RepeatMode.Reverse), label = "glow"
    )
    Box(
        Modifier
            .fillMaxWidth()
            .height(128.dp)
            .background(Brush.verticalGradient(listOf(primary.copy(alpha = 0.55f), IslandBlack)))
            .drawBehind {
                val c = Offset(size.width / 2f, size.height / 2f)
                val r = size.width * 0.45f
                drawCircle(
                    brush = Brush.radialGradient(listOf(primary.copy(alpha = glow.value), Color.Transparent), center = c, radius = r),
                    radius = r,
                    center = c
                )
            },
        contentAlignment = Alignment.Center
    ) {
        UpdateIsland(phase, version, fraction)
    }
}

@Composable
private fun UpdateIsland(phase: Int, version: String, fraction: Float) {
    val primary = MaterialTheme.colorScheme.primary
    val width by animateDpAsState(
        if (phase == PH_AVAILABLE) 176.dp else 252.dp,
        spring(dampingRatio = 0.78f, stiffness = 380f),
        label = "islandWidth"
    )
    val fill by animateFloatAsState(
        when (phase) {
            PH_DOWNLOADING -> fraction
            PH_READY, PH_WELCOME -> 1f
            else -> 0f
        },
        tween(280, easing = LinearOutSlowInEasing),
        label = "islandFill"
    )
    val shape = RoundedCornerShape(50)
    Box(
        Modifier
            .width(width)
            .height(54.dp)
            .clip(shape)
            .background(IslandBlack)
            .border(1.dp, Color.White.copy(alpha = 0.10f), shape),
        contentAlignment = Alignment.Center
    ) {
        // live fill behind the content
        Box(
            Modifier
                .align(Alignment.CenterStart)
                .fillMaxHeight()
                .fillMaxWidth(fill.coerceIn(0f, 1f))
                .background(Brush.horizontalGradient(listOf(primary.copy(alpha = 0.30f), primary.copy(alpha = 0.62f))))
        )
        AnimatedContent(
            targetState = phase,
            transitionSpec = {
                (fadeIn(tween(220, delayMillis = 60)) + scaleIn(initialScale = 0.9f)) togetherWith fadeOut(tween(110))
            },
            label = "islandContent"
        ) { p ->
            when (p) {
                PH_DOWNLOADING -> IslandDownloading(fraction)
                PH_READY -> IslandReady()
                PH_FAILED -> IslandFailed()
                PH_WELCOME -> IslandWelcome(version)
                else -> IslandIdle(version)
            }
        }
    }
}

@Composable
private fun IslandIdle(version: String) {
    val inf = rememberInfiniteTransition(label = "idle")
    val dot = inf.animateFloat(0.35f, 1f, infiniteRepeatable(tween(900), RepeatMode.Reverse), label = "dot")
    val b1 = inf.animateFloat(0.3f, 1f, infiniteRepeatable(tween(520), RepeatMode.Reverse), label = "bar1")
    val b2 = inf.animateFloat(0.4f, 1f, infiniteRepeatable(tween(680), RepeatMode.Reverse), label = "bar2")
    val b3 = inf.animateFloat(0.25f, 0.9f, infiniteRepeatable(tween(440), RepeatMode.Reverse), label = "bar3")
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(
            Modifier
                .size(10.dp)
                .graphicsLayer { alpha = dot.value }
                .clip(CircleShape)
                .background(IslandGreen)
        )
        Text(
            "v$version",
            color = Color.White,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.Bold
        )
        Row(
            Modifier.height(18.dp),
            horizontalArrangement = Arrangement.spacedBy(3.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            listOf(b1, b2, b3).forEach { v ->
                Box(
                    Modifier
                        .width(3.dp)
                        .height(18.dp)
                        .graphicsLayer { scaleY = v.value }
                        .clip(RoundedCornerShape(2.dp))
                        .background(Color.White)
                )
            }
        }
    }
}

@Composable
private fun IslandDownloading(fraction: Float) {
    val inf = rememberInfiniteTransition(label = "dl")
    val bounce = inf.animateFloat(-2.5f, 2.5f, infiniteRepeatable(tween(650, easing = FastOutSlowInEasing), RepeatMode.Reverse), label = "bounce")
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Icon(
            UpdateGlyph.Download, null, tint = Color.White,
            modifier = Modifier.size(20.dp).graphicsLayer { translationY = bounce.value.dp.toPx() }
        )
        Text(
            "${(fraction * 100).toInt()}%",
            color = Color.White,
            style = MaterialTheme.typography.titleMedium
        )
    }
}

@Composable
private fun IslandReady() {
    val pop = remember { androidx.compose.animation.core.Animatable(0f) }
    LaunchedEffect(Unit) { pop.animateTo(1f, spring(dampingRatio = 0.45f, stiffness = 380f)) }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Icon(
            UpdateGlyph.CheckCircle, null, tint = IslandGreen,
            modifier = Modifier.size(22.dp).graphicsLayer { scaleX = pop.value; scaleY = pop.value }
        )
        Text(
            stringResource(R.string.update_ready_title),
            color = Color.White,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.Bold
        )
    }
}

@Composable
private fun IslandWelcome(version: String) {
    val pop = remember { androidx.compose.animation.core.Animatable(0f) }
    LaunchedEffect(Unit) { pop.animateTo(1f, spring(dampingRatio = 0.45f, stiffness = 380f)) }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Icon(
            UpdateGlyph.CheckCircle, null, tint = IslandGreen,
            modifier = Modifier.size(22.dp).graphicsLayer { scaleX = pop.value; scaleY = pop.value }
        )
        Text(
            "v$version",
            color = Color.White,
            style = MaterialTheme.typography.titleMedium
        )
    }
}

@Composable
private fun IslandFailed() {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Icon(UpdateGlyph.ErrorOutline, null, tint = IslandRed, modifier = Modifier.size(22.dp))
        Text(
            stringResource(R.string.update_failed_title),
            color = Color.White,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.Bold
        )
    }
}

// ====================================================================== body blocks

@Composable
private fun InfoChip(text: String, container: Color, content: Color, icon: ImageVector? = null) {
    GlassSurface(shape = CircleShape, color = container, contentColor = content) {
        Row(
            Modifier.padding(horizontal = if (container == Color.Transparent) 4.dp else 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (icon != null) {
                Icon(icon, null, Modifier.size(14.dp))
                Spacer(Modifier.width(4.dp))
            }
            Text(text, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun Callout(
    icon: ImageVector,
    container: Color,
    content: Color,
    text: String,
    title: String? = null,
) {
    GlassSurface(
        shape = RoundedCornerShape(20.dp),
        color = container,
        contentColor = content,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            Modifier.padding(14.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(icon, null, Modifier.size(22.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                if (title != null) Text(title, style = MaterialTheme.typography.titleSmall)
                Text(text, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

/** "What's new": release notes split into sections (New / Improved / Fixed ...) with a soft fade at the bottom. */
@Composable
private fun NotesBlock(sections: List<NoteSection>, fallback: String) {
    val cs = MaterialTheme.colorScheme
    if (sections.isEmpty()) {
        Text(fallback, style = MaterialTheme.typography.bodyMedium, color = cs.onSurfaceVariant)
        return
    }
    val scroll = rememberScrollState()
    val bg = cs.surfaceContainerLow
    val fade by animateFloatAsState(if (scroll.canScrollForward) 1f else 0f, label = "notesFade")
    GlassSurface(shape = RoundedCornerShape(22.dp), color = bg, modifier = Modifier.fillMaxWidth()) {
        Box {
            Column(
                Modifier.heightIn(max = 230.dp).verticalScroll(scroll).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Text(
                    stringResource(R.string.update_whats_new),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                sections.forEach { sec -> NoteSectionView(sec) }
                Spacer(Modifier.height(6.dp))
            }
            Box(
                Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth()
                    .height(36.dp)
                    .graphicsLayer { alpha = fade }
                    .background(Brush.verticalGradient(listOf(Color.Transparent, bg)))
            )
        }
    }
}

@Composable
private fun NoteSectionView(sec: NoteSection) {
    val cs = MaterialTheme.colorScheme
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        val title = sec.title
        if (title != null) {
            val (icon, container, content) = when (sec.kind) {
                NoteKind.Improved -> Triple(UpdateGlyph.Bolt, cs.tertiaryContainer, cs.onTertiaryContainer)
                NoteKind.Fixed -> Triple(UpdateGlyph.BugReport, cs.secondaryContainer, cs.onSecondaryContainer)
                NoteKind.New -> Triple(UpdateGlyph.AutoAwesome, cs.primaryContainer, cs.onPrimaryContainer)
                NoteKind.Other -> Triple(UpdateGlyph.NewReleases, cs.primaryContainer, cs.onPrimaryContainer)
            }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Box(
                    Modifier.size(26.dp).clip(RoundedCornerShape(9.dp)).background(container),
                    contentAlignment = Alignment.Center
                ) { Icon(icon, null, Modifier.size(16.dp), tint = content) }
                Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            }
        }
        sec.lines.forEach { line ->
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.Top) {
                if (line.bullet) {
                    Box(
                        Modifier
                            .padding(top = 8.dp, start = if (title != null) 8.dp else 0.dp)
                            .size(5.dp)
                            .clip(CircleShape)
                            .background(cs.primary.copy(alpha = 0.85f))
                    )
                }
                Text(
                    line.text,
                    style = MaterialTheme.typography.bodyMedium,
                    color = cs.onSurface.copy(alpha = 0.88f),
                    modifier = Modifier.weight(1f)
                )
            }
        }
    }
}

@Composable
private fun DownloadBlock(d: UpdateState.Downloading?) {
    val cs = MaterialTheme.colorScheme
    val done = d?.done ?: 0L
    val total = d?.total ?: 0L
    val frac: Float? = if (total > 0) (done.toFloat() / total).coerceIn(0f, 1f) else null
    val speed = rememberSpeed(done)
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Stepper(active = 0)
        Row(verticalAlignment = Alignment.Bottom) {
            Text(
                if (frac != null) "${(frac * 100).toInt()}" else "\u2013",
                style = MaterialTheme.typography.headlineMedium
            )
            Text(
                "%",
                style = MaterialTheme.typography.titleMedium,
                color = cs.onSurfaceVariant,
                modifier = Modifier.padding(start = 2.dp, bottom = 5.dp)
            )
            Spacer(Modifier.weight(1f))
            if (total > 0) {
                Text(
                    stringResource(R.string.update_size_of, formatSize(done), formatSize(total)),
                    style = MaterialTheme.typography.bodySmall,
                    color = cs.onSurfaceVariant,
                    modifier = Modifier.padding(bottom = 4.dp)
                )
            }
        }
        GradientProgress(frac)
        val resumedPct = if (d != null && d.resumedFrom > 0 && total > 0) ((d.resumedFrom * 100) / total).toInt() else 0
        if (resumedPct > 0) {
            Text(
                stringResource(R.string.update_resumed, resumedPct),
                style = MaterialTheme.typography.labelMedium,
                color = cs.primary
            )
        }
        if (speed > 0f) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    stringResource(R.string.update_speed, formatSpeed(speed)),
                    style = MaterialTheme.typography.labelMedium,
                    color = cs.onSurfaceVariant
                )
                Spacer(Modifier.weight(1f))
                if (total > 0) {
                    val left = (((total - done).coerceAtLeast(0L)) / speed).toInt()
                    Text(
                        if (left >= 90) stringResource(R.string.update_eta_min, (left + 30) / 60)
                        else stringResource(R.string.update_eta_sec, left.coerceAtLeast(1)),
                        style = MaterialTheme.typography.labelMedium,
                        color = cs.onSurfaceVariant
                    )
                }
            }
        }
    }
}

@Composable
private fun ReadyBlock(needsPermission: Boolean) {
    val cs = MaterialTheme.colorScheme
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Stepper(active = 2)
        Callout(
            icon = UpdateGlyph.Verified,
            container = cs.primaryContainer,
            content = cs.onPrimaryContainer,
            text = stringResource(R.string.update_verified)
        )
        if (needsPermission) {
            Callout(
                icon = UpdateGlyph.Shield,
                container = cs.secondaryContainer,
                content = cs.onSecondaryContainer,
                title = stringResource(R.string.update_permission_title),
                text = stringResource(R.string.update_permission_hint)
            )
        }
    }
}

/** Download -> Check -> Install. Steps before [active] are done, [active] pulses. */
@Composable
private fun Stepper(active: Int) {
    val cs = MaterialTheme.colorScheme
    val labels = listOf(R.string.update_step_download, R.string.update_step_verify, R.string.update_step_install)
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
        labels.forEachIndexed { i, res ->
            if (i > 0) {
                val lineFill by animateFloatAsState(if (i <= active) 1f else 0f, tween(450), label = "stepLine")
                Box(
                    Modifier
                        .weight(1f)
                        .padding(start = 6.dp, end = 6.dp, top = 10.dp)
                        .height(2.dp)
                        .clip(CircleShape)
                        .background(cs.surfaceContainerHighest)
                ) {
                    Box(Modifier.fillMaxHeight().fillMaxWidth(lineFill).background(cs.primary))
                }
            }
            val state = when {
                i < active -> 2
                i == active -> 1
                else -> 0
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                val dotBg by animateColorAsState(
                    if (state >= 1) cs.primary else cs.surfaceContainerHighest, label = "stepDot"
                )
                Box(Modifier.size(22.dp).clip(CircleShape).background(dotBg), contentAlignment = Alignment.Center) {
                    if (state == 2) {
                        Icon(UpdateGlyph.Check, null, Modifier.size(14.dp), tint = cs.onPrimary)
                    } else if (state == 1) {
                        val inf = rememberInfiniteTransition(label = "stepPulse")
                        val p = inf.animateFloat(0.55f, 1f, infiniteRepeatable(tween(700), RepeatMode.Reverse), label = "p")
                        Box(
                            Modifier
                                .size(8.dp)
                                .graphicsLayer { scaleX = p.value; scaleY = p.value }
                                .clip(CircleShape)
                                .background(cs.onPrimary)
                        )
                    }
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    stringResource(res),
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = if (state == 1) FontWeight.Bold else FontWeight.Medium,
                    color = if (state >= 1) cs.onSurface else cs.onSurfaceVariant
                )
            }
        }
    }
}

/** Rounded gradient bar with a moving shine. [fraction] null = size unknown (sliding bar). */
@Composable
private fun GradientProgress(fraction: Float?, height: androidx.compose.ui.unit.Dp = 10.dp) {
    val cs = MaterialTheme.colorScheme
    val inf = rememberInfiniteTransition(label = "shine")
    val shift = inf.animateFloat(0f, 1f, infiniteRepeatable(tween(1400, easing = LinearEasing)), label = "shift")
    val target by animateFloatAsState(fraction ?: 0f, tween(300, easing = LinearOutSlowInEasing), label = "frac")
    val track = cs.surfaceContainerHighest
    val c1 = cs.primary
    val c2 = cs.tertiary
    Canvas(Modifier.fillMaxWidth().height(height)) {
        val w = size.width
        val h = size.height
        val r = CornerRadius(h / 2f, h / 2f)
        drawRoundRect(color = track, cornerRadius = r)
        if (fraction != null) {
            val fw = w * target
            if (fw > 0f) {
                drawRoundRect(
                    brush = Brush.horizontalGradient(listOf(c1, c2), startX = 0f, endX = w.coerceAtLeast(1f)),
                    size = Size(fw, h),
                    cornerRadius = r
                )
                val sw = w * 0.28f
                val sx = (fw + sw) * shift.value - sw
                clipRect(left = 0f, top = 0f, right = fw, bottom = h) {
                    drawRect(
                        brush = Brush.horizontalGradient(
                            listOf(Color.Transparent, Color.White.copy(alpha = 0.35f), Color.Transparent),
                            startX = sx, endX = sx + sw
                        ),
                        topLeft = Offset(sx, 0f),
                        size = Size(sw, h)
                    )
                }
            }
        } else {
            val sw = w * 0.35f
            val sx = (w + sw) * shift.value - sw
            clipRect(left = 0f, top = 0f, right = w, bottom = h) {
                drawRoundRect(
                    brush = Brush.horizontalGradient(listOf(c1, c2), startX = sx, endX = sx + sw),
                    topLeft = Offset(sx, 0f),
                    size = Size(sw, h),
                    cornerRadius = r
                )
            }
        }
    }
}

@Composable
private fun PrimaryAction(phase: Int, onClick: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val scale by animateFloatAsState(
        if (pressed) 0.97f else 1f, spring(dampingRatio = 0.6f, stiffness = 600f), label = "press"
    )
    GlassButton(
        onClick = onClick,
        enabled = phase != PH_DOWNLOADING,
        interactionSource = source,
        shape = CircleShape,
        colors = ButtonDefaults.buttonColors(
            disabledContainerColor = cs.surfaceContainerHighest,
            disabledContentColor = cs.onSurfaceVariant
        ),
        modifier = Modifier
            .fillMaxWidth()
            .height(54.dp)
            .graphicsLayer { scaleX = scale; scaleY = scale }
    ) {
        AnimatedContent(
            targetState = phase,
            transitionSpec = { fadeIn(tween(160)) togetherWith fadeOut(tween(100)) },
            label = "primaryLabel"
        ) { p ->
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                when (p) {
                    PH_DOWNLOADING -> CircularProgressIndicator(
                        Modifier.size(18.dp), color = LocalContentColor.current, strokeWidth = 2.dp
                    )
                    PH_READY -> Icon(UpdateGlyph.SystemUpdate, null, Modifier.size(20.dp))
                    PH_FAILED -> Icon(UpdateGlyph.Refresh, null, Modifier.size(20.dp))
                    else -> Icon(UpdateGlyph.Download, null, Modifier.size(20.dp))
                }
                Text(
                    stringResource(
                        when (p) {
                            PH_DOWNLOADING -> R.string.update_downloading_label
                            PH_READY -> R.string.update_btn_install
                            PH_FAILED -> R.string.update_btn_retry
                            else -> R.string.update_btn_update
                        }
                    ),
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }
    }
}

// ====================================================================== About tab card

@Composable
private fun UpdateSectionCard(title: String, icon: ImageVector, content: @Composable ColumnScope.() -> Unit) {
    val cs = MaterialTheme.colorScheme
    Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(24.dp)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Icon(icon, null, Modifier.size(20.dp), tint = cs.primary)
                Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            }
            content()
        }
    }
}

/** "App update" card for the About tab: manual check + shortcut back to the dialog. */
@Composable
fun UpdateAboutCard() {
    val ctx = LocalContext.current
    val state by UpdateManager.state.collectAsState()
    val current = remember { UpdateManager.installedVersion(ctx) }
    val s = state
    val line = aboutLine(s, current)

    UpdateSectionCard(title = stringResource(R.string.about_update_title), icon = UpdateGlyph.SystemUpdate) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            StatusOrb(s)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    stringResource(R.string.about_update_version, current),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                AnimatedContent(
                    targetState = line,
                    transitionSpec = { fadeIn(tween(200)) togetherWith fadeOut(tween(100)) },
                    label = "aboutLine"
                ) { text ->
                    Text(
                        text,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (s is UpdateState.Failed) MaterialTheme.colorScheme.error
                        else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        val dl = s as? UpdateState.Downloading
        val lastFrac = remember { floatArrayOf(0f) }   // keeps the bar steady while it collapses
        if (dl != null && dl.total > 0) lastFrac[0] = fractionOf(dl)
        AnimatedVisibility(
            visible = dl != null,
            enter = fadeIn() + expandVertically(),
            exit = fadeOut() + shrinkVertically()
        ) {
            GradientProgress(if (dl == null || dl.total > 0) lastFrac[0] else null, 8.dp)
        }

        val actionable = s is UpdateState.Available || s is UpdateState.Ready ||
            (s is UpdateState.Failed && s.info != null)
        if (actionable) {
            GlassButton(
                onClick = { UpdateManager.showDialog() },
                shape = CircleShape,
                modifier = Modifier.fillMaxWidth().height(48.dp)
            ) {
                Icon(UpdateGlyph.Download, null, Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(stringResource(R.string.update_btn_update), fontWeight = FontWeight.SemiBold)
            }
        } else {
            GlassTonalButton(
                onClick = { UpdateManager.checkNow(ctx) },
                enabled = s !is UpdateState.Checking && s !is UpdateState.Downloading,
                shape = CircleShape,
                modifier = Modifier.fillMaxWidth().height(48.dp)
            ) {
                Icon(UpdateGlyph.Refresh, null, Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(stringResource(R.string.about_update_check), fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun aboutLine(s: UpdateState, current: String): String = when (s) {
    is UpdateState.Idle -> stringResource(R.string.about_update_idle)
    is UpdateState.Checking -> stringResource(R.string.about_update_checking)
    is UpdateState.UpToDate -> stringResource(R.string.about_update_latest, current)
    is UpdateState.Available -> stringResource(R.string.about_update_available, s.info.version)
    is UpdateState.Downloading -> stringResource(R.string.update_downloading_label)
    is UpdateState.Ready -> stringResource(R.string.update_ready_title)
    is UpdateState.Failed ->
        stringResource(if (s.info == null && s.reason != R.string.update_err_rate_limit) R.string.about_update_failed else s.reason)
}

private fun aboutKind(s: UpdateState): Int = when (s) {
    is UpdateState.Idle -> 0
    is UpdateState.Checking -> 1
    is UpdateState.UpToDate -> 2
    is UpdateState.Available -> 3
    is UpdateState.Downloading -> 4
    is UpdateState.Ready -> 5
    is UpdateState.Failed -> 6
}

/** Round status icon: spinner, check, pulsing "new", live percent ring or error. */
@Composable
private fun StatusOrb(s: UpdateState) {
    val cs = MaterialTheme.colorScheme
    val kind = aboutKind(s)
    val ring = rememberInfiniteTransition(label = "orbRing")
        .animateFloat(0f, 1f, infiniteRepeatable(tween(1600, easing = LinearOutSlowInEasing)), label = "orbP")
    Box(
        Modifier.size(56.dp).drawBehind {
            if (kind == 3) {
                val p = ring.value
                drawCircle(
                    color = cs.primary.copy(alpha = (1f - p) * 0.45f),
                    radius = size.minDimension / 2f * (1f + 0.35f * p),
                    style = Stroke(width = 2.dp.toPx())
                )
            }
        },
        contentAlignment = Alignment.Center
    ) {
        AnimatedContent(
            targetState = kind,
            transitionSpec = { (fadeIn(tween(200)) + scaleIn(initialScale = 0.8f)) togetherWith fadeOut(tween(100)) },
            label = "orb"
        ) { k ->
            val gradient = k == 3 || k == 5
            val solid = if (k == 6) cs.errorContainer else cs.primaryContainer
            val ink = when {
                gradient -> cs.onPrimary
                k == 6 -> cs.onErrorContainer
                else -> cs.onPrimaryContainer
            }
            val base = Modifier.size(48.dp).clip(CircleShape)
            Box(
                if (gradient) base.background(Brush.linearGradient(listOf(cs.primary, cs.tertiary))) else base.background(solid),
                contentAlignment = Alignment.Center
            ) {
                when (k) {
                    1 -> CircularProgressIndicator(Modifier.size(22.dp), color = ink, strokeWidth = 2.5.dp)
                    2 -> Icon(UpdateGlyph.Verified, null, Modifier.size(26.dp), tint = ink)
                    3 -> Icon(UpdateGlyph.NewReleases, null, Modifier.size(26.dp), tint = ink)
                    4 -> {
                        val f = (s as? UpdateState.Downloading)?.let { fractionOf(it) } ?: 1f
                        val shown by animateFloatAsState(f, tween(300), label = "orbFrac")
                        CircularProgressIndicator(
                            progress = { shown },
                            modifier = Modifier.size(38.dp),
                            color = cs.primary,
                            trackColor = cs.primary.copy(alpha = 0.18f),
                            strokeWidth = 3.dp
                        )
                        Text(
                            "${(shown * 100).toInt()}",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = ink
                        )
                    }
                    5 -> Icon(UpdateGlyph.SystemUpdate, null, Modifier.size(26.dp), tint = ink)
                    6 -> Icon(UpdateGlyph.ErrorOutline, null, Modifier.size(26.dp), tint = ink)
                    else -> Icon(UpdateGlyph.Update, null, Modifier.size(26.dp), tint = ink)
                }
            }
        }
    }
}

// ====================================================================== helpers

private fun fractionOf(d: UpdateState.Downloading): Float =
    if (d.total > 0) (d.done.toFloat() / d.total).coerceIn(0f, 1f) else 0f

private fun formatSize(bytes: Long): String = "%.1f MB".format(bytes / 1048576.0)

private fun formatSpeed(bytesPerSec: Float): String =
    if (bytesPerSec >= 1048576f) "%.1f MB".format(bytesPerSec / 1048576f)
    else "%d KB".format((bytesPerSec / 1024f).toInt().coerceAtLeast(1))

/** Smoothed download speed in bytes / second, measured from the progress the manager emits. */
@Composable
private fun rememberSpeed(done: Long): Float {
    var speed by remember { mutableFloatStateOf(0f) }
    val last = remember { longArrayOf(0L, 0L) }   // [time ms, bytes]
    LaunchedEffect(done) {
        val now = SystemClock.elapsedRealtime()
        if (last[0] != 0L && now > last[0] && done >= last[1]) {
            val inst = (done - last[1]) * 1000f / (now - last[0])
            speed = if (speed == 0f) inst else speed * 0.85f + inst * 0.15f
        }
        last[0] = now
        last[1] = done
    }
    return speed
}

// ---- release notes (GitHub Markdown) -> sections

private enum class NoteKind { New, Improved, Fixed, Other }

private data class NoteLine(val text: String, val bullet: Boolean)

private data class NoteSection(val title: String?, val kind: NoteKind, val lines: List<NoteLine>)

private val MD_HEADING = Regex("^#{1,6}\\s*(.+)\$")
private val MD_NUMBERED = Regex("^\\d+[.)]\\s+(.*)\$")
private val MD_LINK = Regex("\\[([^\\]]+)]\\([^)]*\\)")

private fun cleanMd(s: String): String =
    s.replace(MD_LINK, "\$1").replace("**", "").replace("__", "").replace("`", "").trim()

private fun kindOf(title: String?): NoteKind {
    val t = title?.lowercase().orEmpty()
    return when {
        t.contains("fix") || t.contains("bug") || t.contains("ठीक") || t.contains("corre") -> NoteKind.Fixed
        t.contains("improv") || t.contains("better") || t.contains("सुधार") || t.contains("melhor") -> NoteKind.Improved
        t.contains("new") || t.contains("नया") || t.contains("novo") || t.contains("added") -> NoteKind.New
        else -> NoteKind.Other
    }
}

private fun parseNotes(md: String): List<NoteSection> {
    val out = ArrayList<NoteSection>()
    var title: String? = null
    var lines = ArrayList<NoteLine>()
    fun flush() {
        if (title != null || lines.isNotEmpty()) out.add(NoteSection(title, kindOf(title), lines.toList()))
        lines = ArrayList()
    }
    for (raw in md.replace("\r", "").lines()) {
        val line = raw.trim()
        if (line.isEmpty() || line.startsWith("<!--") || line.matches(Regex("^[-*_]{3,}\$"))) continue
        val heading = MD_HEADING.find(line)
        val numbered = MD_NUMBERED.find(line)
        when {
            heading != null -> {
                flush()
                title = cleanMd(heading.groupValues[1])
            }
            line.startsWith("- ") || line.startsWith("* ") || line.startsWith("\u2022 ") ->
                lines.add(NoteLine(cleanMd(line.drop(2)), true))
            numbered != null -> lines.add(NoteLine(cleanMd(numbered.groupValues[1]), true))
            else -> lines.add(NoteLine(cleanMd(line), false))
        }
    }
    flush()
    return out.map { it.copy(lines = it.lines.filter { l -> l.text.isNotEmpty() }.take(12)) }
        .filter { it.title != null || it.lines.isNotEmpty() }
        .take(6)
}
''',
    'app/src/main/java/com/bugtracex/app/update/UpdateGlyph.kt': r'''package com.bugtracex.app.update

// UPDATEKIT: update screens ke chhote icons (Material path data). material-icons-extended ki jagah,
// kyunki project me sirf material-icons-core hai (extended R8 ko slow karta hai).

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.unit.dp

internal object UpdateGlyph {
    private fun icon(name: String, path: String): ImageVector =
        ImageVector.Builder(
            name = name,
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).addPath(
            pathData = PathParser().parsePathString(path).toNodes(),
            fill = SolidColor(Color.Black),
        ).build()

    val Download: ImageVector by lazy { icon("Download", "M19,9h-4V3H9v6H5l7,7 7,-7zM5,18v2h14v-2H5z") }
    val Refresh: ImageVector by lazy { icon("Refresh", "M17.65,6.35C16.2,4.9 14.21,4 12,4c-4.42,0 -7.99,3.58 -7.99,8s3.57,8 7.99,8c3.73,0 6.84,-2.55 7.73,-6h-2.08c-0.82,2.33 -3.04,4 -5.65,4 -3.31,0 -6,-2.69 -6,-6s2.69,-6 6,-6c1.66,0 3.14,0.69 4.22,1.78L13,11h7V4l-2.35,2.35z") }
    val Check: ImageVector by lazy { icon("Check", "M9,16.17L4.83,12l-1.42,1.41L9,19 21,7l-1.41,-1.41z") }
    val CheckCircle: ImageVector by lazy { icon("CheckCircle", "M12,2C6.48,2 2,6.48 2,12s4.48,10 10,10 10,-4.48 10,-10S17.52,2 12,2zM10,17l-5,-5 1.41,-1.41L10,14.17l7.59,-7.59L19,8l-9,9z") }
    val ArrowForward: ImageVector by lazy { icon("ArrowForward", "M12,4l-1.41,1.41L16.17,11H4v2h12.17l-5.58,5.59L12,20l8,-8z") }
    val ErrorOutline: ImageVector by lazy { icon("ErrorOutline", "M11,15h2v2h-2zM11,7h2v6h-2zM11.99,2C6.47,2 2,6.48 2,12s4.47,10 9.99,10C17.52,22 22,17.52 22,12S17.52,2 11.99,2zM12,20c-4.42,0 -8,-3.58 -8,-8s3.58,-8 8,-8 8,3.58 8,8 -3.58,8 -8,8z") }
    val SystemUpdate: ImageVector by lazy { icon("SystemUpdate", "M17,1.01L7,1c-1.1,0 -2,0.9 -2,2v18c0,1.1 0.9,2 2,2h10c1.1,0 2,-0.9 2,-2V3c0,-1.1 -0.9,-1.99 -2,-1.99zM17,19H7V5h10v14zM16,13h-3V8h-2v5H8l4,4 4,-4z") }
    val Update: ImageVector by lazy { icon("Update", "M21,10.12h-6.78l2.74,-2.82c-2.73,-2.7 -7.15,-2.8 -9.88,-0.1 -2.73,2.71 -2.73,7.08 0,9.79s7.15,2.71 9.88,0C18.32,15.65 19,14.08 19,12.1h2c0,1.98 -0.88,4.55 -2.64,6.29 -3.51,3.48 -9.21,3.48 -12.72,0 -3.5,-3.47 -3.53,-9.11 -0.02,-12.58s9.14,-3.47 12.65,0L21,3v7.12zM12.5,8v4.25l3.5,2.08 -0.72,1.21L11,13V8h1.5z") }
    val NewReleases: ImageVector by lazy { icon("NewReleases", "M23,12l-2.44,-2.78 0.34,-3.68 -3.61,-0.82 -1.89,-3.18L12,3 8.6,1.54 6.71,4.72l-3.61,0.81 0.34,3.68L1,12l2.44,2.78 -0.34,3.69 3.61,0.82 1.89,3.18L12,21l3.4,1.46 1.89,-3.18 3.61,-0.82 -0.34,-3.68L23,12zM13,17h-2v-2h2v2zM13,13h-2L11,7h2v6z") }
    val Verified: ImageVector by lazy { icon("Verified", "M23,12l-2.44,-2.79 0.34,-3.69 -3.61,-0.82 -1.89,-3.2L12,2.96 8.6,1.5 6.71,4.69 3.1,5.5 3.44,9.2 1,12l2.44,2.79 -0.34,3.7 3.61,0.82L8.6,22.5l3.4,-1.47 3.4,1.46 1.89,-3.19 3.61,-0.82 -0.34,-3.69L23,12zM10.09,16.72l-3.8,-3.81 1.48,-1.48 2.32,2.33 5.85,-5.87 1.48,1.48 -7.33,7.35z") }
    val Shield: ImageVector by lazy { icon("Shield", "M12,1L3,5v6c0,5.55 3.84,10.74 9,12 5.16,-1.26 9,-6.45 9,-12V5l-9,-4z") }
    val Bolt: ImageVector by lazy { icon("Bolt", "M11,21h-1l1,-7H7.5c-0.88,0 -0.33,-0.75 -0.31,-0.78C8.48,10.94 10.42,7.54 13.01,3h1l-1,7h3.51c0.4,0 0.62,0.19 0.4,0.66C12.97,17.55 11,21 11,21z") }
    val BugReport: ImageVector by lazy { icon("BugReport", "M20,8h-2.81c-0.45,-0.78 -1.07,-1.45 -1.82,-1.96L17,4.41 15.59,3l-2.17,2.17C12.96,5.06 12.49,5 12,5c-0.49,0 -0.96,0.06 -1.41,0.17L8.41,3 7,4.41l1.62,1.63C7.88,6.55 7.26,7.22 6.81,8H4v2h2.09c-0.05,0.33 -0.09,0.66 -0.09,1v1H4v2h2v1c0,0.34 0.04,0.67 0.09,1H4v2h2.81c1.04,1.79 2.97,3 5.19,3s4.15,-1.21 5.19,-3H20v-2h-2.09c0.05,-0.33 0.09,-0.66 0.09,-1v-1h2v-2h-2v-1c0,-0.34 -0.04,-0.67 -0.09,-1H20V8zM14,16h-4v-2h4v2zM14,12h-4v-2h4v2z") }
    val AutoAwesome: ImageVector by lazy { icon("AutoAwesome", "M19,9l1.25,-2.75L23,5l-2.75,-1.25L19,1l-1.25,2.75L15,5l2.75,1.25L19,9zM11.5,9.5L9,4L6.5,9.5L1,12l5.5,2.5L9,20l2.5,-5.5L17,12L11.5,9.5zM19,15l-1.25,2.75L15,19l2.75,1.25L19,23l1.25,-2.75L23,19l-2.75,-1.25L19,15z") }
}
''',
    'app/src/main/java/com/bugtracex/app/update/VersionCompare.kt': r'''package com.bugtracex.app.update

// PATCHKIT15B: version compare ab alag pure-Kotlin file me hai, taaki JVM unit test se chale
// (UpdateManager object Android / Main dispatcher maangta hai).

internal fun versionParts(v: String): List<Int> =
    v.split('.', '-', '_').map { p -> p.takeWhile { it.isDigit() }.toIntOrNull() ?: 0 }

/** true when [latest] is a higher version than [current]. "1.5" == "1.5.0", "1.10" > "1.9". */
internal fun isNewerVersion(latest: String, current: String): Boolean {
    val a = versionParts(latest)
    val b = versionParts(current)
    for (i in 0 until maxOf(a.size, b.size)) {
        val x = a.getOrElse(i) { 0 }
        val y = b.getOrElse(i) { 0 }
        if (x != y) return x > y
    }
    return false
}
''',
    'app/src/test/java/com/bugtracex/app/update/VersionCompareTest.kt': r'''package com.bugtracex.app.update

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VersionCompareTest {
    @Test fun newerMinor() = assertTrue(isNewerVersion("1.5", "1.4"))
    @Test fun sameVersion() = assertFalse(isNewerVersion("1.5", "1.5"))
    @Test fun trailingZeroIsSame() = assertFalse(isNewerVersion("1.5.0", "1.5"))
    @Test fun numericNotAlphabetical() = assertTrue(isNewerVersion("1.10", "1.9"))
    @Test fun olderIsNotNewer() = assertFalse(isNewerVersion("1.3", "1.5"))
    @Test fun patchLevel() = assertTrue(isNewerVersion("1.5.1", "1.5"))
    @Test fun noReleaseMeansNoUpdate() = assertFalse(isNewerVersion("0", "1.5"))
}
''',
    'app/src/main/res/xml/update_paths.xml': r'''<?xml version="1.0" encoding="utf-8"?>
<!-- UPDATEKIT: where the downloaded update APK lives (cache/updates/) -->
<paths>
    <cache-path name="updates" path="updates/" />
</paths>
''',
}

STRINGS_EN = {'about_update_available': '<string name="about_update_available">Version %1$s is available.</string>', 'about_update_check': '<string name="about_update_check">Check for updates</string>', 'about_update_checking': '<string name="about_update_checking">Checking…</string>', 'about_update_failed': '<string name="about_update_failed">Couldn\\\'t check for updates.</string>', 'about_update_idle': '<string name="about_update_idle">Tap below to see if a newer version is out.</string>', 'about_update_latest': '<string name="about_update_latest">You are on the latest version (%1$s).</string>', 'about_update_title': '<string name="about_update_title">App update</string>', 'about_update_version': '<string name="about_update_version">Version %1$s</string>', 'update_body': '<string name="update_body">BugTraceX %1$s is ready. You are on %2$s.</string>', 'update_btn_background': '<string name="update_btn_background">In background</string>', 'update_btn_cancel': '<string name="update_btn_cancel">Cancel</string>', 'update_btn_gotit': '<string name="update_btn_gotit">Got it</string>', 'update_btn_install': '<string name="update_btn_install">Install</string>', 'update_btn_later': '<string name="update_btn_later">Later</string>', 'update_btn_retry': '<string name="update_btn_retry">Try again</string>', 'update_btn_skip': '<string name="update_btn_skip">Skip this version</string>', 'update_btn_update': '<string name="update_btn_update">Update now</string>', 'update_downloading_label': '<string name="update_downloading_label">Downloading update</string>', 'update_err_checksum': '<string name="update_err_checksum">The download is corrupted (checksum mismatch). Please try again.</string>', 'update_err_download': '<string name="update_err_download">Download failed. Please try again.</string>', 'update_err_install': '<string name="update_err_install">Could not open the installer. Please try again.</string>', 'update_err_invalid': '<string name="update_err_invalid">The downloaded file is not a valid BugTraceX update.</string>', 'update_err_network': '<string name="update_err_network">Couldn\\\'t reach GitHub. Check your internet and try again.</string>', 'update_err_no_apk': '<string name="update_err_no_apk">This release has no APK file.</string>', 'update_err_not_newer': '<string name="update_err_not_newer">This download is not newer than the version you already have.</string>', 'update_err_rate_limit': '<string name="update_err_rate_limit">GitHub is limiting requests right now. Please try again in a few minutes.</string>', 'update_err_signature': '<string name="update_err_signature">This update is signed with a different key, so Android would refuse to install it.</string>', 'update_eta_min': '<string name="update_eta_min">%1$d min left</string>', 'update_eta_sec': '<string name="update_eta_sec">%1$d sec left</string>', 'update_failed_title': '<string name="update_failed_title">Update interrupted</string>', 'update_permission_hint': '<string name="update_permission_hint">On the next screen, allow BugTraceX to install updates, then come back.</string>', 'update_permission_title': '<string name="update_permission_title">One-time permission</string>', 'update_ready_title': '<string name="update_ready_title">Ready to install</string>', 'update_resumed': '<string name="update_resumed">Resumed from %1$d%%</string>', 'update_size_of': '<string name="update_size_of">%1$s of %2$s</string>', 'update_speed': '<string name="update_speed">%1$s/s</string>', 'update_step_download': '<string name="update_step_download">Download</string>', 'update_step_install': '<string name="update_step_install">Install</string>', 'update_step_verify': '<string name="update_step_verify">Check</string>', 'update_title': '<string name="update_title">Update available</string>', 'update_verified': '<string name="update_verified">Download checked and ready. Your settings stay as they are.</string>', 'update_welcome_sub': '<string name="update_welcome_sub">BugTraceX was updated to %1$s. Here is what changed.</string>', 'update_welcome_title': '<string name="update_welcome_title">You\\\'re all set</string>', 'update_whats_new': '<string name="update_whats_new">What\\\'s new</string>'}

STRINGS_HI = {'about_update_available': '<string name="about_update_available">वर्शन %1$s उपलब्ध है।</string>', 'about_update_check': '<string name="about_update_check">अपडेट जाँचें</string>', 'about_update_checking': '<string name="about_update_checking">जाँच हो रही है…</string>', 'about_update_failed': '<string name="about_update_failed">अपडेट नहीं जाँच पाए।</string>', 'about_update_idle': '<string name="about_update_idle">नया वर्शन आया है या नहीं, नीचे दबाकर जाँचें।</string>', 'about_update_latest': '<string name="about_update_latest">आप नवीनतम वर्शन (%1$s) पर हैं।</string>', 'about_update_title': '<string name="about_update_title">ऐप अपडेट</string>', 'about_update_version': '<string name="about_update_version">वर्शन %1$s</string>', 'update_body': '<string name="update_body">BugTraceX %1$s तैयार है। आपका वर्शन %2$s है।</string>', 'update_btn_background': '<string name="update_btn_background">बैकग्राउंड में</string>', 'update_btn_cancel': '<string name="update_btn_cancel">रद्द करें</string>', 'update_btn_gotit': '<string name="update_btn_gotit">ठीक है</string>', 'update_btn_install': '<string name="update_btn_install">इंस्टॉल करें</string>', 'update_btn_later': '<string name="update_btn_later">बाद में</string>', 'update_btn_retry': '<string name="update_btn_retry">फिर कोशिश करें</string>', 'update_btn_skip': '<string name="update_btn_skip">यह वर्शन छोड़ें</string>', 'update_btn_update': '<string name="update_btn_update">अभी अपडेट करें</string>', 'update_downloading_label': '<string name="update_downloading_label">अपडेट डाउनलोड हो रहा है</string>', 'update_err_checksum': '<string name="update_err_checksum">डाउनलोड खराब है (चेकसम मेल नहीं खाया)। फिर कोशिश करें।</string>', 'update_err_download': '<string name="update_err_download">डाउनलोड नहीं हो पाया। फिर कोशिश करें।</string>', 'update_err_install': '<string name="update_err_install">इंस्टॉलर नहीं खुल पाया। फिर कोशिश करें।</string>', 'update_err_invalid': '<string name="update_err_invalid">डाउनलोड की गई फ़ाइल सही BugTraceX अपडेट नहीं है।</string>', 'update_err_network': '<string name="update_err_network">GitHub तक नहीं पहुँच पाए। इंटरनेट जाँचें और फिर कोशिश करें।</string>', 'update_err_no_apk': '<string name="update_err_no_apk">इस रिलीज़ में APK फ़ाइल नहीं है।</string>', 'update_err_not_newer': '<string name="update_err_not_newer">यह डाउनलोड आपके मौजूदा वर्शन से नया नहीं है।</string>', 'update_err_rate_limit': '<string name="update_err_rate_limit">GitHub अभी अनुरोध सीमित कर रहा है। कुछ मिनट बाद फिर कोशिश करें।</string>', 'update_err_signature': '<string name="update_err_signature">यह अपडेट किसी दूसरी कुंजी से साइन किया गया है, इसलिए Android इसे इंस्टॉल नहीं करेगा।</string>', 'update_eta_min': '<string name="update_eta_min">%1$d मिनट बाकी</string>', 'update_eta_sec': '<string name="update_eta_sec">%1$d सेकंड बाकी</string>', 'update_failed_title': '<string name="update_failed_title">अपडेट रुक गया</string>', 'update_permission_hint': '<string name="update_permission_hint">अगली स्क्रीन में BugTraceX को अपडेट इंस्टॉल करने की अनुमति दें, फिर वापस आएं।</string>', 'update_permission_title': '<string name="update_permission_title">एक बार की अनुमति</string>', 'update_ready_title': '<string name="update_ready_title">इंस्टॉल के लिए तैयार</string>', 'update_resumed': '<string name="update_resumed">%1$d%% से फिर शुरू किया</string>', 'update_size_of': '<string name="update_size_of">%2$s में से %1$s</string>', 'update_speed': '<string name="update_speed">%1$s/s</string>', 'update_step_download': '<string name="update_step_download">डाउनलोड</string>', 'update_step_install': '<string name="update_step_install">इंस्टॉल</string>', 'update_step_verify': '<string name="update_step_verify">जाँच</string>', 'update_title': '<string name="update_title">नया अपडेट उपलब्ध है</string>', 'update_verified': '<string name="update_verified">डाउनलोड जाँच लिया गया है और तैयार है। आपकी सेटिंग्स वैसी ही रहेंगी।</string>', 'update_welcome_sub': '<string name="update_welcome_sub">BugTraceX %1$s पर अपडेट हो गया। देखिए क्या बदला।</string>', 'update_welcome_title': '<string name="update_welcome_title">सब कुछ तैयार है</string>', 'update_whats_new': '<string name="update_whats_new">नया क्या है</string>'}


JAVA = 'app/src/main/java/com/bugtracex/app/'

NEW_THEME = '''@Composable
fun BugTraceXTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = ThemePrefs.isDynamic(LocalContext.current),
    backdrop: Boolean = true,   // GLASSKIT: false = dialog / sheet window (full-screen backdrop nahi chahiye)
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        else -> {
            val accent = AccentPalette.find(ThemePrefs.getAccent(context))
                ?: AccentPalette.accents.first()
            AccentPalette.scheme(accent, darkTheme)
        }
    }

    // GLASSKIT: liquid glass = transparent background + frosted containers + behta backdrop
    val glass = remember(colorScheme, darkTheme) { glassScheme(colorScheme, darkTheme) }
    CompositionLocalProvider(LocalGlassBase provides colorScheme, LocalGlassDark provides darkTheme) {
        MaterialTheme(
            colorScheme = glass,
            typography = AppTypography,
            shapes = AppShapes,
        ) {
            if (backdrop) {
                LiquidBackdrop(
                    base = colorScheme.background,
                    accent = colorScheme.primary,
                    dark = darkTheme,
                ) { content() }
            } else {
                content()
            }
        }
    }
}
'''

RELEASE_NOTES = '''## New
- Liquid glass design: transparent screens, frosted cards and a soft flowing glass background
- In-app updates: BugTraceX checks GitHub Releases, downloads the new APK and installs it for you

## Improved
- Update dialog shows what is new, download speed and a checked, signed APK before install
'''

MANIFEST_PERM = '''    <!-- UPDATEKIT: in-app update (GitHub Releases se APK download karke installer kholna) -->
    <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />
'''

MANIFEST_PROVIDER = '''
        <!-- UPDATEKIT: system installer ko download hui update APK padhne deta hai -->
        <provider
            android:name="androidx.core.content.FileProvider"
            android:authorities="${applicationId}.updates"
            android:exported="false"
            android:grantUriPermissions="true">
            <meta-data
                android:name="android.support.FILE_PROVIDER_PATHS"
                android:resource="@xml/update_paths" />
        </provider>
'''


class Runner:
    def __init__(self, root, dry):
        self.root = root
        self.dry = dry
        self.stamp = time.strftime('%Y%m%d-%H%M%S')
        self.warn = 0
        self.changed = 0

    def p(self, rel):
        return os.path.join(self.root, rel)

    def exists(self, rel):
        return os.path.isfile(self.p(rel))

    def read(self, rel):
        with open(self.p(rel), encoding='utf-8') as f:
            return f.read()

    def say(self, status, rel, note=''):
        print(f'  [{status:<4}] {rel}' + (f'  ({note})' if note else ''))
        if status == 'WARN':
            self.warn += 1

    def write(self, rel, text, note=''):
        if self.dry:
            self.say('DRY', rel, note)
            return
        full = self.p(rel)
        if os.path.isfile(full):
            bk = os.path.join(self.root, '.patch_backups', self.stamp, rel)
            os.makedirs(os.path.dirname(bk), exist_ok=True)
            shutil.copy2(full, bk)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)
        self.changed += 1
        self.say('OK', rel, note)

    def new_file(self, rel, text):
        if self.exists(rel) and self.read(rel) == text:
            self.say('SAME', rel)
        else:
            self.write(rel, text, 'new/updated')

    def patch(self, rel, fn, skip_if=None, note=''):
        if not self.exists(rel):
            self.say('WARN', rel, 'file nahi mili - skip')
            return
        t = self.read(rel)
        if skip_if and skip_if in t:
            self.say('SKIP', rel, 'pehle se laga hai')
            return
        n = fn(t)
        if n == t:
            self.say('WARN', rel, 'anchor nahi mila - ye badlav haath se karna padega: ' + note)
            return
        self.write(rel, n, note)


# ------------------------------------------------------------------ individual patches

def theme_patch(t):
    if 'LocalGlassBase' in t:
        return t
    idx = t.find('@Composable\nfun BugTraceXTheme(')
    if idx < 0:
        return t
    t = t[:idx] + NEW_THEME
    for imp in ('androidx.compose.runtime.CompositionLocalProvider', 'androidx.compose.runtime.remember'):
        line = 'import ' + imp + '\n'
        if line not in t:
            t = t.replace('import androidx.compose.runtime.Composable\n',
                          'import androidx.compose.runtime.Composable\n' + line, 1)
    return t


def card_import_patch(t):
    changed = t
    for name in ('Card', 'ElevatedCard'):
        old = f'import androidx.compose.material3.{name}\n'
        new = f'import com.bugtracex.app.ui.theme.{name}\n'
        if old in changed:
            changed = changed.replace(old, new)
    return changed


def dialog_patch(t):
    if 'glassDialogFill' in t:
        return t
    has_alert = 'import androidx.compose.material3.AlertDialog' in t
    has_sheet = 'import androidx.compose.material3.ModalBottomSheet' in t
    if not (has_alert or has_sheet):
        return t
    pat = re.compile(r'(?<![\w.])(AlertDialog|ModalBottomSheet)\(\n([ \t]*)')

    def sub(m):
        name = m.group(1)
        if (name == 'AlertDialog' and not has_alert) or (name == 'ModalBottomSheet' and not has_sheet):
            return m.group(0)
        if 'containerColor' in t[m.end(): m.end() + 500].split('\n)')[0]:
            return m.group(0)
        ind = m.group(2)
        return f'{name}(\n{ind}containerColor = com.bugtracex.app.ui.theme.glassDialogFill(),\n{ind}'

    return pat.sub(sub, t)


def topbar_patch(t):
    # 1) jahan scrolledContainerColor = X.surfaceContainer pehle se likha hai: use glassBarFill() se badlo
    pat1 = re.compile(r'(TopAppBarDefaults\.topAppBarColors\(\n(?:[ \t]+\w+ = [^\n]*\n)*?[ \t]+scrolledContainerColor = )\w+\.surfaceContainer,')
    t = pat1.sub(lambda m: m.group(1) + 'com.bugtracex.app.ui.theme.glassBarFill(),', t)
    # 2) jahan scrolledContainerColor hai hi nahi, par containerColor = X.surface hai: jodo
    pat2 = re.compile(r'(TopAppBarDefaults\.topAppBarColors\(\n([ \t]+)containerColor = \w+\.surface,\n)(?![ \t]+scrolledContainerColor)')
    t = pat2.sub(lambda m: m.group(1) + f'{m.group(2)}scrolledContainerColor = com.bugtracex.app.ui.theme.glassBarFill(),\n', t)
    return t


def about_glass_patch(t):
    if 'backdrop = false' in t:
        return t
    t = t.replace('BugTraceXTheme {\n                AboutSheet(', 'BugTraceXTheme(backdrop = false) {\n                AboutSheet(', 1)
    t = t.replace('shape = RoundedCornerShape(topStart = 32.dp, topEnd = 32.dp),\n        color = cs.surface,',
                  'shape = RoundedCornerShape(topStart = 32.dp, topEnd = 32.dp),\n        color = com.bugtracex.app.ui.theme.glassDialogFill(),', 1)
    return t


def about_update_patch(t):
    if 'UpdateAboutCard' in t:
        return t
    anchor = '                // ---- Disclaimer ----\n'
    if anchor not in t:
        return t
    return t.replace(anchor,
                     '                // UPDATEKIT: manual "Check for updates" card\n'
                     '                com.bugtracex.app.update.UpdateAboutCard()\n\n' + anchor, 1)


def host_patch(next_token, call):
    def fn(t):
        if 'update.UpdateHost' in t:
            return t
        pat = re.compile(r'(BugTraceXTheme \{\n)([ \t]+)(' + next_token + ')')
        return pat.sub(lambda m: m.group(1) + m.group(2) + call + '   // UPDATEKIT\n' + m.group(2) + m.group(3), t, count=1)
    return fn


def manifest_patch(t):
    if 'REQUEST_INSTALL_PACKAGES' not in t:
        a = '<uses-permission android:name="android.permission.INTERNET" />\n'
        if a in t:
            t = t.replace(a, a + MANIFEST_PERM, 1)
    if 'FILE_PROVIDER_PATHS' not in t:
        t = t.replace('    </application>', MANIFEST_PROVIDER + '    </application>', 1)
    return t


def strings_adder(entries):
    def fn(t):
        existing = set(re.findall(r'<string name="(\w+)"', t))
        missing = [v for k, v in entries.items() if k not in existing]
        if not missing or '</resources>' not in t:
            return t
        i = t.rindex('</resources>')
        block = '\n    <!-- UPDATEKIT -->\n' + '\n'.join('    ' + v for v in missing) + '\n'
        return t[:i].rstrip('\n') + '\n' + block + t[i:]
    return fn


def bump_patch(version):
    def fn(t):
        if 'UPDATEKIT-BUMP' in t:
            return t
        mc = re.search(r'versionCode = (\d+)', t)
        mn = re.search(r'versionName = "([^"]+)"', t)
        if not (mc and mn):
            return t
        if version:
            newname = version
        else:
            parts = [int(x) if x.isdigit() else 0 for x in mn.group(1).split('.')]
            while len(parts) < 3:
                parts.append(0)
            parts[1] += 1
            parts[2] = 0
            newname = '.'.join(str(x) for x in parts[:3])
        t = t.replace(mc.group(0), f'versionCode = {int(mc.group(1)) + 1}   // UPDATEKIT-BUMP (pehle {mc.group(1)})', 1)
        t = t.replace(mn.group(0), f'versionName = "{newname}"', 1)
        return t
    return fn


def gitignore_patch(t):
    add = [x for x in ('.patch_backups/',) if x not in t]
    if not add:
        return t
    return t.rstrip('\n') + '\n' + '\n'.join(add) + '\n'


def detect_owner():
    for cmd in (['gh', 'api', 'user', '--jq', '.login'],):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout.strip()
            if out and ' ' not in out:
                return out
        except Exception:
            pass
    try:
        url = subprocess.run(['git', 'remote', 'get-url', 'origin'], capture_output=True, text=True, timeout=10).stdout.strip()
        m = re.search(r'github\.com[:/]+([^/]+)/', url)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


def main():
    ap = argparse.ArgumentParser(description='BugTraceX: liquid glass + in-app update patch')
    ap.add_argument('--root', default='.')
    ap.add_argument('--owner')
    ap.add_argument('--repo', default='BugTraceX')
    ap.add_argument('--version', help='naya versionName (default: minor +1, jaise 1.1.1 -> 1.2.0)')
    ap.add_argument('--no-bump', action='store_true')
    ap.add_argument('--only', choices=['glass', 'update'])
    ap.add_argument('--dry-run', action='store_true')
    a = ap.parse_args()

    root = os.path.abspath(a.root)
    if not os.path.isfile(os.path.join(root, 'app/build.gradle.kts')) or not os.path.isdir(os.path.join(root, JAVA)):
        sys.exit('Ye BugTraceX project root nahi lagta (app/build.gradle.kts ya com/bugtracex/app nahi mila). '
                 'Root me jaake chalao, ya --root PATH do.')
    r = Runner(root, a.dry_run)
    do_glass = a.only in (None, 'glass')
    do_update = a.only in (None, 'update')

    if do_glass:
        print('\n== Liquid glass ==')
        g = 'app/src/main/java/com/bugtracex/app/ui/theme/GlassKit.kt'
        r.new_file(g, FILES[g])
        r.patch(JAVA + 'ui/theme/Theme.kt', theme_patch, skip_if='LocalGlassBase', note='BugTraceXTheme ko GlassKit se jodo')
        java_dir = os.path.join(root, JAVA)
        for dp, _, fs in os.walk(java_dir):
            for f in sorted(fs):
                if not f.endswith('.kt'):
                    continue
                rel = os.path.relpath(os.path.join(dp, f), root).replace(os.sep, '/')
                if '/ui/theme/' in rel:
                    continue
                t = r.read(rel)
                n = card_import_patch(t)
                n = dialog_patch(n)
                n = topbar_patch(n)
                if n != t:
                    r.write(rel, n, 'Card import / dialog / topbar')
        r.patch(JAVA + 'ui/about/AboutSheet.kt', about_glass_patch, skip_if='backdrop = false', note='About sheet glass')

    if do_update:
        print('\n== In-app update ==')
        owner = a.owner or detect_owner()
        if not owner:
            owner = 'YOUR_GITHUB_USERNAME'
            print('  !! GitHub username nahi mila (gh login / git remote). UpdateManager.kt me OWNER haath se likhna: ' + owner)
            r.warn += 1
        else:
            print(f'  GitHub repo: {owner}/{a.repo}')
        for rel, text in FILES.items():
            if '/ui/theme/' in rel:
                continue
            r.new_file(rel, text.replace('__OWNER__', owner).replace('__REPO__', a.repo))
        r.patch('app/src/main/AndroidManifest.xml', manifest_patch, skip_if='FILE_PROVIDER_PATHS', note='REQUEST_INSTALL_PACKAGES + FileProvider')
        r.patch('app/src/main/res/values/strings.xml', strings_adder(STRINGS_EN), skip_if='<!-- UPDATEKIT -->', note='update strings (en)')
        if r.exists('app/src/main/res/values-hi/strings.xml'):
            r.patch('app/src/main/res/values-hi/strings.xml', strings_adder(STRINGS_HI), skip_if='<!-- UPDATEKIT -->', note='update strings (hi)')
        r.patch(JAVA + 'MainActivity.kt', host_patch(r'TelegramGateHost \{', 'com.bugtracex.app.update.UpdateHost()'),
                skip_if='update.UpdateHost', note='BugTraceXTheme { ke andar UpdateHost() lagao')
        r.patch(JAVA + 'SettingsActivity.kt', host_patch(r'SettingsScreen\(', 'com.bugtracex.app.update.UpdateHost(checkOnOpen = false)'),
                skip_if='update.UpdateHost', note='BugTraceXTheme { ke andar UpdateHost(checkOnOpen = false) lagao')
        r.patch(JAVA + 'ui/about/AboutSheet.kt', about_update_patch, skip_if='UpdateAboutCard', note='About sheet me UpdateAboutCard()')
        if not r.exists('RELEASE_NOTES.md'):
            r.write('RELEASE_NOTES.md', RELEASE_NOTES, 'release notes (isse GitHub release ka "What is new" banta hai)')
        else:
            r.say('SKIP', 'RELEASE_NOTES.md', 'pehle se hai')
        if not a.no_bump:
            r.patch('app/build.gradle.kts', bump_patch(a.version), skip_if='UPDATEKIT-BUMP', note='versionCode/versionName bump')
        if r.exists('.gitignore'):
            r.patch('.gitignore', gitignore_patch, skip_if='.patch_backups/', note='.patch_backups/')

    print('\nKhatam. Badli files: %d, warnings: %d%s' % (r.changed, r.warn, '  (DRY RUN: kuch likha nahi)' if a.dry_run else ''))
    if r.warn:
        print('WARN wali lines upar dekho: wahan anchor nahi mila.')
    print('Ab: ./gradlew assembleRelease  (compile error aaye to poora error mujhe bhej do)')


if __name__ == '__main__':
    main()
