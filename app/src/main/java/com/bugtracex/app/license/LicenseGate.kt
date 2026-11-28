package com.bugtracex.app.license

// LICENSE_GATE_V2 - full-screen verification gate + admin contact

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import com.bugtracex.app.R
import com.bugtracex.app.ui.components.BtxIcons
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

// Admin ka Telegram username (bina @ ke). Badalna ho to sirf yahi line badlo.
private const val ADMIN_USERNAME = "zyronix01"
private const val ADMIN_HANDLE = "@$ADMIN_USERNAME"

// App khuli ho to itne ms baad server se license status dobara poochho (block/expire jaldi pakadne ke liye)
private const val RECHECK_MS = 60_000L

private fun Context.findActivity(): Activity? {
    var c: Context? = this
    while (c is ContextWrapper) {
        if (c is Activity) return c
        c = c.baseContext
    }
    return null
}

/**
 * Poora app content isi ke andar. License Valid nahi to content compose hi nahi hota,
 * sirf full-screen "device verification" screen dikhti hai.
 */
@Composable
fun LicenseGate(content: @Composable () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val deviceId = remember { LicenseManager.deviceId(ctx) }

    var state by remember { mutableStateOf<LicenseState>(LicenseManager.check(ctx)) }
    var busy by remember { mutableStateOf(false) }

    // App khulte / wapas aate hi server se check
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        scope.launch {
            busy = true
            // force = true: token valid ho tab bhi server se status dekho (net on ho to)
            state = LicenseManager.ensure(ctx, force = true)
            busy = false
        }
    }

    // App khula ho aur token beech me expire ho jaye to bhi lock
    LaunchedEffect(state) {
        val s = state
        if (s is LicenseState.Valid) {
            delay((s.secondsLeft + 1) * 1000)
            state = LicenseManager.ensure(ctx)
        }
    }

    // Admin approval ka intezaar: har 10 sec me khud check
    LaunchedEffect(state is LicenseState.Pending) {
        while (state is LicenseState.Pending) {
            delay(10_000)
            if (state is LicenseState.Pending) state = LicenseManager.sync(ctx)
        }
    }

    // SERVER_RECHECK_V1
    // App khuli rahe tab bhi: har RECHECK_MS pe server se status (admin block/expire kare to app lock)
    val lifecycleOwner = LocalLifecycleOwner.current
    LaunchedEffect(lifecycleOwner) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                delay(RECHECK_MS)
                if (state is LicenseState.Valid) state = LicenseManager.ensure(ctx, force = true)
            }
        }
    }

    if (state is LicenseState.Valid) {
        content()
        return
    }

    LicenseScreen(
        state = state,
        deviceId = deviceId,
        busy = busy,
        onCheck = {
            scope.launch {
                busy = true
                state = LicenseManager.ensure(ctx)
                busy = false
            }
        },
        onExit = { ctx.findActivity()?.finishAffinity() }
    )
}

// ---------------------------------------------------------------------------------------------
// Screen
// ---------------------------------------------------------------------------------------------

private enum class Tone { Normal, Warn, Error }

private data class GateUi(
    val title: String,
    val message: String,
    val badge: ImageVector,
    val hint: String? = null,
    val tone: Tone = Tone.Normal,
    val checkLabel: String = "Check again",
    val countdown: Boolean = false,
    val adminFirst: Boolean = false,
)

private fun uiFor(state: LicenseState): GateUi = when (state) {
    is LicenseState.Pending -> GateUi(
        title = "Waiting for approval",
        message = "Your request is with the admin. This screen opens the app as soon as you're approved.",
        badge = GateIcons.Hourglass,
        hint = "Send this ID to the admin so they can approve your device.",
        checkLabel = "Check now",
        countdown = true,
    )
    is LicenseState.Rejected -> GateUi(
        title = "Device not approved",
        message = "The admin rejected this device, so the app can't open.",
        badge = GateIcons.Block,
        hint = "Contact the admin with this ID if you think this is a mistake.",
        tone = Tone.Error,
        adminFirst = true,
    )
    is LicenseState.Expired -> GateUi(
        title = "License check is due",
        message = "Connect to the internet to renew your license.",
        badge = GateIcons.Clock,
        tone = Tone.Warn,
    )
    is LicenseState.NetworkError -> GateUi(
        title = "No connection",
        message = "We couldn't reach the server. Check your internet and try again.",
        badge = GateIcons.WifiOff,
        tone = Tone.Warn,
        checkLabel = "Try again",
    )
    is LicenseState.Blocked ->
        if (state.reason == "clock") GateUi(
            title = "Date and time are wrong",
            message = "Turn on automatic date & time in your phone settings, then come back.",
            badge = GateIcons.Clock,
            tone = Tone.Error,
        ) else GateUi(
            title = "License data is invalid",
            message = "The saved license couldn't be verified. Check again to fetch a fresh one.",
            badge = GateIcons.Warning,
            tone = Tone.Error,
        )
    else -> GateUi(
        title = "Verifying your device",
        message = "Hang on, we're confirming your license with the server.",
        badge = GateIcons.Shield,
    )
}

@Composable
private fun LicenseScreen(
    state: LicenseState,
    deviceId: String,
    busy: Boolean,
    onCheck: () -> Unit,
    onExit: () -> Unit,
) {
    val ctx = LocalContext.current
    val cs = MaterialTheme.colorScheme
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }

    val ui = uiFor(state)
    val working = busy || state is LicenseState.None
    val showAdmin = state !is LicenseState.None

    val onCopy: () -> Unit = {
        copyDeviceId(ctx, deviceId)
        scope.launch {
            snackbar.currentSnackbarData?.dismiss()
            snackbar.showSnackbar("Device ID copied")
        }
    }
    val onAdmin: () -> Unit = {
        copyDeviceId(ctx, deviceId) // backup: chat me prefill na dikhe to paste kar sakein
        if (openAdminChat(ctx, deviceId)) {
            Toast.makeText(ctx, "Device ID copied", Toast.LENGTH_SHORT).show()
        } else {
            scope.launch {
                snackbar.showSnackbar("Couldn't open Telegram. Message $ADMIN_HANDLE and paste your device ID.")
            }
        }
    }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = cs.background,
        contentColor = cs.onBackground
    ) {
        Box(
            Modifier
                .fillMaxSize()
                .background(
                    Brush.verticalGradient(
                        0f to cs.primaryContainer.copy(alpha = 0.7f),
                        0.6f to Color.Transparent
                    )
                )
        ) {
            BoxWithConstraints(
                modifier = Modifier.fillMaxSize().systemBarsPadding(),
                contentAlignment = Alignment.TopCenter
            ) {
                val minH = maxHeight
                Column(
                    modifier = Modifier
                        .widthIn(max = 460.dp)
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                        .heightIn(min = minH)
                        .padding(horizontal = 22.dp, vertical = 20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center
                ) {
                    Emblem(working = working, tone = ui.tone, badge = ui.badge)
                    Spacer(Modifier.height(22.dp))

                    Text(
                        ui.title,
                        style = MaterialTheme.typography.titleLarge.copy(fontSize = 24.sp, lineHeight = 30.sp),
                        textAlign = TextAlign.Center
                    )
                    Spacer(Modifier.height(10.dp))
                    Text(
                        ui.message,
                        style = MaterialTheme.typography.bodyMedium.copy(fontSize = 15.sp, lineHeight = 22.sp),
                        color = cs.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.widthIn(max = 320.dp)
                    )

                    Spacer(Modifier.height(26.dp))
                    DeviceIdBox(deviceId = deviceId, onCopy = onCopy)
                    ui.hint?.let {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            it,
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 12.5.sp, lineHeight = 18.sp),
                            color = cs.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.padding(horizontal = 6.dp)
                        )
                    }

                    Spacer(Modifier.height(20.dp))
                    StatusRow(working = working, countdown = ui.countdown)
                    Spacer(Modifier.height(14.dp))

                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (showAdmin && ui.adminFirst) {
                            AdminButton(filled = true, onClick = onAdmin)
                        }
                        CheckButton(
                            label = ui.checkLabel,
                            working = working,
                            tonal = showAdmin && ui.adminFirst,
                            onClick = onCheck
                        )
                        if (showAdmin && !ui.adminFirst) {
                            AdminButton(filled = false, onClick = onAdmin)
                        }
                        TextButton(
                            onClick = onExit,
                            modifier = Modifier.fillMaxWidth().height(44.dp),
                            colors = ButtonDefaults.textButtonColors(contentColor = cs.onSurfaceVariant)
                        ) { Text("Exit app") }
                    }

                    Spacer(Modifier.height(18.dp))
                    Text(
                        "BugTraceX",
                        style = MaterialTheme.typography.bodySmall,
                        color = cs.outline
                    )
                }
            }

            SnackbarHost(
                hostState = snackbar,
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .systemBarsPadding()
                    .padding(16.dp)
            )
        }
    }
}

@Composable
private fun Emblem(working: Boolean, tone: Tone, badge: ImageVector) {
    val cs = MaterialTheme.colorScheme
    val tileBg = if (tone == Tone.Error) cs.errorContainer else cs.primaryContainer
    val tileFg = if (tone == Tone.Error) cs.onErrorContainer else cs.onPrimaryContainer
    val badgeBg = when (tone) {
        Tone.Error -> cs.error
        Tone.Warn -> cs.secondary
        Tone.Normal -> cs.primary
    }
    val badgeFg = when (tone) {
        Tone.Error -> cs.onError
        Tone.Warn -> cs.onSecondary
        Tone.Normal -> cs.onPrimary
    }

    Box(Modifier.size(104.dp)) {
        Box(
            modifier = Modifier
                .align(Alignment.Center)
                .size(88.dp)
                .clip(RoundedCornerShape(30.dp))
                .background(tileBg),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                painter = painterResource(R.drawable.ic_logo_mark),
                contentDescription = null,
                tint = tileFg,
                modifier = Modifier.size(54.dp)
            )
        }

        if (working) SpinnerRing(cs.primary)

        Box(
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .size(34.dp)
                .background(cs.background, CircleShape)
                .padding(3.dp)
                .background(badgeBg, CircleShape),
            contentAlignment = Alignment.Center
        ) {
            Icon(badge, contentDescription = null, tint = badgeFg, modifier = Modifier.size(18.dp))
        }
    }
}

@Composable
private fun SpinnerRing(color: Color) {
    val transition = rememberInfiniteTransition(label = "ring")
    val angle by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(durationMillis = 1100, easing = LinearEasing)),
        label = "ringAngle"
    )
    Canvas(Modifier.fillMaxSize()) {
        val w = 3.dp.toPx()
        drawArc(
            color = color,
            startAngle = angle - 90f,
            sweepAngle = 200f,
            useCenter = false,
            topLeft = Offset(w / 2, w / 2),
            size = Size(size.width - w, size.height - w),
            style = Stroke(width = w, cap = StrokeCap.Round)
        )
    }
}

@Composable
private fun DeviceIdBox(deviceId: String, onCopy: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = cs.surfaceContainerHigh,
        border = BorderStroke(1.dp, cs.outlineVariant)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable(onClickLabel = "Copy device ID", onClick = onCopy)
                .padding(start = 16.dp, top = 14.dp, bottom = 14.dp, end = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    "Your device ID",
                    style = MaterialTheme.typography.labelMedium,
                    color = cs.onSurfaceVariant
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    deviceId.chunked(4).joinToString(" "),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Medium,
                    letterSpacing = 1.sp,
                    color = cs.onSurface
                )
            }
            Box(Modifier.size(44.dp), contentAlignment = Alignment.Center) {
                Icon(
                    BtxIcons.ContentCopy,
                    contentDescription = null,
                    tint = cs.primary,
                    modifier = Modifier.size(22.dp)
                )
            }
        }
    }
}

@Composable
private fun StatusRow(working: Boolean, countdown: Boolean) {
    val cs = MaterialTheme.colorScheme
    Box(
        modifier = Modifier.fillMaxWidth().height(22.dp),
        contentAlignment = Alignment.Center
    ) {
        if (working) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                LinearProgressIndicator(
                    modifier = Modifier.width(120.dp).height(4.dp).clip(CircleShape),
                    trackColor = cs.surfaceContainerHighest
                )
                Text(
                    "Contacting server…",
                    style = MaterialTheme.typography.bodySmall.copy(fontSize = 13.sp),
                    color = cs.onSurfaceVariant
                )
            }
        } else if (countdown) {
            val transition = rememberInfiniteTransition(label = "countdown")
            val left by transition.animateFloat(
                initialValue = 1f,
                targetValue = 0f,
                animationSpec = infiniteRepeatable(tween(durationMillis = 10_000, easing = LinearEasing)),
                label = "countdownLeft"
            )
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                LinearProgressIndicator(
                    progress = { left },
                    modifier = Modifier.width(120.dp).height(4.dp).clip(CircleShape),
                    trackColor = cs.surfaceContainerHighest
                )
                Text(
                    "Checking again every 10 s",
                    style = MaterialTheme.typography.bodySmall.copy(fontSize = 13.sp),
                    color = cs.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun CheckButton(label: String, working: Boolean, tonal: Boolean, onClick: () -> Unit) {
    val content: @Composable RowScope.() -> Unit = {
        if (!working) {
            Icon(GateIcons.Refresh, contentDescription = null, modifier = Modifier.size(20.dp))
            Spacer(Modifier.width(8.dp))
        }
        Text(if (working) "Checking…" else label)
    }
    val m = Modifier.fillMaxWidth().height(52.dp)
    if (tonal) {
        FilledTonalButton(onClick = onClick, enabled = !working, modifier = m, content = content)
    } else {
        Button(onClick = onClick, enabled = !working, modifier = m, content = content)
    }
}

@Composable
private fun AdminButton(filled: Boolean, onClick: () -> Unit) {
    val content: @Composable RowScope.() -> Unit = {
        Icon(GateIcons.Send, contentDescription = null, modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(8.dp))
        Text("Message $ADMIN_HANDLE")
    }
    val m = Modifier.fillMaxWidth().height(52.dp)
    if (filled) {
        Button(onClick = onClick, modifier = m, content = content)
    } else {
        OutlinedButton(onClick = onClick, modifier = m, content = content)
    }
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

private fun copyDeviceId(ctx: Context, deviceId: String) {
    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText("Device ID", deviceId))
}

/** Admin ki Telegram chat kholta hai, Device ID wala message pehle se likha hua. */
private fun openAdminChat(ctx: Context, deviceId: String): Boolean {
    val text = "Hi, please approve my device for BugTraceX.\nDevice ID: $deviceId"
    val uri = Uri.parse("https://t.me/$ADMIN_USERNAME?text=${Uri.encode(text)}")
    val intent = Intent(Intent.ACTION_VIEW, uri)
    val host: Context = ctx.findActivity() ?: ctx
    if (host !is Activity) intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    return try {
        host.startActivity(intent)
        true
    } catch (e: Exception) {
        false
    }
}

/** Chhote custom icons (material-icons-extended ki jagah, BtxIcons jaisa hi tareeka). */
private object GateIcons {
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

    val Shield: ImageVector by lazy {
        icon("GateShield", "M12,1L3,5v6c0,5.55 3.84,10.74 9,12 5.16,-1.26 9,-6.45 9,-12L21,5l-9,-4zM10,17l-4,-4 1.41,-1.41L10,14.17l6.59,-6.59L18,9l-8,8z")
    }
    val Hourglass: ImageVector by lazy {
        icon("GateHourglass", "M6,2v6h0.01L6,8.01 10,12l-4,4 0.01,0.01H6V22h12v-5.99h-0.01L18,16l-4,-4 4,-3.99 -0.01,-0.01H18V2H6zM16,16.5V20H8v-3.5l4,-4 4,4zM12,11.5l-4,-4V4h8v3.5l-4,4z")
    }
    val Block: ImageVector by lazy {
        icon("GateBlock", "M12,2C6.48,2 2,6.48 2,12s4.48,10 10,10 10,-4.48 10,-10S17.52,2 12,2zM4,12c0,-4.42 3.58,-8 8,-8 1.85,0 3.55,0.63 4.9,1.69L5.69,16.9C4.63,15.55 4,13.85 4,12zM12,20c-1.85,0 -3.55,-0.63 -4.9,-1.69L18.31,7.1C19.37,8.45 20,10.15 20,12c0,4.42 -3.58,8 -8,8z")
    }
    val WifiOff: ImageVector by lazy {
        icon("GateWifiOff", "M23.64,7c-0.45,-0.34 -4.93,-4 -11.64,-4 -1.5,0 -2.89,0.19 -4.15,0.48L18.18,13.8 23.64,7zM3.41,1.31L2,2.72l2.05,2.05C2.03,5.51 0.78,6.46 0.36,6.77L12,21.5l3.91,-4.96 3.37,3.37 1.41,-1.41L3.41,1.31z")
    }
    val Clock: ImageVector by lazy {
        icon("GateClock", "M11.99,2C6.47,2 2,6.48 2,12s4.47,10 9.99,10C17.52,22 22,17.52 22,12S17.52,2 11.99,2zM12,20c-4.42,0 -8,-3.58 -8,-8s3.58,-8 8,-8 8,3.58 8,8 -3.58,8 -8,8zM12.5,7H11v6l5.25,3.15 0.75,-1.23 -4.5,-2.67z")
    }
    val Refresh: ImageVector by lazy {
        icon("GateRefresh", "M17.65,6.35C16.2,4.9 14.21,4 12,4c-4.42,0 -7.99,3.58 -7.99,8s3.57,8 7.99,8c3.73,0 6.84,-2.55 7.73,-6h-2.08c-0.82,2.33 -3.04,4 -5.65,4 -3.31,0 -6,-2.69 -6,-6s2.69,-6 6,-6c1.66,0 3.14,0.69 4.22,1.78L13,11h7V4l-2.35,2.35z")
    }
    val Warning: ImageVector by lazy {
        icon("GateWarning", "M1,21h22L12,2 1,21zM13,18h-2v-2h2v2zM13,14h-2v-4h2v4z")
    }
    val Send: ImageVector by lazy {
        icon("GateSend", "M2.01,21L23,12 2.01,3 2,10l15,2 -15,2z")
    }
}
