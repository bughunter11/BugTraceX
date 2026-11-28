package com.bugtracex.app.ui.about

import android.app.Dialog
import android.graphics.drawable.ColorDrawable
import android.view.Gravity
import android.view.ViewGroup
import android.view.Window
import androidx.activity.ComponentActivity
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.setViewTreeLifecycleOwner
import androidx.lifecycle.setViewTreeViewModelStoreOwner
import androidx.savedstate.setViewTreeSavedStateRegistryOwner
import com.bugtracex.app.R
import com.bugtracex.app.ui.components.ToolIcons
import com.bugtracex.app.ui.scanner.ScanIcons
import com.bugtracex.app.ui.theme.BugTraceXTheme

/**
 * Bottom-sheet style About dialog (redesigned).
 * Settings ke hero card pe click karne par khulta hai.
 */
fun showAboutBottomSheet(activity: ComponentActivity) {
    val version = runCatching {
        activity.packageManager.getPackageInfo(activity.packageName, 0).versionName
    }.getOrNull() ?: "1.0"

    val dialog = Dialog(activity)
    dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)

    val composeView = ComposeView(activity).apply {
        setViewTreeLifecycleOwner(activity)
        setViewTreeViewModelStoreOwner(activity)
        setViewTreeSavedStateRegistryOwner(activity)
        setContent {
            BugTraceXTheme(backdrop = false) {
                AboutSheet(versionName = version, onDismiss = { dialog.dismiss() })
            }
        }
    }
    dialog.setContentView(composeView)
    dialog.window?.apply {
        setBackgroundDrawable(ColorDrawable(android.graphics.Color.TRANSPARENT))
        setGravity(Gravity.BOTTOM)
        setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
    }
    dialog.show()
}

@Composable
fun AboutSheet(versionName: String, onDismiss: () -> Unit) {
    val cs = MaterialTheme.colorScheme

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(topStart = 32.dp, topEnd = 32.dp),
        color = com.bugtracex.app.ui.theme.glassDialogFill(),
        contentColor = cs.onSurface,
    ) {
        Column(modifier = Modifier.fillMaxWidth().heightIn(max = 700.dp)) {

            // drag handle
            Box(
                modifier = Modifier
                    .align(Alignment.CenterHorizontally)
                    .padding(top = 10.dp, bottom = 10.dp)
                    .width(40.dp)
                    .height(4.dp)
                    .clip(CircleShape)
                    .background(cs.outlineVariant)
            )

            Column(
                modifier = Modifier
                    .weight(1f, fill = false)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp),
                verticalArrangement = Arrangement.spacedBy(18.dp),
            ) {
                AboutHero(versionName)

                // ---- About the app ----
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    SectionHeading("About the app")
                    Text(
                        "BugTraceX is a lightweight network recon toolkit made for bug bounty " +
                            "hunters and security researchers. Scan hosts, sweep IP ranges, " +
                            "inspect headers and discover subdomains \u2014 all straight from your phone.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = cs.onSurface,
                    )
                    Text(
                        "Scans run in a foreground service, so long jobs keep going even when " +
                            "the app is in the background. Results are saved in Scan History " +
                            "and can be exported as CSV or JSON.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = cs.onSurfaceVariant,
                    )
                }

                // ---- Tools ----
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    SectionHeading("What\u2019s inside")
                    ToolInfoRow(
                        icon = ScanIcons.Radar,
                        title = "Host Scanner",
                        desc = "Check hosts and ports, detect CDN / WAF and real IPs.",
                        container = cs.primaryContainer,
                        content = cs.onPrimaryContainer,
                    )
                    ToolInfoRow(
                        icon = ScanIcons.Network,
                        title = "CIDR Scanner",
                        desc = "Sweep IP ranges, with random-order scanning.",
                        container = cs.secondaryContainer,
                        content = cs.onSecondaryContainer,
                    )
                    ToolInfoRow(
                        icon = ToolIcons.ShieldCheck,
                        title = "Host Checker",
                        desc = "Headers, SNI / TLS info, IP resolve and CDN finder.",
                        container = cs.tertiaryContainer,
                        content = cs.onTertiaryContainer,
                    )
                    ToolInfoRow(
                        icon = ToolIcons.Branch,
                        title = "Subfinder",
                        desc = "Subdomain enumeration from 9 sources plus your own custom ones.",
                        container = cs.primary,
                        content = cs.onPrimary,
                    )
                }

                // ---- Highlights ----
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    HighlightChip("Fast", Modifier.weight(1f))
                    HighlightChip("Lightweight", Modifier.weight(1f))
                    HighlightChip("Private", Modifier.weight(1f))
                }

                // ---- Developer ----
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    SectionHeading("Developer")
                    DeveloperCard()
                }

                // UPDATEKIT: manual "Check for updates" card
                com.bugtracex.app.update.UpdateAboutCard()

                // ---- Disclaimer ----
                Text(
                    "Only scan systems you own or are authorized to test.",
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp),
                    style = MaterialTheme.typography.labelMedium,
                    color = cs.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
            }

            Button(
                onClick = onDismiss,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 16.dp)
                    .height(52.dp),
            ) {
                Text("Close", style = MaterialTheme.typography.labelLarge)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Pieces
// ---------------------------------------------------------------------------

@Composable
private fun AboutHero(versionName: String) {
    val cs = MaterialTheme.colorScheme
    val on = cs.onPrimaryContainer
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.extraLarge)
            .background(Brush.linearGradient(listOf(cs.primaryContainer, cs.tertiaryContainer)))
            .padding(vertical = 26.dp, horizontal = 20.dp),
        contentAlignment = Alignment.Center,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Image(
                painter = painterResource(R.drawable.ic_logo_full),
                contentDescription = "BugTraceX logo",
                modifier = Modifier
                    .size(84.dp)
                    .clip(MaterialTheme.shapes.large),
            )
            Spacer(Modifier.height(14.dp))
            Text(
                "BugTraceX",
                style = MaterialTheme.typography.headlineMedium,
                color = on,
            )
            Text(
                "Network recon toolkit",
                style = MaterialTheme.typography.bodyMedium,
                color = on.copy(alpha = 0.85f),
                modifier = Modifier.padding(top = 2.dp),
            )
            Spacer(Modifier.height(12.dp))
            Surface(shape = CircleShape, color = on.copy(alpha = 0.12f)) {
                Text(
                    "Version $versionName",
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
                    style = MaterialTheme.typography.labelMedium,
                    color = on,
                )
            }
        }
    }
}

@Composable
private fun SectionHeading(text: String) {
    Text(
        text = text,
        modifier = Modifier.padding(start = 4.dp),
        style = MaterialTheme.typography.labelLarge,
        color = MaterialTheme.colorScheme.primary,
    )
}

@Composable
private fun ToolInfoRow(
    icon: ImageVector,
    title: String,
    desc: String,
    container: Color,
    content: Color,
) {
    val cs = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = cs.surfaceContainerHigh,
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(container),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, contentDescription = null, tint = content, modifier = Modifier.size(24.dp))
            }
            Spacer(Modifier.width(14.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(
                    desc,
                    style = MaterialTheme.typography.bodySmall,
                    color = cs.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun HighlightChip(text: String, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        shape = CircleShape,
        color = MaterialTheme.colorScheme.secondaryContainer,
        contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
    ) {
        Text(
            text,
            modifier = Modifier.padding(vertical = 9.dp),
            textAlign = TextAlign.Center,
            style = MaterialTheme.typography.labelLarge,
        )
    }
}

@Composable
private fun DeveloperCard() {
    val cs = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.extraLarge,
        color = cs.surfaceContainer,
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(56.dp)
                    .clip(CircleShape)
                    .background(Brush.linearGradient(listOf(cs.primary, cs.tertiary))),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    "R",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = cs.onPrimary,
                )
            }
            Spacer(Modifier.width(16.dp))
            Column {
                Text(
                    "Raj",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    "Developer \u00B7 RAJ_Maker",
                    style = MaterialTheme.typography.bodyMedium,
                    color = cs.onSurfaceVariant,
                )
                Text(
                    "@BugTraceX",
                    style = MaterialTheme.typography.bodySmall,
                    color = cs.primary,
                    modifier = Modifier.padding(top = 2.dp),
                )
            }
        }
    }
}
