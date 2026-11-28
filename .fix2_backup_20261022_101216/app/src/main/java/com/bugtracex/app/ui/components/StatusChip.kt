package com.bugtracex.app.ui.components

import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

enum class UiStatus(val label: String) {
    Idle("Idle"),
    Running("Running"),
    Success("Success"),
    Warning("Warning"),
    Error("Error"),
}

@Composable
fun StatusChip(
    status: UiStatus,
    modifier: Modifier = Modifier,
    label: String = status.label,
) {
    val scheme = MaterialTheme.colorScheme
    val (container, content) = when (status) {
        UiStatus.Idle -> scheme.surfaceVariant to scheme.onSurfaceVariant
        UiStatus.Running -> scheme.primaryContainer to scheme.onPrimaryContainer
        UiStatus.Success -> scheme.tertiaryContainer to scheme.onTertiaryContainer
        UiStatus.Warning -> scheme.secondaryContainer to scheme.onSecondaryContainer
        UiStatus.Error -> scheme.errorContainer to scheme.onErrorContainer
    }

    Surface(modifier = modifier, shape = RoundedCornerShape(50), color = container, contentColor = content) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            when (status) {
                UiStatus.Running -> CircularProgressIndicator(
                    modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = content,
                )
                UiStatus.Success -> Icon(Icons.Filled.CheckCircle, null, Modifier.size(16.dp))
                UiStatus.Warning -> Icon(Icons.Filled.Warning, null, Modifier.size(16.dp))
                UiStatus.Error -> Icon(Icons.Filled.Error, null, Modifier.size(16.dp))
                UiStatus.Idle -> Icon(Icons.Filled.Info, null, Modifier.size(16.dp))
            }
            Text(
                text = label,
                modifier = Modifier.padding(start = 6.dp),
                style = MaterialTheme.typography.labelLarge,
            )
        }
    }
}
