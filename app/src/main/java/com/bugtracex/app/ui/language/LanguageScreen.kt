package com.bugtracex.app.ui.language

import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import com.bugtracex.app.ui.theme.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.core.os.LocaleListCompat
import androidx.compose.ui.res.stringResource
import com.bugtracex.app.R

data class AppLanguage(val tag: String, val label: String, val hint: String? = null)

/**
 * Naya language add karna ho to: values-<code>/strings.xml banao aur yaha ek line add karo.
 * ("night" values-night folder hai, language nahi - isliye list me nahi hai.)
 */
val APP_LANGUAGES = listOf(
    AppLanguage("system", "System default", "Follow device language"),
    AppLanguage("en", "English"),
    AppLanguage("zh", "中文（普通话）", "Mandarin Chinese"),
    AppLanguage("hi", "हिन्दी", "Hindi"),
    AppLanguage("es", "Español", "Spanish"),
    AppLanguage("fr", "Français", "French"),
    AppLanguage("ar", "العربية", "Arabic"),
    AppLanguage("bn", "বাংলা", "Bengali"),
    AppLanguage("pt", "Português", "Portuguese"),
    AppLanguage("ru", "Русский", "Russian"),
    AppLanguage("ur", "اردو", "Urdu"),
    AppLanguage("id", "Bahasa Indonesia", "Indonesian"),
    AppLanguage("de", "Deutsch", "German"),
    AppLanguage("ja", "日本語", "Japanese"),
    AppLanguage("sw", "Kiswahili", "Swahili"),
    AppLanguage("mr", "मराठी", "Marathi"),
    AppLanguage("te", "తెలుగు", "Telugu"),
    AppLanguage("tr", "Türkçe", "Turkish"),
    AppLanguage("ta", "தமிழ்", "Tamil"),
    AppLanguage("vi", "Tiếng Việt", "Vietnamese"),
    AppLanguage("ko", "한국어", "Korean"),
)

private fun currentTag(): String {
    val locales = AppCompatDelegate.getApplicationLocales()
    if (locales.isEmpty) return "system"
    val lang = locales.get(0)?.language?.let { if (it == "in") "id" else it }
    return APP_LANGUAGES.firstOrNull { it.tag == lang }?.tag ?: "system"
}

private fun applyLanguage(tag: String) {
    val locales = if (tag == "system") LocaleListCompat.getEmptyLocaleList()
    else LocaleListCompat.forLanguageTags(tag)
    // Activity recreate hoti hai naye locale ke saath - poore app me resources reload.
    AppCompatDelegate.setApplicationLocales(locales)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LanguageScreen(onBack: () -> Unit = {}) {
    var selected by remember { mutableStateOf(currentTag()) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.settings_language)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            items(APP_LANGUAGES) { lang ->
                val pick = {
                    if (selected != lang.tag) {
                        selected = lang.tag
                        applyLanguage(lang.tag)
                    }
                }
                ElevatedCard(
                    onClick = pick,
                    modifier = Modifier.fillMaxWidth(),
                    shape = MaterialTheme.shapes.medium,
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = selected == lang.tag, onClick = pick)
                        Column(Modifier.padding(start = 4.dp)) {
                            Text(lang.label, style = MaterialTheme.typography.titleMedium)
                            lang.hint?.let {
                                Text(
                                    it,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
