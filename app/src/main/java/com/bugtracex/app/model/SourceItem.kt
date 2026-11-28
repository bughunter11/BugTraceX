package com.bugtracex.app.model

/**
 * Represents one Subfinder source — either a built-in engine (crt.sh, HackerTarget, etc.)
 * or a user-added custom source defined by a URL pattern with %s as the domain placeholder.
 *
 * Built-in sources: isCustom = false, urlPattern is empty (handled natively in code).
 * Custom sources:   isCustom = true,  urlPattern holds something like
 *                    "https://api.example.com/search?domain=%s"
 */
data class SourceItem(
    val id: String,            // stable key: built-in source key ("crtsh", "hackertarget", ...) or a generated UUID for custom
    var name: String,
    var urlPattern: String,    // empty for built-in sources
    val isCustom: Boolean,
    var enabled: Boolean
)
