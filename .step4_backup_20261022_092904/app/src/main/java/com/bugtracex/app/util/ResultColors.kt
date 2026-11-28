package com.bugtracex.app.util

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.text.Spannable
import android.text.SpannableString
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.widget.TextView
import androidx.core.content.ContextCompat
import com.bugtracex.app.R

object ResultColors {
    // CDN/Server → Color mapping (known ones)
    val COLOR_MAP = mapOf(
        // CDN Providers
        "CLOUDFLARE" to Color.parseColor("#9C27B0"),
        "Cloudflare" to Color.parseColor("#9C27B0"),
        "AKAMAI" to Color.parseColor("#7B1FA2"),
        "Akamai" to Color.parseColor("#7B1FA2"),
        "CLOUDFRONT" to Color.parseColor("#8E24AA"),
        "CloudFront" to Color.parseColor("#8E24AA"),
        "FASTLY" to Color.parseColor("#AB47BC"),
        "Fastly" to Color.parseColor("#AB47BC"),
        "GOOGLE" to Color.parseColor("#BA68C8"),
        "Google" to Color.parseColor("#BA68C8"),
        "AZURE_CDN" to Color.parseColor("#CE93D8"),
        "Azure CDN" to Color.parseColor("#CE93D8"),
        "SUCURI" to Color.parseColor("#7E57C2"),
        "Sucuri" to Color.parseColor("#7E57C2"),
        "IMPERVA" to Color.parseColor("#6A1B9A"),
        "Imperva" to Color.parseColor("#6A1B9A"),
        "STACKPATH" to Color.parseColor("#8E24AA"),
        "StackPath" to Color.parseColor("#8E24AA"),

        // Web Servers
        "NGINX" to Color.parseColor("#1976D2"),
        "Nginx" to Color.parseColor("#1976D2"),
        "APACHE" to Color.parseColor("#388E3C"),
        "Apache" to Color.parseColor("#388E3C"),
        "IIS" to Color.parseColor("#F57C00"),
        "LITESPEED" to Color.parseColor("#0288D1"),
        "LiteSpeed" to Color.parseColor("#0288D1"),
        "CADDY" to Color.parseColor("#0277BD"),
        "TOMCAT" to Color.parseColor("#2E7D32"),
        "OPENRESTY" to Color.parseColor("#1565C0"),
        "HAPROXY" to Color.parseColor("#0D47A1"),

        // Hosting/Platforms
        "GITHUB" to Color.parseColor("#546E7A"),
        "VERCEL" to Color.parseColor("#455A64"),
        "NETLIFY" to Color.parseColor("#37474F"),
        "HEROKU" to Color.parseColor("#607D8B"),

        // Default
        "UNKNOWN" to Color.parseColor("#757575"),
    )

    // Cached hash colors for unknown servers (dynamic)
    private val hashColorCache = mutableMapOf<String, Int>()

    /**
     * Generate a unique, readable color from a string using hash.
     * Uses HSL-based generation for guaranteed good colors (100+ supported).
     */
    fun generateHashColor(key: String): Int {
        hashColorCache[key]?.let { return it }

        if (key.isBlank()) {
            return COLOR_MAP["UNKNOWN"] ?: Color.parseColor("#757575")
        }

        val hash = key.hashCode()
        // Use golden ratio hashing for even distribution
        val goldenHash = (hash * 2654435761u.toInt()).toLong() and 0xFFFFFFFFL

        // Hue: 0-360, evenly spread
        val hue = (goldenHash % 360).toInt()
        // Saturation: 55-75% for good visibility
        val saturation = 55 + (goldenHash shr 32) % 21
        // Lightness: 35-50% for good contrast on light backgrounds
        val lightness = 35 + (goldenHash shr 16) % 16

        val color = Color.HSVToColor(floatArrayOf(hue.toFloat(), saturation / 100f, lightness / 100f))
        hashColorCache[key] = color
        return color
    }

    /**
     * Get color for CDN or server. Checks known map first, then generates dynamic hash color.
     */
    fun getColorForCdnOrServer(cdn: String, server: String): Int {
        // Try CDN first
        COLOR_MAP[cdn]?.let { return it }
        // Try server in known map
        COLOR_MAP[server]?.let { return it }
        // Generate dynamic color for unknown server/cdn
        val key = if (cdn.isNotBlank() && cdn != "UNKNOWN") cdn else server
        return generateHashColor(key)
    }

    /**
     * Get light background color for row background.
     */
    fun getLightBgColor(cdn: String, server: String): Int {
        val base = getColorForCdnOrServer(cdn, server)
        // For known colors, return predefined light variants
        return when (base) {
            Color.parseColor("#9C27B0"), Color.parseColor("#7B1FA2"),
            Color.parseColor("#8E24AA"), Color.parseColor("#AB47BC"),
            Color.parseColor("#BA68C8"), Color.parseColor("#CE93D8"),
            Color.parseColor("#7E57C2"), Color.parseColor("#6A1B9A") ->
                Color.parseColor("#F3E5F5")  // Light Purple
            Color.parseColor("#1976D2"), Color.parseColor("#0288D1"),
            Color.parseColor("#0277BD"), Color.parseColor("#1565C0"),
            Color.parseColor("#0D47A1") ->
                Color.parseColor("#E3F2FD")  // Light Blue
            Color.parseColor("#388E3C"), Color.parseColor("#2E7D32") ->
                Color.parseColor("#E8F5E9")  // Light Green
            Color.parseColor("#F57C00") ->
                Color.parseColor("#FFF3E0")  // Light Orange
            Color.parseColor("#546E7A"), Color.parseColor("#455A64"),
            Color.parseColor("#37474F"), Color.parseColor("#607D8B") ->
                Color.parseColor("#ECEFF1")  // Light Gray
            else -> {
                // For dynamically generated colors, create a light version
                // by blending with white (88% white, 12% original color)
                val r = Color.red(base)
                val g = Color.green(base)
                val b = Color.blue(base)
                // Mix with white for a pastel/light version
                Color.rgb(
                    (235 + r * 20 / 255).coerceIn(0, 255),
                    (235 + g * 20 / 255).coerceIn(0, 255),
                    (235 + b * 20 / 255).coerceIn(0, 255)
                )
            }
        }
    }

    /**
     * Apply bold + colored text to a TextView for server/CDN display.
     */
    fun applyServerText(textView: TextView, text: String, cdn: String, server: String) {
        val displayText = if (cdn.isNotBlank() && cdn != "UNKNOWN") {
            "$cdn"
        } else if (server.isNotBlank()) {
            server
        } else {
            text
        }

        val color = getColorForCdnOrServer(cdn, server)

        val spannable = SpannableString(displayText)
        spannable.setSpan(
            ForegroundColorSpan(color),
            0,
            displayText.length,
            Spannable.SPAN_EXCLUSIVE_EXCLUSIVE
        )
        spannable.setSpan(
            StyleSpan(Typeface.BOLD),
            0,
            displayText.length,
            Spannable.SPAN_EXCLUSIVE_EXCLUSIVE
        )

        textView.text = spannable
    }

    // ================================================
    // ✅ NEW: HTTP status code → theme-aware color (dark-mode safe)
    // ================================================

    /**
     * Get the theme-resolved color-res-id for an HTTP status code bucket.
     * Uses @color/status_200 / status_3xx / status_4xx / status_5xx / status_unknown,
     * which have separate light (values/) and dark (values-night/) definitions —
     * so this automatically adapts to the active theme, unlike a hardcoded hex.
     */
    fun getStatusColorRes(statusCode: Int): Int = when (statusCode) {
        in 200..299 -> R.color.status_200
        in 300..399 -> R.color.status_3xx
        in 400..499 -> R.color.status_4xx
        in 500..599 -> R.color.status_5xx
        else -> R.color.status_unknown
    }

    /**
     * Resolve the actual ARGB color int for a status code, theme-aware.
     * Prefer this over hardcoded 0xFF... values in adapters.
     */
    fun getStatusColor(context: Context, statusCode: Int): Int =
        ContextCompat.getColor(context, getStatusColorRes(statusCode))
}


