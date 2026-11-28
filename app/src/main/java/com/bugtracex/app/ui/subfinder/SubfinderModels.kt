package com.bugtracex.app.ui.subfinder

import com.bugtracex.app.model.SourceItem

/** 9 built-in sources - must match the fetch* function each represents in SubfinderViewModel. */
val BUILTIN_SUBFINDER_SOURCES = listOf(
    "crtsh" to "crt.sh",
    "hackertarget" to "HackerTarget",
    "anubisdb" to "AnubisDB",
    "alienvault" to "AlienVault OTX",
    "wayback" to "Wayback Machine",
    "urlscan" to "URLScan.io",
    "threatcrowd" to "ThreatCrowd",
    "bufferover" to "BufferOver",
    "rapiddns" to "RapidDNS",
)

data class SubfinderUiState(
    val domainsInput: String = "",
    val timeoutSeconds: String = "20",
    val threads: String = "3",
    val running: Boolean = false,
    val currentDomain: String = "",
    val scannedIndex: Int = 0,
    val totalDomains: Int = 0,
    val results: List<String> = emptyList(),
    val sources: List<SourceItem> = emptyList(),
    val showSourcesDialog: Boolean = false,
    val message: String? = null,
) {
    val domainCount: Int
        get() = domainsInput.split('\n').map { it.trim() }
            .count { it.isNotEmpty() && !it.startsWith("#") }

    val activeSourceCount: Int get() = sources.count { it.enabled }
}
