package com.bugtracex.app.ui.hostchecker

/** Ek output line, color ke saath - HostCheckerActivity ke appendColored() jaisa. */
data class CheckLine(
    val text: String,
    val color: Long,       // 0xAARRGGBB
    val bold: Boolean = false,
    val small: Boolean = false,
)

enum class CheckMethod { HEAD, GET, POST, PUT, DELETE, OPTIONS, TRACE, PATCH, CONNECT }
enum class CheckMode(val label: String) {
    HEADER("Header"), SNI("SNI Info"), IP("IP Address"), CDN("CDN Finder")
}

data class HostCheckUiState(
    val url: String = "",
    val method: CheckMethod = CheckMethod.HEAD,
    val mode: CheckMode = CheckMode.HEADER,
    val forceHttp: Boolean = false,
    val hideHost: Boolean = false,
    val multiIpResolve: Boolean = false,
    val running: Boolean = false,
    val lines: List<CheckLine> = emptyList(),
)
