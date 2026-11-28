package com.bugtracex.app.ui.scanner

import com.bugtracex.app.model.ScannerResult

/** Kaun sa scanner: Host ya CIDR. Dono ek hi ViewModel / UI share karte hain. */
enum class ScanKind { HOST, CIDR }

/**
 * Input form ka state. Sab values String hain taaki TextField se seedha bind ho.
 * Host: [targets] = har line me ek domain/IP, [prefix] sirf Host me use hota hai.
 * CIDR: [targets] = har line me ek CIDR, [randomMode] sirf CIDR me use hota hai.
 * Defaults purane Activities jaise hi hain (skip 302 ON + jio redirect text).
 */
data class ScanForm(
    val targets: String = "",
    val prefix: String = "",
    val ports: String = "80",
    val timeout: String = "3",
    val threads: String = "100",
    val skipEnabled: Boolean = true,
    val skipText: String = "jio.com/BalanceExhaust",
    val randomMode: Boolean = false,
    val fileName: String? = null,
    val fileUri: String? = null
) {
    val hasFile: Boolean get() = fileUri != null && fileName != null
}

/** Screen ka poora UI state (inputs + live progress + results). */
data class ScanUiState(
    val kind: ScanKind,
    val form: ScanForm = ScanForm(),
    val running: Boolean = false,
    val paused: Boolean = false,
    val scanned: Int = 0,
    val total: Int = 0,
    val live: Int = 0,
    val speed: Double = 0.0,
    val startedAt: Long = 0L,
    val results: List<ScannerResult> = emptyList(),
    val serviceReady: Boolean = false
) {
    val progress: Float
        get() = if (total > 0) (scanned.toFloat() / total).coerceIn(0f, 1f) else 0f

    val failed: Int
        get() = (scanned - live).coerceAtLeast(0)

    /** Bacha hua time seconds me, -1 = pata nahi. */
    val etaSeconds: Long
        get() = if (speed > 0.0 && total > scanned) ((total - scanned) / speed).toLong() else -1L
}

/** One-shot events (Snackbar / Toast ke liye). */
sealed interface ScanEvent {
    data class Message(val text: String) : ScanEvent
    data class Finished(val stopped: Boolean, val hits: Int, val savedPath: String?) : ScanEvent
}

data class CidrStats(val ranges: Int, val totalIps: Long)

/** Pure parsing helpers - purane Activities ka logic, ek jagah. */
object ScanParser {

    private val CIDR_RE = Regex("""^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}$""")

    fun hosts(text: String): List<String> =
        text.split('\n')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .map {
                it.replace("https://", "").replace("http://", "")
                    .split("/")[0].split(":")[0]
            }
            .filter { it.isNotEmpty() }

    fun cidrs(text: String): List<String> =
        text.split('\n')
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }

    fun isValidCidr(s: String): Boolean {
        if (!CIDR_RE.matches(s)) return false
        val ip = s.substringBefore('/')
        val prefix = s.substringAfter('/').toInt()
        return prefix in 0..32 && ip.split('.').all { it.toInt() in 0..255 }
    }

    fun ports(raw: String): List<Int> {
        val parsed = raw.split(',')
            .mapNotNull { it.trim().toIntOrNull() }
            .filter { it in 1..65535 }
        return if (parsed.isEmpty()) listOf(80) else parsed
    }

    fun timeout(raw: String): Float =
        raw.trim().toFloatOrNull()?.takeIf { it > 0 } ?: 3f

    fun threads(raw: String): Int =
        raw.trim().toIntOrNull()?.coerceIn(1, 300) ?: 100

    /** Live preview: kitni ranges aur total IPs. */
    fun cidrStats(text: String): CidrStats {
        var ranges = 0
        var total = 0L
        for (c in cidrs(text)) {
            val p = c.substringAfter('/', "").toIntOrNull() ?: continue
            if (p !in 0..32) continue
            total += 1L shl (32 - p)
            ranges++
        }
        return CidrStats(ranges, total)
    }
}
