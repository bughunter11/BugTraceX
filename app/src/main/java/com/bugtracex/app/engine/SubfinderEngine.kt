@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
package com.bugtracex.app.engine

import com.bugtracex.app.model.SourceItem
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Subfinder network engine (pure logic, UI / service se alag).
 * 9 built-in sources + custom URL-pattern sources. ScanService isse chalata hai.
 *
 * SUBFINDER_THREADS_V1
 * - threads = ek saath kitne DOMAINS process hon (1..MAX_THREADS). Har domain ke sources parallel chalte hain.
 * - Har source ka apna "gate" (semaphore) hai: threads badhane par bhi crt.sh / HackerTarget jaisi
 *   free APIs par ek saath limited requests jati hain (429 / ban se bachne ke liye).
 * - 429 / 5xx / network error par 1 retry (backoff ke saath). Timeout par retry nahi (time na barbaad ho).
 * - Callbacks ek Mutex se serialize hain, to service ke counters / file append / DB insert safe rehte hain.
 */
class SubfinderEngine {

    @Volatile private var client: OkHttpClient? = null
    @Volatile private var cancelled = false

    // Blocking HTTP calls ke liye alag limited view (Host/CIDR workers se takrao nahi)
    private val ioView: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(32)

    // source key -> concurrent request limit (sab domains/threads ke beech shared)
    private val gates = ConcurrentHashMap<String, Semaphore>()

    /** Chal rahi network calls turant tod do (Stop ke liye). */
    fun cancel() {
        cancelled = true
        try { client?.dispatcher?.cancelAll() } catch (_: Exception) {}
    }

    suspend fun run(
        domains: List<String>,
        sources: List<SourceItem>,
        timeoutSec: Long,
        onStart: (domain: String, done: Int, total: Int) -> Unit,
        onDone: (done: Int, total: Int) -> Unit,
        onFresh: suspend (domain: String, fresh: List<String>) -> Unit,
        threads: Int = DEFAULT_THREADS
    ) {
        cancelled = false
        gates.clear()
        client = buildClient(timeoutSec)

        val total = domains.size
        if (total == 0) return
        val workers = threads.coerceIn(1, MAX_THREADS).coerceAtMost(total)

        val seen = HashSet<String>()      // sirf cbLock ke andar use hota hai
        val cbLock = Mutex()
        val next = AtomicInteger(0)
        val done = AtomicInteger(0)

        coroutineScope {
            repeat(workers) {
                launch {
                    while (true) {
                        ensureActive()
                        val idx = next.getAndIncrement()
                        if (idx >= total) break
                        val domain = domains[idx]

                        cbLock.withLock { onStart(domain, done.get(), total) }

                        val found = fetchAll(domain, sources)
                        ensureActive() // Stop dabaya ho to adhoore result save na hon

                        cbLock.withLock {
                            val fresh = found.filter { seen.add(it) }.sorted()
                            if (fresh.isNotEmpty()) onFresh(domain, fresh)
                            onDone(done.incrementAndGet(), total)
                        }
                    }
                }
            }
        }
    }

    private fun buildClient(seconds: Long): OkHttpClient {
        val safe = seconds.coerceIn(3, 120)
        return OkHttpClient.Builder()
            .connectTimeout(safe, TimeUnit.SECONDS)
            .readTimeout(safe, TimeUnit.SECONDS)
            .callTimeout(safe * 3, TimeUnit.SECONDS)
            .followRedirects(true)
            .build()
    }

    private suspend fun fetchAll(domain: String, sources: List<SourceItem>): Set<String> =
        coroutineScope {
            val jobs = ArrayList<Deferred<Set<String>>>()
            fun enabled(id: String) = sources.firstOrNull { it.id == id }?.enabled ?: true
            fun source(key: String, permits: Int, block: () -> Set<String>) {
                jobs.add(async { gated(key, permits, block) })
            }
            if (enabled("crtsh")) source("crtsh", 3) { fetchCrtSh(domain) }
            if (enabled("hackertarget")) source("hackertarget", 1) { fetchHackerTarget(domain) }
            if (enabled("anubisdb")) source("anubisdb", 3) { fetchAnubisDB(domain) }
            if (enabled("alienvault")) source("alienvault", 2) { fetchAlienVault(domain) }
            if (enabled("wayback")) source("wayback", 2) { fetchWayback(domain) }
            if (enabled("urlscan")) source("urlscan", 2) { fetchUrlScan(domain) }
            if (enabled("threatcrowd")) source("threatcrowd", 1) { fetchThreatCrowd(domain) }
            if (enabled("bufferover")) source("bufferover", 2) { fetchBufferOver(domain) }
            if (enabled("rapiddns")) source("rapiddns", 2) { fetchRapidDns(domain) }
            sources.filter { it.isCustom && it.enabled }.forEach { s ->
                source("custom:" + hostOf(s.urlPattern), 2) { fetchCustom(s, domain) }
            }
            if (jobs.isEmpty()) emptySet() else jobs.awaitAll().flatten().toSet()
        }

    /** Gate ka permit pehle (suspend, thread nahi rokta), phir blocking call IO view par. */
    private suspend fun gated(key: String, permits: Int, block: () -> Set<String>): Set<String> {
        val gate = gates.getOrPut(key) { Semaphore(permits) }
        return gate.withPermit {
            withContext(ioView) {
                if (cancelled) emptySet() else try { block() } catch (_: Exception) { emptySet() }
            }
        }
    }

    private fun hostOf(pattern: String): String =
        pattern.substringAfter("://").substringBefore('/').substringBefore('?').ifEmpty { "x" }

    // ── helpers ──────────────────────────────────────────────────────────────

    private fun get(url: String, tries: Int = 2): String? {
        val c = client ?: return null
        var attempt = 0
        while (attempt < tries && !cancelled) {
            attempt++
            var retry = false
            try {
                val req = Request.Builder().url(url).header("User-Agent", "Mozilla/5.0").build()
                c.newCall(req).execute().use { resp ->
                    if (resp.isSuccessful) return resp.peekBody(MAX_BODY).string()
                    retry = resp.code == 429 || resp.code in 500..599
                }
            } catch (_: java.io.InterruptedIOException) {
                retry = false // timeout / cancel: dobara try karne se sirf time jayega
            } catch (_: Exception) {
                retry = true
            }
            if (!retry || attempt >= tries || cancelled) return null
            try {
                Thread.sleep(RETRY_BASE_MS * attempt + (0..400).random())
            } catch (_: InterruptedException) {
                return null
            }
        }
        return null
    }

    private fun add(res: MutableSet<String>, raw: String?, domain: String) {
        if (raw == null) return
        val c = raw.trim().lowercase().removePrefix("*.").trimEnd('.')
        if (c.length > domain.length + 1 && c.endsWith(".$domain") && c.none { it == ' ' || it == '*' }) {
            res.add(c)
        }
    }

    private fun regexScan(body: String, domain: String, out: MutableSet<String>) {
        val rx = Regex("([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+" + Regex.escape(domain), RegexOption.IGNORE_CASE)
        rx.findAll(body).forEach { add(out, it.value, domain) }
    }

    // ── sources ──────────────────────────────────────────────────────────────

    private fun fetchCustom(source: SourceItem, domain: String): Set<String> {
        val res = HashSet<String>()
        if (!source.urlPattern.contains("%s")) return res
        val body = get(source.urlPattern.replace("%s", domain)) ?: return res
        try { regexScan(body, domain, res) } catch (_: Exception) {}
        return res
    }

    private fun fetchCrtSh(domain: String): Set<String> {
        val res = HashSet<String>()
        // crt.sh aksar 502/503 deta hai -> 3 tries
        val body = get("https://crt.sh/?q=%25.$domain&output=json", tries = 3) ?: return res
        try {
            val arr = JSONArray(body)
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                for (field in arrayOf("name_value", "common_name")) {
                    obj.optString(field, "").split('\n', ',').forEach { add(res, it, domain) }
                }
            }
        } catch (_: Exception) {
            // JSON toota / truncate hua -> raw text se nikaal lo
            try { regexScan(body, domain, res) } catch (_: Exception) {}
        }
        return res
    }

    private fun fetchHackerTarget(domain: String): Set<String> {
        val res = HashSet<String>()
        val body = get("https://api.hackertarget.com/hostsearch/?q=$domain") ?: return res
        if (body.trimStart().startsWith("error", ignoreCase = true) || body.contains("API count", ignoreCase = true)) {
            return res
        }
        body.lineSequence().forEach { add(res, it.substringBefore(','), domain) }
        return res
    }

    private fun fetchAnubisDB(domain: String): Set<String> {
        val res = HashSet<String>()
        val body = get("https://jonlu.ca/anubis/subdomains/$domain") ?: return res
        try {
            val arr = JSONArray(body)
            for (i in 0 until arr.length()) add(res, arr.optString(i, ""), domain)
        } catch (_: Exception) {}
        return res
    }

    private fun fetchAlienVault(domain: String): Set<String> {
        val res = HashSet<String>()
        val body = get("https://otx.alienvault.com/api/v1/indicators/domain/$domain/passive_dns") ?: return res
        try {
            val arr = JSONObject(body).optJSONArray("passive_dns") ?: return res
            for (i in 0 until arr.length()) {
                add(res, arr.optJSONObject(i)?.optString("hostname", ""), domain)
            }
        } catch (_: Exception) {}
        return res
    }

    private fun fetchWayback(domain: String): Set<String> {
        val res = HashSet<String>()
        val url = "https://web.archive.org/cdx/search/cdx?url=*.$domain&output=text&fl=original&collapse=urlkey&limit=5000"
        val body = get(url) ?: return res
        try {
            val rx = Regex("https?://([a-z0-9.\\-]+\\." + Regex.escape(domain) + ")", RegexOption.IGNORE_CASE)
            rx.findAll(body).forEach { add(res, it.groupValues[1], domain) }
        } catch (_: Exception) {}
        return res
    }

    private fun fetchUrlScan(domain: String): Set<String> {
        val res = HashSet<String>()
        val body = get("https://urlscan.io/api/v1/search/?q=domain:$domain&size=200") ?: return res
        try {
            val results = JSONObject(body).optJSONArray("results") ?: return res
            for (i in 0 until results.length()) {
                val page = results.optJSONObject(i)?.optJSONObject("page") ?: continue
                add(res, page.optString("domain", ""), domain)
                add(res, page.optString("apexDomain", ""), domain)
            }
        } catch (_: Exception) {}
        return res
    }

    private fun fetchThreatCrowd(domain: String): Set<String> {
        val res = HashSet<String>()
        val body = get("https://www.threatcrowd.org/searchApi/v2/domain/report/?domain=$domain") ?: return res
        try {
            val arr = JSONObject(body).optJSONArray("subdomains") ?: return res
            for (i in 0 until arr.length()) add(res, arr.optString(i, ""), domain)
        } catch (_: Exception) {}
        return res
    }

    private fun fetchBufferOver(domain: String): Set<String> {
        val res = HashSet<String>()
        val body = get("https://dns.bufferover.run/dns?q=.$domain") ?: return res
        try {
            val json = JSONObject(body)
            for (key in arrayOf("FDNS_A", "RDNS")) {
                val arr = json.optJSONArray(key) ?: continue
                for (i in 0 until arr.length()) add(res, arr.optString(i, "").split(',').lastOrNull(), domain)
            }
        } catch (_: Exception) {}
        return res
    }

    private fun fetchRapidDns(domain: String): Set<String> {
        val res = HashSet<String>()
        val body = get("https://rapiddns.io/subdomain/$domain?full=1") ?: return res
        try {
            val rx = Regex("<td[^>]*>\\s*([a-z0-9.\\-]+\\." + Regex.escape(domain) + ")\\s*</td>", RegexOption.IGNORE_CASE)
            rx.findAll(body).forEach { add(res, it.groupValues[1], domain) }
        } catch (_: Exception) {}
        return res
    }

    companion object {
        private const val MAX_BODY = 16L * 1024L * 1024L
        private const val RETRY_BASE_MS = 1200L
        const val DEFAULT_THREADS = 3
        const val MAX_THREADS = 8
    }
}
