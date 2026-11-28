@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
package com.bugtracex.app.engine

import android.content.Context
import android.os.Environment
import com.bugtracex.app.util.CdnDatabase
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.trySendBlocking
import okhttp3.Dispatcher
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.io.*
import java.net.InetAddress
import java.text.SimpleDateFormat
import java.util.*
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

data class ScanTarget(val host: String, val port: Int)
data class ScanRecord(
    val host: String,
    val port: Int,
    val ip: String,
    val statusCode: Int,
    val cdn: String,
    val server: String
)

private const val TAG = "ScanEngine"

// Pre-compiled regexes
private val IP_REGEX   = Regex("""^\d+\.\d+\.\d+\.\d+$""")
private val CIDR_REGEX = Regex("""^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}$""")

class ScanEngine {

    var threadCount: Int = (Runtime.getRuntime().availableProcessors() * 10).coerceIn(50, 150)

    val liveCount    = AtomicInteger(0)
    val scannedCount = AtomicInteger(0)
    val totalCount   = AtomicInteger(0)
    val isRunning    = AtomicBoolean(false)
    val isPaused     = AtomicBoolean(false)
    private val onCompleteInvoked = AtomicBoolean(false)

    var onResultFound: ((ScanRecord) -> Unit)? = null
    var onProgress: ((scanned: Int, total: Int, live: Int) -> Unit)? = null
    var onComplete: ((success: Boolean, savedPath: String?) -> Unit)? = null

    var skipEnabled = false
    var skipText    = ""
    var scanMode    = ScanMode.HOST
    var httpMethod  = "HEAD"

    @Volatile private var scanTimeout: Float = 3f

    // ── Output file ────────────────────────────────────────────────────────────
    @Volatile private var outputWriter: BufferedWriter? = null
    @Volatile private var outputFileName = ""
    private val outputLock = Any()
    @Volatile private var outputInitialized = false
    private val writeCount = AtomicInteger(0)

    // ── Small LRU DNS cache (max 500 entries) ──────────────────────────────────
    private val dnsCache = object : LinkedHashMap<String, String>(512, 0.75f, true) {
        override fun removeEldestEntry(eldest: Map.Entry<String, String>) = size > 500
    }
    private val dnsCacheLock = Any()

    // ── HTTP clients ───────────────────────────────────────────────────────────
    private var baseClient: OkHttpClient = createClient()
    @Volatile private var trustAllClient: OkHttpClient? = null
    private val trustAllLock = Any()

    enum class ScanMode { HOST, CIDR }

    fun pause()  { isPaused.set(true) }
    fun resume() { isPaused.set(false) }

    fun terminate() {
        isRunning.set(false)
        isPaused.set(false)
        baseClient.dispatcher.cancelAll()
        try { baseClient.dispatcher.executorService.shutdownNow() } catch (_: Exception) {}
        baseClient     = createClient()
        trustAllClient = null
    }

    private fun createClient(): OkHttpClient {
        val timeoutSec = scanTimeout.toLong().coerceAtLeast(1)
        val dispatcher = Dispatcher().apply {
            maxRequests        = threadCount * 2
            maxRequestsPerHost = threadCount
        }
        return OkHttpClient.Builder()
            .dispatcher(dispatcher)
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .connectTimeout(timeoutSec, TimeUnit.SECONDS)
            .readTimeout(timeoutSec + 2, TimeUnit.SECONDS)
            .build()
    }

    private fun getOrCreateTrustAllClient(): OkHttpClient {
        trustAllClient?.let { return it }
        return synchronized(trustAllLock) {
            trustAllClient ?: buildTrustAllClient().also { trustAllClient = it }
        }
    }

    private fun buildTrustAllClient(): OkHttpClient {
        return try {
            val trustAll = arrayOf<javax.net.ssl.TrustManager>(
                object : javax.net.ssl.X509TrustManager {
                    override fun checkClientTrusted(
                        chain: Array<java.security.cert.X509Certificate>, authType: String) {}
                    override fun checkServerTrusted(
                        chain: Array<java.security.cert.X509Certificate>, authType: String) {}
                    override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
                }
            )
            val sslCtx = javax.net.ssl.SSLContext.getInstance("TLS")
            sslCtx.init(null, trustAll, java.security.SecureRandom())
            baseClient.newBuilder()
                .sslSocketFactory(sslCtx.socketFactory, trustAll[0] as javax.net.ssl.X509TrustManager)
                .hostnameVerifier { _, _ -> true }
                .build()
        } catch (_: Exception) { baseClient }
    }

    // ════════════════════════════════════════════════════════════════════════════
    // CORE: Channel-based worker pool  ←  friend ke exact pattern jesa
    // ════════════════════════════════════════════════════════════════════════════

    private suspend fun startWorkerPool(
        context: Context,
        fillJobs: suspend CoroutineScope.(jobChannel: Channel<suspend () -> Unit>) -> Unit
    ) = coroutineScope {

        // Buffer = threadCount * 2  (same as friend)
        val jobChannel = Channel<suspend () -> Unit>(threadCount * 2)
        // PARALLEL_SCANS_V1: har engine ka apna dispatcher. Elastic IO view => shared 64-thread
        // limit se independent, isliye Host/CIDR/Subfinder ek dusre ko starve nahi karte.
        val workerDispatcher = Dispatchers.IO.limitedParallelism(threadCount + 2)

        // Workers — friend ke exact pattern se copy
        val workers = List(threadCount) {
            launch(workerDispatcher) {
                try {
                    for (job in jobChannel) {
                        while (isPaused.get() && isRunning.get()) { delay(200) }
                        if (!isRunning.get()) break
                        try { job() }
                        catch (e: Exception) { if (e is CancellationException) throw e }
                    }
                } catch (_: CancellationException) {}
            }
        }

        // Producer — caller targets yahan bhejta hai
        try {
            withContext(workerDispatcher) { fillJobs(jobChannel) }
        } catch (e: Exception) {
            if (e !is CancellationException) e.printStackTrace()
        } finally {
            jobChannel.close()          // Channel band → workers khud ruk jayenge
            workers.forEach { it.join() }
        }

        finishScan(context)
    }

    // Ek target ka scan job banata hai — reusable lambda
    private fun makeScanJob(host: String, port: Int): suspend () -> Unit = {
        val record = scanOne(host, port)
        if (record != null) {
            appendToFileLocked(record)
            liveCount.incrementAndGet()
            onResultFound?.invoke(record)
        }
        scannedCount.incrementAndGet()
        onProgress?.invoke(scannedCount.get(), totalCount.get(), liveCount.get())
    }

    // ════════════════════════════════════════════════════════════════════════════
    // SCAN METHODS
    // ════════════════════════════════════════════════════════════════════════════

    // ── scanFile: File se lazily read karo, ek-ek line queue me bhejo ──────────
    suspend fun scanFile(
        context: Context,
        fileInfo: com.bugtracex.app.util.FileUtils.FileInfo,
        prefix: String?,
        ports: List<Int>,
        timeout: Float
    ) = coroutineScope {
        android.util.Log.d(TAG, "scanFile: ${fileInfo.name} | Mode: $scanMode | Threads: $threadCount")
        resetState(context, timeout)
        totalCount.set(0)

        startWorkerPool(context) { jobChannel ->
            var processedCount = 0L
            try {
                // readLinesStream callback non-suspend hai, isliye runBlocking bridge use karo
                // Ye file reader thread (IO) ko temporarily block karta hai —
                // same backpressure effect jo friend ke Channel(threads*2) se aata hai
                com.bugtracex.app.util.FileUtils.readLinesStream(context, fileInfo) { line ->
                    if (!isRunning.get()) return@readLinesStream false

                    val trimmed = line.trim()
                    if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("//"))
                        return@readLinesStream true

                    if (isPaused.get()) {
                        while (isPaused.get() && isRunning.get()) Thread.sleep(50)
                    }

                    if (scanMode == ScanMode.CIDR && CIDR_REGEX.matches(trimmed)) {
                        // CIDR line — expand karo
                        val prefixLen = trimmed.split('/').getOrNull(1)
                            ?.toIntOrNull()?.coerceIn(0, 32) ?: 32
                        val ipCount = 1L shl (32 - prefixLen)
                        totalCount.addAndGet(
                            (ipCount * ports.size).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                        )
                        for (ip in generateIPs(trimmed)) {
                            if (!isRunning.get()) return@readLinesStream false
                            for (port in ports) {
                                // ✅ FIX: trySendBlocking instead of runBlocking{send} — avoids occupying/
                                // blocking a shared Dispatchers.IO thread while waiting for channel capacity,
                                // which risked thread-pool starvation/deadlock on large scans
                                jobChannel.trySendBlocking(makeScanJob(ip, port))
                            }
                        }
                    } else {
                        // Normal host / domain / IP
                        val host = try {
                            trimmed.replace(Regex("^https?://", RegexOption.IGNORE_CASE), "")
                                .split("/")[0].split(":")[0].trim()
                        } catch (_: Exception) { null }

                        if (!host.isNullOrEmpty()) {
                            val finalHost = if (!prefix.isNullOrEmpty() && scanMode == ScanMode.HOST)
                                "$prefix.$host" else host
                            totalCount.addAndGet(ports.size)
                            for (port in ports) {
                                if (!isRunning.get()) return@readLinesStream false
                                // ✅ FIX: trySendBlocking instead of runBlocking{send} — see CIDR branch above
                                jobChannel.trySendBlocking(makeScanJob(finalHost, port))
                            }
                        }
                    }

                    processedCount++
                    if (processedCount % 10_000L == 0L) {
                        android.util.Log.d(TAG, "File: processed $processedCount lines")
                    }
                    true
                }
            } catch (e: Exception) {
                android.util.Log.e(TAG, "File producer error: ${e.message}", e)
            }
            android.util.Log.d(TAG, "File producer done: ~$processedCount lines")
        }
    }

    // ── scanTargets: Manual host list ─────────────────────────────────────────
    suspend fun scanTargets(
        context: Context,
        targets: List<ScanTarget>,
        timeout: Float
    ) = coroutineScope {
        android.util.Log.d(TAG, "scanTargets: ${targets.size} | Threads: $threadCount")
        resetState(context, timeout)
        totalCount.set(targets.size)

        startWorkerPool(context) { jobChannel ->
            for (target in targets) {
                if (!coroutineContext.isActive || !isRunning.get()) break
                while (isPaused.get() && isRunning.get()) { delay(500) }
                jobChannel.send(makeScanJob(target.host, target.port))
            }
        }
    }

    // ── scanCidr: Single CIDR range ───────────────────────────────────────────
    suspend fun scanCidr(
        context: Context,
        cidr: String,
        ports: List<Int>,
        timeout: Float
    ) = coroutineScope {
        android.util.Log.d(TAG, "scanCidr: $cidr | Threads: $threadCount")
        resetState(context, timeout)
        val prefixLen = cidr.trim().split('/').getOrNull(1)?.toIntOrNull() ?: 32
        val totalIPs  = if (prefixLen in 0..32) 1L shl (32 - prefixLen) else 0L
        totalCount.set((totalIPs * ports.size).coerceAtMost(Int.MAX_VALUE.toLong()).toInt())

        startWorkerPool(context) { jobChannel ->
            for (ip in generateIPs(cidr)) {
                if (!coroutineContext.isActive || !isRunning.get()) break
                while (isPaused.get() && isRunning.get()) { delay(500) }
                for (port in ports) {
                    jobChannel.send(makeScanJob(ip, port))
                }
            }
        }
    }

    // ── scanMultiCidr: Multiple CIDR ranges ───────────────────────────────────
    suspend fun scanMultiCidr(
        context: Context,
        cidrs: List<String>,
        ports: List<Int>,
        timeout: Float,
        randomMode: Boolean = false
    ) = coroutineScope {
        android.util.Log.d(TAG, "scanMultiCidr: ${cidrs.size} ranges | Threads: $threadCount")
        resetState(context, timeout)

        var totalIPs = 0L
        for (cidr in cidrs) {
            val pl = cidr.trim().split('/').getOrNull(1)?.toIntOrNull()?.coerceIn(0, 32) ?: 32
            totalIPs += (1L shl (32 - pl))
        }
        totalCount.set((totalIPs * ports.size).coerceAtMost(Int.MAX_VALUE.toLong()).toInt())

        startWorkerPool(context) { jobChannel ->
            for (cidr in cidrs) {
                if (!coroutineContext.isActive || !isRunning.get()) break
                val ipSeq = if (randomMode) generateShuffledIPs(cidr) else generateIPs(cidr)
                for (ip in ipSeq) {
                    if (!coroutineContext.isActive || !isRunning.get()) break
                    while (isPaused.get() && isRunning.get()) { delay(500) }
                    for (port in ports) {
                        jobChannel.send(makeScanJob(ip, port))
                    }
                }
            }
        }
    }

    // ── scanRandomCidr: LCG shuffled CIDR ────────────────────────────────────
    suspend fun scanRandomCidr(
        context: Context,
        cidr: String,
        ports: List<Int>,
        timeout: Float,
        maxIPs: Int = Int.MAX_VALUE
    ) = coroutineScope {
        android.util.Log.d(TAG, "scanRandomCidr LCG: $cidr | Threads: $threadCount")
        resetState(context, timeout)

        val prefixLen = cidr.trim().split('/').getOrNull(1)?.toIntOrNull()?.coerceIn(0, 32) ?: 32
        val limit     = if (maxIPs == Int.MAX_VALUE) Long.MAX_VALUE else maxIPs.toLong()
        val totalIPs  = minOf(limit, 1L shl (32 - prefixLen))
        totalCount.set((totalIPs * ports.size).coerceAtMost(Int.MAX_VALUE.toLong()).toInt())

        startWorkerPool(context) { jobChannel ->
            var count = 0L
            for (ip in generateShuffledIPs(cidr)) {
                if (!coroutineContext.isActive || !isRunning.get() || count >= limit) break
                while (isPaused.get() && isRunning.get()) { delay(500) }
                count++
                for (port in ports) {
                    jobChannel.send(makeScanJob(ip, port))
                }
            }
            android.util.Log.d(TAG, "LCG producer done: $count IPs")
        }
    }

    // ════════════════════════════════════════════════════════════════════════════
    // INTERNAL HELPERS
    // ════════════════════════════════════════════════════════════════════════════

    private fun resetState(context: Context? = null, timeout: Float = 3f) {
        scanTimeout = timeout
        isRunning.set(true)
        isPaused.set(false)
        liveCount.set(0)
        scannedCount.set(0)
        totalCount.set(0)
        outputInitialized = false
        closeOutputLocked()
        onCompleteInvoked.set(false)
        synchronized(dnsCacheLock) { dnsCache.clear() }
        trustAllClient = null
        baseClient = createClient()
        if (context != null) {
            synchronized(outputLock) { initOutputLocked(context) }
        }
    }

    private fun resolveIp(host: String): String {
        // LRU cache check
        synchronized(dnsCacheLock) { dnsCache[host] }?.let { return it }
        return try {
            val ip = InetAddress.getByName(host).hostAddress ?: host
            synchronized(dnsCacheLock) { dnsCache[host] = ip }
            ip
        } catch (_: Exception) { host }
    }

    private fun scanOne(host: String, port: Int): ScanRecord? {
        return try {
            val protocol = when (port) { 443, 8443, 4443 -> "https"; else -> "http" }
            val resolvedIp = resolveIp(host)
            val urlStr = when {
                protocol == "http"  && port == 80   -> "http://$host"
                protocol == "https" && port == 443  -> "https://$host"
                protocol == "http"  && port == 8080 -> "http://$host:8080"
                protocol == "https" && port == 8443 -> "https://$host:8443"
                else -> "$protocol://$host:$port"
            }

            val requestBuilder = Request.Builder()
                .url(urlStr)
                .header("User-Agent", "Mozilla/5.0")
                .header("Accept", "*/*")
                .header("Connection", "close")

            when (httpMethod.uppercase()) {
                "GET"     -> requestBuilder.get()
                "POST"    -> requestBuilder.post("".toRequestBody("text/plain".toMediaType()))
                "PUT"     -> requestBuilder.put("".toRequestBody("text/plain".toMediaType()))
                "DELETE"  -> requestBuilder.delete()
                "OPTIONS" -> requestBuilder.method("OPTIONS", null)
                "PATCH"   -> requestBuilder.patch("".toRequestBody("text/plain".toMediaType()))
                "TRACE"   -> requestBuilder.method("TRACE", null)
                else      -> requestBuilder.head()
            }
            val request = requestBuilder.build()

            val isRawIp = host.matches(IP_REGEX)
            val client  = if (isRawIp && protocol == "https") getOrCreateTrustAllClient() else baseClient

            var response: Response? = null
            try {
                response = client.newCall(request).execute()
                val code     = response.code
                val location = response.header("Location") ?: ""
                if (shouldSkip(skipEnabled, skipText, code, location)) return null
                if (code in 100..599) {
                    val headers      = response.headers.toMultimap().mapValues { it.value.joinToString(", ") }
                    val serverHeader = response.header("Server") ?: ""
                    val cdn          = CdnDatabase.detectCdn(serverHeader, headers)
                    return ScanRecord(host, port, resolvedIp, code, cdn, serverHeader)
                }
            } catch (_: Exception) {
            } finally {
                try { response?.close() } catch (_: Exception) {}
            }
            null
        } catch (_: Exception) { null }
    }

    private fun getOutputFileName() = when (scanMode) {
        ScanMode.HOST -> "host.txt"
        ScanMode.CIDR -> "cidr.txt"
    }

    private fun initOutputLocked(context: Context) {
        if (outputInitialized) return
        try {
            val fileName  = getOutputFileName()
            outputFileName = fileName
            val outputDir = File(
                Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                "BugTraceX"
            )
            if (!outputDir.exists()) outputDir.mkdirs()
            val fos = FileOutputStream(File(outputDir, fileName), true)
            outputWriter = BufferedWriter(OutputStreamWriter(fos, "UTF-8"), 65536)
            outputWriter?.write(
                "# BugTraceX Scan - ${SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())}\n" +
                "# host:port | status | ip | cdn | server\n" +
                "# ${"=".repeat(50)}\n"
            )
            outputWriter?.flush()
            outputInitialized = true
            android.util.Log.d(TAG, "Output ready: $fileName | Threads: $threadCount")
        } catch (e: Exception) {
            android.util.Log.e(TAG, "initOutput FAILED: ${e.message}", e)
        }
    }

    // ✅ AB — har hit pe turant flush
private fun appendToFileLocked(record: ScanRecord) {
    try {
        val line = "${record.host}:${record.port} | ${record.statusCode} | " +
            "${record.ip} | ${record.cdn} | ${record.server}\n"
        synchronized(outputLock) {
            outputWriter?.append(line)
            outputWriter?.flush()  // Hits rare hain — performance safe hai
        }
    } catch (e: Exception) {
        android.util.Log.e(TAG, "Write error: ${e.message}")
    }
}

    private fun closeOutputLocked(): String? {
        try {
            synchronized(outputLock) {
                outputWriter?.flush()
                outputWriter?.close()
            }
        } catch (_: Exception) {}
        outputWriter = null
        outputInitialized = false
        writeCount.set(0)
        return outputFileName.takeIf { it.isNotEmpty() }
    }

    private suspend fun finishScan(context: Context) {
        val savedName = closeOutputLocked()
        val success   = isRunning.get()
        isRunning.set(false)
        android.util.Log.d(TAG, "SCAN FINISHED: scanned=${scannedCount.get()}, " +
            "live=${liveCount.get()}, saved=$savedName")
        try {
            withContext(Dispatchers.Main) {
                if (onCompleteInvoked.compareAndSet(false, true)) {
                    onComplete?.invoke(success, savedName)
                }
            }
        } catch (e: Exception) {
            android.util.Log.e(TAG, "onComplete error: ${e.message}", e)
        }
    }
}

// ── IP Generators (unchanged) ──────────────────────────────────────────────────

fun generateIPs(cidr: String): Sequence<String> = sequence {
    val cParts    = cidr.trim().split('/')
    if (cParts.size != 2) return@sequence
    val ip        = cParts[0].trim()
    val prefixLen = cParts[1].trim().toIntOrNull() ?: return@sequence
    if (prefixLen !in 0..32) return@sequence
    val ipParts   = ip.split('.').mapNotNull { it.trim().toIntOrNull() }
    if (ipParts.size != 4 || ipParts.any { it !in 0..255 }) return@sequence
    val ipInt     = (ipParts[0] shl 24) or (ipParts[1] shl 16) or (ipParts[2] shl 8) or ipParts[3]
    val mask      = if (prefixLen == 0) 0 else (-1 shl (32 - prefixLen))
    val network   = ipInt and mask
    val totalHosts = 1L shl (32 - prefixLen)
    for (i in 0 until totalHosts) {
        val hostIp = network.toLong() or i
        yield("${(hostIp shr 24) and 0xFF}.${(hostIp shr 16) and 0xFF}" +
              ".${(hostIp shr 8) and 0xFF}.${hostIp and 0xFF}")
    }
}

fun generateShuffledIPs(cidr: String): Sequence<String> = sequence {
    val cParts    = cidr.trim().split('/')
    if (cParts.size != 2) return@sequence
    val ipStr     = cParts[0].trim()
    val prefixLen = cParts[1].trim().toIntOrNull() ?: return@sequence
    if (prefixLen !in 0..32) return@sequence
    val ipParts   = ipStr.split('.').mapNotNull { it.trim().toIntOrNull() }
    if (ipParts.size != 4 || ipParts.any { it !in 0..255 }) return@sequence
    val ipInt     = (ipParts[0] shl 24) or (ipParts[1] shl 16) or (ipParts[2] shl 8) or ipParts[3]
    val mask      = if (prefixLen == 0) 0 else (-1 shl (32 - prefixLen))
    val network   = (ipInt and mask).toLong()
    val m         = 1L shl (32 - prefixLen)

    if (m == 1L) {
        yield("${(network shr 24) and 0xFF}.${(network shr 16) and 0xFF}" +
              ".${(network shr 8) and 0xFF}.${network and 0xFF}")
        return@sequence
    }

    val a     = 1664525L
    val c     = 1013904223L
    val mask2 = m - 1L
    var x     = (System.nanoTime() xor (network * 2654435761L)) and mask2

    for (i in 0 until m) {
        val hostIp = network or x
        yield("${(hostIp shr 24) and 0xFF}.${(hostIp shr 16) and 0xFF}" +
              ".${(hostIp shr 8) and 0xFF}.${hostIp and 0xFF}")
        x = (a * x + c) and mask2
    }
}

fun shouldSkip(skipEnabled: Boolean, skipText: String, code: Int, location: String): Boolean {
    if (!skipEnabled) return false
    if (code == 302 && skipText.isNotEmpty()) return location.contains(skipText, ignoreCase = true)
    return false
}


