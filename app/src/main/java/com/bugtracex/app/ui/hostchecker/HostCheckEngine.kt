package com.bugtracex.app.ui.hostchecker

import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Locale
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Host Checker engine - ported 1:1 from HostCheckerActivity.java (948 lines).
 * Trust-all SSL (same as before - this tool is explicitly for inspecting
 * TLS/HTTP responses, including hosts with self-signed/invalid certs).
 * Runs on a background coroutine; emits CheckLine via onLine, honours
 * isCancelled via the cancel() flag for a responsive Stop button.
 */
class HostCheckEngine {

    @Volatile private var isCancelled = false
    @Volatile private var activeSocket: Socket? = null
    @Volatile private var activeConn: HttpURLConnection? = null
    private var actualDomain = ""
    private var hideHost = false

    var onLine: ((CheckLine) -> Unit)? = null

    companion object {
        init {
            try {
                val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                    override fun checkClientTrusted(c: Array<out X509Certificate>?, a: String?) {}
                    override fun checkServerTrusted(c: Array<out X509Certificate>?, a: String?) {}
                    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
                })
                val ctx = SSLContext.getInstance("TLS")
                ctx.init(null, trustAll, SecureRandom())
                HttpsURLConnection.setDefaultSSLSocketFactory(ctx.socketFactory)
                HttpsURLConnection.setDefaultHostnameVerifier { _, _ -> true }
            } catch (_: Exception) {}
        }
    }

    fun cancel() {
        isCancelled = true
        try { activeSocket?.close() } catch (_: Exception) {}
        try { activeConn?.disconnect() } catch (_: Exception) {}
        activeSocket = null
        activeConn = null
    }

    fun run(
        url: String,
        method: CheckMethod,
        mode: CheckMode,
        forceHttp: Boolean,
        hideHost: Boolean,
        multiIpResolve: Boolean,
    ) {
        isCancelled = false
        this.hideHost = hideHost
        actualDomain = url.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
        try {
            when (mode) {
                CheckMode.HEADER -> runHeaderMode(url, method, forceHttp, multiIpResolve)
                CheckMode.SNI -> runSniMode(url)
                CheckMode.IP -> runIpMode(url)
                CheckMode.CDN -> runCdnMode(url)
            }
        } finally {
            activeSocket = null
            activeConn = null
            if (isCancelled) emit("Stopped.", 0xFFF44336, bold = true)
        }
    }

    // ---- HEADER MODE ----

    private fun runHeaderMode(target: String, method: CheckMethod, forceHttp: Boolean, multiIp: Boolean) {
        if (isCancelled) return
        if (multiIp) { runMultiIpResolve(target, method, forceHttp); return }

        val startTime = System.currentTimeMillis()
        var urlStr = if (target.startsWith("http")) target else "https://$target"
        if (forceHttp) urlStr = urlStr.replace("https://", "http://")
        val safeMethod = if (method == CheckMethod.CONNECT) "HEAD" else method.name

        try {
            val url = URL(urlStr)
            val domain = url.host
            val port = if (url.port != -1) url.port else if (urlStr.startsWith("https")) 443 else 80
            val path = url.path.ifEmpty { "/" }
            val isHttps = urlStr.startsWith("https") && !forceHttp

            val headers = linkedMapOf<String, MutableList<String>>()
            var code = 0; var message = ""; var server = ""; var location = ""

            if (isCancelled) return

            if (hideHost) {
                val socket = openSocket(domain, port, isHttps)
                try {
                    if (isCancelled) return
                    writeRequest(socket, safeMethod, path, domain)
                    val r = BufferedReader(InputStreamReader(socket.getInputStream()))
                    val first = r.readLine()
                    if (first != null) {
                        val parts = first.split(" ", limit = 3)
                        code = parts.getOrNull(1)?.toIntOrNull() ?: 0
                        message = parts.getOrNull(2) ?: ""
                    }
                    var line = r.readLine()
                    while (!isCancelled && line != null && line.trim().isNotEmpty()) {
                        val ci = line.indexOf(':')
                        if (ci > 0) {
                            val k = line.substring(0, ci).trim().lowercase(Locale.US)
                            val v = line.substring(ci + 1).trim()
                            if (k.isNotEmpty() && v.isNotEmpty()) headers.getOrPut(k) { mutableListOf() }.add(v)
                        }
                        line = r.readLine()
                    }
                } finally {
                    try { socket.close() } catch (_: Exception) {}
                    activeSocket = null
                }
            } else {
                val conn = url.openConnection() as HttpURLConnection
                activeConn = conn
                conn.requestMethod = safeMethod
                conn.connectTimeout = 5000
                conn.readTimeout = 5000
                conn.instanceFollowRedirects = false
                conn.setRequestProperty("User-Agent", "Mozilla/5.0")
                conn.setRequestProperty("Accept", "*/*")
                try {
                    if (isCancelled) return
                    conn.connect()
                    if (isCancelled) return
                    code = conn.responseCode
                    message = conn.responseMessage ?: ""
                    server = conn.getHeaderField("Server") ?: ""
                    location = conn.getHeaderField("Location") ?: ""
                    for ((key, values) in conn.headerFields) {
                        if (isCancelled) break
                        if (key == null || values.isNullOrEmpty()) continue
                        val joined = joinValues(values)
                        if (joined.isBlank()) continue
                        val lk = key.lowercase(Locale.US)
                        headers.getOrPut(lk) { values.toMutableList() }
                    }
                } finally {
                    conn.disconnect()
                    activeConn = null
                }
            }

            if (isCancelled) return

            val time = System.currentTimeMillis() - startTime
            emitSeparator()
            emit("URL \u00bb ${mask(urlStr)}", 0xFF00BCD4, bold = true)
            emit("Method \u00bb $safeMethod", 0xFFFFC107, bold = true)
            emit("Host \u00bb ${mask(domain)}", 0xFFFFFFFF)
            emit(
                if (time <= 150) "Response Time \u00bb FAST (${time} ms)" else "Response Time \u00bb SLOW (${time} ms)",
                if (time <= 150) 0xFF4CAF50 else 0xFFF44336, bold = true,
            )
            emitDivider()

            if (server.isEmpty()) server = headers["server"]?.let { joinValues(it) } ?: ""
            if (server.isNotEmpty()) {
                val suffix = if (server.lowercase(Locale.US).contains("cloudflare")) " (cloudflare)" else ""
                emit(mask("Server: $server$suffix"), 0xFFFF9800, bold = true)
            }

            val sc = statusColor(code)
            emit("HTTP/1.1 $code $message", sc, bold = true)

            if (location.isEmpty()) location = headers["location"]?.let { joinValues(it) } ?: ""
            if (code in 300..399 && location.isNotEmpty()) {
                emit("${mask(urlStr)} -> ${mask(location)}", 0xFFFFC107)
            }

            emitSeparator()

            val shown = mutableSetOf<String>()
            val priority = listOf(
                "server", "cf-ray", "cf-cache-status", "strict-transport-security",
                "content-type", "cache-control", "cache-status", "date", "connection", "location",
            )
            for (pk in priority) {
                if (isCancelled) return
                headers[pk]?.let { v -> joinValues(v).takeIf { it.isNotEmpty() }?.let { emitHeaderLine(pk, it); shown.add(pk) } }
            }
            for ((key, values) in headers) {
                if (isCancelled) return
                if (key !in shown) joinValues(values).takeIf { it.isNotEmpty() }?.let { emitHeaderLine(key, it) }
            }
            emitSeparator()
            if (server.isNotEmpty()) {
                val suffix = if (server.lowercase(Locale.US).contains("cloudflare")) " (cloudflare)" else ""
                emit(mask("Server: $server$suffix"), 0xFFFF9800, bold = true)
            }
            emitSeparator()
        } catch (e: Exception) {
            if (!isCancelled) emit("Error: ${mask(e.message ?: "unknown")}", 0xFFF44336, bold = true)
        }
    }

    // ---- MULTI IP RESOLVE ----

    private fun runMultiIpResolve(target: String, method: CheckMethod, forceHttp: Boolean) {
        if (isCancelled) return
        try {
            var urlStr = if (target.startsWith("http")) target else "https://$target"
            if (forceHttp) urlStr = urlStr.replace("https://", "http://")
            val urlObj = URL(urlStr)
            val domain = urlObj.host
            val isHttps = urlStr.startsWith("https") && !forceHttp
            val port = if (urlObj.port != -1) urlObj.port else if (isHttps) 443 else 80
            val path = urlObj.path.ifEmpty { "/" }
            val safeMethod = if (method == CheckMethod.CONNECT) "HEAD" else method.name

            emitSeparator()
            emit("Multi IP Resolve", 0xFF9C27B0, bold = true)
            emit("Domain \u00bb ${mask(domain)}", 0xFF00BCD4)
            emit("Resolving all IPs...", 0xFFE2E8F0)
            emitDivider()

            if (isCancelled) return
            val ips = InetAddress.getAllByName(domain)
            if (ips.isEmpty()) { emit("No IPs found for domain", 0xFFF44336, bold = true); return }

            emit("${ips.size} IP(s) found", 0xFF4CAF50, bold = true)
            emitSeparator()

            ips.forEachIndexed { i, ip ->
                if (isCancelled) return
                val addr = ip.hostAddress ?: return@forEachIndexed
                val isV6 = addr.contains(":")
                emit("-- IP ${i + 1}/${ips.size} -> $addr [${if (isV6) "IPv6" else "IPv4"}]", 0xFFFFC107, bold = true)
                runHeaderForIp(domain, addr, port, path, isHttps, safeMethod)
                if (!isCancelled) emitSeparator()
            }
        } catch (e: Exception) {
            if (!isCancelled) emit("Multi-IP Error: ${mask(e.message ?: "unknown")}", 0xFFF44336, bold = true)
        }
    }

    private fun runHeaderForIp(domain: String, ipAddr: String, port: Int, path: String, isHttps: Boolean, method: String) {
        if (isCancelled) return
        val startTime = System.currentTimeMillis()
        try {
            val headers = linkedMapOf<String, MutableList<String>>()
            var code = 0; var message = ""
            val socket = openSocketByIp(ipAddr, port, isHttps, domain)
            try {
                if (isCancelled) return
                writeRequest(socket, method, path, domain)
                val r = BufferedReader(InputStreamReader(socket.getInputStream()))
                val first = r.readLine()
                if (first != null) {
                    val parts = first.split(" ", limit = 3)
                    code = parts.getOrNull(1)?.toIntOrNull() ?: 0
                    message = parts.getOrNull(2) ?: ""
                }
                var line = r.readLine()
                while (!isCancelled && line != null && line.trim().isNotEmpty()) {
                    val ci = line.indexOf(':')
                    if (ci > 0) {
                        val k = line.substring(0, ci).trim().lowercase(Locale.US)
                        val v = line.substring(ci + 1).trim()
                        if (k.isNotEmpty() && v.isNotEmpty()) headers.getOrPut(k) { mutableListOf() }.add(v)
                    }
                    line = r.readLine()
                }
            } finally {
                try { socket.close() } catch (_: Exception) {}
                activeSocket = null
            }

            if (isCancelled) return
            val time = System.currentTimeMillis() - startTime
            emit(if (time <= 150) "  FAST (${time} ms)" else "  SLOW (${time} ms)", if (time <= 150) 0xFF4CAF50 else 0xFFF44336)
            val sc = statusColor(code)
            emit("  HTTP/1.1 $code${if (message.isEmpty()) "" else " $message"}", sc, bold = true)

            headers["server"]?.let { sv ->
                val server = joinValues(sv)
                val sfx = if (server.lowercase(Locale.US).contains("cloudflare")) " (cloudflare)" else ""
                emit(mask("  Server: $server$sfx"), 0xFFFF9800)
            }
            headers["cf-ray"]?.let { emit("  cf-ray: ${joinValues(it)}", 0xFF9C27B0) }
            headers["cf-cache-status"]?.let { emit("  cf-cache-status: ${joinValues(it)}", 0xFF9C27B0) }
            if (code in 300..399) headers["location"]?.let { emit(mask("  -> ${joinValues(it)}"), 0xFFFFC107) }

            listOf("content-type", "cache-control", "x-powered-by", "via", "x-cache").forEach { pk ->
                if (isCancelled) return
                headers[pk]?.let { v -> joinValues(v).takeIf { it.isNotEmpty() }?.let { emit("  $pk: $it", 0xFFCFD8DC) } }
            }
        } catch (e: Exception) {
            activeSocket = null
            if (!isCancelled) emit("  ${mask(e.message ?: "Connection failed")}", 0xFFF44336)
        }
    }

    // ---- SNI MODE ----

    private fun runSniMode(target: String) {
        if (isCancelled) return
        try {
            val domain = target.replace(Regex("https?://"), "").split("/")[0].split(":")[0]
            emitSeparator()
            emit("TLS Connecting...", 0xFF4CAF50, bold = true)

            val f = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = f.createSocket() as SSLSocket
            activeSocket = ssl
            if (isCancelled) { ssl.close(); return }
            ssl.connect(InetSocketAddress(domain, 443), 5000)
            ssl.soTimeout = 5000
            val p = ssl.sslParameters
            p.serverNames = listOf(SNIHostName(domain))
            ssl.sslParameters = p
            ssl.startHandshake()

            try {
                if (isCancelled) return
                emit("TLS Connected", 0xFF4CAF50, bold = true)
                val sess = ssl.session
                emit("Protocol: ${sess.protocol}", 0xFFE2E8F0)
                emit("Cipher: ${sess.cipherSuite}", 0xFFE2E8F0)
                emitDivider()

                val certs = sess.peerCertificates
                certs?.forEachIndexed { i, cert ->
                    if (isCancelled) return
                    if (cert !is X509Certificate) return@forEachIndexed
                    emit("Certificate ${i + 1}", 0xFF9C27B0, bold = true)
                    emit("  Issuer: ${mask(cert.issuerDN.name)}", 0xFF2E7D32)
                    emit("  Subject: ${mask(cert.subjectDN.name)}", 0xFF2196F3, bold = true)
                    val sans = cert.subjectAlternativeNames
                    if (sans != null) {
                        val sb = StringBuilder()
                        for (san in sans) {
                            if (san.size >= 2 && san[0] == 2) {
                                if (sb.isNotEmpty()) sb.append(", ")
                                sb.append(san[1])
                            }
                        }
                        if (sb.isNotEmpty()) emit("  SAN: ${mask(sb.toString())}", 0xFF9C27B0)
                    }
                    emit("  Expiry: ${cert.notAfter}", 0xFFFF9800)
                    emitDivider()
                }
            } finally {
                try { ssl.close() } catch (_: Exception) {}
                activeSocket = null
            }
        } catch (e: Exception) {
            activeSocket = null
            if (!isCancelled) emit("SNI Error: ${e.message}", 0xFFF44336, bold = true)
        }
    }

    // ---- IP MODE ----

    private fun runIpMode(target: String) {
        if (isCancelled) return
        try {
            val domain = target.replace(Regex("https?://"), "").split("/")[0].split(":")[0]
            emit("Resolving: ${mask(domain)}", 0xFFE2E8F0, bold = true)
            emitDivider()
            if (isCancelled) return
            val ips = InetAddress.getAllByName(domain)
            if (ips.isEmpty()) { emit("  No IPs found", 0xFFF44336, bold = true); return }
            for (ip in ips) {
                if (isCancelled) return
                val addr = ip.hostAddress ?: continue
                val v6 = addr.contains(":")
                emit("  [${if (v6) "IPv6" else "IPv4"}] $addr", if (v6) 0xFF2196F3 else 0xFF4CAF50)
                emitDivider()
            }
        } catch (e: Exception) {
            if (!isCancelled) emit("IP Error: ${e.message}", 0xFFF44336, bold = true)
        }
    }

    // ---- CDN MODE ----

    private fun runCdnMode(target: String) {
        if (isCancelled) return
        try {
            val urlStr = if (target.startsWith("http")) target else "https://$target"
            val conn = URL(urlStr).openConnection() as HttpURLConnection
            activeConn = conn
            conn.requestMethod = "HEAD"
            conn.connectTimeout = 5000
            conn.readTimeout = 5000
            try {
                if (isCancelled) return
                conn.connect()
                if (isCancelled) return
                val headers = conn.headerFields
                val server = conn.getHeaderField("Server") ?: ""
                val hLower = mutableMapOf<String, String>()
                for ((key, values) in headers) {
                    if (key != null) hLower[key.lowercase(Locale.US)] = joinValues(values).lowercase(Locale.US)
                }
                val sl = server.lowercase(Locale.US)
                var cdn = "Not Detected"; var cdnColor = 0xFFF44336L
                when {
                    sl.contains("cloudflare") || hLower.containsKey("cf-ray") -> { cdn = "Cloudflare"; cdnColor = 0xFF9C27B0 }
                    sl.contains("akamai") || hLower.containsKey("x-akamai") -> { cdn = "Akamai"; cdnColor = 0xFF2196F3 }
                    sl.contains("fastly") || hLower.containsKey("x-fastly") -> { cdn = "Fastly"; cdnColor = 0xFFFF9800 }
                    sl.contains("cloudfront") || hLower.containsKey("x-amz-cf-id") -> { cdn = "CloudFront"; cdnColor = 0xFF00BCD4 }
                    sl.contains("netlify") -> { cdn = "Netlify"; cdnColor = 0xFF4CAF50 }
                    sl.contains("vercel") -> { cdn = "Vercel"; cdnColor = 0xFFE2E8F0 }
                }
                emit("CDN: $cdn", cdnColor, bold = true)
                if (cdn != "Not Detected") emit("Status: Active", 0xFF4CAF50)
                if (sl.contains("sucuri") || hLower.containsKey("x-sucuri-id")) emit("WAF: Sucuri", 0xFFFF9800, bold = true)
                if (hLower.containsKey("x-firewall")) emit("WAF: Firewall", 0xFFFF9800, bold = true)
            } finally {
                conn.disconnect()
                activeConn = null
            }
        } catch (e: Exception) {
            activeConn = null
            if (!isCancelled) emit("CDN Error: ${e.message}", 0xFFF44336, bold = true)
        }
    }

    // ---- socket helpers ----

    private fun openSocket(domain: String, port: Int, isHttps: Boolean): Socket {
        return if (isHttps) {
            val f = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = f.createSocket() as SSLSocket
            activeSocket = ssl
            ssl.connect(InetSocketAddress(domain, port), 5000)
            ssl.soTimeout = 5000
            val p = ssl.sslParameters
            p.serverNames = listOf(SNIHostName(domain))
            ssl.sslParameters = p
            ssl.startHandshake()
            ssl
        } else {
            val plain = Socket()
            activeSocket = plain
            plain.connect(InetSocketAddress(domain, port), 5000)
            plain.soTimeout = 5000
            plain
        }
    }

    private fun openSocketByIp(ipAddr: String, port: Int, isHttps: Boolean, sniDomain: String): Socket {
        return if (isHttps) {
            val f = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = f.createSocket() as SSLSocket
            activeSocket = ssl
            ssl.connect(InetSocketAddress(ipAddr, port), 5000)
            ssl.soTimeout = 5000
            val p = ssl.sslParameters
            p.serverNames = listOf(SNIHostName(sniDomain))
            ssl.sslParameters = p
            ssl.startHandshake()
            ssl
        } else {
            val plain = Socket()
            activeSocket = plain
            plain.connect(InetSocketAddress(ipAddr, port), 5000)
            plain.soTimeout = 5000
            plain
        }
    }

    private fun writeRequest(socket: Socket, method: String, path: String, domain: String) {
        val w = BufferedWriter(OutputStreamWriter(socket.getOutputStream()))
        w.write("$method $path HTTP/1.1\r\n")
        w.write("Host: $domain\r\n")
        w.write("User-Agent: BugTraceX\r\n")
        w.write("Accept: */*\r\n")
        w.write("Connection: close\r\n\r\n")
        w.flush()
    }

    // ---- small helpers ----

    private fun joinValues(values: List<String>?): String =
        values?.filter { it.isNotBlank() }?.joinToString(", ") { it.trim() } ?: ""

    private fun mask(text: String?): String {
        if (!hideHost || text == null || actualDomain.isEmpty()) return text ?: ""
        return text.replace(actualDomain, "******")
            .replace(actualDomain.lowercase(Locale.US), "******")
            .replace(actualDomain.uppercase(Locale.US), "******")
    }

    private fun statusColor(code: Int): Long = when {
        code == 200 -> 0xFF4CAF50
        code >= 500 -> 0xFFB71C1C
        code >= 400 -> 0xFFF44336
        code >= 300 -> 0xFFFFC107
        else -> 0xFF757575
    }

    private fun emit(text: String, color: Long, bold: Boolean = false, small: Boolean = false) {
        onLine?.invoke(CheckLine(text, color, bold, small))
    }

    private fun emitSeparator() = emit("=======================================", 0xFF9C27B0)
    private fun emitDivider() = emit("---------------------------------------", 0xFF374151)

    private fun emitHeaderLine(key: String, value: String) {
        val small = key.startsWith("x-android-") || key == "nel" || key == "report-to" || key == "x-nf-request-id"
        emit("$key: $value", headerColor(key), small = small)
    }

    private fun headerColor(key: String): Long {
        val k = key.lowercase(Locale.US)
        return when {
            k == "cf-ray" || k == "cf-cache-status" || k.contains("cf-") -> 0xFF9C27B0
            k.startsWith("strict-") || k.startsWith("x-frame") || k.startsWith("x-xss") || k.startsWith("x-content") -> 0xFFF44336
            k == "content-type" -> 0xFF2196F3
            k == "cache-status" -> 0xFF00BCD4
            k == "cache-control" -> 0xFFFF9800
            k == "server" -> 0xFFFF9800
            k == "location" -> 0xFF00BCD4
            k == "nel" || k == "report-to" -> 0xFF9E9E9E
            k.startsWith("x-android-") -> 0xFF757575
            k == "x-nf-request-id" -> 0xFF9E9E9E
            k == "date" || k == "expires" -> 0xFF2E7D32
            k == "connection" -> 0xFF9E9E9E
            k == "age" -> 0xFF9E9E9E
            k == "vary" || k == "referrer-policy" -> 0xFF9E9E9E
            k.startsWith("x-") -> 0xFF757575
            else -> 0xFFFFFFFF
        }
    }
}
