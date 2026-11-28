package com.bugtracex.app.util

import android.app.Application
import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.widget.Toast
import java.io.*
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object FileUtils {

    // ===== APP CONTEXT HOLDER =====
    @Volatile private var appContext: Application? = null

    fun init(app: Application) {
        appContext = app
        android.util.Log.d("FileUtils", "Initialized with Application: ${app.packageName}")
        ensureDirs() // Auto-create BugTraceX folder on first launch
    }

    @Deprecated("Use init(Application) from App.onCreate() instead")
    fun init(resolver: ContentResolver) {
        // Legacy support — no-op if init(Application) was already called
    }

    // ===== BUGTRACEX FOLDER PATHS =====
    fun getBugTraceXFolder(): File {
        return File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "BugTraceX")
    }

    fun getBugTraceXResultsFolder(): File {
        return File(getBugTraceXFolder(), "results")
    }

    // ===== ENSURE DIRECTORY — Auto-create on first launch =====
    fun ensureDirs() {
        try {
            val dir = getBugTraceXFolder()
            var created = false
            if (!dir.exists()) {
                dir.mkdirs()
                created = true
            }
            val resultsDir = getBugTraceXResultsFolder()
            var resultsCreated = false
            if (!resultsDir.exists()) {
                resultsDir.mkdirs()
                resultsCreated = true
            }
            if (created || resultsCreated) {
                android.util.Log.d("FileUtils", "BugTraceX folders created: ${dir.absolutePath}, ${resultsDir.absolutePath}")
                try {
                    val ctx = appContext ?: return
                    Toast.makeText(
                        ctx,
                        "BugTraceX folder created in Download folder.\nPut your .txt files there.",
                        Toast.LENGTH_LONG
                    ).show()
                } catch (_: Exception) {}
            }
            android.util.Log.d("FileUtils", "BugTraceX folder exists: ${dir.absolutePath} (exists=${dir.exists()})")
        } catch (e: Exception) {
            android.util.Log.e("FileUtils", "ensureDirs error: ${e.message}", e)
        }
    }

    private fun resolver(): ContentResolver {
        return appContext?.contentResolver
            ?: throw IllegalStateException("FileUtils not initialized. Call FileUtils.init(Application) in App.onCreate()")
    }

    // ===== STREAM HELPERS (Context + Uri everywhere) =====
    fun openInputStream(context: Context, uri: Uri): InputStream {
        return context.contentResolver.openInputStream(uri)
            ?: throw IllegalStateException("Cannot open file")
    }

    fun countLines(context: Context, uri: Uri): Int {
        val reader = BufferedReader(InputStreamReader(openInputStream(context, uri)))
        return reader.useLines { it.count() }
    }

    // ===== LIST TXT FILES — direct File access (app has MANAGE_EXTERNAL_STORAGE) =====
    data class FileInfo(
        val name: String,
        val uri: Uri?,
        val size: Long,
        val lastModified: Long = 0
    )

    fun listTxtFiles(): List<FileInfo> {
        return try {
            val dir = getBugTraceXFolder()
            if (!dir.exists() || !dir.isDirectory) {
                android.util.Log.d("FileUtils", "BugTraceX dir not found or not a directory: ${dir.absolutePath}")
                ensureDirs() // Try to create it
                if (!dir.exists() || !dir.isDirectory) return emptyList()
            }

            val txtFiles = dir.listFiles { f ->
                f.isFile && f.name.endsWith(".txt", ignoreCase = true) && !f.name.startsWith(".")
            }

            if (txtFiles != null && txtFiles.isNotEmpty()) {
                android.util.Log.d("FileUtils", "Found ${txtFiles.size} .txt files in ${dir.absolutePath}")
                return txtFiles.map { f ->
                    FileInfo(
                        name = f.name,
                        uri = Uri.fromFile(f),
                        size = f.length(),
                        lastModified = f.lastModified()
                    )
                }.sortedByDescending { it.lastModified } // Newest first
            }
            android.util.Log.d("FileUtils", "No .txt files found in ${dir.absolutePath}")
            emptyList()
        } catch (e: Exception) {
            android.util.Log.e("FileUtils", "listTxtFiles error: ${e.message}", e)
            emptyList()
        }
    }

    // ===== FORMAT FILE SIZE =====
    fun formatFileSize(bytes: Long): String {
        return when {
            bytes >= 1_048_576 -> String.format("%.1f MB", bytes / 1_048_576.0)
            bytes >= 1024 -> String.format("%.0f KB", bytes / 1024.0)
            else -> "$bytes B"
        }
    }

    // ===== FORMAT LAST MODIFIED DATE =====
    fun formatDate(timestamp: Long): String {
        return try {
            val sdf = SimpleDateFormat("MMM dd, HH:mm", Locale.US)
            sdf.format(Date(timestamp))
        } catch (_: Exception) {
            ""
        }
    }

    // ✅ FIX #2: readLinesStream — fileInfo.uri nullable fix (Uri? → Uri)
    fun readLinesStream(context: Context, fileInfo: FileInfo, action: (String) -> Boolean) {
        val uri = fileInfo.uri ?: return  // ✅ FIX ERROR 3: null-safe Uri unwrap
        context.contentResolver.openInputStream(uri)?.use { inputStream ->
            BufferedReader(InputStreamReader(inputStream, "UTF-8"), 8192 * 4).use { reader ->
                var line: String?
                while (reader.readLine().also { line = it } != null) {
                    if (!action(line!!)) break
                }
            }
        }
    }

    // ===== READ FILE LINES SAFELY (URI stream, no memory overload) =====
    fun readFileLines(fileInfo: FileInfo, prefix: String? = null, callback: (String) -> Unit) {
        try {
            val uri = fileInfo.uri ?: return
            android.util.Log.d("FileUtils", "readFileLines: uri=$uri scheme=${uri.scheme}")

            val ctx = appContext ?: return
            val inputStream = try {
                openInputStream(ctx, uri)
            } catch (e: Exception) {
                android.util.Log.e("FileUtils", "openInputStream failed: ${e.message}")
                return
            }

            inputStream.use { stream ->
                BufferedReader(InputStreamReader(stream, "UTF-8")).forEachLine { line ->
                    val trimmed = line.trim()
                    if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("//")) return@forEachLine

                    val host = try {
                        trimmed.replace(Regex("^https?://"), "").split("/")[0].split(":")[0]
                    } catch (_: Exception) { null }

                    if (host != null && host.isNotEmpty()) {
                        val finalHost = if (!prefix.isNullOrEmpty()) "$prefix.$host" else host
                        callback(finalHost)
                    }
                }
            }
        } catch (e: Exception) {
            android.util.Log.e("FileUtils", "readFileLines error: ${e.message}", e)
        }
    }

    // ===== READ LINES TO LIST (collects all valid non-empty lines into a list) =====
    // ✅ FIX: added `prefix` param (default null = no behavior change for existing callers)
    // so this stays API-consistent with readFileLines()'s prefix support.
    fun readLinesToList(context: Context, fileInfo: FileInfo, prefix: String? = null, callback: (String) -> Unit) {
        try {
            val uri = fileInfo.uri ?: return
            android.util.Log.d("FileUtils", "readLinesToList: uri=$uri scheme=${uri.scheme}")

            val inputStream = try {
                openInputStream(context, uri)
            } catch (e: Exception) {
                android.util.Log.e("FileUtils", "openInputStream failed: ${e.message}")
                return
            }

            var lineCount = 0
            inputStream.use { stream ->
                BufferedReader(InputStreamReader(stream, "UTF-8")).forEachLine { line ->
                    val trimmed = line.trim()
                    if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("//")) return@forEachLine
                    lineCount++
                    val finalLine = if (!prefix.isNullOrEmpty()) "$prefix.$trimmed" else trimmed
                    callback(finalLine)
                }
            }
            android.util.Log.d("FileUtils", "readLinesToList: processed $lineCount lines")
        } catch (e: Exception) {
            android.util.Log.e("FileUtils", "readLinesToList error: ${e.message}", e)
        }
    }

    // ===== READ IP LINES SAFELY =====
    fun readIpLines(fileInfo: FileInfo, callback: (String) -> Unit) {
        try {
            val uri = fileInfo.uri ?: return
            val ctx = appContext ?: return
            val inputStream = try {
                openInputStream(ctx, uri)
            } catch (e: Exception) {
                android.util.Log.e("FileUtils", "openInputStream failed: ${e.message}")
                return
            }

            inputStream.use { stream ->
                BufferedReader(InputStreamReader(stream, "UTF-8")).forEachLine { line ->
                    val trimmed = line.trim()
                    if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("//")) return@forEachLine

                    val ip = trimmed.split(":")[0].split("/")[0].trim()
                    if (ip.matches(Regex("^\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$"))) {
                        callback(ip)
                    }
                }
            }
        } catch (e: Exception) {
            android.util.Log.e("FileUtils", "readIpLines error: ${e.message}", e)
        }
    }

    // ===== COUNT LINES (for total calculation) =====
    fun countLines(context: Context, fileInfo: FileInfo): Int {
        return try {
            val uri = fileInfo.uri ?: return 0
            android.util.Log.d("FileUtils", "countLines: uri=$uri scheme=${uri.scheme}")

            val inputStream = try {
                openInputStream(context, uri)
            } catch (e: Exception) {
                android.util.Log.e("FileUtils", "countLines: openInputStream failed: ${e.message}")
                return 0
            }

            var count = 0
            inputStream.use { stream ->
                BufferedReader(InputStreamReader(stream, "UTF-8")).forEachLine { line ->
                    val trimmed = line.trim()
                    if (trimmed.isNotEmpty() && !trimmed.startsWith("#") && !trimmed.startsWith("//")) {
                        count++
                    }
                }
            }
            android.util.Log.d("FileUtils", "countLines: result=$count")
            count
        } catch (e: Exception) {
            android.util.Log.e("FileUtils", "countLines error: ${e.message}", e)
            0
        }
    }

    // ===== CREATE OUTPUT FILE (Android 7-16) - WRITE MODE (new file) =====
    fun createOutputFile(
        fileName: String,
        mimeType: String = "text/plain",
        subFolder: String = "BugTraceX"
    ): OutputStream? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                    put(MediaStore.Downloads.MIME_TYPE, mimeType)
                    put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/$subFolder")
                    put(MediaStore.Downloads.IS_PENDING, 1)
                }
                val resolver = resolver() ?: return null
                val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: return null
                val stream = resolver.openOutputStream(uri)

                object : OutputStream() {
                    override fun write(b: Int) { stream?.write(b) }
                    override fun write(b: ByteArray) { stream?.write(b) }
                    override fun write(b: ByteArray, off: Int, len: Int) { stream?.write(b, off, len) }
                    override fun flush() { stream?.flush() }
                    override fun close() {
                        stream?.close()
                        try {
                            val finalize = ContentValues().apply {
                                put(MediaStore.Downloads.IS_PENDING, 0)
                            }
                            resolver.update(uri, finalize, null, null)
                        } catch (_: Exception) {}
                    }
                }
            } else {
                val dir = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), subFolder)
                if (!dir.exists()) dir.mkdirs()
                val file = File(dir, fileName)
                FileOutputStream(file)
            }
        } catch (e: Exception) {
            android.util.Log.e("FileUtils", "createOutputFile error: ${e.message}", e)
            null
        }
    }

    // ===== CREATE OUTPUT FILE (APPEND MODE) =====
    fun createOutputFileAppend(fileName: String): OutputStream? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val resolver = resolver() ?: return null
                val projection = arrayOf(MediaStore.Downloads._ID, MediaStore.Downloads.SIZE)
                val selection = "${MediaStore.Downloads.DISPLAY_NAME} = ? AND ${MediaStore.Downloads.RELATIVE_PATH} = ?"
                val selectionArgs = arrayOf(fileName, Environment.DIRECTORY_DOWNLOADS + "/BugTraceX")

                var existingUri: Uri? = null
                resolver.query(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                    projection, selection, selectionArgs, null
                )?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val id = cursor.getLong(cursor.getColumnIndexOrThrow(MediaStore.Downloads._ID))
                        existingUri = Uri.withAppendedPath(MediaStore.Downloads.EXTERNAL_CONTENT_URI, id.toString())
                    }
                }

                if (existingUri != null) {
                    resolver.openOutputStream(existingUri!!, "wa")
                } else {
                    val values = ContentValues().apply {
                        put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                        put(MediaStore.Downloads.MIME_TYPE, "text/plain")
                        put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/BugTraceX")
                        put(MediaStore.Downloads.IS_PENDING, 1)
                    }
                    val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                        ?: return null
                    val stream = resolver.openOutputStream(uri)

                    object : OutputStream() {
                        override fun write(b: Int) { stream?.write(b) }
                        override fun write(b: ByteArray) { stream?.write(b) }
                        override fun write(b: ByteArray, off: Int, len: Int) { stream?.write(b, off, len) }
                        override fun flush() { stream?.flush() }
                        override fun close() {
                            stream?.close()
                            try {
                                val finalize = ContentValues().apply {
                                    put(MediaStore.Downloads.IS_PENDING, 0)
                                }
                                resolver.update(uri, finalize, null, null)
                            } catch (_: Exception) {}
                        }
                    }
                }
            } else {
                val dir = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "BugTraceX")
                if (!dir.exists()) dir.mkdirs()
                val file = File(dir, fileName)
                FileOutputStream(file, true)
            }
        } catch (e: Exception) {
            android.util.Log.e("FileUtils", "createOutputFileAppend error: ${e.message}", e)
            null
        }
    }

    fun formatNumber(n: Long): String {
        return when {
            n >= 1_000_000 -> String.format("%.1fM", n / 1_000_000.0)
            n >= 1_000 -> String.format("%.1fK", n / 1_000.0)
            else -> n.toString()
        }
    }
}



