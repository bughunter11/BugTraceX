package com.bugtracex.app.util

import android.content.Context
import android.widget.Toast
import com.bugtracex.app.data.entity.ScanResultEntity
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Builds CSV/JSON text from saved [ScanResultEntity] rows and writes it into
 * BugTraceX/results/ via [FileUtils.createOutputFile]. Kept separate from
 * FileUtils since it's about *serializing scan results*, not general file I/O.
 */
object ExportUtils {

    enum class Format(val extension: String, val mimeType: String, val label: String) {
        CSV("csv", "text/csv", "CSV"),
        JSON("json", "application/json", "JSON")
    }

    private val fileStampFormat = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.getDefault())

    private fun escapeCsv(value: String): String {
        return if (value.contains(",") || value.contains("\"") || value.contains("\n")) {
            "\"${value.replace("\"", "\"\"")}\""
        } else {
            value
        }
    }

    private fun escapeJson(value: String): String {
        val sb = StringBuilder()
        for (c in value) {
            when (c) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> sb.append(c)
            }
        }
        return sb.toString()
    }

    fun toCsv(results: List<ScanResultEntity>): String {
        val header = "target,port,ip,status_code,cdn,server,is_favorite,timestamp"
        val rows = results.joinToString("\n") { r ->
            listOf(
                r.target, r.port.toString(), r.ip, r.statusCode.toString(),
                r.cdn, r.server, r.isFavorite.toString(), r.timestamp.toString()
            ).joinToString(",") { escapeCsv(it) }
        }
        return if (results.isEmpty()) header else "$header\n$rows"
    }

    fun toJson(results: List<ScanResultEntity>): String {
        val items = results.joinToString(",\n") { r ->
            """  {
    "target": "${escapeJson(r.target)}",
    "port": ${r.port},
    "ip": "${escapeJson(r.ip)}",
    "status_code": ${r.statusCode},
    "cdn": "${escapeJson(r.cdn)}",
    "server": "${escapeJson(r.server)}",
    "is_favorite": ${r.isFavorite},
    "timestamp": ${r.timestamp}
  }"""
        }
        return "[\n$items\n]"
    }

    /**
     * Writes [results] to a timestamped file under BugTraceX/results/ in the
     * requested [format]. Shows a Toast on success/failure. [baseName] is used
     * as the file name prefix (e.g. the session query or "favorites").
     */
    fun exportToFile(
        context: Context,
        results: List<ScanResultEntity>,
        format: Format,
        baseName: String
    ) {
        if (results.isEmpty()) {
            Toast.makeText(context, "No results to export", Toast.LENGTH_SHORT).show()
            return
        }
        try {
            val safeBase = baseName.ifBlank { "export" }
                .replace(Regex("[^A-Za-z0-9_.-]"), "_")
                .take(40)
            val fileName = "${safeBase}_${fileStampFormat.format(Date())}.${format.extension}"
            val content = when (format) {
                Format.CSV -> toCsv(results)
                Format.JSON -> toJson(results)
            }

            val stream = FileUtils.createOutputFile(fileName, format.mimeType, "BugTraceX/results")
            if (stream == null) {
                Toast.makeText(context, "Export failed: could not create file", Toast.LENGTH_SHORT).show()
                return
            }
            stream.use { it.write(content.toByteArray(Charsets.UTF_8)) }

            Toast.makeText(
                context,
                "Exported ${results.size} results to Downloads/BugTraceX/results/$fileName",
                Toast.LENGTH_LONG
            ).show()
        } catch (e: Exception) {
            android.util.Log.e("ExportUtils", "exportToFile error: ${e.message}", e)
            Toast.makeText(context, "Export failed: ${e.message}", Toast.LENGTH_SHORT).show()
        }
    }
}


