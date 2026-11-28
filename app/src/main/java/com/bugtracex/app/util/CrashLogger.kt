package com.bugtracex.app.util

import android.app.Application
import android.content.Context
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Stores app crashes (fatal, uncaught) and handled errors (caught exceptions
 * that didn't kill the app) to a local JSON file so they can be reviewed
 * later from the "Error Logs" screen (Settings -> Error Logs).
 *
 * Storage: internal app files dir (no permissions needed), so it works
 * even before storage permission is granted.
 */
object CrashLogger {

    private const val LOG_FILE_NAME = "error_logs.json"
    private const val MAX_LOGS = 200 // cap so the file doesn't grow forever

    @Volatile private var appContext: Application? = null

    fun init(app: Application) {
        appContext = app
    }

    enum class Severity { FATAL, ERROR, WARNING }

    data class LogEntry(
        val timestamp: Long,
        val severity: Severity,
        val tag: String,
        val message: String,
        val stackTrace: String,
        val threadName: String
    )

    /** Installs a global uncaught-exception handler that logs and re-throws to the OS default. */
    fun installGlobalHandler(app: Application) {
        init(app)
        val originalHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                logCrash(thread, throwable)
            } catch (_: Exception) {
                // never let logging itself crash the crash handler
            }
            originalHandler?.uncaughtException(thread, throwable)
        }
    }

    fun logCrash(thread: Thread, throwable: Throwable) {
        val entry = LogEntry(
            timestamp = System.currentTimeMillis(),
            severity = Severity.FATAL,
            tag = throwable.javaClass.simpleName,
            message = throwable.message ?: "No message",
            stackTrace = stackTraceToString(throwable),
            threadName = thread.name
        )
        android.util.Log.e("RELEASE_FATAL", "Thread: ${thread.name}", throwable)
        appendLog(entry)
    }

    /** Call this from any catch block to log a handled (non-fatal) error. */
    @JvmStatic
    fun logError(tag: String, message: String, throwable: Throwable? = null) {
        val entry = LogEntry(
            timestamp = System.currentTimeMillis(),
            severity = Severity.ERROR,
            tag = tag,
            message = message,
            stackTrace = throwable?.let { stackTraceToString(it) } ?: "",
            threadName = Thread.currentThread().name
        )
        android.util.Log.e(tag, message, throwable)
        appendLog(entry)
    }

    /** Call this for non-fatal, lower-severity issues worth surfacing (e.g. a scan target failed). */
    @JvmStatic
    fun logWarning(tag: String, message: String) {
        val entry = LogEntry(
            timestamp = System.currentTimeMillis(),
            severity = Severity.WARNING,
            tag = tag,
            message = message,
            stackTrace = "",
            threadName = Thread.currentThread().name
        )
        android.util.Log.w(tag, message)
        appendLog(entry)
    }

    private fun stackTraceToString(throwable: Throwable): String {
        val sw = java.io.StringWriter()
        val pw = java.io.PrintWriter(sw)
        throwable.printStackTrace(pw)
        return sw.toString()
    }

    @Synchronized
    private fun appendLog(entry: LogEntry) {
        try {
            val ctx = appContext ?: return
            val file = logFile(ctx)
            val array = readArray(file)

            val obj = JSONObject().apply {
                put("timestamp", entry.timestamp)
                put("severity", entry.severity.name)
                put("tag", entry.tag)
                put("message", entry.message)
                put("stackTrace", entry.stackTrace)
                put("threadName", entry.threadName)
                put("device", "${Build.MANUFACTURER} ${Build.MODEL} (SDK ${Build.VERSION.SDK_INT})")
            }

            // newest first
            val newArray = JSONArray()
            newArray.put(obj)
            for (i in 0 until array.length()) {
                if (newArray.length() >= MAX_LOGS) break
                newArray.put(array.get(i))
            }

            file.writeText(newArray.toString())
        } catch (e: Exception) {
            android.util.Log.e("CrashLogger", "Failed to persist log: ${e.message}")
        }
    }

    fun getAllLogs(): List<LogEntry> {
        val ctx = appContext ?: return emptyList()
        val array = readArray(logFile(ctx))
        val list = mutableListOf<LogEntry>()
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            list.add(
                LogEntry(
                    timestamp = obj.optLong("timestamp"),
                    severity = try {
                        Severity.valueOf(obj.optString("severity", "ERROR"))
                    } catch (_: Exception) { Severity.ERROR },
                    tag = obj.optString("tag"),
                    message = obj.optString("message"),
                    stackTrace = obj.optString("stackTrace"),
                    threadName = obj.optString("threadName")
                )
            )
        }
        return list
    }

    @Synchronized
    fun clearAll() {
        try {
            val ctx = appContext ?: return
            logFile(ctx).writeText("[]")
        } catch (e: Exception) {
            android.util.Log.e("CrashLogger", "Failed to clear logs: ${e.message}")
        }
    }

    @Synchronized
    fun deleteLog(timestamp: Long) {
        try {
            val ctx = appContext ?: return
            val file = logFile(ctx)
            val array = readArray(file)
            val newArray = JSONArray()
            for (i in 0 until array.length()) {
                val obj = array.optJSONObject(i) ?: continue
                if (obj.optLong("timestamp") != timestamp) {
                    newArray.put(obj)
                }
            }
            file.writeText(newArray.toString())
        } catch (e: Exception) {
            android.util.Log.e("CrashLogger", "Failed to delete log: ${e.message}")
        }
    }

    fun formatLogsAsText(): String {
        val logs = getAllLogs()
        if (logs.isEmpty()) return "No logs available."
        val sdf = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault())
        return logs.joinToString("\n\n${"=".repeat(40)}\n\n") { entry ->
            buildString {
                append("[${entry.severity}] ${sdf.format(Date(entry.timestamp))}\n")
                append("Tag: ${entry.tag}\n")
                append("Thread: ${entry.threadName}\n")
                append("Message: ${entry.message}\n")
                if (entry.stackTrace.isNotBlank()) {
                    append("\n${entry.stackTrace}")
                }
            }
        }
    }

    private fun logFile(ctx: Context): File = File(ctx.filesDir, LOG_FILE_NAME)

    private fun readArray(file: File): JSONArray {
        return try {
            if (!file.exists()) return JSONArray()
            val text = file.readText()
            if (text.isBlank()) JSONArray() else JSONArray(text)
        } catch (e: Exception) {
            JSONArray()
        }
    }
}


