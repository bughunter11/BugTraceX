package com.bugtracex.app.util

import com.bugtracex.app.data.BugTraceDatabase
import com.bugtracex.app.data.entity.ScanResultEntity
import com.bugtracex.app.data.entity.ScanSessionEntity
import kotlinx.coroutines.runBlocking

/**
 * Java-friendly bridge over the (Kotlin suspend-fun) Room DAOs.
 *
 * HostCheckerActivity.java runs its checks on a plain background
 * java.lang.Thread (not a coroutine), so it can't call suspend
 * functions directly. These blocking wrappers let Java code save
 * a session/result with a single synchronous call — safe here
 * because they're always invoked from that background thread,
 * never from the UI thread.
 */
object HistoryDbBridge {

    @JvmStatic
    fun insertSession(db: BugTraceDatabase, scanType: String, query: String, startedAt: Long): Long =
        runBlocking { db.scanSessionDao().insert(ScanSessionEntity(scanType = scanType, query = query, startedAt = startedAt)) }

    @JvmStatic
    fun markFinished(db: BugTraceDatabase, sessionId: Long, finishedAt: Long, resultCount: Int) {
        runBlocking { db.scanSessionDao().markFinished(sessionId, finishedAt, resultCount) }
    }

    @JvmStatic
    fun insertResult(
        db: BugTraceDatabase,
        sessionId: Long,
        target: String,
        ip: String,
        statusCode: Int,
        cdn: String,
        server: String,
        port: Int
    ) {
        runBlocking {
            db.scanResultDao().insert(
                ScanResultEntity(
                    sessionId = sessionId,
                    target = target,
                    ip = ip,
                    statusCode = statusCode,
                    cdn = cdn,
                    server = server,
                    port = port,
                    timestamp = System.currentTimeMillis()
                )
            )
        }
    }
}


