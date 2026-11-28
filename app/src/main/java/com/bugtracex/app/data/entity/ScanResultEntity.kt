package com.bugtracex.app.data.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.PrimaryKey
import com.bugtracex.app.model.ScannerResult

/**
 * Room row for a single scan result, tied to a parent [ScanSessionEntity]
 * via [sessionId]. Also doubles as the storage for "favorites" — a result
 * is a favorite when [isFavorite] is true, independent of which session
 * it belongs to.
 */
@Entity(tableName = "scan_results")
data class ScanResultEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0,

    @ColumnInfo(name = "session_id", index = true)
    val sessionId: Long,

    val target: String,
    val ip: String,

    @ColumnInfo(name = "status_code")
    val statusCode: Int,

    val cdn: String,
    val server: String,
    val port: Int,

    val timestamp: Long,

    @ColumnInfo(name = "is_favorite", defaultValue = "0")
    val isFavorite: Boolean = false
) {
    fun toScannerResult(): ScannerResult = ScannerResult(
        target = target,
        ip = ip,
        statusCode = statusCode,
        cdn = cdn,
        server = server,
        port = port,
        timestamp = timestamp
    )

    companion object {
        fun fromScannerResult(
            result: ScannerResult,
            sessionId: Long,
            isFavorite: Boolean = false
        ): ScanResultEntity = ScanResultEntity(
            sessionId = sessionId,
            target = result.target,
            ip = result.ip,
            statusCode = result.statusCode,
            cdn = result.cdn,
            server = result.server,
            port = result.port,
            timestamp = result.timestamp,
            isFavorite = isFavorite
        )
    }
}


