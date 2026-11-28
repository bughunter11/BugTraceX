package com.bugtracex.app.data.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.PrimaryKey

/**
 * Represents one completed (or in-progress) scan run — shown in the
 * History screen. scanType distinguishes which tool produced it, since
 * BugTraceX has 3 scan flows (Host, CIDR, Subfinder).
 */
@Entity(tableName = "scan_sessions")
data class ScanSessionEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0,

    @ColumnInfo(name = "scan_type")
    val scanType: String,          // "HOST", "CIDR", "SUBFINDER"

    val query: String,             // original target/domain/CIDR entered

    @ColumnInfo(name = "started_at")
    val startedAt: Long,

    @ColumnInfo(name = "finished_at")
    val finishedAt: Long? = null,

    @ColumnInfo(name = "result_count")
    val resultCount: Int = 0
)


