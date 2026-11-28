package com.bugtracex.app.data.dao

import androidx.room.Dao
import androidx.room.Delete
import androidx.room.Insert
import androidx.room.Query
import androidx.room.Update
import com.bugtracex.app.data.entity.ScanSessionEntity
import kotlinx.coroutines.flow.Flow

@Dao
interface ScanSessionDao {

    @Insert
    suspend fun insert(session: ScanSessionEntity): Long

    @Update
    suspend fun update(session: ScanSessionEntity)

    @Delete
    suspend fun delete(session: ScanSessionEntity)

    @Query("SELECT * FROM scan_sessions ORDER BY started_at DESC")
    fun getAllSessions(): Flow<List<ScanSessionEntity>>

    @Query("SELECT * FROM scan_sessions WHERE scan_type = :scanType ORDER BY started_at DESC")
    fun getSessionsByType(scanType: String): Flow<List<ScanSessionEntity>>

    @Query("SELECT * FROM scan_sessions WHERE id = :sessionId")
    suspend fun getSessionById(sessionId: Long): ScanSessionEntity?

    @Query("""
        UPDATE scan_sessions
        SET finished_at = :finishedAt, result_count = :resultCount
        WHERE id = :sessionId
    """)
    suspend fun markFinished(sessionId: Long, finishedAt: Long, resultCount: Int)

    @Query("DELETE FROM scan_sessions WHERE id = :sessionId")
    suspend fun deleteById(sessionId: Long)

    @Query("DELETE FROM scan_sessions")
    suspend fun clearAll()
}


