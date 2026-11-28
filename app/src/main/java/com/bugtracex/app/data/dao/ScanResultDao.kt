package com.bugtracex.app.data.dao

import androidx.room.Dao
import androidx.room.Delete
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import com.bugtracex.app.data.entity.ScanResultEntity
import kotlinx.coroutines.flow.Flow

@Dao
interface ScanResultDao {

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(result: ScanResultEntity): Long

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(results: List<ScanResultEntity>): List<Long>

    @Update
    suspend fun update(result: ScanResultEntity)

    @Delete
    suspend fun delete(result: ScanResultEntity)

    @Query("SELECT * FROM scan_results WHERE session_id = :sessionId ORDER BY timestamp ASC")
    fun getResultsForSession(sessionId: Long): Flow<List<ScanResultEntity>>

    @Query("SELECT * FROM scan_results WHERE is_favorite = 1 ORDER BY timestamp DESC")
    fun getFavorites(): Flow<List<ScanResultEntity>>

    @Query("""
        SELECT * FROM scan_results
        WHERE session_id = :sessionId
        AND (target LIKE '%' || :query || '%' OR ip LIKE '%' || :query || '%')
        ORDER BY timestamp ASC
    """)
    fun searchInSession(sessionId: Long, query: String): Flow<List<ScanResultEntity>>

    @Query("UPDATE scan_results SET is_favorite = :isFavorite WHERE id = :resultId")
    suspend fun setFavorite(resultId: Long, isFavorite: Boolean)

    @Query("DELETE FROM scan_results WHERE session_id = :sessionId")
    suspend fun deleteResultsForSession(sessionId: Long)

    @Query("SELECT COUNT(*) FROM scan_results WHERE session_id = :sessionId")
    suspend fun countForSession(sessionId: Long): Int

    // ✅ NEW: needed by "Clear All" in HistoryActivity — scan_results has no
    // cascading FK to scan_sessions, so clearing sessions alone would orphan rows.
    @Query("DELETE FROM scan_results")
    suspend fun clearAll()
}


