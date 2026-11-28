package com.bugtracex.app.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.SkipQueryVerification
import com.bugtracex.app.data.dao.ScanResultDao
import com.bugtracex.app.data.dao.ScanSessionDao
import com.bugtracex.app.data.entity.ScanResultEntity
import com.bugtracex.app.data.entity.ScanSessionEntity

@SkipQueryVerification
@Database(
    entities = [ScanSessionEntity::class, ScanResultEntity::class],
    version = 1,
    exportSchema = false
)
abstract class BugTraceDatabase : RoomDatabase() {

    abstract fun scanSessionDao(): ScanSessionDao
    abstract fun scanResultDao(): ScanResultDao

    companion object {
        @Volatile
        private var INSTANCE: BugTraceDatabase? = null

        fun getInstance(context: Context): BugTraceDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    BugTraceDatabase::class.java,
                    "bugtracex.db"
                ).build().also { INSTANCE = it }
            }
        }
    }
}


