package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [
        AssetEntity::class,
        EvidenceEntity::class,
        CveEvaluationEntity::class,
        SecurityReportEntity::class
    ],
    version = 1,
    exportSchema = false
)
abstract class CyberLabDatabase : RoomDatabase() {
    abstract fun assetDao(): AssetDao
    abstract fun evidenceDao(): EvidenceDao
    abstract fun cveEvaluationDao(): CveEvaluationDao
    abstract fun securityReportDao(): SecurityReportDao

    companion object {
        @Volatile
        private var INSTANCE: CyberLabDatabase? = null

        fun getInstance(context: Context): CyberLabDatabase {
            return INSTANCE ?: synchronized(this) {
                val instance = Room.databaseBuilder(
                    context.applicationContext,
                    CyberLabDatabase::class.java,
                    "cyber_lab_local.db"
                ).fallbackToDestructiveMigration(dropAllTables = true).build()
                INSTANCE = instance
                instance
            }
        }
    }
}
