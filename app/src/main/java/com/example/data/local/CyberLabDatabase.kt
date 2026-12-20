package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        AssetEntity::class,
        EvidenceEntity::class,
        SecurityReportEntity::class
    ],
    version = 2,
    exportSchema = false
)
abstract class CyberLabDatabase : RoomDatabase() {
    abstract fun assetDao(): AssetDao
    abstract fun evidenceDao(): EvidenceDao
    abstract fun securityReportDao(): SecurityReportDao

    companion object {
        @Volatile
        private var INSTANCE: CyberLabDatabase? = null

        /**
         * Non-destructive migration removing legacy cve_evaluations table and renaming
         * security_reports columns while preserving all existing assets, evidence, and reports.
         */
        val MIGRATION_1_2: Migration = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("DROP TABLE IF EXISTS `cve_evaluations`")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `security_reports_new` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `title` TEXT NOT NULL,
                        `scopeSummary` TEXT NOT NULL,
                        `executiveSummary` TEXT NOT NULL,
                        `assetCount` INTEGER NOT NULL,
                        `evidenceCount` INTEGER NOT NULL,
                        `criticalCount` INTEGER NOT NULL,
                        `highCount` INTEGER NOT NULL,
                        `mediumCount` INTEGER NOT NULL,
                        `sourceLabel` TEXT NOT NULL,
                        `markdownBody` TEXT NOT NULL,
                        `createdAt` INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    """
                    INSERT INTO `security_reports_new` (
                        `id`, `title`, `scopeSummary`, `executiveSummary`,
                        `assetCount`, `evidenceCount`, `criticalCount`, `highCount`, `mediumCount`,
                        `sourceLabel`, `markdownBody`, `createdAt`
                    )
                    SELECT
                        `id`, `title`, `scopeSummary`, `executiveSummary`,
                        `assetCount`, `evidenceCount`, `matchCount`, `noMatchCount`, `insufficientCount`,
                        `nvdSourceLabel`, `markdownBody`, `createdAt`
                    FROM `security_reports`
                    """.trimIndent()
                )
                db.execSQL("DROP TABLE `security_reports`")
                db.execSQL("ALTER TABLE `security_reports_new` RENAME TO `security_reports`")
            }
        }

        fun getInstance(context: Context): CyberLabDatabase {
            return INSTANCE ?: synchronized(this) {
                val instance = Room.databaseBuilder(
                    context.applicationContext,
                    CyberLabDatabase::class.java,
                    "cyber_lab_local.db"
                )
                    .addMigrations(MIGRATION_1_2)
                    .build()
                INSTANCE = instance
                instance
            }
        }
    }
}
