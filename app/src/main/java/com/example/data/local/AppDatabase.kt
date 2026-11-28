package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        ServerEndpointEntity::class,
        CleanIpEntity::class,
        ConnectionReportEntity::class,
        PendingSyncTaskEntity::class,
        SubscriptionEntity::class
    ],
    version = 2,
    exportSchema = false
)
abstract class AppDatabase : RoomDatabase() {
    abstract fun serverEndpointDao(): ServerEndpointDao
    abstract fun cleanIpDao(): CleanIpDao
    abstract fun connectionReportDao(): ConnectionReportDao
    abstract fun pendingSyncTaskDao(): PendingSyncTaskDao
    abstract fun subscriptionDao(): SubscriptionDao

    companion object {
        @Volatile
        private var INSTANCE: AppDatabase? = null

        private val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE server_endpoints ADD COLUMN subscriptionId INTEGER NOT NULL DEFAULT 0")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS subscriptions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        name TEXT NOT NULL,
                        url TEXT NOT NULL,
                        autoUpdateEnabled INTEGER NOT NULL DEFAULT 1,
                        lastUpdatedMs INTEGER NOT NULL DEFAULT 0,
                        serverCount INTEGER NOT NULL DEFAULT 0,
                        uploadBytes INTEGER NOT NULL DEFAULT -1,
                        downloadBytes INTEGER NOT NULL DEFAULT -1,
                        totalBytes INTEGER NOT NULL DEFAULT -1,
                        expireEpochSec INTEGER NOT NULL DEFAULT -1,
                        lastError TEXT NOT NULL DEFAULT '',
                        createdAtMs INTEGER NOT NULL DEFAULT 0
                    )
                    """.trimIndent()
                )
            }
        }

        fun getInstance(context: Context): AppDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    AppDatabase::class.java,
                    "script_tunnel_offline.db"
                ).addMigrations(MIGRATION_1_2).fallbackToDestructiveMigration().build().also { INSTANCE = it }
            }
        }
    }
}
