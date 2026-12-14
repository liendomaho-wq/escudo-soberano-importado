package ve.soberania.escudo.data.local

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        SecurityEventEntity::class,
        BlockedDomainEntity::class,
        DnsLogEntity::class
    ],
    version = 2,
    exportSchema = false
)
abstract class EscudoDatabase : RoomDatabase() {
    abstract fun securityEventDao(): SecurityEventDao
    abstract fun blockedDomainDao(): BlockedDomainDao
    abstract fun dnsLogDao(): DnsLogDao

    companion object {
        val MIGRATION_1_2: Migration = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `blocked_domains` (" +
                        "`domain` TEXT NOT NULL, " +
                        "`source` TEXT NOT NULL, " +
                        "`addedAtEpochMs` INTEGER NOT NULL, " +
                        "PRIMARY KEY(`domain`))"
                )
                db.execSQL(
                    "CREATE UNIQUE INDEX IF NOT EXISTS `index_blocked_domains_domain` " +
                        "ON `blocked_domains` (`domain`)"
                )
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `dns_logs` (" +
                        "`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                        "`domain` TEXT NOT NULL, " +
                        "`queryType` TEXT NOT NULL, " +
                        "`action` TEXT NOT NULL, " +
                        "`upstreamDns` TEXT NOT NULL, " +
                        "`timestampEpochMs` INTEGER NOT NULL)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_dns_logs_timestampEpochMs` " +
                        "ON `dns_logs` (`timestampEpochMs`)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_dns_logs_action` " +
                        "ON `dns_logs` (`action`)"
                )
            }
        }
    }
}
