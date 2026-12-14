package ve.soberania.escudo.data.local

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        SecurityEventEntity::class,
        BlockedDomainEntity::class,
        DnsLogEntity::class,
        VaultItemEntity::class,
        WhitelistEntity::class
    ],
    version = 4,
    exportSchema = false
)
abstract class EscudoDatabase : RoomDatabase() {
    abstract fun securityEventDao(): SecurityEventDao
    abstract fun blockedDomainDao(): BlockedDomainDao
    abstract fun dnsLogDao(): DnsLogDao
    abstract fun vaultDao(): VaultDao
    abstract fun whitelistDao(): WhitelistDao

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

        val MIGRATION_2_3: Migration = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `vault_items` (" +
                        "`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                        "`category` TEXT NOT NULL, " +
                        "`encryptedPayload` BLOB NOT NULL, " +
                        "`iv` BLOB NOT NULL, " +
                        "`createdAtEpochMs` INTEGER NOT NULL, " +
                        "`updatedAtEpochMs` INTEGER NOT NULL)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_vault_items_category` " +
                        "ON `vault_items` (`category`)"
                )
            }
        }

        val MIGRATION_3_4: Migration = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `whitelist_domains` (" +
                        "`domain` TEXT NOT NULL, " +
                        "`notes` TEXT NOT NULL, " +
                        "`addedAtEpochMs` INTEGER NOT NULL, " +
                        "PRIMARY KEY(`domain`))"
                )
                db.execSQL(
                    "CREATE UNIQUE INDEX IF NOT EXISTS `index_whitelist_domains_domain` " +
                        "ON `whitelist_domains` (`domain`)"
                )
                db.execSQL(
                    "ALTER TABLE `dns_logs` ADD COLUMN `activeProfile` TEXT NOT NULL DEFAULT 'STANDARD'"
                )
                db.execSQL(
                    "ALTER TABLE `dns_logs` ADD COLUMN `threatCategory` TEXT NOT NULL DEFAULT 'GENERAL'"
                )
                db.execSQL(
                    "ALTER TABLE `dns_logs` ADD COLUMN `severity` TEXT NOT NULL DEFAULT 'INFO'"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_dns_logs_activeProfile` " +
                        "ON `dns_logs` (`activeProfile`)"
                )
            }
        }
    }
}
