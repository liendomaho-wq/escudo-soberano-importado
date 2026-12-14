package ve.soberania.escudo.data.local

import androidx.room.Database
import androidx.room.RoomDatabase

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
}
