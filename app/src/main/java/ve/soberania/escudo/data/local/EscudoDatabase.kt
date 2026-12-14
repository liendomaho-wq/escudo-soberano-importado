package ve.soberania.escudo.data.local

import androidx.room.Database
import androidx.room.RoomDatabase

@Database(
    entities = [SecurityEventEntity::class],
    version = 1,
    exportSchema = false
)
abstract class EscudoDatabase : RoomDatabase() {
    abstract fun securityEventDao(): SecurityEventDao
}
