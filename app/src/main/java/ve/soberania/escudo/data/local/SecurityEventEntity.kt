package ve.soberania.escudo.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "security_events")
data class SecurityEventEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0L,
    val module: String,
    val summary: String,
    val severity: String,
    val createdAtEpochMs: Long = System.currentTimeMillis()
)
