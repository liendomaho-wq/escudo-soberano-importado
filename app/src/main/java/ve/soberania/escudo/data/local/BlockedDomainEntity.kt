package ve.soberania.escudo.data.local

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "blocked_domains",
    indices = [Index(value = ["domain"], unique = true)]
)
data class BlockedDomainEntity(
    @PrimaryKey
    val domain: String,
    val source: String = SOURCE_IMPORTED,
    val addedAtEpochMs: Long = System.currentTimeMillis()
) {
    companion object {
        const val SOURCE_MANUAL = "MANUAL"
        const val SOURCE_IMPORTED = "IMPORTED"
        const val SOURCE_DEFAULT = "DEFAULT"
    }
}
