package ve.soberania.escudo.data.local

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "whitelist_domains",
    indices = [Index(value = ["domain"], unique = true)]
)
data class WhitelistEntity(
    @PrimaryKey
    val domain: String,
    val notes: String = "",
    val addedAtEpochMs: Long = System.currentTimeMillis()
)
