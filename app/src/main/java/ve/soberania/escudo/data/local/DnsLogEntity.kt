package ve.soberania.escudo.data.local

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "dns_logs",
    indices = [
        Index(value = ["timestampEpochMs"]),
        Index(value = ["action"])
    ]
)
data class DnsLogEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0L,
    val domain: String,
    val queryType: String,
    val action: String,
    val upstreamDns: String,
    val timestampEpochMs: Long = System.currentTimeMillis()
) {
    companion object {
        const val ACTION_BLOCKED = "BLOCKED"
        const val ACTION_ALLOWED = "ALLOWED"
        const val ACTION_TIMEOUT = "TIMEOUT"
    }
}
