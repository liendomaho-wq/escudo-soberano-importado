package ve.soberania.escudo.data.local

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "dns_logs",
    indices = [
        Index(value = ["timestampEpochMs"]),
        Index(value = ["action"]),
        Index(value = ["activeProfile"])
    ]
)
data class DnsLogEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0L,
    val domain: String,
    val queryType: String,
    val action: String,
    val upstreamDns: String,
    val timestampEpochMs: Long = System.currentTimeMillis(),
    val activeProfile: String = "STANDARD",
    val threatCategory: String = CATEGORY_GENERAL,
    val severity: String = SEVERITY_INFO
) {
    companion object {
        const val ACTION_BLOCKED = "BLOCKED"
        const val ACTION_ALLOWED = "ALLOWED"
        const val ACTION_TIMEOUT = "TIMEOUT"

        const val CATEGORY_PHISHING_MALWARE = "PHISHING"
        const val CATEGORY_TRACKER = "RASTREADORES"
        const val CATEGORY_TOTAL_ISOLATION = "AISLAMIENTO_TOTAL"
        const val CATEGORY_PUBLIC_TRANSIT = "RED_PUBLICA"
        const val CATEGORY_BLACKLIST = "LISTA_NEGRA"
        const val CATEGORY_GENERAL = "GENERAL"

        const val SEVERITY_INFO = "INFO"
        const val SEVERITY_MEDIUM = "MEDIO"
        const val SEVERITY_ELEVATED = "ELEVADO"
        const val SEVERITY_CRITICAL = "CRITICO"
    }
}
