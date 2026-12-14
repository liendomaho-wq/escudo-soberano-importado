package ve.soberania.escudo.domain.repository

import kotlinx.coroutines.flow.Flow
import ve.soberania.escudo.data.local.SecurityEventEntity
import ve.soberania.escudo.domain.model.SystemPosture

interface PostureRepository {
    val systemPosture: Flow<SystemPosture>

    fun observeRecentSecurityEvents(limit: Int = 20): Flow<List<SecurityEventEntity>>

    suspend fun refreshHardwareChecks()

    suspend fun recordAuditEvent(
        module: String,
        summary: String,
        severity: String
    )

    suspend fun clearAuditEvents(module: String)
}
