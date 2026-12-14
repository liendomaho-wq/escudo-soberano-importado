package ve.soberania.escudo.domain.repository

import kotlinx.coroutines.flow.Flow
import ve.soberania.escudo.domain.model.SystemPosture

interface PostureRepository {
    val systemPosture: Flow<SystemPosture>

    suspend fun refreshHardwareChecks()

    suspend fun recordAuditEvent(
        module: String,
        summary: String,
        severity: String
    )
}
