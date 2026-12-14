package ve.soberania.escudo.data.repository

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.withContext
import ve.soberania.escudo.data.local.SecurityEventDao
import ve.soberania.escudo.data.local.SecurityEventEntity
import ve.soberania.escudo.domain.context.ContextManager
import ve.soberania.escudo.domain.context.ContextProfileState
import ve.soberania.escudo.domain.model.SystemPosture
import ve.soberania.escudo.domain.repository.PostureRepository
import ve.soberania.escudo.security.DeviceSecurityProbe
import ve.soberania.escudo.security.HardwareSecurityCapabilities
import ve.soberania.escudo.service.VpnFirewallService

class OfflinePostureRepository(
    private val securityProbe: DeviceSecurityProbe,
    private val securityEventDao: SecurityEventDao,
    private val contextManager: ContextManager
) : PostureRepository {

    private val hardwareCapabilities = MutableStateFlow(
        HardwareSecurityCapabilities(
            isBiometricStrongAvailable = false,
            isAndroidKeystoreAvailable = false
        )
    )

    override val systemPosture: Flow<SystemPosture> = combine(
        VpnFirewallService.firewallStatus,
        hardwareCapabilities,
        securityEventDao.observeEventCount(),
        contextManager.profileState
    ) { vpnStatus, hardware, eventCount, profileState ->
        val profileName = when (profileState) {
            ContextProfileState.Loading -> "Cargando perfil..."
            is ContextProfileState.Ready -> profileState.profile.displayName
        }
        SystemPosture(
            firewallStatus = vpnStatus,
            isOfflineVerified = true,
            isBiometricStrongReady = hardware.isBiometricStrongAvailable,
            isHardwareKeystoreReady = hardware.isAndroidKeystoreAvailable,
            activeProfileName = profileName,
            auditEventsCount = eventCount
        )
    }

    override fun observeRecentSecurityEvents(limit: Int): Flow<List<SecurityEventEntity>> {
        return securityEventDao.observeRecentEvents(limit)
    }

    override suspend fun refreshHardwareChecks() {
        val inspected = withContext(Dispatchers.Default) {
            securityProbe.inspectCapabilities()
        }
        hardwareCapabilities.value = inspected
    }

    override suspend fun recordAuditEvent(
        module: String,
        summary: String,
        severity: String
    ) {
        withContext(Dispatchers.IO) {
            securityEventDao.insertEvent(
                SecurityEventEntity(
                    module = module,
                    summary = summary,
                    severity = severity
                )
            )
        }
    }

    override suspend fun clearAuditEvents(module: String) {
        withContext(Dispatchers.IO) {
            securityEventDao.clearEventsByModule(module)
        }
    }
}
