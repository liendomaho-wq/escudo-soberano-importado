package ve.soberania.escudo.ui

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ve.soberania.escudo.data.local.DnsLogEntity
import ve.soberania.escudo.data.local.WhitelistEntity
import ve.soberania.escudo.domain.context.ContextManager
import ve.soberania.escudo.domain.model.SecurityProfile
import ve.soberania.escudo.domain.model.SystemPosture
import ve.soberania.escudo.domain.report.AuditPdfGenerator
import ve.soberania.escudo.domain.repository.FirewallRepository
import ve.soberania.escudo.domain.repository.PostureRepository
import java.util.Locale

data class AuditoriaUiState(
    val activeProfile: SecurityProfile = SecurityProfile.STANDARD,
    val whitelistDomains: List<WhitelistEntity> = emptyList(),
    val filteredWhitelist: List<WhitelistEntity> = emptyList(),
    val whitelistInput: String = "",
    val whitelistSearchQuery: String = "",
    val totalAnalyzedQueries: Int = 0,
    val blockedQueriesCount: Int = 0,
    val allowedQueriesCount: Int = 0,
    val blacklistCount: Int = 0,
    val heuristicEventsCount: Int = 0,
    val isOfflineVerified: Boolean = true,
    val recentBlockedLogs: List<DnsLogEntity> = emptyList(),
    val blockedByProfile: Map<SecurityProfile, Int> = emptyMap(),
    val blockedByVector: Map<String, Int> = emptyMap(),
    val isExportingPdf: Boolean = false,
    val lastGeneratedSha256: String? = null,
    val lastGeneratedPageCount: Int = 0,
    val pendingSharePdfUri: Uri? = null,
    val isClearLogsConfirmationOpen: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null
)

private data class AuditMetricsBundle(
    val blockedCount: Int,
    val allowedCount: Int,
    val blacklistCount: Int,
    val recentBlockedLogs: List<DnsLogEntity>,
    val posture: SystemPosture
)

private data class AuditoriaSessionState(
    val whitelistInput: String = "",
    val whitelistSearchQuery: String = "",
    val isExportingPdf: Boolean = false,
    val lastGeneratedSha256: String? = null,
    val lastGeneratedPageCount: Int = 0,
    val pendingSharePdfUri: Uri? = null,
    val isClearLogsConfirmationOpen: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null
)

class AuditoriaViewModel(
    private val contextManager: ContextManager,
    private val firewallRepository: FirewallRepository,
    private val postureRepository: PostureRepository,
    private val auditPdfGenerator: AuditPdfGenerator
) : ViewModel() {

    private val sessionState = MutableStateFlow(AuditoriaSessionState())

    private val metricsFlow = combine(
        firewallRepository.blockedLogsCount,
        firewallRepository.allowedLogsCount,
        firewallRepository.blockedDomainsCount,
        firewallRepository.observeRecentBlockedLogs(limit = 50),
        postureRepository.systemPosture
    ) { blocked, allowed, blacklist, recentBlocked, posture ->
        AuditMetricsBundle(
            blockedCount = blocked,
            allowedCount = allowed,
            blacklistCount = blacklist,
            recentBlockedLogs = recentBlocked,
            posture = posture
        )
    }

    private val contextFlow = combine(
        contextManager.activeProfile,
        contextManager.whitelistDomains
    ) { profile, whitelist ->
        profile to whitelist
    }

    val uiState: StateFlow<AuditoriaUiState> = combine(
        metricsFlow,
        contextFlow,
        sessionState
    ) { metrics, contextPair, session ->
        val (profile, whitelist) = contextPair
        val search = session.whitelistSearchQuery.trim().lowercase(Locale.US)
        val filtered = if (search.isEmpty()) {
            whitelist
        } else {
            whitelist.filter {
                it.domain.contains(search, ignoreCase = true) ||
                    it.notes.contains(search, ignoreCase = true)
            }
        }

        val byProfile = metrics.recentBlockedLogs.groupingBy {
            SecurityProfile.fromCodeName(it.activeProfile)
        }.eachCount()

        val byVector = metrics.recentBlockedLogs.groupingBy { it.threatCategory }.eachCount()

        AuditoriaUiState(
            activeProfile = profile,
            whitelistDomains = whitelist,
            filteredWhitelist = filtered,
            whitelistInput = session.whitelistInput,
            whitelistSearchQuery = session.whitelistSearchQuery,
            totalAnalyzedQueries = metrics.blockedCount + metrics.allowedCount,
            blockedQueriesCount = metrics.blockedCount,
            allowedQueriesCount = metrics.allowedCount,
            blacklistCount = metrics.blacklistCount,
            heuristicEventsCount = metrics.posture.auditEventsCount,
            isOfflineVerified = metrics.posture.isOfflineVerified,
            recentBlockedLogs = metrics.recentBlockedLogs,
            blockedByProfile = byProfile,
            blockedByVector = byVector,
            isExportingPdf = session.isExportingPdf,
            lastGeneratedSha256 = session.lastGeneratedSha256,
            lastGeneratedPageCount = session.lastGeneratedPageCount,
            pendingSharePdfUri = session.pendingSharePdfUri,
            isClearLogsConfirmationOpen = session.isClearLogsConfirmationOpen,
            statusMessage = session.statusMessage,
            errorMessage = session.errorMessage
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = AuditoriaUiState()
    )

    fun selectProfile(profile: SecurityProfile) {
        viewModelScope.launch {
            contextManager.setProfile(profile)
            sessionState.update {
                it.copy(
                    statusMessage = "Perfil operativo cambiado a ${profile.displayName} en tiempo real.",
                    errorMessage = null
                )
            }
        }
    }

    fun onWhitelistInputChanged(input: String) {
        sessionState.update { it.copy(whitelistInput = input, errorMessage = null) }
    }

    fun onWhitelistSearchChanged(query: String) {
        sessionState.update { it.copy(whitelistSearchQuery = query) }
    }

    fun addWhitelistDomain() {
        val candidate = sessionState.value.whitelistInput
        viewModelScope.launch {
            contextManager.addWhitelistDomain(candidate).fold(
                onSuccess = { normalized ->
                    sessionState.update {
                        it.copy(
                            whitelistInput = "",
                            statusMessage = "Dominio autorizado en Lista Blanca: $normalized",
                            errorMessage = null
                        )
                    }
                },
                onFailure = { err ->
                    sessionState.update {
                        it.copy(errorMessage = err.message ?: "No se pudo agregar el dominio.")
                    }
                }
            )
        }
    }

    fun removeWhitelistDomain(domain: String) {
        viewModelScope.launch {
            contextManager.removeWhitelistDomain(domain)
            sessionState.update {
                it.copy(statusMessage = "Dominio eliminado de Lista Blanca: $domain")
            }
        }
    }

    fun exportAuditPdfToUri(uri: Uri) {
        viewModelScope.launch {
            sessionState.update {
                it.copy(isExportingPdf = true, errorMessage = null, statusMessage = null)
            }
            val currentState = uiState.value
            val reportData = firewallRepository.buildAuditReportSnapshot(
                activeProfile = currentState.activeProfile,
                whitelistCount = currentState.whitelistDomains.size,
                heuristicEventsCount = currentState.heuristicEventsCount,
                isOfflineVerified = currentState.isOfflineVerified
            )
            val result = withContext(Dispatchers.IO) {
                auditPdfGenerator.exportToUri(uri, reportData)
            }
            result.fold(
                onSuccess = { pdfResult ->
                    sessionState.update {
                        it.copy(
                            isExportingPdf = false,
                            lastGeneratedSha256 = pdfResult.sha256Hex,
                            lastGeneratedPageCount = pdfResult.pageCount,
                            statusMessage = "Reporte técnico PDF guardado (${pdfResult.pageCount} págs.)."
                        )
                    }
                },
                onFailure = { err ->
                    sessionState.update {
                        it.copy(
                            isExportingPdf = false,
                            errorMessage = err.message ?: "No se pudo exportar el reporte PDF."
                        )
                    }
                }
            )
        }
    }

    fun prepareShareableAuditPdf() {
        viewModelScope.launch {
            sessionState.update {
                it.copy(isExportingPdf = true, errorMessage = null, statusMessage = null)
            }
            val currentState = uiState.value
            val reportData = firewallRepository.buildAuditReportSnapshot(
                activeProfile = currentState.activeProfile,
                whitelistCount = currentState.whitelistDomains.size,
                heuristicEventsCount = currentState.heuristicEventsCount,
                isOfflineVerified = currentState.isOfflineVerified
            )
            val result = withContext(Dispatchers.IO) {
                auditPdfGenerator.generateShareablePdfUri(reportData)
            }
            result.fold(
                onSuccess = { (contentUri, pdfResult) ->
                    sessionState.update {
                        it.copy(
                            isExportingPdf = false,
                            lastGeneratedSha256 = pdfResult.sha256Hex,
                            lastGeneratedPageCount = pdfResult.pageCount,
                            pendingSharePdfUri = contentUri,
                            statusMessage = "PDF listo para compartir localmente (${pdfResult.pageCount} págs.)."
                        )
                    }
                },
                onFailure = { err ->
                    sessionState.update {
                        it.copy(
                            isExportingPdf = false,
                            errorMessage = err.message ?: "No se pudo generar el PDF para compartir."
                        )
                    }
                }
            )
        }
    }

    fun consumePendingSharePdf() {
        sessionState.update { it.copy(pendingSharePdfUri = null) }
    }

    fun requestClearLogs() {
        sessionState.update { it.copy(isClearLogsConfirmationOpen = true) }
    }

    fun dismissClearLogsConfirmation() {
        sessionState.update { it.copy(isClearLogsConfirmationOpen = false) }
    }

    fun confirmClearLogs() {
        viewModelScope.launch {
            sessionState.update { it.copy(isClearLogsConfirmationOpen = false) }
            firewallRepository.clearDnsLogs()
            sessionState.update {
                it.copy(statusMessage = "Registros DNS de auditoría eliminados localmente.")
            }
        }
    }

    fun dismissMessages() {
        sessionState.update { it.copy(statusMessage = null, errorMessage = null) }
    }

    class Factory(
        private val contextManager: ContextManager,
        private val firewallRepository: FirewallRepository,
        private val postureRepository: PostureRepository,
        private val auditPdfGenerator: AuditPdfGenerator
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            if (modelClass.isAssignableFrom(AuditoriaViewModel::class.java)) {
                return AuditoriaViewModel(
                    contextManager = contextManager,
                    firewallRepository = firewallRepository,
                    postureRepository = postureRepository,
                    auditPdfGenerator = auditPdfGenerator
                ) as T
            }
            throw IllegalArgumentException("Unknown ViewModel class: ${modelClass.name}")
        }
    }
}
