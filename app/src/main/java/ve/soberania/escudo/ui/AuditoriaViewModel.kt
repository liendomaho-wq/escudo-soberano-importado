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
import ve.soberania.escudo.domain.context.ContextProfileState
import ve.soberania.escudo.domain.model.SecurityProfile
import ve.soberania.escudo.domain.model.SystemPosture
import ve.soberania.escudo.domain.report.AuditPdfGenerator
import ve.soberania.escudo.domain.repository.FirewallRepository
import ve.soberania.escudo.domain.repository.PostureRepository
import java.util.Locale

data class AuditoriaUiState(
    val activeProfile: SecurityProfile = SecurityProfile.STANDARD,
    val isProfileLoading: Boolean = true,
    val whitelistDomains: List<WhitelistEntity> = emptyList(),
    val filteredWhitelist: List<WhitelistEntity> = emptyList(),
    val whitelistInput: String = "",
    val whitelistSearchQuery: String = "",
    val totalAnalyzedQueries: Int = 0,
    val blockedQueriesCount: Int = 0,
    val allowedQueriesCount: Int = 0,
    val blacklistCount: Int = 0,
    val heuristicEventsCount: Int = 0,
    val recentBlockedLogs: List<DnsLogEntity> = emptyList(),
    val previewBlockedLogs: List<DnsLogEntity> = emptyList(),
    val blockedByProfile: Map<SecurityProfile, Int> = emptyMap(),
    val blockedByVector: Map<String, Int> = emptyMap(),
    val isExportingPdf: Boolean = false,
    val lastGeneratedSha256: String? = null,
    val lastGeneratedPageCount: Int = 0,
    val pendingSharePdfUri: Uri? = null,
    val pendingDeleteWhitelistDomain: String? = null,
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

private data class AuditBreakdownBundle(
    val byProfile: Map<SecurityProfile, Int>,
    val byVector: Map<String, Int>
)

private data class AuditoriaSessionState(
    val whitelistInput: String = "",
    val whitelistSearchQuery: String = "",
    val isExportingPdf: Boolean = false,
    val lastGeneratedSha256: String? = null,
    val lastGeneratedPageCount: Int = 0,
    val pendingSharePdfUri: Uri? = null,
    val pendingDeleteWhitelistDomain: String? = null,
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

    private val breakdownFlow = combine(
        firewallRepository.blockedByProfile,
        firewallRepository.blockedByVector
    ) { byProfile, byVector ->
        AuditBreakdownBundle(
            byProfile = byProfile,
            byVector = byVector
        )
    }

    private val contextFlow = combine(
        contextManager.profileState,
        contextManager.whitelistDomains
    ) { profileState, whitelist ->
        profileState to whitelist
    }

    val uiState: StateFlow<AuditoriaUiState> = combine(
        metricsFlow,
        breakdownFlow,
        contextFlow,
        sessionState
    ) { metrics, breakdown, contextPair, session ->
        val (profileState, whitelist) = contextPair
        val isProfileLoading = profileState is ContextProfileState.Loading
        val resolvedProfile = when (profileState) {
            ContextProfileState.Loading -> SecurityProfile.TOTAL_ISOLATION
            is ContextProfileState.Ready -> profileState.profile
        }

        val search = session.whitelistSearchQuery.trim().lowercase(Locale.US)
        val filtered = if (search.isEmpty()) {
            whitelist
        } else {
            whitelist.filter {
                it.domain.contains(search, ignoreCase = true) ||
                    it.notes.contains(search, ignoreCase = true)
            }
        }

        AuditoriaUiState(
            activeProfile = resolvedProfile,
            isProfileLoading = isProfileLoading,
            whitelistDomains = whitelist,
            filteredWhitelist = filtered,
            whitelistInput = session.whitelistInput,
            whitelistSearchQuery = session.whitelistSearchQuery,
            // Paridad exacta con AuditReportData: suma BLOCKED + ALLOWED (excluye TIMEOUT)
            totalAnalyzedQueries = metrics.blockedCount + metrics.allowedCount,
            blockedQueriesCount = metrics.blockedCount,
            allowedQueriesCount = metrics.allowedCount,
            blacklistCount = metrics.blacklistCount,
            heuristicEventsCount = metrics.posture.auditEventsCount,
            recentBlockedLogs = metrics.recentBlockedLogs,
            previewBlockedLogs = metrics.recentBlockedLogs.take(20),
            blockedByProfile = breakdown.byProfile,
            blockedByVector = breakdown.byVector,
            isExportingPdf = session.isExportingPdf,
            lastGeneratedSha256 = session.lastGeneratedSha256,
            lastGeneratedPageCount = session.lastGeneratedPageCount,
            pendingSharePdfUri = session.pendingSharePdfUri,
            pendingDeleteWhitelistDomain = session.pendingDeleteWhitelistDomain,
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

    fun requestRemoveWhitelistDomain(domain: String) {
        sessionState.update { it.copy(pendingDeleteWhitelistDomain = domain) }
    }

    fun dismissRemoveWhitelistConfirmation() {
        sessionState.update { it.copy(pendingDeleteWhitelistDomain = null) }
    }

    fun confirmRemoveWhitelistDomain() {
        val targetDomain = sessionState.value.pendingDeleteWhitelistDomain ?: return
        viewModelScope.launch {
            sessionState.update { it.copy(pendingDeleteWhitelistDomain = null) }
            contextManager.removeWhitelistDomain(targetDomain)
            sessionState.update {
                it.copy(statusMessage = "Dominio eliminado de Lista Blanca: $targetDomain")
            }
        }
    }

    fun exportAuditPdfToUri(uri: Uri) {
        viewModelScope.launch {
            sessionState.update {
                it.copy(isExportingPdf = true, errorMessage = null, statusMessage = null)
            }
            val currentState = uiState.value
            val activeProfile = contextManager.awaitLoadedProfile()
            val reportData = firewallRepository.buildAuditReportSnapshot(
                activeProfile = activeProfile,
                whitelistCount = currentState.whitelistDomains.size,
                heuristicEventsCount = currentState.heuristicEventsCount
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
            val activeProfile = contextManager.awaitLoadedProfile()
            val reportData = firewallRepository.buildAuditReportSnapshot(
                activeProfile = activeProfile,
                whitelistCount = currentState.whitelistDomains.size,
                heuristicEventsCount = currentState.heuristicEventsCount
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

    fun notifySha256Copied() {
        sessionState.update {
            it.copy(
                statusMessage = "Huella SHA-256 copiada al portapapeles.",
                errorMessage = null
            )
        }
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
            withContext(Dispatchers.IO) {
                auditPdfGenerator.clearCachedReports()
            }
            sessionState.update {
                it.copy(statusMessage = "Registros DNS de auditoría eliminados localmente.")
            }
        }
    }

    fun dismissMessages() {
        sessionState.update { it.copy(statusMessage = null, errorMessage = null) }
    }

    override fun onCleared() {
        auditPdfGenerator.clearCachedReports()
        super.onCleared()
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
