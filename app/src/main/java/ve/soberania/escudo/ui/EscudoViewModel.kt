package ve.soberania.escudo.ui

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import ve.soberania.escudo.data.local.DnsLogEntity
import ve.soberania.escudo.domain.model.FirewallStatus
import ve.soberania.escudo.domain.repository.FirewallRepository
import ve.soberania.escudo.security.DnsBypassAssessment
import ve.soberania.escudo.security.DnsBypassDetector

data class EscudoUiState(
    val firewallStatus: FirewallStatus = FirewallStatus.STANDBY,
    val activeUpstreamDns: String = "9.9.9.9",
    val dnsInput: String = "9.9.9.9",
    val dnsInputError: String? = null,
    val manualDomainInput: String = "",
    val manualDomainError: String? = null,
    val blockedDomainsCount: Int = 0,
    val blockedQueriesCount: Int = 0,
    val allowedQueriesCount: Int = 0,
    val recentBlockedLogs: List<DnsLogEntity> = emptyList(),
    val recentAllLogs: List<DnsLogEntity> = emptyList(),
    val showAllLogs: Boolean = false,
    val isBusy: Boolean = false,
    val statusBanner: String? = null,
    val dnsBypass: DnsBypassAssessment? = null,
    val batteryOptimizationIgnored: Boolean = true
)

private data class EscudoFormState(
    val dnsInput: String = "9.9.9.9",
    val dnsInputError: String? = null,
    val manualDomainInput: String = "",
    val manualDomainError: String? = null,
    val showAllLogs: Boolean = false,
    val isBusy: Boolean = false,
    val statusBanner: String? = null,
    val dnsBypass: DnsBypassAssessment? = null,
    val batteryOptimizationIgnored: Boolean = true
)

private data class EscudoTelemetrySnapshot(
    val firewallStatus: FirewallStatus,
    val upstreamDns: String,
    val blockedDomainsCount: Int,
    val blockedQueriesCount: Int,
    val allowedQueriesCount: Int
)

class EscudoViewModel(
    private val firewallRepository: FirewallRepository,
    private val dnsBypassDetector: DnsBypassDetector? = null,
    private val batteryOptimizationChecker: (() -> Boolean)? = null
) : ViewModel() {

    private val formState = MutableStateFlow(
        EscudoFormState(dnsInput = firewallRepository.upstreamDns.value)
    )

    private val telemetryFlow = combine(
        firewallRepository.firewallStatus,
        firewallRepository.upstreamDns,
        firewallRepository.blockedDomainsCount,
        firewallRepository.blockedLogsCount,
        firewallRepository.allowedLogsCount
    ) { status, dns, domainsCount, blockedCount, allowedCount ->
        EscudoTelemetrySnapshot(
            firewallStatus = status,
            upstreamDns = dns,
            blockedDomainsCount = domainsCount,
            blockedQueriesCount = blockedCount,
            allowedQueriesCount = allowedCount
        )
    }

    val uiState: StateFlow<EscudoUiState> = combine(
        telemetryFlow,
        firewallRepository.observeRecentBlockedLogs(limit = 50),
        firewallRepository.observeRecentAllLogs(limit = 80),
        formState
    ) { telemetry, blockedLogs, allLogs, form ->
        EscudoUiState(
            firewallStatus = telemetry.firewallStatus,
            activeUpstreamDns = telemetry.upstreamDns,
            dnsInput = form.dnsInput,
            dnsInputError = form.dnsInputError,
            manualDomainInput = form.manualDomainInput,
            manualDomainError = form.manualDomainError,
            blockedDomainsCount = telemetry.blockedDomainsCount,
            blockedQueriesCount = telemetry.blockedQueriesCount,
            allowedQueriesCount = telemetry.allowedQueriesCount,
            recentBlockedLogs = blockedLogs,
            recentAllLogs = allLogs,
            showAllLogs = form.showAllLogs,
            isBusy = form.isBusy,
            statusBanner = form.statusBanner,
            dnsBypass = form.dnsBypass,
            batteryOptimizationIgnored = form.batteryOptimizationIgnored
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = EscudoUiState()
    )

    fun onDnsInputChanged(value: String) {
        formState.update { it.copy(dnsInput = value, dnsInputError = null) }
    }

    fun selectPresetDns(ip: String) {
        formState.update { it.copy(dnsInput = ip, dnsInputError = null) }
        applyUpstreamDnsInternal(ip)
    }

    fun applyUpstreamDns() {
        applyUpstreamDnsInternal(formState.value.dnsInput)
    }

    private fun applyUpstreamDnsInternal(candidateIp: String) {
        viewModelScope.launch {
            val result = firewallRepository.updateUpstreamDns(candidateIp)
            result.fold(
                onSuccess = { validIp ->
                    formState.update {
                        it.copy(
                            dnsInput = validIp,
                            dnsInputError = null,
                            statusBanner = "DNS saliente actualizado a $validIp"
                        )
                    }
                },
                onFailure = { error ->
                    formState.update {
                        it.copy(dnsInputError = error.message ?: "IPv4 inválida")
                    }
                }
            )
        }
    }

    fun onManualDomainChanged(value: String) {
        formState.update { it.copy(manualDomainInput = value, manualDomainError = null) }
    }

    fun addManualDomain() {
        val raw = formState.value.manualDomainInput
        viewModelScope.launch {
            val result = firewallRepository.addManualDomain(raw)
            result.fold(
                onSuccess = { domain ->
                    formState.update {
                        it.copy(
                            manualDomainInput = "",
                            manualDomainError = null,
                            statusBanner = "Dominio bloqueado: $domain"
                        )
                    }
                },
                onFailure = { error ->
                    formState.update {
                        it.copy(manualDomainError = error.message ?: "Dominio inválido")
                    }
                }
            )
        }
    }

    fun importHostsFromUri(uri: Uri) {
        viewModelScope.launch {
            formState.update { it.copy(isBusy = true, statusBanner = null) }
            val result = firewallRepository.importHostsFromUri(uri)
            result.fold(
                onSuccess = { count ->
                    formState.update {
                        it.copy(
                            isBusy = false,
                            statusBanner = "Lista importada: $count dominios procesados"
                        )
                    }
                },
                onFailure = { error ->
                    formState.update {
                        it.copy(
                            isBusy = false,
                            statusBanner = error.message ?: "Error al importar la lista"
                        )
                    }
                }
            )
        }
    }

    fun exportHostsToUri(uri: Uri) {
        viewModelScope.launch {
            formState.update { it.copy(isBusy = true, statusBanner = null) }
            val result = firewallRepository.exportHostsToUri(uri)
            result.fold(
                onSuccess = { count ->
                    formState.update {
                        it.copy(
                            isBusy = false,
                            statusBanner = "Lista exportada: $count dominios guardados"
                        )
                    }
                },
                onFailure = { error ->
                    formState.update {
                        it.copy(
                            isBusy = false,
                            statusBanner = error.message ?: "Error al exportar la lista"
                        )
                    }
                }
            )
        }
    }

    fun setShowAllLogs(showAll: Boolean) {
        formState.update { it.copy(showAllLogs = showAll) }
    }

    fun clearLogs() {
        viewModelScope.launch {
            firewallRepository.clearDnsLogs()
            formState.update { it.copy(statusBanner = "Registro DNS limpio") }
        }
    }

    fun onVpnPermissionDenied() {
        formState.update {
            it.copy(statusBanner = "Permiso de túnel VPN denegado por el usuario")
        }
    }

    fun dismissStatusBanner() {
        formState.update { it.copy(statusBanner = null) }
    }

    fun refreshProtectionAdvisories() {
        val assessment = dnsBypassDetector?.assess()
        val ignoringBattery = batteryOptimizationChecker?.invoke() ?: true
        formState.update {
            it.copy(
                dnsBypass = assessment,
                batteryOptimizationIgnored = ignoringBattery
            )
        }
    }

    class Factory(
        private val firewallRepository: FirewallRepository,
        private val dnsBypassDetector: DnsBypassDetector? = null,
        private val batteryOptimizationChecker: (() -> Boolean)? = null
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            if (modelClass.isAssignableFrom(EscudoViewModel::class.java)) {
                return EscudoViewModel(
                    firewallRepository = firewallRepository,
                    dnsBypassDetector = dnsBypassDetector,
                    batteryOptimizationChecker = batteryOptimizationChecker
                ) as T
            }
            throw IllegalArgumentException("Unknown ViewModel class: ${modelClass.name}")
        }
    }
}
