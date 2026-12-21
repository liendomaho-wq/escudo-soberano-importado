package ve.soberania.escudo.ui

import android.content.Context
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ve.soberania.escudo.data.local.DnsLogEntity
import ve.soberania.escudo.domain.model.FirewallStatus
import ve.soberania.escudo.domain.repository.FirewallRepository
import ve.soberania.escudo.domain.audit.AppRiskScore
import ve.soberania.escudo.domain.blocklist.BlocklistCategory
import ve.soberania.escudo.domain.blocklist.DefaultBlocklistSeeder
import ve.soberania.escudo.domain.integrity.FileIntegrityResult
import ve.soberania.escudo.domain.integrity.FileIntegrityVerifier
import ve.soberania.escudo.domain.panic.PanicModeController
import ve.soberania.escudo.domain.posture.SecurityIndexResult
import ve.soberania.escudo.security.DevicePostureProbe
import ve.soberania.escudo.security.DnsBypassAssessment
import ve.soberania.escudo.security.DnsBypassDetector
import ve.soberania.escudo.domain.blocklist.BlocklistIndex
import ve.soberania.escudo.domain.heuristic.HeuristicEngine
import ve.soberania.escudo.domain.qr.QrSafetyEvaluator
import ve.soberania.escudo.domain.qr.QrSafetyResult
import ve.soberania.escudo.security.InstalledAppAuditor
import ve.soberania.escudo.security.MalwareSignatureStore
import ve.soberania.escudo.security.PerAppFirewallStore
import ve.soberania.escudo.security.UserAppListing
import ve.soberania.escudo.service.VpnFirewallService
import android.content.Intent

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
    val batteryOptimizationIgnored: Boolean = true,
    val securityIndex: SecurityIndexResult? = null,
    val categoryEnabled: Map<BlocklistCategory, Boolean> = emptyMap(),
    val categoryCounts: Map<BlocklistCategory, Int> = emptyMap(),
    val auditedApps: List<AppRiskScore> = emptyList(),
    val integrityResult: FileIntegrityResult? = null,
    val expectedHashInput: String = "",
    val signatureCount: Int = 0,
    val qrPayload: String = "",
    val qrResult: QrSafetyResult? = null,
    val firewallApps: List<UserAppListing> = emptyList(),
    val blockedPackages: Set<String> = emptySet(),
    val firewallQuery: String = ""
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
    val batteryOptimizationIgnored: Boolean = true,
    val securityIndex: SecurityIndexResult? = null,
    val categoryEnabled: Map<BlocklistCategory, Boolean> = emptyMap(),
    val categoryCounts: Map<BlocklistCategory, Int> = emptyMap(),
    val auditedApps: List<AppRiskScore> = emptyList(),
    val integrityResult: FileIntegrityResult? = null,
    val expectedHashInput: String = "",
    val signatureCount: Int = 0,
    val qrPayload: String = "",
    val qrResult: QrSafetyResult? = null,
    val firewallApps: List<UserAppListing> = emptyList(),
    val blockedPackages: Set<String> = emptySet(),
    val firewallQuery: String = ""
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
    private val batteryOptimizationChecker: (() -> Boolean)? = null,
    private val blocklistSeeder: DefaultBlocklistSeeder? = null,
    private val devicePostureProbe: DevicePostureProbe? = null,
    private val panicModeController: PanicModeController? = null,
    private val installedAppAuditor: InstalledAppAuditor? = null,
    private val appContext: Context? = null,
    private val malwareSignatureStore: MalwareSignatureStore? = null,
    private val perAppFirewallStore: PerAppFirewallStore? = null,
    private val heuristicEngine: HeuristicEngine? = null,
    private val blocklistIndex: BlocklistIndex? = null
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
            batteryOptimizationIgnored = form.batteryOptimizationIgnored,
            securityIndex = form.securityIndex,
            categoryEnabled = form.categoryEnabled,
            categoryCounts = form.categoryCounts,
            auditedApps = form.auditedApps,
            integrityResult = form.integrityResult,
            expectedHashInput = form.expectedHashInput,
            signatureCount = form.signatureCount,
            qrPayload = form.qrPayload,
            qrResult = form.qrResult,
            firewallApps = form.firewallApps,
            blockedPackages = form.blockedPackages,
            firewallQuery = form.firewallQuery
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
        val enabled = BlocklistCategory.entries.associateWith { category ->
            blocklistSeeder?.isCategoryEnabled(category) ?: true
        }
        val counts = BlocklistCategory.entries.associateWith { category ->
            blocklistSeeder?.loadAssetDomains(category.assetName)?.size ?: 0
        }
        refreshRealtimeModules()
        val blocklistOn = enabled.values.any { it }
        val index = devicePostureProbe?.computeIndex(
            defaultBlocklistEnabled = blocklistOn,
            biometricOrCredentialReady = true
        )
        formState.update {
            it.copy(
                dnsBypass = assessment,
                batteryOptimizationIgnored = ignoringBattery,
                securityIndex = index,
                categoryEnabled = enabled,
                categoryCounts = counts
            )
        }
    }

    fun toggleBlocklistCategory(category: BlocklistCategory, enabled: Boolean) {
        blocklistSeeder?.setCategoryEnabled(category, enabled)
        refreshProtectionAdvisories()
    }

    fun activatePanicMode() {
        val controller = panicModeController ?: return
        viewModelScope.launch {
            controller.activate()
            formState.update {
                it.copy(statusBanner = "Modo pánico activo: Aislamiento Total y bóveda bloqueada.")
            }
            refreshProtectionAdvisories()
        }
    }

    fun scanInstalledApps() {
        viewModelScope.launch {
            formState.update { it.copy(isBusy = true) }
            val results = withContext(Dispatchers.IO) {
                installedAppAuditor?.scanUserApps().orEmpty()
            }.filter { it.score > 0 }
            formState.update {
                it.copy(
                    isBusy = false,
                    auditedApps = results,
                    statusBanner = if (results.isEmpty()) {
                        "No se encontraron apps de usuario con combinaciones peligrosas."
                    } else {
                        "Auditoría lista: ${results.size} apps requieren revisión."
                    }
                )
            }
        }
    }

    fun onExpectedHashChanged(value: String) {
        formState.update { it.copy(expectedHashInput = value) }
    }

    fun verifyFileIntegrity(uri: Uri) {
        val context = appContext ?: return
        viewModelScope.launch {
            formState.update { it.copy(isBusy = true) }
            val result = runCatching {
                context.contentResolver.openInputStream(uri)?.use { stream ->
                    val hash = FileIntegrityVerifier.sha256Hex(stream)
                    val expected = formState.value.expectedHashInput.trim().lowercase().replace(" ", "")
                    FileIntegrityResult(
                        sha256Hex = hash,
                        expectedHex = expected.ifBlank { null },
                        matchesExpected = if (expected.isBlank()) null else hash == expected
                    )
                } ?: throw IllegalStateException("No se pudo abrir el archivo.")
            }
            formState.update {
                it.copy(
                    isBusy = false,
                    integrityResult = result.getOrNull(),
                    statusBanner = result.exceptionOrNull()?.message
                        ?: "SHA-256 calculado en el teléfono."
                )
            }
        }
    }

    fun refreshRealtimeModules() {
        formState.update {
            it.copy(
                signatureCount = malwareSignatureStore?.load()?.size() ?: 0,
                blockedPackages = perAppFirewallStore?.blockedPackages().orEmpty()
            )
        }
    }

    fun importMalwareSignatures(uri: Uri) {
        val store = malwareSignatureStore ?: return
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) { runCatching { store.importFromUri(uri) } }
            formState.update {
                it.copy(
                    signatureCount = store.load().size(),
                    statusBanner = result.fold(
                        onSuccess = { count -> "Firmas importadas: $count hashes." },
                        onFailure = { error -> error.message ?: "No se pudieron importar las firmas." }
                    )
                )
            }
        }
    }

    fun onQrPayloadChanged(value: String) {
        formState.update { it.copy(qrPayload = value) }
    }

    fun evaluateQrPayload(payload: String = formState.value.qrPayload) {
        val engine = heuristicEngine ?: HeuristicEngine()
        val result = QrSafetyEvaluator(engine, blocklistIndex).evaluate(payload)
        formState.update { it.copy(qrPayload = payload, qrResult = result) }
    }

    fun onFirewallQueryChanged(value: String) {
        formState.update { it.copy(firewallQuery = value) }
    }

    fun loadFirewallApps() {
        viewModelScope.launch {
            val apps = withContext(Dispatchers.IO) { installedAppAuditor?.listUserApps().orEmpty() }
            formState.update {
                it.copy(
                    firewallApps = apps,
                    blockedPackages = perAppFirewallStore?.blockedPackages().orEmpty()
                )
            }
        }
    }

    fun setAppInternetBlocked(packageName: String, blocked: Boolean) {
        val store = perAppFirewallStore ?: return
        val policy = store.setBlocked(packageName, blocked)
        formState.update {
            it.copy(
                blockedPackages = policy.blockedPackages(),
                statusBanner = if (blocked) {
                    "Internet cortado para $packageName. Activa la protección si aún está en espera."
                } else {
                    "Internet restaurado para $packageName."
                }
            )
        }
        val context = appContext ?: return
        if (firewallRepository.firewallStatus.value == FirewallStatus.ACTIVE) {
            val intent = Intent(context, VpnFirewallService::class.java).apply {
                action = VpnFirewallService.ACTION_RELOAD_FIREWALL
            }
            context.startService(intent)
        }
    }

    class Factory(
        private val firewallRepository: FirewallRepository,
        private val dnsBypassDetector: DnsBypassDetector? = null,
        private val batteryOptimizationChecker: (() -> Boolean)? = null,
        private val blocklistSeeder: DefaultBlocklistSeeder? = null,
        private val devicePostureProbe: DevicePostureProbe? = null,
        private val panicModeController: PanicModeController? = null,
        private val installedAppAuditor: InstalledAppAuditor? = null,
        private val appContext: Context? = null,
        private val malwareSignatureStore: MalwareSignatureStore? = null,
        private val perAppFirewallStore: PerAppFirewallStore? = null,
        private val heuristicEngine: HeuristicEngine? = null,
        private val blocklistIndex: BlocklistIndex? = null
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            if (modelClass.isAssignableFrom(EscudoViewModel::class.java)) {
                return EscudoViewModel(
                    firewallRepository = firewallRepository,
                    dnsBypassDetector = dnsBypassDetector,
                    batteryOptimizationChecker = batteryOptimizationChecker,
                    blocklistSeeder = blocklistSeeder,
                    devicePostureProbe = devicePostureProbe,
                    panicModeController = panicModeController,
                    installedAppAuditor = installedAppAuditor,
                    appContext = appContext,
                    malwareSignatureStore = malwareSignatureStore,
                    perAppFirewallStore = perAppFirewallStore,
                    heuristicEngine = heuristicEngine,
                    blocklistIndex = blocklistIndex
                ) as T
            }
            throw IllegalArgumentException("Unknown ViewModel class: ${modelClass.name}")
        }
    }
}
