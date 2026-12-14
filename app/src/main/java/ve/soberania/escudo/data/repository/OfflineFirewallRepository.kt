package ve.soberania.escudo.data.repository

import android.content.Context
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import ve.soberania.escudo.data.local.BlockedDomainDao
import ve.soberania.escudo.data.local.BlockedDomainEntity
import ve.soberania.escudo.data.local.DnsLogDao
import ve.soberania.escudo.data.local.DnsLogEntity
import ve.soberania.escudo.domain.HostsListParser
import ve.soberania.escudo.domain.model.FirewallStatus
import ve.soberania.escudo.domain.repository.FirewallRepository
import ve.soberania.escudo.service.VpnFirewallService
import java.io.BufferedWriter
import java.io.OutputStreamWriter
import java.nio.charset.StandardCharsets

class OfflineFirewallRepository(
    context: Context,
    private val blockedDomainDao: BlockedDomainDao,
    private val dnsLogDao: DnsLogDao
) : FirewallRepository {

    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _upstreamDns = MutableStateFlow(loadInitialUpstreamDns())
    override val upstreamDns: StateFlow<String> = _upstreamDns.asStateFlow()

    override val firewallStatus: StateFlow<FirewallStatus> = VpnFirewallService.firewallStatus

    override val blockedDomainsCount: Flow<Int> = blockedDomainDao.observeCount()
    override val blockedLogsCount: Flow<Int> = dnsLogDao.observeBlockedCount()
    override val allowedLogsCount: Flow<Int> = dnsLogDao.observeAllowedCount()

    override fun observeRecentBlockedLogs(limit: Int): Flow<List<DnsLogEntity>> {
        return dnsLogDao.observeRecentBlockedLogs(limit)
    }

    override fun observeRecentAllLogs(limit: Int): Flow<List<DnsLogEntity>> {
        return dnsLogDao.observeRecentLogs(limit)
    }

    override suspend fun updateUpstreamDns(ip: String): Result<String> {
        val cleaned = ip.trim()
        if (!HostsListParser.isValidIpv4Address(cleaned)) {
            return Result.failure(IllegalArgumentException("Dirección IPv4 de DNS inválida"))
        }
        withContext(Dispatchers.IO) {
            prefs.edit().putString(KEY_UPSTREAM_DNS, cleaned).apply()
        }
        _upstreamDns.value = cleaned
        VpnFirewallService.updateUpstreamDns(cleaned)
        return Result.success(cleaned)
    }

    override suspend fun addManualDomain(rawDomain: String): Result<String> {
        val normalized = HostsListParser.normalizeDomain(rawDomain)
            ?: return Result.failure(IllegalArgumentException("Dominio inválido"))

        withContext(Dispatchers.IO) {
            blockedDomainDao.insert(
                BlockedDomainEntity(
                    domain = normalized,
                    source = BlockedDomainEntity.SOURCE_MANUAL
                )
            )
        }
        return Result.success(normalized)
    }

    override suspend fun importHostsFromUri(uri: Uri): Result<Int> = withContext(Dispatchers.IO) {
        runCatching {
            val inputStream = appContext.contentResolver.openInputStream(uri)
                ?: throw IllegalStateException("No se pudo abrir el archivo seleccionado")

            var importedCount = 0
            val batch = ArrayList<BlockedDomainEntity>(BATCH_SIZE)

            inputStream.bufferedReader(StandardCharsets.UTF_8).useLines { lines ->
                lines.forEach { rawLine ->
                    val parsedDomain = HostsListParser.parseLine(rawLine)
                    if (parsedDomain != null) {
                        batch.add(
                            BlockedDomainEntity(
                                domain = parsedDomain,
                                source = BlockedDomainEntity.SOURCE_IMPORTED
                            )
                        )
                        importedCount++
                        if (batch.size >= BATCH_SIZE) {
                            blockedDomainDao.insertAll(batch.toList())
                            batch.clear()
                        }
                    }
                }
            }

            if (batch.isNotEmpty()) {
                blockedDomainDao.insertAll(batch.toList())
                batch.clear()
            }

            importedCount
        }
    }

    override suspend fun exportHostsToUri(uri: Uri): Result<Int> = withContext(Dispatchers.IO) {
        runCatching {
            val domains = blockedDomainDao.getAllDomainStrings()
            val outputStream = appContext.contentResolver.openOutputStream(uri)
                ?: throw IllegalStateException("No se pudo escribir en el archivo de destino")

            BufferedWriter(OutputStreamWriter(outputStream, StandardCharsets.UTF_8)).use { writer ->
                writer.write("# Escudo Soberano - Lista Negra DNS Offline\n")
                writer.write("# Total de dominios: ${domains.size}\n\n")
                domains.forEach { domain ->
                    writer.write("0.0.0.0 $domain\n")
                }
                writer.flush()
            }
            domains.size
        }
    }

    override suspend fun clearDnsLogs() {
        withContext(Dispatchers.IO) {
            dnsLogDao.clearAll()
        }
    }

    override suspend fun clearBlocklist() {
        withContext(Dispatchers.IO) {
            blockedDomainDao.clearAll()
        }
    }

    override suspend fun buildAuditReportSnapshot(
        activeProfile: ve.soberania.escudo.domain.model.SecurityProfile,
        whitelistCount: Int,
        heuristicEventsCount: Int,
        isOfflineVerified: Boolean
    ): ve.soberania.escudo.domain.report.AuditReportData = withContext(Dispatchers.IO) {
        val totalQueries = dnsLogDao.getTotalLogsCountSnapshot()
        val blockedCount = dnsLogDao.getBlockedLogsCountSnapshot()
        val allowedCount = dnsLogDao.getAllowedLogsCountSnapshot()
        val blacklistCount = blockedDomainDao.getCountSnapshot()
        val blockedIncidents = dnsLogDao.getBlockedLogsSnapshot(limit = 500)

        val byProfile = blockedIncidents.groupingBy {
            ve.soberania.escudo.domain.model.SecurityProfile.fromCodeName(it.activeProfile)
        }.eachCount()

        val byVector = blockedIncidents.groupingBy { it.threatCategory }.eachCount()

        ve.soberania.escudo.domain.report.AuditReportData(
            generatedAtEpochMs = System.currentTimeMillis(),
            activeProfile = activeProfile,
            totalQueriesAnalyzed = totalQueries,
            allowedQueries = allowedCount,
            blockedQueries = blockedCount,
            blacklistDomainCount = blacklistCount,
            whitelistDomainCount = whitelistCount,
            heuristicEventsCount = heuristicEventsCount,
            blockedByProfile = byProfile,
            blockedByVector = byVector,
            blockedIncidents = blockedIncidents,
            isOfflineVerified = isOfflineVerified
        )
    }

    private fun loadInitialUpstreamDns(): String {
        val stored = prefs.getString(KEY_UPSTREAM_DNS, DEFAULT_UPSTREAM_DNS) ?: DEFAULT_UPSTREAM_DNS
        val validated = if (HostsListParser.isValidIpv4Address(stored)) stored else DEFAULT_UPSTREAM_DNS
        VpnFirewallService.updateUpstreamDns(validated)
        return validated
    }

    private companion object {
        const val PREFS_NAME = "escudo_firewall_prefs"
        const val KEY_UPSTREAM_DNS = "upstream_dns_ipv4"
        const val DEFAULT_UPSTREAM_DNS = "9.9.9.9"
        const val BATCH_SIZE = 500
    }
}
