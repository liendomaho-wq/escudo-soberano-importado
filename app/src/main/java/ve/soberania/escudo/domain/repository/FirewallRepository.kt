package ve.soberania.escudo.domain.repository

import android.net.Uri
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import ve.soberania.escudo.data.local.DnsLogEntity
import ve.soberania.escudo.domain.model.FirewallStatus
import ve.soberania.escudo.domain.model.SecurityProfile
import ve.soberania.escudo.domain.report.AuditReportData

interface FirewallRepository {
    val firewallStatus: StateFlow<FirewallStatus>
    val upstreamDns: StateFlow<String>
    val blockedDomainsCount: Flow<Int>
    val blockedLogsCount: Flow<Int>
    val allowedLogsCount: Flow<Int>
    val blockedByProfile: Flow<Map<SecurityProfile, Int>>
    val blockedByVector: Flow<Map<String, Int>>

    fun observeRecentBlockedLogs(limit: Int = 50): Flow<List<DnsLogEntity>>
    fun observeRecentAllLogs(limit: Int = 100): Flow<List<DnsLogEntity>>

    suspend fun updateUpstreamDns(ip: String): Result<String>
    suspend fun addManualDomain(rawDomain: String): Result<String>
    suspend fun importHostsFromUri(uri: Uri): Result<Int>
    suspend fun exportHostsToUri(uri: Uri): Result<Int>
    suspend fun clearDnsLogs()
    suspend fun clearBlocklist()

    suspend fun buildAuditReportSnapshot(
        activeProfile: SecurityProfile,
        whitelistCount: Int,
        heuristicEventsCount: Int
    ): AuditReportData
}
