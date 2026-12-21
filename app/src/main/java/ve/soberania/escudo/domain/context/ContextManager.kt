package ve.soberania.escudo.domain.context

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.preferencesOf
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import ve.soberania.escudo.data.local.BlockedDomainDao
import ve.soberania.escudo.data.local.DnsLogEntity
import ve.soberania.escudo.data.local.WhitelistDao
import ve.soberania.escudo.data.local.WhitelistEntity
import ve.soberania.escudo.domain.HostsListParser
import ve.soberania.escudo.domain.blocklist.BlocklistIndex
import ve.soberania.escudo.domain.model.SecurityProfile
import ve.soberania.escudo.service.dns.DnsPacketParser

private val KEY_ACTIVE_PROFILE_PREF = stringPreferencesKey("active_security_profile")

private val Context.contextProfileDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "escudo_context_profile_prefs",
    corruptionHandler = ReplaceFileCorruptionHandler {
        preferencesOf(KEY_ACTIVE_PROFILE_PREF to SecurityProfile.TOTAL_ISOLATION.codeName)
    }
)

sealed interface ContextProfileState {
    data object Loading : ContextProfileState
    data class Ready(val profile: SecurityProfile) : ContextProfileState
}

class ContextManager(
    context: Context,
    private val blockedDomainDao: BlockedDomainDao,
    private val whitelistDao: WhitelistDao,
    private val dataStore: DataStore<Preferences> = context.applicationContext.contextProfileDataStore,
    autoLoadFromStore: Boolean = true,
    private val blocklistIndex: BlocklistIndex? = null
) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val profileMutex = Mutex()
    @Volatile
    private var hasLocalWrite = false

    private val _profileState = MutableStateFlow<ContextProfileState>(ContextProfileState.Loading)
    val profileState: StateFlow<ContextProfileState> = _profileState.asStateFlow()

    val whitelistDomains: Flow<List<WhitelistEntity>> = whitelistDao.observeAll()
    val whitelistCount: Flow<Int> = whitelistDao.observeCount()

    init {
        if (autoLoadFromStore) {
            scope.launch {
                dataStore.data
                    .map { prefs -> SecurityProfile.fromCodeName(prefs[KEY_ACTIVE_PROFILE_PREF]) }
                    .catch {
                        // Fallo de lectura / IOException -> fail-closed en Aislamiento Total
                        emit(SecurityProfile.TOTAL_ISOLATION)
                    }
                    .collect { persistedProfile ->
                        profileMutex.withLock {
                            if (!hasLocalWrite) {
                                _profileState.value = ContextProfileState.Ready(persistedProfile)
                            }
                        }
                    }
            }
        }
    }

    suspend fun awaitLoadedProfile(): SecurityProfile {
        val current = _profileState.value
        if (current is ContextProfileState.Ready) {
            return current.profile
        }
        val ready = _profileState.first { it is ContextProfileState.Ready } as ContextProfileState.Ready
        return ready.profile
    }

    suspend fun setProfile(profile: SecurityProfile) {
        profileMutex.withLock {
            hasLocalWrite = true
            _profileState.value = ContextProfileState.Ready(profile)
            withContext(Dispatchers.IO) {
                dataStore.edit { prefs ->
                    prefs[KEY_ACTIVE_PROFILE_PREF] = profile.codeName
                }
            }
        }
    }

    suspend fun addWhitelistDomain(rawDomain: String, notes: String = ""): Result<String> {
        val normalized = HostsListParser.normalizeDomain(rawDomain)
            ?: return Result.failure(IllegalArgumentException("Dominio inválido para Lista Blanca."))
        withContext(Dispatchers.IO) {
            whitelistDao.upsert(
                WhitelistEntity(
                    domain = normalized,
                    notes = notes.trim()
                )
            )
        }
        return Result.success(normalized)
    }

    suspend fun removeWhitelistDomain(domain: String) {
        withContext(Dispatchers.IO) {
            whitelistDao.deleteByDomain(domain)
        }
    }

    suspend fun evaluateDnsQuery(domain: String): DnsPolicyDecision {
        val state = _profileState.value
        if (state !is ContextProfileState.Ready) {
            // Arranque en frío fail-closed: evita filtrar consultas antes de confirmar el perfil en disco
            return DnsPolicyDecision(
                allowed = false,
                profile = SecurityProfile.TOTAL_ISOLATION,
                threatCategory = DnsLogEntity.CATEGORY_TOTAL_ISOLATION,
                severity = DnsLogEntity.SEVERITY_CRITICAL,
                reason = "Bloqueo preventivo (fail-closed) mientras se carga el perfil operativo desde disco."
            )
        }

        val currentProfile = state.profile
        val candidates = DnsPacketParser.extractDomainCandidates(domain)
        val isBlacklisted = if (candidates.isEmpty()) {
            false
        } else if (blocklistIndex != null) {
            blocklistIndex.isAnyBlocked(candidates)
        } else {
            runCatching { blockedDomainDao.isAnyDomainBlocked(candidates) }.getOrDefault(false)
        }
        val isWhitelisted = if (candidates.isNotEmpty()) {
            runCatching { whitelistDao.isAnyDomainWhitelisted(candidates) }.getOrDefault(false)
        } else {
            false
        }
        return DnsPolicyEvaluator.evaluate(
            domain = domain,
            profile = currentProfile,
            isBlacklisted = isBlacklisted,
            isWhitelisted = isWhitelisted
        )
    }

}
