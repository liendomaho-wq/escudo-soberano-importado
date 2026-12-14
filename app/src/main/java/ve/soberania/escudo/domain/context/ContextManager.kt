package ve.soberania.escudo.domain.context

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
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
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import ve.soberania.escudo.data.local.BlockedDomainDao
import ve.soberania.escudo.data.local.WhitelistDao
import ve.soberania.escudo.data.local.WhitelistEntity
import ve.soberania.escudo.domain.HostsListParser
import ve.soberania.escudo.domain.model.SecurityProfile
import ve.soberania.escudo.service.dns.DnsPacketParser

private val Context.contextProfileDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "escudo_context_profile_prefs"
)

class ContextManager(
    context: Context,
    private val blockedDomainDao: BlockedDomainDao,
    private val whitelistDao: WhitelistDao,
    private val dataStore: DataStore<Preferences> = context.applicationContext.contextProfileDataStore
) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val profileMutex = Mutex()
    @Volatile
    private var hasLocalWrite = false

    private val _activeProfile = MutableStateFlow(SecurityProfile.STANDARD)
    val activeProfile: StateFlow<SecurityProfile> = _activeProfile.asStateFlow()

    val whitelistDomains: Flow<List<WhitelistEntity>> = whitelistDao.observeAll()
    val whitelistCount: Flow<Int> = whitelistDao.observeCount()

    init {
        scope.launch {
            dataStore.data
                .catch { emit(androidx.datastore.preferences.core.emptyPreferences()) }
                .map { prefs -> SecurityProfile.fromCodeName(prefs[KEY_ACTIVE_PROFILE]) }
                .collect { persistedProfile ->
                    profileMutex.withLock {
                        if (!hasLocalWrite) {
                            _activeProfile.value = persistedProfile
                        }
                    }
                }
        }
    }

    suspend fun setProfile(profile: SecurityProfile) {
        profileMutex.withLock {
            hasLocalWrite = true
            _activeProfile.value = profile
            withContext(Dispatchers.IO) {
                dataStore.edit { prefs ->
                    prefs[KEY_ACTIVE_PROFILE] = profile.codeName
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
        val currentProfile = _activeProfile.value
        val candidates = DnsPacketParser.extractDomainCandidates(domain)
        val isBlacklisted = if (candidates.isNotEmpty()) {
            runCatching { blockedDomainDao.isAnyDomainBlocked(candidates) }.getOrDefault(false)
        } else {
            false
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

    private companion object {
        val KEY_ACTIVE_PROFILE = stringPreferencesKey("active_security_profile")
    }
}
