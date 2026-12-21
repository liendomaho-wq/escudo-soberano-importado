package ve.soberania.escudo.domain.blocklist

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import ve.soberania.escudo.data.local.BlockedDomainDao
import ve.soberania.escudo.data.local.BlockedDomainEntity
import ve.soberania.escudo.domain.HostsListParser
import java.nio.charset.StandardCharsets

class DefaultBlocklistSeeder(
    context: Context,
    private val blockedDomainDao: BlockedDomainDao
) {

    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    suspend fun seedIfNeeded(): Int = withContext(Dispatchers.IO) {
        if (prefs.getBoolean(KEY_SEEDED, false)) {
            return@withContext 0
        }
        val domains = loadBundledDomains()
        if (domains.isEmpty()) {
            return@withContext 0
        }
        val batch = ArrayList<BlockedDomainEntity>(BATCH_SIZE)
        var inserted = 0
        domains.forEach { domain ->
            batch.add(
                BlockedDomainEntity(
                    domain = domain,
                    source = BlockedDomainEntity.SOURCE_DEFAULT
                )
            )
            inserted++
            if (batch.size >= BATCH_SIZE) {
                blockedDomainDao.insertAll(batch.toList())
                batch.clear()
            }
        }
        if (batch.isNotEmpty()) {
            blockedDomainDao.insertAll(batch.toList())
        }
        prefs.edit().putBoolean(KEY_SEEDED, true).apply()
        inserted
    }

    fun loadBundledDomains(): List<String> {
        val unique = LinkedHashSet<String>()
        appContext.assets.open(ASSET_NAME).bufferedReader(StandardCharsets.UTF_8).useLines { lines ->
            lines.forEach { raw ->
                val parsed = HostsListParser.parseLine(raw)
                if (parsed != null) {
                    unique.add(parsed)
                }
            }
        }
        return unique.toList()
    }

    companion object {
        const val ASSET_NAME = "default_blocklist.txt"
        private const val PREFS_NAME = "escudo_firewall_prefs"
        private const val KEY_SEEDED = "default_blocklist_seeded_v1"
        private const val BATCH_SIZE = 500
    }
}
