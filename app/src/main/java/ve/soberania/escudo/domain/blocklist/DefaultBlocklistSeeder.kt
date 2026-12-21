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
    private val blockedDomainDao: BlockedDomainDao,
    private val index: BlocklistIndex
) {

    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    suspend fun seedIfNeeded(): Int = withContext(Dispatchers.IO) {
        restoreEnabledCategories()
        val alreadySeeded = prefs.getBoolean(KEY_SEEDED_V2, false)
        var inserted = 0
        if (!alreadySeeded) {
            BlocklistCategory.entries.forEach { category ->
                val domains = loadAssetDomains(category.assetName)
                index.replaceCategory(category, domains)
                inserted += insertDomains(domains, category.source)
            }
            prefs.edit()
                .putBoolean(KEY_SEEDED_V2, true)
                .putBoolean(KEY_SEEDED, true)
                .apply()
        } else {
            reloadIndexFromDatabase()
        }
        index.replaceCustom(blockedDomainDao.getCustomDomainStrings())
        inserted
    }

    suspend fun reloadIndexFromDatabase() = withContext(Dispatchers.IO) {
        BlocklistCategory.entries.forEach { category ->
            val stored = blockedDomainDao.getDomainsBySource(category.source)
            val domains = stored.ifEmpty { loadAssetDomains(category.assetName) }
            index.replaceCategory(category, domains)
        }
        index.replaceCustom(blockedDomainDao.getCustomDomainStrings())
        restoreEnabledCategories()
    }

    suspend fun refreshCustomIndex() = withContext(Dispatchers.IO) {
        index.replaceCustom(blockedDomainDao.getCustomDomainStrings())
    }

    fun setCategoryEnabled(category: BlocklistCategory, enabled: Boolean) {
        prefs.edit().putBoolean(category.prefKey, enabled).apply()
        val current = BlocklistCategory.entries.filter { isCategoryEnabled(it) }.toMutableSet()
        if (enabled) current.add(category) else current.remove(category)
        index.setEnabledCategories(current)
    }

    fun isCategoryEnabled(category: BlocklistCategory): Boolean {
        return prefs.getBoolean(category.prefKey, true)
    }

    fun loadBundledDomains(): List<String> {
        val unique = LinkedHashSet<String>()
        BlocklistCategory.entries.forEach { category ->
            unique.addAll(loadAssetDomains(category.assetName))
        }
        if (unique.isEmpty()) {
            unique.addAll(loadAssetDomains(LEGACY_ASSET_NAME))
        }
        return unique.toList()
    }

    fun loadAssetDomains(assetName: String): List<String> {
        val unique = LinkedHashSet<String>()
        runCatching {
            appContext.assets.open(assetName).bufferedReader(StandardCharsets.UTF_8).useLines { lines ->
                lines.forEach { raw ->
                    val parsed = HostsListParser.parseLine(raw)
                    if (parsed != null) unique.add(parsed)
                }
            }
        }
        return unique.toList()
    }

    private suspend fun insertDomains(domains: List<String>, source: String): Int {
        val batch = ArrayList<BlockedDomainEntity>(BATCH_SIZE)
        var inserted = 0
        domains.forEach { domain ->
            batch.add(BlockedDomainEntity(domain = domain, source = source))
            inserted++
            if (batch.size >= BATCH_SIZE) {
                blockedDomainDao.insertAll(batch.toList())
                batch.clear()
            }
        }
        if (batch.isNotEmpty()) {
            blockedDomainDao.insertAll(batch.toList())
        }
        return inserted
    }

    private fun restoreEnabledCategories() {
        val enabled = BlocklistCategory.entries.filter { isCategoryEnabled(it) }.toSet()
        index.setEnabledCategories(enabled)
    }

    companion object {
        const val LEGACY_ASSET_NAME = "default_blocklist.txt"
        private const val PREFS_NAME = "escudo_firewall_prefs"
        private const val KEY_SEEDED = "default_blocklist_seeded_v1"
        private const val KEY_SEEDED_V2 = "default_blocklist_seeded_v2"
        private const val BATCH_SIZE = 500
    }
}
