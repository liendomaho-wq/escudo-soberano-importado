package ve.soberania.escudo.domain.blocklist

import java.util.concurrent.ConcurrentHashMap

/**
 * In-memory O(1) lookup for default categories and custom domains.
 */
class BlocklistIndex {

    private val categorySets = ConcurrentHashMap<BlocklistCategory, HashSet<String>>()
    private val customDomains = HashSet<String>()
    @Volatile
    private var enabledCategories: Set<BlocklistCategory> = BlocklistCategory.entries.toSet()

    @Synchronized
    fun replaceCategory(category: BlocklistCategory, domains: Collection<String>) {
        categorySets[category] = HashSet(domains)
    }

    @Synchronized
    fun replaceCustom(domains: Collection<String>) {
        customDomains.clear()
        customDomains.addAll(domains)
    }

    fun setEnabledCategories(enabled: Set<BlocklistCategory>) {
        enabledCategories = enabled
    }

    fun isCategoryEnabled(category: BlocklistCategory): Boolean {
        return category in enabledCategories
    }

    fun enabledCategorySet(): Set<BlocklistCategory> = enabledCategories

    @Synchronized
    fun isAnyBlocked(candidates: List<String>): Boolean {
        if (candidates.isEmpty()) return false
        for (candidate in candidates) {
            if (customDomains.contains(candidate)) return true
            for (category in enabledCategories) {
                val set = categorySets[category] ?: continue
                if (set.contains(candidate)) return true
            }
        }
        return false
    }

    @Synchronized
    fun totalIndexedCount(): Int {
        var total = customDomains.size
        categorySets.values.forEach { total += it.size }
        return total
    }

    @Synchronized
    fun categoryCount(category: BlocklistCategory): Int {
        return categorySets[category]?.size ?: 0
    }
}
