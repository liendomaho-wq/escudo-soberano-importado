package ve.soberania.escudo.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface BlockedDomainDao {

    @Query("SELECT EXISTS(SELECT 1 FROM blocked_domains WHERE domain = :domain LIMIT 1)")
    suspend fun isDomainBlocked(domain: String): Boolean

    @Query("SELECT EXISTS(SELECT 1 FROM blocked_domains WHERE domain IN (:candidates) LIMIT 1)")
    suspend fun isAnyDomainBlocked(candidates: List<String>): Boolean

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertAll(domains: List<BlockedDomainEntity>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(domain: BlockedDomainEntity)

    @Query("SELECT COUNT(*) FROM blocked_domains")
    fun observeCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM blocked_domains")
    suspend fun getCountSnapshot(): Int

    @Query("SELECT domain FROM blocked_domains ORDER BY domain ASC")
    suspend fun getAllDomainStrings(): List<String>

    @Query("SELECT domain FROM blocked_domains WHERE source = :source")
    suspend fun getDomainsBySource(source: String): List<String>

    @Query("SELECT domain FROM blocked_domains WHERE source NOT LIKE 'DEFAULT%'")
    suspend fun getCustomDomainStrings(): List<String>

    @Query("SELECT COUNT(*) FROM blocked_domains WHERE source LIKE 'DEFAULT%'")
    suspend fun getDefaultCountSnapshot(): Int

    @Query("DELETE FROM blocked_domains WHERE domain = :domain")
    suspend fun deleteByDomain(domain: String)

    @Query("DELETE FROM blocked_domains")
    suspend fun clearAll()
}
