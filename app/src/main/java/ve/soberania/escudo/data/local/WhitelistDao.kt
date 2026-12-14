package ve.soberania.escudo.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface WhitelistDao {

    @Query("SELECT * FROM whitelist_domains ORDER BY addedAtEpochMs DESC")
    fun observeAll(): Flow<List<WhitelistEntity>>

    @Query("SELECT COUNT(*) FROM whitelist_domains")
    fun observeCount(): Flow<Int>

    @Query("SELECT EXISTS(SELECT 1 FROM whitelist_domains WHERE domain IN (:candidates))")
    suspend fun isAnyDomainWhitelisted(candidates: List<String>): Boolean

    @Query("SELECT domain FROM whitelist_domains ORDER BY domain ASC")
    suspend fun getAllDomainStrings(): List<String>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(item: WhitelistEntity)

    @Query("DELETE FROM whitelist_domains WHERE domain = :domain")
    suspend fun deleteByDomain(domain: String)

    @Query("DELETE FROM whitelist_domains")
    suspend fun clearAll()
}
