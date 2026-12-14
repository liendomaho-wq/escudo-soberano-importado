package ve.soberania.escudo.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface DnsLogDao {

    @Query("SELECT * FROM dns_logs ORDER BY timestampEpochMs DESC LIMIT :limit")
    fun observeRecentLogs(limit: Int = 100): Flow<List<DnsLogEntity>>

    @Query("SELECT * FROM dns_logs WHERE action = 'BLOCKED' ORDER BY timestampEpochMs DESC LIMIT :limit")
    fun observeRecentBlockedLogs(limit: Int = 50): Flow<List<DnsLogEntity>>

    @Query("SELECT COUNT(*) FROM dns_logs WHERE action = 'BLOCKED'")
    fun observeBlockedCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM dns_logs WHERE action = 'ALLOWED'")
    fun observeAllowedCount(): Flow<Int>

    @Query("SELECT * FROM dns_logs WHERE action = 'BLOCKED' ORDER BY timestampEpochMs DESC LIMIT :limit")
    suspend fun getBlockedLogsSnapshot(limit: Int = 500): List<DnsLogEntity>

    @Query("SELECT COUNT(*) FROM dns_logs")
    suspend fun getTotalLogsCountSnapshot(): Int

    @Query("SELECT COUNT(*) FROM dns_logs WHERE action = 'BLOCKED'")
    suspend fun getBlockedLogsCountSnapshot(): Int

    @Query("SELECT COUNT(*) FROM dns_logs WHERE action = 'ALLOWED'")
    suspend fun getAllowedLogsCountSnapshot(): Int

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertLog(log: DnsLogEntity): Long

    @Query("DELETE FROM dns_logs WHERE id NOT IN (SELECT id FROM dns_logs ORDER BY timestampEpochMs DESC LIMIT :keepCount)")
    suspend fun pruneOldLogs(keepCount: Int = 1000)

    @Query("DELETE FROM dns_logs")
    suspend fun clearAll()
}
