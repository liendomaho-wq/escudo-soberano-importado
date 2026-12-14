package ve.soberania.escudo.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface SecurityEventDao {

    @Query("SELECT * FROM security_events ORDER BY createdAtEpochMs DESC LIMIT :limit")
    fun observeRecentEvents(limit: Int = 50): Flow<List<SecurityEventEntity>>

    @Query("SELECT COUNT(*) FROM security_events")
    fun observeEventCount(): Flow<Int>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertEvent(event: SecurityEventEntity): Long

    @Query("DELETE FROM security_events WHERE module = :module")
    suspend fun clearEventsByModule(module: String)
}
