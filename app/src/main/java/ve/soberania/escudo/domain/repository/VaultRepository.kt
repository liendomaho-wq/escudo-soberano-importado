package ve.soberania.escudo.domain.repository

import android.net.Uri
import kotlinx.coroutines.flow.Flow
import ve.soberania.escudo.domain.model.DecryptedVaultItem
import ve.soberania.escudo.domain.model.VaultCategory

interface VaultRepository {
    val encryptedItemCount: Flow<Int>

    suspend fun loadAndDecryptAll(): Result<List<DecryptedVaultItem>>

    suspend fun saveTextSecret(
        existingId: Long,
        category: VaultCategory,
        title: String,
        secondaryLabel: String,
        secretContent: String
    ): Result<Unit>

    suspend fun importEncryptedDocument(uri: Uri): Result<String>

    suspend fun deleteItem(id: Long): Result<Unit>

    suspend fun resetVaultAndRegenerateKey(): Result<Unit>
}
