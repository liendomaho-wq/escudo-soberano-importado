package ve.soberania.escudo.domain.repository

import android.net.Uri
import kotlinx.coroutines.flow.Flow
import ve.soberania.escudo.domain.model.DecryptedVaultItem
import ve.soberania.escudo.domain.model.VaultCategory
import ve.soberania.escudo.security.vault.VaultDocumentContent
import java.io.File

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

    suspend fun decryptDocument(id: Long): Result<VaultDocumentContent>

    suspend fun prepareDocumentForOpen(id: Long): Result<Pair<File, String>>

    suspend fun exportDocumentToUri(id: Long, uri: Uri): Result<String>

    suspend fun exportEncryptedBackup(uri: Uri, password: CharArray): Result<Int>

    suspend fun importEncryptedBackup(uri: Uri, password: CharArray): Result<Int>

    fun cleanupTemporaryDocuments()

    suspend fun deleteItem(id: Long): Result<Unit>

    suspend fun resetVaultAndRegenerateKey(): Result<Unit>
}
