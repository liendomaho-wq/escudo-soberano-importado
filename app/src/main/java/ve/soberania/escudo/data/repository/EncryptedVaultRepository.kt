package ve.soberania.escudo.data.repository

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext
import ve.soberania.escudo.data.local.VaultDao
import ve.soberania.escudo.data.local.VaultItemEntity
import ve.soberania.escudo.domain.model.DecryptedVaultItem
import ve.soberania.escudo.domain.model.VaultCategory
import ve.soberania.escudo.domain.repository.VaultRepository
import ve.soberania.escudo.security.vault.VaultCryptoManager
import ve.soberania.escudo.security.vault.VaultPayloadSerializer
import java.io.ByteArrayOutputStream

class EncryptedVaultRepository(
    context: Context,
    private val vaultDao: VaultDao,
    private val cryptoManager: VaultCryptoManager
) : VaultRepository {

    private val appContext = context.applicationContext

    override val encryptedItemCount: Flow<Int> = vaultDao.observeItemCount()

    override suspend fun loadAndDecryptAll(): Result<List<DecryptedVaultItem>> =
        withContext(Dispatchers.IO) {
            runCatching {
                val entities = vaultDao.getAllEncrypted()
                entities.map { entity ->
                    val category = runCatching {
                        VaultCategory.valueOf(entity.category)
                    }.getOrDefault(VaultCategory.NOTA_TACTICA)

                    val decryptedBytes = cryptoManager.decrypt(
                        iv = entity.iv,
                        cipherText = entity.encryptedPayload
                    )
                    try {
                        val payload = VaultPayloadSerializer.deserializeAndVerify(
                            plaintextBytes = decryptedBytes,
                            isDocument = category == VaultCategory.DOCUMENTO
                        )
                        DecryptedVaultItem(
                            id = entity.id,
                            category = category,
                            title = payload.title,
                            secondaryLabel = payload.secondaryLabel,
                            secretContent = payload.secretContent,
                            fileName = payload.fileName,
                            fileSizeBytes = payload.fileSizeBytes,
                            sha256Hex = payload.sha256Hex,
                            updatedAtEpochMs = entity.updatedAtEpochMs
                        )
                    } finally {
                        VaultPayloadSerializer.wipeBytes(decryptedBytes)
                    }
                }
            }
        }

    override suspend fun saveTextSecret(
        existingId: Long,
        category: VaultCategory,
        title: String,
        secondaryLabel: String,
        secretContent: String
    ): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            require(category != VaultCategory.DOCUMENTO) {
                "Usa el importador SAF para almacenar documentos."
            }
            require(title.isNotBlank()) {
                "El título es obligatorio."
            }
            require(secretContent.isNotBlank()) {
                "El contenido secreto no puede estar vacío."
            }

            val now = System.currentTimeMillis()
            val existingCreatedAt = if (existingId > 0L) {
                vaultDao.getById(existingId)?.createdAtEpochMs ?: now
            } else {
                now
            }

            val plaintext = VaultPayloadSerializer.serializeTextPayload(
                title = title,
                secondaryLabel = secondaryLabel,
                secretContent = secretContent
            )
            val encryptedBlob = cryptoManager.encrypt(plaintext)

            vaultDao.upsert(
                VaultItemEntity(
                    id = existingId,
                    category = category.name,
                    encryptedPayload = encryptedBlob.cipherText,
                    iv = encryptedBlob.iv,
                    createdAtEpochMs = existingCreatedAt,
                    updatedAtEpochMs = now
                )
            )
            Unit
        }
    }

    override suspend fun importEncryptedDocument(uri: Uri): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val metadata = queryDocumentMetadata(uri)
                if (metadata.reportedSize > VaultPayloadSerializer.MAX_DOCUMENT_BYTES) {
                    throw IllegalArgumentException("El archivo supera el límite máximo de 512 KB.")
                }

                val documentBytes = readBoundedBytes(uri)
                try {
                    val mimeType = appContext.contentResolver.getType(uri)
                        ?: "application/octet-stream"
                    val displayName = metadata.displayName.ifBlank { "documento_soberano" }
                    val plaintext = VaultPayloadSerializer.serializeDocumentPayload(
                        title = displayName,
                        mimeType = mimeType,
                        fileName = displayName,
                        documentBytes = documentBytes
                    )
                    val encryptedBlob = cryptoManager.encrypt(plaintext)
                    val now = System.currentTimeMillis()

                    vaultDao.upsert(
                        VaultItemEntity(
                            category = VaultCategory.DOCUMENTO.name,
                            encryptedPayload = encryptedBlob.cipherText,
                            iv = encryptedBlob.iv,
                            createdAtEpochMs = now,
                            updatedAtEpochMs = now
                        )
                    )
                    displayName
                } finally {
                    VaultPayloadSerializer.wipeBytes(documentBytes)
                }
            }
        }

    override suspend fun deleteItem(id: Long): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            vaultDao.deleteById(id)
        }
    }

    private fun readBoundedBytes(uri: Uri): ByteArray {
        val inputStream = appContext.contentResolver.openInputStream(uri)
            ?: throw IllegalStateException("No se pudo abrir el documento seleccionado.")

        inputStream.use { stream ->
            val output = ByteArrayOutputStream()
            val chunk = ByteArray(8192)
            var totalRead = 0
            while (true) {
                val read = stream.read(chunk)
                if (read < 0) break
                totalRead += read
                if (totalRead > VaultPayloadSerializer.MAX_DOCUMENT_BYTES) {
                    VaultPayloadSerializer.wipeBytes(chunk)
                    throw IllegalArgumentException("El documento excede el límite de 512 KB.")
                }
                output.write(chunk, 0, read)
            }
            VaultPayloadSerializer.wipeBytes(chunk)
            val result = output.toByteArray()
            if (result.isEmpty()) {
                throw IllegalArgumentException("El documento seleccionado está vacío.")
            }
            return result
        }
    }

    private fun queryDocumentMetadata(uri: Uri): DocumentMetadata {
        var name = ""
        var size = -1L
        appContext.contentResolver.query(
            uri,
            arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
            null,
            null,
            null
        )?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (nameIndex >= 0) {
                    name = cursor.getString(nameIndex).orEmpty()
                }
                val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) {
                    size = cursor.getLong(sizeIndex)
                }
            }
        }
        return DocumentMetadata(displayName = name, reportedSize = size)
    }

    private data class DocumentMetadata(
        val displayName: String,
        val reportedSize: Long
    )
}
