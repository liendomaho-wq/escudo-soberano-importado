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
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import ve.soberania.escudo.security.vault.VaultBackupCrypto
import ve.soberania.escudo.security.vault.VaultBackupCryptoException
import ve.soberania.escudo.security.vault.VaultBackupItem
import ve.soberania.escudo.security.vault.VaultBackupPayload
import ve.soberania.escudo.security.vault.VaultCryptoException
import ve.soberania.escudo.security.vault.VaultCryptoManager
import ve.soberania.escudo.security.vault.VaultDocumentContent
import ve.soberania.escudo.security.vault.VaultPayloadSerializer
import ve.soberania.escudo.security.vault.VaultTempDocumentStore
import java.io.ByteArrayOutputStream
import java.io.File
import javax.crypto.AEADBadTagException

class EncryptedVaultRepository(
    context: Context,
    private val vaultDao: VaultDao,
    private val cryptoManager: VaultCryptoManager,
    private val tempDocumentStore: VaultTempDocumentStore = VaultTempDocumentStore(context)
) : VaultRepository {

    private val appContext = context.applicationContext

    override val encryptedItemCount: Flow<Int> = vaultDao.observeItemCount()

    override suspend fun loadAndDecryptAll(): Result<List<DecryptedVaultItem>> =
        withContext(Dispatchers.IO) {
            runCatching {
                migrateLegacyV1RecordsIfNeeded()
                val entities = vaultDao.getAllEncrypted()
                entities.map { entity ->
                    decodeEntityWithV2(entity)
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

    override suspend fun decryptDocument(id: Long): Result<VaultDocumentContent> =
        withContext(Dispatchers.IO) {
            runCatching { loadDocumentContent(id) }
        }

    override suspend fun prepareDocumentForOpen(id: Long): Result<Pair<File, String>> =
        withContext(Dispatchers.IO) {
            runCatching {
                val document = loadDocumentContent(id)
                try {
                    val file = tempDocumentStore.writeTempDocument(document.fileName, document.bytes)
                    file to document.mimeType
                } finally {
                    VaultPayloadSerializer.wipeBytes(document.bytes)
                }
            }
        }

    override suspend fun exportDocumentToUri(id: Long, uri: Uri): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val document = loadDocumentContent(id)
                try {
                    val output = appContext.contentResolver.openOutputStream(uri)
                        ?: throw IllegalStateException("No se pudo escribir el documento exportado.")
                    output.use { stream ->
                        stream.write(document.bytes)
                        stream.flush()
                    }
                    document.fileName
                } finally {
                    VaultPayloadSerializer.wipeBytes(document.bytes)
                }
            }
        }

    override suspend fun exportEncryptedBackup(uri: Uri, password: CharArray): Result<Int> =
        withContext(Dispatchers.IO) {
            runCatching {
                migrateLegacyV1RecordsIfNeeded()
                val entities = vaultDao.getAllEncrypted()
                val items = entities.map { entity ->
                    val category = runCatching {
                        VaultCategory.valueOf(entity.category)
                    }.getOrDefault(VaultCategory.NOTA_TACTICA)
                    val decryptedBytes = cryptoManager.decrypt(entity.iv, entity.encryptedPayload)
                    try {
                        val payload = VaultPayloadSerializer.deserializeAndVerify(
                            plaintextBytes = decryptedBytes,
                            isDocument = category == VaultCategory.DOCUMENTO
                        )
                        VaultBackupItem(
                            category = category.name,
                            title = payload.title,
                            secondaryLabel = payload.secondaryLabel,
                            secretContent = payload.secretContent,
                            fileName = payload.fileName,
                            fileSizeBytes = payload.fileSizeBytes,
                            sha256Hex = payload.sha256Hex,
                            createdAtEpochMs = entity.createdAtEpochMs,
                            updatedAtEpochMs = entity.updatedAtEpochMs
                        )
                    } finally {
                        VaultPayloadSerializer.wipeBytes(decryptedBytes)
                    }
                }
                val jsonBytes = backupJson.encodeToString(
                    VaultBackupPayload(
                        exportedAtEpochMs = System.currentTimeMillis(),
                        items = items
                    )
                ).toByteArray(Charsets.UTF_8)
                try {
                    val encrypted = VaultBackupCrypto.encrypt(jsonBytes, password)
                    val output = appContext.contentResolver.openOutputStream(uri)
                        ?: throw IllegalStateException("No se pudo escribir el respaldo cifrado.")
                    output.use { stream ->
                        stream.write(encrypted)
                        stream.flush()
                    }
                    items.size
                } finally {
                    VaultPayloadSerializer.wipeBytes(jsonBytes)
                    password.fill('\u0000')
                }
            }
        }

    override suspend fun importEncryptedBackup(uri: Uri, password: CharArray): Result<Int> =
        withContext(Dispatchers.IO) {
            runCatching {
                val encrypted = readAllBytes(uri, MAX_BACKUP_BYTES)
                val plaintext = try {
                    VaultBackupCrypto.decrypt(encrypted, password)
                } catch (e: VaultBackupCryptoException) {
                    throw e
                } finally {
                    password.fill('\u0000')
                }
                try {
                    val payload = backupJson.decodeFromString<VaultBackupPayload>(
                        String(plaintext, Charsets.UTF_8)
                    )
                    cryptoManager.ensureV2KeyProvisioned()
                    var imported = 0
                    payload.items.forEach { item ->
                        val category = runCatching {
                            VaultCategory.valueOf(item.category)
                        }.getOrDefault(VaultCategory.NOTA_TACTICA)
                        val serialized = if (category == VaultCategory.DOCUMENTO) {
                            val documentBytes = java.util.Base64.getDecoder().decode(item.secretContent)
                            try {
                                VaultPayloadSerializer.serializeDocumentPayload(
                                    title = item.title,
                                    mimeType = item.secondaryLabel,
                                    fileName = item.fileName ?: item.title,
                                    documentBytes = documentBytes
                                )
                            } finally {
                                VaultPayloadSerializer.wipeBytes(documentBytes)
                            }
                        } else {
                            VaultPayloadSerializer.serializeTextPayload(
                                title = item.title,
                                secondaryLabel = item.secondaryLabel,
                                secretContent = item.secretContent
                            )
                        }
                        val blob = cryptoManager.encrypt(serialized)
                        vaultDao.upsert(
                            VaultItemEntity(
                                category = category.name,
                                encryptedPayload = blob.cipherText,
                                iv = blob.iv,
                                createdAtEpochMs = item.createdAtEpochMs,
                                updatedAtEpochMs = item.updatedAtEpochMs
                            )
                        )
                        imported++
                    }
                    imported
                } finally {
                    VaultPayloadSerializer.wipeBytes(plaintext)
                }
            }
        }

    override fun cleanupTemporaryDocuments() {
        tempDocumentStore.cleanup()
    }

    override suspend fun deleteItem(id: Long): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            vaultDao.deleteById(id)
        }
    }

    override suspend fun resetVaultAndRegenerateKey(): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            cryptoManager.deleteAllVaultKeys()
            vaultDao.clearAll()
            cryptoManager.ensureV2KeyProvisioned()
        }
    }

    private suspend fun migrateLegacyV1RecordsIfNeeded() {
        if (!cryptoManager.hasLegacyV1Key()) {
            return
        }

        val entities = vaultDao.getAllEncrypted()
        if (entities.isEmpty()) {
            cryptoManager.deleteLegacyV1Key()
            return
        }

        cryptoManager.ensureV2KeyProvisioned()

        val migratedEntities = entities.map { entity ->
            val category = runCatching {
                VaultCategory.valueOf(entity.category)
            }.getOrDefault(VaultCategory.NOTA_TACTICA)

            val plaintextBytes = decryptForMigration(entity)
            try {
                // Validate integrity before re-encrypting under v2
                VaultPayloadSerializer.deserializeAndVerify(
                    plaintextBytes = plaintextBytes,
                    isDocument = category == VaultCategory.DOCUMENTO
                )
                val reEncryptedBlob = cryptoManager.encrypt(plaintextBytes.copyOf())
                entity.copy(
                    encryptedPayload = reEncryptedBlob.cipherText,
                    iv = reEncryptedBlob.iv
                )
            } finally {
                VaultPayloadSerializer.wipeBytes(plaintextBytes)
            }
        }

        vaultDao.replaceAllInTransaction(migratedEntities)

        // Verify every stored record decrypts cleanly with v2 before deleting v1 key
        val persistedEntities = vaultDao.getAllEncrypted()
        check(persistedEntities.size == migratedEntities.size) {
            "Verificación de migración v1->v2 fallida: conteo inconsistente."
        }
        persistedEntities.forEach { entity ->
            decodeEntityWithV2(entity)
        }

        cryptoManager.deleteLegacyV1Key()
    }

    private fun decryptForMigration(entity: VaultItemEntity): ByteArray {
        return try {
            cryptoManager.decryptWithLegacyV1Key(
                iv = entity.iv,
                cipherText = entity.encryptedPayload
            )
        } catch (v1Error: Exception) {
            if (v1Error is VaultCryptoException) {
                throw v1Error
            }
            if (v1Error is AEADBadTagException || v1Error.cause is AEADBadTagException) {
                // Record may already be encrypted under v2 key
                cryptoManager.decrypt(
                    iv = entity.iv,
                    cipherText = entity.encryptedPayload
                )
            } else {
                throw v1Error
            }
        }
    }

    private fun decodeEntityWithV2(entity: VaultItemEntity): DecryptedVaultItem {
        val category = runCatching {
            VaultCategory.valueOf(entity.category)
        }.getOrDefault(VaultCategory.NOTA_TACTICA)

        val decryptedBytes = cryptoManager.decrypt(
            iv = entity.iv,
            cipherText = entity.encryptedPayload
        )
        return try {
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

    private suspend fun loadDocumentContent(id: Long): VaultDocumentContent {
        val entity = vaultDao.getById(id)
            ?: throw IllegalArgumentException("No se encontró el documento en la bóveda.")
        val category = runCatching { VaultCategory.valueOf(entity.category) }
            .getOrDefault(VaultCategory.NOTA_TACTICA)
        require(category == VaultCategory.DOCUMENTO) {
            "El registro seleccionado no es un documento."
        }
        val decryptedBytes = cryptoManager.decrypt(entity.iv, entity.encryptedPayload)
        return try {
            val payload = VaultPayloadSerializer.deserializeAndVerify(
                plaintextBytes = decryptedBytes,
                isDocument = true
            )
            val documentBytes = java.util.Base64.getDecoder().decode(payload.secretContent)
            VaultDocumentContent(
                fileName = payload.fileName ?: payload.title,
                mimeType = payload.secondaryLabel.ifBlank { "application/octet-stream" },
                bytes = documentBytes,
                sha256Hex = payload.sha256Hex
            )
        } finally {
            VaultPayloadSerializer.wipeBytes(decryptedBytes)
        }
    }

    private fun readAllBytes(uri: Uri, maxBytes: Int): ByteArray {
        val inputStream = appContext.contentResolver.openInputStream(uri)
            ?: throw IllegalStateException("No se pudo abrir el archivo de respaldo.")
        inputStream.use { stream ->
            val output = ByteArrayOutputStream()
            val chunk = ByteArray(8192)
            var total = 0
            while (true) {
                val read = stream.read(chunk)
                if (read < 0) break
                total += read
                if (total > maxBytes) {
                    throw IllegalArgumentException("El respaldo supera el tamaño máximo permitido.")
                }
                output.write(chunk, 0, read)
            }
            return output.toByteArray()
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

    private companion object {
        const val MAX_BACKUP_BYTES = 8 * 1024 * 1024
        val backupJson = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
        }
    }
}
