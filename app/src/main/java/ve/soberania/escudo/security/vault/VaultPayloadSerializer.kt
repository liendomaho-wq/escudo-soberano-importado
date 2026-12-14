package ve.soberania.escudo.security.vault

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

@Serializable
data class VaultRecordPayload(
    val schemaVersion: Int = 1,
    val title: String,
    val secondaryLabel: String,
    val secretContent: String,
    val fileName: String? = null,
    val fileSizeBytes: Long = 0L,
    val sha256Hex: String
)

object VaultPayloadSerializer {

    const val MAX_DOCUMENT_BYTES = 512 * 1024 // 512 KB

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    fun serializeTextPayload(
        title: String,
        secondaryLabel: String,
        secretContent: String
    ): ByteArray {
        val digest = computeSha256Hex(secretContent.toByteArray(StandardCharsets.UTF_8))
        val payload = VaultRecordPayload(
            title = title.trim(),
            secondaryLabel = secondaryLabel.trim(),
            secretContent = secretContent,
            sha256Hex = digest
        )
        return json.encodeToString(payload).toByteArray(StandardCharsets.UTF_8)
    }

    fun serializeDocumentPayload(
        title: String,
        mimeType: String,
        fileName: String,
        documentBytes: ByteArray
    ): ByteArray {
        require(documentBytes.size <= MAX_DOCUMENT_BYTES) {
            "El documento excede el límite máximo de 512 KB."
        }
        val digest = computeSha256Hex(documentBytes)
        val encodedBase64 = java.util.Base64.getEncoder().encodeToString(documentBytes)
        val payload = VaultRecordPayload(
            title = title.trim(),
            secondaryLabel = mimeType.ifBlank { "application/octet-stream" },
            secretContent = encodedBase64,
            fileName = fileName,
            fileSizeBytes = documentBytes.size.toLong(),
            sha256Hex = digest
        )
        return json.encodeToString(payload).toByteArray(StandardCharsets.UTF_8)
    }

    fun deserializeAndVerify(plaintextBytes: ByteArray, isDocument: Boolean): VaultRecordPayload {
        val rawJson = String(plaintextBytes, StandardCharsets.UTF_8)
        val payload = json.decodeFromString<VaultRecordPayload>(rawJson)

        val verified = if (isDocument) {
            val decoded = java.util.Base64.getDecoder().decode(payload.secretContent)
            try {
                computeSha256Hex(decoded) == payload.sha256Hex
            } finally {
                wipeBytes(decoded)
            }
        } else {
            val secretBytes = payload.secretContent.toByteArray(StandardCharsets.UTF_8)
            try {
                computeSha256Hex(secretBytes) == payload.sha256Hex
            } finally {
                wipeBytes(secretBytes)
            }
        }

        check(verified) { "Verificación de integridad SHA-256 fallida." }
        return payload
    }

    fun computeSha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val hex = StringBuilder(digest.size * 2)
        for (b in digest) {
            val v = b.toInt() and 0xFF
            hex.append(HEX_CHARS[v ushr 4])
            hex.append(HEX_CHARS[v and 0x0F])
        }
        return hex.toString()
    }

    fun wipeBytes(buffer: ByteArray?) {
        buffer?.fill(0)
    }

    private val HEX_CHARS = "0123456789abcdef".toCharArray()
}
