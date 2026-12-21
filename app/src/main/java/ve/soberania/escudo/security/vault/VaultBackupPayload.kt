package ve.soberania.escudo.security.vault

import kotlinx.serialization.Serializable

@Serializable
data class VaultBackupPayload(
    val schemaVersion: Int = 1,
    val exportedAtEpochMs: Long,
    val items: List<VaultBackupItem>
)

@Serializable
data class VaultBackupItem(
    val category: String,
    val title: String,
    val secondaryLabel: String,
    val secretContent: String,
    val fileName: String? = null,
    val fileSizeBytes: Long = 0L,
    val sha256Hex: String = "",
    val createdAtEpochMs: Long,
    val updatedAtEpochMs: Long
)

data class VaultDocumentContent(
    val fileName: String,
    val mimeType: String,
    val bytes: ByteArray,
    val sha256Hex: String
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VaultDocumentContent) return false
        return fileName == other.fileName &&
            mimeType == other.mimeType &&
            bytes.contentEquals(other.bytes) &&
            sha256Hex == other.sha256Hex
    }

    override fun hashCode(): Int {
        var result = fileName.hashCode()
        result = 31 * result + mimeType.hashCode()
        result = 31 * result + bytes.contentHashCode()
        result = 31 * result + sha256Hex.hashCode()
        return result
    }
}
