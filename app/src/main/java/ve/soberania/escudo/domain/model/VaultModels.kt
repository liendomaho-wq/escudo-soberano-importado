package ve.soberania.escudo.domain.model

enum class VaultCategory(val displayName: String) {
    CREDENCIAL("Credencial"),
    NOTA_TACTICA("Nota táctica"),
    DOCUMENTO("Documento")
}

data class DecryptedVaultItem(
    val id: Long,
    val category: VaultCategory,
    val title: String,
    val secondaryLabel: String,
    val secretContent: String,
    val fileName: String? = null,
    val fileSizeBytes: Long = 0L,
    val sha256Hex: String = "",
    val updatedAtEpochMs: Long
)
