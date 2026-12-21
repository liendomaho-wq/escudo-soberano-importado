package ve.soberania.escudo.security.vault

import android.content.Context
import java.io.File

class VaultTempDocumentStore(context: Context) {

    private val cacheDir = File(context.applicationContext.cacheDir, DIR_NAME)

    fun writeTempDocument(fileName: String, bytes: ByteArray): File {
        if (!cacheDir.exists()) {
            cacheDir.mkdirs()
        }
        val safeName = sanitizeFileName(fileName)
        val target = File(cacheDir, safeName)
        target.writeBytes(bytes)
        return target
    }

    fun cleanup() {
        if (!cacheDir.exists()) return
        cacheDir.listFiles()?.forEach { file ->
            runCatching {
                if (file.isFile) {
                    val size = file.length().toInt().coerceAtLeast(0)
                    if (size > 0) {
                        file.writeBytes(ByteArray(size))
                    }
                    file.delete()
                }
            }
        }
    }

    private fun sanitizeFileName(raw: String): String {
        val trimmed = raw.trim().ifBlank { "documento_boveda" }
        val cleaned = trimmed.replace(Regex("[^A-Za-z0-9._-]"), "_")
        return cleaned.take(80)
    }

    companion object {
        const val DIR_NAME = "vault_temp"
    }
}
