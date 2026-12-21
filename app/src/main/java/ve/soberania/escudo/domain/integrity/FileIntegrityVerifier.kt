package ve.soberania.escudo.domain.integrity

import java.io.InputStream
import java.security.MessageDigest

data class FileIntegrityResult(
    val sha256Hex: String,
    val expectedHex: String?,
    val matchesExpected: Boolean?
)

object FileIntegrityVerifier {

    fun sha256Hex(input: InputStream): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(8192)
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            digest.update(buffer, 0, read)
        }
        return toHex(digest.digest())
    }

    fun sha256Hex(bytes: ByteArray): String {
        return toHex(MessageDigest.getInstance("SHA-256").digest(bytes))
    }

    fun verify(bytes: ByteArray, expectedHex: String?): FileIntegrityResult {
        val actual = sha256Hex(bytes)
        val normalizedExpected = expectedHex?.trim()?.lowercase()?.replace(" ", "")
        val matches = if (normalizedExpected.isNullOrBlank()) {
            null
        } else {
            actual == normalizedExpected
        }
        return FileIntegrityResult(
            sha256Hex = actual,
            expectedHex = normalizedExpected,
            matchesExpected = matches
        )
    }

    private fun toHex(digest: ByteArray): String {
        val hex = StringBuilder(digest.size * 2)
        for (b in digest) {
            val v = b.toInt() and 0xFF
            hex.append(HEX[v ushr 4])
            hex.append(HEX[v and 0x0F])
        }
        return hex.toString()
    }

    private val HEX = "0123456789abcdef".toCharArray()
}
