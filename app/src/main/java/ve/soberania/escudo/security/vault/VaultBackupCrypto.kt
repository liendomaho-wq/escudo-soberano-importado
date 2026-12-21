package ve.soberania.escudo.security.vault

import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

class VaultBackupCryptoException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

object VaultBackupCrypto {

    const val MAGIC = "ESCUDOBK"
    const val FORMAT_VERSION: Byte = 1
    const val SALT_LENGTH = 16
    const val IV_LENGTH = 12
    const val KEY_LENGTH_BITS = 256
    const val PBKDF2_ITERATIONS = 310_000
    const val MIN_PASSWORD_LENGTH = 8

    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val KDF_ALGORITHM = "PBKDF2WithHmacSHA256"
    private const val GCM_TAG_BITS = 128
    private val MAGIC_BYTES = MAGIC.toByteArray(Charsets.US_ASCII)

    fun encrypt(plaintext: ByteArray, password: CharArray): ByteArray {
        require(password.size >= MIN_PASSWORD_LENGTH) {
            "La contraseña de respaldo debe tener al menos $MIN_PASSWORD_LENGTH caracteres."
        }
        val salt = ByteArray(SALT_LENGTH).also { SecureRandom().nextBytes(it) }
        val keyBytes = deriveKey(password, salt, PBKDF2_ITERATIONS)
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"))
            val iv = cipher.iv
            check(iv != null && iv.size == IV_LENGTH) { "IV GCM inválido." }
            val cipherText = cipher.doFinal(plaintext)
            val headerSize = MAGIC_BYTES.size + 1 + 4 + SALT_LENGTH + IV_LENGTH
            val output = ByteArray(headerSize + cipherText.size)
            var offset = 0
            MAGIC_BYTES.copyInto(output, offset)
            offset += MAGIC_BYTES.size
            output[offset] = FORMAT_VERSION
            offset += 1
            ByteBuffer.wrap(output, offset, 4).putInt(PBKDF2_ITERATIONS)
            offset += 4
            salt.copyInto(output, offset)
            offset += SALT_LENGTH
            iv.copyInto(output, offset)
            offset += IV_LENGTH
            cipherText.copyInto(output, offset)
            output
        } finally {
            keyBytes.fill(0)
        }
    }

    fun decrypt(blob: ByteArray, password: CharArray): ByteArray {
        val headerSize = MAGIC_BYTES.size + 1 + 4 + SALT_LENGTH + IV_LENGTH
        if (blob.size <= headerSize + 16) {
            throw VaultBackupCryptoException("El archivo de respaldo está incompleto o dañado.")
        }
        var offset = 0
        val magic = blob.copyOfRange(0, MAGIC_BYTES.size)
        if (!magic.contentEquals(MAGIC_BYTES)) {
            throw VaultBackupCryptoException("El archivo no es un respaldo de Escudo Soberano.")
        }
        offset += MAGIC_BYTES.size
        val version = blob[offset]
        if (version != FORMAT_VERSION) {
            throw VaultBackupCryptoException("Versión de respaldo no soportada.")
        }
        offset += 1
        val iterations = ByteBuffer.wrap(blob, offset, 4).int
        if (iterations < 100_000 || iterations > 2_000_000) {
            throw VaultBackupCryptoException("Parámetros de derivación de clave inválidos.")
        }
        offset += 4
        val salt = blob.copyOfRange(offset, offset + SALT_LENGTH)
        offset += SALT_LENGTH
        val iv = blob.copyOfRange(offset, offset + IV_LENGTH)
        offset += IV_LENGTH
        val cipherText = blob.copyOfRange(offset, blob.size)

        val keyBytes = deriveKey(password, salt, iterations)
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(keyBytes, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, iv)
            )
            cipher.doFinal(cipherText)
        } catch (e: AEADBadTagException) {
            throw VaultBackupCryptoException("Contraseña incorrecta o respaldo alterado.", e)
        } catch (e: Exception) {
            if (e is VaultBackupCryptoException) throw e
            throw VaultBackupCryptoException("No se pudo descifrar el respaldo.", e)
        } finally {
            keyBytes.fill(0)
            salt.fill(0)
        }
    }

    private fun deriveKey(password: CharArray, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(password, salt, iterations, KEY_LENGTH_BITS)
        return try {
            val factory = SecretKeyFactory.getInstance(KDF_ALGORITHM)
            factory.generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }
}
