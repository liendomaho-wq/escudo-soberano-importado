package ve.soberania.escudo.security.vault

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import java.security.InvalidAlgorithmParameterException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

sealed class VaultCryptoException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

class VaultAuthenticationRequiredException(cause: Throwable? = null) :
    VaultCryptoException(
        "Se requiere autenticación biométrica o credencial del dispositivo reciente (ventana de 15 s expirada).",
        cause
    )

class VaultKeyInvalidatedException(cause: Throwable? = null) :
    VaultCryptoException(
        "La clave hardware fue invalidada por el sistema operativo por seguridad.",
        cause
    )

class VaultLockscreenRequiredException(cause: Throwable? = null) :
    VaultCryptoException(
        "Configura un PIN, patrón o huella fuerte en Ajustes de Android para habilitar el cifrado en hardware.",
        cause
    )

data class EncryptedVaultBlob(
    val iv: ByteArray,
    val cipherText: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EncryptedVaultBlob) return false
        return iv.contentEquals(other.iv) && cipherText.contentEquals(other.cipherText)
    }

    override fun hashCode(): Int {
        var result = iv.contentHashCode()
        result = 31 * result + cipherText.contentHashCode()
        return result
    }
}

interface VaultKeyBackend {
    fun hasKey(alias: String): Boolean
    fun getExistingKey(alias: String): SecretKey?
    fun generateV2Key(alias: String, authValiditySeconds: Int): SecretKey
    fun deleteKey(alias: String)
}

private class AndroidKeyStoreBackend : VaultKeyBackend {

    override fun hasKey(alias: String): Boolean {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return keyStore.containsAlias(alias)
    }

    override fun getExistingKey(alias: String): SecretKey? {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return keyStore.getKey(alias, null) as? SecretKey
    }

    override fun generateV2Key(alias: String, authValiditySeconds: Int): SecretKey {
        return try {
            val keyGenerator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                ANDROID_KEYSTORE
            )
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(KEY_SIZE_BITS)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(true)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    authValiditySeconds,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                )
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(authValiditySeconds)
            }

            keyGenerator.init(builder.build())
            keyGenerator.generateKey()
        } catch (e: InvalidAlgorithmParameterException) {
            throw VaultLockscreenRequiredException(e)
        } catch (e: IllegalStateException) {
            throw VaultLockscreenRequiredException(e)
        }
    }

    override fun deleteKey(alias: String) {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (keyStore.containsAlias(alias)) {
            keyStore.deleteEntry(alias)
        }
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val KEY_SIZE_BITS = 256
    }
}

class VaultCryptoManager(
    private val keyBackend: VaultKeyBackend = AndroidKeyStoreBackend()
) {

    fun hasLegacyV1Key(): Boolean = keyBackend.hasKey(LEGACY_KEY_ALIAS_V1)

    fun deleteLegacyV1Key() {
        keyBackend.deleteKey(LEGACY_KEY_ALIAS_V1)
    }

    fun ensureV2KeyProvisioned() {
        try {
            getOrCreateV2Key()
        } catch (e: Exception) {
            throw mapCryptoException(e)
        }
    }

    fun deleteAllVaultKeys() {
        keyBackend.deleteKey(KEY_ALIAS_V2)
        keyBackend.deleteKey(LEGACY_KEY_ALIAS_V1)
    }

    fun encrypt(plaintext: ByteArray): EncryptedVaultBlob {
        try {
            val secretKey = getOrCreateV2Key()
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            val iv = cipher.iv
            check(iv != null && iv.size == GCM_IV_LENGTH_BYTES) {
                "IV GCM inválido generado por el almacén de claves."
            }
            val cipherText = cipher.doFinal(plaintext)
            return EncryptedVaultBlob(iv = iv, cipherText = cipherText)
        } catch (e: Exception) {
            throw mapCryptoException(e)
        } finally {
            VaultPayloadSerializer.wipeBytes(plaintext)
        }
    }

    fun decrypt(iv: ByteArray, cipherText: ByteArray): ByteArray {
        require(iv.size == GCM_IV_LENGTH_BYTES) {
            "Longitud de IV GCM inválida."
        }
        return decryptWithKey(
            secretKey = getOrCreateV2Key(),
            iv = iv,
            cipherText = cipherText
        )
    }

    fun decryptWithLegacyV1Key(iv: ByteArray, cipherText: ByteArray): ByteArray {
        require(iv.size == GCM_IV_LENGTH_BYTES) {
            "Longitud de IV GCM inválida."
        }
        val legacyKey = keyBackend.getExistingKey(LEGACY_KEY_ALIAS_V1)
            ?: throw IllegalStateException("La clave heredada v1 no se encuentra en AndroidKeyStore.")
        return decryptWithKey(
            secretKey = legacyKey,
            iv = iv,
            cipherText = cipherText
        )
    }

    private fun decryptWithKey(
        secretKey: SecretKey,
        iv: ByteArray,
        cipherText: ByteArray
    ): ByteArray {
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            val gcmSpec = GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, gcmSpec)
            cipher.doFinal(cipherText)
        } catch (e: Exception) {
            throw mapCryptoException(e)
        }
    }

    private fun getOrCreateV2Key(): SecretKey {
        return keyBackend.getExistingKey(KEY_ALIAS_V2)
            ?: keyBackend.generateV2Key(KEY_ALIAS_V2, AUTH_VALIDITY_SECONDS)
    }

    private fun mapCryptoException(error: Throwable): Throwable {
        if (error is VaultCryptoException) return error
        var current: Throwable? = error
        while (current != null) {
            when (current) {
                is UserNotAuthenticatedException -> return VaultAuthenticationRequiredException(error)
                is KeyPermanentlyInvalidatedException -> return VaultKeyInvalidatedException(error)
            }
            current = current.cause
        }
        return error
    }

    companion object {
        const val LEGACY_KEY_ALIAS_V1 = "escudo_soberano_vault_aes256"
        const val KEY_ALIAS_V2 = "escudo_soberano_vault_aes256_auth_v2"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_LENGTH_BYTES = 12
        private const val GCM_TAG_LENGTH_BITS = 128
        private const val AUTH_VALIDITY_SECONDS = 15
    }
}
