package ve.soberania.escudo.cyberdefense

import android.content.Context
import android.net.Uri
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import ve.soberania.escudo.data.local.EscudoDatabase
import ve.soberania.escudo.data.repository.EncryptedVaultRepository
import ve.soberania.escudo.domain.model.VaultCategory
import ve.soberania.escudo.domain.vault.PasswordGenerator
import ve.soberania.escudo.security.vault.VaultBackupCrypto
import ve.soberania.escudo.security.vault.VaultBackupCryptoException
import ve.soberania.escudo.security.vault.VaultCryptoManager
import ve.soberania.escudo.security.vault.VaultKeyBackend
import ve.soberania.escudo.security.vault.VaultPayloadSerializer
import java.io.File
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class VaultCryptoBackupTest {

    @Test
    fun aes256GcmRoundtripAndTamperRejection() {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val plaintext = "secreto-soberano-áéí".toByteArray()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val cipherText = cipher.doFinal(plaintext)

        val decrypt = Cipher.getInstance("AES/GCM/NoPadding")
        decrypt.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        assertArrayEquals(plaintext, decrypt.doFinal(cipherText))

        val tampered = cipherText.copyOf()
        tampered[0] = (tampered[0].toInt() xor 0x01).toByte()
        val tamperCipher = Cipher.getInstance("AES/GCM/NoPadding")
        tamperCipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        var rejected = false
        try {
            tamperCipher.doFinal(tampered)
        } catch (_: AEADBadTagException) {
            rejected = true
        } catch (_: Exception) {
            rejected = true
        }
        assertTrue(rejected)

        val badIv = iv.copyOf()
        badIv[0] = (badIv[0].toInt() xor 0x7F).toByte()
        val ivCipher = Cipher.getInstance("AES/GCM/NoPadding")
        ivCipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, badIv))
        var ivRejected = false
        try {
            ivCipher.doFinal(cipherText)
        } catch (_: Exception) {
            ivRejected = true
        }
        assertTrue(ivRejected)
    }

    @Test
    fun encryptedBackupRoundtripAndWrongPasswordRejected() {
        val payload = "bóveda-respaldo-íntegro".toByteArray()
        val password = "clave-fuerte-99".toCharArray()
        val blob = VaultBackupCrypto.encrypt(payload, password)
        val restored = VaultBackupCrypto.decrypt(blob, "clave-fuerte-99".toCharArray())
        assertArrayEquals(payload, restored)

        var wrongRejected = false
        try {
            VaultBackupCrypto.decrypt(blob, "otra-clave-00".toCharArray())
        } catch (_: VaultBackupCryptoException) {
            wrongRejected = true
        }
        assertTrue(wrongRejected)

        val tampered = blob.copyOf()
        tampered[tampered.lastIndex] = (tampered.last().toInt() xor 0x55).toByte()
        var tamperRejected = false
        try {
            VaultBackupCrypto.decrypt(tampered, "clave-fuerte-99".toCharArray())
        } catch (_: VaultBackupCryptoException) {
            tamperRejected = true
        }
        assertTrue(tamperRejected)
    }

    @Test
    fun vaultBackupRestoreAndDocumentExportPreserveBytes() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, EscudoDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val crypto = VaultCryptoManager(InMemoryVaultKeyBackend())
            val repository = EncryptedVaultRepository(context, db.vaultDao(), crypto)

            repository.saveTextSecret(
                existingId = 0L,
                category = VaultCategory.CREDENCIAL,
                title = "Banesco",
                secondaryLabel = "usuario",
                secretContent = "ClaveLocal-123"
            ).getOrThrow()

            val documentBytes = "PDF-CONTENIDO-ORIGINAL-áéí-0123456789".toByteArray()
            val sourceFile = File(context.cacheDir, "cedula.pdf").apply { writeBytes(documentBytes) }
            repository.importEncryptedDocument(Uri.fromFile(sourceFile)).getOrThrow()

            val items = repository.loadAndDecryptAll().getOrThrow()
            val documentItem = items.first { it.category == VaultCategory.DOCUMENTO }
            val decrypted = repository.decryptDocument(documentItem.id).getOrThrow()
            assertArrayEquals(documentBytes, decrypted.bytes)
            assertEquals(
                VaultPayloadSerializer.computeSha256Hex(documentBytes),
                decrypted.sha256Hex
            )

            val exportFile = File(context.cacheDir, "exportado.pdf")
            repository.exportDocumentToUri(documentItem.id, Uri.fromFile(exportFile)).getOrThrow()
            assertArrayEquals(documentBytes, exportFile.readBytes())

            val backupFile = File(context.cacheDir, "vault.esbk")
            val exportedCount = repository.exportEncryptedBackup(
                Uri.fromFile(backupFile),
                "respaldo-seguro".toCharArray()
            ).getOrThrow()
            assertEquals(2, exportedCount)

            db.vaultDao().clearAll()
            assertTrue(repository.loadAndDecryptAll().getOrThrow().isEmpty())

            val restored = repository.importEncryptedBackup(
                Uri.fromFile(backupFile),
                "respaldo-seguro".toCharArray()
            ).getOrThrow()
            assertEquals(2, restored)
            val restoredItems = repository.loadAndDecryptAll().getOrThrow()
            assertEquals(2, restoredItems.size)
            assertTrue(restoredItems.any { it.secretContent == "ClaveLocal-123" })
            val restoredDoc = restoredItems.first { it.category == VaultCategory.DOCUMENTO }
            assertArrayEquals(
                documentBytes,
                repository.decryptDocument(restoredDoc.id).getOrThrow().bytes
            )

            val wrong = repository.importEncryptedBackup(
                Uri.fromFile(backupFile),
                "clave-incorrecta".toCharArray()
            )
            assertTrue(wrong.isFailure)
        } finally {
            db.close()
        }
    }

    @Test
    fun passwordGeneratorProducesStrongMixedSecret() {
        val generated = PasswordGenerator.generate(20)
        assertEquals(20, generated.length)
        assertTrue(generated.any { it.isLowerCase() })
        assertTrue(generated.any { it.isUpperCase() })
        assertTrue(generated.any { it.isDigit() })
        assertTrue(generated.any { !it.isLetterOrDigit() })
        assertFalse(generated.contains('0'))
        assertFalse(generated.contains('O'))
    }

    private class InMemoryVaultKeyBackend : VaultKeyBackend {
        private val keys = mutableMapOf<String, SecretKey>()

        override fun hasKey(alias: String): Boolean = keys.containsKey(alias)

        override fun getExistingKey(alias: String): SecretKey? = keys[alias]

        override fun generateV2Key(alias: String, authValiditySeconds: Int): SecretKey {
            val generator = KeyGenerator.getInstance("AES").apply { init(256) }
            return generator.generateKey().also { keys[alias] = it }
        }

        override fun deleteKey(alias: String) {
            keys.remove(alias)
        }
    }
}
