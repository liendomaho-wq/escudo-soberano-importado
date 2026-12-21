package ve.soberania.escudo

import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Build
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import androidx.biometric.BiometricManager
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.work.Configuration
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.testing.SynchronousExecutor
import androidx.work.testing.WorkManagerTestInitHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import ve.soberania.escudo.data.local.EscudoDatabase
import ve.soberania.escudo.data.local.VaultItemEntity
import ve.soberania.escudo.data.repository.EncryptedVaultRepository
import ve.soberania.escudo.domain.model.DecryptedVaultItem
import ve.soberania.escudo.domain.model.VaultCategory
import ve.soberania.escudo.domain.repository.VaultRepository
import ve.soberania.escudo.security.vault.SecureClipboardHelper
import ve.soberania.escudo.security.vault.VaultAuthenticationRequiredException
import ve.soberania.escudo.security.vault.VaultCryptoManager
import ve.soberania.escudo.security.vault.VaultKeyBackend
import ve.soberania.escudo.security.vault.VaultKeyInvalidatedException
import ve.soberania.escudo.security.vault.VaultPayloadSerializer
import ve.soberania.escudo.ui.BovedaViewModel
import ve.soberania.escudo.ui.VaultEditorDraft
import ve.soberania.escudo.ui.screens.buildVaultPromptInfo
import ve.soberania.escudo.ui.screens.resolveVaultAllowedAuthenticators
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BovedaHardeningTest {

    private val testDispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
        val context = ApplicationProvider.getApplicationContext<Context>()
        val config = Configuration.Builder()
            .setExecutor(SynchronousExecutor())
            .build()
        WorkManagerTestInitHelper.initializeTestWorkManager(context, config)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun migratesLegacyV1RecordsToV2AtomicallyAndDeletesV1KeyAfterVerification() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val database = Room.inMemoryDatabaseBuilder(context, EscudoDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val backend = InMemoryVaultKeyBackend().apply {
                seedKey(VaultCryptoManager.LEGACY_KEY_ALIAS_V1)
            }
            val cryptoManager = VaultCryptoManager(backend)
            val repository = EncryptedVaultRepository(
                context = context,
                vaultDao = database.vaultDao(),
                cryptoManager = cryptoManager
            )

            // Encrypt two records under legacy v1 key
            val v1Key = backend.getExistingKey(VaultCryptoManager.LEGACY_KEY_ALIAS_V1)!!
            val raw1 = VaultPayloadSerializer.serializeTextPayload(
                title = "Llave SSH Legacy",
                secondaryLabel = "ops@ve",
                secretContent = "legacy-secret-1"
            )
            val raw2 = VaultPayloadSerializer.serializeTextPayload(
                title = "Nota Legacy",
                secondaryLabel = "campo",
                secretContent = "legacy-secret-2"
            )
            val cipher1 = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, v1Key) }
            val blob1 = cipher1.doFinal(raw1)
            val iv1 = cipher1.iv

            val cipher2 = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, v1Key) }
            val blob2 = cipher2.doFinal(raw2)
            val iv2 = cipher2.iv

            database.vaultDao().upsert(
                VaultItemEntity(
                    category = VaultCategory.CREDENCIAL.name,
                    encryptedPayload = blob1,
                    iv = iv1
                )
            )
            database.vaultDao().upsert(
                VaultItemEntity(
                    category = VaultCategory.NOTA_TACTICA.name,
                    encryptedPayload = blob2,
                    iv = iv2
                )
            )

            assertTrue(cryptoManager.hasLegacyV1Key())

            val result = repository.loadAndDecryptAll()
            assertTrue(result.isSuccess)
            val decrypted = result.getOrThrow()
            assertEquals(2, decrypted.size)
            assertEquals("legacy-secret-1", decrypted.first { it.title == "Llave SSH Legacy" }.secretContent)
            assertEquals("legacy-secret-2", decrypted.first { it.title == "Nota Legacy" }.secretContent)

            // Legacy v1 key must be deleted only after v2 verification succeeded
            assertFalse(cryptoManager.hasLegacyV1Key())
            assertTrue(backend.hasKey(VaultCryptoManager.KEY_ALIAS_V2))

            // Stored Room rows must decrypt cleanly using v2
            val persisted = database.vaultDao().getAllEncrypted()
            assertEquals(2, persisted.size)
            persisted.forEach { entity ->
                val decryptedWithV2 = cryptoManager.decrypt(entity.iv, entity.encryptedPayload)
                assertTrue(decryptedWithV2.isNotEmpty())
            }
        } finally {
            database.close()
        }
    }

    @Test
    fun keepsLegacyV1KeyAndOriginalRowsWhenV2AuthExpiresDuringMigration() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val database = Room.inMemoryDatabaseBuilder(context, EscudoDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val backend = InMemoryVaultKeyBackend().apply {
                seedKey(VaultCryptoManager.LEGACY_KEY_ALIAS_V1)
                throwUserNotAuthOnV2Lookup = true
            }
            val cryptoManager = VaultCryptoManager(backend)
            val repository = EncryptedVaultRepository(
                context = context,
                vaultDao = database.vaultDao(),
                cryptoManager = cryptoManager
            )

            val v1Key = backend.getExistingKey(VaultCryptoManager.LEGACY_KEY_ALIAS_V1)!!
            val raw = VaultPayloadSerializer.serializeTextPayload(
                title = "Secreto",
                secondaryLabel = "user",
                secretContent = "valor-intacto"
            )
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, v1Key) }
            val encrypted = cipher.doFinal(raw)
            database.vaultDao().upsert(
                VaultItemEntity(
                    category = VaultCategory.CREDENCIAL.name,
                    encryptedPayload = encrypted,
                    iv = cipher.iv
                )
            )

            val failedResult = repository.loadAndDecryptAll()
            assertTrue(failedResult.isFailure)
            assertTrue(failedResult.exceptionOrNull() is VaultAuthenticationRequiredException)

            // v1 key and original ciphertext must remain untouched
            assertTrue(cryptoManager.hasLegacyV1Key())
            val stored = database.vaultDao().getAllEncrypted().single()
            assertTrue(stored.encryptedPayload.contentEquals(encrypted))
        } finally {
            database.close()
        }
    }

    @Test
    fun preservesDraftAndAutoRetriesSaveWhen15sAuthWindowExpires() = runTest(testDispatcher) {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val clipboard = SecureClipboardHelper(context)
        val fakeRepo = FakeVaultRepository(throwAuthExpiredOnceOnSave = true)
        val viewModel = BovedaViewModel(fakeRepo, clipboard)
        backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            viewModel.uiState.collect {}
        }

        viewModel.onBiometricUnlockSuccess()
        advanceUntilIdle()
        assertTrue(viewModel.uiState.value.isUnlocked)

        viewModel.openNewItemEditor()
        val draft = VaultEditorDraft(
            existingId = 0L,
            category = VaultCategory.NOTA_TACTICA,
            title = "Borrador Crítico",
            secondaryLabel = "campo",
            secretContent = "No perder este texto tras expirar 15s"
        )
        viewModel.updateEditorDraft(draft)
        advanceUntilIdle()

        viewModel.saveSecretItem(draft)
        advanceUntilIdle()

        // Editor is hidden while locked, draft is suspended in memory, and re-auth is requested
        assertFalse(viewModel.uiState.value.isUnlocked)
        assertFalse(viewModel.uiState.value.isEditorOpen)
        assertNull(viewModel.uiState.value.editorDraft)
        assertTrue(viewModel.uiState.value.hasSuspendedDraft)
        assertTrue(viewModel.uiState.value.reauthTriggerId > 0L)

        // User completes BiometricPrompt -> automatic retry saves the draft and closes editor
        viewModel.onBiometricUnlockSuccess()
        advanceUntilIdle()

        assertTrue(viewModel.uiState.value.isUnlocked)
        assertFalse(viewModel.uiState.value.isEditorOpen)
        assertFalse(viewModel.uiState.value.hasSuspendedDraft)
        assertNull(viewModel.uiState.value.editorDraft)
        assertTrue(viewModel.uiState.value.items.any { it.title == "Borrador Crítico" })
    }

    @Test
    fun suspendsEditorOnLockAndRestoresDraftOnUnlock() = runTest(testDispatcher) {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val clipboard = SecureClipboardHelper(context)
        val fakeRepo = FakeVaultRepository()
        val viewModel = BovedaViewModel(fakeRepo, clipboard)
        backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            viewModel.uiState.collect {}
        }

        viewModel.onBiometricUnlockSuccess()
        advanceUntilIdle()
        viewModel.openNewItemEditor()

        val draft = VaultEditorDraft(
            existingId = 0L,
            category = VaultCategory.CREDENCIAL,
            title = "Llave VPN",
            secondaryLabel = "operador",
            secretContent = "clave-en-edicion"
        )
        viewModel.updateEditorDraft(draft)
        advanceUntilIdle()
        assertTrue(viewModel.uiState.value.isEditorOpen)
        assertEquals(draft, viewModel.uiState.value.editorDraft)

        // App moves to background (ON_PAUSE) -> vault locks and editor/draft hide immediately
        viewModel.lockVault()
        advanceUntilIdle()
        assertFalse(viewModel.uiState.value.isUnlocked)
        assertFalse(viewModel.uiState.value.isEditorOpen)
        assertNull(viewModel.uiState.value.editorDraft)
        assertTrue(viewModel.uiState.value.hasSuspendedDraft)

        // User unlocks again -> editor dialog reopens with exact preserved draft
        viewModel.onBiometricUnlockSuccess()
        advanceUntilIdle()
        assertTrue(viewModel.uiState.value.isUnlocked)
        assertTrue(viewModel.uiState.value.isEditorOpen)
        assertFalse(viewModel.uiState.value.hasSuspendedDraft)
        assertEquals(draft, viewModel.uiState.value.editorDraft)
    }

    @Test
    fun preservesDocumentUriAndAutoRetriesImportWhenAuthExpires() = runTest(testDispatcher) {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val clipboard = SecureClipboardHelper(context)
        val fakeRepo = FakeVaultRepository(throwAuthExpiredOnceOnImport = true)
        val viewModel = BovedaViewModel(fakeRepo, clipboard)
        backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            viewModel.uiState.collect {}
        }

        viewModel.onBiometricUnlockSuccess()
        advanceUntilIdle()

        val uri = Uri.parse("content://ve.soberania.escudo.test/clave.pem")
        viewModel.onDocumentUriPicked(uri)
        advanceUntilIdle()

        assertFalse(viewModel.uiState.value.isUnlocked)
        assertTrue(viewModel.uiState.value.hasPendingDocumentImport)
        assertTrue(viewModel.uiState.value.reauthTriggerId > 0L)

        viewModel.onBiometricUnlockSuccess()
        advanceUntilIdle()

        assertTrue(viewModel.uiState.value.isUnlocked)
        assertFalse(viewModel.uiState.value.hasPendingDocumentImport)
        assertEquals(uri, fakeRepo.lastImportedUri)
    }

    @Test
    fun deleteRequiresConfirmationBeforeRemovingFromRepository() = runTest(testDispatcher) {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val clipboard = SecureClipboardHelper(context)
        val fakeRepo = FakeVaultRepository()
        val viewModel = BovedaViewModel(fakeRepo, clipboard)
        backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            viewModel.uiState.collect {}
        }

        viewModel.onBiometricUnlockSuccess()
        advanceUntilIdle()
        val item = viewModel.uiState.value.items.first()

        viewModel.requestDeleteItem(item)
        advanceUntilIdle()
        assertEquals(item, viewModel.uiState.value.itemPendingDeletion)
        assertEquals(1, fakeRepo.items.size)

        viewModel.confirmDeleteItem()
        advanceUntilIdle()
        assertNull(viewModel.uiState.value.itemPendingDeletion)
        assertEquals(0, fakeRepo.items.size)
    }

    @Test
    fun copiesSecretAsSensitiveAndWorkManagerClearsClipboardUnconditionally() = runTest(testDispatcher) {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val clipboardManager = context.getSystemService(ClipboardManager::class.java)
        val clipboardHelper = SecureClipboardHelper(context)
        val fakeRepo = FakeVaultRepository()
        val viewModel = BovedaViewModel(fakeRepo, clipboardHelper)

        viewModel.onBiometricUnlockSuccess()
        advanceUntilIdle()

        viewModel.copySecretToClipboard("ClaveUltraSecreta-2026")
        val clip = clipboardManager.primaryClip
        assertNotNull(clip)
        assertEquals("ClaveUltraSecreta-2026", clip?.getItemAt(0)?.text?.toString())
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            assertTrue(
                clip?.description?.extras?.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false) == true
            )
        }

        val workManager = WorkManager.getInstance(context)
        val workInfos = workManager
            .getWorkInfosForUniqueWork(SecureClipboardHelper.UNIQUE_CLEAR_WORK_NAME)
            .get()
        assertEquals(1, workInfos.size)
        val workId = workInfos.first().id
        assertEquals(WorkInfo.State.ENQUEUED, workInfos.first().state)

        // Trigger the 30s delayed WorkManager job in test environment
        val testDriver = WorkManagerTestInitHelper.getTestDriver(context)!!
        testDriver.setInitialDelayMet(workId)

        val finishedInfo = workManager.getWorkInfoById(workId).get()
        assertEquals(WorkInfo.State.SUCCEEDED, finishedInfo?.state)

        val afterClear = clipboardManager.primaryClip
        val remainingText = if (afterClear != null && afterClear.itemCount > 0) {
            afterClear.getItemAt(0).text?.toString().orEmpty()
        } else {
            ""
        }
        assertEquals("", remainingText)
    }

    @Test
    fun invalidatedKeyExposesResetFlowAndPurgesCorruptedEntries() = runTest(testDispatcher) {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val clipboard = SecureClipboardHelper(context)
        val fakeRepo = FakeVaultRepository(throwInvalidatedOnLoad = true)
        val viewModel = BovedaViewModel(fakeRepo, clipboard)
        backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            viewModel.uiState.collect {}
        }

        viewModel.onBiometricUnlockSuccess()
        advanceUntilIdle()

        assertTrue(viewModel.uiState.value.isKeyInvalidated)
        assertFalse(viewModel.uiState.value.isUnlocked)

        viewModel.requestResetInvalidatedVault()
        advanceUntilIdle()
        assertTrue(viewModel.uiState.value.isResetVaultConfirmationOpen)

        viewModel.confirmResetInvalidatedVault()
        advanceUntilIdle()

        assertFalse(viewModel.uiState.value.isKeyInvalidated)
        assertFalse(viewModel.uiState.value.isResetVaultConfirmationOpen)
        assertTrue(fakeRepo.resetCalled)
        assertEquals(0, fakeRepo.items.size)
    }

    @Test
    @Config(sdk = [29])
    fun buildsBiometricPromptWithoutCrashingOnApi29() {
        val expected = BiometricManager.Authenticators.BIOMETRIC_WEAK or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
        assertEquals(expected, resolveVaultAllowedAuthenticators(Build.VERSION_CODES.Q))
        val promptInfo = buildVaultPromptInfo(
            title = "Desbloquear Bóveda",
            subtitle = "Autenticación requerida",
            sdkInt = Build.VERSION_CODES.Q
        )
        assertEquals(expected, promptInfo.allowedAuthenticators)
        assertEquals("", promptInfo.negativeButtonText.toString())
    }

    @Test
    @Config(sdk = [35])
    fun buildsStrongBiometricPromptOnApi30Plus() {
        val expected = BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
        assertEquals(expected, resolveVaultAllowedAuthenticators(Build.VERSION_CODES.R))
        val promptInfo = buildVaultPromptInfo(
            title = "Desbloquear Bóveda",
            subtitle = "Autenticación requerida",
            sdkInt = Build.VERSION_CODES.R
        )
        assertEquals(expected, promptInfo.allowedAuthenticators)
    }

    private class InMemoryVaultKeyBackend : VaultKeyBackend {
        private val keys = mutableMapOf<String, SecretKey>()
        var throwUserNotAuthOnV2Lookup: Boolean = false
        var throwInvalidatedOnV2Lookup: Boolean = false

        fun seedKey(alias: String) {
            val generator = KeyGenerator.getInstance("AES").apply { init(256) }
            keys[alias] = generator.generateKey()
        }

        override fun hasKey(alias: String): Boolean = keys.containsKey(alias)

        override fun getExistingKey(alias: String): SecretKey? {
            if (alias == VaultCryptoManager.KEY_ALIAS_V2) {
                if (throwUserNotAuthOnV2Lookup) {
                    throw UserNotAuthenticatedException()
                }
                if (throwInvalidatedOnV2Lookup) {
                    throw KeyPermanentlyInvalidatedException()
                }
            }
            return keys[alias]
        }

        override fun generateV2Key(alias: String, authValiditySeconds: Int): SecretKey {
            if (throwUserNotAuthOnV2Lookup) {
                throw UserNotAuthenticatedException()
            }
            val generator = KeyGenerator.getInstance("AES").apply { init(256) }
            return generator.generateKey().also { keys[alias] = it }
        }

        override fun deleteKey(alias: String) {
            keys.remove(alias)
        }
    }

    private class FakeVaultRepository(
        private var throwAuthExpiredOnceOnSave: Boolean = false,
        private var throwAuthExpiredOnceOnImport: Boolean = false,
        private var throwInvalidatedOnLoad: Boolean = false
    ) : VaultRepository {
        val items = mutableListOf(
            DecryptedVaultItem(
                id = 1L,
                category = VaultCategory.CREDENCIAL,
                title = "Servidor SSH",
                secondaryLabel = "root",
                secretContent = "pass-123",
                sha256Hex = "abc",
                updatedAtEpochMs = 1700000000000L
            )
        )
        private val countFlow = MutableStateFlow(items.size)
        var lastImportedUri: Uri? = null
        var resetCalled: Boolean = false

        override val encryptedItemCount: Flow<Int> = countFlow

        override suspend fun loadAndDecryptAll(): Result<List<DecryptedVaultItem>> {
            if (throwInvalidatedOnLoad) {
                return Result.failure(VaultKeyInvalidatedException())
            }
            return Result.success(items.toList())
        }

        override suspend fun saveTextSecret(
            existingId: Long,
            category: VaultCategory,
            title: String,
            secondaryLabel: String,
            secretContent: String
        ): Result<Unit> {
            if (throwAuthExpiredOnceOnSave) {
                throwAuthExpiredOnceOnSave = false
                return Result.failure(VaultAuthenticationRequiredException())
            }
            val newId = if (existingId > 0L) existingId else (items.maxOfOrNull { it.id } ?: 0L) + 1L
            items.removeAll { it.id == newId }
            items.add(
                DecryptedVaultItem(
                    id = newId,
                    category = category,
                    title = title,
                    secondaryLabel = secondaryLabel,
                    secretContent = secretContent,
                    sha256Hex = "def",
                    updatedAtEpochMs = 1700000000001L
                )
            )
            countFlow.value = items.size
            return Result.success(Unit)
        }

        override suspend fun importEncryptedDocument(uri: Uri): Result<String> {
            if (throwAuthExpiredOnceOnImport) {
                throwAuthExpiredOnceOnImport = false
                return Result.failure(VaultAuthenticationRequiredException())
            }
            lastImportedUri = uri
            return Result.success("clave.pem")
        }

        override suspend fun decryptDocument(id: Long) =
            Result.failure<ve.soberania.escudo.security.vault.VaultDocumentContent>(
                UnsupportedOperationException()
            )

        override suspend fun prepareDocumentForOpen(id: Long) =
            Result.failure<Pair<java.io.File, String>>(UnsupportedOperationException())

        override suspend fun exportDocumentToUri(id: Long, uri: Uri) =
            Result.failure<String>(UnsupportedOperationException())

        override suspend fun exportEncryptedBackup(uri: Uri, password: CharArray) =
            Result.failure<Int>(UnsupportedOperationException())

        override suspend fun importEncryptedBackup(uri: Uri, password: CharArray) =
            Result.failure<Int>(UnsupportedOperationException())

        override fun cleanupTemporaryDocuments() = Unit

        override suspend fun deleteItem(id: Long): Result<Unit> {
            items.removeAll { it.id == id }
            countFlow.value = items.size
            return Result.success(Unit)
        }

        override suspend fun resetVaultAndRegenerateKey(): Result<Unit> {
            resetCalled = true
            throwInvalidatedOnLoad = false
            items.clear()
            countFlow.value = 0
            return Result.success(Unit)
        }
    }
}
