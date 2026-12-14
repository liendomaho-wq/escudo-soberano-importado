package ve.soberania.escudo.ui

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import ve.soberania.escudo.domain.model.DecryptedVaultItem
import ve.soberania.escudo.domain.model.VaultCategory
import ve.soberania.escudo.domain.repository.VaultRepository
import ve.soberania.escudo.security.vault.SecureClipboardHelper
import ve.soberania.escudo.security.vault.VaultAuthenticationRequiredException
import ve.soberania.escudo.security.vault.VaultCryptoException
import ve.soberania.escudo.security.vault.VaultKeyInvalidatedException

data class VaultEditorDraft(
    val existingId: Long = 0L,
    val category: VaultCategory = VaultCategory.CREDENCIAL,
    val title: String = "",
    val secondaryLabel: String = "",
    val secretContent: String = ""
)

sealed interface PendingVaultAction {
    data class SaveSecret(val draft: VaultEditorDraft) : PendingVaultAction
    data class ImportDocument(val uri: Uri) : PendingVaultAction
}

data class BovedaUiState(
    val isUnlocked: Boolean = false,
    val unlockedAtEpochMs: Long? = null,
    val clipboardCopiedAtEpochMs: Long? = null,
    val encryptedItemCount: Int = 0,
    val items: List<DecryptedVaultItem> = emptyList(),
    val selectedFilter: VaultCategory? = null,
    val revealedItemIds: Set<Long> = emptySet(),
    val isEditorOpen: Boolean = false,
    val editorDraft: VaultEditorDraft? = null,
    val hasSuspendedDraft: Boolean = false,
    val itemPendingDeletion: DecryptedVaultItem? = null,
    val hasPendingDocumentImport: Boolean = false,
    val isKeyInvalidated: Boolean = false,
    val isResetVaultConfirmationOpen: Boolean = false,
    val reauthTriggerId: Long = 0L,
    val isBusy: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null
)

private data class BovedaSessionState(
    val isUnlocked: Boolean = false,
    val unlockedAtEpochMs: Long? = null,
    val clipboardCopiedAtEpochMs: Long? = null,
    val items: List<DecryptedVaultItem> = emptyList(),
    val selectedFilter: VaultCategory? = null,
    val revealedItemIds: Set<Long> = emptySet(),
    val isEditorOpen: Boolean = false,
    val isDraftEditorSuspended: Boolean = false,
    val editorDraft: VaultEditorDraft? = null,
    val itemPendingDeletion: DecryptedVaultItem? = null,
    val pendingAction: PendingVaultAction? = null,
    val isKeyInvalidated: Boolean = false,
    val isResetVaultConfirmationOpen: Boolean = false,
    val reauthTriggerId: Long = 0L,
    val isBusy: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null
)

class BovedaViewModel(
    private val vaultRepository: VaultRepository,
    private val secureClipboardHelper: SecureClipboardHelper
) : ViewModel() {

    private val sessionState = MutableStateFlow(BovedaSessionState())

    val uiState: StateFlow<BovedaUiState> = combine(
        sessionState,
        vaultRepository.encryptedItemCount
    ) { session, count ->
        val visibleItems = if (session.isUnlocked) {
            val filter = session.selectedFilter
            if (filter == null) session.items else session.items.filter { it.category == filter }
        } else {
            emptyList()
        }
        val showEditor = session.isUnlocked && session.isEditorOpen && !session.isKeyInvalidated

        BovedaUiState(
            isUnlocked = session.isUnlocked,
            unlockedAtEpochMs = if (session.isUnlocked) session.unlockedAtEpochMs else null,
            clipboardCopiedAtEpochMs = session.clipboardCopiedAtEpochMs,
            encryptedItemCount = count,
            items = visibleItems,
            selectedFilter = session.selectedFilter,
            revealedItemIds = if (session.isUnlocked) session.revealedItemIds else emptySet(),
            isEditorOpen = showEditor,
            editorDraft = if (showEditor) session.editorDraft else null,
            hasSuspendedDraft = !session.isUnlocked &&
                session.isDraftEditorSuspended &&
                session.editorDraft != null,
            itemPendingDeletion = if (session.isUnlocked) session.itemPendingDeletion else null,
            hasPendingDocumentImport = session.pendingAction is PendingVaultAction.ImportDocument,
            isKeyInvalidated = session.isKeyInvalidated,
            isResetVaultConfirmationOpen = session.isResetVaultConfirmationOpen,
            reauthTriggerId = session.reauthTriggerId,
            isBusy = session.isBusy,
            statusMessage = session.statusMessage,
            errorMessage = session.errorMessage
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = BovedaUiState()
    )

    fun lockVault() {
        sessionState.update { current ->
            val shouldSuspendDraft = (current.isEditorOpen || current.isDraftEditorSuspended) &&
                current.editorDraft != null
            current.copy(
                isUnlocked = false,
                unlockedAtEpochMs = null,
                items = emptyList(),
                revealedItemIds = emptySet(),
                isEditorOpen = false,
                isDraftEditorSuspended = shouldSuspendDraft,
                editorDraft = if (shouldSuspendDraft) current.editorDraft else null,
                itemPendingDeletion = null,
                isBusy = false
            )
        }
    }

    fun onBiometricUnlockSuccess() {
        val snapshot = sessionState.value
        val pending = snapshot.pendingAction
        val shouldRestoreSuspendedDraft = pending == null &&
            snapshot.isDraftEditorSuspended &&
            snapshot.editorDraft != null
        val unlockedNow = System.currentTimeMillis()

        sessionState.update { current ->
            current.copy(
                isUnlocked = true,
                unlockedAtEpochMs = unlockedNow,
                isEditorOpen = shouldRestoreSuspendedDraft,
                isDraftEditorSuspended = if (shouldRestoreSuspendedDraft) false else current.isDraftEditorSuspended,
                isBusy = true,
                errorMessage = null,
                statusMessage = null
            )
        }

        viewModelScope.launch {
            var actionBanner: String? = null
            var actionError: String? = null

            when (pending) {
                is PendingVaultAction.SaveSecret -> {
                    val result = vaultRepository.saveTextSecret(
                        existingId = pending.draft.existingId,
                        category = pending.draft.category,
                        title = pending.draft.title,
                        secondaryLabel = pending.draft.secondaryLabel,
                        secretContent = pending.draft.secretContent
                    )
                    result.fold(
                        onSuccess = {
                            sessionState.update {
                                it.copy(
                                    isEditorOpen = false,
                                    isDraftEditorSuspended = false,
                                    editorDraft = null,
                                    pendingAction = null
                                )
                            }
                            actionBanner = "Registro cifrado y guardado localmente."
                        },
                        onFailure = { err ->
                            if (err is VaultCryptoException) {
                                handleCryptoException(
                                    exception = err,
                                    pendingAction = pending,
                                    suspendDraft = true
                                )
                                return@launch
                            }
                            sessionState.update {
                                it.copy(
                                    isEditorOpen = true,
                                    isDraftEditorSuspended = false,
                                    editorDraft = pending.draft,
                                    pendingAction = null
                                )
                            }
                            actionError = err.message ?: "No se pudo guardar el registro."
                        }
                    )
                }

                is PendingVaultAction.ImportDocument -> {
                    vaultRepository.importEncryptedDocument(pending.uri).fold(
                        onSuccess = { name ->
                            sessionState.update { it.copy(pendingAction = null) }
                            actionBanner = "Documento cifrado en bóveda: $name"
                        },
                        onFailure = { err ->
                            if (err is VaultCryptoException) {
                                handleCryptoException(
                                    exception = err,
                                    pendingAction = pending,
                                    suspendDraft = sessionState.value.isDraftEditorSuspended ||
                                        sessionState.value.isEditorOpen
                                )
                                return@launch
                            }
                            sessionState.update { it.copy(pendingAction = null) }
                            actionError = err.message ?: "No se pudo cifrar el documento."
                        }
                    )
                }

                null -> Unit
            }

            refreshDecryptedItems(
                overrideStatus = actionBanner,
                overrideError = actionError
            )
        }
    }

    fun onBiometricAuthError(message: String) {
        sessionState.update { current ->
            val shouldSuspendDraft = (current.isEditorOpen || current.isDraftEditorSuspended) &&
                current.editorDraft != null
            current.copy(
                isUnlocked = false,
                unlockedAtEpochMs = null,
                items = emptyList(),
                revealedItemIds = emptySet(),
                isEditorOpen = false,
                isDraftEditorSuspended = shouldSuspendDraft,
                editorDraft = if (shouldSuspendDraft) current.editorDraft else null,
                itemPendingDeletion = null,
                isBusy = false,
                errorMessage = message
            )
        }
    }

    fun selectCategoryFilter(category: VaultCategory?) {
        sessionState.update { it.copy(selectedFilter = category) }
    }

    fun toggleRevealSecret(itemId: Long) {
        sessionState.update { current ->
            val updated = if (itemId in current.revealedItemIds) {
                current.revealedItemIds - itemId
            } else {
                current.revealedItemIds + itemId
            }
            current.copy(revealedItemIds = updated)
        }
    }

    fun copySecretToClipboard(secret: String) {
        if (!sessionState.value.isUnlocked) return
        secureClipboardHelper.copySensitiveSecret(secret)
        val copiedNow = System.currentTimeMillis()
        sessionState.update {
            it.copy(
                clipboardCopiedAtEpochMs = copiedNow,
                statusMessage = "Secreto copiado como sensible; se limpiará del portapapeles en 30 s."
            )
        }
    }

    fun openNewItemEditor() {
        if (!sessionState.value.isUnlocked) return
        sessionState.update {
            it.copy(
                isEditorOpen = true,
                isDraftEditorSuspended = false,
                editorDraft = VaultEditorDraft(),
                errorMessage = null
            )
        }
    }

    fun openEditItemEditor(item: DecryptedVaultItem) {
        if (!sessionState.value.isUnlocked || item.category == VaultCategory.DOCUMENTO) return
        sessionState.update {
            it.copy(
                isEditorOpen = true,
                isDraftEditorSuspended = false,
                editorDraft = VaultEditorDraft(
                    existingId = item.id,
                    category = item.category,
                    title = item.title,
                    secondaryLabel = item.secondaryLabel,
                    secretContent = item.secretContent
                ),
                errorMessage = null
            )
        }
    }

    fun updateEditorDraft(draft: VaultEditorDraft) {
        sessionState.update { current ->
            if (!current.isUnlocked || !current.isEditorOpen) {
                current
            } else {
                current.copy(editorDraft = draft)
            }
        }
    }

    fun dismissEditor() {
        sessionState.update { current ->
            val updatedPending = if (current.pendingAction is PendingVaultAction.SaveSecret) {
                null
            } else {
                current.pendingAction
            }
            current.copy(
                isEditorOpen = false,
                isDraftEditorSuspended = false,
                editorDraft = null,
                pendingAction = updatedPending
            )
        }
    }

    fun saveSecretItem(draft: VaultEditorDraft) {
        val pendingSave = PendingVaultAction.SaveSecret(draft)
        if (!sessionState.value.isUnlocked) {
            sessionState.update { current ->
                current.copy(
                    isEditorOpen = false,
                    isDraftEditorSuspended = true,
                    editorDraft = draft,
                    pendingAction = pendingSave,
                    reauthTriggerId = current.reauthTriggerId + 1,
                    errorMessage = null,
                    statusMessage = "Autentica para cifrar y guardar el borrador pendiente."
                )
            }
            return
        }

        viewModelScope.launch {
            sessionState.update {
                it.copy(
                    isBusy = true,
                    editorDraft = draft,
                    errorMessage = null,
                    statusMessage = null
                )
            }
            val result = vaultRepository.saveTextSecret(
                existingId = draft.existingId,
                category = draft.category,
                title = draft.title,
                secondaryLabel = draft.secondaryLabel,
                secretContent = draft.secretContent
            )
            result.fold(
                onSuccess = {
                    sessionState.update {
                        it.copy(
                            isEditorOpen = false,
                            isDraftEditorSuspended = false,
                            editorDraft = null,
                            pendingAction = null
                        )
                    }
                    refreshDecryptedItems(overrideStatus = "Registro cifrado y guardado localmente.")
                },
                onFailure = { err ->
                    if (err is VaultCryptoException) {
                        handleCryptoException(
                            exception = err,
                            pendingAction = pendingSave,
                            suspendDraft = true
                        )
                    } else {
                        sessionState.update {
                            it.copy(
                                isBusy = false,
                                errorMessage = err.message ?: "No se pudo guardar el registro."
                            )
                        }
                    }
                }
            )
        }
    }

    fun onDocumentUriPicked(uri: Uri) {
        val pendingImport = PendingVaultAction.ImportDocument(uri)
        if (sessionState.value.isUnlocked) {
            viewModelScope.launch {
                sessionState.update { it.copy(isBusy = true, errorMessage = null, statusMessage = null) }
                vaultRepository.importEncryptedDocument(uri).fold(
                    onSuccess = { name ->
                        sessionState.update { it.copy(pendingAction = null) }
                        refreshDecryptedItems(overrideStatus = "Documento cifrado en bóveda: $name")
                    },
                    onFailure = { err ->
                        if (err is VaultCryptoException) {
                            handleCryptoException(
                                exception = err,
                                pendingAction = pendingImport,
                                suspendDraft = sessionState.value.isDraftEditorSuspended ||
                                    sessionState.value.isEditorOpen
                            )
                        } else {
                            sessionState.update {
                                it.copy(
                                    isBusy = false,
                                    errorMessage = err.message ?: "No se pudo importar el documento."
                                )
                            }
                        }
                    }
                )
            }
        } else {
            sessionState.update { current ->
                current.copy(
                    pendingAction = pendingImport,
                    reauthTriggerId = current.reauthTriggerId + 1,
                    statusMessage = "Documento seleccionado. Autentica para cifrarlo en la bóveda."
                )
            }
        }
    }

    fun requestDeleteItem(item: DecryptedVaultItem) {
        if (!sessionState.value.isUnlocked) return
        sessionState.update {
            it.copy(itemPendingDeletion = item, errorMessage = null)
        }
    }

    fun dismissDeleteConfirmation() {
        sessionState.update { it.copy(itemPendingDeletion = null) }
    }

    fun confirmDeleteItem() {
        val target = sessionState.value.itemPendingDeletion ?: return
        if (!sessionState.value.isUnlocked) return

        viewModelScope.launch {
            sessionState.update {
                it.copy(isBusy = true, itemPendingDeletion = null, errorMessage = null)
            }
            vaultRepository.deleteItem(target.id).fold(
                onSuccess = {
                    refreshDecryptedItems(overrideStatus = "Registro eliminado de la bóveda.")
                },
                onFailure = { err ->
                    sessionState.update {
                        it.copy(
                            isBusy = false,
                            errorMessage = err.message ?: "No se pudo eliminar el registro."
                        )
                    }
                }
            )
        }
    }

    fun requestResetInvalidatedVault() {
        sessionState.update {
            it.copy(isResetVaultConfirmationOpen = true, errorMessage = null)
        }
    }

    fun dismissResetVaultConfirmation() {
        sessionState.update { it.copy(isResetVaultConfirmationOpen = false) }
    }

    fun confirmResetInvalidatedVault() {
        viewModelScope.launch {
            sessionState.update {
                it.copy(
                    isResetVaultConfirmationOpen = false,
                    isBusy = true,
                    errorMessage = null,
                    statusMessage = null
                )
            }
            vaultRepository.resetVaultAndRegenerateKey().fold(
                onSuccess = {
                    sessionState.update {
                        it.copy(
                            isUnlocked = false,
                            items = emptyList(),
                            revealedItemIds = emptySet(),
                            isEditorOpen = false,
                            isDraftEditorSuspended = false,
                            editorDraft = null,
                            itemPendingDeletion = null,
                            pendingAction = null,
                            isKeyInvalidated = false,
                            isResetVaultConfirmationOpen = false,
                            isBusy = false,
                            statusMessage = "Bóveda reiniciada y clave hardware regenerada. Desbloquea para continuar."
                        )
                    }
                },
                onFailure = { err ->
                    sessionState.update {
                        it.copy(
                            isBusy = false,
                            errorMessage = err.message ?: "No se pudo reiniciar la bóveda."
                        )
                    }
                }
            )
        }
    }

    fun dismissMessages() {
        sessionState.update { it.copy(statusMessage = null, errorMessage = null) }
    }

    private suspend fun refreshDecryptedItems(
        overrideStatus: String? = null,
        overrideError: String? = null
    ) {
        vaultRepository.loadAndDecryptAll().fold(
            onSuccess = { decrypted ->
                sessionState.update { current ->
                    if (!current.isUnlocked) {
                        current.copy(items = emptyList(), isBusy = false)
                    } else {
                        current.copy(
                            items = decrypted,
                            isKeyInvalidated = false,
                            isBusy = false,
                            statusMessage = overrideStatus ?: current.statusMessage,
                            errorMessage = overrideError ?: current.errorMessage
                        )
                    }
                }
            },
            onFailure = { err ->
                if (err is VaultCryptoException) {
                    handleCryptoException(
                        exception = err,
                        pendingAction = sessionState.value.pendingAction,
                        suspendDraft = sessionState.value.isDraftEditorSuspended ||
                            sessionState.value.isEditorOpen
                    )
                } else {
                    sessionState.update {
                        it.copy(
                            isBusy = false,
                            errorMessage = err.message ?: "Error al descifrar los registros."
                        )
                    }
                }
            }
        )
    }

    private fun handleCryptoException(
        exception: VaultCryptoException,
        pendingAction: PendingVaultAction? = null,
        suspendDraft: Boolean = false
    ) {
        when (exception) {
            is VaultAuthenticationRequiredException -> {
                sessionState.update { current ->
                    val hasDraft = (suspendDraft || current.isDraftEditorSuspended || current.isEditorOpen) &&
                        current.editorDraft != null
                    current.copy(
                        isUnlocked = false,
                        items = emptyList(),
                        revealedItemIds = emptySet(),
                        isEditorOpen = false,
                        isDraftEditorSuspended = hasDraft,
                        editorDraft = if (hasDraft) current.editorDraft else null,
                        itemPendingDeletion = null,
                        pendingAction = pendingAction ?: current.pendingAction,
                        reauthTriggerId = current.reauthTriggerId + 1,
                        isBusy = false,
                        statusMessage = "Ventana de 15 s expirada. Reautentica para completar la operación sin perder datos.",
                        errorMessage = null
                    )
                }
            }

            is VaultKeyInvalidatedException -> {
                sessionState.update { current ->
                    current.copy(
                        isUnlocked = false,
                        items = emptyList(),
                        revealedItemIds = emptySet(),
                        isEditorOpen = false,
                        isDraftEditorSuspended = false,
                        editorDraft = null,
                        itemPendingDeletion = null,
                        pendingAction = null,
                        isKeyInvalidated = true,
                        isBusy = false,
                        statusMessage = null,
                        errorMessage = null
                    )
                }
            }

            else -> {
                sessionState.update { current ->
                    current.copy(
                        isUnlocked = false,
                        items = emptyList(),
                        revealedItemIds = emptySet(),
                        isEditorOpen = false,
                        isDraftEditorSuspended = false,
                        editorDraft = null,
                        itemPendingDeletion = null,
                        pendingAction = null,
                        isBusy = false,
                        errorMessage = exception.message ?: "Error criptográfico en almacén de claves."
                    )
                }
            }
        }
    }

    class Factory(
        private val vaultRepository: VaultRepository,
        private val secureClipboardHelper: SecureClipboardHelper
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            if (modelClass.isAssignableFrom(BovedaViewModel::class.java)) {
                return BovedaViewModel(vaultRepository, secureClipboardHelper) as T
            }
            throw IllegalArgumentException("Unknown ViewModel class: ${modelClass.name}")
        }
    }
}
