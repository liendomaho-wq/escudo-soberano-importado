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

data class BovedaUiState(
    val isUnlocked: Boolean = false,
    val encryptedItemCount: Int = 0,
    val items: List<DecryptedVaultItem> = emptyList(),
    val selectedFilter: VaultCategory? = null,
    val revealedItemIds: Set<Long> = emptySet(),
    val isEditorOpen: Boolean = false,
    val editingItem: DecryptedVaultItem? = null,
    val hasPendingDocumentImport: Boolean = false,
    val isBusy: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null
)

private data class BovedaSessionState(
    val isUnlocked: Boolean = false,
    val items: List<DecryptedVaultItem> = emptyList(),
    val selectedFilter: VaultCategory? = null,
    val revealedItemIds: Set<Long> = emptySet(),
    val isEditorOpen: Boolean = false,
    val editingItem: DecryptedVaultItem? = null,
    val pendingImportUri: Uri? = null,
    val isBusy: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null
)

class BovedaViewModel(
    private val vaultRepository: VaultRepository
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

        BovedaUiState(
            isUnlocked = session.isUnlocked,
            encryptedItemCount = count,
            items = visibleItems,
            selectedFilter = session.selectedFilter,
            revealedItemIds = if (session.isUnlocked) session.revealedItemIds else emptySet(),
            isEditorOpen = session.isUnlocked && session.isEditorOpen,
            editingItem = if (session.isUnlocked) session.editingItem else null,
            hasPendingDocumentImport = session.pendingImportUri != null,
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
            current.copy(
                isUnlocked = false,
                items = emptyList(),
                revealedItemIds = emptySet(),
                isEditorOpen = false,
                editingItem = null,
                isBusy = false
            )
        }
    }

    fun onBiometricUnlockSuccess() {
        val pendingUri = sessionState.value.pendingImportUri
        sessionState.update {
            it.copy(
                isUnlocked = true,
                isBusy = true,
                pendingImportUri = null,
                errorMessage = null,
                statusMessage = null
            )
        }

        viewModelScope.launch {
            var importBanner: String? = null
            var importError: String? = null
            if (pendingUri != null) {
                vaultRepository.importEncryptedDocument(pendingUri).fold(
                    onSuccess = { name -> importBanner = "Documento cifrado en bóveda: $name" },
                    onFailure = { err -> importError = err.message ?: "No se pudo cifrar el documento." }
                )
            }
            refreshDecryptedItems(
                overrideStatus = importBanner,
                overrideError = importError
            )
        }
    }

    fun onBiometricAuthError(message: String) {
        sessionState.update {
            it.copy(
                isUnlocked = false,
                items = emptyList(),
                revealedItemIds = emptySet(),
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

    fun openNewItemEditor() {
        if (!sessionState.value.isUnlocked) return
        sessionState.update {
            it.copy(
                isEditorOpen = true,
                editingItem = null,
                errorMessage = null
            )
        }
    }

    fun openEditItemEditor(item: DecryptedVaultItem) {
        if (!sessionState.value.isUnlocked || item.category == VaultCategory.DOCUMENTO) return
        sessionState.update {
            it.copy(
                isEditorOpen = true,
                editingItem = item,
                errorMessage = null
            )
        }
    }

    fun dismissEditor() {
        sessionState.update {
            it.copy(isEditorOpen = false, editingItem = null)
        }
    }

    fun saveSecretItem(
        category: VaultCategory,
        title: String,
        secondaryLabel: String,
        secretContent: String
    ) {
        if (!sessionState.value.isUnlocked) return
        val existingId = sessionState.value.editingItem?.id ?: 0L

        viewModelScope.launch {
            sessionState.update { it.copy(isBusy = true, errorMessage = null, statusMessage = null) }
            val result = vaultRepository.saveTextSecret(
                existingId = existingId,
                category = category,
                title = title,
                secondaryLabel = secondaryLabel,
                secretContent = secretContent
            )
            result.fold(
                onSuccess = {
                    sessionState.update { it.copy(isEditorOpen = false, editingItem = null) }
                    refreshDecryptedItems(overrideStatus = "Registro cifrado y guardado localmente.")
                },
                onFailure = { err ->
                    sessionState.update {
                        it.copy(
                            isBusy = false,
                            errorMessage = err.message ?: "No se pudo guardar el registro."
                        )
                    }
                }
            )
        }
    }

    fun onDocumentUriPicked(uri: Uri) {
        if (sessionState.value.isUnlocked) {
            viewModelScope.launch {
                sessionState.update { it.copy(isBusy = true, errorMessage = null, statusMessage = null) }
                vaultRepository.importEncryptedDocument(uri).fold(
                    onSuccess = { name ->
                        refreshDecryptedItems(overrideStatus = "Documento cifrado en bóveda: $name")
                    },
                    onFailure = { err ->
                        sessionState.update {
                            it.copy(
                                isBusy = false,
                                errorMessage = err.message ?: "No se pudo importar el documento."
                            )
                        }
                    }
                )
            }
        } else {
            // OpenDocument triggers ON_PAUSE which locks the vault immediately; hold only the
            // SAF URI reference until the user completes biometric re-authentication.
            sessionState.update {
                it.copy(
                    pendingImportUri = uri,
                    statusMessage = "Documento listo. Desbloquea la bóveda para cifrarlo."
                )
            }
        }
    }

    fun deleteItem(itemId: Long) {
        if (!sessionState.value.isUnlocked) return
        viewModelScope.launch {
            sessionState.update { it.copy(isBusy = true, errorMessage = null) }
            vaultRepository.deleteItem(itemId).fold(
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
                            isBusy = false,
                            statusMessage = overrideStatus ?: current.statusMessage,
                            errorMessage = overrideError ?: current.errorMessage
                        )
                    }
                }
            },
            onFailure = { err ->
                sessionState.update {
                    it.copy(
                        isBusy = false,
                        errorMessage = err.message ?: "Error al descifrar los registros."
                    )
                }
            }
        )
    }

    class Factory(
        private val vaultRepository: VaultRepository
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            if (modelClass.isAssignableFrom(BovedaViewModel::class.java)) {
                return BovedaViewModel(vaultRepository) as T
            }
            throw IllegalArgumentException("Unknown ViewModel class: ${modelClass.name}")
        }
    }
}
