package ve.soberania.escudo.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import ve.soberania.escudo.domain.model.SystemPosture
import ve.soberania.escudo.domain.repository.PostureRepository

data class MainUiState(
    val posture: SystemPosture = SystemPosture(),
    val sharedPayload: String? = null
)

class MainViewModel(
    private val postureRepository: PostureRepository
) : ViewModel() {

    private val _sharedPayload = MutableStateFlow<String?>(null)

    val uiState: StateFlow<MainUiState> = combine(
        postureRepository.systemPosture,
        _sharedPayload
    ) { posture, payload ->
        MainUiState(
            posture = posture,
            sharedPayload = payload
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = MainUiState()
    )

    init {
        refreshHardwarePosture()
    }

    fun refreshHardwarePosture() {
        viewModelScope.launch {
            postureRepository.refreshHardwareChecks()
        }
    }

    fun onSharedTextReceived(text: String) {
        val sanitized = text.trim()
        if (sanitized.isNotEmpty()) {
            _sharedPayload.value = sanitized
        }
    }

    fun clearSharedPayload() {
        _sharedPayload.value = null
    }

    class Factory(
        private val postureRepository: PostureRepository
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            if (modelClass.isAssignableFrom(MainViewModel::class.java)) {
                return MainViewModel(postureRepository) as T
            }
            throw IllegalArgumentException("Unknown ViewModel class: ${modelClass.name}")
        }
    }
}
