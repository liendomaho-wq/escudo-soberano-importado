package ve.soberania.escudo.ui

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
import ve.soberania.escudo.data.local.OnboardingPreferences

data class OnboardingUiState(
    val isLoading: Boolean = true,
    val showOnboarding: Boolean = false,
    val isReopenedFromHelp: Boolean = false
)

private data class OnboardingManualOverride(
    val forceShow: Boolean = false,
    val forceHidden: Boolean = false
)

class OnboardingViewModel(
    private val onboardingPreferences: OnboardingPreferences
) : ViewModel() {

    private val manualOverride = MutableStateFlow(OnboardingManualOverride())

    val uiState: StateFlow<OnboardingUiState> = combine(
        onboardingPreferences.isOnboardingCompleted,
        manualOverride
    ) { completed, override ->
        val show = when {
            override.forceShow -> true
            override.forceHidden -> false
            else -> !completed
        }
        OnboardingUiState(
            isLoading = false,
            showOnboarding = show,
            isReopenedFromHelp = override.forceShow
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = OnboardingUiState()
    )

    fun completeOnboarding() {
        manualOverride.update { OnboardingManualOverride(forceShow = false, forceHidden = true) }
        viewModelScope.launch {
            onboardingPreferences.setOnboardingCompleted(true)
        }
    }

    fun reopenOnboarding() {
        manualOverride.update { OnboardingManualOverride(forceShow = true, forceHidden = false) }
    }

    fun dismissReopenedOnboarding() {
        manualOverride.update { OnboardingManualOverride(forceShow = false, forceHidden = true) }
    }

    class Factory(
        private val onboardingPreferences: OnboardingPreferences
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            if (modelClass.isAssignableFrom(OnboardingViewModel::class.java)) {
                return OnboardingViewModel(onboardingPreferences) as T
            }
            throw IllegalArgumentException("Unknown ViewModel class: ${modelClass.name}")
        }
    }
}
