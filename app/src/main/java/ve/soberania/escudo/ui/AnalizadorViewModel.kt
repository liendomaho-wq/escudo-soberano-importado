package ve.soberania.escudo.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ve.soberania.escudo.data.local.SecurityEventEntity
import ve.soberania.escudo.domain.heuristic.HeuristicAnalysisResult
import ve.soberania.escudo.domain.heuristic.HeuristicEngine
import ve.soberania.escudo.domain.heuristic.RiskLevel
import ve.soberania.escudo.domain.repository.PostureRepository

data class AnalizadorUiState(
    val inputText: String = "",
    val analysisResult: HeuristicAnalysisResult? = null,
    val receivedViaShareIntent: Boolean = false,
    val auditLoggedForCurrentResult: Boolean = false,
    val recentAuditEvents: List<SecurityEventEntity> = emptyList(),
    val statusMessage: String? = null
)

private data class AnalizadorDraftState(
    val inputText: String = "",
    val analysisResult: HeuristicAnalysisResult? = null,
    val receivedViaShareIntent: Boolean = false,
    val auditLoggedForCurrentResult: Boolean = false,
    val statusMessage: String? = null
)

class AnalizadorViewModel(
    private val heuristicEngine: HeuristicEngine,
    private val postureRepository: PostureRepository
) : ViewModel() {

    private val draftState = MutableStateFlow(AnalizadorDraftState())
    private var lastPersistedNormalizedText: String? = null

    val uiState: StateFlow<AnalizadorUiState> = combine(
        draftState,
        postureRepository.observeRecentSecurityEvents(limit = 20)
    ) { draft, events ->
        AnalizadorUiState(
            inputText = draft.inputText,
            analysisResult = draft.analysisResult,
            receivedViaShareIntent = draft.receivedViaShareIntent,
            auditLoggedForCurrentResult = draft.auditLoggedForCurrentResult,
            recentAuditEvents = events.filter { it.module == MODULE_NAME },
            statusMessage = draft.statusMessage
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = AnalizadorUiState()
    )

    fun onInputChanged(newText: String) {
        draftState.update { current ->
            if (current.inputText == newText) {
                current
            } else {
                current.copy(
                    inputText = newText,
                    analysisResult = null,
                    receivedViaShareIntent = false,
                    auditLoggedForCurrentResult = false,
                    statusMessage = null
                )
            }
        }
    }

    fun pasteFromClipboard(clipboardText: String?) {
        val text = clipboardText?.trim().orEmpty()
        if (text.isEmpty()) {
            draftState.update {
                it.copy(statusMessage = "El portapapeles no contiene texto analizable.")
            }
            return
        }
        draftState.value = AnalizadorDraftState(
            inputText = text,
            analysisResult = null,
            receivedViaShareIntent = false,
            auditLoggedForCurrentResult = false,
            statusMessage = null
        )
    }

    fun clearAll() {
        lastPersistedNormalizedText = null
        draftState.value = AnalizadorDraftState()
    }

    fun analyzeCurrentInput() {
        val text = draftState.value.inputText.trim()
        if (text.isEmpty()) {
            draftState.update {
                it.copy(statusMessage = "Ingresa o pega un mensaje o enlace para analizar.")
            }
            return
        }
        runAnalysis(text = text, fromShareIntent = false)
    }

    fun analyzeSharedPayload(sharedText: String) {
        val clean = sharedText.trim()
        if (clean.isEmpty()) return
        runAnalysis(text = clean, fromShareIntent = true)
    }

    fun clearAuditHistory() {
        lastPersistedNormalizedText = null
        viewModelScope.launch {
            postureRepository.clearAuditEvents(MODULE_NAME)
            draftState.update {
                it.copy(
                    auditLoggedForCurrentResult = false,
                    statusMessage = "Historial local de alertas eliminado."
                )
            }
        }
    }

    private fun runAnalysis(text: String, fromShareIntent: Boolean) {
        viewModelScope.launch {
            val result = withContext(Dispatchers.Default) {
                heuristicEngine.analyze(text)
            }

            val isHighOrMediumRisk = result.riskLevel == RiskLevel.MEDIO ||
                result.riskLevel == RiskLevel.CRITICO

            val isDuplicateConsecutive = text == lastPersistedNormalizedText
            var auditSaved = false

            if (isHighOrMediumRisk && !isDuplicateConsecutive) {
                val rulesSummary = result.findings
                    .joinToString(", ") { "${it.vector.name} (${it.ruleTitle})" }
                    .ifEmpty { result.riskLevel.label }
                postureRepository.recordAuditEvent(
                    module = MODULE_NAME,
                    summary = "[${result.score}/100] ${result.riskLevel.label} • $rulesSummary",
                    severity = result.riskLevel.name
                )
                lastPersistedNormalizedText = text
                auditSaved = true
            } else if (!isHighOrMediumRisk) {
                lastPersistedNormalizedText = null
            }

            draftState.value = AnalizadorDraftState(
                inputText = text,
                analysisResult = result,
                receivedViaShareIntent = fromShareIntent,
                auditLoggedForCurrentResult = auditSaved,
                statusMessage = null
            )
        }
    }

    class Factory(
        private val heuristicEngine: HeuristicEngine,
        private val postureRepository: PostureRepository
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            if (modelClass.isAssignableFrom(AnalizadorViewModel::class.java)) {
                return AnalizadorViewModel(heuristicEngine, postureRepository) as T
            }
            throw IllegalArgumentException("Unknown ViewModel class: ${modelClass.name}")
        }
    }

    private companion object {
        const val MODULE_NAME = "ANALIZADOR_HEURISTICO"
    }
}
