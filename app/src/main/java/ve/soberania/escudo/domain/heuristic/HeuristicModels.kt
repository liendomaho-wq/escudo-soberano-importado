package ve.soberania.escudo.domain.heuristic

enum class RiskLevel(val label: String) {
    BAJO("RIESGO BAJO"),
    MEDIO("RIESGO MEDIO"),
    CRITICO("RIESGO CRÍTICO")
}

enum class AttackVector(val displayName: String) {
    HOMOGRAPH_PUNYCODE("Ataque Homográfico / Punycode"),
    URL_SHORTENER_OBFUSCATION("Acortador u Ofuscación de URL"),
    HIGH_SHANNON_ENTROPY("Entropía de Shannon Elevada (DGA)"),
    SPANISH_SOCIAL_ENGINEERING("Ingeniería Social en Español"),
    BRAND_IMPERSONATION("Suplantación de marca local"),
    ABUSED_TLD("Extensión de dominio de alto abuso")
}

data class HeuristicFinding(
    val vector: AttackVector,
    val ruleTitle: String,
    val severity: RiskLevel,
    val points: Int,
    val technicalExplanation: String,
    val matchedEvidence: String
)

data class HeuristicAnalysisResult(
    val originalInput: String,
    val extractedUrls: List<String>,
    val inspectedDomains: List<String>,
    val score: Int,
    val riskLevel: RiskLevel,
    val findings: List<HeuristicFinding>,
    val analyzedAtEpochMs: Long = System.currentTimeMillis()
)
