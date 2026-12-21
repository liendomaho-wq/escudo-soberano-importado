package ve.soberania.escudo.domain.notify

import ve.soberania.escudo.domain.heuristic.HeuristicEngine
import ve.soberania.escudo.domain.heuristic.RiskLevel

data class NotificationScamVerdict(
    val shouldAlert: Boolean,
    val score: Int,
    val riskLevel: RiskLevel,
    val ruleIds: List<String>,
    val sourcePackage: String
)

class NotificationScamFilter(
    private val engine: HeuristicEngine = HeuristicEngine()
) {

    fun evaluate(packageName: String, title: String?, text: String?): NotificationScamVerdict {
        if (packageName !in WATCHED_PACKAGES) {
            return NotificationScamVerdict(false, 0, RiskLevel.BAJO, emptyList(), packageName)
        }
        val payload = listOfNotNull(title, text).joinToString("\n").trim()
        if (payload.isEmpty()) {
            return NotificationScamVerdict(false, 0, RiskLevel.BAJO, emptyList(), packageName)
        }
        val result = engine.analyze(payload)
        val ruleIds = result.findings.map { it.ruleTitle }
        val alert = result.riskLevel == RiskLevel.MEDIO || result.riskLevel == RiskLevel.CRITICO
        return NotificationScamVerdict(
            shouldAlert = alert,
            score = result.score,
            riskLevel = result.riskLevel,
            ruleIds = ruleIds,
            sourcePackage = packageName
        )
    }

    companion object {
        val WATCHED_PACKAGES = setOf(
            "com.whatsapp",
            "com.whatsapp.w4b",
            "org.telegram.messenger",
            "org.thoughtcrime.securesms",
            "com.google.android.apps.messaging",
            "com.samsung.android.messaging",
            "com.android.mms",
            "com.android.messaging"
        )
    }
}
