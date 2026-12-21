package ve.soberania.escudo.domain.qr

import ve.soberania.escudo.domain.blocklist.BlocklistIndex
import ve.soberania.escudo.domain.heuristic.HeuristicEngine
import ve.soberania.escudo.domain.heuristic.RiskLevel
import ve.soberania.escudo.service.dns.DnsPacketParser
import java.net.URI

enum class QrVerdict { SAFE, SUSPICIOUS, DANGER }

data class QrSafetyResult(
    val rawPayload: String,
    val destinationUrl: String?,
    val verdict: QrVerdict,
    val score: Int,
    val reasons: List<String>
)

class QrSafetyEvaluator(
    private val engine: HeuristicEngine = HeuristicEngine(),
    private val blocklistIndex: BlocklistIndex? = null
) {

    fun evaluate(payload: String): QrSafetyResult {
        val raw = payload.trim()
        val url = extractUrl(raw)
        val analysis = engine.analyze(raw)
        val reasons = analysis.findings.map { it.ruleTitle }.toMutableList()
        var blocked = false
        val host = url?.let { hostOf(it) }
        if (host != null && blocklistIndex != null) {
            val candidates = DnsPacketParser.extractDomainCandidates(host)
            if (blocklistIndex.isAnyBlocked(candidates)) {
                blocked = true
                reasons += "Dominio en la lista negra local"
            }
        }
        val verdict = when {
            blocked || analysis.riskLevel == RiskLevel.CRITICO -> QrVerdict.DANGER
            analysis.riskLevel == RiskLevel.MEDIO -> QrVerdict.SUSPICIOUS
            else -> QrVerdict.SAFE
        }
        return QrSafetyResult(
            rawPayload = raw,
            destinationUrl = url,
            verdict = verdict,
            score = if (blocked) maxOf(analysis.score, 70) else analysis.score,
            reasons = reasons.distinct()
        )
    }

    private fun extractUrl(payload: String): String? {
        val match = Regex("""(?i)\bhttps?://[^\s<>"']+""").find(payload)?.value
        if (match != null) return match.trimEnd('.', ',', ';')
        return if (payload.contains('.') && !payload.contains(' ')) {
            if (payload.startsWith("http")) payload else "https://$payload"
        } else {
            null
        }
    }

    private fun hostOf(url: String): String? {
        return runCatching { URI(url).host?.lowercase() }.getOrNull()
    }
}
