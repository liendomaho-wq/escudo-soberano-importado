package ve.soberania.escudo

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import ve.soberania.escudo.domain.heuristic.AttackVector
import ve.soberania.escudo.domain.heuristic.HeuristicEngine
import ve.soberania.escudo.domain.heuristic.RiskLevel

class HeuristicEngineTest {

    private val engine = HeuristicEngine()

    @Test
    fun detectsCyrillicHomographAttack() {
        // Cyrillic small letter 'а' (U+0430) impersonating Latin 'a' in apple.com
        val cyrillicUrl = "https://www.\u0430pple.com/soporte"
        val result = engine.analyze(cyrillicUrl)

        assertTrue(result.findings.any { it.vector == AttackVector.HOMOGRAPH_PUNYCODE })
        assertTrue(result.score >= 50)
        assertTrue(result.riskLevel == RiskLevel.MEDIO || result.riskLevel == RiskLevel.CRITICO)
    }

    @Test
    fun detectsPunycodeIdnDomain() {
        val punycodeUrl = "https://xn--bncomer-9wa.com/acceso"
        val result = engine.analyze(punycodeUrl)

        assertTrue(result.findings.any { it.vector == AttackVector.HOMOGRAPH_PUNYCODE })
        assertTrue(result.score >= 45)
        assertEquals(RiskLevel.MEDIO, result.riskLevel)
    }

    @Test
    fun detectsUrlShortenerAndObfuscation() {
        val shortenerResult = engine.analyze("Revisa tu envío aquí: https://bit.ly/3xPagoHoy")
        assertTrue(shortenerResult.findings.any { it.vector == AttackVector.URL_SHORTENER_OBFUSCATION })
        assertTrue(shortenerResult.score >= 35)

        val obfuscatedResult = engine.analyze("https://mi-banco.com@198.51.100.42/verificar")
        assertTrue(obfuscatedResult.findings.any { it.vector == AttackVector.URL_SHORTENER_OBFUSCATION })
        assertEquals(RiskLevel.CRITICO, obfuscatedResult.riskLevel)
    }

    @Test
    fun detectsHighShannonEntropyDomain() {
        val dgaUrl = "https://xk9q7z2m4p8v1w3b.xyz/auth"
        val result = engine.analyze(dgaUrl)

        assertTrue(result.findings.any { it.vector == AttackVector.HIGH_SHANNON_ENTROPY })
        assertTrue(result.score >= 30)
    }

    @Test
    fun detectsSpanishSmishingCampaignAsCritical() {
        val smishing = "URGENTE: Tu cuenta bancaria ha sido bloqueada. " +
            "Verifica tu código SMS OTP en 24 horas para evitar suspensión inmediata: https://bit.ly/verif-24h"
        val result = engine.analyze(smishing)

        assertEquals(RiskLevel.CRITICO, result.riskLevel)
        assertTrue(result.score >= 65)
        assertTrue(result.findings.any { it.vector == AttackVector.SPANISH_SOCIAL_ENGINEERING })
        assertTrue(result.findings.any { it.vector == AttackVector.URL_SHORTENER_OBFUSCATION })
    }

    @Test
    fun evaluatesLegitimateCleanUrlAsLowRisk() {
        val cleanUrl = "https://es.wikipedia.org/wiki/Ciberseguridad"
        val result = engine.analyze(cleanUrl)

        assertEquals(RiskLevel.BAJO, result.riskLevel)
        assertEquals(0, result.score)
        assertTrue(result.findings.isEmpty())
    }
}
