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

    @Test
    fun doesNotFalsePositiveOnCompoundVenezuelanSuffixAndInformativeSms() {
        val govDomain = engine.analyze("https://portal.banco.gob.ve/consultas")
        assertEquals(RiskLevel.BAJO, govDomain.riskLevel)
        assertEquals(0, govDomain.score)
        assertTrue(govDomain.findings.isEmpty())

        val informativeSms = engine.analyze(
            "Tu banco informa que el horario de atención mañana en sucursales será de 8:00 am a 3:00 pm."
        )
        assertEquals(RiskLevel.BAJO, informativeSms.riskLevel)
        assertEquals(0, informativeSms.score)
        assertTrue(informativeSms.findings.isEmpty())

        val spanishDiacriticsUrl = engine.analyze("https://información.gob.ve/españa")
        assertEquals(RiskLevel.BAJO, spanishDiacriticsUrl.riskLevel)
        assertEquals(0, spanishDiacriticsUrl.score)

        val spanishPunycode = engine.analyze("https://xn--espaa-rta.gob.ve/")
        assertEquals(RiskLevel.BAJO, spanishPunycode.riskLevel)
    }

    @Test
    fun excludesCommonFilenamesFromDomainExtraction() {
        val text = "Adjunto informe.pdf, presupuesto.xlsx, respaldo.zip y captura.png para revisión."
        val result = engine.analyze(text)

        assertTrue(result.inspectedDomains.isEmpty())
        assertTrue(result.extractedUrls.isEmpty())
        assertEquals(RiskLevel.BAJO, result.riskLevel)
        assertEquals(0, result.score)
    }

    @Test
    fun detectsPercentEncodedDomainHexDecimalAndIpv6Literal() {
        val percentEncoded = engine.analyze("https://banco%2ecom.evil.xyz/acceso")
        assertTrue(percentEncoded.findings.any {
            it.vector == AttackVector.URL_SHORTENER_OBFUSCATION && it.matchedEvidence.contains("%2e")
        })
        assertTrue(percentEncoded.score >= 40)

        val hexIp = engine.analyze("http://0xC0A80101/login")
        assertTrue(hexIp.findings.any { it.vector == AttackVector.URL_SHORTENER_OBFUSCATION })
        assertTrue(hexIp.score >= 40)

        val decimalIp = engine.analyze("http://3232235777/verificar")
        assertTrue(decimalIp.findings.any { it.vector == AttackVector.URL_SHORTENER_OBFUSCATION })
        assertTrue(decimalIp.score >= 40)

        val ipv6Literal = engine.analyze("http://[2001:db8::1]/seguridad")
        assertTrue(ipv6Literal.findings.any { it.vector == AttackVector.URL_SHORTENER_OBFUSCATION })
        assertTrue(ipv6Literal.score >= 40)
    }
}
