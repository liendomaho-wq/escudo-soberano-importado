package ve.soberania.escudo.domain.context

import ve.soberania.escudo.data.local.DnsLogEntity
import ve.soberania.escudo.domain.model.SecurityProfile
import java.util.Locale

data class DnsPolicyDecision(
    val allowed: Boolean,
    val profile: SecurityProfile,
    val threatCategory: String,
    val severity: String,
    val reason: String
)

object DnsPolicyEvaluator {

    private val HIGH_RISK_TLDS = setOf(
        "zip", "mov", "top", "xyz", "click", "link", "tk", "ml", "ga", "cf", "gq",
        "work", "loan", "buzz", "icu", "cam", "rest", "cfd", "sbs", "shop", "club",
        "online", "site", "monster", "quest"
    )

    private val PHISHING_KEYWORDS = listOf(
        "xn--", "login", "verify", "secure", "auth", "signin", "banco", "mercantil",
        "banesco", "bdv", "patria", "wallet", "account", "update-", "soporte-", "clave"
    )

    private val TRACKER_KEYWORDS = listOf(
        "ads.", "adservice", "adsystem", "analytics", "telemetry", "metrics",
        "pixel", "tracker", "tracking", "beacon", "doubleclick", "crashlytics",
        "appsflyer", "adjust", "branch.io", "mixpanel", "segment.", "amplitude",
        "fingerprint", "collect.", "logs.", "stats."
    )

    fun evaluate(
        domain: String,
        profile: SecurityProfile,
        isBlacklisted: Boolean,
        isWhitelisted: Boolean
    ): DnsPolicyDecision {
        val normalized = domain.trim().lowercase(Locale.US).trimEnd('.')
        val blacklistCategory = classifyDomainThreat(normalized)

        return when (profile) {
            SecurityProfile.TOTAL_ISOLATION -> {
                when {
                    isBlacklisted -> DnsPolicyDecision(
                        allowed = false,
                        profile = profile,
                        threatCategory = blacklistCategory,
                        severity = DnsLogEntity.SEVERITY_CRITICAL,
                        reason = "Dominio en lista negra bloqueado durante Aislamiento Total."
                    )
                    isWhitelisted -> DnsPolicyDecision(
                        allowed = true,
                        profile = profile,
                        threatCategory = DnsLogEntity.CATEGORY_GENERAL,
                        severity = DnsLogEntity.SEVERITY_INFO,
                        reason = "Dominio autorizado explícitamente en Lista Blanca."
                    )
                    else -> DnsPolicyDecision(
                        allowed = false,
                        profile = profile,
                        threatCategory = DnsLogEntity.CATEGORY_TOTAL_ISOLATION,
                        severity = DnsLogEntity.SEVERITY_CRITICAL,
                        reason = "Bloqueo perimetral: dominio no incluido en Lista Blanca."
                    )
                }
            }

            SecurityProfile.PUBLIC_TRANSIT -> {
                when {
                    isBlacklisted -> DnsPolicyDecision(
                        allowed = false,
                        profile = profile,
                        threatCategory = blacklistCategory,
                        severity = DnsLogEntity.SEVERITY_ELEVATED,
                        reason = "Lista negra bloqueada con severidad elevada en Red Pública."
                    )
                    isWhitelisted -> DnsPolicyDecision(
                        allowed = true,
                        profile = profile,
                        threatCategory = DnsLogEntity.CATEGORY_GENERAL,
                        severity = DnsLogEntity.SEVERITY_INFO,
                        reason = "Dominio verificado en Lista Blanca local."
                    )
                    isHighRiskTld(normalized) -> DnsPolicyDecision(
                        allowed = false,
                        profile = profile,
                        threatCategory = DnsLogEntity.CATEGORY_PUBLIC_TRANSIT,
                        severity = DnsLogEntity.SEVERITY_ELEVATED,
                        reason = "TLD de alto riesgo bloqueado en modo Tránsito / Red Pública."
                    )
                    isTelemetryOrTrackerPattern(normalized) -> DnsPolicyDecision(
                        allowed = false,
                        profile = profile,
                        threatCategory = DnsLogEntity.CATEGORY_TRACKER,
                        severity = DnsLogEntity.SEVERITY_ELEVATED,
                        reason = "Telemetría o rastreador bloqueado por sensibilidad elevada."
                    )
                    isUnverifiedSuspiciousStructure(normalized) -> DnsPolicyDecision(
                        allowed = false,
                        profile = profile,
                        threatCategory = DnsLogEntity.CATEGORY_PUBLIC_TRANSIT,
                        severity = DnsLogEntity.SEVERITY_ELEVATED,
                        reason = "Dominio no verificado o estructuralmente anómalo bloqueado."
                    )
                    else -> DnsPolicyDecision(
                        allowed = true,
                        profile = profile,
                        threatCategory = DnsLogEntity.CATEGORY_GENERAL,
                        severity = DnsLogEntity.SEVERITY_INFO,
                        reason = "Resolución DNS permitida en Tránsito / Red Pública."
                    )
                }
            }

            SecurityProfile.STANDARD -> {
                if (isBlacklisted) {
                    val severity = if (blacklistCategory == DnsLogEntity.CATEGORY_PHISHING_MALWARE) {
                        DnsLogEntity.SEVERITY_ELEVATED
                    } else {
                        DnsLogEntity.SEVERITY_MEDIUM
                    }
                    DnsPolicyDecision(
                        allowed = false,
                        profile = profile,
                        threatCategory = blacklistCategory,
                        severity = severity,
                        reason = "Dominio bloqueado por lista negra local."
                    )
                } else {
                    DnsPolicyDecision(
                        allowed = true,
                        profile = profile,
                        threatCategory = DnsLogEntity.CATEGORY_GENERAL,
                        severity = DnsLogEntity.SEVERITY_INFO,
                        reason = "Consulta DNS legítima permitida."
                    )
                }
            }
        }
    }

    fun classifyDomainThreat(normalizedDomain: String): String {
        if (PHISHING_KEYWORDS.any { normalizedDomain.contains(it) }) {
            return DnsLogEntity.CATEGORY_PHISHING_MALWARE
        }
        if (isTelemetryOrTrackerPattern(normalizedDomain)) {
            return DnsLogEntity.CATEGORY_TRACKER
        }
        return DnsLogEntity.CATEGORY_BLACKLIST
    }

    fun isHighRiskTld(normalizedDomain: String): Boolean {
        val tld = normalizedDomain.substringAfterLast('.', missingDelimiterValue = "")
        return tld in HIGH_RISK_TLDS
    }

    fun isTelemetryOrTrackerPattern(normalizedDomain: String): Boolean {
        return TRACKER_KEYWORDS.any { keyword ->
            normalizedDomain.contains(keyword)
        }
    }

    fun isUnverifiedSuspiciousStructure(normalizedDomain: String): Boolean {
        if (normalizedDomain.startsWith("xn--") || normalizedDomain.contains(".xn--")) {
            return true
        }
        val labels = normalizedDomain.split('.').filter { it.isNotEmpty() }
        if (labels.size >= 5) {
            return true
        }
        val longestLabel = labels.maxByOrNull { it.length }.orEmpty()
        val digitCount = longestLabel.count { it.isDigit() }
        if (longestLabel.length >= 26 && digitCount >= 6) {
            return true
        }
        return false
    }
}
