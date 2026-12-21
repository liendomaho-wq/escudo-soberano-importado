package ve.soberania.escudo.domain.context

import ve.soberania.escudo.data.local.DnsLogEntity
import ve.soberania.escudo.domain.idn.IdnSafety
import ve.soberania.escudo.domain.model.SecurityProfile
import java.util.Locale
import kotlin.math.log2

data class DnsPolicyDecision(
    val allowed: Boolean,
    val profile: SecurityProfile,
    val threatCategory: String,
    val severity: String,
    val reason: String
)

object DnsPolicyEvaluator {

    // TLDs gratuitos/desechables o de extensión de archivo frecuentemente abusados en phishing y malware
    private val HIGH_RISK_TLDS = setOf(
        "tk", "ml", "ga", "cf", "gq", "zip", "mov"
    )

    private val PHISHING_KEYWORDS = listOf(
        "xn--", "login", "verify", "secure", "auth", "signin", "banco", "mercantil",
        "banesco", "bdv", "patria", "wallet", "account", "update-", "soporte-", "clave"
    )

    private val KNOWN_CDN_SUFFIXES = setOf(
        "cloudfront.net",
        "akamai.net",
        "akamaized.net",
        "akamaihd.net",
        "edgekey.net",
        "edgesuite.net",
        "fastly.net",
        "fastlylb.net",
        "cloudflare.com",
        "cloudflare.net",
        "cdn.cloudflare.net",
        "jsdelivr.net",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "ggpht.com",
        "ytimg.com",
        "azureedge.net",
        "azurefd.net",
        "msecnd.net",
        "trafficmanager.net",
        "fbcdn.net",
        "cdninstagram.com",
        "twimg.com",
        "whatsapp.net",
        "cdninstagram.com"
    )

    private val TRACKER_KEYWORDS = listOf(
        "adservice", "adsystem", "analytics", "telemetry", "metrics.",
        "pixel.", "tracker.", "tracking.", "beacon.", "doubleclick", "crashlytics",
        "appsflyer", "adjust.", "branch.io", "mixpanel", "amplitude", "fingerprint"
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
                    isPunycodeHomograph(normalized) -> DnsPolicyDecision(
                        allowed = false,
                        profile = profile,
                        threatCategory = DnsLogEntity.CATEGORY_PHISHING_MALWARE,
                        severity = DnsLogEntity.SEVERITY_ELEVATED,
                        reason = "Dominio IDN sospechoso o Punycode no latino bloqueado en Red Pública."
                    )
                    isHighRiskTld(normalized) -> DnsPolicyDecision(
                        allowed = false,
                        profile = profile,
                        threatCategory = DnsLogEntity.CATEGORY_PUBLIC_TRANSIT,
                        severity = DnsLogEntity.SEVERITY_ELEVATED,
                        reason = "TLD de abuso gratuito o riesgoso bloqueado en Red Pública."
                    )
                    isTelemetryOrTrackerPattern(normalized) -> DnsPolicyDecision(
                        allowed = false,
                        profile = profile,
                        threatCategory = DnsLogEntity.CATEGORY_TRACKER,
                        severity = DnsLogEntity.SEVERITY_ELEVATED,
                        reason = "Telemetría o rastreador bloqueado por sensibilidad elevada."
                    )
                    isHighEntropyDgaDomain(normalized) -> DnsPolicyDecision(
                        allowed = false,
                        profile = profile,
                        threatCategory = DnsLogEntity.CATEGORY_PUBLIC_TRANSIT,
                        severity = DnsLogEntity.SEVERITY_ELEVATED,
                        reason = "Dominio anómalo con alta entropía de Shannon (DGA) bloqueado."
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

    fun isPunycodeHomograph(normalizedDomain: String): Boolean {
        return IdnSafety.isSuspiciousIdnOrHomograph(normalizedDomain)
    }

    fun isHighRiskTld(normalizedDomain: String): Boolean {
        val tld = normalizedDomain.substringAfterLast('.', missingDelimiterValue = "")
        return tld in HIGH_RISK_TLDS
    }

    fun isTelemetryOrTrackerPattern(normalizedDomain: String): Boolean {
        if (isAdsSubdomainLabel(normalizedDomain)) {
            return true
        }
        return TRACKER_KEYWORDS.any { keyword ->
            normalizedDomain.contains(keyword)
        }
    }

    fun isAdsSubdomainLabel(normalizedDomain: String): Boolean {
        return normalizedDomain == "ads" ||
            normalizedDomain.startsWith("ads.") ||
            normalizedDomain.contains(".ads.")
    }

    fun isHighEntropyDgaDomain(normalizedDomain: String): Boolean {
        if (isKnownCdnHostname(normalizedDomain)) {
            return false
        }
        val labels = normalizedDomain.split('.').filter { it.isNotEmpty() }
        if (labels.size < 2) return false
        val inspectableLabels = labels.dropLast(1)
        return inspectableLabels.any { label ->
            val clean = label.replace("-", "")
            if (clean.length < 14) return@any false
            val entropy = computeShannonEntropy(clean)
            val hasDigits = clean.any { it.isDigit() }
            (hasDigits && entropy >= 3.6) || (clean.length >= 18 && entropy >= 3.85)
        }
    }

    fun isKnownCdnHostname(normalizedDomain: String): Boolean {
        return KNOWN_CDN_SUFFIXES.any { suffix ->
            normalizedDomain == suffix || normalizedDomain.endsWith(".$suffix")
        }
    }

    fun computeShannonEntropy(text: String): Double {
        if (text.isEmpty()) return 0.0
        val counts = HashMap<Char, Int>()
        text.forEach { ch -> counts[ch] = (counts[ch] ?: 0) + 1 }
        val len = text.length.toDouble()
        var entropy = 0.0
        counts.values.forEach { count ->
            val p = count / len
            entropy -= p * log2(p)
        }
        return entropy
    }
}
