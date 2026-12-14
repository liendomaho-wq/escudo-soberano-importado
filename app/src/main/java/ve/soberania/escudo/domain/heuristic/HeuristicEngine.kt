package ve.soberania.escudo.domain.heuristic

import ve.soberania.escudo.domain.HostsListParser
import java.util.Locale
import kotlin.math.ln

class HeuristicEngine {

    fun analyze(input: String): HeuristicAnalysisResult {
        val trimmedInput = input.trim()
        if (trimmedInput.isEmpty()) {
            return HeuristicAnalysisResult(
                originalInput = input,
                extractedUrls = emptyList(),
                inspectedDomains = emptyList(),
                score = 0,
                riskLevel = RiskLevel.BAJO,
                findings = emptyList()
            )
        }

        val extractedUrls = extractUrlsAndDomainTokens(trimmedInput)
        val parsedAuthorities = extractedUrls.mapNotNull { parseUrlAuthority(it) }
        val inspectedDomains = parsedAuthorities.map { it.host }.distinct()

        val findings = mutableListOf<HeuristicFinding>()

        evaluateHomographAndPunycode(
            rawText = trimmedInput,
            authorities = parsedAuthorities,
            findings = findings
        )
        evaluateShortenersAndObfuscation(
            authorities = parsedAuthorities,
            findings = findings
        )
        evaluateShannonEntropy(
            authorities = parsedAuthorities,
            findings = findings
        )
        evaluateSpanishSocialEngineering(
            rawText = trimmedInput,
            findings = findings
        )

        val totalScore = findings.sumOf { it.points }.coerceIn(0, 100)
        val riskLevel = when {
            totalScore >= 65 -> RiskLevel.CRITICO
            totalScore >= 30 -> RiskLevel.MEDIO
            else -> RiskLevel.BAJO
        }

        return HeuristicAnalysisResult(
            originalInput = trimmedInput,
            extractedUrls = extractedUrls,
            inspectedDomains = inspectedDomains,
            score = totalScore,
            riskLevel = riskLevel,
            findings = findings
        )
    }

    private fun evaluateHomographAndPunycode(
        rawText: String,
        authorities: List<UrlAuthority>,
        findings: MutableList<HeuristicFinding>
    ) {
        val punycodeHosts = authorities
            .map { it.host.lowercase(Locale.ROOT) }
            .filter { host -> host.split('.').any { label -> label.startsWith("xn--") } }
            .distinct()

        if (punycodeHosts.isNotEmpty()) {
            findings += HeuristicFinding(
                vector = AttackVector.HOMOGRAPH_PUNYCODE,
                ruleTitle = "Dominio Punycode (IDN xn--)",
                severity = RiskLevel.CRITICO,
                points = 45,
                technicalExplanation = "El dominio usa codificación Punycode ('xn--'), técnica frecuente para ocultar caracteres Unicode no latinos que imitan marcas o bancos legítimos.",
                matchedEvidence = punycodeHosts.joinToString(", ")
            )
        }

        val confusableMatches = mutableListOf<String>()
        authorities.forEach { auth ->
            val hostCodepoints = findConfusableCodepoints(auth.host)
            if (hostCodepoints.isNotEmpty()) {
                confusableMatches += "${auth.host} [${hostCodepoints.joinToString(", ")}]"
            }
        }

        if (confusableMatches.isEmpty()) {
            // Check raw text tokens containing dots in case non-ASCII host wasn't matched by ASCII URL regex
            val tokenMatches = rawText.split(Regex("\\s+")).mapNotNull { token ->
                val cleaned = token.trim(',', '.', ';', ':', '!', '?', ')', '(', '"', '\'')
                if (cleaned.contains('.') && findConfusableCodepoints(cleaned).isNotEmpty()) {
                    val cps = findConfusableCodepoints(cleaned)
                    "$cleaned [${cps.joinToString(", ")}]"
                } else {
                    null
                }
            }
            confusableMatches.addAll(tokenMatches)
        }

        if (confusableMatches.isNotEmpty()) {
            findings += HeuristicFinding(
                vector = AttackVector.HOMOGRAPH_PUNYCODE,
                ruleTitle = "Suplantación Homográfica Unicode",
                severity = RiskLevel.CRITICO,
                points = 50,
                technicalExplanation = "Se detectaron caracteres de alfabetos confusables (cirílico, griego o ancho completo) mezclados en un dominio para suplantar visualmente letras latinas.",
                matchedEvidence = confusableMatches.distinct().joinToString("; ")
            )
        }
    }

    private fun evaluateShortenersAndObfuscation(
        authorities: List<UrlAuthority>,
        findings: MutableList<HeuristicFinding>
    ) {
        val shortenerHosts = authorities
            .map { it.host.lowercase(Locale.ROOT) }
            .filter { host ->
                KNOWN_SHORTENERS.any { shortener ->
                    host == shortener || host.endsWith(".$shortener")
                }
            }
            .distinct()

        if (shortenerHosts.isNotEmpty()) {
            findings += HeuristicFinding(
                vector = AttackVector.URL_SHORTENER_OBFUSCATION,
                ruleTitle = "Acortador de Enlaces Opaco",
                severity = RiskLevel.MEDIO,
                points = 35,
                technicalExplanation = "Los acortadores ocultan el dominio real de destino y dificultan verificar la legitimidad del servidor antes de abrir el enlace.",
                matchedEvidence = shortenerHosts.joinToString(", ")
            )
        }

        val userInfoUrls = authorities.filter { it.hasUserInfo }.map { it.rawUrl }.distinct()
        if (userInfoUrls.isNotEmpty()) {
            findings += HeuristicFinding(
                vector = AttackVector.URL_SHORTENER_OBFUSCATION,
                ruleTitle = "Ofuscación con Credenciales '@' en URL",
                severity = RiskLevel.CRITICO,
                points = 45,
                technicalExplanation = "El símbolo '@' en la autoridad de la URL hace que el navegador ignore el dominio aparente previo y conecte al servidor situado después del '@'.",
                matchedEvidence = userInfoUrls.joinToString(", ")
            )
        }

        val literalIpHosts = authorities
            .map { it.host }
            .filter { host -> HostsListParser.isValidIpv4Address(host) }
            .distinct()

        if (literalIpHosts.isNotEmpty()) {
            findings += HeuristicFinding(
                vector = AttackVector.URL_SHORTENER_OBFUSCATION,
                ruleTitle = "Dirección IP Literal en Lugar de Dominio",
                severity = RiskLevel.CRITICO,
                points = 40,
                technicalExplanation = "Los servicios legítimos rara vez enlazan a direcciones IPv4 directas; suele indicar infraestructura efímera o evasión de filtros DNS.",
                matchedEvidence = literalIpHosts.joinToString(", ")
            )
        }

        val deepSubdomainHosts = authorities
            .map { it.host.lowercase(Locale.ROOT) }
            .filter { host ->
                if (HostsListParser.isValidIpv4Address(host)) return@filter false
                val labels = host.split('.').filter { it.isNotEmpty() }
                val effectiveLabels = if (labels.firstOrNull() == "www") labels.drop(1) else labels
                effectiveLabels.size >= 4
            }
            .distinct()

        if (deepSubdomainHosts.isNotEmpty()) {
            findings += HeuristicFinding(
                vector = AttackVector.URL_SHORTENER_OBFUSCATION,
                ruleTitle = "Exceso de Subdominios Encadenados",
                severity = RiskLevel.MEDIO,
                points = 25,
                technicalExplanation = "El uso de múltiples subdominios encadenados intenta hacer visible un nombre de marca confiable al inicio mientras oculta el dominio raíz real al final.",
                matchedEvidence = deepSubdomainHosts.joinToString(", ")
            )
        }
    }

    private fun evaluateShannonEntropy(
        authorities: List<UrlAuthority>,
        findings: MutableList<HeuristicFinding>
    ) {
        val suspiciousLabels = mutableListOf<String>()

        authorities.forEach { auth ->
            val host = auth.host.lowercase(Locale.ROOT)
            if (HostsListParser.isValidIpv4Address(host)) return@forEach

            val labels = host.split('.').filter { it.isNotEmpty() }
            if (labels.size < 2) return@forEach

            // Inspect all labels except TLD, leading 'www', and Punycode 'xn--' (handled by Rule 1)
            val candidateLabels = labels.dropLast(1).filter {
                it != "www" && !it.startsWith("xn--")
            }
            for (label in candidateLabels) {
                val cleaned = label.replace("-", "")
                if (cleaned.length < 10) continue

                val entropy = calculateShannonEntropy(cleaned)
                val hasMixedAlnum = cleaned.any { it.isDigit() } && cleaned.any { it.isLetter() }
                val isSuspicious = entropy >= 3.65 || (entropy >= 3.35 && hasMixedAlnum)
                if (isSuspicious) {
                    val formatted = String.format(Locale.US, "%.2f", entropy)
                    suspiciousLabels += "$host (etiqueta '$label': H=$formatted bits/char)"
                    break
                }
            }
        }

        if (suspiciousLabels.isNotEmpty()) {
            findings += HeuristicFinding(
                vector = AttackVector.HIGH_SHANNON_ENTROPY,
                ruleTitle = "Alta Entropía de Shannon (Posible DGA)",
                severity = RiskLevel.MEDIO,
                points = 30,
                technicalExplanation = "La distribución de caracteres del dominio muestra alta aleatoriedad estadística, patrón típico de dominios generados algorítmicamente (DGA) o campañas de phishing descartables.",
                matchedEvidence = suspiciousLabels.distinct().joinToString("; ")
            )
        }
    }

    private fun evaluateSpanishSocialEngineering(
        rawText: String,
        findings: MutableList<HeuristicFinding>
    ) {
        SPANISH_SMISHING_RULES.forEach { rule ->
            val matches = rule.regex.findAll(rawText).map { it.value.trim() }.distinct().toList()
            if (matches.isNotEmpty()) {
                findings += HeuristicFinding(
                    vector = AttackVector.SPANISH_SOCIAL_ENGINEERING,
                    ruleTitle = rule.title,
                    severity = rule.severity,
                    points = rule.points,
                    technicalExplanation = rule.explanation,
                    matchedEvidence = matches.take(3).joinToString(", ")
                )
            }
        }
    }

    fun calculateShannonEntropy(text: String): Double {
        if (text.isEmpty()) return 0.0
        val counts = HashMap<Char, Int>()
        for (ch in text) {
            counts[ch] = (counts[ch] ?: 0) + 1
        }
        val len = text.length.toDouble()
        var entropy = 0.0
        for (count in counts.values) {
            val p = count / len
            entropy -= p * (ln(p) / LN_2)
        }
        return entropy
    }

    private fun extractUrlsAndDomainTokens(text: String): List<String> {
        val results = LinkedHashSet<String>()

        URL_WITH_SCHEME_REGEX.findAll(text).forEach { match ->
            results += trimTrailingPunctuation(match.value)
        }

        BARE_DOMAIN_REGEX.findAll(text).forEach { match ->
            val candidate = trimTrailingPunctuation(match.value)
            val alreadyCaptured = results.any { it.contains(candidate, ignoreCase = true) }
            if (!alreadyCaptured && !candidate.contains('@')) {
                results += candidate
            }
        }

        return results.toList()
    }

    private fun trimTrailingPunctuation(token: String): String {
        var end = token.length
        while (end > 0 && token[end - 1] in TRAILING_PUNCTUATION) {
            end--
        }
        return token.substring(0, end)
    }

    private fun parseUrlAuthority(rawUrl: String): UrlAuthority? {
        val withoutScheme = rawUrl
            .substringAfter("://", missingDelimiterValue = rawUrl)
        val authority = withoutScheme
            .substringBefore('/')
            .substringBefore('?')
            .substringBefore('#')
            .trim()

        if (authority.isEmpty()) return null

        val hasUserInfo = authority.contains('@')
        val hostAndPort = if (hasUserInfo) authority.substringAfterLast('@') else authority
        val host = hostAndPort.substringBefore(':').trim()
        if (host.isEmpty() || !host.contains('.')) return null

        return UrlAuthority(
            rawUrl = rawUrl,
            host = host,
            hasUserInfo = hasUserInfo
        )
    }

    private fun findConfusableCodepoints(text: String): List<String> {
        val found = LinkedHashSet<String>()
        for (ch in text) {
            val block = Character.UnicodeBlock.of(ch)
            val isSuspiciousScript = block == Character.UnicodeBlock.CYRILLIC ||
                block == Character.UnicodeBlock.CYRILLIC_SUPPLEMENTARY ||
                block == Character.UnicodeBlock.GREEK ||
                block == Character.UnicodeBlock.ARMENIAN ||
                block == Character.UnicodeBlock.HALFWIDTH_AND_FULLWIDTH_FORMS ||
                block == Character.UnicodeBlock.MATHEMATICAL_ALPHANUMERIC_SYMBOLS

            if (isSuspiciousScript) {
                found += String.format(Locale.US, "U+%04X ('%c')", ch.code, ch)
            }
        }
        return found.toList()
    }

    private data class UrlAuthority(
        val rawUrl: String,
        val host: String,
        val hasUserInfo: Boolean
    )

    private data class SpanishSmishingRule(
        val title: String,
        val severity: RiskLevel,
        val points: Int,
        val explanation: String,
        val regex: Regex
    )

    companion object {
        private const val LN_2 = 0.6931471805599453
        private val TRAILING_PUNCTUATION = setOf('.', ',', ';', ':', '!', '?', ')', ']', '"', '\'')

        private val URL_WITH_SCHEME_REGEX = Regex(
            """(?i)\bhttps?://[^\s<>"']+"""
        )

        private val BARE_DOMAIN_REGEX = Regex(
            """(?i)\b(?:xn--[\p{L}\p{N}-]+|[\p{L}\p{N}-]{1,63}(?:\.[\p{L}\p{N}-]{1,63})+)(?:/[^\s<>"']*)?"""
        )

        private val KNOWN_SHORTENERS = setOf(
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "cutt.ly",
            "is.gd",
            "rb.gy",
            "ow.ly",
            "buff.ly",
            "shorturl.at",
            "tiny.cc",
            "rebrand.ly",
            "t.ly",
            "clck.ru",
            "v.gd",
            "s.id",
            "goo.gl",
            "adf.ly",
            "soo.gd"
        )

        private val SPANISH_SMISHING_RULES = listOf(
            SpanishSmishingRule(
                title = "Patrón de Urgencia Artificial",
                severity = RiskLevel.MEDIO,
                points = 20,
                explanation = "El mensaje induce prisa o miedo a perder un acceso en pocas horas para anular la verificación racional de la víctima.",
                regex = Regex(
                    """\b(urgente|inmediato|inmediatamente|[uú]ltimo aviso|en las pr[oó]ximas \d+ horas|24 horas|48 horas|vence hoy|expira hoy|acci[oó]n requerida|suspensi[oó]n inmediata|de lo contrario)\b""",
                    RegexOption.IGNORE_CASE
                )
            ),
            SpanishSmishingRule(
                title = "Pretexto Bancario o Bloqueo de Cuenta",
                severity = RiskLevel.MEDIO,
                points = 25,
                explanation = "Simula alertas de seguridad bancaria, retención de cuenta o verificación de identidad típicas de campañas de phishing/smishing.",
                regex = Regex(
                    """\b(cuenta (?:ha sido )?(?:bloqueada|suspendida|restringida|limitada|desactivada)|verifica(?:r)? tu (?:cuenta|identidad|tarjeta|clave)|actualiza(?:r)? tus datos|actividad sospechosa|inicio de sesi[oó]n no autorizado|banca m[oó]vil|cuenta bancaria|banco)\b""",
                    RegexOption.IGNORE_CASE
                )
            ),
            SpanishSmishingRule(
                title = "Señuelo de Premio, Bono o Paquete Retenido",
                severity = RiskLevel.MEDIO,
                points = 25,
                explanation = "Utiliza recompensas falsas, bonos estatales o falsos avisos aduaneros/postales para provocar clics impulsivos.",
                regex = Regex(
                    """\b(ganaste|eres el ganador|has sido seleccionado|reclama tu (?:premio|bono|regalo|reembolso)|bono activo|paquete retenido|arancel pendiente|env[ií]o pendiente)\b""",
                    RegexOption.IGNORE_CASE
                )
            ),
            SpanishSmishingRule(
                title = "Extorsión, Coacción o Amenaza Legal",
                severity = RiskLevel.CRITICO,
                points = 35,
                explanation = "Emplea amenazas de divulgación íntima, embargos o citaciones judiciales falsas para exigir pagos rápidos o criptoactivos.",
                regex = Regex(
                    """\b(hemos grabado|tengo tus (?:fotos|videos|contactos)|paga (?:en )?bitcoin|billetera cripto|transferencia inmediata|citaci[oó]n judicial|orden de embargo|multa pendiente)\b""",
                    RegexOption.IGNORE_CASE
                )
            ),
            SpanishSmishingRule(
                title = "Solicitud de Código OTP / SMS / CVV",
                severity = RiskLevel.CRITICO,
                points = 35,
                explanation = "Pide códigos de un solo uso (OTP/SMS) o claves bancarias privadas; ningún servicio legítimo solicita reenviar códigos de verificación.",
                regex = Regex(
                    """\b(c[oó]digo (?:de )?(?:verificaci[oó]n|seguridad|sms|otp|6 d[ií]gitos)|reenv[ií]a (?:el|este) c[oó]digo|pin de seguridad|cvv|clave din[aá]mica|token de acceso)\b""",
                    RegexOption.IGNORE_CASE
                )
            )
        )
    }
}
