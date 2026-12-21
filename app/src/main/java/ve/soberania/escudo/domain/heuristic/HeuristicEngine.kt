package ve.soberania.escudo.domain.heuristic

import ve.soberania.escudo.domain.HostsListParser
import ve.soberania.escudo.domain.idn.IdnSafety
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
        evaluateBrandImpersonation(
            authorities = parsedAuthorities,
            findings = findings
        )
        evaluateAbusedTlds(
            authorities = parsedAuthorities,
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
            .filter { host -> IdnSafety.isSuspiciousIdnOrHomograph(host) }
            .distinct()

        if (punycodeHosts.isNotEmpty()) {
            findings += HeuristicFinding(
                vector = AttackVector.HOMOGRAPH_PUNYCODE,
                ruleTitle = "Dominio IDN o Punycode sospechoso",
                severity = RiskLevel.CRITICO,
                points = 45,
                technicalExplanation = "El dominio usa caracteres no latinos, diacríticos atípicos o Punycode engañoso. Los dominios españoles legítimos con ñ o acentos no se marcan por sí solos.",
                matchedEvidence = punycodeHosts.joinToString(", ")
            )
        }

        val confusableMatches = mutableListOf<String>()
        authorities.forEach { auth ->
            val mixed = detectMixedScriptHomograph(auth.host)
            if (mixed.isNotEmpty()) {
                confusableMatches += "${auth.host} [${mixed.joinToString(", ")}]"
            }
        }

        if (confusableMatches.isEmpty()) {
            val tokenMatches = rawText.split(Regex("\\s+")).mapNotNull { token ->
                val cleaned = trimTrailingPunctuation(token)
                if (cleaned.contains('.') && !hasExcludedFileExtension(cleaned)) {
                    val mixed = detectMixedScriptHomograph(cleaned)
                    if (mixed.isNotEmpty()) {
                        "$cleaned [${mixed.joinToString(", ")}]"
                    } else {
                        null
                    }
                } else {
                    null
                }
            }
            confusableMatches.addAll(tokenMatches)
        }

        if (confusableMatches.isNotEmpty()) {
            findings += HeuristicFinding(
                vector = AttackVector.HOMOGRAPH_PUNYCODE,
                ruleTitle = "Suplantación Homográfica Unicode (Mezcla de Alfabetos)",
                severity = RiskLevel.CRITICO,
                points = 50,
                technicalExplanation = "Se detectó mezcla real de caracteres confusables (cirílico, griego, armenio o ancho completo) junto a letras latinas para suplantar visualmente un dominio.",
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

        val percentEncodedHosts = authorities
            .map { it.host }
            .filter { host -> PERCENT_ENCODED_REGEX.containsMatchIn(host) }
            .distinct()

        if (percentEncodedHosts.isNotEmpty()) {
            findings += HeuristicFinding(
                vector = AttackVector.URL_SHORTENER_OBFUSCATION,
                ruleTitle = "Dominio Codificado con Porcentaje (%XX)",
                severity = RiskLevel.CRITICO,
                points = 40,
                technicalExplanation = "La codificación hexadecimal '%XX' dentro del nombre de host oculta el destino real frente a inspecciones visuales rápidas y filtros ingenuos.",
                matchedEvidence = percentEncodedHosts.joinToString(", ")
            )
        }

        val literalIpHosts = authorities
            .map { it.host }
            .filter { host -> isAnyLiteralOrObfuscatedIp(host) }
            .distinct()

        if (literalIpHosts.isNotEmpty()) {
            findings += HeuristicFinding(
                vector = AttackVector.URL_SHORTENER_OBFUSCATION,
                ruleTitle = "Dirección IP Literal u Ofuscada (IPv4/IPv6/Hex/Decimal)",
                severity = RiskLevel.CRITICO,
                points = 40,
                technicalExplanation = "Los servicios legítimos rara vez enlazan a direcciones IP literales, IPv6 o formatos hexadecimales/decimales de 32 bits diseñados para evadir filtros DNS.",
                matchedEvidence = literalIpHosts.joinToString(", ")
            )
        }

        val deepSubdomainHosts = authorities
            .map { it.host.lowercase(Locale.ROOT) }
            .filter { host ->
                if (isAnyLiteralOrObfuscatedIp(host) || PERCENT_ENCODED_REGEX.containsMatchIn(host)) {
                    return@filter false
                }
                countEffectiveSubdomains(host) >= 3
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
            if (isAnyLiteralOrObfuscatedIp(host) || PERCENT_ENCODED_REGEX.containsMatchIn(host)) {
                return@forEach
            }
            if (isKnownCdnHostname(host) || OfficialBrandCatalog.isOfficialHost(host)) {
                return@forEach
            }

            val labels = host.split('.').filter { it.isNotEmpty() }
            val suffixCount = publicSuffixLabelCount(labels)
            if (labels.size <= suffixCount) return@forEach

            val nonSuffixLabels = labels.dropLast(suffixCount).filter {
                it != "www" && !it.startsWith("xn--")
            }

            for (label in nonSuffixLabels) {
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

    private fun evaluateBrandImpersonation(
        authorities: List<UrlAuthority>,
        findings: MutableList<HeuristicFinding>
    ) {
        val impersonations = authorities.mapNotNull { auth ->
            val host = IdnSafety.toUnicodeDomain(auth.host)
            if (OfficialBrandCatalog.isOfficialHost(host)) {
                return@mapNotNull null
            }
            val brand = OfficialBrandCatalog.detectImpersonatedBrand(host) ?: return@mapNotNull null
            "$host (imita $brand)"
        }.distinct()

        if (impersonations.isNotEmpty()) {
            findings += HeuristicFinding(
                vector = AttackVector.BRAND_IMPERSONATION,
                ruleTitle = "Posible suplantación de banco o servicio local",
                severity = RiskLevel.CRITICO,
                points = 40,
                technicalExplanation = "El enlace usa el nombre de un banco o servicio venezolano/LatAm conocido, pero el dominio no coincide con el sitio oficial.",
                matchedEvidence = impersonations.joinToString("; ")
            )
        }
    }

    private fun evaluateAbusedTlds(
        authorities: List<UrlAuthority>,
        rawText: String,
        findings: MutableList<HeuristicFinding>
    ) {
        val loweredText = rawText.lowercase(Locale.ROOT)
        val hasBrandOrPayment = OfficialBrandCatalog.textMentionsBrandOrPayment(loweredText)
        val hasUrgency = URGENCY_HINT_REGEX.containsMatchIn(rawText)

        val hits = authorities.mapNotNull { auth ->
            val host = auth.host.lowercase(Locale.ROOT)
            if (OfficialBrandCatalog.isOfficialHost(host) || isKnownCdnHostname(host)) {
                return@mapNotNull null
            }
            val tld = host.substringAfterLast('.', missingDelimiterValue = "")
            if (tld.isEmpty()) return@mapNotNull null
            val alwaysRisky = tld in ALWAYS_ABUSED_TLDS
            val infoWithContext = tld == "info" && (hasBrandOrPayment || hasUrgency)
            if (!alwaysRisky && !infoWithContext) return@mapNotNull null
            val extra = if (hasBrandOrPayment || hasUrgency) " con marca, pago o urgencia" else ""
            "$host (.$tld$extra)"
        }.distinct()

        if (hits.isNotEmpty()) {
            val boosted = hits.any { it.contains("con marca") }
            findings += HeuristicFinding(
                vector = AttackVector.ABUSED_TLD,
                ruleTitle = "Extensión de dominio frecuentemente abusada",
                severity = if (boosted) RiskLevel.CRITICO else RiskLevel.MEDIO,
                points = if (boosted) 30 else 20,
                technicalExplanation = "Extensiones como .tk, .ml, .ga, .cf, .gq, .xyz, .top, .click, .cfd o .sbs se usan mucho en campañas desechables de phishing, sobre todo junto a bancos o avisos urgentes.",
                matchedEvidence = hits.joinToString("; ")
            )
        }
    }

    private fun isKnownCdnHostname(host: String): Boolean {
        return KNOWN_CDN_SUFFIXES.any { suffix ->
            host == suffix || host.endsWith(".$suffix")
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

    internal fun countEffectiveSubdomains(host: String): Int {
        val labels = host.lowercase(Locale.ROOT).split('.').filter { it.isNotEmpty() }
        val suffixCount = publicSuffixLabelCount(labels)
        // Subtract public suffix + 1 registrable domain label
        val nonRegistrable = labels.dropLast((suffixCount + 1).coerceAtMost(labels.size))
        val withoutWww = if (nonRegistrable.firstOrNull() == "www") {
            nonRegistrable.drop(1)
        } else {
            nonRegistrable
        }
        return withoutWww.size
    }

    private fun publicSuffixLabelCount(labels: List<String>): Int {
        if (labels.size >= 3) {
            val lastTwo = "${labels[labels.size - 2]}.${labels[labels.size - 1]}"
            if (lastTwo in COMPOUND_PUBLIC_SUFFIXES) {
                return 2
            }
        }
        return 1
    }

    private fun extractUrlsAndDomainTokens(text: String): List<String> {
        val results = LinkedHashSet<String>()

        URL_WITH_SCHEME_REGEX.findAll(text).forEach { match ->
            results += trimTrailingPunctuation(match.value)
        }

        BARE_DOMAIN_REGEX.findAll(text).forEach { match ->
            val candidate = trimTrailingPunctuation(match.value)
            val alreadyCaptured = results.any { it.contains(candidate, ignoreCase = true) }
            val hasPath = candidate.contains('/')
            val looksLikeCommonFile = !hasPath && hasExcludedFileExtension(candidate)
            if (!alreadyCaptured && !candidate.contains('@') && !looksLikeCommonFile) {
                results += candidate
            }
        }

        return results.toList()
    }

    private fun hasExcludedFileExtension(token: String): Boolean {
        val lower = token.lowercase(Locale.ROOT)
        val lastDot = lower.lastIndexOf('.')
        if (lastDot == -1 || lastDot == lower.length - 1) return false
        val ext = lower.substring(lastDot + 1)
        return ext in EXCLUDED_FILE_EXTENSIONS
    }

    private fun trimTrailingPunctuation(token: String): String {
        var end = token.length
        while (end > 0 && token[end - 1] in TRAILING_PUNCTUATION) {
            end--
        }
        return token.substring(0, end)
    }

    private fun parseUrlAuthority(rawUrl: String): UrlAuthority? {
        val hasScheme = rawUrl.contains("://")
        val withoutScheme = rawUrl.substringAfter("://", missingDelimiterValue = rawUrl)
        val authority = withoutScheme
            .substringBefore('/')
            .substringBefore('?')
            .substringBefore('#')
            .trim()

        if (authority.isEmpty()) return null

        val hasUserInfo = authority.contains('@')
        val hostPortRaw = if (hasUserInfo) authority.substringAfterLast('@') else authority

        val host = if (hostPortRaw.startsWith("[")) {
            val closingBracket = hostPortRaw.indexOf(']')
            if (closingBracket <= 1) return null
            hostPortRaw.substring(0, closingBracket + 1)
        } else {
            hostPortRaw.substringBefore(':').trim()
        }

        if (host.isEmpty()) return null

        val validAuthority = host.contains('.') ||
            (hasScheme && isAnyLiteralOrObfuscatedIp(host))

        if (!validAuthority) return null

        return UrlAuthority(
            rawUrl = rawUrl,
            host = host,
            hasUserInfo = hasUserInfo
        )
    }

    private fun isAnyLiteralOrObfuscatedIp(host: String): Boolean {
        val trimmed = host.trim()
        if (HostsListParser.isValidIpv4Address(trimmed)) return true
        if (isBracketedIpv6(trimmed)) return true
        if (isHexOrOctalOrDecimalIp(trimmed)) return true
        return false
    }

    private fun isBracketedIpv6(host: String): Boolean {
        if (!host.startsWith("[") || !host.endsWith("]")) return false
        val inner = host.substring(1, host.length - 1)
        return inner.contains(':') && IPV6_INNER_REGEX.matches(inner)
    }

    private fun isHexOrOctalOrDecimalIp(host: String): Boolean {
        if (HEX_32BIT_IP_REGEX.matches(host)) return true

        val decimalVal = host.toLongOrNull()
        if (decimalVal != null && decimalVal in 0x01000000L..0xFFFFFFFFL) {
            return true
        }

        val parts = host.split('.')
        if (parts.size == 4) {
            val hasHexOctet = parts.any { it.startsWith("0x", ignoreCase = true) }
            val hasOctalOctet = parts.any { it.length > 1 && it.startsWith("0") && it.all(Char::isDigit) }
            if ((hasHexOctet || hasOctalOctet) && parts.all(::isValidIpNotationOctet)) {
                return true
            }
        }
        return false
    }

    private fun isValidIpNotationOctet(part: String): Boolean {
        return when {
            part.startsWith("0x", ignoreCase = true) -> {
                val hex = part.substring(2)
                hex.isNotEmpty() && hex.length <= 2 && hex.toIntOrNull(16) != null
            }
            part.length > 1 && part.startsWith("0") -> {
                part.toIntOrNull(8) in 0..255
            }
            else -> part.toIntOrNull() in 0..255
        }
    }

    /**
     * Detects genuine mixed-script homograph attacks while explicitly allowing
     * standard Spanish Latin diacritics (á, é, í, ó, ú, ü, ñ).
     */
    private fun detectMixedScriptHomograph(text: String): List<String> {
        var hasLatin = false
        val confusableFound = LinkedHashSet<String>()

        for (ch in text) {
            if (!ch.isLetter()) continue
            val block = Character.UnicodeBlock.of(ch)
            when (block) {
                Character.UnicodeBlock.BASIC_LATIN,
                Character.UnicodeBlock.LATIN_1_SUPPLEMENT,
                Character.UnicodeBlock.LATIN_EXTENDED_A,
                Character.UnicodeBlock.LATIN_EXTENDED_B -> {
                    hasLatin = true
                }
                Character.UnicodeBlock.CYRILLIC,
                Character.UnicodeBlock.CYRILLIC_SUPPLEMENTARY,
                Character.UnicodeBlock.GREEK,
                Character.UnicodeBlock.ARMENIAN,
                Character.UnicodeBlock.HALFWIDTH_AND_FULLWIDTH_FORMS,
                Character.UnicodeBlock.MATHEMATICAL_ALPHANUMERIC_SYMBOLS -> {
                    confusableFound += String.format(Locale.US, "U+%04X ('%c')", ch.code, ch)
                }
            }
        }

        // Flag when confusable non-Latin characters appear alongside Latin letters
        // (including mixed-script hostnames like Cyrillic label + Latin TLD)
        return if (hasLatin && confusableFound.isNotEmpty()) {
            confusableFound.toList()
        } else {
            emptyList()
        }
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
        private val TRAILING_PUNCTUATION = setOf('.', ',', ';', ':', '!', '?', ')', '"', '\'')

        private val PERCENT_ENCODED_REGEX = Regex("""%[0-9A-Fa-f]{2}""")
        private val HEX_32BIT_IP_REGEX = Regex("""^0x[0-9A-Fa-f]{1,8}$""")
        private val IPV6_INNER_REGEX = Regex("""^[0-9A-Fa-f:.]+$""")

        private val URL_WITH_SCHEME_REGEX = Regex(
            """(?i)\bhttps?://[^\s<>"']+"""
        )

        private val BARE_DOMAIN_REGEX = Regex(
            """(?i)\b(?:xn--[\p{L}\p{N}-]+|[\p{L}\p{N}%-]{1,63}(?:\.[\p{L}\p{N}%-]{1,63})+)(?:/[^\s<>"']*)?"""
        )

        private val COMPOUND_PUBLIC_SUFFIXES = setOf(
            "com.ve", "gob.ve", "org.ve", "edu.ve", "net.ve", "mil.ve", "info.ve", "web.ve", "co.ve",
            "com.mx", "gob.mx", "org.mx", "edu.mx", "net.mx",
            "com.ar", "gob.ar", "org.ar", "edu.ar",
            "com.co", "gov.co", "org.co", "edu.co",
            "com.es", "gob.es", "org.es", "edu.es",
            "com.br", "gov.br", "org.br",
            "co.uk", "org.uk", "gov.uk", "ac.uk"
        )

        private val EXCLUDED_FILE_EXTENSIONS = setOf(
            "pdf", "docx", "doc", "xlsx", "xls", "pptx", "ppt",
            "jpg", "jpeg", "png", "gif", "webp", "svg",
            "apk", "zip", "rar", "7z", "tar", "gz",
            "txt", "csv", "json", "xml", "mp3", "mp4", "wav", "exe", "dmg", "iso"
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
                title = "Pretexto de Bloqueo o Verificación de Cuenta",
                severity = RiskLevel.MEDIO,
                points = 25,
                explanation = "Simula alertas de bloqueo, suspensión o verificación urgente de cuenta o tarjeta típicas de campañas de phishing/smishing.",
                regex = Regex(
                    """\b((?:tu |su )?cuenta (?:bancaria )?(?:ha sido )?(?:bloqueada|suspendida|restringida|limitada|desactivada)|verifica(?:r)? tu (?:cuenta|identidad|tarjeta|clave)|desbloquea(?:r)? tu (?:cuenta|tarjeta)|actualiza(?:r)? tus datos|actividad sospechosa|inicio de sesi[oó]n no autorizado|acceso no autorizado)\b""",
                    RegexOption.IGNORE_CASE
                )
            ),
            SpanishSmishingRule(
                title = "Señuelo de Premio, Bono o Paquete Retenido",
                severity = RiskLevel.MEDIO,
                points = 25,
                explanation = "Utiliza recompensas falsas, bonos o falsos avisos aduaneros/postales para provocar clics impulsivos.",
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
            ),
            SpanishSmishingRule(
                title = "Pedido local de actualización o verificación de datos",
                severity = RiskLevel.MEDIO,
                points = 25,
                explanation = "Campañas locales piden 'actualizar' o 'verificar' datos bancarios mediante un enlace; los bancos venezolanos no solicitan eso por SMS o WhatsApp.",
                regex = Regex(
                    """\b(actualizaci[oó]n de datos|verifique sus datos|verifica(?:r)? (?:sus|tus) datos|actualice sus datos|actualizar (?:sus|tus) datos)\b""",
                    RegexOption.IGNORE_CASE
                )
            ),
            SpanishSmishingRule(
                title = "Alerta falsa de Pago Móvil, Cashea o Sistema Patria",
                severity = RiskLevel.CRITICO,
                points = 30,
                explanation = "Imita avisos de Pago Móvil, cuotas vencidas de Cashea o bonos del Sistema Patria para robar claves o inducir transferencias.",
                regex = Regex(
                    """\b((?:pago\s*m[oó]vil).{0,40}(?:recibiste|recibio|recibió|alerta|bloquead|suspend)|(?:cashea).{0,40}(?:mora|vencid|atrasad|deuda|cuota)|(?:sistema\s*)?patria.{0,40}(?:bono|clave|carnet)|bono (?:activo|patria|guerra)|carnet de la patria)\b""",
                    RegexOption.IGNORE_CASE
                )
            ),
            SpanishSmishingRule(
                title = "Suplantación de CICPC o pedido del código de WhatsApp",
                severity = RiskLevel.CRITICO,
                points = 40,
                explanation = "Imita al CICPC o a un soporte oficial para que dictes o reenvíes el código de WhatsApp. Esa combinación es un robo de cuenta clásico.",
                regex = Regex(
                    """\b((?:cicpc).{0,48}(?:c[oó]digo|whatsapp|otp|verific)|(?:c[oó]digo|otp).{0,32}(?:cicpc)|whatsapp.{0,40}(?:cicpc|funcionario|investigaci[oó]n))\b""",
                    RegexOption.IGNORE_CASE
                )
            ),
            SpanishSmishingRule(
                title = "Sorteo falso de Farmatodo, Mercantil u otra marca local",
                severity = RiskLevel.CRITICO,
                points = 35,
                explanation = "Usa un sorteo o premio falso de Farmatodo, Mercantil u otra marca conocida para que abras un enlace o entregues datos.",
                regex = Regex(
                    """\b((?:farmatodo|mercantil|banesco|bdv|banco de venezuela).{0,40}(?:sorteo|premio|ganaste|rifa)|(?:sorteo|premio|rifa).{0,40}(?:farmatodo|mercantil|banesco))\b""",
                    RegexOption.IGNORE_CASE
                )
            ),
            SpanishSmishingRule(
                title = "Pedido de dictar o compartir código SMS / WhatsApp",
                severity = RiskLevel.CRITICO,
                points = 40,
                explanation = "Solicita dictar, reenviar o compartir el código SMS, OTP o de WhatsApp. Nadie de un banco o de soporte legítimo debe pedirte ese código.",
                regex = Regex(
                    """\b((?:dicta(?:me)?|pasa(?:me)?|env[ií]a(?:me)?|comparte|reenv[ií]a|dime).{0,24}(?:c[oó]digo|otp|sms)|c[oó]digo (?:de )?(?:whatsapp|sms|verificaci[oó]n).{0,20}(?:dict|compart|reenv|envi))""",
                    RegexOption.IGNORE_CASE
                )
            )
        )

        private val ALWAYS_ABUSED_TLDS = setOf(
            "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "cfd", "sbs"
        )

        private val URGENCY_HINT_REGEX = Regex(
            """\b(urgente|inmediato|bloquead|suspend|vence|mora|24 horas|48 horas)\b""",
            RegexOption.IGNORE_CASE
        )

        private val KNOWN_CDN_SUFFIXES = setOf(
            "cloudfront.net", "akamai.net", "akamaized.net", "akamaihd.net",
            "fastly.net", "cloudflare.com", "cloudflare.net", "jsdelivr.net",
            "googleapis.com", "gstatic.com", "googleusercontent.com",
            "azureedge.net", "fbcdn.net", "twimg.com", "whatsapp.net"
        )
    }
}

internal object OfficialBrandCatalog {

    private val OFFICIAL_SUFFIXES = setOf(
        "bancodevenezuela.com",
        "bdv.com.ve",
        "banesco.com",
        "banesco.com.ve",
        "mercantilbanco.com",
        "mercantilbanco.com.ve",
        "provincial.com",
        "bbva.com.ve",
        "bbva.provincial.com",
        "bnc.com.ve",
        "bncenlinea.com",
        "bancamiga.com",
        "bancamiga.com.ve",
        "cashea.app",
        "cashea.com.ve",
        "patria.org.ve",
        "zoom.red",
        "zoom.com.ve",
        "mrw.com.ve",
        "mrwve.com",
        "domesa.com.ve",
        "tealca.com",
        "tealca.com.ve",
        "binance.com",
        "binance.info"
    )

    private val BRAND_TOKENS = listOf(
        "bancodevenezuela" to "Banco de Venezuela",
        "banesco" to "Banesco",
        "mercantil" to "Mercantil",
        "provincial" to "BBVA Provincial",
        "bancamiga" to "Bancamiga",
        "pagomovil" to "Pago Móvil",
        "pago-movil" to "Pago Móvil",
        "cashea" to "Cashea",
        "sistemapatria" to "Sistema Patria",
        "patria" to "Sistema Patria",
        "domesa" to "Domesa",
        "tealca" to "Tealca",
        "binance" to "Binance",
        "bdv" to "Banco de Venezuela",
        "bnc" to "BNC",
        "mrw" to "MRW",
        "usdt" to "USDT"
    )

    fun isOfficialHost(host: String): Boolean {
        val normalized = host.trim().trimEnd('.').lowercase(Locale.ROOT)
        return OFFICIAL_SUFFIXES.any { suffix ->
            normalized == suffix || normalized.endsWith(".$suffix")
        }
    }

    fun detectImpersonatedBrand(host: String): String? {
        val lowered = host.lowercase(Locale.ROOT)
        val labels = lowered.split('.', '-', '_').filter { it.isNotEmpty() }
        BRAND_TOKENS.forEach { (token, brand) ->
            val tokenParts = token.split('-')
            val labelHit = labels.any { label ->
                label == token || label.contains(token) && token.length >= 5
            }
            val joinedHit = tokenParts.size > 1 && lowered.contains(token)
            if (labelHit || joinedHit) {
                return brand
            }
        }
        if (labels.any { it == "bbva" || it.contains("bbva") } && !isOfficialHost(lowered)) {
            return "BBVA Provincial"
        }
        if (labels.any { it == "zoom" } &&
            (lowered.contains("envio") || lowered.contains("paquete") || lowered.contains("guia"))
        ) {
            return "Zoom"
        }
        return null
    }

    fun textMentionsBrandOrPayment(loweredText: String): Boolean {
        return BRAND_TOKENS.any { (token, _) -> loweredText.contains(token.replace("-", " ")) || loweredText.contains(token) } ||
            loweredText.contains("banco") ||
            loweredText.contains("pago móvil") ||
            loweredText.contains("pago movil") ||
            loweredText.contains("clave")
    }
}
