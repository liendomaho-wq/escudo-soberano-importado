package ve.soberania.escudo.domain.idn

import java.net.IDN
import java.util.Locale

/**
 * Distinguishes legitimate Spanish/Latin IDN (ñ, acentos) from suspicious Punycode
 * and mixed-script homographs. Used by DNS policy and the anti-scam engine.
 */
object IdnSafety {

    private val SPANISH_LATIN_DIACRITICS = setOf(
        'á', 'é', 'í', 'ó', 'ú', 'ü', 'ñ',
        'Á', 'É', 'Í', 'Ó', 'Ú', 'Ü', 'Ñ'
    )

    fun containsPunycode(domain: String): Boolean {
        val normalized = domain.trim().lowercase(Locale.ROOT)
        return normalized.startsWith("xn--") || normalized.contains(".xn--")
    }

    fun toUnicodeDomain(domain: String): String {
        val clean = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (clean.isEmpty()) return clean
        return runCatching { IDN.toUnicode(clean, IDN.ALLOW_UNASSIGNED) }
            .getOrDefault(clean)
            .lowercase(Locale.ROOT)
    }

    /**
     * True when the domain uses Punycode or non-ASCII letters that are not
     * ordinary Spanish Latin orthography.
     */
    fun isSuspiciousIdnOrHomograph(domain: String): Boolean {
        val unicode = toUnicodeDomain(domain)
        if (hasNonLatinLetters(unicode)) return true
        if (hasDisallowedLatinDiacritics(unicode)) return true
        return false
    }

    fun isLegitimateSpanishOrAsciiDomain(domain: String): Boolean {
        return !isSuspiciousIdnOrHomograph(domain)
    }

    fun hasNonLatinLetters(text: String): Boolean {
        for (ch in text) {
            if (!ch.isLetter()) continue
            val block = Character.UnicodeBlock.of(ch)
            val latin = block == Character.UnicodeBlock.BASIC_LATIN ||
                block == Character.UnicodeBlock.LATIN_1_SUPPLEMENT ||
                block == Character.UnicodeBlock.LATIN_EXTENDED_A ||
                block == Character.UnicodeBlock.LATIN_EXTENDED_B
            if (!latin) return true
        }
        return false
    }

    fun hasDisallowedLatinDiacritics(text: String): Boolean {
        for (ch in text) {
            if (!ch.isLetter()) continue
            val block = Character.UnicodeBlock.of(ch)
            if (block == Character.UnicodeBlock.BASIC_LATIN) continue
            if (ch in SPANISH_LATIN_DIACRITICS) continue
            if (block == Character.UnicodeBlock.LATIN_1_SUPPLEMENT ||
                block == Character.UnicodeBlock.LATIN_EXTENDED_A ||
                block == Character.UnicodeBlock.LATIN_EXTENDED_B
            ) {
                return true
            }
        }
        return false
    }
}
