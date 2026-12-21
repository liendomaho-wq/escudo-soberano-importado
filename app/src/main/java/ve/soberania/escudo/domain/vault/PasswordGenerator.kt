package ve.soberania.escudo.domain.vault

import java.security.SecureRandom

object PasswordGenerator {

    private const val LOWER = "abcdefghijkmnopqrstuvwxyz"
    private const val UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    private const val DIGITS = "23456789"
    private const val SYMBOLS = "!@#$%&*+-_=?"
    private const val ALL = LOWER + UPPER + DIGITS + SYMBOLS

    fun generate(length: Int = 20, random: SecureRandom = SecureRandom()): String {
        val size = length.coerceIn(12, 64)
        val chars = CharArray(size)
        chars[0] = LOWER[random.nextInt(LOWER.length)]
        chars[1] = UPPER[random.nextInt(UPPER.length)]
        chars[2] = DIGITS[random.nextInt(DIGITS.length)]
        chars[3] = SYMBOLS[random.nextInt(SYMBOLS.length)]
        for (i in 4 until size) {
            chars[i] = ALL[random.nextInt(ALL.length)]
        }
        for (i in chars.indices) {
            val j = random.nextInt(chars.size)
            val tmp = chars[i]
            chars[i] = chars[j]
            chars[j] = tmp
        }
        return String(chars)
    }
}
