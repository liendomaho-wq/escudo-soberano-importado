package ve.soberania.escudo.domain

import java.util.Locale

object HostsListParser {

    private val DOMAIN_REGEX = Regex(
        "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
    )

    private val IGNORED_HOSTNAMES = setOf(
        "localhost",
        "localhost.localdomain",
        "local",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-localnet",
        "ip6-mcastprefix",
        "ip6-allnodes",
        "ip6-allrouters",
        "0.0.0.0",
        "127.0.0.1"
    )

    private val HOSTS_PREFIX_IPS = setOf(
        "0.0.0.0",
        "127.0.0.1",
        "::",
        "::1"
    )

    fun parseLine(rawLine: String): String? {
        val withoutComment = rawLine.substringBefore('#').trim()
        if (withoutComment.isEmpty()) return null

        val tokens = withoutComment.split(Regex("\\s+"))
        val candidate = when {
            tokens.size >= 2 && tokens[0] in HOSTS_PREFIX_IPS -> tokens[1]
            tokens.size == 1 -> tokens[0]
            else -> return null
        }

        return normalizeDomain(candidate)
    }

    fun normalizeDomain(rawInput: String): String? {
        val clean = rawInput
            .trim()
            .trimEnd('.')
            .lowercase(Locale.ROOT)

        if (clean.isEmpty() || clean.length > 253) return null
        if (clean in IGNORED_HOSTNAMES) return null
        if (!DOMAIN_REGEX.matches(clean)) return null
        return clean
    }

    fun parseIpv4Bytes(ip: String): ByteArray? {
        val trimmed = ip.trim()
        val parts = trimmed.split('.')
        if (parts.size != 4) return null

        val bytes = ByteArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3) return null
            val num = part.toIntOrNull() ?: return null
            if (num !in 0..255) return null
            bytes[i] = num.toByte()
        }
        return bytes
    }

    fun isValidIpv4Address(ip: String): Boolean = parseIpv4Bytes(ip) != null
}
