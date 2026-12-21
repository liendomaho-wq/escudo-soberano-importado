package ve.soberania.escudo.domain.firewall

data class PerAppFirewallRule(
    val packageName: String,
    val blocked: Boolean
)

class PerAppFirewallPolicy(
    blockedPackages: Collection<String> = emptyList()
) {
    private val blocked = blockedPackages.toMutableSet()

    fun setBlocked(packageName: String, isBlocked: Boolean) {
        if (isBlocked) blocked.add(packageName) else blocked.remove(packageName)
    }

    fun isBlocked(packageName: String): Boolean = packageName in blocked

    fun blockedPackages(): Set<String> = blocked.toSet()

    fun isKillSwitchActive(): Boolean = blocked.isNotEmpty()

    fun snapshot(): List<PerAppFirewallRule> {
        return blocked.sorted().map { PerAppFirewallRule(it, true) }
    }

    fun serialize(): String = blocked.sorted().joinToString("\n")

    companion object {
        fun deserialize(raw: String?): PerAppFirewallPolicy {
            val packages = raw.orEmpty()
                .lineSequence()
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .toList()
            return PerAppFirewallPolicy(packages)
        }
    }
}
