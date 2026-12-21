package ve.soberania.escudo.security

import android.content.Context
import ve.soberania.escudo.domain.firewall.PerAppFirewallPolicy

class PerAppFirewallStore(context: Context) {

    private val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun load(): PerAppFirewallPolicy {
        return PerAppFirewallPolicy.deserialize(prefs.getString(KEY_BLOCKED, ""))
    }

    fun setBlocked(packageName: String, blocked: Boolean): PerAppFirewallPolicy {
        val policy = load()
        policy.setBlocked(packageName, blocked)
        prefs.edit().putString(KEY_BLOCKED, policy.serialize()).apply()
        return policy
    }

    fun blockedPackages(): Set<String> = load().blockedPackages()

    companion object {
        private const val PREFS = "escudo_per_app_firewall"
        private const val KEY_BLOCKED = "blocked_packages"
    }
}
