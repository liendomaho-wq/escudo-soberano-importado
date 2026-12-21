package ve.soberania.escudo.service

import android.content.Context

object FirewallRuntimeStore {

    fun setProtectionEnabled(context: Context, enabled: Boolean) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_PROTECTION_ENABLED, enabled)
            .apply()
    }

    fun isProtectionEnabled(context: Context): Boolean {
        return context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_PROTECTION_ENABLED, false)
    }

    private const val PREFS_NAME = "escudo_firewall_prefs"
    private const val KEY_PROTECTION_ENABLED = "protection_enabled"
}
