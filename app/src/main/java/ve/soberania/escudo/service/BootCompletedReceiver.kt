package ve.soberania.escudo.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat

class BootCompletedReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_LOCKED_BOOT_COMPLETED &&
            action != Intent.ACTION_MY_PACKAGE_REPLACED
        ) {
            return
        }
        if (!FirewallRuntimeStore.isProtectionEnabled(context)) {
            return
        }
        if (VpnService.prepare(context) != null) {
            return
        }
        val startIntent = Intent(context, VpnFirewallService::class.java).apply {
            this.action = VpnFirewallService.ACTION_START_FIREWALL
        }
        runCatching {
            ContextCompat.startForegroundService(context, startIntent)
        }
    }
}
