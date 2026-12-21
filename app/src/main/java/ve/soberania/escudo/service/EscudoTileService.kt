package ve.soberania.escudo.service

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import ve.soberania.escudo.domain.model.FirewallStatus

class EscudoTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val active = VpnFirewallService.firewallStatus.value == FirewallStatus.ACTIVE
        if (active) {
            val stop = Intent(this, VpnFirewallService::class.java).apply {
                action = VpnFirewallService.ACTION_STOP_FIREWALL
            }
            startService(stop)
        } else {
            if (VpnService.prepare(this) != null) {
                val launch = packageManager.getLaunchIntentForPackage(packageName)
                if (launch != null) {
                    launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                        startActivityAndCollapse(launch)
                    } else {
                        @Suppress("DEPRECATION")
                        startActivityAndCollapse(launch)
                    }
                }
                return
            }
            val start = Intent(this, VpnFirewallService::class.java).apply {
                action = VpnFirewallService.ACTION_START_FIREWALL
            }
            ContextCompat.startForegroundService(this, start)
        }
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val active = VpnFirewallService.firewallStatus.value == FirewallStatus.ACTIVE ||
            FirewallRuntimeStore.isProtectionEnabled(this)
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = if (active) "Escudo activo" else "Escudo en espera"
        tile.updateTile()
    }
}
