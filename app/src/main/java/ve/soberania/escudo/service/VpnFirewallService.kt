package ve.soberania.escudo.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import ve.soberania.escudo.MainActivity
import ve.soberania.escudo.R
import ve.soberania.escudo.domain.model.FirewallStatus

class VpnFirewallService : VpnService() {

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_STOP_FIREWALL -> {
                stopFirewallInternal()
                START_NOT_STICKY
            }
            ACTION_START_FIREWALL -> {
                startForegroundWithStatus()
                _firewallStatus.value = FirewallStatus.ACTIVE
                START_STICKY
            }
            else -> START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        _firewallStatus.value = FirewallStatus.REVOKED
        stopFirewallInternal()
        super.onRevoke()
    }

    override fun onDestroy() {
        _firewallStatus.value = FirewallStatus.STANDBY
        super.onDestroy()
    }

    private fun startForegroundWithStatus() {
        val notification = buildStatusNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopFirewallInternal() {
        _firewallStatus.value = FirewallStatus.STANDBY
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun ensureNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val existing = manager.getNotificationChannel(CHANNEL_ID)
        if (existing == null) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_notification_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.vpn_notification_channel_desc)
                setShowBadge(false)
            }
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildStatusNotification(): Notification {
        val launchIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.escudo_title))
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(pendingIntent)
            .build()
    }

    companion object {
        const val ACTION_START_FIREWALL = "ve.soberania.escudo.action.START_FIREWALL"
        const val ACTION_STOP_FIREWALL = "ve.soberania.escudo.action.STOP_FIREWALL"
        private const val CHANNEL_ID = "escudo_vpn_firewall_channel"
        private const val NOTIFICATION_ID = 1001

        private val _firewallStatus = MutableStateFlow(FirewallStatus.STANDBY)
        val firewallStatus: StateFlow<FirewallStatus> = _firewallStatus.asStateFlow()
    }
}
