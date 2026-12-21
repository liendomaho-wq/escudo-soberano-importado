package ve.soberania.escudo.security

import android.app.KeyguardManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings
import ve.soberania.escudo.domain.model.FirewallStatus
import ve.soberania.escudo.domain.posture.SecurityIndexCalculator
import ve.soberania.escudo.domain.posture.SecurityIndexInput
import ve.soberania.escudo.domain.posture.SecurityIndexResult
import ve.soberania.escudo.service.VpnFirewallService

class DevicePostureProbe(private val context: Context) {

    fun computeIndex(
        defaultBlocklistEnabled: Boolean,
        biometricOrCredentialReady: Boolean
    ): SecurityIndexResult {
        val dns = DnsBypassDetector(context).assess()
        val input = SecurityIndexInput(
            openWifi = isOpenWifi(),
            httpProxyDetected = isHttpProxyDetected(),
            privateDnsOrDohRisk = dns.shouldWarn,
            adbEnabled = isAdbEnabled(),
            lockScreenSecure = isLockScreenSecure(),
            biometricOrCredentialReady = biometricOrCredentialReady,
            firewallActive = VpnFirewallService.firewallStatus.value == FirewallStatus.ACTIVE,
            defaultBlocklistEnabled = defaultBlocklistEnabled
        )
        return SecurityIndexCalculator.compute(input)
    }

    fun isOpenWifi(): Boolean {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return false
        val network = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(network) ?: return false
        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val wifiManager = context.applicationContext.getSystemService(WifiManager::class.java)
            val info = wifiManager?.connectionInfo
            val type = runCatching { info?.currentSecurityType }.getOrNull()
            // 0 = open / unknown on recent Android Wi-Fi security type constants
            if (type == 0) return true
        }
        return !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_TRUSTED) &&
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    }

    fun isHttpProxyDetected(): Boolean {
        val host = System.getProperty("http.proxyHost")
        if (!host.isNullOrBlank()) return true
        val globalHost = runCatching {
            Settings.Global.getString(context.contentResolver, Settings.Global.HTTP_PROXY)
        }.getOrNull()
        return !globalHost.isNullOrBlank() && globalHost != ":0"
    }

    fun isAdbEnabled(): Boolean {
        return runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        }.getOrDefault(false)
    }

    fun isLockScreenSecure(): Boolean {
        val keyguard = context.getSystemService(KeyguardManager::class.java) ?: return false
        return keyguard.isDeviceSecure
    }
}
