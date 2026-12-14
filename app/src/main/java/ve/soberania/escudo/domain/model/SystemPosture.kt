package ve.soberania.escudo.domain.model

enum class FirewallStatus {
    STANDBY,
    ACTIVE,
    REVOKED
}

data class SystemPosture(
    val firewallStatus: FirewallStatus = FirewallStatus.STANDBY,
    val isOfflineVerified: Boolean = true,
    val isBiometricStrongReady: Boolean = false,
    val isHardwareKeystoreReady: Boolean = false,
    val activeProfileName: String = "SOBERANO_BASE",
    val auditEventsCount: Int = 0
)
