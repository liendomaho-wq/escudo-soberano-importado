package ve.soberania.escudo.security

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.view.accessibility.AccessibilityManager
import ve.soberania.escudo.domain.audit.AppPermissionSnapshot
import ve.soberania.escudo.domain.audit.AppRiskScore
import ve.soberania.escudo.domain.audit.AppRiskScorer
import ve.soberania.escudo.domain.integrity.FileIntegrityVerifier
import java.io.File

data class UserAppListing(
    val packageName: String,
    val appLabel: String
)

class InstalledAppAuditor(
    private val context: Context,
    private val signatureStore: MalwareSignatureStore = MalwareSignatureStore(context)
) {

    fun scanUserApps(): List<AppRiskScore> {
        val signatures = signatureStore.load()
        return userSnapshots().map { snapshot ->
            AppRiskScorer.score(snapshot, signatures)
        }.sortedWith(compareByDescending<AppRiskScore> { it.score }.thenBy { it.appLabel.lowercase() })
    }

    fun listUserApps(): List<UserAppListing> {
        return userSnapshots()
            .map { UserAppListing(it.packageName, it.appLabel.ifBlank { it.packageName }) }
            .sortedBy { it.appLabel.lowercase() }
    }

    private fun userSnapshots(): List<AppPermissionSnapshot> {
        val pm = context.packageManager
        val packages = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            }
        }.getOrDefault(emptyList())

        val accessibilityPackages = enabledAccessibilityPackages()
        val adminPackages = activeAdminPackages()

        return packages.mapNotNull { info ->
            val appInfo = info.applicationInfo ?: return@mapNotNull null
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (isSystem) return@mapNotNull null
            if (info.packageName == context.packageName) return@mapNotNull null
            val label = runCatching { pm.getApplicationLabel(appInfo).toString() }
                .getOrDefault(info.packageName)
            val installer = installerPackage(pm, info.packageName)
            val hash = runCatching {
                File(appInfo.sourceDir).inputStream().use { FileIntegrityVerifier.sha256Hex(it) }
            }.getOrNull()
            AppPermissionSnapshot(
                packageName = info.packageName,
                appLabel = label,
                permissions = info.requestedPermissions?.toSet().orEmpty(),
                installerPackage = installer,
                isSystemApp = false,
                hasAccessibilityService = info.packageName in accessibilityPackages,
                hasDeviceAdmin = info.packageName in adminPackages,
                hasLauncherActivity = pm.getLaunchIntentForPackage(info.packageName) != null,
                apkSha256 = hash
            )
        }
    }

    private fun installerPackage(pm: PackageManager, packageName: String): String? {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName)
            }
        }.getOrNull()
    }

    private fun enabledAccessibilityPackages(): Set<String> {
        val manager = context.getSystemService(AccessibilityManager::class.java) ?: return emptySet()
        return manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .mapNotNull { it.resolveInfo?.serviceInfo?.packageName }
            .toSet()
    }

    private fun activeAdminPackages(): Set<String> {
        val dpm = context.getSystemService(DevicePolicyManager::class.java) ?: return emptySet()
        return dpm.activeAdmins?.map { it.packageName }?.toSet().orEmpty()
    }
}
