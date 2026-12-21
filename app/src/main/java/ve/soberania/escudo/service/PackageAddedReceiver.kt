package ve.soberania.escudo.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import ve.soberania.escudo.EscudoSoberanoApp
import ve.soberania.escudo.domain.audit.AppPermissionSnapshot
import ve.soberania.escudo.domain.audit.PackageInstallAlertEvaluator
import ve.soberania.escudo.domain.integrity.FileIntegrityVerifier
import java.io.File

class PackageAddedReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_PACKAGE_ADDED && action != Intent.ACTION_PACKAGE_REPLACED) return
        val packageName = intent.data?.schemeSpecificPart ?: return
        if (packageName == context.packageName) return

        val pending = goAsync()
        Thread {
            try {
                inspect(context.applicationContext, packageName)
            } finally {
                pending.finish()
            }
        }.start()
    }

    private fun inspect(context: Context, packageName: String) {
        val pm = context.packageManager
        val info = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
            }
        }.getOrNull() ?: return
        val appInfo = info.applicationInfo ?: return
        if ((appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0) return

        val label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(packageName)
        val installer = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName)
            }
        }.getOrNull()
        val hash = runCatching {
            File(appInfo.sourceDir).inputStream().use { FileIntegrityVerifier.sha256Hex(it) }
        }.getOrNull()
        val snapshot = AppPermissionSnapshot(
            packageName = packageName,
            appLabel = label,
            permissions = info.requestedPermissions?.toSet().orEmpty(),
            installerPackage = installer,
            isSystemApp = false,
            hasLauncherActivity = pm.getLaunchIntentForPackage(packageName) != null,
            apkSha256 = hash
        )
        val signatures = (context as? EscudoSoberanoApp)?.container?.malwareSignatureStore?.load()
            ?: ve.soberania.escudo.domain.audit.MalwareSignatureTable()
        val alert = PackageInstallAlertEvaluator.evaluate(snapshot, signatures)
        if (alert.shouldAlert) {
            DefenseAlertNotifier.notifyPackageRisk(context, packageName, alert.title, alert.body)
        }
    }
}
