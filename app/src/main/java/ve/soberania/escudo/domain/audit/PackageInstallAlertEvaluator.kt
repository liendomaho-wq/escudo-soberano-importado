package ve.soberania.escudo.domain.audit

data class PackageInstallAlert(
    val shouldAlert: Boolean,
    val title: String,
    val body: String,
    val score: AppRiskScore
)

object PackageInstallAlertEvaluator {

    fun evaluate(snapshot: AppPermissionSnapshot, signatures: MalwareSignatureTable = MalwareSignatureTable()): PackageInstallAlert {
        val score = AppRiskScorer.score(snapshot, signatures)
        val highRiskPerm = snapshot.hasAccessibilityService ||
            snapshot.hasDeviceAdmin ||
            "android.permission.SYSTEM_ALERT_WINDOW" in snapshot.permissions ||
            "android.permission.READ_SMS" in snapshot.permissions ||
            "android.permission.RECEIVE_SMS" in snapshot.permissions
        val ghost = score.findings.any { it.pattern == "GHOST_APP" }
        val signature = score.findings.any { it.pattern == "KNOWN_SIGNATURE" }
        val sideloadedRisk = score.sideloaded && (highRiskPerm || ghost || signature || score.score >= 40)
        val shouldAlert = !snapshot.isSystemApp && (sideloadedRisk || signature || ghost)
        return PackageInstallAlert(
            shouldAlert = shouldAlert,
            title = if (shouldAlert) "App nueva de riesgo: ${snapshot.appLabel.ifBlank { snapshot.packageName }}" else "",
            body = if (shouldAlert) {
                "Se instaló fuera de Play Store o coincide con un patrón peligroso. Ábrela en Escudo Soberano antes de usarla."
            } else {
                ""
            },
            score = score
        )
    }
}
