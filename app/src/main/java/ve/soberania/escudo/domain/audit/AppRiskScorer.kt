package ve.soberania.escudo.domain.audit

data class AppPermissionSnapshot(
    val packageName: String,
    val appLabel: String,
    val permissions: Set<String>,
    val installerPackage: String?,
    val isSystemApp: Boolean,
    val hasAccessibilityService: Boolean = false,
    val hasDeviceAdmin: Boolean = false,
    val hasLauncherActivity: Boolean = true,
    val apkSha256: String? = null
)

data class AppRiskFinding(
    val pattern: String,
    val severity: String,
    val points: Int,
    val explanation: String
)

data class AppRiskScore(
    val packageName: String,
    val appLabel: String,
    val score: Int,
    val riskLabel: String,
    val findings: List<AppRiskFinding>,
    val sideloaded: Boolean
)

object AppRiskScorer {

    private val PLAY_INSTALLERS = setOf(
        "com.android.vending",
        "com.google.android.feedback",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.samsung.android.packageinstaller"
    )

    fun score(
        snapshot: AppPermissionSnapshot,
        signatures: MalwareSignatureTable = MalwareSignatureTable()
    ): AppRiskScore {
        if (snapshot.isSystemApp) {
            return AppRiskScore(
                packageName = snapshot.packageName,
                appLabel = snapshot.appLabel,
                score = 0,
                riskLabel = "Sistema",
                findings = emptyList(),
                sideloaded = false
            )
        }

        val perms = snapshot.permissions
        val findings = mutableListOf<AppRiskFinding>()

        val overlay = "android.permission.SYSTEM_ALERT_WINDOW" in perms
        if (snapshot.hasAccessibilityService && overlay) {
            findings += AppRiskFinding(
                pattern = "BANKING_TROJAN",
                severity = "CRITICO",
                points = 45,
                explanation = "Combina servicio de accesibilidad y superposición de pantalla. Ese patrón se usa en troyanos bancarios para leer y pulsar sobre tu banca."
            )
        }

        val readsSms = "android.permission.READ_SMS" in perms ||
            "android.permission.RECEIVE_SMS" in perms
        val internet = "android.permission.INTERNET" in perms
        if (readsSms && internet) {
            findings += AppRiskFinding(
                pattern = "OTP_STEALER",
                severity = "CRITICO",
                points = 35,
                explanation = "Puede leer o recibir SMS y además conectarse a Internet. Así se roban códigos OTP de bancos y WhatsApp."
            )
        }

        val boot = "android.permission.RECEIVE_BOOT_COMPLETED" in perms
        if (snapshot.hasDeviceAdmin && boot) {
            findings += AppRiskFinding(
                pattern = "PERSISTENCE",
                severity = "ALTO",
                points = 30,
                explanation = "Es administrador del dispositivo y se inicia al encender el teléfono. Eso facilita persistencia o ransomware."
            )
        }

        val callLog = "android.permission.READ_CALL_LOG" in perms
        val contacts = "android.permission.READ_CONTACTS" in perms
        val location = "android.permission.ACCESS_FINE_LOCATION" in perms
        val micOrCam = "android.permission.RECORD_AUDIO" in perms ||
            "android.permission.CAMERA" in perms
        if (callLog && contacts && location && micOrCam) {
            findings += AppRiskFinding(
                pattern = "STALKERWARE",
                severity = "CRITICO",
                points = 40,
                explanation = "Puede leer llamadas, contactos, ubicación precisa y micrófono o cámara. Esa combinación es típica de stalkerware."
            )
        }

        val overlayOrNetOrBoot = overlay || internet || boot
        val blankLabel = snapshot.appLabel.isBlank() || snapshot.appLabel == snapshot.packageName
        if (!snapshot.hasLauncherActivity && overlayOrNetOrBoot) {
            findings += AppRiskFinding(
                pattern = "GHOST_APP",
                severity = "CRITICO",
                points = 40,
                explanation = "Es una app fantasma: no tiene icono en el escritorio y pide superposición, Internet o arranque automático. Así se esconde el adware en muchos Xiaomi, Tecno, Infinix y Samsung."
            )
        } else if (blankLabel && overlayOrNetOrBoot) {
            findings += AppRiskFinding(
                pattern = "GHOST_APP",
                severity = "ALTO",
                points = 30,
                explanation = "La app tiene un nombre vacío o sospechoso y pide permisos de adware. Revisa si realmente la instalaste."
            )
        }

        signatures.match(snapshot.apkSha256)?.let { hit ->
            findings += AppRiskFinding(
                pattern = "KNOWN_SIGNATURE",
                severity = "CRITICO",
                points = 50,
                explanation = "El SHA-256 del APK coincide con la firma local ${hit.family} / ${hit.name}."
            )
        }

        val sideloaded = isSideloaded(snapshot.installerPackage)
        val sensitive = overlay || readsSms || callLog || contacts || location || micOrCam ||
            snapshot.hasAccessibilityService || snapshot.hasDeviceAdmin
        if (sideloaded && sensitive) {
            findings += AppRiskFinding(
                pattern = "SIDELOAD_SENSITIVE",
                severity = "MEDIO",
                points = 20,
                explanation = "No proviene de una tienda conocida y pide permisos sensibles. Conviene revisar de dónde salió el APK."
            )
        }

        val score = findings.sumOf { it.points }.coerceIn(0, 100)
        val riskLabel = when {
            score >= 70 -> "Crítico"
            score >= 40 -> "Alto"
            score >= 20 -> "Medio"
            else -> "Bajo"
        }
        return AppRiskScore(
            packageName = snapshot.packageName,
            appLabel = snapshot.appLabel,
            score = score,
            riskLabel = riskLabel,
            findings = findings,
            sideloaded = sideloaded
        )
    }

    fun isSideloaded(installerPackage: String?): Boolean {
        if (installerPackage.isNullOrBlank()) return true
        return installerPackage !in PLAY_INSTALLERS
    }
}
