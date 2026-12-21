package ve.soberania.escudo.domain.posture

data class SecurityIndexInput(
    val openWifi: Boolean,
    val httpProxyDetected: Boolean,
    val privateDnsOrDohRisk: Boolean,
    val adbEnabled: Boolean,
    val lockScreenSecure: Boolean,
    val biometricOrCredentialReady: Boolean,
    val firewallActive: Boolean,
    val defaultBlocklistEnabled: Boolean
)

data class SecurityIndexItem(
    val id: String,
    val title: String,
    val ok: Boolean,
    val penalty: Int,
    val fixHint: String
)

data class SecurityIndexResult(
    val score: Int,
    val label: String,
    val items: List<SecurityIndexItem>
)

object SecurityIndexCalculator {

    fun compute(input: SecurityIndexInput): SecurityIndexResult {
        val items = listOf(
            SecurityIndexItem(
                id = "wifi",
                title = "Wi-Fi cifrada",
                ok = !input.openWifi,
                penalty = 20,
                fixHint = "Evita redes Wi-Fi abiertas o usa datos móviles mientras te conectas."
            ),
            SecurityIndexItem(
                id = "proxy",
                title = "Sin proxy HTTP sospechoso",
                ok = !input.httpProxyDetected,
                penalty = 15,
                fixHint = "Revisa Ajustes → Wi-Fi → red actual → Proxy y déjalo en Ninguno si no lo configuraste tú."
            ),
            SecurityIndexItem(
                id = "dns",
                title = "DNS sin evasión conocida",
                ok = !input.privateDnsOrDohRisk,
                penalty = 10,
                fixHint = "Desactiva DNS privado y el DNS seguro del navegador para que el filtro local vea las consultas."
            ),
            SecurityIndexItem(
                id = "adb",
                title = "Depuración USB apagada",
                ok = !input.adbEnabled,
                penalty = 15,
                fixHint = "En Opciones de desarrollador, desactiva Depuración USB si no la estás usando."
            ),
            SecurityIndexItem(
                id = "lock",
                title = "Pantalla de bloqueo segura",
                ok = input.lockScreenSecure,
                penalty = 20,
                fixHint = "Configura PIN, patrón o contraseña en Ajustes → Seguridad."
            ),
            SecurityIndexItem(
                id = "bio",
                title = "Huella o credencial lista",
                ok = input.biometricOrCredentialReady,
                penalty = 5,
                fixHint = "Registra una huella o confirma el bloqueo del teléfono para abrir la bóveda."
            ),
            SecurityIndexItem(
                id = "firewall",
                title = "Protección DNS activa",
                ok = input.firewallActive,
                penalty = 10,
                fixHint = "Toca Activar protección en la pantalla Escudo."
            ),
            SecurityIndexItem(
                id = "blocklist",
                title = "Lista de amenazas activa",
                ok = input.defaultBlocklistEnabled,
                penalty = 5,
                fixHint = "Deja activas las categorías de la lista negra profesional."
            )
        )
        val score = (100 - items.filter { !it.ok }.sumOf { it.penalty }).coerceIn(0, 100)
        val label = when {
            score >= 85 -> "Sólido"
            score >= 65 -> "Aceptable"
            score >= 40 -> "Débil"
            else -> "Crítico"
        }
        return SecurityIndexResult(score = score, label = label, items = items)
    }
}
