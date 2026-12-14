package ve.soberania.escudo.domain.model

enum class SecurityProfile(
    val codeName: String,
    val displayName: String,
    val shortDescription: String
) {
    STANDARD(
        codeName = "STANDARD",
        displayName = "Cotidiano",
        shortDescription = "Bloqueo estándar de phishing, malware y rastreadores conocidos en la base local; permite consultas DNS legítimas."
    ),
    PUBLIC_TRANSIT(
        codeName = "PUBLIC_TRANSIT",
        displayName = "Tránsito / Red Pública",
        shortDescription = "Endurecimiento alto para Wi-Fi públicas: bloquea listas negras, TLDs de alto riesgo, telemetría agresiva y dominios no verificados."
    ),
    TOTAL_ISOLATION(
        codeName = "TOTAL_ISOLATION",
        displayName = "Aislamiento Total",
        shortDescription = "Cierre perimetral extremo: bloquea todas las resoluciones DNS externas salvo los dominios autorizados en tu Lista Blanca."
    );

    companion object {
        fun fromCodeName(raw: String?): SecurityProfile {
            return entries.firstOrNull { it.codeName == raw } ?: STANDARD
        }
    }
}
