package ve.soberania.escudo.security

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.os.Build
import android.provider.Settings

data class DnsBypassAssessment(
    val privateDnsActive: Boolean,
    val privateDnsMode: String,
    val privateDnsHostname: String?,
    val ipv6Present: Boolean,
    val shouldWarn: Boolean,
    val title: String,
    val body: String,
    val guidance: String
)

class DnsBypassDetector(private val context: Context) {

    fun assess(): DnsBypassAssessment {
        val appContext = context.applicationContext
        val mode = readPrivateDnsMode(appContext)
        val hostnameFromSettings = readPrivateDnsSpecifier(appContext)
        val link = activeLinkProperties(appContext)

        val privateDnsActive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            link?.isPrivateDnsActive == true || mode == MODE_HOSTNAME || mode == MODE_OPPORTUNISTIC
        } else {
            false
        }
        val hostname = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            link?.privateDnsServerName ?: hostnameFromSettings
        } else {
            hostnameFromSettings
        }
        val ipv6Present = link?.linkAddresses?.any { address ->
            val inet = address.address
            inet != null && inet.address.size == 16 && !inet.isLoopbackAddress && !inet.isLinkLocalAddress
        } == true

        val shouldWarn = privateDnsActive || ipv6Present
        val title = when {
            privateDnsActive && ipv6Present -> "El filtro DNS puede estar siendo evadido"
            privateDnsActive -> "DNS privado de Android puede saltarse el filtro"
            ipv6Present -> "Hay riesgo de consultas DNS fuera del filtro"
            else -> "Filtro DNS local sin indicios de evasión"
        }
        val body = buildString {
            if (privateDnsActive) {
                append("Android tiene DNS privado activo")
                if (!hostname.isNullOrBlank()) {
                    append(" ($hostname)")
                }
                append(". Ese canal cifra las consultas y puede enviarlas fuera del cortafuegos local. ")
            }
            if (ipv6Present) {
                append("La red actual tiene IPv6. Algunos teléfonos o navegadores pueden resolver nombres por IPv6 o DNS cifrado del navegador (DoH) sin pasar por el filtro. ")
            }
            if (!shouldWarn) {
                append("No se detectó DNS privado ni IPv6 en la red activa. Aun así, Chrome u otros navegadores pueden usar DNS cifrado propio.")
            }
        }.trim()
        val guidance = "Para máxima protección: Ajustes → Red e Internet → DNS privado → Desactivado. " +
            "En Chrome: Ajustes → Privacidad y seguridad → Usar DNS seguro → Desactivado. " +
            "Si puedes, desactiva IPv6 en la red Wi-Fi que uses o prefiere datos móviles mientras el Escudo esté activo."

        return DnsBypassAssessment(
            privateDnsActive = privateDnsActive,
            privateDnsMode = mode,
            privateDnsHostname = hostname,
            ipv6Present = ipv6Present,
            shouldWarn = shouldWarn,
            title = title,
            body = body,
            guidance = guidance
        )
    }

    private fun activeLinkProperties(context: Context): LinkProperties? {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val network = cm.activeNetwork ?: return null
        return cm.getLinkProperties(network)
    }

    private fun readPrivateDnsMode(context: Context): String {
        return runCatching {
            Settings.Global.getString(context.contentResolver, PRIVATE_DNS_MODE) ?: MODE_OFF
        }.getOrDefault(MODE_OFF)
    }

    private fun readPrivateDnsSpecifier(context: Context): String? {
        return runCatching {
            Settings.Global.getString(context.contentResolver, PRIVATE_DNS_SPECIFIER)
        }.getOrNull()
    }

    companion object {
        private const val PRIVATE_DNS_MODE = "private_dns_mode"
        private const val PRIVATE_DNS_SPECIFIER = "private_dns_specifier"
        const val MODE_OFF = "off"
        const val MODE_OPPORTUNISTIC = "opportunistic"
        const val MODE_HOSTNAME = "hostname"
    }
}
