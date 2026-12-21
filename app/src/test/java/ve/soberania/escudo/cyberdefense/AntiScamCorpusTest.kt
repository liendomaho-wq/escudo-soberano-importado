package ve.soberania.escudo.cyberdefense

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import ve.soberania.escudo.domain.heuristic.HeuristicEngine
import ve.soberania.escudo.domain.heuristic.RiskLevel

class AntiScamCorpusTest {

    private val engine = HeuristicEngine()

    @Test
    fun adversarialVenezuelanAndLatamScamsScoreMediumOrHigher() {
        val scams = listOf(
            "BDV: actualice sus datos en https://bdv-actualizacion.tk/login",
            "Banesco informa: actualización de datos obligatoria https://banesco-actualizacion.com/verificar",
            "Pago Móvil: recibiste un pago, confirma en https://pago-movil-alerta.com",
            "Cashea: tienes una cuota vencida y mora pendiente https://cashea-pago-pendiente.com",
            "Sistema Patria: bono activo, ingresa tu clave en https://patria-bono.ml",
            "Por favor dictame el código SMS que te acaba de llegar",
            "Comparte el código de WhatsApp para verificar tu cuenta",
            "Mercantil: entra a https://login.seguro.mercantil.actualizar.xyz/clave",
            "https://xn--bncomer-9wa.com/acceso-banesco",
            "Tu paquete Zoom está retenido: https://bit.ly/zoom-aduana-ve",
            "BBVA Provincial: cuenta bloqueada, verifica aquí https://provincial-desbloqueo.com",
            "Bancamiga token: reenvía el código OTP de 6 dígitos",
            "BNC: verifique sus datos antes de 24 horas https://bnc-actualizar-datos.com",
            "MRW: arancel pendiente, pague en https://mrw-paquete-aduana.com",
            "Binance KYC urgente https://binance-kyc-verify.com/wallet",
            "USDT premio wallet https://usdt-premio-wallet.com",
            "Domesa envío pendiente https://tinyurl.com/domesa-pago",
            "Tealca paquete retenido https://cutt.ly/tealca-ve",
            "Clave dinámica BDV requerida https://bdv-clave-dinamica.com",
            "Carnet de la patria: actualiza tu clave https://carnet-patria-clave.com",
            "https://banesco.com.seguridad-clientes.top/login",
            "https://www.bancodevenezuela.com.verificar.cfd/datos",
            "Urgente: tu cuenta bancaria ha sido suspendida. Dicta el código SMS",
            "https://xn--pple-43d.com/soporte",
            "Enlace ofuscado https://banesco.com@198.51.100.77/verificar",
            "Cashea mora: paga hoy o se suspende tu línea https://cashea-mora.gq",
            "Saime cita urgente: verifique sus datos en https://saime-cita-urgente.com"
        )

        assertTrue("El corpus adversarial debe tener al menos 25 casos", scams.size >= 25)
        scams.forEach { sample ->
            val result = engine.analyze(sample)
            assertTrue(
                "Debía marcar riesgo Medio/Alto/Crítico: $sample (score=${result.score}, ${result.riskLevel})",
                result.riskLevel == RiskLevel.MEDIO || result.riskLevel == RiskLevel.CRITICO
            )
            assertTrue(result.score >= 30)
        }
    }

    @Test
    fun legitimateBankAndSpanishUrlsStayLowRisk() {
        val legitimate = listOf(
            "https://www.banesco.com/",
            "https://www.bancodevenezuela.com/",
            "https://www.mercantilbanco.com/",
            "https://www.provincial.com/",
            "https://www.bnc.com.ve/",
            "https://www.bancamiga.com/",
            "https://patria.org.ve/",
            "https://www.zoom.red/",
            "https://www.mrw.com.ve/",
            "https://www.binance.com/",
            "https://información.gob.ve/españa",
            "https://es.wikipedia.org/wiki/Ciberseguridad",
            "https://d111111abcdef8.cloudfront.net/app.js",
            "Tu banco informa el horario de atención de mañana en sucursales."
        )

        legitimate.forEach { sample ->
            val result = engine.analyze(sample)
            assertEquals(
                "Falso positivo en contenido legítimo: $sample findings=${result.findings}",
                RiskLevel.BAJO,
                result.riskLevel
            )
        }
    }
}
