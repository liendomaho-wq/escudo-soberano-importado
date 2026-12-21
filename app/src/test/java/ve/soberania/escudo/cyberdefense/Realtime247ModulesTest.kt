package ve.soberania.escudo.cyberdefense

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import ve.soberania.escudo.domain.audit.AppPermissionSnapshot
import ve.soberania.escudo.domain.audit.AppRiskScorer
import ve.soberania.escudo.domain.audit.MalwareSignature
import ve.soberania.escudo.domain.audit.MalwareSignatureTable
import ve.soberania.escudo.domain.audit.PackageInstallAlertEvaluator
import ve.soberania.escudo.domain.blocklist.BlocklistCategory
import ve.soberania.escudo.domain.blocklist.BlocklistIndex
import ve.soberania.escudo.domain.firewall.PerAppFirewallPolicy
import ve.soberania.escudo.domain.heuristic.RiskLevel
import ve.soberania.escudo.domain.notify.NotificationScamFilter
import ve.soberania.escudo.domain.qr.QrSafetyEvaluator
import ve.soberania.escudo.domain.qr.QrVerdict
import ve.soberania.escudo.security.PerAppFirewallStore

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class Realtime247ModulesTest {

    @Test
    fun ghostAppWithoutLauncherAndOverlayInternetIsHighOrCritical() {
        val ghost = AppRiskScorer.score(
            AppPermissionSnapshot(
                packageName = "com.hidden.adware",
                appLabel = " ",
                permissions = setOf(
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.INTERNET",
                    "android.permission.RECEIVE_BOOT_COMPLETED"
                ),
                installerPackage = null,
                isSystemApp = false,
                hasLauncherActivity = false
            )
        )
        assertTrue(ghost.findings.any { it.pattern == "GHOST_APP" })
        assertTrue(ghost.score >= 40)
        assertTrue(ghost.riskLabel == "Alto" || ghost.riskLabel == "Crítico")
    }

    @Test
    fun sha256MalwareSignatureHitIsFlagged() {
        val hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        val table = MalwareSignatureTable(
            listOf(MalwareSignature(hash, "ADWARE", "HiddenDropper"))
        )
        val scored = AppRiskScorer.score(
            AppPermissionSnapshot(
                packageName = "com.dropper.sample",
                appLabel = "Actualizador",
                permissions = setOf("android.permission.INTERNET"),
                installerPackage = null,
                isSystemApp = false,
                apkSha256 = hash
            ),
            signatures = table
        )
        assertTrue(scored.findings.any { it.pattern == "KNOWN_SIGNATURE" })
        assertTrue(scored.score >= 50)
    }

    @Test
    fun packageAddedSideloadedBankingTrojanAlertsWhilePlayStoreBenignDoesNot() {
        val trojan = PackageInstallAlertEvaluator.evaluate(
            AppPermissionSnapshot(
                packageName = "com.evil.bankbot",
                appLabel = "Seguridad Banco",
                permissions = setOf(
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.RECEIVE_SMS",
                    "android.permission.INTERNET"
                ),
                installerPackage = null,
                isSystemApp = false,
                hasAccessibilityService = true
            )
        )
        assertTrue(trojan.shouldAlert)

        val benign = PackageInstallAlertEvaluator.evaluate(
            AppPermissionSnapshot(
                packageName = "com.whatsapp",
                appLabel = "WhatsApp",
                permissions = setOf("android.permission.INTERNET"),
                installerPackage = "com.android.vending",
                isSystemApp = false,
                hasLauncherActivity = true
            )
        )
        assertFalse(benign.shouldAlert)
    }

    @Test
    fun notificationScamFilterAlertsCicpcAndFarmatodoButNotFamilyChatAndKeepsNoRawText() {
        val filter = NotificationScamFilter()
        val cicpc = filter.evaluate(
            packageName = "com.whatsapp",
            title = "CICPC",
            text = "Somos del CICPC, dictame el código de WhatsApp para verificar tu cuenta"
        )
        assertTrue(cicpc.shouldAlert)
        assertTrue(cicpc.riskLevel == RiskLevel.MEDIO || cicpc.riskLevel == RiskLevel.CRITICO)

        val raffle = filter.evaluate(
            packageName = "com.google.android.apps.messaging",
            title = "Farmatodo",
            text = "Farmatodo sorteo: ganaste un premio, reclama tu premio en el enlace"
        )
        assertTrue(raffle.shouldAlert)

        val family = filter.evaluate(
            packageName = "com.whatsapp",
            title = "Mamá",
            text = "Hola hijo, ya llegué a casa. Te quiero."
        )
        assertFalse(family.shouldAlert)

        val serialized = cicpc.toString()
        assertFalse(serialized.contains("dictame el código"))
        assertTrue(cicpc.ruleIds.isNotEmpty())
        assertEquals("com.whatsapp", cicpc.sourcePackage)
    }

    @Test
    fun safeQrEvaluatorBlocksPhishingTkAndAllowsLegitimateHttps() {
        val index = BlocklistIndex()
        index.replaceCategory(BlocklistCategory.PHISHING, setOf("multa-transito-falsa.tk"))
        val evaluator = QrSafetyEvaluator(blocklistIndex = index)

        val danger = evaluator.evaluate("https://multa-transito-falsa.tk/pagar")
        assertEquals(QrVerdict.DANGER, danger.verdict)
        assertEquals("https://multa-transito-falsa.tk/pagar", danger.destinationUrl)

        val safe = evaluator.evaluate("https://www.banesco.com/")
        assertEquals(QrVerdict.SAFE, safe.verdict)
    }

    @Test
    fun perAppFirewallPolicyPersistsBlockedPackages() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val store = PerAppFirewallStore(context)
        store.setBlocked("com.suspicious.adware", true)
        store.setBlocked("com.chat.ok", false)

        val reloaded = PerAppFirewallStore(context).load()
        assertTrue(reloaded.isBlocked("com.suspicious.adware"))
        assertFalse(reloaded.isBlocked("com.chat.ok"))
        assertTrue(reloaded.isKillSwitchActive())

        val roundTrip = PerAppFirewallPolicy.deserialize(reloaded.serialize())
        assertTrue(roundTrip.isBlocked("com.suspicious.adware"))
    }
}
