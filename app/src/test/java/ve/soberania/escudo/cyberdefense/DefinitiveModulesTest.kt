package ve.soberania.escudo.cyberdefense

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import ve.soberania.escudo.data.local.EscudoDatabase
import ve.soberania.escudo.domain.audit.AppPermissionSnapshot
import ve.soberania.escudo.domain.audit.AppRiskScorer
import ve.soberania.escudo.domain.blocklist.BlocklistCategory
import ve.soberania.escudo.domain.blocklist.BlocklistIndex
import ve.soberania.escudo.domain.blocklist.DefaultBlocklistSeeder
import ve.soberania.escudo.domain.context.ContextManager
import ve.soberania.escudo.domain.integrity.FileIntegrityVerifier
import ve.soberania.escudo.domain.model.SecurityProfile
import ve.soberania.escudo.domain.panic.PanicModeController
import ve.soberania.escudo.domain.posture.SecurityIndexCalculator
import ve.soberania.escudo.domain.posture.SecurityIndexInput
import kotlin.system.measureNanoTime

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class DefinitiveModulesTest {

    @Test
    fun spywareScorerFlagsBankingTrojanOtpAndStalkerwareButNotBenignApps() {
        val banking = AppRiskScorer.score(
            AppPermissionSnapshot(
                packageName = "com.evil.bankbot",
                appLabel = "Actualizacion Banco",
                permissions = setOf(
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.INTERNET"
                ),
                installerPackage = null,
                isSystemApp = false,
                hasAccessibilityService = true
            )
        )
        assertTrue(banking.score >= 45)
        assertTrue(banking.findings.any { it.pattern == "BANKING_TROJAN" })

        val otp = AppRiskScorer.score(
            AppPermissionSnapshot(
                packageName = "com.evil.otp",
                appLabel = "Mensajes Plus",
                permissions = setOf(
                    "android.permission.RECEIVE_SMS",
                    "android.permission.READ_SMS",
                    "android.permission.INTERNET"
                ),
                installerPackage = "com.android.vending",
                isSystemApp = false
            )
        )
        assertTrue(otp.findings.any { it.pattern == "OTP_STEALER" })
        assertTrue(otp.score >= 35)

        val stalker = AppRiskScorer.score(
            AppPermissionSnapshot(
                packageName = "com.evil.track",
                appLabel = "Family Care",
                permissions = setOf(
                    "android.permission.READ_CALL_LOG",
                    "android.permission.READ_CONTACTS",
                    "android.permission.ACCESS_FINE_LOCATION",
                    "android.permission.RECORD_AUDIO"
                ),
                installerPackage = null,
                isSystemApp = false
            )
        )
        assertTrue(stalker.findings.any { it.pattern == "STALKERWARE" })
        assertTrue(stalker.score >= 40)

        val calculator = AppRiskScorer.score(
            AppPermissionSnapshot(
                packageName = "com.android.calculator2",
                appLabel = "Calculadora",
                permissions = emptySet(),
                installerPackage = "com.android.vending",
                isSystemApp = false
            )
        )
        assertEquals(0, calculator.score)

        val notes = AppRiskScorer.score(
            AppPermissionSnapshot(
                packageName = "com.simple.notes",
                appLabel = "Notas",
                permissions = setOf("android.permission.INTERNET"),
                installerPackage = "com.android.vending",
                isSystemApp = false
            )
        )
        assertEquals(0, notes.score)
    }

    @Test
    fun securityIndexPenalizesOpenWifiAdbAndMissingLockscreen() {
        val weak = SecurityIndexCalculator.compute(
            SecurityIndexInput(
                openWifi = true,
                httpProxyDetected = true,
                privateDnsOrDohRisk = true,
                adbEnabled = true,
                lockScreenSecure = false,
                biometricOrCredentialReady = false,
                firewallActive = false,
                defaultBlocklistEnabled = false
            )
        )
        assertTrue(weak.score <= 40)
        assertEquals("Crítico", weak.label)

        val hardened = SecurityIndexCalculator.compute(
            SecurityIndexInput(
                openWifi = false,
                httpProxyDetected = false,
                privateDnsOrDohRisk = false,
                adbEnabled = false,
                lockScreenSecure = true,
                biometricOrCredentialReady = true,
                firewallActive = true,
                defaultBlocklistEnabled = true
            )
        )
        assertEquals(100, hardened.score)
        assertEquals("Sólido", hardened.label)
    }

    @Test
    fun categorizedBlocklistLoadsTwoThousandDomainsAndHonorsToggles() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        context.getSharedPreferences("escudo_firewall_prefs", Context.MODE_PRIVATE).edit().clear().commit()
        val db = Room.inMemoryDatabaseBuilder(context, EscudoDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val index = BlocklistIndex()
            val seeder = DefaultBlocklistSeeder(context, db.blockedDomainDao(), index)
            val bundled = seeder.loadBundledDomains()
            assertTrue(bundled.size >= 2000)
            BlocklistCategory.entries.forEach { category ->
                assertTrue(seeder.loadAssetDomains(category.assetName).isNotEmpty())
            }
            seeder.seedIfNeeded()
            val adsDomain = seeder.loadAssetDomains(BlocklistCategory.ADS.assetName).first()
            assertTrue(index.isAnyBlocked(listOf(adsDomain)))

            seeder.setCategoryEnabled(BlocklistCategory.ADS, false)
            assertFalse(index.isAnyBlocked(listOf(adsDomain)))

            seeder.setCategoryEnabled(BlocklistCategory.ADS, true)
            assertTrue(index.isAnyBlocked(listOf(adsDomain)))

            val elapsedNs = measureNanoTime {
                repeat(20_000) {
                    index.isAnyBlocked(listOf(adsDomain, "no-existe.example"))
                }
            }
            assertTrue("La búsqueda indexada debe ser rápida", elapsedNs < 2_000_000_000L)
        } finally {
            db.close()
        }
    }

    @Test
    fun panicModeSwitchesToTotalIsolationAndLocksVault() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, EscudoDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val manager = ContextManager(
                context = context,
                blockedDomainDao = db.blockedDomainDao(),
                whitelistDao = db.whitelistDao(),
                autoLoadFromStore = false
            )
            manager.setProfile(SecurityProfile.STANDARD)
            var locked = false
            val panic = PanicModeController(manager) { locked = true }
            val profile = panic.activate()
            assertEquals(SecurityProfile.TOTAL_ISOLATION, profile)
            assertTrue(locked)
            assertEquals(SecurityProfile.TOTAL_ISOLATION, manager.awaitLoadedProfile())
        } finally {
            db.close()
        }
    }

    @Test
    fun sha256VerifierDetectsOneByteTamper() {
        val original = "APK-ORIGINAL-BYTES".toByteArray()
        val expected = FileIntegrityVerifier.sha256Hex(original)
        val match = FileIntegrityVerifier.verify(original, expected)
        assertEquals(true, match.matchesExpected)

        val tampered = original.copyOf()
        tampered[0] = (tampered[0].toInt() xor 0x01).toByte()
        val mismatch = FileIntegrityVerifier.verify(tampered, expected)
        assertEquals(false, mismatch.matchesExpected)
        assertTrue(mismatch.sha256Hex != expected)
    }
}
