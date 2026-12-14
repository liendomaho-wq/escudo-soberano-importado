package ve.soberania.escudo

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import ve.soberania.escudo.data.local.BlockedDomainEntity
import ve.soberania.escudo.data.local.DnsLogEntity
import ve.soberania.escudo.data.local.EscudoDatabase
import ve.soberania.escudo.domain.context.ContextManager
import ve.soberania.escudo.domain.context.DnsPolicyEvaluator
import ve.soberania.escudo.domain.model.SecurityProfile
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import ve.soberania.escudo.domain.report.AuditPdfGenerator
import ve.soberania.escudo.domain.report.AuditReportData
import ve.soberania.escudo.domain.report.PdfDocumentWriter
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.OutputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ContextAndAuditPdfTest {

    @Test
    fun standardProfileAllowsLegitimateDomainsAndBlocksBlacklisted() {
        val allowed = DnsPolicyEvaluator.evaluate(
            domain = "ivss.gob.ve",
            profile = SecurityProfile.STANDARD,
            isBlacklisted = false,
            isWhitelisted = false
        )
        assertTrue(allowed.allowed)
        assertEquals(SecurityProfile.STANDARD, allowed.profile)

        val blocked = DnsPolicyEvaluator.evaluate(
            domain = "telemetry.tracker.example",
            profile = SecurityProfile.STANDARD,
            isBlacklisted = true,
            isWhitelisted = false
        )
        assertFalse(blocked.allowed)
        assertEquals(DnsLogEntity.CATEGORY_TRACKER, blocked.threatCategory)
        assertEquals(DnsLogEntity.SEVERITY_MEDIUM, blocked.severity)
    }

    @Test
    fun publicTransitProfileHardensTldsTelemetryAndElevatesSeverity() {
        // High-risk TLD not in whitelist -> blocked with ELEVATED severity
        val riskyTld = DnsPolicyEvaluator.evaluate(
            domain = "portal-descargas.xyz",
            profile = SecurityProfile.PUBLIC_TRANSIT,
            isBlacklisted = false,
            isWhitelisted = false
        )
        assertFalse(riskyTld.allowed)
        assertEquals(DnsLogEntity.CATEGORY_PUBLIC_TRANSIT, riskyTld.threatCategory)
        assertEquals(DnsLogEntity.SEVERITY_ELEVATED, riskyTld.severity)

        // Same high-risk TLD explicitly verified in local whitelist -> allowed
        val whitelistedRiskyTld = DnsPolicyEvaluator.evaluate(
            domain = "portal-descargas.xyz",
            profile = SecurityProfile.PUBLIC_TRANSIT,
            isBlacklisted = false,
            isWhitelisted = true
        )
        assertTrue(whitelistedRiskyTld.allowed)

        // Elevated telemetry sensitivity in public Wi-Fi
        val telemetryDomain = DnsPolicyEvaluator.evaluate(
            domain = "metrics.mobile-app.com",
            profile = SecurityProfile.PUBLIC_TRANSIT,
            isBlacklisted = false,
            isWhitelisted = false
        )
        assertFalse(telemetryDomain.allowed)
        assertEquals(DnsLogEntity.CATEGORY_TRACKER, telemetryDomain.threatCategory)
        assertEquals(DnsLogEntity.SEVERITY_ELEVATED, telemetryDomain.severity)

        // Normal unblacklisted domain remains allowed
        val cleanDomain = DnsPolicyEvaluator.evaluate(
            domain = "mincyt.gob.ve",
            profile = SecurityProfile.PUBLIC_TRANSIT,
            isBlacklisted = false,
            isWhitelisted = false
        )
        assertTrue(cleanDomain.allowed)
    }

    @Test
    fun totalIsolationProfileBlocksEverythingExceptWhitelistedNonBlacklistedDomains() {
        val nonWhitelisted = DnsPolicyEvaluator.evaluate(
            domain = "wikipedia.org",
            profile = SecurityProfile.TOTAL_ISOLATION,
            isBlacklisted = false,
            isWhitelisted = false
        )
        assertFalse(nonWhitelisted.allowed)
        assertEquals(DnsLogEntity.CATEGORY_TOTAL_ISOLATION, nonWhitelisted.threatCategory)
        assertEquals(DnsLogEntity.SEVERITY_CRITICAL, nonWhitelisted.severity)

        val whitelisted = DnsPolicyEvaluator.evaluate(
            domain = "mincyt.gob.ve",
            profile = SecurityProfile.TOTAL_ISOLATION,
            isBlacklisted = false,
            isWhitelisted = true
        )
        assertTrue(whitelisted.allowed)

        // Blacklist still wins if a domain is simultaneously blacklisted and whitelisted
        val bothListed = DnsPolicyEvaluator.evaluate(
            domain = "phishing-login.example",
            profile = SecurityProfile.TOTAL_ISOLATION,
            isBlacklisted = true,
            isWhitelisted = true
        )
        assertFalse(bothListed.allowed)
        assertEquals(DnsLogEntity.SEVERITY_CRITICAL, bothListed.severity)
    }

    @Test
    fun contextManagerSwitchesProfilesImmediatelyAndEvaluatesSubdomainsInWhitelist() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val database = Room.inMemoryDatabaseBuilder(context, EscudoDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        val prefsFile = File(context.filesDir, "test_ctx_${System.nanoTime()}.preferences_pb")

        try {
            val dataStore = PreferenceDataStoreFactory.create(
                produceFile = { prefsFile }
            )
            val contextManager = ContextManager(
                context = context,
                blockedDomainDao = database.blockedDomainDao(),
                whitelistDao = database.whitelistDao(),
                dataStore = dataStore
            )

            database.blockedDomainDao().insert(
                BlockedDomainEntity(domain = "evil-tracker.com", source = BlockedDomainEntity.SOURCE_MANUAL)
            )
            val added = contextManager.addWhitelistDomain("mincyt.gob.ve")
            assertTrue(added.isSuccess)

            contextManager.setProfile(SecurityProfile.TOTAL_ISOLATION)
            assertEquals(SecurityProfile.TOTAL_ISOLATION, contextManager.activeProfile.value)

            // Subdomain of whitelisted parent domain is allowed in TOTAL_ISOLATION
            val subAllowed = contextManager.evaluateDnsQuery("portal.mincyt.gob.ve")
            assertTrue(subAllowed.allowed)

            // Unlisted domain is blocked
            val unlistedBlocked = contextManager.evaluateDnsQuery("noticias.ejemplo.org")
            assertFalse(unlistedBlocked.allowed)
            assertEquals(DnsLogEntity.CATEGORY_TOTAL_ISOLATION, unlistedBlocked.threatCategory)

            // Switching back to STANDARD immediately allows unlisted clean domains
            contextManager.setProfile(SecurityProfile.STANDARD)
            assertEquals(SecurityProfile.STANDARD, contextManager.activeProfile.value)
            val standardAllowed = contextManager.evaluateDnsQuery("noticias.ejemplo.org")
            assertTrue(standardAllowed.allowed)
        } finally {
            database.close()
            prefsFile.delete()
        }
    }

    @Test
    fun migration3To4AddsWhitelistAndDnsLogContextColumnsPreservingExistingData() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val dbName = "test_migration_3_4.db"
        context.deleteDatabase(dbName)

        val v3Helper = object : SQLiteOpenHelper(context, dbName, null, 3) {
            override fun onCreate(db: SQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `security_events` (" +
                        "`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                        "`module` TEXT NOT NULL, " +
                        "`summary` TEXT NOT NULL, " +
                        "`severity` TEXT NOT NULL, " +
                        "`createdAtEpochMs` INTEGER NOT NULL)"
                )
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `blocked_domains` (" +
                        "`domain` TEXT NOT NULL, " +
                        "`source` TEXT NOT NULL, " +
                        "`addedAtEpochMs` INTEGER NOT NULL, " +
                        "PRIMARY KEY(`domain`))"
                )
                db.execSQL(
                    "CREATE UNIQUE INDEX IF NOT EXISTS `index_blocked_domains_domain` " +
                        "ON `blocked_domains` (`domain`)"
                )
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `dns_logs` (" +
                        "`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                        "`domain` TEXT NOT NULL, " +
                        "`queryType` TEXT NOT NULL, " +
                        "`action` TEXT NOT NULL, " +
                        "`upstreamDns` TEXT NOT NULL, " +
                        "`timestampEpochMs` INTEGER NOT NULL)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_dns_logs_timestampEpochMs` " +
                        "ON `dns_logs` (`timestampEpochMs`)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_dns_logs_action` " +
                        "ON `dns_logs` (`action`)"
                )
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `vault_items` (" +
                        "`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                        "`category` TEXT NOT NULL, " +
                        "`encryptedPayload` BLOB NOT NULL, " +
                        "`iv` BLOB NOT NULL, " +
                        "`createdAtEpochMs` INTEGER NOT NULL, " +
                        "`updatedAtEpochMs` INTEGER NOT NULL)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_vault_items_category` " +
                        "ON `vault_items` (`category`)"
                )
                db.execSQL(
                    "INSERT INTO `dns_logs` (`domain`, `queryType`, `action`, `upstreamDns`, `timestampEpochMs`) " +
                        "VALUES ('legacy.tracker.net', 'A', 'BLOCKED', 'NXDOMAIN_LOCAL', 1700000000000)"
                )
            }

            override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
        }
        v3Helper.writableDatabase.close()
        v3Helper.close()

        val roomDb = Room.databaseBuilder(context, EscudoDatabase::class.java, dbName)
            .addMigrations(
                EscudoDatabase.MIGRATION_1_2,
                EscudoDatabase.MIGRATION_2_3,
                EscudoDatabase.MIGRATION_3_4
            )
            .allowMainThreadQueries()
            .build()

        try {
            val legacyLogs = roomDb.dnsLogDao().getBlockedLogsSnapshot()
            assertEquals(1, legacyLogs.size)
            assertEquals("legacy.tracker.net", legacyLogs.first().domain)
            assertEquals("STANDARD", legacyLogs.first().activeProfile)

            roomDb.whitelistDao().upsert(
                ve.soberania.escudo.data.local.WhitelistEntity(domain = "soberania.ve")
            )
            assertTrue(roomDb.whitelistDao().isAnyDomainWhitelisted(listOf("soberania.ve")))
        } finally {
            roomDb.close()
            context.deleteDatabase(dbName)
        }
    }

    private class TestCanvasPdfWriter : PdfDocumentWriter {
        val pageLines = mutableListOf<List<String>>()
        private var currentLines = mutableListOf<String>()
        private var currentBitmap: Bitmap? = null
        var closed = false

        override fun beginPage(width: Int, height: Int, pageNumber: Int): Canvas {
            currentLines = mutableListOf("PAGE:$pageNumber:${width}x$height")
            val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
            currentBitmap = bitmap
            return object : Canvas(bitmap) {
                override fun drawText(text: String, x: Float, y: Float, paint: Paint) {
                    super.drawText(text, x, y, paint)
                    currentLines.add(text)
                }
            }
        }

        override fun endPage() {
            pageLines.add(currentLines.toList())
            currentBitmap?.recycle()
            currentBitmap = null
        }

        override fun writeOutput(outputStream: OutputStream) {
            val sb = StringBuilder("%PDF-1.4\n")
            pageLines.forEachIndexed { idx, lines ->
                sb.append("% Page ${idx + 1}\n")
                lines.forEach { line -> sb.append("% ").append(line).append('\n') }
            }
            sb.append("%%EOF\n")
            outputStream.write(sb.toString().toByteArray(Charsets.UTF_8))
        }

        override fun closeDocument() {
            closed = true
        }
    }

    @Test
    fun auditPdfGeneratorProducesMultiPagePdfWithDeterministicSha256() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val createdWriters = mutableListOf<TestCanvasPdfWriter>()
        val generator = AuditPdfGenerator(context) {
            TestCanvasPdfWriter().also { createdWriters.add(it) }
        }

        val incidents = (1..48).map { idx ->
            DnsLogEntity(
                id = idx.toLong(),
                domain = "telemetry-$idx.suspicious.xyz",
                queryType = "A",
                action = DnsLogEntity.ACTION_BLOCKED,
                upstreamDns = "NXDOMAIN_LOCAL",
                timestampEpochMs = 1_734_000_000_000L + idx * 1_000L,
                activeProfile = if (idx % 2 == 0) {
                    SecurityProfile.PUBLIC_TRANSIT.codeName
                } else {
                    SecurityProfile.TOTAL_ISOLATION.codeName
                },
                threatCategory = if (idx % 2 == 0) {
                    DnsLogEntity.CATEGORY_PUBLIC_TRANSIT
                } else {
                    DnsLogEntity.CATEGORY_TOTAL_ISOLATION
                },
                severity = DnsLogEntity.SEVERITY_ELEVATED
            )
        }

        val data = AuditReportData(
            generatedAtEpochMs = 1_734_001_000_000L,
            activeProfile = SecurityProfile.PUBLIC_TRANSIT,
            totalQueriesAnalyzed = 120,
            allowedQueries = 72,
            blockedQueries = 48,
            blacklistDomainCount = 1500,
            whitelistDomainCount = 4,
            heuristicEventsCount = 3,
            blockedByProfile = mapOf(
                SecurityProfile.PUBLIC_TRANSIT to 24,
                SecurityProfile.TOTAL_ISOLATION to 24
            ),
            blockedByVector = mapOf(
                DnsLogEntity.CATEGORY_PUBLIC_TRANSIT to 24,
                DnsLogEntity.CATEGORY_TOTAL_ISOLATION to 24
            ),
            blockedIncidents = incidents
        )

        val plan = generator.buildPaginationPlan(data)
        assertTrue(plan.size >= 2)
        assertTrue(plan.first().includeExecutiveSummary)
        assertTrue(plan.last().includeFinalIntegritySeal)
        assertEquals(incidents.size, plan.sumOf { it.incidents.size })

        val out1 = ByteArrayOutputStream()
        val result1 = generator.generatePdfToStream(data, out1)
        val pdfBytes1 = out1.toByteArray()

        assertTrue(pdfBytes1.size > 500)
        val header = String(pdfBytes1, 0, 5, Charsets.US_ASCII)
        assertEquals("%PDF-", header)
        assertEquals(plan.size, result1.pageCount)
        assertEquals(64, result1.sha256Hex.length)
        val writer1 = createdWriters.first()
        assertTrue(writer1.closed)
        assertEquals(plan.size, writer1.pageLines.size)
        assertTrue(writer1.pageLines.first().any { it.contains("Página 1 de ${plan.size}") })
        assertTrue(writer1.pageLines.last().any { it.contains("Página ${plan.size} de ${plan.size}") })
        assertTrue(writer1.pageLines.last().any { it.contains(result1.sha256Hex) })

        // Identical input produces identical SHA-256 verification digest
        val out2 = ByteArrayOutputStream()
        val result2 = generator.generatePdfToStream(data, out2)
        assertEquals(result1.sha256Hex, result2.sha256Hex)

        // Modifying a single metric invalidates the SHA-256 digest
        val tamperedData = data.copy(blockedQueries = 49)
        val out3 = ByteArrayOutputStream()
        val result3 = generator.generatePdfToStream(tamperedData, out3)
        assertNotEquals(result1.sha256Hex, result3.sha256Hex)
    }

    @Test
    fun generatesShareablePdfViaFileProviderInCacheReportsDir() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val generator = AuditPdfGenerator(context) { TestCanvasPdfWriter() }
        val data = AuditReportData(
            generatedAtEpochMs = 1_734_002_000_000L,
            activeProfile = SecurityProfile.STANDARD,
            totalQueriesAnalyzed = 5,
            allowedQueries = 4,
            blockedQueries = 1,
            blacklistDomainCount = 10,
            whitelistDomainCount = 1,
            heuristicEventsCount = 0,
            blockedByProfile = mapOf(SecurityProfile.STANDARD to 1),
            blockedByVector = mapOf(DnsLogEntity.CATEGORY_BLACKLIST to 1),
            blockedIncidents = listOf(
                DnsLogEntity(
                    domain = "ads.ejemplo.com",
                    queryType = "A",
                    action = DnsLogEntity.ACTION_BLOCKED,
                    upstreamDns = "NXDOMAIN_LOCAL",
                    timestampEpochMs = 1_734_002_000_000L,
                    activeProfile = SecurityProfile.STANDARD.codeName,
                    threatCategory = DnsLogEntity.CATEGORY_TRACKER,
                    severity = DnsLogEntity.SEVERITY_MEDIUM
                )
            )
        )

        val result = generator.generateShareablePdfUri(data)
        assertTrue(result.isSuccess)
        val (uri, pdfResult) = result.getOrThrow()
        assertEquals("content", uri.scheme)
        assertTrue(uri.toString().contains("fileprovider"))
        assertEquals(1, pdfResult.pageCount)
        assertEquals(64, pdfResult.sha256Hex.length)
    }
}
