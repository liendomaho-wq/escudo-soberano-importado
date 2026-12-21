package ve.soberania.escudo

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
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
import ve.soberania.escudo.data.local.OnboardingPreferences
import ve.soberania.escudo.data.repository.OfflineFirewallRepository
import ve.soberania.escudo.domain.context.ContextManager
import ve.soberania.escudo.domain.context.ContextProfileState
import ve.soberania.escudo.domain.context.DnsPolicyEvaluator
import ve.soberania.escudo.domain.model.SecurityProfile
import ve.soberania.escudo.domain.report.AuditPdfGenerator
import ve.soberania.escudo.domain.report.AuditReportData
import ve.soberania.escudo.domain.report.PdfDocumentWriter
import ve.soberania.escudo.ui.OnboardingViewModel
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.security.MessageDigest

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
    fun publicTransitProfileAvoidsFalsePositivesAndBlocksAbusiveTldsPunycodeAndDga() {
        // Commercial TLDs (.shop, .online) and generic stats. subdomain must NOT cause false positives
        assertTrue(
            DnsPolicyEvaluator.evaluate(
                domain = "tienda-segura.shop",
                profile = SecurityProfile.PUBLIC_TRANSIT,
                isBlacklisted = false,
                isWhitelisted = false
            ).allowed
        )
        assertTrue(
            DnsPolicyEvaluator.evaluate(
                domain = "banca-digital.online",
                profile = SecurityProfile.PUBLIC_TRANSIT,
                isBlacklisted = false,
                isWhitelisted = false
            ).allowed
        )
        assertTrue(
            DnsPolicyEvaluator.evaluate(
                domain = "stats.banco-nacional.com",
                profile = SecurityProfile.PUBLIC_TRANSIT,
                isBlacklisted = false,
                isWhitelisted = false
            ).allowed
        )
        assertTrue(
            DnsPolicyEvaluator.evaluate(
                domain = "portal-clientes.mercantilbanco.com",
                profile = SecurityProfile.PUBLIC_TRANSIT,
                isBlacklisted = false,
                isWhitelisted = false
            ).allowed
        )

        // Disposable/abusive TLDs (.tk, .zip) -> blocked
        val riskyTld = DnsPolicyEvaluator.evaluate(
            domain = "portal-pagos.tk",
            profile = SecurityProfile.PUBLIC_TRANSIT,
            isBlacklisted = false,
            isWhitelisted = false
        )
        assertFalse(riskyTld.allowed)
        assertEquals(DnsLogEntity.CATEGORY_PUBLIC_TRANSIT, riskyTld.threatCategory)
        assertEquals(DnsLogEntity.SEVERITY_ELEVATED, riskyTld.severity)

        val zipTld = DnsPolicyEvaluator.evaluate(
            domain = "comprobante.zip",
            profile = SecurityProfile.PUBLIC_TRANSIT,
            isBlacklisted = false,
            isWhitelisted = false
        )
        assertFalse(zipTld.allowed)

        // Same risky TLD explicitly in local whitelist -> allowed
        val whitelistedRisky = DnsPolicyEvaluator.evaluate(
            domain = "portal-pagos.tk",
            profile = SecurityProfile.PUBLIC_TRANSIT,
            isBlacklisted = false,
            isWhitelisted = true
        )
        assertTrue(whitelistedRisky.allowed)

        // Punycode homograph -> blocked
        val punycode = DnsPolicyEvaluator.evaluate(
            domain = "xn--bnco-1qa.com",
            profile = SecurityProfile.PUBLIC_TRANSIT,
            isBlacklisted = false,
            isWhitelisted = false
        )
        assertFalse(punycode.allowed)
        assertEquals(DnsLogEntity.CATEGORY_PHISHING_MALWARE, punycode.threatCategory)

        // High Shannon entropy DGA domain -> blocked
        val dgaDomain = DnsPolicyEvaluator.evaluate(
            domain = "xk9q2m7z8p4w1v6b3n.com",
            profile = SecurityProfile.PUBLIC_TRANSIT,
            isBlacklisted = false,
            isWhitelisted = false
        )
        assertFalse(dgaDomain.allowed)
        assertEquals(DnsLogEntity.CATEGORY_PUBLIC_TRANSIT, dgaDomain.threatCategory)

        // Elevated telemetry sensitivity in public Wi-Fi
        val telemetryDomain = DnsPolicyEvaluator.evaluate(
            domain = "metrics.mobile-app.com",
            profile = SecurityProfile.PUBLIC_TRANSIT,
            isBlacklisted = false,
            isWhitelisted = false
        )
        assertFalse(telemetryDomain.allowed)
        assertEquals(DnsLogEntity.CATEGORY_TRACKER, telemetryDomain.threatCategory)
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
    fun coldStartProfileStateIsLoadingAndEnforcesFailClosedBlockingUntilLoaded() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val database = Room.inMemoryDatabaseBuilder(context, EscudoDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        val prefsFile = File(context.filesDir, "test_cold_start_${System.nanoTime()}.preferences_pb")

        try {
            val dataStore = PreferenceDataStoreFactory.create(produceFile = { prefsFile })

            // Simulate pre-load window before DataStore completes disk read
            val loadingManager = ContextManager(
                context = context,
                blockedDomainDao = database.blockedDomainDao(),
                whitelistDao = database.whitelistDao(),
                dataStore = dataStore,
                autoLoadFromStore = false
            )
            loadingManager.addWhitelistDomain("mincyt.gob.ve")
            assertTrue(loadingManager.profileState.value is ContextProfileState.Loading)

            // Even whitelisted domains MUST be blocked (fail-closed) while state is Loading
            val duringColdStart = loadingManager.evaluateDnsQuery("mincyt.gob.ve")
            assertFalse(duringColdStart.allowed)
            assertEquals(SecurityProfile.TOTAL_ISOLATION, duringColdStart.profile)
            assertEquals(DnsLogEntity.CATEGORY_TOTAL_ISOLATION, duringColdStart.threatCategory)

            // Persist TOTAL_ISOLATION, then instantiate fresh ContextManager as after reboot
            loadingManager.setProfile(SecurityProfile.TOTAL_ISOLATION)
            val rebootedManager = ContextManager(
                context = context,
                blockedDomainDao = database.blockedDomainDao(),
                whitelistDao = database.whitelistDao(),
                dataStore = dataStore
            )
            val loadedProfile = rebootedManager.awaitLoadedProfile()
            assertEquals(SecurityProfile.TOTAL_ISOLATION, loadedProfile)
            assertFalse(rebootedManager.evaluateDnsQuery("wikipedia.org").allowed)
            assertTrue(rebootedManager.evaluateDnsQuery("mincyt.gob.ve").allowed)
        } finally {
            database.close()
            prefsFile.delete()
        }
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
            assertEquals(
                ContextProfileState.Ready(SecurityProfile.TOTAL_ISOLATION),
                contextManager.profileState.value
            )

            // Subdomain of whitelisted parent domain is allowed in TOTAL_ISOLATION
            val subAllowed = contextManager.evaluateDnsQuery("portal.mincyt.gob.ve")
            assertTrue(subAllowed.allowed)

            // Unlisted domain is blocked
            val unlistedBlocked = contextManager.evaluateDnsQuery("noticias.ejemplo.org")
            assertFalse(unlistedBlocked.allowed)
            assertEquals(DnsLogEntity.CATEGORY_TOTAL_ISOLATION, unlistedBlocked.threatCategory)

            // Switching back to STANDARD immediately allows unlisted clean domains
            contextManager.setProfile(SecurityProfile.STANDARD)
            assertEquals(
                ContextProfileState.Ready(SecurityProfile.STANDARD),
                contextManager.profileState.value
            )
            val standardAllowed = contextManager.evaluateDnsQuery("noticias.ejemplo.org")
            assertTrue(standardAllowed.allowed)
        } finally {
            database.close()
            prefsFile.delete()
        }
    }

    @Test
    fun auditReportSnapshotExcludesTimeoutMatchesScreenParityAndChronologicalAscendingOrder() =
        runBlocking {
            val context = ApplicationProvider.getApplicationContext<Context>()
            val database = Room.inMemoryDatabaseBuilder(context, EscudoDatabase::class.java)
                .allowMainThreadQueries()
                .build()

            try {
                val dao = database.dnsLogDao()
                dao.insertLog(
                    DnsLogEntity(
                        domain = "segundo-bloqueo.tk",
                        queryType = "A",
                        action = DnsLogEntity.ACTION_BLOCKED,
                        upstreamDns = "NXDOMAIN_LOCAL",
                        timestampEpochMs = 2_000L,
                        activeProfile = SecurityProfile.PUBLIC_TRANSIT.codeName,
                        threatCategory = DnsLogEntity.CATEGORY_PUBLIC_TRANSIT,
                        severity = DnsLogEntity.SEVERITY_ELEVATED
                    )
                )
                dao.insertLog(
                    DnsLogEntity(
                        domain = "primer-bloqueo.example",
                        queryType = "A",
                        action = DnsLogEntity.ACTION_BLOCKED,
                        upstreamDns = "NXDOMAIN_LOCAL",
                        timestampEpochMs = 1_000L,
                        activeProfile = SecurityProfile.STANDARD.codeName,
                        threatCategory = DnsLogEntity.CATEGORY_BLACKLIST,
                        severity = DnsLogEntity.SEVERITY_MEDIUM
                    )
                )
                dao.insertLog(
                    DnsLogEntity(
                        domain = "tercer-bloqueo.org",
                        queryType = "A",
                        action = DnsLogEntity.ACTION_BLOCKED,
                        upstreamDns = "NXDOMAIN_LOCAL",
                        timestampEpochMs = 3_000L,
                        activeProfile = SecurityProfile.TOTAL_ISOLATION.codeName,
                        threatCategory = DnsLogEntity.CATEGORY_TOTAL_ISOLATION,
                        severity = DnsLogEntity.SEVERITY_CRITICAL
                    )
                )
                dao.insertLog(
                    DnsLogEntity(
                        domain = "ivss.gob.ve",
                        queryType = "A",
                        action = DnsLogEntity.ACTION_ALLOWED,
                        upstreamDns = "9.9.9.9",
                        timestampEpochMs = 3_500L
                    )
                )
                // TIMEOUT must NOT skew analyzed query totals on either Screen or PDF
                dao.insertLog(
                    DnsLogEntity(
                        domain = "sin-respuesta.net",
                        queryType = "A",
                        action = DnsLogEntity.ACTION_TIMEOUT,
                        upstreamDns = "9.9.9.9",
                        timestampEpochMs = 4_000L
                    )
                )

                val repo = OfflineFirewallRepository(
                    context = context,
                    blockedDomainDao = database.blockedDomainDao(),
                    dnsLogDao = dao
                )

                val screenBlocked = repo.blockedLogsCount.first()
                val screenAllowed = repo.allowedLogsCount.first()
                val screenByProfile = repo.blockedByProfile.first()
                val screenByVector = repo.blockedByVector.first()

                val snapshot = repo.buildAuditReportSnapshot(
                    activeProfile = SecurityProfile.PUBLIC_TRANSIT,
                    whitelistCount = 2,
                    heuristicEventsCount = 1
                )

                assertEquals(3, snapshot.blockedQueries)
                assertEquals(1, snapshot.allowedQueries)
                assertEquals(screenBlocked + screenAllowed, snapshot.totalQueriesAnalyzed)
                assertEquals(4, snapshot.totalQueriesAnalyzed)
                assertEquals(screenByProfile, snapshot.blockedByProfile)
                assertEquals(screenByVector, snapshot.blockedByVector)

                // Strictly ascending chronological order: oldest -> newest
                assertEquals(
                    listOf("primer-bloqueo.example", "segundo-bloqueo.tk", "tercer-bloqueo.org"),
                    snapshot.blockedIncidents.map { it.domain }
                )
            } finally {
                database.close()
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
    fun auditPdfGeneratorComputesRealSha256OverFinalBytesAndRendersAscendingChronology() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val createdWriters = mutableListOf<TestCanvasPdfWriter>()
        val generator = AuditPdfGenerator(context) {
            TestCanvasPdfWriter().also { createdWriters.add(it) }
        }

        // Deliberately supply descending order to verify AuditPdfGenerator sorts ascending
        val incidentsDesc = (48 downTo 1).map { idx ->
            DnsLogEntity(
                id = idx.toLong(),
                domain = "telemetry-$idx.suspicious.tk",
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
            totalQueriesAnalyzed = 220,
            allowedQueries = 120,
            blockedQueries = 100, // Subset scenario: 48 exported of 100 total
            blacklistDomainCount = 1500,
            whitelistDomainCount = 4,
            heuristicEventsCount = 3,
            blockedByProfile = mapOf(
                SecurityProfile.PUBLIC_TRANSIT to 50,
                SecurityProfile.TOTAL_ISOLATION to 50
            ),
            blockedByVector = mapOf(
                DnsLogEntity.CATEGORY_PUBLIC_TRANSIT to 50,
                DnsLogEntity.CATEGORY_TOTAL_ISOLATION to 50
            ),
            blockedIncidents = incidentsDesc,
            networkStatusLabel = "Sin conexión de red / Modo Avión",
            firewallActive = true
        )

        val out1 = ByteArrayOutputStream()
        val result1 = generator.generatePdfToStream(data, out1)
        val pdfBytes1 = out1.toByteArray()

        assertTrue(pdfBytes1.size > 500)
        assertEquals("%PDF-", String(pdfBytes1, 0, 5, Charsets.US_ASCII))
        assertEquals(pdfBytes1.size, result1.byteCount)

        // Exact external SHA-256 verification over actual PDF file bytes
        val expectedSha256 = MessageDigest.getInstance("SHA-256")
            .digest(pdfBytes1)
            .joinToString("") { "%02x".format(it.toInt() and 0xFF) }
        assertEquals(expectedSha256, result1.sha256Hex)

        val writer1 = createdWriters.first()
        assertTrue(writer1.closed)
        val allText = writer1.pageLines.flatten().joinToString("\n")

        // Verify factual metadata & absence of unverifiable institutional claims
        assertTrue(allText.contains("REPORTE GENERADO LOCALMENTE POR EL MOTOR DE AUDITORÍA DE ESCUDO SOBERANO"))
        assertTrue(allText.contains("Sin conexión de red / Modo Avión"))
        assertTrue(allText.contains("Cortafuegos VPN: Activo"))
        assertTrue(allText.contains("Últimos 48 de 100 eventos"))
        assertFalse(allText.contains("RESPALDO INSTITUCIONAL"))
        assertFalse(allText.contains("ZERO TELEMETRY"))

        // Chronological ascending check: telemetry-1 appears before telemetry-48
        val firstPageText = writer1.pageLines.first().joinToString("\n")
        val lastPageText = writer1.pageLines.last().joinToString("\n")
        assertTrue(firstPageText.contains("telemetry-1.suspicious.tk"))
        assertTrue(lastPageText.contains("telemetry-48.suspicious.tk"))
        assertTrue(firstPageText.contains("Página 1 de ${result1.pageCount}"))
        assertTrue(lastPageText.contains("Página ${result1.pageCount} de ${result1.pageCount}"))

        // Modifying a single metric changes the final PDF bytes and invalidates SHA-256
        val tamperedData = data.copy(blockedQueries = 101)
        val out2 = ByteArrayOutputStream()
        val result2 = generator.generatePdfToStream(tamperedData, out2)
        assertNotEquals(result1.sha256Hex, result2.sha256Hex)
    }

    @Test
    fun generatesShareablePdfViaFileProviderAndPurgesStaleCachedReports() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val generator = AuditPdfGenerator(context) { TestCanvasPdfWriter() }
        val reportsDir = File(context.cacheDir, "reports").apply { mkdirs() }
        val staleFile = File(reportsDir, "stale_previous_report.pdf").apply { writeText("old") }
        assertTrue(staleFile.exists())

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
        assertFalse(staleFile.exists())
        assertEquals(1, reportsDir.listFiles()?.count { it.isFile })

        // Session cleanup deletes cached temporary report
        generator.clearCachedReports()
        assertEquals(0, reportsDir.listFiles()?.count { it.isFile })
    }

    @Test
    fun publicTransitAdsRuleMatchesExactAdsLabelWithoutFalsePositivesOnDownloadsOrUploads() {
        assertTrue(
            DnsPolicyEvaluator.evaluate(
                domain = "downloads.portal.com",
                profile = SecurityProfile.PUBLIC_TRANSIT,
                isBlacklisted = false,
                isWhitelisted = false
            ).allowed
        )
        assertTrue(
            DnsPolicyEvaluator.evaluate(
                domain = "uploads.gob.ve",
                profile = SecurityProfile.PUBLIC_TRANSIT,
                isBlacklisted = false,
                isWhitelisted = false
            ).allowed
        )

        val adsPrefix = DnsPolicyEvaluator.evaluate(
            domain = "ads.ejemplo.com",
            profile = SecurityProfile.PUBLIC_TRANSIT,
            isBlacklisted = false,
            isWhitelisted = false
        )
        assertFalse(adsPrefix.allowed)
        assertEquals(DnsLogEntity.CATEGORY_TRACKER, adsPrefix.threatCategory)

        val adsMiddle = DnsPolicyEvaluator.evaluate(
            domain = "eu.ads.ejemplo.com",
            profile = SecurityProfile.PUBLIC_TRANSIT,
            isBlacklisted = false,
            isWhitelisted = false
        )
        assertFalse(adsMiddle.allowed)
        assertEquals(DnsLogEntity.CATEGORY_TRACKER, adsMiddle.threatCategory)
    }

    @Test
    fun dataStoreIoExceptionFallsBackFailClosedToTotalIsolation() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val database = Room.inMemoryDatabaseBuilder(context, EscudoDatabase::class.java)
            .allowMainThreadQueries()
            .build()

        val failingStore = object : DataStore<Preferences> {
            override val data: Flow<Preferences> = flow {
                throw IOException("Simulated disk read failure")
            }

            override suspend fun updateData(transform: suspend (t: Preferences) -> Preferences): Preferences {
                throw IOException("Simulated disk write failure")
            }
        }

        try {
            val manager = ContextManager(
                context = context,
                blockedDomainDao = database.blockedDomainDao(),
                whitelistDao = database.whitelistDao(),
                dataStore = failingStore
            )
            val profile = manager.awaitLoadedProfile()
            assertEquals(SecurityProfile.TOTAL_ISOLATION, profile)
            assertFalse(manager.evaluateDnsQuery("noticias.ejemplo.org").allowed)
        } finally {
            database.close()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun onboardingPreferencesAndViewModelPersistCompletionAndSupportHelpReopen() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val prefsFile = File(context.filesDir, "test_onboarding_${System.nanoTime()}.preferences_pb")
        val testDispatcher = StandardTestDispatcher()
        Dispatchers.setMain(testDispatcher)

        try {
            runTest(testDispatcher) {
                val dataStore = PreferenceDataStoreFactory.create(produceFile = { prefsFile })
                val onboardingPrefs = OnboardingPreferences(context = context, dataStore = dataStore)
                assertFalse(onboardingPrefs.isOnboardingCompleted.first())

                val vm = OnboardingViewModel(onboardingPrefs)
                val initialState = vm.uiState.first { !it.isLoading }
                assertTrue(initialState.showOnboarding)
                assertFalse(initialState.isReopenedFromHelp)

                vm.completeOnboarding()
                advanceUntilIdle()
                val afterComplete = vm.uiState.first { !it.showOnboarding }
                assertFalse(afterComplete.showOnboarding)
                val persisted = kotlinx.coroutines.runBlocking {
                    kotlinx.coroutines.withTimeout(15_000) {
                        onboardingPrefs.isOnboardingCompleted.first { it }
                    }
                }
                assertTrue(persisted)

                vm.reopenOnboarding()
                val reopened = vm.uiState.first { it.showOnboarding }
                assertTrue(reopened.showOnboarding)
                assertTrue(reopened.isReopenedFromHelp)

                vm.dismissReopenedOnboarding()
                val dismissed = vm.uiState.first { !it.showOnboarding }
                assertFalse(dismissed.showOnboarding)
            }
        } finally {
            Dispatchers.resetMain()
            prefsFile.delete()
        }
    }
}
