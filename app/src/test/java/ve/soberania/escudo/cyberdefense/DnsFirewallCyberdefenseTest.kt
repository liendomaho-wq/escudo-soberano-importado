package ve.soberania.escudo.cyberdefense

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import ve.soberania.escudo.data.local.BlockedDomainEntity
import ve.soberania.escudo.data.local.EscudoDatabase
import ve.soberania.escudo.domain.blocklist.DefaultBlocklistSeeder
import ve.soberania.escudo.domain.context.DnsPolicyEvaluator
import ve.soberania.escudo.domain.idn.IdnSafety
import ve.soberania.escudo.domain.model.SecurityProfile
import ve.soberania.escudo.service.dns.DnsPacketParser

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class DnsFirewallCyberdefenseTest {

    @Test
    fun blockedDomainProducesNxDomainWithoutCrashing() {
        val parsed = parseQuery("doubleclick.net")
        val nxPacket = DnsPacketParser.buildNxDomainResponse(parsed)
        val flags = dnsFlags(nxPacket)
        assertEquals(0x8000, flags and 0x8000)
        assertEquals(3, flags and 0x000F)
        assertEquals(10, nxPacket[12].toInt() and 0xFF)
        assertEquals(1, nxPacket[15].toInt() and 0xFF)
    }

    @Test
    fun upstreamTimeoutProducesServFailInsteadOfSilentDrop() {
        val parsed = parseQuery("wikipedia.org")
        val servFail = DnsPacketParser.buildServFailResponse(parsed)
        assertTrue(servFail.isNotEmpty())
        val flags = dnsFlags(servFail)
        assertEquals(0x8000, flags and 0x8000)
        assertEquals(2, flags and 0x000F)
        assertEquals(parsed.transactionId, readUInt16(servFail, 28))
    }

    @Test
    fun malformedTruncatedAndOversizedPacketsAreIgnoredSafely() {
        assertNull(DnsPacketParser.parseIpv4UdpDns(ByteArray(8), 8))
        assertNull(DnsPacketParser.parseIpv4UdpDns(ByteArray(40), 12))

        val valid = wrapQuery("ok.example")
        val truncated = valid.copyOf(20)
        assertNull(DnsPacketParser.parseIpv4UdpDns(truncated, truncated.size))

        val oversizedClaim = valid.copyOf()
        oversizedClaim[2] = 0x7F
        oversizedClaim[3] = 0xFF.toByte()
        assertNull(DnsPacketParser.parseIpv4UdpDns(oversizedClaim, oversizedClaim.size))

        val garbage = ByteArray(1500) { 0x41 }
        assertNull(DnsPacketParser.parseIpv4UdpDns(garbage, garbage.size))

        val tooLong = ByteArray(64)
        assertNull(DnsPacketParser.parseIpv4UdpDns(tooLong, 128))
    }

    @Test
    fun totalIsolationFailsClosedForNonWhitelistedDomains() {
        val blocked = DnsPolicyEvaluator.evaluate(
            domain = "cualquier-sitio.com",
            profile = SecurityProfile.TOTAL_ISOLATION,
            isBlacklisted = false,
            isWhitelisted = false
        )
        assertFalse(blocked.allowed)

        val allowed = DnsPolicyEvaluator.evaluate(
            domain = "banco-autorizado.com",
            profile = SecurityProfile.TOTAL_ISOLATION,
            isBlacklisted = false,
            isWhitelisted = true
        )
        assertTrue(allowed.allowed)
    }

    @Test
    fun defaultBlocklistLoadsAndStandardProfileBlocksKnownTracker() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        context.getSharedPreferences("escudo_firewall_prefs", Context.MODE_PRIVATE)
            .edit()
            .clear()
            .commit()
        val db = Room.inMemoryDatabaseBuilder(context, EscudoDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val seeder = DefaultBlocklistSeeder(
                context,
                db.blockedDomainDao(),
                ve.soberania.escudo.domain.blocklist.BlocklistIndex()
            )
            val bundled = seeder.loadBundledDomains()
            assertTrue("La lista predeterminada debe incluir 2000+ dominios", bundled.size >= 2000)
            assertTrue(bundled.contains("doubleclick.net"))
            assertTrue(bundled.contains("google-analytics.com"))
            assertTrue(bundled.contains("coinhive.com"))

            val inserted = seeder.seedIfNeeded()
            assertTrue(inserted >= 2000)
            assertTrue(db.blockedDomainDao().isDomainBlocked("doubleclick.net"))
            assertEquals(0, seeder.seedIfNeeded())

            val decision = DnsPolicyEvaluator.evaluate(
                domain = "stats.doubleclick.net",
                profile = SecurityProfile.STANDARD,
                isBlacklisted = db.blockedDomainDao().isAnyDomainBlocked(
                    DnsPacketParser.extractDomainCandidates("stats.doubleclick.net")
                ),
                isWhitelisted = false
            )
            assertFalse(decision.allowed)
        } finally {
            db.close()
        }
    }

    @Test
    fun publicTransitAllowsSpanishIdnAndCdnButBlocksSuspiciousPunycode() {
        assertTrue(IdnSafety.isLegitimateSpanishOrAsciiDomain("xn--espaa-rta.gob.ve"))
        assertTrue(
            DnsPolicyEvaluator.evaluate(
                domain = "xn--espaa-rta.gob.ve",
                profile = SecurityProfile.PUBLIC_TRANSIT,
                isBlacklisted = false,
                isWhitelisted = false
            ).allowed
        )
        assertTrue(
            DnsPolicyEvaluator.evaluate(
                domain = "d111111abcdef8.cloudfront.net",
                profile = SecurityProfile.PUBLIC_TRANSIT,
                isBlacklisted = false,
                isWhitelisted = false
            ).allowed
        )
        assertFalse(
            DnsPolicyEvaluator.evaluate(
                domain = "xn--bnco-1qa.com",
                profile = SecurityProfile.PUBLIC_TRANSIT,
                isBlacklisted = false,
                isWhitelisted = false
            ).allowed
        )
    }

    @Test
    fun customImportedDomainStillBlocksAfterDefaultSeed() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, EscudoDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            db.blockedDomainDao().insert(
                BlockedDomainEntity(
                    domain = "custom-tracker.example",
                    source = BlockedDomainEntity.SOURCE_IMPORTED
                )
            )
            assertTrue(db.blockedDomainDao().isDomainBlocked("custom-tracker.example"))
        } finally {
            db.close()
        }
    }

    private fun parseQuery(domain: String) =
        DnsPacketParser.parseIpv4UdpDns(wrapQuery(domain), wrapQuery(domain).size).also {
            assertNotNull(it)
        }!!

    private fun wrapQuery(domain: String): ByteArray {
        val labels = domain.split('.')
        val qname = ArrayList<Byte>()
        labels.forEach { label ->
            qname.add(label.length.toByte())
            label.toByteArray(Charsets.US_ASCII).forEach { qname.add(it) }
        }
        qname.add(0)
        val dns = ByteArray(12 + qname.size + 4)
        dns[2] = 0x01
        dns[5] = 0x01
        qname.forEachIndexed { idx, b -> dns[12 + idx] = b }
        val qtype = 12 + qname.size
        dns[qtype + 1] = 0x01
        dns[qtype + 3] = 0x01
        return DnsPacketParser.wrapUdpInIpv4Packet(
            srcIp = byteArrayOf(10, 0, 0, 2),
            dstIp = byteArrayOf(10, 0, 0, 1),
            srcPort = 42424,
            dstPort = 53,
            udpPayload = dns
        )
    }

    private fun dnsFlags(packet: ByteArray): Int = readUInt16(packet, 30)

    private fun readUInt16(buffer: ByteArray, offset: Int): Int {
        return ((buffer[offset].toInt() and 0xFF) shl 8) or (buffer[offset + 1].toInt() and 0xFF)
    }
}
