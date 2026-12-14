package ve.soberania.escudo

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import ve.soberania.escudo.domain.HostsListParser

class HostsListParserTest {

    @Test
    fun parsesStandardHostsAndPlainDomainsIgnoringComments() {
        assertEquals("ads.example.com", HostsListParser.parseLine("0.0.0.0 ads.example.com # tracker"))
        assertEquals("telemetry.org", HostsListParser.parseLine("127.0.0.1   TELEMETRY.ORG"))
        assertEquals("pixel.doubleclick.net", HostsListParser.parseLine("pixel.doubleclick.net"))
        assertNull(HostsListParser.parseLine("# full line comment"))
        assertNull(HostsListParser.parseLine("127.0.0.1 localhost"))
        assertNull(HostsListParser.parseLine("0.0.0.0 0.0.0.0"))
        assertNull(HostsListParser.parseLine("   "))
    }

    @Test
    fun validatesStrictIpv4Addresses() {
        assertTrue(HostsListParser.isValidIpv4Address("9.9.9.9"))
        assertTrue(HostsListParser.isValidIpv4Address("94.140.14.14"))
        assertFalse(HostsListParser.isValidIpv4Address("256.1.1.1"))
        assertFalse(HostsListParser.isValidIpv4Address("dns.quad9.net"))
        assertFalse(HostsListParser.isValidIpv4Address("1.1.1"))
    }
}
