package ve.soberania.escudo

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import ve.soberania.escudo.service.dns.DnsPacketParser

class DnsPacketParserTest {

    @Test
    fun parseValidIpv4UdpDnsQueryAndBuildNxDomainResponse() {
        val dnsPayload = buildSampleDnsQuery(transactionId = 0x1A2B, labels = listOf("ads", "tracker", "com"))
        val packet = DnsPacketParser.wrapUdpInIpv4Packet(
            srcIp = byteArrayOf(10, 0, 0, 2),
            dstIp = byteArrayOf(10, 0, 0, 1),
            srcPort = 54321,
            dstPort = 53,
            udpPayload = dnsPayload
        )

        val parsed = DnsPacketParser.parseIpv4UdpDns(packet, packet.size)
        assertNotNull(parsed)
        requireNotNull(parsed)

        assertEquals("ads.tracker.com", parsed.domain)
        assertEquals(0x1A2B, parsed.transactionId)
        assertEquals("A", parsed.queryTypeName)
        assertEquals(54321, parsed.srcPort)
        assertEquals(53, parsed.dstPort)

        val nxPacket = DnsPacketParser.buildNxDomainResponse(parsed)
        // Verify swapped IPv4 addresses (10.0.0.1 -> 10.0.0.2)
        assertEquals(10, nxPacket[12].toInt() and 0xFF)
        assertEquals(1, nxPacket[15].toInt() and 0xFF)
        assertEquals(10, nxPacket[16].toInt() and 0xFF)
        assertEquals(2, nxPacket[19].toInt() and 0xFF)

        // Verify IPv4 header checksum validates to 0 when summed over full 20-byte header
        val ipChecksumRemainder = verifyChecksum(nxPacket, 0, 20)
        assertEquals(0, ipChecksumRemainder)

        // Verify DNS QR=1 and RCODE=3 (NXDOMAIN)
        val dnsOffset = 28
        val respFlags = ((nxPacket[dnsOffset + 2].toInt() and 0xFF) shl 8) or
            (nxPacket[dnsOffset + 3].toInt() and 0xFF)
        assertEquals(0x8000, respFlags and 0x8000)
        assertEquals(3, respFlags and 0x000F)
    }

    @Test
    fun ignoreNonDnsPortPacket() {
        val payload = ByteArray(24)
        val packet = DnsPacketParser.wrapUdpInIpv4Packet(
            srcIp = byteArrayOf(10, 0, 0, 2),
            dstIp = byteArrayOf(10, 0, 0, 1),
            srcPort = 12345,
            dstPort = 443,
            udpPayload = payload
        )

        assertNull(DnsPacketParser.parseIpv4UdpDns(packet, packet.size))
    }

    @Test
    fun extractDomainCandidatesIncludesSubdomainHierarchy() {
        val candidates = DnsPacketParser.extractDomainCandidates("metrics.sub.evil.com.")
        assertEquals(
            listOf("metrics.sub.evil.com", "sub.evil.com", "evil.com"),
            candidates
        )
    }

    private fun buildSampleDnsQuery(transactionId: Int, labels: List<String>): ByteArray {
        val qnameBytes = ArrayList<Byte>()
        for (label in labels) {
            qnameBytes.add(label.length.toByte())
            label.toByteArray(Charsets.US_ASCII).forEach { qnameBytes.add(it) }
        }
        qnameBytes.add(0)

        val total = 12 + qnameBytes.size + 4
        val bytes = ByteArray(total)
        bytes[0] = ((transactionId ushr 8) and 0xFF).toByte()
        bytes[1] = (transactionId and 0xFF).toByte()
        bytes[2] = 0x01 // RD=1
        bytes[3] = 0x00
        bytes[4] = 0x00
        bytes[5] = 0x01 // QDCOUNT = 1

        qnameBytes.forEachIndexed { idx, b -> bytes[12 + idx] = b }
        val qtypeOffset = 12 + qnameBytes.size
        bytes[qtypeOffset] = 0x00
        bytes[qtypeOffset + 1] = 0x01 // QTYPE A
        bytes[qtypeOffset + 2] = 0x00
        bytes[qtypeOffset + 3] = 0x01 // QCLASS IN
        return bytes
    }

    private fun verifyChecksum(buffer: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        while (i < offset + length) {
            sum += ((buffer[i].toInt() and 0xFF) shl 8) or (buffer[i + 1].toInt() and 0xFF)
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.toInt().inv()) and 0xFFFF
    }
}
