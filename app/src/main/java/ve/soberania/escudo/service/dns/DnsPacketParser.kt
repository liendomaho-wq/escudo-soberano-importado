package ve.soberania.escudo.service.dns

import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger

data class ParsedDnsQuery(
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val transactionId: Int,
    val queryFlags: Int,
    val domain: String,
    val queryType: Int,
    val queryTypeName: String,
    val dnsPayload: ByteArray,
    val questionEndRelativeOffset: Int
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ParsedDnsQuery) return false
        return srcIp.contentEquals(other.srcIp) &&
            dstIp.contentEquals(other.dstIp) &&
            srcPort == other.srcPort &&
            dstPort == other.dstPort &&
            transactionId == other.transactionId &&
            queryFlags == other.queryFlags &&
            domain == other.domain &&
            queryType == other.queryType &&
            queryTypeName == other.queryTypeName &&
            dnsPayload.contentEquals(other.dnsPayload) &&
            questionEndRelativeOffset == other.questionEndRelativeOffset
    }

    override fun hashCode(): Int {
        var result = srcIp.contentHashCode()
        result = 31 * result + dstIp.contentHashCode()
        result = 31 * result + srcPort
        result = 31 * result + dstPort
        result = 31 * result + transactionId
        result = 31 * result + queryFlags
        result = 31 * result + domain.hashCode()
        result = 31 * result + queryType
        result = 31 * result + queryTypeName.hashCode()
        result = 31 * result + dnsPayload.contentHashCode()
        result = 31 * result + questionEndRelativeOffset
        return result
    }
}

object DnsPacketParser {

    private const val IPV4_MIN_HEADER_BYTES = 20
    private const val UDP_HEADER_BYTES = 8
    private const val DNS_HEADER_BYTES = 12
    private const val PROTOCOL_UDP = 17
    private const val DNS_PORT = 53
    private const val RCODE_SERVFAIL = 2
    private const val RCODE_NXDOMAIN = 3
    private const val DEFAULT_TTL = 64

    private val ipIdentificationCounter = AtomicInteger(1)

    fun parseIpv4UdpDns(packet: ByteArray, length: Int): ParsedDnsQuery? {
        if (length < IPV4_MIN_HEADER_BYTES + UDP_HEADER_BYTES + DNS_HEADER_BYTES) return null
        if (length > packet.size) return null

        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null

        val ihlBytes = (packet[0].toInt() and 0x0F) * 4
        if (ihlBytes < IPV4_MIN_HEADER_BYTES) return null

        val ipTotalLength = readUInt16(packet, 2)
        if (ipTotalLength < ihlBytes + UDP_HEADER_BYTES + DNS_HEADER_BYTES || ipTotalLength > length) {
            return null
        }

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != PROTOCOL_UDP) return null

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        val udpOffset = ihlBytes
        val srcPort = readUInt16(packet, udpOffset)
        val dstPort = readUInt16(packet, udpOffset + 2)
        if (dstPort != DNS_PORT) return null

        val udpLength = readUInt16(packet, udpOffset + 4)
        if (udpLength < UDP_HEADER_BYTES + DNS_HEADER_BYTES || udpOffset + udpLength > ipTotalLength) {
            return null
        }

        val dnsOffset = udpOffset + UDP_HEADER_BYTES
        val dnsLength = udpLength - UDP_HEADER_BYTES
        val dnsPayload = packet.copyOfRange(dnsOffset, dnsOffset + dnsLength)

        val transactionId = readUInt16(dnsPayload, 0)
        val flags = readUInt16(dnsPayload, 2)
        val isResponse = (flags and 0x8000) != 0
        if (isResponse) return null

        val qdCount = readUInt16(dnsPayload, 4)
        if (qdCount < 1) return null

        val qnameResult = readQName(dnsPayload, DNS_HEADER_BYTES) ?: return null
        val qtypeOffset = qnameResult.nextOffset
        if (qtypeOffset + 4 > dnsPayload.size) return null

        val qtype = readUInt16(dnsPayload, qtypeOffset)
        val questionEndOffset = qtypeOffset + 4

        return ParsedDnsQuery(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            transactionId = transactionId,
            queryFlags = flags,
            domain = qnameResult.domain,
            queryType = qtype,
            queryTypeName = mapQTypeName(qtype),
            dnsPayload = dnsPayload,
            questionEndRelativeOffset = questionEndOffset
        )
    }

    fun buildNxDomainResponse(query: ParsedDnsQuery): ByteArray {
        return buildErrorResponse(query, RCODE_NXDOMAIN)
    }

    fun buildServFailResponse(query: ParsedDnsQuery): ByteArray {
        return buildErrorResponse(query, RCODE_SERVFAIL)
    }

    private fun buildErrorResponse(query: ParsedDnsQuery, rcode: Int): ByteArray {
        val responseLength = query.questionEndRelativeOffset.coerceAtLeast(DNS_HEADER_BYTES)
        val dnsResponse = ByteArray(responseLength)
        query.dnsPayload.copyInto(
            destination = dnsResponse,
            destinationOffset = 0,
            startIndex = 0,
            endIndex = responseLength
        )

        // Preserve Opcode and RD; set QR=1, RA=1, RCODE as requested
        val responseFlags = (query.queryFlags and 0x7900) or 0x8080 or rcode
        writeUInt16(dnsResponse, 2, responseFlags)
        // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        writeUInt16(dnsResponse, 4, 1)
        writeUInt16(dnsResponse, 6, 0)
        writeUInt16(dnsResponse, 8, 0)
        writeUInt16(dnsResponse, 10, 0)

        return wrapUdpInIpv4Packet(
            srcIp = query.dstIp,
            dstIp = query.srcIp,
            srcPort = query.dstPort,
            dstPort = query.srcPort,
            udpPayload = dnsResponse
        )
    }

    fun buildUpstreamResponsePacket(
        query: ParsedDnsQuery,
        upstreamDnsResponse: ByteArray
    ): ByteArray {
        return wrapUdpInIpv4Packet(
            srcIp = query.dstIp,
            dstIp = query.srcIp,
            srcPort = query.dstPort,
            dstPort = query.srcPort,
            udpPayload = upstreamDnsResponse
        )
    }

    fun extractDomainCandidates(domain: String): List<String> {
        val clean = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (clean.isEmpty()) return emptyList()

        val candidates = ArrayList<String>(6)
        candidates.add(clean)
        var dotIndex = clean.indexOf('.')
        while (dotIndex != -1 && dotIndex + 1 < clean.length) {
            val parent = clean.substring(dotIndex + 1)
            if (parent.contains('.')) {
                candidates.add(parent)
            }
            dotIndex = clean.indexOf('.', dotIndex + 1)
        }
        return candidates
    }

    fun wrapUdpInIpv4Packet(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        udpPayload: ByteArray
    ): ByteArray {
        val udpLength = UDP_HEADER_BYTES + udpPayload.size
        val totalLength = IPV4_MIN_HEADER_BYTES + udpLength
        val packet = ByteArray(totalLength)

        // IPv4 Header (20 bytes)
        packet[0] = 0x45.toByte() // Version 4, IHL 5 (20 bytes)
        packet[1] = 0x00
        writeUInt16(packet, 2, totalLength)
        writeUInt16(packet, 4, ipIdentificationCounter.getAndIncrement() and 0xFFFF)
        writeUInt16(packet, 6, 0x4000) // Don't Fragment
        packet[8] = DEFAULT_TTL.toByte()
        packet[9] = PROTOCOL_UDP.toByte()
        // Header checksum at 10..11 left 0 before calculation
        srcIp.copyInto(packet, destinationOffset = 12, startIndex = 0, endIndex = 4)
        dstIp.copyInto(packet, destinationOffset = 16, startIndex = 0, endIndex = 4)

        val ipChecksum = computeIpv4Checksum(packet, 0, IPV4_MIN_HEADER_BYTES)
        writeUInt16(packet, 10, ipChecksum)

        // UDP Header (8 bytes)
        val udpOffset = IPV4_MIN_HEADER_BYTES
        writeUInt16(packet, udpOffset, srcPort)
        writeUInt16(packet, udpOffset + 2, dstPort)
        writeUInt16(packet, udpOffset + 4, udpLength)
        // UDP checksum at udpOffset + 6..7 left 0 before calculation

        udpPayload.copyInto(packet, destinationOffset = udpOffset + UDP_HEADER_BYTES)

        val udpChecksum = computeUdpChecksum(
            srcIp = srcIp,
            dstIp = dstIp,
            udpSegment = packet,
            udpOffset = udpOffset,
            udpLength = udpLength
        )
        writeUInt16(packet, udpOffset + 6, udpChecksum)

        return packet
    }

    internal fun computeIpv4Checksum(buffer: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i < end) {
            if (i == offset + 10) {
                i += 2
                continue
            }
            val word = ((buffer[i].toInt() and 0xFF) shl 8) or (buffer[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.toInt().inv()) and 0xFFFF
    }

    internal fun computeUdpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        udpSegment: ByteArray,
        udpOffset: Int,
        udpLength: Int
    ): Int {
        var sum = 0L

        // Pseudo-header: srcIp (4), dstIp (4), zero + protocol (2), udpLength (2)
        sum += ((srcIp[0].toInt() and 0xFF) shl 8) or (srcIp[1].toInt() and 0xFF)
        sum += ((srcIp[2].toInt() and 0xFF) shl 8) or (srcIp[3].toInt() and 0xFF)
        sum += ((dstIp[0].toInt() and 0xFF) shl 8) or (dstIp[1].toInt() and 0xFF)
        sum += ((dstIp[2].toInt() and 0xFF) shl 8) or (dstIp[3].toInt() and 0xFF)
        sum += PROTOCOL_UDP.toLong()
        sum += udpLength.toLong()

        var i = 0
        while (i + 1 < udpLength) {
            if (i == 6) {
                i += 2
                continue
            }
            val word = ((udpSegment[udpOffset + i].toInt() and 0xFF) shl 8) or
                (udpSegment[udpOffset + i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < udpLength) {
            val lastByte = (udpSegment[udpOffset + i].toInt() and 0xFF) shl 8
            sum += lastByte
        }

        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val checksum = (sum.toInt().inv()) and 0xFFFF
        return if (checksum == 0) 0xFFFF else checksum
    }

    private data class QNameParseResult(
        val domain: String,
        val nextOffset: Int
    )

    private fun readQName(dnsPayload: ByteArray, startOffset: Int): QNameParseResult? {
        val labels = ArrayList<String>(4)
        var pos = startOffset
        var safety = 0

        while (pos < dnsPayload.size && safety < 128) {
            safety++
            val labelLen = dnsPayload[pos].toInt() and 0xFF
            pos++

            if (labelLen == 0) {
                if (labels.isEmpty()) return null
                return QNameParseResult(
                    domain = labels.joinToString(".").lowercase(Locale.ROOT),
                    nextOffset = pos
                )
            }

            // Reject compression pointers in query QNAME for strict safety
            if ((labelLen and 0xC0) != 0 || labelLen > 63) {
                return null
            }
            if (pos + labelLen > dnsPayload.size) {
                return null
            }

            val label = String(dnsPayload, pos, labelLen, StandardCharsets.US_ASCII)
            labels.add(label)
            pos += labelLen
        }
        return null
    }

    private fun readUInt16(buffer: ByteArray, offset: Int): Int {
        return ((buffer[offset].toInt() and 0xFF) shl 8) or (buffer[offset + 1].toInt() and 0xFF)
    }

    private fun writeUInt16(buffer: ByteArray, offset: Int, value: Int) {
        buffer[offset] = ((value ushr 8) and 0xFF).toByte()
        buffer[offset + 1] = (value and 0xFF).toByte()
    }

    private fun mapQTypeName(qtype: Int): String = when (qtype) {
        1 -> "A"
        2 -> "NS"
        5 -> "CNAME"
        6 -> "SOA"
        12 -> "PTR"
        15 -> "MX"
        16 -> "TXT"
        28 -> "AAAA"
        33 -> "SRV"
        64 -> "SVCB"
        65 -> "HTTPS"
        255 -> "ANY"
        else -> "TYPE$qtype"
    }
}
