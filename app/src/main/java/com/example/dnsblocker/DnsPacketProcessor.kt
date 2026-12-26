package com.example.dnsblocker

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets

enum class PacketParseResult {
    DNS_UDP_QUERY,
    TCP_RESET_REPLY_READY,
    IGNORE_SILENT,
    REJECT_MALFORMED,
    REJECT_WRONG_DESTINATION,
    REJECT_FRAGMENTED,
    REJECT_UNSUPPORTED_PROTOCOL,
    REJECT_BAD_CHECKSUM
}

/**
 * Reusable preallocated packet parsing context.
 * Attach one instance to the TUN reader loop (zero per-packet heap allocations).
 */
class ParsedDnsPacket {
    var ipVersion: Int = 4
    var ipHeaderOffset: Int = 0
    var ipHeaderLength: Int = 20
    var effectivePacketLength: Int = 0
    var transportProtocol: Int = 17
    var transportOffset: Int = 20
    var transportLength: Int = 0
    var srcPort: Int = 0
    var dstPort: Int = 0

    // DNS fields (populated for DNS_UDP_QUERY)
    var dnsOffset: Int = 28
    var dnsLength: Int = 0
    var txId: Int = 0
    var dnsFlags: Int = 0
    var rdBit: Boolean = true
    var qdCount: Int = 0
    var arCount: Int = 0
    var qnameEndOffset: Int = 0
    var questionEndOffset: Int = 0
    var qType: Int = 0
    var qClass: Int = 0

    // EDNS0 OPT fields
    var hasEdns: Boolean = false
    var ednsUdpPayloadSize: Int = VpnConfiguration.NON_EDNS_UDP_PAYLOAD
    var ednsVersion: Int = 0
    var ednsDnssecOk: Boolean = false

    // Raw IP address buffers (reused across packets)
    val srcIp = ByteArray(16)
    val dstIp = ByteArray(16)

    // Preallocated domain buffers (forward + reversed-label ASCII lowercase)
    val forwardDomainBytes = ByteArray(256)
    var forwardDomainLength: Int = 0
    val reversedDomainBytes = ByteArray(256)
    var reversedDomainLength: Int = 0

    // Preallocated label slice trackers (max 127 labels in 253-byte DNS name)
    val labelStarts = IntArray(128)
    val labelLengths = IntArray(128)
    var labelCount: Int = 0

    fun reset() {
        ipVersion = 4
        ipHeaderOffset = 0
        ipHeaderLength = 20
        effectivePacketLength = 0
        transportProtocol = 17
        transportOffset = 20
        transportLength = 0
        srcPort = 0
        dstPort = 0
        dnsOffset = 28
        dnsLength = 0
        txId = 0
        dnsFlags = 0
        rdBit = true
        qdCount = 0
        arCount = 0
        qnameEndOffset = 0
        questionEndOffset = 0
        qType = 0
        qClass = 0
        hasEdns = false
        ednsUdpPayloadSize = VpnConfiguration.NON_EDNS_UDP_PAYLOAD
        ednsVersion = 0
        ednsDnssecOk = false
        forwardDomainLength = 0
        reversedDomainLength = 0
        labelCount = 0
    }

    /**
     * Copies routing metadata into another slot (used when handing off allowed queries
     * to the asynchronous upstream selector without heap allocations).
     */
    fun copyRoutingTo(target: ParsedDnsPacket) {
        target.ipVersion = ipVersion
        target.ipHeaderLength = ipHeaderLength
        target.srcPort = srcPort
        target.dstPort = dstPort
        target.txId = txId
        target.dnsFlags = dnsFlags
        target.rdBit = rdBit
        target.qType = qType
        target.qClass = qClass
        target.hasEdns = hasEdns
        target.ednsUdpPayloadSize = ednsUdpPayloadSize
        target.forwardDomainLength = forwardDomainLength
        target.reversedDomainLength = reversedDomainLength
        val ipLen = if (ipVersion == 6) 16 else 4
        System.arraycopy(srcIp, 0, target.srcIp, 0, ipLen)
        System.arraycopy(dstIp, 0, target.dstIp, 0, ipLen)
        System.arraycopy(forwardDomainBytes, 0, target.forwardDomainBytes, 0, forwardDomainLength)
        System.arraycopy(reversedDomainBytes, 0, target.reversedDomainBytes, 0, reversedDomainLength)
    }

    /** Cold-path helper: decodes display domain string strictly for logging/cache UI. */
    fun decodeDomainString(): String =
        if (forwardDomainLength <= 0) "" else String(forwardDomainBytes, 0, forwardDomainLength, StandardCharsets.US_ASCII)

    /** Returns max UDP DNS response payload permitted by client EDNS0 and configured MTU. */
    fun maxAllowedDnsResponsePayload(mtu: Int): Int {
        val ipAndUdpOverhead = (if (ipVersion == 6) 40 else 20) + 8
        val mtuBound = (mtu - ipAndUdpOverhead).coerceAtLeast(VpnConfiguration.NON_EDNS_UDP_PAYLOAD)
        val clientBound = if (hasEdns) {
            ednsUdpPayloadSize.coerceIn(
                VpnConfiguration.NON_EDNS_UDP_PAYLOAD,
                VpnConfiguration.MAX_EDNS_UDP_PAYLOAD
            )
        } else {
            VpnConfiguration.NON_EDNS_UDP_PAYLOAD
        }
        return if (clientBound < mtuBound) clientBound else mtuBound
    }
}

/**
 * High-performance, bounds-checked packet parser and builder supporting:
 * - IPv4 (variable IHL > 5, fragment rejection, header checksum)
 * - IPv6 (extension header walking, fragment rejection, pseudo-header checksums)
 * - UDP port 53 (RFC 768 checksum-0 allowed on IPv4, strictly rejected on IPv6)
 * - TCP port 853 & 53 (safe RFC 793 RST|ACK construction to avoid Private DNS stalls)
 * - DNS query header, QNAME labels, loop/forward-safe compression pointers, EDNS0 OPT
 * - Sinkhole responses (UNSPECIFIED_IP, NXDOMAIN, NODATA) with RFC 2308 negative SOA TTL
 * - Truncated (TC=1) responses when upstream replies exceed negotiated UDP/MTU limits
 */
class DnsPacketProcessor(
    private val expectedDnsV4: ByteArray = VpnConfiguration.DNS_SERVER_V4_BYTES,
    private val expectedDnsV6: ByteArray = VpnConfiguration.DNS_SERVER_V6_BYTES,
    private val enableIpv6: Boolean = false,
    private val verifyInboundChecksums: Boolean = true
) {
    /**
     * Parses an incoming IP packet from [packet] (indices 0 until [packetLength]).
     * If the packet is a TCP SYN/non-RST segment targeting DNS (53) or Automatic DoT (853),
     * writes the complete IP+TCP RST|ACK reply into [rstOutput] and returns
     * [PacketParseResult.TCP_RESET_REPLY_READY] with [rstOutput] positioned [0, limit).
     */
    fun parsePacket(
        packet: ByteBuffer,
        packetLength: Int,
        out: ParsedDnsPacket,
        rstOutput: ByteBuffer? = null
    ): PacketParseResult {
        out.reset()
        if (packetLength < 20 || packetLength > packet.capacity()) {
            return PacketParseResult.REJECT_MALFORMED
        }

        val version = (u8(packet, 0) ushr 4) and 0x0F
        val headerStatus = when (version) {
            4 -> parseIpv4Header(packet, packetLength, out)
            6 -> {
                if (!enableIpv6) return PacketParseResult.REJECT_UNSUPPORTED_PROTOCOL
                parseIpv6Header(packet, packetLength, out)
            }
            else -> PacketParseResult.REJECT_MALFORMED
        }
        if (headerStatus != PacketParseResult.DNS_UDP_QUERY) {
            return headerStatus
        }

        return when (out.transportProtocol) {
            PROTO_UDP -> parseUdpAndDns(packet, out)
            PROTO_TCP -> parseTcpAndBuildReset(packet, out, rstOutput)
            else -> PacketParseResult.REJECT_UNSUPPORTED_PROTOCOL
        }
    }

    private fun parseIpv4Header(
        buf: ByteBuffer,
        packetLength: Int,
        out: ParsedDnsPacket
    ): PacketParseResult {
        val ihl = u8(buf, 0) and 0x0F
        val ipHeaderLen = ihl * 4
        if (ipHeaderLen < 20 || ipHeaderLen > packetLength) {
            return PacketParseResult.REJECT_MALFORMED
        }

        val totalLen = u16(buf, 2)
        if (totalLen < ipHeaderLen || totalLen > packetLength) {
            return PacketParseResult.REJECT_MALFORMED
        }

        // Reject fragmented IPv4 packets (MF=1 or fragment offset != 0)
        val fragField = u16(buf, 6)
        val moreFragments = (fragField and 0x2000) != 0
        val fragOffset = fragField and 0x1FFF
        if (moreFragments || fragOffset != 0) {
            return PacketParseResult.REJECT_FRAGMENTED
        }

        val protocol = u8(buf, 9)
        if (!matchesBytes(buf, 16, expectedDnsV4, 4)) {
            return PacketParseResult.REJECT_WRONG_DESTINATION
        }

        for (i in 0 until 4) {
            out.srcIp[i] = buf.get(12 + i)
            out.dstIp[i] = buf.get(16 + i)
        }
        out.ipVersion = 4
        out.ipHeaderOffset = 0
        out.ipHeaderLength = ipHeaderLen
        out.effectivePacketLength = totalLen
        out.transportProtocol = protocol
        out.transportOffset = ipHeaderLen
        out.transportLength = totalLen - ipHeaderLen
        return PacketParseResult.DNS_UDP_QUERY
    }

    private fun parseIpv6Header(
        buf: ByteBuffer,
        packetLength: Int,
        out: ParsedDnsPacket
    ): PacketParseResult {
        if (packetLength < 40) return PacketParseResult.REJECT_MALFORMED

        val payloadLen = u16(buf, 4)
        val totalLen = 40 + payloadLen
        if (totalLen > packetLength) {
            return PacketParseResult.REJECT_MALFORMED
        }

        if (!matchesBytes(buf, 24, expectedDnsV6, 16)) {
            return PacketParseResult.REJECT_WRONG_DESTINATION
        }

        for (i in 0 until 16) {
            out.srcIp[i] = buf.get(8 + i)
            out.dstIp[i] = buf.get(24 + i)
        }

        var nextHeader = u8(buf, 6)
        var offset = 40
        var extCount = 0

        while (nextHeader != PROTO_UDP && nextHeader != PROTO_TCP) {
            if (extCount >= MAX_IPV6_EXT_HEADERS) {
                return PacketParseResult.REJECT_UNSUPPORTED_PROTOCOL
            }
            when (nextHeader) {
                EXT_HOP_BY_HOP, EXT_ROUTING, EXT_DEST_OPTIONS -> {
                    if (offset + 8 > totalLen) return PacketParseResult.REJECT_MALFORMED
                    val newNext = u8(buf, offset)
                    val hdrLen = (u8(buf, offset + 1) + 1) * 8
                    if (hdrLen < 8 || offset + hdrLen > totalLen) {
                        return PacketParseResult.REJECT_MALFORMED
                    }
                    nextHeader = newNext
                    offset += hdrLen
                }
                EXT_FRAGMENT -> {
                    if (offset + 8 > totalLen) return PacketParseResult.REJECT_MALFORMED
                    val fragOffsetAndFlags = u16(buf, offset + 2)
                    // Offset (top 13 bits) or M-flag (LSB) non-zero indicates fragmentation
                    if ((fragOffsetAndFlags and 0xFFF9) != 0) {
                        return PacketParseResult.REJECT_FRAGMENTED
                    }
                    nextHeader = u8(buf, offset)
                    offset += 8
                }
                EXT_AUTH -> {
                    if (offset + 8 > totalLen) return PacketParseResult.REJECT_MALFORMED
                    val newNext = u8(buf, offset)
                    val hdrLen = (u8(buf, offset + 1) + 2) * 4
                    if (hdrLen < 8 || offset + hdrLen > totalLen) {
                        return PacketParseResult.REJECT_MALFORMED
                    }
                    nextHeader = newNext
                    offset += hdrLen
                }
                else -> return PacketParseResult.REJECT_UNSUPPORTED_PROTOCOL
            }
            extCount++
        }

        out.ipVersion = 6
        out.ipHeaderOffset = 0
        out.ipHeaderLength = offset
        out.effectivePacketLength = totalLen
        out.transportProtocol = nextHeader
        out.transportOffset = offset
        out.transportLength = totalLen - offset
        return PacketParseResult.DNS_UDP_QUERY
    }

    private fun parseUdpAndDns(
        buf: ByteBuffer,
        out: ParsedDnsPacket
    ): PacketParseResult {
        val off = out.transportOffset
        if (off + 8 > out.effectivePacketLength) {
            return PacketParseResult.REJECT_MALFORMED
        }

        val srcPort = u16(buf, off)
        val dstPort = u16(buf, off + 2)
        val udpLen = u16(buf, off + 4)
        val udpChecksum = u16(buf, off + 6)

        if (udpLen < 8 || udpLen > out.transportLength || off + udpLen > out.effectivePacketLength) {
            return PacketParseResult.REJECT_MALFORMED
        }
        if (dstPort != VpnConfiguration.DNS_PORT) {
            return PacketParseResult.REJECT_WRONG_DESTINATION
        }

        // RFC 768: UDP checksum 0 is permitted on IPv4 (means disabled).
        // RFC 8200: UDP checksum 0 is ILLEGAL on IPv6.
        if (out.ipVersion == 6 && udpChecksum == 0) {
            return PacketParseResult.REJECT_BAD_CHECKSUM
        }
        if (verifyInboundChecksums && udpChecksum != 0) {
            val computed = computeTransportChecksum(
                buf = buf,
                ipVersion = out.ipVersion,
                srcIp = out.srcIp,
                dstIp = out.dstIp,
                protocol = PROTO_UDP,
                transportOffset = off,
                transportLen = udpLen,
                zeroChecksumFieldOffset = -1
            )
            if (computed != 0) {
                return PacketParseResult.REJECT_BAD_CHECKSUM
            }
        }

        out.srcPort = srcPort
        out.dstPort = dstPort
        out.dnsOffset = off + 8
        out.dnsLength = udpLen - 8
        return parseDnsQuery(buf, out)
    }

    private fun parseTcpAndBuildReset(
        buf: ByteBuffer,
        out: ParsedDnsPacket,
        rstOutput: ByteBuffer?
    ): PacketParseResult {
        val off = out.transportOffset
        if (off + 20 > out.effectivePacketLength) {
            return PacketParseResult.REJECT_MALFORMED
        }
        val dstPort = u16(buf, off + 2)
        if (dstPort != VpnConfiguration.DOT_PORT && dstPort != VpnConfiguration.DNS_PORT) {
            return PacketParseResult.REJECT_WRONG_DESTINATION
        }
        val dataOffsetBytes = ((u8(buf, off + 12) ushr 4) and 0x0F) * 4
        if (dataOffsetBytes < 20 || off + dataOffsetBytes > out.effectivePacketLength) {
            return PacketParseResult.REJECT_MALFORMED
        }
        val tcpChecksum = u16(buf, off + 16)
        if (out.ipVersion == 6 && tcpChecksum == 0) {
            return PacketParseResult.REJECT_BAD_CHECKSUM
        }
        if (verifyInboundChecksums && tcpChecksum != 0) {
            val computed = computeTransportChecksum(
                buf = buf,
                ipVersion = out.ipVersion,
                srcIp = out.srcIp,
                dstIp = out.dstIp,
                protocol = PROTO_TCP,
                transportOffset = off,
                transportLen = out.transportLength,
                zeroChecksumFieldOffset = -1
            )
            if (computed != 0) {
                return PacketParseResult.REJECT_BAD_CHECKSUM
            }
        }

        val flags = u8(buf, off + 13)
        // RFC 793: Never emit RST in response to an incoming RST
        if ((flags and TCP_FLAG_RST) != 0) {
            return PacketParseResult.IGNORE_SILENT
        }
        if (rstOutput == null) {
            return PacketParseResult.IGNORE_SILENT
        }

        val incomingSrcPort = u16(buf, off)
        val incomingSeq = u32(buf, off + 4)
        val incomingAck = u32(buf, off + 8)
        val isSyn = (flags and TCP_FLAG_SYN) != 0
        val isAck = (flags and TCP_FLAG_ACK) != 0

        val replyFlags: Int
        val replySeq: Long
        val replyAck: Long
        if (isSyn && !isAck) {
            replyFlags = TCP_FLAG_RST or TCP_FLAG_ACK
            replySeq = 0L
            replyAck = (incomingSeq + 1L) and 0xFFFFFFFFL
        } else if (isAck) {
            replyFlags = TCP_FLAG_RST
            replySeq = incomingAck and 0xFFFFFFFFL
            replyAck = 0L
        } else {
            val payloadLen = (out.transportLength - dataOffsetBytes).coerceAtLeast(0)
            val finBump = if ((flags and TCP_FLAG_FIN) != 0) 1L else 0L
            replyFlags = TCP_FLAG_RST or TCP_FLAG_ACK
            replySeq = 0L
            replyAck = (incomingSeq + payloadLen.toLong() + finBump) and 0xFFFFFFFFL
        }

        val totalReplyLen = writeTcpResetPacket(
            output = rstOutput,
            ipVersion = out.ipVersion,
            replySrcIp = out.dstIp,
            replyDstIp = out.srcIp,
            replySrcPort = dstPort,
            replyDstPort = incomingSrcPort,
            seqNum = replySeq,
            ackNum = replyAck,
            flags = replyFlags
        )
        return if (totalReplyLen > 0) {
            PacketParseResult.TCP_RESET_REPLY_READY
        } else {
            PacketParseResult.IGNORE_SILENT
        }
    }

    private fun parseDnsQuery(
        buf: ByteBuffer,
        out: ParsedDnsPacket
    ): PacketParseResult {
        val dnsOff = out.dnsOffset
        val dnsLen = out.dnsLength
        val dnsEnd = dnsOff + dnsLen
        if (dnsLen < 12) return PacketParseResult.REJECT_MALFORMED

        val txId = u16(buf, dnsOff)
        val flags = u16(buf, dnsOff + 2)
        val qr = (flags ushr 15) and 0x01
        val opcode = (flags ushr 11) and 0x0F
        val qdCount = u16(buf, dnsOff + 4)
        val anCount = u16(buf, dnsOff + 6)
        val nsCount = u16(buf, dnsOff + 8)
        val arCount = u16(buf, dnsOff + 10)

        // Expect a standard query with exactly 1 question and no pre-populated answers/authority
        if (qr != 0 || opcode != 0 || qdCount != 1 || anCount != 0 || nsCount != 0) {
            return PacketParseResult.REJECT_MALFORMED
        }

        val nameResult = decodeDnsNameSafe(buf, dnsOff, dnsOff + 12, dnsEnd, out)
        if (nameResult < 0) {
            return PacketParseResult.REJECT_MALFORMED
        }

        if (nameResult + 4 > dnsEnd) {
            return PacketParseResult.REJECT_MALFORMED
        }

        val qType = u16(buf, nameResult)
        val qClass = u16(buf, nameResult + 2)
        val questionEnd = nameResult + 4

        out.txId = txId
        out.dnsFlags = flags
        out.rdBit = (flags and DNS_FLAG_RD) != 0
        out.qdCount = qdCount
        out.arCount = arCount
        out.qnameEndOffset = nameResult
        out.questionEndOffset = questionEnd
        out.qType = qType
        out.qClass = qClass

        // Parse & validate additional records (ARCOUNT >= 1), supporting at most one EDNS0 OPT record
        if (arCount > 0) {
            var pos = questionEnd
            var optCount = 0
            var idx = 0
            while (idx < arCount) {
                val rrNameStart = pos
                val isRootLabel = pos < dnsEnd && u8(buf, pos) == 0
                val afterName = skipDnsNameSafe(buf, dnsOff, rrNameStart, dnsEnd)
                if (afterName < 0 || afterName + 10 > dnsEnd) {
                    return PacketParseResult.REJECT_MALFORMED
                }
                val rrType = u16(buf, afterName)
                val rrClass = u16(buf, afterName + 2)
                val rrTtl = u32(buf, afterName + 4)
                val rdLen = u16(buf, afterName + 8)
                val rdataStart = afterName + 10
                val rdataEnd = rdataStart + rdLen
                if (rdataEnd > dnsEnd) {
                    return PacketParseResult.REJECT_MALFORMED
                }

                if (rrType == RR_TYPE_OPT) {
                    optCount++
                    if (optCount > 1 || !isRootLabel) {
                        return PacketParseResult.REJECT_MALFORMED
                    }
                    // Validate EDNS0 TLV option boundaries inside RDATA
                    var optPos = rdataStart
                    while (optPos < rdataEnd) {
                        if (optPos + 4 > rdataEnd) {
                            return PacketParseResult.REJECT_MALFORMED
                        }
                        val optLen = u16(buf, optPos + 2)
                        if (optPos + 4 + optLen > rdataEnd) {
                            return PacketParseResult.REJECT_MALFORMED
                        }
                        optPos += 4 + optLen
                    }
                    out.hasEdns = true
                    out.ednsUdpPayloadSize = rrClass.coerceIn(
                        VpnConfiguration.NON_EDNS_UDP_PAYLOAD,
                        VpnConfiguration.MAX_EDNS_UDP_PAYLOAD
                    )
                    out.ednsVersion = ((rrTtl ushr 16) and 0xFFL).toInt()
                    out.ednsDnssecOk = (rrTtl and 0x8000L) != 0L
                }

                pos = rdataEnd
                idx++
            }
        }

        return PacketParseResult.DNS_UDP_QUERY
    }

    /**
     * Decodes a DNS QNAME safely with zero allocations:
     * - Rejects forward compression pointers and self-loops (target must be strictly < current pos)
     * - Rejects pointers targeting inside the 12-byte DNS header
     * - Caps pointer jumps at [MAX_POINTER_JUMPS]
     * - Rejects reserved label prefix types (0x40 / 0x80)
     * - Populates both forwardDomainBytes ("sub.ads.example.com") and
     *   reversedDomainBytes ("com.example.ads.sub") in lowercase ASCII.
     *
     * Returns wire offset immediately after QNAME, or -1 if malformed.
     */
    private fun decodeDnsNameSafe(
        buf: ByteBuffer,
        dnsOff: Int,
        startOffset: Int,
        dnsEnd: Int,
        out: ParsedDnsPacket
    ): Int {
        var pos = startOffset
        var wireEnd = -1
        var jumped = false
        var jumps = 0
        var fwdPos = 0
        var labelCount = 0

        while (true) {
            if (pos < dnsOff || pos >= dnsEnd) return -1
            val lenByte = u8(buf, pos)

            when {
                lenByte == 0 -> {
                    if (!jumped) wireEnd = pos + 1
                    break
                }
                (lenByte and 0xC0) == 0xC0 -> {
                    if (pos + 1 >= dnsEnd) return -1
                    jumps++
                    if (jumps > MAX_POINTER_JUMPS) return -1
                    val ptr = ((lenByte and 0x3F) shl 8) or u8(buf, pos + 1)
                    if (ptr < 12) return -1
                    val target = dnsOff + ptr
                    // Strictly backward jumps mathematically guarantee zero cycles and reject forward pointers
                    if (target >= pos || target >= dnsEnd) return -1
                    if (!jumped) {
                        wireEnd = pos + 2
                        jumped = true
                    }
                    pos = target
                }
                (lenByte and 0xC0) != 0 -> {
                    // Reserved RFC 1035/6891 label bits (01 or 10)
                    return -1
                }
                else -> {
                    val labelLen = lenByte
                    if (labelLen > 63 || pos + 1 + labelLen > dnsEnd) return -1
                    if (labelCount >= out.labelStarts.size) return -1
                    val separator = if (fwdPos > 0) 1 else 0
                    if (fwdPos + separator + labelLen > 253) return -1

                    if (separator == 1) {
                        out.forwardDomainBytes[fwdPos++] = DOT_BYTE
                    }
                    val labelStart = fwdPos
                    for (i in 0 until labelLen) {
                        val raw = u8(buf, pos + 1 + i)
                        if (!isAllowedQueryLabelChar(raw)) return -1
                        val lower = if (raw in 'A'.code..'Z'.code) raw or 0x20 else raw
                        out.forwardDomainBytes[fwdPos++] = lower.toByte()
                    }
                    out.labelStarts[labelCount] = labelStart
                    out.labelLengths[labelCount] = labelLen
                    labelCount++
                    pos += 1 + labelLen
                }
            }
        }

        out.forwardDomainLength = fwdPos
        out.labelCount = labelCount

        // Reverse labels into reversedDomainBytes (zero allocations)
        var revPos = 0
        for (i in labelCount - 1 downTo 0) {
            if (revPos > 0) {
                out.reversedDomainBytes[revPos++] = DOT_BYTE
            }
            val start = out.labelStarts[i]
            val len = out.labelLengths[i]
            System.arraycopy(out.forwardDomainBytes, start, out.reversedDomainBytes, revPos, len)
            revPos += len
        }
        out.reversedDomainLength = revPos

        return wireEnd
    }

    /**
     * Skips any DNS NAME field safely (used for additional-record parsing).
     * Returns offset immediately after the name, or -1 if malformed.
     */
    private fun skipDnsNameSafe(
        buf: ByteBuffer,
        dnsOff: Int,
        startOffset: Int,
        dnsEnd: Int
    ): Int {
        var pos = startOffset
        var wireEnd = -1
        var jumped = false
        var jumps = 0
        var walkedBytes = 0

        while (true) {
            if (pos < dnsOff || pos >= dnsEnd) return -1
            val lenByte = u8(buf, pos)
            when {
                lenByte == 0 -> {
                    if (!jumped) wireEnd = pos + 1
                    return wireEnd
                }
                (lenByte and 0xC0) == 0xC0 -> {
                    if (pos + 1 >= dnsEnd) return -1
                    jumps++
                    if (jumps > MAX_POINTER_JUMPS) return -1
                    val ptr = ((lenByte and 0x3F) shl 8) or u8(buf, pos + 1)
                    if (ptr < 12) return -1
                    val target = dnsOff + ptr
                    if (target >= pos || target >= dnsEnd) return -1
                    if (!jumped) {
                        wireEnd = pos + 2
                        jumped = true
                    }
                    pos = target
                }
                (lenByte and 0xC0) != 0 -> return -1
                else -> {
                    if (lenByte > 63 || pos + 1 + lenByte > dnsEnd) return -1
                    walkedBytes += 1 + lenByte
                    if (walkedBytes > 255) return -1
                    pos += 1 + lenByte
                }
            }
        }
    }

    /**
     * Builds a complete IPv4/IPv6 + UDP + synthetic DNS blocking reply into [output].
     * Preserves TXID, RD flag, and the exact wire Question section.
     * Emits non-zero TTL (default 60s) on both positive sinkhole records (0.0.0.0 / ::)
     * and negative-cache RFC 2308 SOA records (NODATA / NXDOMAIN) to avoid retry storms.
     *
     * Returns total packet length written to [output], with [output] positioned [0, length).
     */
    fun buildBlockedResponse(
        queryPacket: ByteBuffer,
        parsed: ParsedDnsPacket,
        policy: BlockingPolicy,
        ttlSeconds: Int,
        mtu: Int,
        output: ByteBuffer
    ): Int {
        val safeTtl = ttlSeconds.coerceIn(
            VpnConfiguration.MIN_SINKHOLE_TTL_SECONDS,
            VpnConfiguration.MAX_SINKHOLE_TTL_SECONDS
        )
        val ipHdrLen = if (parsed.ipVersion == 6) 40 else 20
        val udpOffset = ipHdrLen
        val dnsOffset = udpOffset + 8

        output.clear()
        val questionLen = parsed.questionEndOffset - (parsed.dnsOffset + 12)
        if (questionLen <= 0 || dnsOffset + 12 + questionLen + 64 > output.capacity()) {
            return -1
        }

        // Write DNS Header placeholder; fill flags/counts once section lengths are known
        putU16(output, dnsOffset + 0, parsed.txId)
        val rdFlag = if (parsed.rdBit) DNS_FLAG_RD else 0
        var rcode = DNS_RCODE_NOERROR
        var anCount = 0
        var nsCount = 0
        var arCount = 0

        // Copy original Question section verbatim
        var cursor = dnsOffset + 12
        for (i in 0 until questionLen) {
            output.put(cursor++, queryPacket.get(parsed.dnsOffset + 12 + i))
        }

        val isInClass = parsed.qClass == QCLASS_IN
        when {
            policy == BlockingPolicy.NXDOMAIN -> {
                rcode = DNS_RCODE_NXDOMAIN
                // Attach compact RFC 2308 negative-cache SOA (TTL = safeTtl)
                cursor = writeSyntheticSoa(output, cursor, safeTtl)
                nsCount = 1
            }
            policy == BlockingPolicy.NODATA || !isInClass -> {
                rcode = DNS_RCODE_NOERROR
                cursor = writeSyntheticSoa(output, cursor, safeTtl)
                nsCount = 1
            }
            parsed.qType == RR_TYPE_A -> {
                // Answer: C0 0C | TYPE=1 | CLASS=1 | TTL | RDLEN=4 | 0.0.0.0
                putU16(output, cursor, 0xC00C); cursor += 2
                putU16(output, cursor, RR_TYPE_A); cursor += 2
                putU16(output, cursor, QCLASS_IN); cursor += 2
                putU32(output, cursor, safeTtl.toLong()); cursor += 4
                putU16(output, cursor, 4); cursor += 2
                output.put(cursor++, 0); output.put(cursor++, 0)
                output.put(cursor++, 0); output.put(cursor++, 0)
                anCount = 1
            }
            parsed.qType == RR_TYPE_AAAA -> {
                // Answer: C0 0C | TYPE=28 | CLASS=1 | TTL | RDLEN=16 | ::
                putU16(output, cursor, 0xC00C); cursor += 2
                putU16(output, cursor, RR_TYPE_AAAA); cursor += 2
                putU16(output, cursor, QCLASS_IN); cursor += 2
                putU32(output, cursor, safeTtl.toLong()); cursor += 4
                putU16(output, cursor, 16); cursor += 2
                for (i in 0 until 16) output.put(cursor++, 0)
                anCount = 1
            }
            else -> {
                // HTTPS (65), SVCB (64), TXT (16), SRV (33), etc. -> NOERROR NODATA + SOA TTL
                rcode = DNS_RCODE_NOERROR
                cursor = writeSyntheticSoa(output, cursor, safeTtl)
                nsCount = 1
            }
        }

        // Mirror minimal EDNS0 OPT if the client sent one
        if (parsed.hasEdns && cursor + 11 <= output.capacity()) {
            val advertisedPayload = parsed.maxAllowedDnsResponsePayload(mtu)
            output.put(cursor++, 0) // root name
            putU16(output, cursor, RR_TYPE_OPT); cursor += 2
            putU16(output, cursor, advertisedPayload); cursor += 2
            putU32(output, cursor, 0L); cursor += 4
            putU16(output, cursor, 0); cursor += 2
            arCount = 1
        }

        val flags = DNS_FLAG_QR or DNS_FLAG_RA or rdFlag or rcode
        putU16(output, dnsOffset + 2, flags)
        putU16(output, dnsOffset + 4, 1)
        putU16(output, dnsOffset + 6, anCount)
        putU16(output, dnsOffset + 8, nsCount)
        putU16(output, dnsOffset + 10, arCount)

        val dnsRespLen = cursor - dnsOffset
        return wrapDnsPayloadInIpUdp(
            output = output,
            ipVersion = parsed.ipVersion,
            replySrcIp = parsed.dstIp,
            replyDstIp = parsed.srcIp,
            replySrcPort = parsed.dstPort,
            replyDstPort = parsed.srcPort,
            dnsPayloadLen = dnsRespLen
        )
    }

    /**
     * Wraps an already-received upstream DNS response payload (in [upstreamPayload],
     * indices [0, payloadLen)) into a complete IPv4/IPv6 + UDP packet inside [output].
     *
     * Enforces client EDNS0 / non-EDNS0 (512B) and MTU limits: if [payloadLen] exceeds
     * [ParsedDnsPacket.maxAllowedDnsResponsePayload], emits a clean truncated DNS reply
     * (`TC=1`, original header + question section, empty answer/authority/additional).
     */
    fun buildForwardedResponse(
        parsed: ParsedDnsPacket,
        upstreamPayload: ByteBuffer,
        payloadLen: Int,
        mtu: Int,
        output: ByteBuffer
    ): Int {
        if (payloadLen < 12) return -1
        val ipHdrLen = if (parsed.ipVersion == 6) 40 else 20
        val dnsOffset = ipHdrLen + 8
        val maxAllowed = parsed.maxAllowedDnsResponsePayload(mtu)

        output.clear()
        val finalDnsLen: Int
        if (payloadLen <= maxAllowed && dnsOffset + payloadLen <= output.capacity()) {
            for (i in 0 until payloadLen) {
                output.put(dnsOffset + i, upstreamPayload.get(i))
            }
            // Guarantee original client TXID is restored
            putU16(output, dnsOffset, parsed.txId)
            finalDnsLen = payloadLen
        } else {
            // Safe truncation (TC=1): preserve 12-byte header + exact Question section only
            val qEnd = findQuestionEndInResponse(upstreamPayload, payloadLen)
            val copyEnd = if (qEnd in 12..maxAllowed) qEnd else 12
            if (dnsOffset + copyEnd > output.capacity()) return -1
            for (i in 0 until copyEnd) {
                output.put(dnsOffset + i, upstreamPayload.get(i))
            }
            val origFlags = u16(upstreamPayload, 2)
            val rdFlag = if (parsed.rdBit) DNS_FLAG_RD else 0
            val tcFlags = (origFlags and 0x000F) or DNS_FLAG_QR or DNS_FLAG_RA or DNS_FLAG_TC or rdFlag
            putU16(output, dnsOffset, parsed.txId)
            putU16(output, dnsOffset + 2, tcFlags)
            putU16(output, dnsOffset + 4, if (copyEnd > 12) 1 else 0)
            putU16(output, dnsOffset + 6, 0)
            putU16(output, dnsOffset + 8, 0)
            putU16(output, dnsOffset + 10, 0)
            finalDnsLen = copyEnd
        }

        return wrapDnsPayloadInIpUdp(
            output = output,
            ipVersion = parsed.ipVersion,
            replySrcIp = parsed.dstIp,
            replyDstIp = parsed.srcIp,
            replySrcPort = parsed.dstPort,
            replyDstPort = parsed.srcPort,
            dnsPayloadLen = finalDnsLen
        )
    }

    /**
     * Wraps a raw DNS reply byte array (e.g. cache hit) into IP+UDP with patched client TXID.
     */
    fun buildCachedResponse(
        parsed: ParsedDnsPacket,
        cachedDnsBytes: ByteArray,
        cachedLen: Int,
        mtu: Int,
        output: ByteBuffer
    ): Int {
        val wrapped = ByteBuffer.wrap(cachedDnsBytes, 0, cachedLen)
        return buildForwardedResponse(parsed, wrapped, cachedLen, mtu, output)
    }

    /**
     * Builds an immediate SERVFAIL reply so clients fail fast instead of waiting out their own
     * multi-second retry timers when upstream resolution fails or the query pool is saturated.
     * Needs only routing metadata, so it also works on [ParsedDnsPacket.copyRoutingTo] copies.
     */
    fun buildServfailResponse(
        parsed: ParsedDnsPacket,
        mtu: Int,
        output: ByteBuffer
    ): Int {
        val ipHdrLen = if (parsed.ipVersion == 6) 40 else 20
        val dnsOffset = ipHdrLen + 8
        val nameLen = parsed.forwardDomainLength
        // Header + encoded QNAME (at most nameLen + 2) + QTYPE/QCLASS + optional OPT RR
        if (dnsOffset + 12 + nameLen + 2 + 4 + 11 > output.capacity()) return -1

        output.clear()
        val rdFlag = if (parsed.rdBit) DNS_FLAG_RD else 0
        putU16(output, dnsOffset, parsed.txId)
        putU16(output, dnsOffset + 2, DNS_FLAG_QR or DNS_FLAG_RA or rdFlag or DNS_RCODE_SERVFAIL)
        putU16(output, dnsOffset + 4, 1)
        putU16(output, dnsOffset + 6, 0)
        putU16(output, dnsOffset + 8, 0)

        // Re-encode QNAME from the validated dotted form ('.' can never occur inside a label)
        var cursor = dnsOffset + 12
        var labelStart = 0
        for (i in 0..nameLen) {
            if (i == nameLen || parsed.forwardDomainBytes[i] == DOT_BYTE) {
                val labelLen = i - labelStart
                if (labelLen > 0) {
                    output.put(cursor++, labelLen.toByte())
                    for (j in labelStart until i) {
                        output.put(cursor++, parsed.forwardDomainBytes[j])
                    }
                }
                labelStart = i + 1
            }
        }
        output.put(cursor++, 0)
        putU16(output, cursor, parsed.qType); cursor += 2
        putU16(output, cursor, parsed.qClass); cursor += 2

        var arCount = 0
        if (parsed.hasEdns) {
            output.put(cursor++, 0)
            putU16(output, cursor, RR_TYPE_OPT); cursor += 2
            putU16(output, cursor, parsed.maxAllowedDnsResponsePayload(mtu)); cursor += 2
            putU32(output, cursor, 0L); cursor += 4
            putU16(output, cursor, 0); cursor += 2
            arCount = 1
        }
        putU16(output, dnsOffset + 10, arCount)

        return wrapDnsPayloadInIpUdp(
            output = output,
            ipVersion = parsed.ipVersion,
            replySrcIp = parsed.dstIp,
            replyDstIp = parsed.srcIp,
            replySrcPort = parsed.dstPort,
            replyDstPort = parsed.srcPort,
            dnsPayloadLen = cursor - dnsOffset
        )
    }

    /**
     * Validates that an upstream DNS response matches the original request's
     * transaction ID, QR=1 flag, QDCOUNT=1, QNAME (case-insensitive), QTYPE, and QCLASS.
     */
    fun validateUpstreamResponse(
        response: ByteBuffer,
        responseLen: Int,
        expectedTxId: Int,
        expectedQnameWire: ByteArray,
        expectedQnameWireLen: Int,
        expectedQType: Int,
        expectedQClass: Int
    ): Boolean {
        if (responseLen < 12) return false
        val rxTxId = u16(response, 0)
        if (rxTxId != expectedTxId) return false
        val flags = u16(response, 2)
        if ((flags and DNS_FLAG_QR) == 0) return false
        val qdCount = u16(response, 4)
        if (qdCount != 1) return false

        val afterName = 12 + expectedQnameWireLen
        if (afterName + 4 > responseLen) return false

        // Compare wire QNAME bytes case-insensitively
        for (i in 0 until expectedQnameWireLen) {
            val a = u8(response, 12 + i)
            val b = expectedQnameWire[i].toInt() and 0xFF
            val al = if (a in 'A'.code..'Z'.code) a or 0x20 else a
            val bl = if (b in 'A'.code..'Z'.code) b or 0x20 else b
            if (al != bl) return false
        }
        val rxQType = u16(response, afterName)
        val rxQClass = u16(response, afterName + 2)
        return rxQType == expectedQType && rxQClass == expectedQClass
    }

    private fun findQuestionEndInResponse(buf: ByteBuffer, len: Int): Int {
        if (len < 12 || u16(buf, 4) != 1) return -1
        val afterName = skipDnsNameSafe(buf, 0, 12, len)
        if (afterName < 0 || afterName + 4 > len) return -1
        return afterName + 4
    }

    private fun writeSyntheticSoa(output: ByteBuffer, startOffset: Int, ttlSeconds: Int): Int {
        var c = startOffset
        putU16(output, c, 0xC00C); c += 2          // NAME: pointer to QNAME at offset 12
        putU16(output, c, RR_TYPE_SOA); c += 2     // TYPE: SOA (6)
        putU16(output, c, QCLASS_IN); c += 2       // CLASS: IN (1)
        putU32(output, c, ttlSeconds.toLong()); c += 4
        putU16(output, c, 22); c += 2              // RDLENGTH: 1 + 1 + 5*4 = 22
        output.put(c++, 0)                         // MNAME: "."
        output.put(c++, 0)                         // RNAME: "."
        putU32(output, c, 1L); c += 4              // SERIAL
        putU32(output, c, 3600L); c += 4           // REFRESH
        putU32(output, c, 600L); c += 4            // RETRY
        putU32(output, c, 86400L); c += 4          // EXPIRE
        putU32(output, c, ttlSeconds.toLong()); c += 4 // MINIMUM
        return c
    }

    private fun wrapDnsPayloadInIpUdp(
        output: ByteBuffer,
        ipVersion: Int,
        replySrcIp: ByteArray,
        replyDstIp: ByteArray,
        replySrcPort: Int,
        replyDstPort: Int,
        dnsPayloadLen: Int
    ): Int {
        val udpLen = 8 + dnsPayloadLen
        val ipHdrLen = if (ipVersion == 6) 40 else 20
        val totalLen = ipHdrLen + udpLen

        if (ipVersion == 4) {
            writeIpv4Header(output, totalLen, PROTO_UDP, replySrcIp, replyDstIp)
        } else {
            writeIpv6Header(output, udpLen, PROTO_UDP, replySrcIp, replyDstIp)
        }

        // Write UDP header
        putU16(output, ipHdrLen + 0, replySrcPort)
        putU16(output, ipHdrLen + 2, replyDstPort)
        putU16(output, ipHdrLen + 4, udpLen)
        putU16(output, ipHdrLen + 6, 0)

        var udpChecksum = computeTransportChecksum(
            buf = output,
            ipVersion = ipVersion,
            srcIp = replySrcIp,
            dstIp = replyDstIp,
            protocol = PROTO_UDP,
            transportOffset = ipHdrLen,
            transportLen = udpLen,
            zeroChecksumFieldOffset = ipHdrLen + 6
        )
        // Per RFC 768 / 8200, computed UDP checksum 0 must be transmitted as 0xFFFF
        if (udpChecksum == 0) udpChecksum = 0xFFFF
        putU16(output, ipHdrLen + 6, udpChecksum)

        output.position(0)
        output.limit(totalLen)
        return totalLen
    }

    private fun writeTcpResetPacket(
        output: ByteBuffer,
        ipVersion: Int,
        replySrcIp: ByteArray,
        replyDstIp: ByteArray,
        replySrcPort: Int,
        replyDstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int
    ): Int {
        val tcpLen = 20
        val ipHdrLen = if (ipVersion == 6) 40 else 20
        val totalLen = ipHdrLen + tcpLen
        if (totalLen > output.capacity()) return -1

        output.clear()
        if (ipVersion == 4) {
            writeIpv4Header(output, totalLen, PROTO_TCP, replySrcIp, replyDstIp)
        } else {
            writeIpv6Header(output, tcpLen, PROTO_TCP, replySrcIp, replyDstIp)
        }

        putU16(output, ipHdrLen + 0, replySrcPort)
        putU16(output, ipHdrLen + 2, replyDstPort)
        putU32(output, ipHdrLen + 4, seqNum)
        putU32(output, ipHdrLen + 8, ackNum)
        output.put(ipHdrLen + 12, 0x50.toByte()) // Data offset = 5 (20 bytes)
        output.put(ipHdrLen + 13, (flags and 0xFF).toByte())
        putU16(output, ipHdrLen + 14, 0)         // Window = 0
        putU16(output, ipHdrLen + 16, 0)         // Checksum placeholder
        putU16(output, ipHdrLen + 18, 0)         // Urgent ptr = 0

        val tcpChecksum = computeTransportChecksum(
            buf = output,
            ipVersion = ipVersion,
            srcIp = replySrcIp,
            dstIp = replyDstIp,
            protocol = PROTO_TCP,
            transportOffset = ipHdrLen,
            transportLen = tcpLen,
            zeroChecksumFieldOffset = ipHdrLen + 16
        )
        putU16(output, ipHdrLen + 16, tcpChecksum)

        output.position(0)
        output.limit(totalLen)
        return totalLen
    }

    private fun writeIpv4Header(
        output: ByteBuffer,
        totalLen: Int,
        protocol: Int,
        srcIp: ByteArray,
        dstIp: ByteArray
    ) {
        output.put(0, 0x45.toByte()) // Version=4, IHL=5 (20 bytes)
        output.put(1, 0)             // DSCP/ECN
        putU16(output, 2, totalLen)
        putU16(output, 4, 0)         // Identification
        putU16(output, 6, 0x4000)    // Don't Fragment
        output.put(8, 64.toByte())   // TTL
        output.put(9, protocol.toByte())
        putU16(output, 10, 0)        // Checksum placeholder
        for (i in 0 until 4) {
            output.put(12 + i, srcIp[i])
            output.put(16 + i, dstIp[i])
        }
        val ipChecksum = computeIpv4HeaderChecksum(output, 0, 20)
        putU16(output, 10, ipChecksum)
    }

    private fun writeIpv6Header(
        output: ByteBuffer,
        payloadLen: Int,
        nextHeader: Int,
        srcIp: ByteArray,
        dstIp: ByteArray
    ) {
        output.put(0, 0x60.toByte()) // Version=6
        output.put(1, 0)
        output.put(2, 0)
        output.put(3, 0)
        putU16(output, 4, payloadLen)
        output.put(6, nextHeader.toByte())
        output.put(7, 64.toByte())   // Hop Limit
        for (i in 0 until 16) {
            output.put(8 + i, srcIp[i])
            output.put(24 + i, dstIp[i])
        }
    }

    companion object {
        const val PROTO_TCP = 6
        const val PROTO_UDP = 17

        private const val EXT_HOP_BY_HOP = 0
        private const val EXT_ROUTING = 43
        private const val EXT_FRAGMENT = 44
        private const val EXT_AUTH = 51
        private const val EXT_DEST_OPTIONS = 60

        const val TCP_FLAG_FIN = 0x01
        const val TCP_FLAG_SYN = 0x02
        const val TCP_FLAG_RST = 0x04
        const val TCP_FLAG_ACK = 0x10

        const val DNS_FLAG_QR = 0x8000
        const val DNS_FLAG_TC = 0x0200
        const val DNS_FLAG_RD = 0x0100
        const val DNS_FLAG_RA = 0x0080

        const val DNS_RCODE_NOERROR = 0
        const val DNS_RCODE_SERVFAIL = 2
        const val DNS_RCODE_NXDOMAIN = 3

        const val RR_TYPE_A = 1
        const val RR_TYPE_SOA = 6
        const val RR_TYPE_AAAA = 28
        const val RR_TYPE_OPT = 41
        const val RR_TYPE_SVCB = 64
        const val RR_TYPE_HTTPS = 65
        const val QCLASS_IN = 1

        private const val MAX_POINTER_JUMPS = 8
        private const val MAX_IPV6_EXT_HEADERS = 8
        private const val DOT_BYTE: Byte = '.'.code.toByte()

        fun u8(buf: ByteBuffer, offset: Int): Int = buf.get(offset).toInt() and 0xFF

        fun u16(buf: ByteBuffer, offset: Int): Int =
            ((buf.get(offset).toInt() and 0xFF) shl 8) or
                (buf.get(offset + 1).toInt() and 0xFF)

        fun u32(buf: ByteBuffer, offset: Int): Long =
            ((buf.get(offset).toLong() and 0xFFL) shl 24) or
                ((buf.get(offset + 1).toLong() and 0xFFL) shl 16) or
                ((buf.get(offset + 2).toLong() and 0xFFL) shl 8) or
                (buf.get(offset + 3).toLong() and 0xFFL)

        fun putU16(buf: ByteBuffer, offset: Int, value: Int) {
            buf.put(offset, ((value ushr 8) and 0xFF).toByte())
            buf.put(offset + 1, (value and 0xFF).toByte())
        }

        fun putU32(buf: ByteBuffer, offset: Int, value: Long) {
            buf.put(offset, ((value ushr 24) and 0xFFL).toByte())
            buf.put(offset + 1, ((value ushr 16) and 0xFFL).toByte())
            buf.put(offset + 2, ((value ushr 8) and 0xFFL).toByte())
            buf.put(offset + 3, (value and 0xFFL).toByte())
        }

        fun computeIpv4HeaderChecksum(buf: ByteBuffer, offset: Int, headerLen: Int): Int {
            var sum = 0
            var i = 0
            while (i < headerLen) {
                sum += u16(buf, offset + i)
                i += 2
            }
            while ((sum ushr 16) != 0) {
                sum = (sum and 0xFFFF) + (sum ushr 16)
            }
            return sum.inv() and 0xFFFF
        }

        /**
         * Computes RFC 1071 pseudo-header + transport (UDP or TCP) checksum.
         * Passing [zeroChecksumFieldOffset] = -1 verifies an existing checksum (0 = valid).
         */
        fun computeTransportChecksum(
            buf: ByteBuffer,
            ipVersion: Int,
            srcIp: ByteArray,
            dstIp: ByteArray,
            protocol: Int,
            transportOffset: Int,
            transportLen: Int,
            zeroChecksumFieldOffset: Int
        ): Int {
            var sum = 0
            if (ipVersion == 4) {
                sum += ((srcIp[0].toInt() and 0xFF) shl 8) or (srcIp[1].toInt() and 0xFF)
                sum += ((srcIp[2].toInt() and 0xFF) shl 8) or (srcIp[3].toInt() and 0xFF)
                sum += ((dstIp[0].toInt() and 0xFF) shl 8) or (dstIp[1].toInt() and 0xFF)
                sum += ((dstIp[2].toInt() and 0xFF) shl 8) or (dstIp[3].toInt() and 0xFF)
                sum += protocol and 0xFF
                sum += transportLen and 0xFFFF
            } else {
                var i = 0
                while (i < 16) {
                    sum += ((srcIp[i].toInt() and 0xFF) shl 8) or (srcIp[i + 1].toInt() and 0xFF)
                    sum += ((dstIp[i].toInt() and 0xFF) shl 8) or (dstIp[i + 1].toInt() and 0xFF)
                    i += 2
                }
                sum += (transportLen ushr 16) and 0xFFFF
                sum += transportLen and 0xFFFF
                sum += protocol and 0xFF
            }

            var i = 0
            while (i + 1 < transportLen) {
                val abs = transportOffset + i
                if (abs != zeroChecksumFieldOffset) {
                    sum += u16(buf, abs)
                }
                i += 2
            }
            if (i < transportLen) {
                sum += u8(buf, transportOffset + i) shl 8
            }

            while ((sum ushr 16) != 0) {
                sum = (sum and 0xFFFF) + (sum ushr 16)
            }
            return sum.inv() and 0xFFFF
        }

        private fun matchesBytes(buf: ByteBuffer, offset: Int, expected: ByteArray, len: Int): Boolean {
            for (i in 0 until len) {
                if (buf.get(offset + i) != expected[i]) return false
            }
            return true
        }

        private fun isAllowedQueryLabelChar(code: Int): Boolean {
            return (code in 'a'.code..'z'.code) ||
                (code in 'A'.code..'Z'.code) ||
                (code in '0'.code..'9'.code) ||
                code == '-'.code ||
                code == '_'.code
        }
    }
}
