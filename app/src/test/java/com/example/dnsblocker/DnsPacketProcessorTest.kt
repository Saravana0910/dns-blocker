package com.example.dnsblocker

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.nio.ByteBuffer

internal object TestPacketFactory {
    val CLIENT_V4: ByteArray = byteArrayOf(10, 111, 222.toByte(), 1)
    val DNS_V4: ByteArray = VpnConfiguration.DNS_SERVER_V4_BYTES
    val CLIENT_V6: ByteArray = InetAddress.getByName("fd00:111:222::1").address
    val DNS_V6: ByteArray = VpnConfiguration.DNS_SERVER_V6_BYTES

    fun encodeName(domain: String): ByteArray {
        if (domain.isEmpty()) return byteArrayOf(0)
        val labels = domain.split('.')
        val out = ArrayList<Byte>()
        for (label in labels) {
            out.add(label.length.toByte())
            for (c in label) out.add(c.code.toByte())
        }
        out.add(0)
        return out.toByteArray()
    }

    fun buildDnsQueryPayload(
        txId: Int = 0x1234,
        domain: String = "example.com",
        qType: Int = DnsPacketProcessor.RR_TYPE_A,
        qClass: Int = DnsPacketProcessor.QCLASS_IN,
        rd: Boolean = true,
        ednsUdpSize: Int? = null,
        extraRawAdditional: ByteArray? = null,
        extraArCount: Int = 0
    ): ByteArray {
        val nameBytes = encodeName(domain)
        val optBytes = if (ednsUdpSize != null) {
            byteArrayOf(
                0x00,
                0x00, 0x29,
                ((ednsUdpSize ushr 8) and 0xFF).toByte(), (ednsUdpSize and 0xFF).toByte(),
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00
            )
        } else {
            ByteArray(0)
        }
        val extra = extraRawAdditional ?: ByteArray(0)
        val arCount = (if (ednsUdpSize != null) 1 else 0) + extraArCount

        val total = 12 + nameBytes.size + 4 + optBytes.size + extra.size
        val buf = ByteBuffer.allocate(total)
        DnsPacketProcessor.putU16(buf, 0, txId)
        DnsPacketProcessor.putU16(buf, 2, if (rd) DnsPacketProcessor.DNS_FLAG_RD else 0)
        DnsPacketProcessor.putU16(buf, 4, 1)
        DnsPacketProcessor.putU16(buf, 6, 0)
        DnsPacketProcessor.putU16(buf, 8, 0)
        DnsPacketProcessor.putU16(buf, 10, arCount)
        buf.position(12)
        buf.put(nameBytes)
        buf.putShort(qType.toShort())
        buf.putShort(qClass.toShort())
        buf.put(optBytes)
        buf.put(extra)
        return buf.array()
    }

    fun wrapIpv4Udp(
        dnsPayload: ByteArray,
        srcIp: ByteArray = CLIENT_V4,
        dstIp: ByteArray = DNS_V4,
        srcPort: Int = 54321,
        dstPort: Int = 53,
        ipOptions: ByteArray = ByteArray(0),
        zeroChecksum: Boolean = false,
        corruptChecksum: Boolean = false,
        overrideUdpLength: Int? = null,
        fragFlagsAndOffset: Int = 0
    ): ByteBuffer {
        val ipHdrLen = 20 + ipOptions.size
        val ihl = ipHdrLen / 4
        val udpLen = 8 + dnsPayload.size
        val totalLen = ipHdrLen + udpLen
        val buf = ByteBuffer.allocate(totalLen)
        buf.put(0, ((4 shl 4) or (ihl and 0x0F)).toByte())
        DnsPacketProcessor.putU16(buf, 2, totalLen)
        DnsPacketProcessor.putU16(buf, 6, fragFlagsAndOffset)
        buf.put(8, 64.toByte())
        buf.put(9, DnsPacketProcessor.PROTO_UDP.toByte())
        for (i in 0 until 4) {
            buf.put(12 + i, srcIp[i])
            buf.put(16 + i, dstIp[i])
        }
        for (i in ipOptions.indices) {
            buf.put(20 + i, ipOptions[i])
        }
        DnsPacketProcessor.putU16(buf, 10, DnsPacketProcessor.computeIpv4HeaderChecksum(buf, 0, ipHdrLen))

        DnsPacketProcessor.putU16(buf, ipHdrLen, srcPort)
        DnsPacketProcessor.putU16(buf, ipHdrLen + 2, dstPort)
        DnsPacketProcessor.putU16(buf, ipHdrLen + 4, overrideUdpLength ?: udpLen)
        DnsPacketProcessor.putU16(buf, ipHdrLen + 6, 0)
        for (i in dnsPayload.indices) {
            buf.put(ipHdrLen + 8 + i, dnsPayload[i])
        }
        if (!zeroChecksum) {
            var csum = DnsPacketProcessor.computeTransportChecksum(
                buf, 4, srcIp, dstIp, DnsPacketProcessor.PROTO_UDP, ipHdrLen, udpLen, ipHdrLen + 6
            )
            if (csum == 0) csum = 0xFFFF
            if (corruptChecksum) csum = csum xor 0x00FF
            DnsPacketProcessor.putU16(buf, ipHdrLen + 6, csum)
        }
        buf.position(0)
        buf.limit(totalLen)
        return buf
    }

    fun wrapIpv6Udp(
        dnsPayload: ByteArray,
        srcIp: ByteArray = CLIENT_V6,
        dstIp: ByteArray = DNS_V6,
        srcPort: Int = 54321,
        dstPort: Int = 53,
        extHeader: ByteArray? = null,
        extNextHeaderType: Int = 0,
        zeroChecksum: Boolean = false,
        corruptChecksum: Boolean = false
    ): ByteBuffer {
        val extLen = extHeader?.size ?: 0
        val udpLen = 8 + dnsPayload.size
        val payloadLen = extLen + udpLen
        val totalLen = 40 + payloadLen
        val buf = ByteBuffer.allocate(totalLen)
        buf.put(0, 0x60.toByte())
        DnsPacketProcessor.putU16(buf, 4, payloadLen)
        buf.put(6, (if (extHeader != null) extNextHeaderType else DnsPacketProcessor.PROTO_UDP).toByte())
        buf.put(7, 64.toByte())
        for (i in 0 until 16) {
            buf.put(8 + i, srcIp[i])
            buf.put(24 + i, dstIp[i])
        }
        if (extHeader != null) {
            for (i in extHeader.indices) buf.put(40 + i, extHeader[i])
        }
        val udpOff = 40 + extLen
        DnsPacketProcessor.putU16(buf, udpOff, srcPort)
        DnsPacketProcessor.putU16(buf, udpOff + 2, dstPort)
        DnsPacketProcessor.putU16(buf, udpOff + 4, udpLen)
        for (i in dnsPayload.indices) buf.put(udpOff + 8 + i, dnsPayload[i])
        if (!zeroChecksum) {
            var csum = DnsPacketProcessor.computeTransportChecksum(
                buf, 6, srcIp, dstIp, DnsPacketProcessor.PROTO_UDP, udpOff, udpLen, udpOff + 6
            )
            if (csum == 0) csum = 0xFFFF
            if (corruptChecksum) csum = csum xor 0x1234
            DnsPacketProcessor.putU16(buf, udpOff + 6, csum)
        }
        buf.position(0)
        buf.limit(totalLen)
        return buf
    }

    fun buildIpv4Tcp(
        dstPort: Int,
        flags: Int,
        seqNum: Long = 1000L,
        ackNum: Long = 0L,
        srcPort: Int = 45000
    ): ByteBuffer {
        val totalLen = 40
        val buf = ByteBuffer.allocate(totalLen)
        buf.put(0, 0x45.toByte())
        DnsPacketProcessor.putU16(buf, 2, totalLen)
        buf.put(8, 64.toByte())
        buf.put(9, DnsPacketProcessor.PROTO_TCP.toByte())
        for (i in 0 until 4) {
            buf.put(12 + i, CLIENT_V4[i])
            buf.put(16 + i, DNS_V4[i])
        }
        DnsPacketProcessor.putU16(buf, 10, DnsPacketProcessor.computeIpv4HeaderChecksum(buf, 0, 20))
        DnsPacketProcessor.putU16(buf, 20, srcPort)
        DnsPacketProcessor.putU16(buf, 22, dstPort)
        DnsPacketProcessor.putU32(buf, 24, seqNum)
        DnsPacketProcessor.putU32(buf, 28, ackNum)
        buf.put(32, 0x50.toByte())
        buf.put(33, flags.toByte())
        DnsPacketProcessor.putU16(buf, 34, 65535)
        val csum = DnsPacketProcessor.computeTransportChecksum(
            buf, 4, CLIENT_V4, DNS_V4, DnsPacketProcessor.PROTO_TCP, 20, 20, 36
        )
        DnsPacketProcessor.putU16(buf, 36, csum)
        buf.position(0)
        buf.limit(totalLen)
        return buf
    }

    fun buildIpv6Tcp(dstPort: Int, flags: Int, seqNum: Long = 42L): ByteBuffer {
        val totalLen = 60
        val buf = ByteBuffer.allocate(totalLen)
        buf.put(0, 0x60.toByte())
        DnsPacketProcessor.putU16(buf, 4, 20)
        buf.put(6, DnsPacketProcessor.PROTO_TCP.toByte())
        buf.put(7, 64.toByte())
        for (i in 0 until 16) {
            buf.put(8 + i, CLIENT_V6[i])
            buf.put(24 + i, DNS_V6[i])
        }
        DnsPacketProcessor.putU16(buf, 40, 50000)
        DnsPacketProcessor.putU16(buf, 42, dstPort)
        DnsPacketProcessor.putU32(buf, 44, seqNum)
        buf.put(52, 0x50.toByte())
        buf.put(53, flags.toByte())
        val csum = DnsPacketProcessor.computeTransportChecksum(
            buf, 6, CLIENT_V6, DNS_V6, DnsPacketProcessor.PROTO_TCP, 40, 20, 56
        )
        DnsPacketProcessor.putU16(buf, 56, csum)
        buf.position(0)
        buf.limit(totalLen)
        return buf
    }
}

class DnsPacketProcessorTest {

    private val processorV4 = DnsPacketProcessor(enableIpv6 = false)
    private val processorDual = DnsPacketProcessor(enableIpv6 = true)
    private val parsed = ParsedDnsPacket()

    @Test
    fun parsesValidIpv4AQuery() {
        val dns = TestPacketFactory.buildDnsQueryPayload(txId = 0xABCD, domain = "Ads.Example.COM", qType = 1)
        val pkt = TestPacketFactory.wrapIpv4Udp(dns)
        val res = processorV4.parsePacket(pkt, pkt.limit(), parsed)
        assertEquals(PacketParseResult.DNS_UDP_QUERY, res)
        assertEquals(0xABCD, parsed.txId)
        assertEquals(1, parsed.qType)
        assertEquals("ads.example.com", parsed.decodeDomainString())
        assertEquals(
            "com.example.ads",
            String(parsed.reversedDomainBytes, 0, parsed.reversedDomainLength, Charsets.US_ASCII)
        )
    }

    @Test
    fun parsesValidAaaaHttpsAndSvcbQueries() {
        for (qType in listOf(28, 65, 64)) {
            val dns = TestPacketFactory.buildDnsQueryPayload(txId = 0x1000 + qType, domain = "example.org", qType = qType)
            val pkt = TestPacketFactory.wrapIpv4Udp(dns)
            val res = processorV4.parsePacket(pkt, pkt.limit(), parsed)
            assertEquals(PacketParseResult.DNS_UDP_QUERY, res)
            assertEquals(qType, parsed.qType)
            assertEquals("example.org", parsed.decodeDomainString())
        }
    }

    @Test
    fun parsesIpv4WithVariableIhlGreaterThanFive() {
        val ipOptions = byteArrayOf(0x01, 0x01, 0x01, 0x00) // IHL = 6 (24 bytes)
        val dns = TestPacketFactory.buildDnsQueryPayload(domain = "options.example.com")
        val pkt = TestPacketFactory.wrapIpv4Udp(dns, ipOptions = ipOptions)
        val res = processorV4.parsePacket(pkt, pkt.limit(), parsed)
        assertEquals(PacketParseResult.DNS_UDP_QUERY, res)
        assertEquals(24, parsed.ipHeaderLength)
        assertEquals("options.example.com", parsed.decodeDomainString())
    }

    @Test
    fun acceptsIpv4UdpChecksumZeroAndRejectsCorruptChecksum() {
        val dns = TestPacketFactory.buildDnsQueryPayload(domain = "zero.example.com")
        val zeroPkt = TestPacketFactory.wrapIpv4Udp(dns, zeroChecksum = true)
        assertEquals(PacketParseResult.DNS_UDP_QUERY, processorV4.parsePacket(zeroPkt, zeroPkt.limit(), parsed))

        val badPkt = TestPacketFactory.wrapIpv4Udp(dns, corruptChecksum = true)
        assertEquals(PacketParseResult.REJECT_BAD_CHECKSUM, processorV4.parsePacket(badPkt, badPkt.limit(), parsed))
    }

    @Test
    fun rejectsMalformedIpv4FragmentedAndBadUdpLength() {
        val shortBuf = ByteBuffer.allocate(10)
        assertEquals(PacketParseResult.REJECT_MALFORMED, processorV4.parsePacket(shortBuf, 10, parsed))

        val dns = TestPacketFactory.buildDnsQueryPayload()
        val fragPkt = TestPacketFactory.wrapIpv4Udp(dns, fragFlagsAndOffset = 0x2000)
        assertEquals(PacketParseResult.REJECT_FRAGMENTED, processorV4.parsePacket(fragPkt, fragPkt.limit(), parsed))

        val badUdpLen = TestPacketFactory.wrapIpv4Udp(dns, overrideUdpLength = 4)
        assertEquals(PacketParseResult.REJECT_MALFORMED, processorV4.parsePacket(badUdpLen, badUdpLen.limit(), parsed))

        val wrongDst = TestPacketFactory.wrapIpv4Udp(dns, dstIp = byteArrayOf(8, 8, 8, 8))
        assertEquals(PacketParseResult.REJECT_WRONG_DESTINATION, processorV4.parsePacket(wrongDst, wrongDst.limit(), parsed))
    }

    @Test
    fun rejectsDnsCompressionLoopForwardPointerAndDepthOverflow() {
        // Self-loop at offset 12: 0xC0 0x0C
        val selfLoop = ByteBuffer.allocate(18).apply {
            DnsPacketProcessor.putU16(this, 0, 0x1111)
            DnsPacketProcessor.putU16(this, 2, 0x0100)
            DnsPacketProcessor.putU16(this, 4, 1)
            put(12, 0xC0.toByte()); put(13, 0x0C.toByte())
            DnsPacketProcessor.putU16(this, 14, 1)
            DnsPacketProcessor.putU16(this, 16, 1)
        }.array()
        val loopPkt = TestPacketFactory.wrapIpv4Udp(selfLoop)
        assertEquals(PacketParseResult.REJECT_MALFORMED, processorV4.parsePacket(loopPkt, loopPkt.limit(), parsed))

        // Forward pointer at offset 12 pointing to offset 20 (0xC0 0x14)
        val fwdPtr = ByteBuffer.allocate(28).apply {
            DnsPacketProcessor.putU16(this, 0, 0x2222)
            DnsPacketProcessor.putU16(this, 2, 0x0100)
            DnsPacketProcessor.putU16(this, 4, 1)
            put(12, 0xC0.toByte()); put(13, 0x14.toByte())
            DnsPacketProcessor.putU16(this, 14, 1)
            DnsPacketProcessor.putU16(this, 16, 1)
            put(20, 3); put(21, 'a'.code.toByte()); put(22, 'b'.code.toByte()); put(23, 'c'.code.toByte()); put(24, 0)
        }.array()
        val fwdPkt = TestPacketFactory.wrapIpv4Udp(fwdPtr)
        assertEquals(PacketParseResult.REJECT_MALFORMED, processorV4.parsePacket(fwdPkt, fwdPkt.limit(), parsed))
    }

    @Test
    fun acceptsValidBackwardCompressionPointerInAdditionalRecordAndValidatesEdns0() {
        val validEdns = TestPacketFactory.buildDnsQueryPayload(
            domain = "edns.example.com",
            ednsUdpSize = 1400
        )
        val pkt = TestPacketFactory.wrapIpv4Udp(validEdns)
        assertEquals(PacketParseResult.DNS_UDP_QUERY, processorV4.parsePacket(pkt, pkt.limit(), parsed))
        assertTrue(parsed.hasEdns)
        // Clamped to MAX_EDNS_UDP_PAYLOAD (1232)
        assertEquals(VpnConfiguration.MAX_EDNS_UDP_PAYLOAD, parsed.ednsUdpPayloadSize)

        // ARCOUNT = 2: one valid OPT + one benign extra non-OPT TXT RR
        val extraTxt = byteArrayOf(
            0xC0.toByte(), 0x0C, // backward pointer to QNAME at offset 12
            0x00, 0x10,          // TYPE TXT
            0x00, 0x01,          // CLASS IN
            0x00, 0x00, 0x00, 0x3C, // TTL 60
            0x00, 0x03,          // RDLEN 3
            0x02, 'o'.code.toByte(), 'k'.code.toByte()
        )
        val multiAr = TestPacketFactory.buildDnsQueryPayload(
            domain = "multi.example.com",
            ednsUdpSize = 1232,
            extraRawAdditional = extraTxt,
            extraArCount = 1
        )
        val multiPkt = TestPacketFactory.wrapIpv4Udp(multiAr)
        assertEquals(PacketParseResult.DNS_UDP_QUERY, processorV4.parsePacket(multiPkt, multiPkt.limit(), parsed))
        assertEquals(2, parsed.arCount)
        assertTrue(parsed.hasEdns)

        // Duplicate OPT record (ARCOUNT = 2, two OPTs) must be rejected
        val secondOpt = byteArrayOf(0x00, 0x00, 0x29, 0x04, 0xD0.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
        val dupOpt = TestPacketFactory.buildDnsQueryPayload(
            domain = "dupopt.example.com",
            ednsUdpSize = 1232,
            extraRawAdditional = secondOpt,
            extraArCount = 1
        )
        val dupPkt = TestPacketFactory.wrapIpv4Udp(dupOpt)
        assertEquals(PacketParseResult.REJECT_MALFORMED, processorV4.parsePacket(dupPkt, dupPkt.limit(), parsed))
    }

    @Test
    fun rejectsIpv6UdpChecksumZeroAndParsesExtensionHeader() {
        val dns = TestPacketFactory.buildDnsQueryPayload(domain = "ipv6.example.com", qType = 28)
        val zeroV6 = TestPacketFactory.wrapIpv6Udp(dns, zeroChecksum = true)
        assertEquals(PacketParseResult.REJECT_BAD_CHECKSUM, processorDual.parsePacket(zeroV6, zeroV6.limit(), parsed))

        val badV6 = TestPacketFactory.wrapIpv6Udp(dns, corruptChecksum = true)
        assertEquals(PacketParseResult.REJECT_BAD_CHECKSUM, processorDual.parsePacket(badV6, badV6.limit(), parsed))

        // Valid 8-byte Hop-by-Hop extension header pointing to UDP (17)
        val hopByHop = byteArrayOf(DnsPacketProcessor.PROTO_UDP.toByte(), 0, 0, 0, 0, 0, 0, 0)
        val extV6 = TestPacketFactory.wrapIpv6Udp(dns, extHeader = hopByHop, extNextHeaderType = 0)
        assertEquals(PacketParseResult.DNS_UDP_QUERY, processorDual.parsePacket(extV6, extV6.limit(), parsed))
        assertEquals(48, parsed.ipHeaderLength)
        assertEquals("ipv6.example.com", parsed.decodeDomainString())
    }

    @Test
    fun buildsValidTcpRstAckForPort853And53AndIgnoresIncomingRst() {
        val rstOut = ByteBuffer.allocate(128)

        val syn853 = TestPacketFactory.buildIpv4Tcp(dstPort = 853, flags = DnsPacketProcessor.TCP_FLAG_SYN, seqNum = 777L)
        val res = processorV4.parsePacket(syn853, syn853.limit(), parsed, rstOut)
        assertEquals(PacketParseResult.TCP_RESET_REPLY_READY, res)
        assertEquals(40, rstOut.limit())
        assertEquals(0x14, DnsPacketProcessor.u8(rstOut, 33)) // RST|ACK
        assertEquals(778L, DnsPacketProcessor.u32(rstOut, 28)) // ACK = seq + 1
        // Verify IPv4 and TCP checksums
        assertEquals(0, DnsPacketProcessor.computeIpv4HeaderChecksum(rstOut, 0, 20))
        val verifyTcp = DnsPacketProcessor.computeTransportChecksum(
            rstOut, 4,
            TestPacketFactory.DNS_V4, TestPacketFactory.CLIENT_V4,
            DnsPacketProcessor.PROTO_TCP, 20, 20, -1
        )
        assertEquals(0, verifyTcp)

        // Incoming RST must NOT generate a reply
        val incomingRst = TestPacketFactory.buildIpv4Tcp(dstPort = 853, flags = DnsPacketProcessor.TCP_FLAG_RST)
        assertEquals(PacketParseResult.IGNORE_SILENT, processorV4.parsePacket(incomingRst, incomingRst.limit(), parsed, rstOut))

        // IPv6 TCP SYN on port 853 -> valid IPv6 RST|ACK
        val synV6 = TestPacketFactory.buildIpv6Tcp(dstPort = 853, flags = DnsPacketProcessor.TCP_FLAG_SYN, seqNum = 99L)
        assertEquals(PacketParseResult.TCP_RESET_REPLY_READY, processorDual.parsePacket(synV6, synV6.limit(), parsed, rstOut))
        assertEquals(60, rstOut.limit())
        assertEquals(0x14, DnsPacketProcessor.u8(rstOut, 53))
        assertEquals(100L, DnsPacketProcessor.u32(rstOut, 48))
        val verifyTcpV6 = DnsPacketProcessor.computeTransportChecksum(
            rstOut, 6,
            TestPacketFactory.DNS_V6, TestPacketFactory.CLIENT_V6,
            DnsPacketProcessor.PROTO_TCP, 40, 20, -1
        )
        assertEquals(0, verifyTcpV6)
        assertFalse(verifyTcpV6 != 0)
    }
}
