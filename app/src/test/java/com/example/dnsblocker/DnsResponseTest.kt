package com.example.dnsblocker

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer

class DnsResponseTest {

    private val processor = DnsPacketProcessor(enableIpv6 = true)
    private val parsed = ParsedDnsPacket()

    @Test
    fun buildsSinkholeARecordWithValidChecksumsAndPreservedTxId() {
        val dns = TestPacketFactory.buildDnsQueryPayload(txId = 0x55AA, domain = "ads.example.com", qType = 1, rd = true)
        val pkt = TestPacketFactory.wrapIpv4Udp(dns)
        assertEquals(PacketParseResult.DNS_UDP_QUERY, processor.parsePacket(pkt, pkt.limit(), parsed))

        val out = ByteBuffer.allocate(2048)
        val len = processor.buildBlockedResponse(
            queryPacket = pkt,
            parsed = parsed,
            policy = BlockingPolicy.UNSPECIFIED_IP,
            ttlSeconds = 60,
            mtu = 1500,
            output = out
        )
        assertTrue(len > 28 + 12)
        assertEquals(0, DnsPacketProcessor.computeIpv4HeaderChecksum(out, 0, 20))

        val udpLen = DnsPacketProcessor.u16(out, 24)
        val verifyUdp = DnsPacketProcessor.computeTransportChecksum(
            out, 4,
            TestPacketFactory.DNS_V4, TestPacketFactory.CLIENT_V4,
            DnsPacketProcessor.PROTO_UDP, 20, udpLen, -1
        )
        assertEquals(0, verifyUdp)

        // Check DNS header fields
        val dnsOff = 28
        assertEquals(0x55AA, DnsPacketProcessor.u16(out, dnsOff))
        val flags = DnsPacketProcessor.u16(out, dnsOff + 2)
        assertEquals(0x8180, flags) // QR=1, RD=1, RA=1, NOERROR
        assertEquals(1, DnsPacketProcessor.u16(out, dnsOff + 6)) // ANCOUNT = 1

        // Answer ends with 0.0.0.0 and TTL = 60
        assertEquals(0, DnsPacketProcessor.u8(out, len - 1))
        assertEquals(0, DnsPacketProcessor.u8(out, len - 2))
        assertEquals(0, DnsPacketProcessor.u8(out, len - 3))
        assertEquals(0, DnsPacketProcessor.u8(out, len - 4))
        assertEquals(60L, DnsPacketProcessor.u32(out, len - 10))
    }

    @Test
    fun buildsSinkholeAaaaAndHttpsNodataWithNegativeSoaTtl() {
        val out = ByteBuffer.allocate(2048)

        // AAAA -> ::
        val aaaa = TestPacketFactory.wrapIpv6Udp(
            TestPacketFactory.buildDnsQueryPayload(txId = 0x7777, domain = "ads.example.com", qType = 28)
        )
        assertEquals(PacketParseResult.DNS_UDP_QUERY, processor.parsePacket(aaaa, aaaa.limit(), parsed))
        val aaaaLen = processor.buildBlockedResponse(aaaa, parsed, BlockingPolicy.UNSPECIFIED_IP, 120, 1500, out)
        assertTrue(aaaaLen > 48 + 12)
        val udpLenV6 = DnsPacketProcessor.u16(out, 44)
        assertEquals(
            0,
            DnsPacketProcessor.computeTransportChecksum(
                out, 6,
                TestPacketFactory.DNS_V6, TestPacketFactory.CLIENT_V6,
                DnsPacketProcessor.PROTO_UDP, 40, udpLenV6, -1
            )
        )
        assertEquals(1, DnsPacketProcessor.u16(out, 48 + 6)) // ANCOUNT = 1

        // HTTPS (Type 65) -> NOERROR, ANCOUNT=0, NSCOUNT=1 (synthetic SOA for 60s caching)
        val https = TestPacketFactory.wrapIpv4Udp(
            TestPacketFactory.buildDnsQueryPayload(txId = 0x8888, domain = "ads.example.com", qType = 65)
        )
        assertEquals(PacketParseResult.DNS_UDP_QUERY, processor.parsePacket(https, https.limit(), parsed))
        processor.buildBlockedResponse(https, parsed, BlockingPolicy.UNSPECIFIED_IP, 60, 1500, out)
        assertEquals(0, DnsPacketProcessor.u16(out, 28 + 2) and 0x0F) // NOERROR
        assertEquals(0, DnsPacketProcessor.u16(out, 28 + 6))
        assertEquals(1, DnsPacketProcessor.u16(out, 28 + 8))

        // NXDOMAIN policy -> RCODE=3, NSCOUNT=1
        processor.buildBlockedResponse(https, parsed, BlockingPolicy.NXDOMAIN, 60, 1500, out)
        assertEquals(3, DnsPacketProcessor.u16(out, 28 + 2) and 0x0F)
        assertEquals(1, DnsPacketProcessor.u16(out, 28 + 8))
    }

    @Test
    fun buildsServfailFromRoutingCopyWithOriginalQuestionAndEdns() {
        val dns = TestPacketFactory.buildDnsQueryPayload(
            txId = 0x2468,
            domain = "slow.example.com",
            qType = 28,
            ednsUdpSize = 1232
        )
        val pkt = TestPacketFactory.wrapIpv4Udp(dns)
        assertEquals(PacketParseResult.DNS_UDP_QUERY, processor.parsePacket(pkt, pkt.limit(), parsed))
        // The async upstream-failure path only has the routing copy, not the original packet
        val routed = ParsedDnsPacket()
        parsed.copyRoutingTo(routed)

        val out = ByteBuffer.allocate(2048)
        val len = processor.buildServfailResponse(routed, 1500, out)
        assertTrue(len > 0)
        val udpLen = DnsPacketProcessor.u16(out, 24)
        assertEquals(
            0,
            DnsPacketProcessor.computeTransportChecksum(
                out, 4,
                TestPacketFactory.DNS_V4, TestPacketFactory.CLIENT_V4,
                DnsPacketProcessor.PROTO_UDP, 20, udpLen, -1
            )
        )
        assertEquals(54321, DnsPacketProcessor.u16(out, 22))

        val dnsOff = 28
        assertEquals(0x2468, DnsPacketProcessor.u16(out, dnsOff))
        assertEquals(0x8182, DnsPacketProcessor.u16(out, dnsOff + 2)) // QR, RD, RA, SERVFAIL
        assertEquals(1, DnsPacketProcessor.u16(out, dnsOff + 4))
        assertEquals(0, DnsPacketProcessor.u16(out, dnsOff + 6))
        assertEquals(0, DnsPacketProcessor.u16(out, dnsOff + 8))
        assertEquals(1, DnsPacketProcessor.u16(out, dnsOff + 10)) // mirrored OPT

        val questionLen = TestPacketFactory.encodeName("slow.example.com").size + 4
        for (i in 0 until questionLen) {
            assertEquals(dns[12 + i], out.get(dnsOff + 12 + i))
        }
        assertEquals(dnsOff + 12 + questionLen + 11, len)
    }

    @Test
    fun setsTcBitWhenUpstreamReplyExceedsNonEdnsOrMtuLimit() {
        val nonEdnsQuery = TestPacketFactory.wrapIpv4Udp(
            TestPacketFactory.buildDnsQueryPayload(txId = 0x4321, domain = "large.example.com", qType = 16)
        )
        assertEquals(PacketParseResult.DNS_UDP_QUERY, processor.parsePacket(nonEdnsQuery, nonEdnsQuery.limit(), parsed))

        // Build oversized 700-byte upstream response
        val bigResp = ByteBuffer.allocate(700)
        val qBytes = TestPacketFactory.buildDnsQueryPayload(txId = 0x4321, domain = "large.example.com", qType = 16)
        bigResp.put(qBytes)
        DnsPacketProcessor.putU16(bigResp, 2, 0x8180)
        DnsPacketProcessor.putU16(bigResp, 6, 5)
        bigResp.position(0)
        bigResp.limit(700)

        val out = ByteBuffer.allocate(2048)
        val builtLen = processor.buildForwardedResponse(parsed, bigResp, 700, 1500, out)
        assertTrue(builtLen < 28 + 512)
        val flags = DnsPacketProcessor.u16(out, 28 + 2)
        assertTrue((flags and DnsPacketProcessor.DNS_FLAG_TC) != 0)
        assertEquals(0, DnsPacketProcessor.u16(out, 28 + 6)) // ANCOUNT cleared cleanly
        assertEquals(0, DnsPacketProcessor.u16(out, 28 + 8))
        assertEquals(0, DnsPacketProcessor.u16(out, 28 + 10))
    }
}
