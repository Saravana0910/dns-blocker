package com.example.dnsblocker

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class UpstreamDnsResolverTest {

    private val noopBinder = object : UpstreamSocketBinder {
        override fun protect(socket: DatagramSocket): Boolean = true
        override fun bindToUnderlyingNetwork(socket: DatagramSocket): Boolean = true
    }

    private fun startMockDnsServer(
        responder: (DatagramSocket, DatagramPacket) -> Unit
    ): Pair<DatagramSocket, Thread> {
        val sock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val t = Thread {
            val buf = ByteArray(2048)
            while (!sock.isClosed) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    responder(sock, pkt)
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }
        return sock to t
    }

    private fun buildEchoReply(reqData: ByteArray, reqLen: Int, ipLastOctet: Int, ttl: Int = 60): ByteArray {
        val resp = ByteBuffer.allocate(reqLen + 16)
        resp.put(reqData, 0, reqLen)
        DnsPacketProcessor.putU16(resp, 2, 0x8180)
        DnsPacketProcessor.putU16(resp, 6, 1)
        resp.position(reqLen)
        resp.putShort(0xC00C.toShort())
        resp.putShort(1)
        resp.putShort(1)
        resp.putInt(ttl)
        resp.putShort(4)
        resp.put(93.toByte()); resp.put(184.toByte()); resp.put(216.toByte()); resp.put(ipLastOctet.toByte())
        return resp.array()
    }

    @Test
    fun preventsTxidCollisionsAcrossConcurrentQueriesWithIdenticalClientTxId() {
        val (server, _) = startMockDnsServer { sock, pkt ->
            val data = pkt.data.copyOf(pkt.length)
            val marker = data[12 + 1].toInt() and 0xFF
            val reply = buildEchoReply(data, pkt.length, marker)
            sock.send(DatagramPacket(reply, reply.size, pkt.address, pkt.port))
        }

        val count = 24
        val latch = CountDownLatch(count)
        val receivedOctets = ConcurrentHashMap<String, Int>()
        val processor = DnsPacketProcessor()
        val resolver = UpstreamDnsResolver(
            socketBinder = noopBinder,
            initialUpstream = InetSocketAddress("127.0.0.1", server.localPort),
            timeoutMs = 1500L,
            maxRetries = 0
        ) { parsed, respBuf, respLen, action, _ ->
            if (action == DnsAction.ALLOWED && respBuf != null) {
                // Verify original identical client TXID 0x1234 was restored
                assertEquals(0x1234, DnsPacketProcessor.u16(respBuf, 0))
                val octet = DnsPacketProcessor.u8(respBuf, respLen - 1)
                receivedOctets[parsed.decodeDomainString()] = octet
            }
            latch.countDown()
        }

        try {
            resolver.start()
            val parsed = ParsedDnsPacket()
            for (i in 0 until count) {
                val label = ('a'.code + (i % 26)).toChar()
                val domain = "${label}node$i.example.com"
                val dns = TestPacketFactory.buildDnsQueryPayload(txId = 0x1234, domain = domain)
                val pkt = TestPacketFactory.wrapIpv4Udp(dns)
                assertEquals(PacketParseResult.DNS_UDP_QUERY, processor.parsePacket(pkt, pkt.limit(), parsed))
                assertTrue(resolver.submitQuery(pkt, parsed))
            }
            assertTrue("Timed out waiting for concurrent DNS replies", latch.await(5, TimeUnit.SECONDS))
            assertEquals(count, receivedOctets.size)
            for (i in 0 until count) {
                val label = ('a'.code + (i % 26)).toChar()
                val domain = "${label}node$i.example.com"
                assertEquals(label.code, receivedOctets[domain])
            }
        } finally {
            resolver.stop()
            server.close()
        }
    }

    @Test
    fun rejectsSpoofedSourcePortAndHandlesTimeout() {
        val rogueSock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val (server, _) = startMockDnsServer { _, pkt ->
            // Send reply from wrong source port (spoofing attempt)
            val spoof = buildEchoReply(pkt.data, pkt.length, 99)
            rogueSock.send(DatagramPacket(spoof, spoof.size, pkt.address, pkt.port))
        }

        val latch = CountDownLatch(1)
        val resultAction = AtomicReference<DnsAction?>(null)
        val resolver = UpstreamDnsResolver(
            socketBinder = noopBinder,
            initialUpstream = InetSocketAddress("127.0.0.1", server.localPort),
            timeoutMs = 250L,
            maxRetries = 0
        ) { _, _, _, action, _ ->
            resultAction.set(action)
            latch.countDown()
        }

        try {
            resolver.start()
            val processor = DnsPacketProcessor()
            val parsed = ParsedDnsPacket()
            val pkt = TestPacketFactory.wrapIpv4Udp(
                TestPacketFactory.buildDnsQueryPayload(txId = 0xCAFE, domain = "spoof.example.com")
            )
            assertEquals(PacketParseResult.DNS_UDP_QUERY, processor.parsePacket(pkt, pkt.limit(), parsed))
            assertTrue(resolver.submitQuery(pkt, parsed))
            assertTrue(latch.await(3, TimeUnit.SECONDS))
            assertEquals(DnsAction.TIMEOUT, resultAction.get())
        } finally {
            resolver.stop()
            server.close()
            rogueSock.close()
        }
    }

    @Test
    fun switchesUpstreamAndRecoversAfterNetworkChange() {
        val (serverA, _) = startMockDnsServer { sock, pkt ->
            val r = buildEchoReply(pkt.data, pkt.length, 10)
            sock.send(DatagramPacket(r, r.size, pkt.address, pkt.port))
        }
        val (serverB, _) = startMockDnsServer { sock, pkt ->
            val r = buildEchoReply(pkt.data, pkt.length, 20)
            sock.send(DatagramPacket(r, r.size, pkt.address, pkt.port))
        }

        var latch = CountDownLatch(1)
        val lastOctet = AtomicInteger(-1)
        val resolver = UpstreamDnsResolver(
            socketBinder = noopBinder,
            initialUpstream = InetSocketAddress("127.0.0.1", serverA.localPort),
            timeoutMs = 1000L,
            maxRetries = 0
        ) { _, respBuf, respLen, action, _ ->
            if (action == DnsAction.ALLOWED && respBuf != null) {
                lastOctet.set(DnsPacketProcessor.u8(respBuf, respLen - 1))
            }
            latch.countDown()
        }

        try {
            resolver.start()
            val processor = DnsPacketProcessor()
            val parsed = ParsedDnsPacket()

            val pkt1 = TestPacketFactory.wrapIpv4Udp(TestPacketFactory.buildDnsQueryPayload(0x0101, "switch.example.com"))
            assertEquals(PacketParseResult.DNS_UDP_QUERY, processor.parsePacket(pkt1, pkt1.limit(), parsed))
            assertTrue(resolver.submitQuery(pkt1, parsed))
            assertTrue(latch.await(3, TimeUnit.SECONDS))
            assertEquals(10, lastOctet.get())

            // Switch upstream & simulate Wi-Fi -> Cellular handoff
            resolver.updateUpstream(InetSocketAddress("127.0.0.1", serverB.localPort))
            resolver.onNetworkChanged()

            latch = CountDownLatch(1)
            val pkt2 = TestPacketFactory.wrapIpv4Udp(TestPacketFactory.buildDnsQueryPayload(0x0202, "switch.example.com"))
            assertEquals(PacketParseResult.DNS_UDP_QUERY, processor.parsePacket(pkt2, pkt2.limit(), parsed))
            assertTrue(resolver.submitQuery(pkt2, parsed))
            assertTrue(latch.await(3, TimeUnit.SECONDS))
            assertEquals(20, lastOctet.get())
        } finally {
            resolver.stop()
            serverA.close()
            serverB.close()
        }
    }

    @Test
    fun rotatesUpstreamSourcePortAfterConfiguredQueryCount() {
        val sourcePorts = Collections.synchronizedList(ArrayList<Int>())
        val (server, _) = startMockDnsServer { sock, pkt ->
            sourcePorts.add(pkt.port)
            val r = buildEchoReply(pkt.data, pkt.length, 1)
            sock.send(DatagramPacket(r, r.size, pkt.address, pkt.port))
        }

        var latch = CountDownLatch(1)
        val resolver = UpstreamDnsResolver(
            socketBinder = noopBinder,
            initialUpstream = InetSocketAddress("127.0.0.1", server.localPort),
            channelPoolSize = 1,
            timeoutMs = 1000L,
            maxRetries = 0,
            channelRotateAfterQueries = 2
        ) { _, _, _, _, _ ->
            latch.countDown()
        }

        try {
            resolver.start()
            val processor = DnsPacketProcessor()
            val parsed = ParsedDnsPacket()
            for (i in 0 until 3) {
                latch = CountDownLatch(1)
                val pkt = TestPacketFactory.wrapIpv4Udp(
                    TestPacketFactory.buildDnsQueryPayload(0x0300 + i, "rotate$i.example.com")
                )
                assertEquals(PacketParseResult.DNS_UDP_QUERY, processor.parsePacket(pkt, pkt.limit(), parsed))
                assertTrue(resolver.submitQuery(pkt, parsed))
                assertTrue(latch.await(3, TimeUnit.SECONDS))
            }
            assertEquals(3, sourcePorts.size)
            assertEquals(sourcePorts[0], sourcePorts[1])
            assertNotEquals(sourcePorts[1], sourcePorts[2])
        } finally {
            resolver.stop()
            server.close()
        }
    }

    @Test
    fun responseCachePatchesTxIdDecrementsTtlAndClears() {
        var nowMs = 1_000L
        val cache = DnsResponseCache(maxEntries = 2, clockMs = { nowMs })
        val req = TestPacketFactory.buildDnsQueryPayload(txId = 0x1111, domain = "cached.example.com")
        val qnameLen = req.size - 16
        val qnameWire = req.copyOfRange(12, 12 + qnameLen)
        val reply = ByteBuffer.wrap(buildEchoReply(req, req.size, 42, ttl = 60))

        cache.put(qnameWire, qnameLen, 1, 1, reply, reply.capacity())
        assertEquals(1, cache.size())

        nowMs += 15_000L
        val processor = DnsPacketProcessor()
        val parsed = ParsedDnsPacket()
        val query2 = TestPacketFactory.wrapIpv4Udp(
            TestPacketFactory.buildDnsQueryPayload(txId = 0x9999, domain = "CACHED.example.com")
        )
        assertEquals(PacketParseResult.DNS_UDP_QUERY, processor.parsePacket(query2, query2.limit(), parsed))

        val outBuf = ByteArray(2048)
        val hitLen = cache.get(query2, parsed.dnsOffset + 12, qnameLen, 1, 1, 0x9999, outBuf)
        assertTrue(hitLen > 0)
        val hitBuf = ByteBuffer.wrap(outBuf, 0, hitLen)
        assertEquals(0x9999, DnsPacketProcessor.u16(hitBuf, 0))
        // TTL decremented from 60 -> 45
        assertEquals(45L, DnsPacketProcessor.u32(hitBuf, hitLen - 10))

        cache.clear()
        assertEquals(0, cache.size())
    }
}
