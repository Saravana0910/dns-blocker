package com.example.dnsblocker

import java.io.IOException
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.ClosedSelectorException
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.security.SecureRandom
import java.util.Arrays
import java.util.LinkedHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Abstraction for socket protection and active-network binding so UpstreamDnsResolver
 * can be unit-tested on the JVM against a real loopback UDP DNS mock server.
 */
interface UpstreamSocketBinder {
    fun protect(socket: DatagramSocket): Boolean
    fun bindToUnderlyingNetwork(socket: DatagramSocket): Boolean
}

/**
 * Compact, bounded LRU DNS response cache for sub-millisecond repeat lookups.
 *
 * - Default cap: 512 entries (~128 KB max payload memory)
 * - Caches only NOERROR/NXDOMAIN non-truncated responses <= 1232 bytes
 * - Clamps TTL between 10s and 300s and decrements RR TTLs accurately on cache hit
 * - Cleared immediately on resolver switch, rule edit, network change, or VPN stop
 */
class DnsResponseCache(
    private val maxEntries: Int = VpnConfiguration.DEFAULT_CACHE_MAX_ENTRIES,
    private val clockMs: () -> Long = { System.nanoTime() / 1_000_000L }
) {
    private class CacheKey(
        val qnameWireLower: ByteArray,
        val qType: Int,
        val qClass: Int
    ) {
        private val hash: Int = run {
            var h = Arrays.hashCode(qnameWireLower)
            h = 31 * h + qType
            h = 31 * h + qClass
            h
        }

        override fun hashCode(): Int = hash

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is CacheKey) return false
            return qType == other.qType &&
                qClass == other.qClass &&
                Arrays.equals(qnameWireLower, other.qnameWireLower)
        }
    }

    private class CacheEntry(
        val responseBytes: ByteArray,
        val cachedAtMs: Long,
        val expiresAtMs: Long,
        val ttlOffsets: IntArray,
        val originalTtls: LongArray
    )

    private val lock = ReentrantLock()
    private val map = object : LinkedHashMap<CacheKey, CacheEntry>(maxEntries.coerceAtLeast(16), 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<CacheKey, CacheEntry>?): Boolean =
            size > maxEntries
    }

    fun clear() {
        lock.withLock {
            map.clear()
        }
    }

    fun size(): Int = lock.withLock { map.size }

    /**
     * Looks up a cached DNS response directly from the incoming packet's ByteBuffer.
     * Copies patched bytes (with [clientTxId] and remaining TTLs) into [outBuf] and
     * returns the response byte length, or -1 on cache miss/expiration.
     */
    fun get(
        queryPacket: ByteBuffer,
        qnameOffset: Int,
        qnameWireLen: Int,
        qType: Int,
        qClass: Int,
        clientTxId: Int,
        outBuf: ByteArray
    ): Int {
        if (qnameWireLen <= 0 || qnameWireLen > 255) return -1
        val lookupBytes = ByteArray(qnameWireLen)
        for (i in 0 until qnameWireLen) {
            val b = queryPacket.get(qnameOffset + i).toInt() and 0xFF
            lookupBytes[i] = (if (b in 'A'.code..'Z'.code) b or 0x20 else b).toByte()
        }
        val key = CacheKey(lookupBytes, qType, qClass)
        val now = clockMs()
        val entry = lock.withLock {
            val e = map[key] ?: return -1
            if (now >= e.expiresAtMs) {
                map.remove(key)
                return -1
            }
            e
        }
        val len = entry.responseBytes.size
        if (len > outBuf.size) return -1
        System.arraycopy(entry.responseBytes, 0, outBuf, 0, len)
        // Restore client TXID
        outBuf[0] = ((clientTxId ushr 8) and 0xFF).toByte()
        outBuf[1] = (clientTxId and 0xFF).toByte()

        // Decrement RR TTLs by elapsed seconds (RFC 1035 §7.4)
        val elapsedSec = ((now - entry.cachedAtMs) / 1000L).coerceAtLeast(0L)
        for (i in entry.ttlOffsets.indices) {
            val off = entry.ttlOffsets[i]
            val remaining = (entry.originalTtls[i] - elapsedSec).coerceAtLeast(1L)
            outBuf[off] = ((remaining ushr 24) and 0xFFL).toByte()
            outBuf[off + 1] = ((remaining ushr 16) and 0xFFL).toByte()
            outBuf[off + 2] = ((remaining ushr 8) and 0xFFL).toByte()
            outBuf[off + 3] = (remaining and 0xFFL).toByte()
        }
        return len
    }

    fun put(
        qnameWire: ByteArray,
        qnameWireLen: Int,
        qType: Int,
        qClass: Int,
        response: ByteBuffer,
        responseLen: Int
    ) {
        if (responseLen < 12 || responseLen > VpnConfiguration.MAX_EDNS_UDP_PAYLOAD) return
        val flags = DnsPacketProcessor.u16(response, 2)
        val tc = (flags and DnsPacketProcessor.DNS_FLAG_TC) != 0
        val rcode = flags and 0x0F
        if (tc || (rcode != DnsPacketProcessor.DNS_RCODE_NOERROR && rcode != DnsPacketProcessor.DNS_RCODE_NXDOMAIN)) {
            return
        }

        val parsedTtls = extractRrTtls(response, responseLen) ?: return
        val minTtlSec = parsedTtls.minTtlSeconds
        if (minTtlSec <= 0L) return
        val effectiveTtlSec = minTtlSec.coerceIn(
            VpnConfiguration.CACHE_MIN_TTL_SECONDS.toLong(),
            VpnConfiguration.CACHE_MAX_TTL_SECONDS.toLong()
        )

        val keyBytes = ByteArray(qnameWireLen)
        for (i in 0 until qnameWireLen) {
            val b = qnameWire[i].toInt() and 0xFF
            keyBytes[i] = (if (b in 'A'.code..'Z'.code) b or 0x20 else b).toByte()
        }
        val storedBytes = ByteArray(responseLen)
        for (i in 0 until responseLen) {
            storedBytes[i] = response.get(i)
        }
        val now = clockMs()
        val entry = CacheEntry(
            responseBytes = storedBytes,
            cachedAtMs = now,
            expiresAtMs = now + effectiveTtlSec * 1000L,
            ttlOffsets = parsedTtls.offsets,
            originalTtls = parsedTtls.ttls
        )
        val key = CacheKey(keyBytes, qType, qClass)
        lock.withLock {
            map[key] = entry
        }
    }

    private class ParsedTtls(
        val offsets: IntArray,
        val ttls: LongArray,
        val minTtlSeconds: Long
    )

    private fun extractRrTtls(buf: ByteBuffer, len: Int): ParsedTtls? {
        val qdCount = DnsPacketProcessor.u16(buf, 4)
        val anCount = DnsPacketProcessor.u16(buf, 6)
        val nsCount = DnsPacketProcessor.u16(buf, 8)
        val arCount = DnsPacketProcessor.u16(buf, 10)
        if (qdCount != 1) return null

        var pos = skipName(buf, 12, len)
        if (pos < 0 || pos + 4 > len) return null
        pos += 4

        val totalRrs = anCount + nsCount + arCount
        if (totalRrs == 0) return null
        val offsetsTemp = IntArray(totalRrs)
        val ttlsTemp = LongArray(totalRrs)
        var saved = 0
        var minTtl = Long.MAX_VALUE

        for (i in 0 until totalRrs) {
            pos = skipName(buf, pos, len)
            if (pos < 0 || pos + 10 > len) return null
            val rrType = DnsPacketProcessor.u16(buf, pos)
            val ttlOffset = pos + 4
            val ttl = DnsPacketProcessor.u32(buf, ttlOffset)
            val rdLen = DnsPacketProcessor.u16(buf, pos + 8)
            val rdataEnd = pos + 10 + rdLen
            if (rdataEnd > len) return null
            if (rrType != DnsPacketProcessor.RR_TYPE_OPT) {
                offsetsTemp[saved] = ttlOffset
                ttlsTemp[saved] = ttl
                saved++
                if (ttl < minTtl) minTtl = ttl
            }
            pos = rdataEnd
        }

        if (saved == 0 || minTtl == Long.MAX_VALUE) return null
        return ParsedTtls(
            offsets = Arrays.copyOf(offsetsTemp, saved),
            ttls = Arrays.copyOf(ttlsTemp, saved),
            minTtlSeconds = minTtl
        )
    }

    private fun skipName(buf: ByteBuffer, startOffset: Int, len: Int): Int {
        var pos = startOffset
        var jumps = 0
        while (pos < len) {
            val b = DnsPacketProcessor.u8(buf, pos)
            when {
                b == 0 -> return pos + 1
                (b and 0xC0) == 0xC0 -> {
                    if (pos + 1 >= len || ++jumps > 8) return -1
                    return pos + 2
                }
                (b and 0xC0) != 0 -> return -1
                else -> {
                    pos += 1 + b
                    if (pos > len) return -1
                }
            }
        }
        return -1
    }
}

/**
 * Non-blocking, single-selector upstream UDP DNS resolver.
 *
 * Design choice & trade-offs:
 *   Uses a small pool of 4 reusable protected non-blocking DatagramChannels multiplexed
 *   by ONE Selector thread (zero blocked threads per query, ~16 KB socket buffer footprint
 *   for up to 64 concurrent queries) paired with SecureRandom 16-bit TXID remapping across
 *   channels + strict source IP/port/TXID/QNAME/QTYPE/QCLASS validation.
 *   Trade-off: slightly more state tracking than 64 dedicated DatagramSockets, in exchange
 *   for 16x fewer open file descriptors and zero per-query thread/socket allocation churn.
 *
 * Security notes:
 *   - Never forwards blocked queries.
 *   - Never silently falls back to system-default or unconfigured resolvers.
 *   - Pooled channels rotate to fresh ephemeral source ports (see [rotateChannelIfDue]).
 *   - Upstream transport is standard plaintext UDP port 53 (1.1.1.1 / 8.8.8.8 / 9.9.9.9).
 */
class UpstreamDnsResolver(
    private val socketBinder: UpstreamSocketBinder,
    initialUpstream: InetSocketAddress,
    private val maxConcurrentQueries: Int = VpnConfiguration.MAX_CONCURRENT_QUERIES,
    private val channelPoolSize: Int = VpnConfiguration.UPSTREAM_CHANNEL_POOL_SIZE,
    private val timeoutMs: Long = VpnConfiguration.UPSTREAM_TIMEOUT_MS,
    private val maxRetries: Int = VpnConfiguration.UPSTREAM_MAX_RETRIES,
    private val channelRotateAfterQueries: Int = VpnConfiguration.UPSTREAM_CHANNEL_ROTATE_AFTER_QUERIES,
    private val channelMaxAgeMs: Long = VpnConfiguration.UPSTREAM_CHANNEL_MAX_AGE_MS,
    private val responseCache: DnsResponseCache = DnsResponseCache(),
    private val onResult: (
        parsed: ParsedDnsPacket,
        responseBuf: ByteBuffer?,
        responseLen: Int,
        action: DnsAction,
        latencyMicros: Long
    ) -> Unit
) {
    private class PendingQuery {
        val parsed = ParsedDnsPacket()
        val queryPayload = ByteArray(VpnConfiguration.MAX_PACKET_SIZE)
        var queryPayloadLen = 0
        val qnameWire = ByteArray(256)
        var qnameWireLen = 0

        var remappedTxId = 0
        var channelIndex = 0
        var retriesLeft = 0
        var startNanos = 0L
        var deadlineMs = 0L
        var targetAddress: InetSocketAddress? = null
    }

    private val running = AtomicBoolean(false)
    private val selectorLock = Any()
    private val rng = SecureRandom()
    private val inFlightCount = AtomicInteger(0)

    @Volatile
    private var upstreamAddress: InetSocketAddress = initialUpstream

    @Volatile
    private var needsChannelReset = false

    private var selector: Selector? = null
    private var workerThread: Thread? = null
    private val channels = arrayOfNulls<DatagramChannel>(channelPoolSize)
    private val channelSendCounts = IntArray(channelPoolSize)
    private val channelOpenedAtMs = LongArray(channelPoolSize)

    // Reusable preallocated query slots & pending queues (bounded to maxConcurrentQueries)
    private val freeSlots = ConcurrentLinkedQueue<PendingQuery>()
    private val submitQueue = ConcurrentLinkedQueue<PendingQuery>()
    private val inFlight = arrayOfNulls<PendingQuery>(maxConcurrentQueries)

    // Single reusable buffers strictly owned by the selector event-loop thread
    private val sendBuffer: ByteBuffer = ByteBuffer.allocateDirect(VpnConfiguration.MAX_PACKET_SIZE)
    private val recvBuffer: ByteBuffer = ByteBuffer.allocateDirect(VpnConfiguration.MAX_PACKET_SIZE)

    init {
        for (i in 0 until maxConcurrentQueries) {
            freeSlots.offer(PendingQuery())
        }
    }

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val sel = Selector.open()
        selector = sel
        val thread = Thread({ runEventLoop(sel) }, "NullDNS-UpstreamSelector").apply {
            isDaemon = true
            priority = Thread.NORM_PRIORITY
        }
        workerThread = thread
        thread.start()
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        selector?.wakeup()
        workerThread?.join(1500L)
        workerThread = null
        closeChannels()
        try {
            selector?.close()
        } catch (_: IOException) {
        }
        selector = null
        clearPending()
        responseCache.clear()
    }

    fun updateUpstream(newUpstream: InetSocketAddress) {
        upstreamAddress = newUpstream
        responseCache.clear()
        needsChannelReset = true
        selector?.wakeup()
    }

    fun onNetworkChanged() {
        responseCache.clear()
        needsChannelReset = true
        selector?.wakeup()
    }

    /**
     * Submits an allowed DNS query non-blockingly using a preallocated slot.
     * Returns false if the bounded concurrency pool is saturated or resolver stopped.
     */
    fun submitQuery(
        packet: ByteBuffer,
        parsed: ParsedDnsPacket
    ): Boolean {
        if (!running.get()) return false
        val slot = freeSlots.poll() ?: return false

        val payloadLen = parsed.dnsLength
        val qnameLen = parsed.qnameEndOffset - (parsed.dnsOffset + 12)
        if (payloadLen < 12 || payloadLen > slot.queryPayload.size || qnameLen <= 0 || qnameLen > slot.qnameWire.size) {
            freeSlots.offer(slot)
            return false
        }

        parsed.copyRoutingTo(slot.parsed)
        slot.queryPayloadLen = payloadLen
        for (i in 0 until payloadLen) {
            slot.queryPayload[i] = packet.get(parsed.dnsOffset + i)
        }
        slot.qnameWireLen = qnameLen
        for (i in 0 until qnameLen) {
            slot.qnameWire[i] = packet.get(parsed.dnsOffset + 12 + i)
        }
        slot.retriesLeft = maxRetries
        slot.startNanos = System.nanoTime()
        slot.targetAddress = upstreamAddress

        inFlightCount.incrementAndGet()
        submitQueue.offer(slot)
        selector?.wakeup()
        return true
    }

    fun lookupCache(
        queryPacket: ByteBuffer,
        parsed: ParsedDnsPacket,
        outBuf: ByteArray
    ): Int {
        val qnameOffset = parsed.dnsOffset + 12
        val qnameWireLen = parsed.qnameEndOffset - qnameOffset
        return responseCache.get(
            queryPacket = queryPacket,
            qnameOffset = qnameOffset,
            qnameWireLen = qnameWireLen,
            qType = parsed.qType,
            qClass = parsed.qClass,
            clientTxId = parsed.txId,
            outBuf = outBuf
        )
    }

    fun clearCache() {
        responseCache.clear()
    }

    fun cacheResponseIfEligible(
        qnameWire: ByteArray,
        qnameWireLen: Int,
        qType: Int,
        qClass: Int,
        response: ByteBuffer,
        responseLen: Int
    ) {
        responseCache.put(qnameWire, qnameWireLen, qType, qClass, response, responseLen)
    }

    private fun runEventLoop(sel: Selector) {
        var nextChannelIdx = 0
        var consecutiveErrors = 0
        while (running.get()) {
            try {
                if (needsChannelReset) {
                    needsChannelReset = false
                    closeChannels()
                }

                // Drain queued outgoing queries
                while (true) {
                    val slot = submitQueue.poll() ?: break
                    val sent = sendSlot(sel, slot, nextChannelIdx)
                    nextChannelIdx = (nextChannelIdx + 1) % channelPoolSize
                    if (!sent) {
                        completeSlot(slot, null, 0, DnsAction.FAILED)
                    }
                }

                // 0 = block until a socket is readable or wakeup() is called (no idle polling)
                val selectWaitMs = computeNextTimeoutMs()
                sel.select(selectWaitMs)

                val selectedKeys = sel.selectedKeys()
                if (selectedKeys.isNotEmpty()) {
                    val it = selectedKeys.iterator()
                    while (it.hasNext()) {
                        val key = it.next()
                        it.remove()
                        if (key.isValid && key.isReadable) {
                            val chIdx = key.attachment() as Int
                            val ch = channels[chIdx] ?: continue
                            if (ch !== key.channel()) continue
                            drainChannelReads(ch, chIdx)
                        }
                    }
                }

                // Process retries & expirations
                if (inFlightCount.get() > 0) {
                    val nowMs = monotonicMs()
                    for (i in inFlight.indices) {
                        val slot = inFlight[i] ?: continue
                        if (nowMs >= slot.deadlineMs) {
                            inFlight[i] = null
                            if (slot.retriesLeft > 0) {
                                slot.retriesLeft--
                                val resent = sendSlot(sel, slot, nextChannelIdx)
                                nextChannelIdx = (nextChannelIdx + 1) % channelPoolSize
                                if (!resent) {
                                    completeSlot(slot, null, 0, DnsAction.FAILED)
                                }
                            } else {
                                completeSlot(slot, null, 0, DnsAction.TIMEOUT)
                            }
                        }
                    }
                }
                consecutiveErrors = 0
            } catch (_: ClosedSelectorException) {
                break
            } catch (_: Exception) {
                if (!running.get()) break
                // Back off exponentially (20 ms .. ~1.3 s) so a persistent failure cannot spin a core
                consecutiveErrors++
                needsChannelReset = true
                try {
                    Thread.sleep(10L shl consecutiveErrors.coerceAtMost(7))
                } catch (_: InterruptedException) {
                    break
                }
            }
        }
    }

    private fun sendSlot(sel: Selector, slot: PendingQuery, chIdx: Int): Boolean {
        rotateChannelIfDue(chIdx)
        val ch = ensureChannel(sel, chIdx) ?: return false
        val target = slot.targetAddress ?: upstreamAddress
        val tableIdx = allocateInFlightSlot(slot)
        if (tableIdx < 0) return false

        val remappedId = generateUniqueRemappedTxId(chIdx)
        slot.remappedTxId = remappedId
        slot.channelIndex = chIdx
        slot.deadlineMs = monotonicMs() + timeoutMs

        sendBuffer.clear()
        sendBuffer.put(slot.queryPayload, 0, slot.queryPayloadLen)
        // Overwrite TXID with remapped random TXID to eliminate collisions across concurrent apps
        sendBuffer.put(0, ((remappedId ushr 8) and 0xFF).toByte())
        sendBuffer.put(1, (remappedId and 0xFF).toByte())
        sendBuffer.flip()

        return try {
            val written = ch.send(sendBuffer, target)
            if (written > 0) {
                channelSendCounts[chIdx]++
                true
            } else {
                inFlight[tableIdx] = null
                false
            }
        } catch (_: IOException) {
            inFlight[tableIdx] = null
            // Reset channel on next loop iteration if underlying network changed
            needsChannelReset = true
            false
        }
    }

    private fun drainChannelReads(ch: DatagramChannel, chIdx: Int) {
        while (true) {
            recvBuffer.clear()
            val sender = try {
                ch.receive(recvBuffer) as? InetSocketAddress
            } catch (_: IOException) {
                null
            } ?: break

            val respLen = recvBuffer.position()
            if (respLen < 12) continue
            recvBuffer.flip()

            val rxTxId = DnsPacketProcessor.u16(recvBuffer, 0)
            val matchedIndex = findMatchingInFlight(chIdx, rxTxId, sender)
            if (matchedIndex < 0) {
                // Spoofed, stale, or wrong-source packet: silently ignore
                continue
            }
            val slot = inFlight[matchedIndex] ?: continue

            // Validate DNS question section matches verbatim (case-insensitive QNAME + QTYPE + QCLASS)
            val valid = validator.validateUpstreamResponse(
                response = recvBuffer,
                responseLen = respLen,
                expectedTxId = slot.remappedTxId,
                expectedQnameWire = slot.qnameWire,
                expectedQnameWireLen = slot.qnameWireLen,
                expectedQType = slot.parsed.qType,
                expectedQClass = slot.parsed.qClass
            )
            if (!valid) {
                continue
            }

            inFlight[matchedIndex] = null
            // Restore original client TXID before caching and emitting back to TUN
            DnsPacketProcessor.putU16(recvBuffer, 0, slot.parsed.txId)
            responseCache.put(
                qnameWire = slot.qnameWire,
                qnameWireLen = slot.qnameWireLen,
                qType = slot.parsed.qType,
                qClass = slot.parsed.qClass,
                response = recvBuffer,
                responseLen = respLen
            )
            recvBuffer.position(0)
            recvBuffer.limit(respLen)
            completeSlot(slot, recvBuffer, respLen, DnsAction.ALLOWED)
        }
    }

    private fun findMatchingInFlight(
        chIdx: Int,
        rxTxId: Int,
        sender: InetSocketAddress
    ): Int {
        val senderAddr = sender.address
        val senderPort = sender.port
        for (i in inFlight.indices) {
            val s = inFlight[i] ?: continue
            if (s.channelIndex != chIdx || s.remappedTxId != rxTxId) continue
            val expected = s.targetAddress ?: continue
            if (senderPort == expected.port && senderAddr == expected.address) {
                return i
            }
        }
        return -1
    }

    private fun completeSlot(
        slot: PendingQuery,
        responseBuf: ByteBuffer?,
        responseLen: Int,
        action: DnsAction
    ) {
        val latencyMicros = ((System.nanoTime() - slot.startNanos) / 1000L).coerceAtLeast(0L)
        inFlightCount.decrementAndGet()
        try {
            onResult(slot.parsed, responseBuf, responseLen, action, latencyMicros)
        } finally {
            slot.targetAddress = null
            freeSlots.offer(slot)
        }
    }

    private fun ensureChannel(sel: Selector, idx: Int): DatagramChannel? {
        val existing = channels[idx]
        if (existing != null && existing.isOpen) return existing

        return synchronized(selectorLock) {
            var ch: DatagramChannel? = null
            try {
                ch = DatagramChannel.open()
                ch.configureBlocking(false)
                val sock = ch.socket()
                // Bind to non-VPN underlying network FIRST, then protect from VPN routing loop
                socketBinder.bindToUnderlyingNetwork(sock)
                val protected = socketBinder.protect(sock)
                if (!protected) {
                    ch.close()
                    return@synchronized null
                }
                ch.register(sel, SelectionKey.OP_READ, idx)
                channels[idx] = ch
                channelSendCounts[idx] = 0
                channelOpenedAtMs[idx] = monotonicMs()
                ch
            } catch (_: Exception) {
                try {
                    ch?.close()
                } catch (_: IOException) {
                }
                null
            }
        }
    }

    /**
     * Reopens channel [idx] on a fresh ephemeral source port once it has served enough queries
     * or grown old, limiting how long an off-path attacker can target a known port. Only rotates
     * when no query is in flight on that channel so no pending reply is ever lost.
     */
    private fun rotateChannelIfDue(idx: Int) {
        val ch = channels[idx] ?: return
        val due = channelSendCounts[idx] >= channelRotateAfterQueries ||
            monotonicMs() - channelOpenedAtMs[idx] >= channelMaxAgeMs
        if (!due) return
        for (s in inFlight) {
            if (s != null && s.channelIndex == idx) return
        }
        synchronized(selectorLock) {
            if (channels[idx] === ch) {
                channels[idx] = null
                try {
                    ch.close()
                } catch (_: IOException) {
                }
            }
        }
    }

    private fun closeChannels() {
        synchronized(selectorLock) {
            for (i in channels.indices) {
                val ch = channels[i]
                channels[i] = null
                if (ch != null) {
                    try {
                        ch.close()
                    } catch (_: IOException) {
                    }
                }
            }
        }
    }

    private fun clearPending() {
        while (true) {
            val s = submitQueue.poll() ?: break
            inFlightCount.decrementAndGet()
            freeSlots.offer(s)
        }
        for (i in inFlight.indices) {
            val s = inFlight[i]
            if (s != null) {
                inFlight[i] = null
                inFlightCount.decrementAndGet()
                freeSlots.offer(s)
            }
        }
    }

    private fun allocateInFlightSlot(slot: PendingQuery): Int {
        for (i in inFlight.indices) {
            if (inFlight[i] == null) {
                inFlight[i] = slot
                return i
            }
        }
        return -1
    }

    private fun generateUniqueRemappedTxId(chIdx: Int): Int {
        val base = rng.nextInt(0x10000)
        for (offset in 0 until 65536) {
            val candidate = (base + offset) and 0xFFFF
            var collision = false
            for (s in inFlight) {
                if (s != null && s.channelIndex == chIdx && s.remappedTxId == candidate) {
                    collision = true
                    break
                }
            }
            if (!collision) return candidate
        }
        return base
    }

    private fun computeNextTimeoutMs(): Long {
        if (inFlightCount.get() == 0) return 0L
        val now = monotonicMs()
        var minWait = Long.MAX_VALUE
        for (s in inFlight) {
            if (s != null) {
                val rem = s.deadlineMs - now
                if (rem <= 1L) return 1L
                if (rem < minWait) minWait = rem
            }
        }
        return if (minWait == Long.MAX_VALUE) 0L else minWait
    }

    private fun monotonicMs(): Long = System.nanoTime() / 1_000_000L

    private val validator = DnsPacketProcessor()

    companion object {
        fun addressFor(server: UpstreamServer): InetSocketAddress =
            InetSocketAddress(InetAddress.getByName(server.ipv4Address), VpnConfiguration.DNS_PORT)
    }
}
