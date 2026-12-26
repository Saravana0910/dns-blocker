package com.example.dnsblocker

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets

class BlocklistManagerTest {

    @Test
    fun parsesHostsFormatCommentsDuplicatesAndRejectsInvalidEntries() {
        val raw = """
            # comment line
            0.0.0.0 Example.COM. # inline comment
            127.0.0.1 ads.tracker.net
            0.0.0.0 0.0.0.0
            0.0.0.0 localhost
            plain.malicious.org
            plain.malicious.org
            bad..domain.com
            -leadinghyphen.com
            192.168.1.1
        """.trimIndent()

        val manager = BlocklistManager()
        val stats = manager.loadBundled(
            hostsStream = ByteArrayInputStream(raw.toByteArray(StandardCharsets.UTF_8)),
            allowlistStream = null
        )
        assertEquals(3, stats.bundledBlockCount)
        assertTrue(BlocklistManager.isBlocked(manager.evaluateDomain("example.com")))
        assertTrue(BlocklistManager.isBlocked(manager.evaluateDomain("ads.tracker.net")))
        assertTrue(BlocklistManager.isBlocked(manager.evaluateDomain("plain.malicious.org")))
    }

    @Test
    fun matchesExactAndSubdomainsWithoutFalsePositives() {
        val manager = BlocklistManager()
        manager.loadBundled(
            hostsStream = ByteArrayInputStream("0.0.0.0 example.com\n".toByteArray(StandardCharsets.UTF_8)),
            allowlistStream = null
        )

        assertTrue(BlocklistManager.isBlocked(manager.evaluateDomain("example.com")))
        assertTrue(BlocklistManager.isBlocked(manager.evaluateDomain("ads.example.com")))
        assertTrue(BlocklistManager.isBlocked(manager.evaluateDomain("tracker.example.com")))
        assertTrue(BlocklistManager.isBlocked(manager.evaluateDomain("sub.ads.example.com")))

        assertFalse(BlocklistManager.isBlocked(manager.evaluateDomain("example.net")))
        assertFalse(BlocklistManager.isBlocked(manager.evaluateDomain("example-company.com")))
        assertFalse(BlocklistManager.isBlocked(manager.evaluateDomain("notexample.com")))
    }

    @Test
    fun enforcesFourTierPrecedenceOrder() {
        val manager = BlocklistManager()
        manager.loadBundled(
            hostsStream = ByteArrayInputStream("example.com\nuserblocked.net\n".toByteArray(StandardCharsets.UTF_8)),
            allowlistStream = ByteArrayInputStream("ok.example.com\n".toByteArray(StandardCharsets.UTF_8)),
            userAllowlist = setOf("forceallow.userblocked.net"),
            userBlocklist = setOf("blocked-sub.ok.example.com")
        )

        // 1. User allow overrides user block / bundled block
        assertEquals(MatchDecision.ALLOW_USER, manager.evaluateDomain("forceallow.userblocked.net"))
        // 2. User block overrides bundled allow
        assertEquals(MatchDecision.BLOCK_USER, manager.evaluateDomain("blocked-sub.ok.example.com"))
        // 3. Bundled allow overrides bundled block
        assertEquals(MatchDecision.ALLOW_BUNDLED, manager.evaluateDomain("sub.ok.example.com"))
        // 4. Bundled block fires otherwise
        assertEquals(MatchDecision.BLOCK_BUNDLED, manager.evaluateDomain("ads.example.com"))
        // 5. Default allow
        assertEquals(MatchDecision.ALLOW_DEFAULT, manager.evaluateDomain("wikipedia.org"))
    }

    @Test
    fun tenThousandDomainTableStaysCompactAndFast() {
        val sb = StringBuilder(300_000)
        for (i in 0 until 10_000) {
            sb.append("0.0.0.0 ad-node-").append(i).append(".tracking-network.example\n")
        }
        val manager = BlocklistManager()
        val stats = manager.loadBundled(
            hostsStream = ByteArrayInputStream(sb.toString().toByteArray(StandardCharsets.UTF_8)),
            allowlistStream = null
        )
        assertEquals(10_000, stats.bundledBlockCount)
        // Flat reversed-label byte arena should be well under 1 MB for 10,000 domains
        assertTrue(
            "Expected < 1 MB arena for 10k domains, got ${stats.estimatedMemoryBytes}",
            stats.estimatedMemoryBytes < 1_000_000L
        )
        assertTrue(BlocklistManager.isBlocked(manager.evaluateDomain("sub.ad-node-7777.tracking-network.example")))
        assertFalse(BlocklistManager.isBlocked(manager.evaluateDomain("safe.example.org")))
    }

    @Test
    fun statisticsRingBufferBoundsToFiftyEntriesAndClears() {
        val stats = DnsStatistics(maxLogEntries = 50, publishIntervalMs = 0L)
        val collector = observe(stats)
        for (i in 1..75) {
            stats.recordQuery(
                domain = "host-$i.example",
                queryType = 1,
                action = if (i % 2 == 0) DnsAction.BLOCKED else DnsAction.ALLOWED,
                latencyMicros = 120L,
                timestampMs = i.toLong()
            )
        }
        val snap = stats.state.value
        assertEquals(75L, snap.totalQueries)
        assertEquals(50, snap.recentEntries.size)
        assertEquals("host-75.example", snap.recentEntries[0].domain)
        assertEquals("host-26.example", snap.recentEntries[49].domain)

        stats.clearLogs()
        assertEquals(0, stats.state.value.recentEntries.size)
        collector.cancel()
    }

    @Test
    fun statisticsSkipSnapshotsWhileUnobservedAndFlushTrailingUpdates() {
        val stats = DnsStatistics(maxLogEntries = 50, publishIntervalMs = 100L)
        stats.recordQuery("early.example", 1, DnsAction.BLOCKED)
        // No collector: counters advance but no snapshot is built
        assertEquals(0L, stats.state.value.totalQueries)

        val collector = observe(stats)
        try {
            // Subscribing publishes the pending update
            assertTrue(waitUntil { stats.state.value.totalQueries == 1L })

            stats.recordQuery("a.example", 1, DnsAction.ALLOWED)
            stats.recordQuery("b.example", 1, DnsAction.ALLOWED)
            // The throttled tail of a burst must still reach the UI without further queries
            assertTrue(waitUntil { stats.state.value.totalQueries == 3L })
            assertEquals("b.example", stats.state.value.recentEntries[0].domain)
        } finally {
            collector.cancel()
        }
    }

    private fun observe(stats: DnsStatistics): Job =
        CoroutineScope(Dispatchers.Default).launch(start = CoroutineStart.UNDISPATCHED) {
            stats.state.collect { }
        }

    private fun waitUntil(timeoutMs: Long = 3_000L, condition: () -> Boolean): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (condition()) return true
            Thread.sleep(5L)
        }
        return condition()
    }
}
