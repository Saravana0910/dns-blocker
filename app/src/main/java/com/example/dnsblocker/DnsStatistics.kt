package com.example.dnsblocker

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

data class BlocklistStats(
    val bundledBlockCount: Int = 0,
    val bundledAllowCount: Int = 0,
    val userBlockCount: Int = 0,
    val userAllowCount: Int = 0,
    val estimatedMemoryBytes: Long = 0L,
    val loadTimeMs: Long = 0L
)

data class DnsStatsSnapshot(
    val status: VpnStatus = VpnStatus.STOPPED,
    val upstreamServer: UpstreamServer = UpstreamServer.CLOUDFLARE,
    val totalQueries: Long = 0L,
    val allowedQueries: Long = 0L,
    val cachedQueries: Long = 0L,
    val blockedQueries: Long = 0L,
    val upstreamFailures: Long = 0L,
    val timeouts: Long = 0L,
    val lastError: String? = null,
    val statusMessage: String? = null,
    val blocklistStats: BlocklistStats = BlocklistStats(),
    val recentEntries: List<DnsLogEntry> = emptyList()
) {
    val blockingPercentage: Float
        get() = if (totalQueries <= 0L) 0f else (blockedQueries * 100f) / totalQueries.toFloat()
}

/**
 * Lightweight statistics holder separating lock-free hot-path AtomicLong counters
 * from cold-path ring-buffer log creation and throttled StateFlow UI updates.
 *
 * Snapshots (which copy the log ring) are only built while someone collects [state]; when the
 * UI is closed or backgrounded, queries only bump counters and the ring buffer, and the latest
 * snapshot is published as soon as a collector subscribes again.
 */
class DnsStatistics(
    private val maxLogEntries: Int = VpnConfiguration.MAX_LOG_ENTRIES,
    private val publishIntervalMs: Long = 250L,
    private val publisherScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
) {
    private val totalQueries = AtomicLong(0L)
    private val allowedQueries = AtomicLong(0L)
    private val cachedQueries = AtomicLong(0L)
    private val blockedQueries = AtomicLong(0L)
    private val upstreamFailures = AtomicLong(0L)
    private val timeouts = AtomicLong(0L)
    private val nextEntryId = AtomicLong(1L)
    private val lastPublishMs = AtomicLong(0L)

    @Volatile
    private var status: VpnStatus = VpnStatus.STOPPED

    @Volatile
    private var upstreamServer: UpstreamServer = UpstreamServer.CLOUDFLARE

    @Volatile
    private var lastError: String? = null

    @Volatile
    private var statusMessage: String? = null

    @Volatile
    private var blocklistStats: BlocklistStats = BlocklistStats()

    // Fixed-size circular buffer (bounded strictly to maxLogEntries = 50)
    private val ringLock = Any()
    private val ringBuffer = arrayOfNulls<DnsLogEntry>(maxLogEntries)
    private var ringHead = 0
    private var ringSize = 0

    private val _state = MutableStateFlow(DnsStatsSnapshot())
    val state: StateFlow<DnsStatsSnapshot> = _state.asStateFlow()

    private val dirty = AtomicBoolean(false)
    private val trailingPublishScheduled = AtomicBoolean(false)

    init {
        publisherScope.launch {
            _state.subscriptionCount.collect { count ->
                if (count > 0 && dirty.get()) publishNow()
            }
        }
    }

    fun setStatus(
        newStatus: VpnStatus,
        error: String? = null,
        message: String? = null
    ) {
        status = newStatus
        lastError = error
        statusMessage = message
        publishNow()
    }

    fun setUpstreamServer(server: UpstreamServer) {
        upstreamServer = server
        publishNow()
    }

    fun setBlocklistStats(stats: BlocklistStats) {
        blocklistStats = stats
        publishNow()
    }

    fun recordQuery(
        domain: String,
        queryType: Int,
        action: DnsAction,
        latencyMicros: Long = 0L,
        timestampMs: Long = System.currentTimeMillis()
    ) {
        totalQueries.incrementAndGet()
        when (action) {
            DnsAction.ALLOWED -> allowedQueries.incrementAndGet()
            DnsAction.CACHED -> {
                allowedQueries.incrementAndGet()
                cachedQueries.incrementAndGet()
            }
            DnsAction.BLOCKED -> blockedQueries.incrementAndGet()
            DnsAction.FAILED -> upstreamFailures.incrementAndGet()
            DnsAction.TIMEOUT -> {
                timeouts.incrementAndGet()
                upstreamFailures.incrementAndGet()
            }
        }

        val entry = DnsLogEntry(
            id = nextEntryId.getAndIncrement(),
            domain = domain,
            queryType = queryType,
            timestampMs = timestampMs,
            action = action,
            latencyMicros = latencyMicros
        )
        synchronized(ringLock) {
            ringBuffer[ringHead] = entry
            ringHead = (ringHead + 1) % maxLogEntries
            if (ringSize < maxLogEntries) {
                ringSize++
            }
        }
        publishThrottled(timestampMs)
    }

    fun recordCounterOnly(action: DnsAction, nowMs: Long = System.currentTimeMillis()) {
        totalQueries.incrementAndGet()
        when (action) {
            DnsAction.ALLOWED -> allowedQueries.incrementAndGet()
            DnsAction.CACHED -> {
                allowedQueries.incrementAndGet()
                cachedQueries.incrementAndGet()
            }
            DnsAction.BLOCKED -> blockedQueries.incrementAndGet()
            DnsAction.FAILED -> upstreamFailures.incrementAndGet()
            DnsAction.TIMEOUT -> {
                timeouts.incrementAndGet()
                upstreamFailures.incrementAndGet()
            }
        }
        publishThrottled(nowMs)
    }

    fun clearLogs() {
        synchronized(ringLock) {
            for (i in ringBuffer.indices) {
                ringBuffer[i] = null
            }
            ringHead = 0
            ringSize = 0
        }
        publishNow()
    }

    fun resetCounters() {
        totalQueries.set(0L)
        allowedQueries.set(0L)
        cachedQueries.set(0L)
        blockedQueries.set(0L)
        upstreamFailures.set(0L)
        timeouts.set(0L)
        publishNow()
    }

    fun snapshotRecentEntries(): List<DnsLogEntry> {
        synchronized(ringLock) {
            if (ringSize == 0) return emptyList()
            val out = ArrayList<DnsLogEntry>(ringSize)
            // Most recent first
            for (i in 0 until ringSize) {
                val idx = (ringHead - 1 - i + maxLogEntries) % maxLogEntries
                val item = ringBuffer[idx]
                if (item != null) out.add(item)
            }
            return out
        }
    }

    private fun publishThrottled(nowMs: Long) {
        dirty.set(true)
        if (_state.subscriptionCount.value == 0) return
        val prev = lastPublishMs.get()
        if (nowMs - prev >= publishIntervalMs && lastPublishMs.compareAndSet(prev, nowMs)) {
            publishNow()
        } else {
            scheduleTrailingPublish()
        }
    }

    // Guarantees the final updates of a burst reach the UI even if no further queries arrive.
    private fun scheduleTrailingPublish() {
        if (!trailingPublishScheduled.compareAndSet(false, true)) return
        publisherScope.launch {
            delay(publishIntervalMs)
            trailingPublishScheduled.set(false)
            if (dirty.get()) publishNow()
        }
    }

    fun publishNow() {
        dirty.set(false)
        _state.value = DnsStatsSnapshot(
            status = status,
            upstreamServer = upstreamServer,
            totalQueries = totalQueries.get(),
            allowedQueries = allowedQueries.get(),
            cachedQueries = cachedQueries.get(),
            blockedQueries = blockedQueries.get(),
            upstreamFailures = upstreamFailures.get(),
            timeouts = timeouts.get(),
            lastError = lastError,
            statusMessage = statusMessage,
            blocklistStats = blocklistStats,
            recentEntries = snapshotRecentEntries()
        )
    }
}
