package com.example.dnsblocker

import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramSocket
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Narrowly routed non-root Android DNS filtering VpnService.
 *
 * Configures ONLY:
 *   - TUN address:    10.111.222.1/32
 *   - VPN DNS server: 10.111.222.2
 *   - Narrow route:   10.111.222.2/32
 * (Plus ULA fd00:111:222::1/128 + fd00:111:222::2/128 strictly when IPv6 opt-in is enabled.)
 *
 * No default IPv4 or IPv6 route is ever added; ordinary internet traffic bypasses userspace.
 */
class AdBlockVpnService : VpnService() {

    private val running = AtomicBoolean(false)
    private val lifecycleLock = Any()

    private var serviceScope: CoroutineScope? = null
    private var configObserverJob: Job? = null
    private var tunThread: Thread? = null

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var tunOutput: FileOutputStream? = null

    private val tunWriteLock = Any()

    @Volatile
    private var activeConfig: VpnConfig = VpnConfig()

    @Volatile
    private var currentUnderlyingNetwork: Network? = null

    private var notificationHelper: NotificationHelper? = null
    private var networkMonitor: NetworkMonitor? = null
    private var upstreamResolver: UpstreamDnsResolver? = null
    private var packetProcessor: DnsPacketProcessor = DnsPacketProcessor()

    // Dedicated zero-allocation buffers for async upstream reply writeback (guarded by tunWriteLock)
    private val asyncReplyByteBuffer: ByteBuffer = ByteBuffer.allocate(VpnConfiguration.MAX_PACKET_SIZE)
    private val asyncReplyArray: ByteArray = asyncReplyByteBuffer.array()

    override fun onCreate() {
        super.onCreate()
        AppContainer.ensureInitialized(this)
        notificationHelper = NotificationHelper(this).also { it.ensureChannel() }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == ACTION_STOP) {
            stopVpn(reasonMessage = "Protection paused by user")
            stopSelf()
            return START_NOT_STICKY
        }

        // Verify VPN authorization still holds (e.g. Always-on VPN restart)
        if (VpnService.prepare(this) != null) {
            AppContainer.statistics.setStatus(
                VpnStatus.ERROR,
                error = "VPN permission is missing or was revoked. Tap Start to re-authorize."
            )
            stopSelf()
            return START_NOT_STICKY
        }

        startForegroundCompat(
            statusText = getString(R.string.notification_title_connecting),
            isActive = false
        )

        synchronized(lifecycleLock) {
            if (running.get()) {
                return START_STICKY
            }
            running.set(true)
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            serviceScope = scope
            scope.launch {
                bootstrapAndRunTunnel()
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        stopVpn(
            errorMessage = "VPN access was revoked by the system or another VPN app."
        )
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private suspend fun bootstrapAndRunTunnel() {
        val stats = AppContainer.statistics
        val prefs = AppContainer.preferencesRepository
        val blocklist = AppContainer.blocklistManager

        try {
            stats.setStatus(VpnStatus.STARTING, message = "Loading blocklist…")
            AppContainer.ensureBlocklistLoaded(this)

            val cfg = prefs.getConfig()
            activeConfig = cfg
            stats.setUpstreamServer(cfg.upstreamServer)
            // The blocklist may have been loaded earlier (e.g. by the UI) with older user rules;
            // sync them now because the config observer only reacts to changes after this point.
            stats.setBlocklistStats(
                blocklist.updateUserRules(
                    userAllowlist = cfg.userAllowlist,
                    userBlocklist = cfg.userBlocklist
                )
            )

            val conflict = VpnConfiguration.findAddressConflict(cfg.enableIpv6)
            if (conflict != null) {
                stopVpn(errorMessage = "Address conflict detected: $conflict")
                stopSelf()
                return
            }

            if (!running.get()) return

            packetProcessor = createPacketProcessor(cfg)

            // Establish NetworkMonitor BEFORE starting upstream resolver so activeNetwork is seeded
            val monitor = NetworkMonitor(this) { network ->
                currentUnderlyingNetwork = network
                try {
                    if (network != null) {
                        setUnderlyingNetworks(arrayOf(network))
                    } else {
                        setUnderlyingNetworks(null)
                    }
                } catch (_: Exception) {
                }
                upstreamResolver?.onNetworkChanged()
            }
            networkMonitor = monitor
            monitor.start()

            val resolver = UpstreamDnsResolver(
                socketBinder = object : UpstreamSocketBinder {
                    override fun protect(socket: DatagramSocket): Boolean =
                        this@AdBlockVpnService.protect(socket)

                    override fun bindToUnderlyingNetwork(socket: DatagramSocket): Boolean {
                        val net = currentUnderlyingNetwork ?: return false
                        return try {
                            net.bindSocket(socket)
                            true
                        } catch (_: IOException) {
                            false
                        }
                    }
                },
                initialUpstream = UpstreamDnsResolver.addressFor(cfg.upstreamServer),
                onResult = { parsed, respBuf, respLen, action, latencyMicros ->
                    handleUpstreamResult(parsed, respBuf, respLen, action, latencyMicros)
                }
            )
            upstreamResolver = resolver
            resolver.start()

            val pfd = establishTunnel(cfg)
            if (pfd == null) {
                stopVpn(errorMessage = "Android VpnService.Builder.establish() returned null.")
                stopSelf()
                return
            }
            tunInterface = pfd
            tunOutput = FileOutputStream(pfd.fileDescriptor)

            val modeNote = if (cfg.enableIpv6) "IPv4 + IPv6" else "IPv4 only"
            stats.setStatus(
                VpnStatus.ACTIVE,
                message = "Upstream ${cfg.upstreamServer.ipv4Address} ($modeNote)"
            )
            notificationHelper?.updateNotification(
                statusText = "${cfg.upstreamServer.displayName} (${cfg.upstreamServer.ipv4Address}) • $modeNote",
                isActive = true
            )

            observeConfigChanges(prefs, blocklist, stats)
            startTunLoop(pfd)
        } catch (e: Exception) {
            if (running.get()) {
                stopVpn(errorMessage = e.message ?: "Failed to initialize DNS filtering tunnel.")
                stopSelf()
            }
        }
    }

    private fun createPacketProcessor(cfg: VpnConfig): DnsPacketProcessor =
        DnsPacketProcessor(
            enableIpv6 = cfg.enableIpv6,
            // TUN packets are generated by the local kernel stack and never cross a wire, so
            // re-verifying their checksums only burns CPU. Structural validation still applies.
            verifyInboundChecksums = false
        )

    private fun establishTunnel(cfg: VpnConfig): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession(getString(R.string.vpn_session_name))
            .setMtu(cfg.mtu.coerceIn(VpnConfiguration.MIN_MTU, VpnConfiguration.MAX_MTU))
            .addAddress(VpnConfiguration.TUN_ADDRESS_V4, VpnConfiguration.TUN_PREFIX_V4)
            .addDnsServer(VpnConfiguration.DNS_SERVER_V4)
            .addRoute(VpnConfiguration.DNS_SERVER_V4, VpnConfiguration.DNS_ROUTE_PREFIX_V4)

        if (cfg.enableIpv6) {
            builder
                .addAddress(VpnConfiguration.TUN_ADDRESS_V6, VpnConfiguration.TUN_PREFIX_V6)
                .addDnsServer(VpnConfiguration.DNS_SERVER_V6)
                .addRoute(VpnConfiguration.DNS_SERVER_V6, VpnConfiguration.DNS_ROUTE_PREFIX_V6)
        }

        // Prevent self-routing loops for this app
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: PackageManager.NameNotFoundException) {
        }

        // Optional app-wide exclusions (bypasses entire VPN for excluded app, not DNS only)
        for (pkg in cfg.excludedPackages) {
            if (pkg == packageName) continue
            try {
                builder.addDisallowedApplication(pkg)
            } catch (_: PackageManager.NameNotFoundException) {
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        currentUnderlyingNetwork?.let { net ->
            builder.setUnderlyingNetworks(arrayOf(net))
        }

        return builder.establish()
    }

    private fun observeConfigChanges(
        prefs: PreferencesRepository,
        blocklist: BlocklistManager,
        stats: DnsStatistics
    ) {
        configObserverJob?.cancel()
        configObserverJob = serviceScope?.launch {
            prefs.configFlow
                .distinctUntilChanged()
                .collect { nextCfg ->
                    val prev = activeConfig
                    if (nextCfg == prev) return@collect
                    activeConfig = nextCfg

                    if (nextCfg.upstreamServer != prev.upstreamServer) {
                        upstreamResolver?.updateUpstream(UpstreamDnsResolver.addressFor(nextCfg.upstreamServer))
                        stats.setUpstreamServer(nextCfg.upstreamServer)
                        val modeNote = if (nextCfg.enableIpv6) "IPv4 + IPv6" else "IPv4 only"
                        notificationHelper?.updateNotification(
                            statusText = "${nextCfg.upstreamServer.displayName} (${nextCfg.upstreamServer.ipv4Address}) • $modeNote",
                            isActive = true
                        )
                    }

                    if (nextCfg.userAllowlist != prev.userAllowlist ||
                        nextCfg.userBlocklist != prev.userBlocklist
                    ) {
                        val updatedStats = blocklist.updateUserRules(
                            userAllowlist = nextCfg.userAllowlist,
                            userBlocklist = nextCfg.userBlocklist
                        )
                        stats.setBlocklistStats(updatedStats)
                        upstreamResolver?.clearCache()
                    }

                    if (!nextCfg.enableResponseCache && prev.enableResponseCache) {
                        upstreamResolver?.clearCache()
                    }

                    // Tunnel-level changes require cleanly rebuilding the TUN FD
                    val needsTunnelRebuild =
                        nextCfg.mtu != prev.mtu ||
                            nextCfg.enableIpv6 != prev.enableIpv6 ||
                            nextCfg.excludedPackages != prev.excludedPackages
                    if (needsTunnelRebuild && running.get()) {
                        rebuildTunnel(nextCfg)
                    }
                }
        }
    }

    private fun rebuildTunnel(cfg: VpnConfig) {
        synchronized(lifecycleLock) {
            if (!running.get()) return
            val oldPfd = tunInterface
            tunInterface = null
            synchronized(tunWriteLock) {
                tunOutput = null
            }
            try {
                oldPfd?.close()
            } catch (_: IOException) {
            }

            packetProcessor = createPacketProcessor(cfg)
            val nextPfd = establishTunnel(cfg)
            if (nextPfd == null) {
                stopVpn(errorMessage = "Failed to reconfigure VPN interface.")
                stopSelf()
                return
            }
            tunInterface = nextPfd
            synchronized(tunWriteLock) {
                tunOutput = FileOutputStream(nextPfd.fileDescriptor)
            }
            val modeNote = if (cfg.enableIpv6) "IPv4 + IPv6" else "IPv4 only"
            AppContainer.statistics.setStatus(
                VpnStatus.ACTIVE,
                message = "Upstream ${cfg.upstreamServer.ipv4Address} ($modeNote)"
            )
            notificationHelper?.updateNotification(
                statusText = "${cfg.upstreamServer.displayName} (${cfg.upstreamServer.ipv4Address}) • $modeNote",
                isActive = true
            )
            startTunLoop(nextPfd)
        }
    }

    private fun startTunLoop(pfd: ParcelFileDescriptor) {
        val thread = Thread({ runTunReadLoop(pfd) }, "NullDNS-TunLoop").apply {
            isDaemon = true
            priority = Thread.NORM_PRIORITY + 1
        }
        tunThread = thread
        thread.start()
    }

    /**
     * Steady-state zero-allocation hot-path packet loop.
     * Blocked queries, cache hits, and TCP 853/53 RST|ACK replies are written back
     * synchronously without spawning coroutines or allocating ByteArrays.
     */
    private fun runTunReadLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val rawReadArray = ByteArray(VpnConfiguration.MAX_PACKET_SIZE)
        val readBuffer = ByteBuffer.wrap(rawReadArray)

        val syncWriteBuffer = ByteBuffer.allocate(VpnConfiguration.MAX_PACKET_SIZE)
        val syncWriteArray = syncWriteBuffer.array()

        val cacheScratchArray = ByteArray(VpnConfiguration.MAX_PACKET_SIZE)
        val parsed = ParsedDnsPacket()

        val blocklist = AppContainer.blocklistManager
        val stats = AppContainer.statistics

        try {
            while (running.get() && tunInterface === pfd) {
                val readLen = try {
                    input.read(rawReadArray)
                } catch (_: IOException) {
                    break
                }
                if (readLen <= 0) {
                    if (!running.get() || tunInterface !== pfd) break
                    continue
                }

                val startNanos = System.nanoTime()
                val cfg = activeConfig
                val processor = packetProcessor
                val result = processor.parsePacket(
                    packet = readBuffer,
                    packetLength = readLen,
                    out = parsed,
                    rstOutput = syncWriteBuffer
                )

                when (result) {
                    PacketParseResult.TCP_RESET_REPLY_READY -> {
                        val rstLen = syncWriteBuffer.limit()
                        writeToTun(syncWriteArray, rstLen)
                    }
                    PacketParseResult.DNS_UDP_QUERY -> {
                        // Zero-allocation reversed-label byte-slice lookup
                        val decision = blocklist.evaluateReversed(
                            reversedAscii = parsed.reversedDomainBytes,
                            length = parsed.reversedDomainLength
                        )
                        if (BlocklistManager.isBlocked(decision)) {
                            val replyLen = processor.buildBlockedResponse(
                                queryPacket = readBuffer,
                                parsed = parsed,
                                policy = cfg.blockingPolicy,
                                ttlSeconds = cfg.sinkholeTtlSeconds,
                                mtu = cfg.mtu,
                                output = syncWriteBuffer
                            )
                            if (replyLen > 0) {
                                writeToTun(syncWriteArray, replyLen)
                                val micros = (System.nanoTime() - startNanos) / 1000L
                                stats.recordQuery(
                                    domain = parsed.decodeDomainString(),
                                    queryType = parsed.qType,
                                    action = DnsAction.BLOCKED,
                                    latencyMicros = micros
                                )
                            }
                            continue
                        }

                        // Sub-millisecond local cache hit for repeat allowed queries
                        if (cfg.enableResponseCache) {
                            val cachedLen = upstreamResolver?.lookupCache(
                                queryPacket = readBuffer,
                                parsed = parsed,
                                outBuf = cacheScratchArray
                            ) ?: -1
                            if (cachedLen > 0) {
                                val replyLen = processor.buildCachedResponse(
                                    parsed = parsed,
                                    cachedDnsBytes = cacheScratchArray,
                                    cachedLen = cachedLen,
                                    mtu = cfg.mtu,
                                    output = syncWriteBuffer
                                )
                                if (replyLen > 0) {
                                    writeToTun(syncWriteArray, replyLen)
                                    val micros = (System.nanoTime() - startNanos) / 1000L
                                    stats.recordQuery(
                                        domain = parsed.decodeDomainString(),
                                        queryType = parsed.qType,
                                        action = DnsAction.CACHED,
                                        latencyMicros = micros
                                    )
                                    continue
                                }
                            }
                        }

                        // Forward non-blocked, uncached query to protected upstream selector
                        val submitted = upstreamResolver?.submitQuery(readBuffer, parsed) ?: false
                        if (!submitted) {
                            val replyLen = processor.buildServfailResponse(
                                parsed = parsed,
                                mtu = cfg.mtu,
                                output = syncWriteBuffer
                            )
                            if (replyLen > 0) {
                                writeToTun(syncWriteArray, replyLen)
                            }
                            stats.recordQuery(
                                domain = parsed.decodeDomainString(),
                                queryType = parsed.qType,
                                action = DnsAction.FAILED,
                                latencyMicros = (System.nanoTime() - startNanos) / 1000L
                            )
                        }
                    }
                    PacketParseResult.IGNORE_SILENT,
                    PacketParseResult.REJECT_MALFORMED,
                    PacketParseResult.REJECT_WRONG_DESTINATION,
                    PacketParseResult.REJECT_FRAGMENTED,
                    PacketParseResult.REJECT_UNSUPPORTED_PROTOCOL,
                    PacketParseResult.REJECT_BAD_CHECKSUM -> {
                        // Drop silently without spamming Logcat
                    }
                }
            }
        } finally {
            try {
                input.close()
            } catch (_: IOException) {
            }
        }
    }

    private fun handleUpstreamResult(
        parsed: ParsedDnsPacket,
        responseBuf: ByteBuffer?,
        responseLen: Int,
        action: DnsAction,
        latencyMicros: Long
    ) {
        if (responseBuf != null && responseLen > 0 && action == DnsAction.ALLOWED) {
            val replyLen = synchronized(tunWriteLock) {
                val out = tunOutput ?: return@synchronized -1
                val builtLen = packetProcessor.buildForwardedResponse(
                    parsed = parsed,
                    upstreamPayload = responseBuf,
                    payloadLen = responseLen,
                    mtu = activeConfig.mtu,
                    output = asyncReplyByteBuffer
                )
                if (builtLen > 0) {
                    try {
                        out.write(asyncReplyArray, 0, builtLen)
                        builtLen
                    } catch (_: IOException) {
                        -1
                    }
                } else {
                    -1
                }
            }
            AppContainer.statistics.recordQuery(
                domain = parsed.decodeDomainString(),
                queryType = parsed.qType,
                action = if (replyLen > 0) DnsAction.ALLOWED else DnsAction.FAILED,
                latencyMicros = latencyMicros
            )
        } else {
            if (action == DnsAction.FAILED || action == DnsAction.TIMEOUT) {
                synchronized(tunWriteLock) {
                    val out = tunOutput
                    if (out != null) {
                        val builtLen = packetProcessor.buildServfailResponse(
                            parsed = parsed,
                            mtu = activeConfig.mtu,
                            output = asyncReplyByteBuffer
                        )
                        if (builtLen > 0) {
                            try {
                                out.write(asyncReplyArray, 0, builtLen)
                            } catch (_: IOException) {
                            }
                        }
                    }
                }
            }
            AppContainer.statistics.recordQuery(
                domain = parsed.decodeDomainString(),
                queryType = parsed.qType,
                action = action,
                latencyMicros = latencyMicros
            )
        }
    }

    private fun writeToTun(buffer: ByteArray, length: Int) {
        synchronized(tunWriteLock) {
            val out = tunOutput ?: return
            try {
                out.write(buffer, 0, length)
            } catch (_: IOException) {
            }
        }
    }

    private fun stopVpn(
        errorMessage: String? = null,
        reasonMessage: String? = null
    ) {
        synchronized(lifecycleLock) {
            val wasRunning = running.getAndSet(false)
            configObserverJob?.cancel()
            configObserverJob = null

            val pfd = tunInterface
            tunInterface = null
            synchronized(tunWriteLock) {
                tunOutput = null
            }
            try {
                pfd?.close()
            } catch (_: IOException) {
            }

            upstreamResolver?.stop()
            upstreamResolver = null

            networkMonitor?.stop()
            networkMonitor = null

            serviceScope?.cancel()
            serviceScope = null
            tunThread = null

            try {
                setUnderlyingNetworks(null)
            } catch (_: Exception) {
            }

            if (wasRunning || errorMessage != null || reasonMessage != null) {
                AppContainer.statistics.setStatus(
                    newStatus = if (errorMessage != null) VpnStatus.ERROR else VpnStatus.STOPPED,
                    error = errorMessage,
                    message = reasonMessage
                )
            }
            try {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } catch (_: Exception) {
            }
        }
    }

    private fun startForegroundCompat(statusText: String, isActive: Boolean) {
        val helper = notificationHelper ?: return
        val notification = helper.buildVpnNotification(statusText, isActive)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NotificationHelper.NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NotificationHelper.NOTIFICATION_ID, notification)
        }
    }

    companion object {
        const val ACTION_START = "com.example.dnsblocker.action.START"
        const val ACTION_STOP = "com.example.dnsblocker.action.STOP"
    }
}
