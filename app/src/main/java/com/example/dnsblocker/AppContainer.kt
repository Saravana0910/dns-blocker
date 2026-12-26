package com.example.dnsblocker

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Lightweight process-scoped dependency holder (avoids DI framework reflection/RAM overhead).
 */
object AppContainer {
    @Volatile
    private var initialized = false

    lateinit var statistics: DnsStatistics
        private set

    lateinit var blocklistManager: BlocklistManager
        private set

    lateinit var preferencesRepository: PreferencesRepository
        private set

    @Synchronized
    fun ensureInitialized(context: Context) {
        if (initialized) return
        val appCtx = context.applicationContext
        statistics = DnsStatistics()
        blocklistManager = BlocklistManager()
        preferencesRepository = PreferencesRepository(appCtx)
        initialized = true
    }

    suspend fun ensureBlocklistLoaded(context: Context) {
        ensureInitialized(context)
        if (blocklistManager.currentStats().bundledBlockCount > 0) return
        val appCtx = context.applicationContext
        val cfg = preferencesRepository.getConfig()
        val stats = withContext(Dispatchers.IO) {
            appCtx.assets.open("hosts.txt").use { hosts ->
                appCtx.assets.open("allowlist.txt").use { allow ->
                    blocklistManager.loadBundled(
                        hostsStream = hosts,
                        allowlistStream = allow,
                        userAllowlist = cfg.userAllowlist,
                        userBlocklist = cfg.userBlocklist
                    )
                }
            }
        }
        statistics.setBlocklistStats(stats)
        statistics.setUpstreamServer(cfg.upstreamServer)
    }
}
