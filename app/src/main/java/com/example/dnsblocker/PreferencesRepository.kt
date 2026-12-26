package com.example.dnsblocker

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.io.IOException

private val Context.dnsPrefsDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "dns_blocker_settings"
)

class PreferencesRepository(private val context: Context) {

    private object Keys {
        val UPSTREAM_ID = stringPreferencesKey("upstream_server_id")
        val BLOCKING_POLICY_ID = stringPreferencesKey("blocking_policy_id")
        val SINKHOLE_TTL = intPreferencesKey("sinkhole_ttl_seconds")
        val MTU = intPreferencesKey("vpn_mtu")
        val ENABLE_IPV6 = booleanPreferencesKey("enable_ipv6")
        val ENABLE_CACHE = booleanPreferencesKey("enable_response_cache")
        val EXCLUDED_PACKAGES = stringSetPreferencesKey("excluded_packages")
        val USER_ALLOWLIST = stringSetPreferencesKey("user_allowlist")
        val USER_BLOCKLIST = stringSetPreferencesKey("user_blocklist")
    }

    val configFlow: Flow<VpnConfig> = context.dnsPrefsDataStore.data
        .catch { e ->
            if (e is IOException) emit(emptyPreferences()) else throw e
        }
        .map { prefs -> mapPrefsToConfig(prefs) }

    suspend fun getConfig(): VpnConfig = configFlow.first()

    suspend fun setUpstreamServer(server: UpstreamServer) {
        context.dnsPrefsDataStore.edit { it[Keys.UPSTREAM_ID] = server.id }
    }

    suspend fun setBlockingPolicy(policy: BlockingPolicy) {
        context.dnsPrefsDataStore.edit { it[Keys.BLOCKING_POLICY_ID] = policy.id }
    }

    suspend fun setSinkholeTtl(seconds: Int) {
        val safe = seconds.coerceIn(
            VpnConfiguration.MIN_SINKHOLE_TTL_SECONDS,
            VpnConfiguration.MAX_SINKHOLE_TTL_SECONDS
        )
        context.dnsPrefsDataStore.edit { it[Keys.SINKHOLE_TTL] = safe }
    }

    suspend fun setMtu(mtu: Int) {
        val safe = mtu.coerceIn(VpnConfiguration.MIN_MTU, VpnConfiguration.MAX_MTU)
        context.dnsPrefsDataStore.edit { it[Keys.MTU] = safe }
    }

    suspend fun setEnableIpv6(enabled: Boolean) {
        context.dnsPrefsDataStore.edit { it[Keys.ENABLE_IPV6] = enabled }
    }

    suspend fun setEnableResponseCache(enabled: Boolean) {
        context.dnsPrefsDataStore.edit { it[Keys.ENABLE_CACHE] = enabled }
    }

    suspend fun setExcludedPackages(packages: Set<String>) {
        context.dnsPrefsDataStore.edit { it[Keys.EXCLUDED_PACKAGES] = HashSet(packages) }
    }

    suspend fun addUserAllowDomain(rawDomain: String): Boolean {
        val normalized = ReversedDomainSet.normalizeDomain(rawDomain) ?: return false
        context.dnsPrefsDataStore.edit { prefs ->
            val current = prefs[Keys.USER_ALLOWLIST]?.toMutableSet() ?: mutableSetOf()
            current.add(normalized)
            prefs[Keys.USER_ALLOWLIST] = current
        }
        return true
    }

    suspend fun removeUserAllowDomain(domain: String) {
        context.dnsPrefsDataStore.edit { prefs ->
            val current = prefs[Keys.USER_ALLOWLIST]?.toMutableSet() ?: return@edit
            current.remove(domain)
            prefs[Keys.USER_ALLOWLIST] = current
        }
    }

    suspend fun addUserBlockDomain(rawDomain: String): Boolean {
        val normalized = ReversedDomainSet.normalizeDomain(rawDomain) ?: return false
        context.dnsPrefsDataStore.edit { prefs ->
            val current = prefs[Keys.USER_BLOCKLIST]?.toMutableSet() ?: mutableSetOf()
            current.add(normalized)
            prefs[Keys.USER_BLOCKLIST] = current
        }
        return true
    }

    suspend fun removeUserBlockDomain(domain: String) {
        context.dnsPrefsDataStore.edit { prefs ->
            val current = prefs[Keys.USER_BLOCKLIST]?.toMutableSet() ?: return@edit
            current.remove(domain)
            prefs[Keys.USER_BLOCKLIST] = current
        }
    }

    private fun mapPrefsToConfig(prefs: Preferences): VpnConfig = VpnConfig(
        upstreamServer = UpstreamServer.fromId(prefs[Keys.UPSTREAM_ID]),
        blockingPolicy = BlockingPolicy.fromId(prefs[Keys.BLOCKING_POLICY_ID]),
        sinkholeTtlSeconds = (prefs[Keys.SINKHOLE_TTL] ?: VpnConfiguration.DEFAULT_SINKHOLE_TTL_SECONDS)
            .coerceIn(VpnConfiguration.MIN_SINKHOLE_TTL_SECONDS, VpnConfiguration.MAX_SINKHOLE_TTL_SECONDS),
        mtu = (prefs[Keys.MTU] ?: VpnConfiguration.DEFAULT_MTU)
            .coerceIn(VpnConfiguration.MIN_MTU, VpnConfiguration.MAX_MTU),
        enableIpv6 = prefs[Keys.ENABLE_IPV6] ?: false,
        enableResponseCache = prefs[Keys.ENABLE_CACHE] ?: true,
        excludedPackages = prefs[Keys.EXCLUDED_PACKAGES] ?: emptySet(),
        userAllowlist = prefs[Keys.USER_ALLOWLIST] ?: emptySet(),
        userBlocklist = prefs[Keys.USER_BLOCKLIST] ?: emptySet()
    )
}
