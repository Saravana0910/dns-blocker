package com.example.dnsblocker

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Tracks active non-VPN underlying networks across Wi-Fi/cellular switches,
 * captive portals, and disconnects so VpnService.setUnderlyingNetworks() and
 * Network.bindSocket() never pin sockets to a stale network or the VPN itself.
 */
class NetworkMonitor(
    context: Context,
    private val onUnderlyingNetworkChanged: (Network?) -> Unit
) {
    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    private val registered = AtomicBoolean(false)

    @Volatile
    var activeNetwork: Network? = null
        private set

    @Volatile
    var isCaptivePortal: Boolean = false
        private set

    private val availableNetworks = LinkedHashSet<Network>()
    private val lock = Any()

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (!isUsableNonVpnNetwork(network)) return
            val changed: Boolean
            val chosen: Network?
            synchronized(lock) {
                availableNetworks.add(network)
                val prev = activeNetwork
                chosen = pickBestNetworkLocked()
                activeNetwork = chosen
                changed = chosen != prev
            }
            if (changed) onUnderlyingNetworkChanged(chosen)
        }

        override fun onLost(network: Network) {
            val changed: Boolean
            val chosen: Network?
            synchronized(lock) {
                availableNetworks.remove(network)
                val prev = activeNetwork
                chosen = pickBestNetworkLocked()
                activeNetwork = chosen
                changed = chosen != prev
            }
            if (changed) onUnderlyingNetworkChanged(chosen)
        }

        override fun onCapabilitiesChanged(
            network: Network,
            networkCapabilities: NetworkCapabilities
        ) {
            if (!networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                return
            }
            val captive = networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
            val wasCaptive = isCaptivePortal
            isCaptivePortal = captive
            val chosen: Network?
            val changed: Boolean
            synchronized(lock) {
                availableNetworks.add(network)
                val prev = activeNetwork
                chosen = pickBestNetworkLocked()
                activeNetwork = chosen
                changed = (chosen != prev) || (captive != wasCaptive)
            }
            if (changed) onUnderlyingNetworkChanged(chosen)
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            if (!isUsableNonVpnNetwork(network)) return
            // DNS/interface address changes on the active network warrant socket/cache refresh
            val isCurrent = synchronized(lock) { activeNetwork == network }
            if (isCurrent) {
                onUnderlyingNetworkChanged(network)
            }
        }
    }

    fun start() {
        if (!registered.compareAndSet(false, true)) return
        // Seed initial non-VPN network safely before registering callback
        val initial = findInitialNonVpnNetwork()
        synchronized(lock) {
            if (initial != null) {
                availableNetworks.add(initial)
                activeNetwork = initial
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            connectivityManager.registerNetworkCallback(request, callback)
        } catch (_: SecurityException) {
            registered.set(false)
        }
        onUnderlyingNetworkChanged(initial)
    }

    fun stop() {
        if (!registered.compareAndSet(true, false)) return
        try {
            connectivityManager.unregisterNetworkCallback(callback)
        } catch (_: IllegalArgumentException) {
        }
        synchronized(lock) {
            availableNetworks.clear()
            activeNetwork = null
            isCaptivePortal = false
        }
    }

    private fun isUsableNonVpnNetwork(network: Network): Boolean {
        val caps = connectivityManager.getNetworkCapabilities(network) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }

    private fun findInitialNonVpnNetwork(): Network? {
        val current = connectivityManager.activeNetwork
        if (current != null && isUsableNonVpnNetwork(current)) {
            return current
        }
        @Suppress("DEPRECATION")
        val all = connectivityManager.allNetworks
        for (net in all) {
            if (isUsableNonVpnNetwork(net)) return net
        }
        return null
    }

    private fun pickBestNetworkLocked(): Network? {
        var fallback: Network? = null
        var bestWifi: Network? = null
        var bestCellular: Network? = null
        var bestOther: Network? = null
        for (net in availableNetworks) {
            val caps = connectivityManager.getNetworkCapabilities(net) ?: continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            if (fallback == null) fallback = net
            val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && validated) {
                bestWifi = net
            } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) && validated) {
                return net
            } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) && validated) {
                bestCellular = net
            } else if (validated && bestOther == null) {
                bestOther = net
            }
        }
        return bestWifi ?: bestCellular ?: bestOther ?: fallback
    }
}
