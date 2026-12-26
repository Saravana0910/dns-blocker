package com.example.dnsblocker

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.net.Inet4Address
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

    // Latest capabilities per usable network (avoids binder round-trips when ranking networks)
    private val networkCaps = LinkedHashMap<Network, NetworkCapabilities>()
    // Interface name + IPv4 addresses per network; only changes to these affect upstream sockets
    private val linkKeys = HashMap<Network, String>()
    private val lock = Any()

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val caps = connectivityManager.getNetworkCapabilities(network) ?: return
            if (!isUsableNonVpn(caps)) return
            updateNetwork(network, caps)
        }

        override fun onLost(network: Network) {
            val changed: Boolean
            val chosen: Network?
            synchronized(lock) {
                networkCaps.remove(network)
                linkKeys.remove(network)
                val prev = activeNetwork
                chosen = pickBestNetworkLocked()
                activeNetwork = chosen
                isCaptivePortal = chosen?.let { networkCaps[it]?.isCaptive() } ?: false
                changed = chosen != prev
            }
            if (changed) onUnderlyingNetworkChanged(chosen)
        }

        override fun onCapabilitiesChanged(
            network: Network,
            networkCapabilities: NetworkCapabilities
        ) {
            if (!isUsableNonVpn(networkCapabilities)) return
            updateNetwork(network, networkCapabilities)
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            val key = linkKeyOf(linkProperties)
            val relevantChange = synchronized(lock) {
                if (!networkCaps.containsKey(network)) return
                val prevKey = linkKeys.put(network, key)
                prevKey != null && prevKey != key && activeNetwork == network
            }
            // DNS server, route, or IPv6 privacy-address churn is irrelevant to our IPv4 upstream
            // sockets; only an interface/IPv4 address change requires a socket and cache reset.
            if (relevantChange) {
                onUnderlyingNetworkChanged(network)
            }
        }
    }

    private fun updateNetwork(network: Network, caps: NetworkCapabilities) {
        val changed: Boolean
        val chosen: Network?
        synchronized(lock) {
            val prevCaps = networkCaps.put(network, caps)
            // Signal-strength and bandwidth updates arrive frequently; skip them when nothing
            // that influences network selection or captive-portal state has changed.
            if (prevCaps != null && rankKeyOf(prevCaps) == rankKeyOf(caps)) return
            val prev = activeNetwork
            val wasCaptive = isCaptivePortal
            chosen = pickBestNetworkLocked()
            activeNetwork = chosen
            isCaptivePortal = chosen?.let { networkCaps[it]?.isCaptive() } ?: false
            changed = chosen != prev || isCaptivePortal != wasCaptive
        }
        if (changed) onUnderlyingNetworkChanged(chosen)
    }

    fun start() {
        if (!registered.compareAndSet(false, true)) return
        // Seed initial non-VPN network safely before registering callback
        val initial = findInitialNonVpnNetwork()
        synchronized(lock) {
            if (initial != null) {
                networkCaps[initial.first] = initial.second
                activeNetwork = initial.first
                isCaptivePortal = initial.second.isCaptive()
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
        onUnderlyingNetworkChanged(initial?.first)
    }

    fun stop() {
        if (!registered.compareAndSet(true, false)) return
        try {
            connectivityManager.unregisterNetworkCallback(callback)
        } catch (_: IllegalArgumentException) {
        }
        synchronized(lock) {
            networkCaps.clear()
            linkKeys.clear()
            activeNetwork = null
            isCaptivePortal = false
        }
    }

    private fun isUsableNonVpn(caps: NetworkCapabilities): Boolean =
        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)

    private fun NetworkCapabilities.isCaptive(): Boolean =
        hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)

    /** Encodes only the capability bits that influence [pickBestNetworkLocked] or captive state. */
    private fun rankKeyOf(caps: NetworkCapabilities): Int {
        val transport = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 1
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 2
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 3
            else -> 0
        }
        val validated = if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 1 else 0
        val captive = if (caps.isCaptive()) 1 else 0
        return (transport shl 2) or (validated shl 1) or captive
    }

    private fun linkKeyOf(lp: LinkProperties): String {
        val sb = StringBuilder(64).append(lp.interfaceName)
        lp.linkAddresses
            .mapNotNull { (it.address as? Inet4Address)?.hostAddress }
            .sorted()
            .forEach { sb.append('|').append(it) }
        return sb.toString()
    }

    private fun findInitialNonVpnNetwork(): Pair<Network, NetworkCapabilities>? {
        val current = connectivityManager.activeNetwork
        if (current != null) {
            val caps = connectivityManager.getNetworkCapabilities(current)
            if (caps != null && isUsableNonVpn(caps)) return current to caps
        }
        @Suppress("DEPRECATION")
        val all = connectivityManager.allNetworks
        for (net in all) {
            val caps = connectivityManager.getNetworkCapabilities(net) ?: continue
            if (isUsableNonVpn(caps)) return net to caps
        }
        return null
    }

    private fun pickBestNetworkLocked(): Network? {
        var fallback: Network? = null
        var bestWifi: Network? = null
        var bestCellular: Network? = null
        var bestOther: Network? = null
        for ((net, caps) in networkCaps) {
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