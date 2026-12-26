package com.example.dnsblocker

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.NetworkInterface

enum class UpstreamServer(
    val id: String,
    val displayName: String,
    val ipv4Address: String
) {
    CLOUDFLARE("cloudflare", "Cloudflare", "1.1.1.1"),
    GOOGLE("google", "Google", "8.8.8.8"),
    QUAD9("quad9", "Quad9", "9.9.9.9");

    companion object {
        fun fromId(id: String?): UpstreamServer =
            entries.firstOrNull { it.id == id } ?: CLOUDFLARE
    }
}

enum class BlockingPolicy(val id: String, val displayName: String) {
    UNSPECIFIED_IP("unspecified", "Unspecified IP (0.0.0.0 / ::)"),
    NXDOMAIN("nxdomain", "NXDOMAIN"),
    NODATA("nodata", "NODATA (Empty NOERROR)");

    companion object {
        fun fromId(id: String?): BlockingPolicy =
            entries.firstOrNull { it.id == id } ?: UNSPECIFIED_IP
    }
}

enum class VpnStatus {
    STOPPED,
    STARTING,
    ACTIVE,
    ERROR
}

data class VpnConfig(
    val upstreamServer: UpstreamServer = UpstreamServer.CLOUDFLARE,
    val blockingPolicy: BlockingPolicy = BlockingPolicy.UNSPECIFIED_IP,
    val sinkholeTtlSeconds: Int = VpnConfiguration.DEFAULT_SINKHOLE_TTL_SECONDS,
    val mtu: Int = VpnConfiguration.DEFAULT_MTU,
    val enableIpv6: Boolean = false,
    val enableResponseCache: Boolean = true,
    val excludedPackages: Set<String> = emptySet(),
    val userAllowlist: Set<String> = emptySet(),
    val userBlocklist: Set<String> = emptySet()
)

/**
 * Extension point for future full userspace TCP DNS (port 53) forwarding.
 * MVP handles TCP port 853 (Automatic Private DNS) and TCP port 53 with clean
 * RFC 793 RST|ACK responses to prevent multi-second connection stalls.
 */
interface TcpDnsHandler {
    fun handleTcpPacket(
        packet: java.nio.ByteBuffer,
        packetLength: Int,
        output: java.nio.ByteBuffer
    ): Int
}

object VpnConfiguration {
    // Distinct private /32 addresses in 10.111.222.0/30 to avoid:
    // (1) Linux kernel local-table loopback when TUN address == DNS address
    // (2) Common ISP LAN collisions on 10.0.0.0/24 or 192.168.x.x
    const val TUN_ADDRESS_V4 = "10.111.222.1"
    const val DNS_SERVER_V4 = "10.111.222.2"
    const val TUN_PREFIX_V4 = 32
    const val DNS_ROUTE_PREFIX_V4 = 32

    // Unique Local Address (ULA) IPv6 pair used only when IPv6 interception is enabled
    const val TUN_ADDRESS_V6 = "fd00:111:222::1"
    const val DNS_SERVER_V6 = "fd00:111:222::2"
    const val TUN_PREFIX_V6 = 128
    const val DNS_ROUTE_PREFIX_V6 = 128

    const val DNS_PORT = 53
    const val DOT_PORT = 853

    const val MIN_MTU = 1280
    const val MAX_MTU = 1500
    const val DEFAULT_MTU = 1500

    const val MAX_PACKET_SIZE = 2048
    const val MAX_EDNS_UDP_PAYLOAD = 1232
    const val NON_EDNS_UDP_PAYLOAD = 512

    // Longer sinkhole TTL lets apps cache blocked answers instead of re-querying trackers every minute.
    const val DEFAULT_SINKHOLE_TTL_SECONDS = 300
    const val MIN_SINKHOLE_TTL_SECONDS = 30
    const val MAX_SINKHOLE_TTL_SECONDS = 3600

    const val MAX_CONCURRENT_QUERIES = 64
    const val UPSTREAM_CHANNEL_POOL_SIZE = 4
    const val UPSTREAM_TIMEOUT_MS = 1800L
    const val UPSTREAM_MAX_RETRIES = 1

    // Source-port rotation: a pooled upstream channel is reopened on a fresh ephemeral port once it
    // has sent this many queries or reached this age (checked lazily at send time, no timers).
    const val UPSTREAM_CHANNEL_ROTATE_AFTER_QUERIES = 128
    const val UPSTREAM_CHANNEL_MAX_AGE_MS = 5 * 60 * 1000L

    const val MAX_LOG_ENTRIES = 50
    const val DEFAULT_CACHE_MAX_ENTRIES = 512
    const val CACHE_MIN_TTL_SECONDS = 10
    // Honors record TTLs up to 5 minutes so repeat lookups avoid waking the cellular radio.
    const val CACHE_MAX_TTL_SECONDS = 300

    val DNS_SERVER_V4_BYTES: ByteArray = byteArrayOf(10, 111, 222.toByte(), 2)
    val TUN_ADDRESS_V4_BYTES: ByteArray = byteArrayOf(10, 111, 222.toByte(), 1)
    val DNS_SERVER_V6_BYTES: ByteArray = byteArrayOf(
        0xFD.toByte(), 0x00, 0x01, 0x11, 0x02, 0x22, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
    )
    val TUN_ADDRESS_V6_BYTES: ByteArray = byteArrayOf(
        0xFD.toByte(), 0x00, 0x01, 0x11, 0x02, 0x22, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
    )

    /**
     * Checks whether any existing non-TUN network interface overlaps the configured
     * DNS subnet (10.111.222.0/30, and fd00:111:222::/126 when IPv6 is enabled).
     */
    fun findAddressConflict(enableIpv6: Boolean): String? {
        return try {
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return null
            while (interfaces.hasMoreElements()) {
                val nif = interfaces.nextElement()
                if (!nif.isUp || nif.isLoopback || nif.name.startsWith("tun")) continue
                val addrs = nif.interfaceAddresses
                for (ifaceAddr in addrs) {
                    val addr = ifaceAddr.address
                    if (addr is Inet4Address) {
                        val b = addr.address
                        if ((b[0].toInt() and 0xFF) == 10 &&
                            (b[1].toInt() and 0xFF) == 111 &&
                            (b[2].toInt() and 0xFF) == 222 &&
                            (b[3].toInt() and 0xFC) == 0
                        ) {
                            return "IPv4 conflict on ${nif.name} (${addr.hostAddress})"
                        }
                    } else if (enableIpv6 && addr is Inet6Address) {
                        val b = addr.address
                        var matchesPrefix = true
                        for (i in 0 until 15) {
                            if (b[i] != DNS_SERVER_V6_BYTES[i]) {
                                matchesPrefix = false
                                break
                            }
                        }
                        if (matchesPrefix && (b[15].toInt() and 0xFC) == 0) {
                            return "IPv6 conflict on ${nif.name} (${addr.hostAddress})"
                        }
                    }
                }
            }
            null
        } catch (_: Exception) {
            null
        }
    }
}
