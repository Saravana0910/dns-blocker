package com.example.dnsblocker

enum class DnsAction {
    ALLOWED,
    CACHED,
    BLOCKED,
    FAILED,
    TIMEOUT
}

data class DnsLogEntry(
    val id: Long,
    val domain: String,
    val queryType: Int,
    val timestampMs: Long,
    val action: DnsAction,
    val latencyMicros: Long = 0L
) {
    val queryTypeName: String
        get() = formatQueryType(queryType)

    companion object {
        fun formatQueryType(qType: Int): String = when (qType) {
            1 -> "A"
            2 -> "NS"
            5 -> "CNAME"
            6 -> "SOA"
            12 -> "PTR"
            15 -> "MX"
            16 -> "TXT"
            28 -> "AAAA"
            33 -> "SRV"
            41 -> "OPT"
            64 -> "SVCB"
            65 -> "HTTPS"
            255 -> "ANY"
            else -> "TYPE$qType"
        }
    }
}
