package com.example.dnsblocker

import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.util.Arrays

enum class MatchDecision {
    ALLOW_USER,
    BLOCK_USER,
    ALLOW_BUNDLED,
    BLOCK_BUNDLED,
    ALLOW_DEFAULT
}

/**
 * Compact, immutable, cache-friendly sorted set of reversed-label ASCII domains.
 *
 * Example layout:
 *   "example.com"     -> "com.example"
 *   "ads.example.com" -> "com.example.ads"
 *
 * All entries live in a single flat ByteArray arena indexed by an IntArray of offsets.
 * Memory cost for 10,000 domains (~18 bytes avg) is ~220 KB; for 100,000 domains ~2.2 MB.
 * Zero object headers per node, zero HashMap buckets, and zero String allocations on lookup.
 */
class ReversedDomainSet private constructor(
    private val data: ByteArray,
    private val offsets: IntArray,
    val count: Int
) {
    val estimatedMemoryBytes: Long
        get() = data.size.toLong() + offsets.size.toLong() * 4L + 32L

    /**
     * Exact + parent-domain match directly against a reversed-label byte slice
     * (e.g. "com.example.ads.sub", length = 19). Checks every label boundary
     * ("com", "com.example", "com.example.ads", "com.example.ads.sub") using binary search.
     *
     * Allocates zero objects on the hot path.
     */
    fun matchesReversedOrParent(reversedAscii: ByteArray, length: Int): Boolean {
        if (count == 0 || length <= 0) return false
        var end = 0
        while (end < length) {
            if (reversedAscii[end] == DOT_BYTE) {
                if (end > 0 && binarySearchExact(reversedAscii, end)) {
                    return true
                }
            }
            end++
        }
        return binarySearchExact(reversedAscii, length)
    }

    private fun binarySearchExact(key: ByteArray, keyLen: Int): Boolean {
        var low = 0
        var high = count - 1
        while (low <= high) {
            val mid = (low + high) ushr 1
            val start = offsets[mid]
            val end = offsets[mid + 1]
            val entryLen = end - start
            val cmp = compareSlices(data, start, entryLen, key, keyLen)
            when {
                cmp < 0 -> low = mid + 1
                cmp > 0 -> high = mid - 1
                else -> return true
            }
        }
        return false
    }

    private fun compareSlices(
        a: ByteArray,
        aStart: Int,
        aLen: Int,
        b: ByteArray,
        bLen: Int
    ): Int {
        val minLen = if (aLen < bLen) aLen else bLen
        var i = 0
        while (i < minLen) {
            val av = a[aStart + i].toInt() and 0xFF
            val bv = b[i].toInt() and 0xFF
            if (av != bv) return av - bv
            i++
        }
        return aLen - bLen
    }

    companion object {
        private const val DOT_BYTE: Byte = '.'.code.toByte()
        val EMPTY = ReversedDomainSet(ByteArray(0), IntArray(1), 0)

        fun build(rawDomains: Collection<String>): ReversedDomainSet {
            if (rawDomains.isEmpty()) return EMPTY
            val unique = ArrayList<ByteArray>(rawDomains.size)
            for (raw in rawDomains) {
                val normalized = normalizeDomain(raw) ?: continue
                unique.add(toReversedLabelBytes(normalized))
            }
            if (unique.isEmpty()) return EMPTY

            val array = unique.toTypedArray()
            Arrays.sort(array) { a, b ->
                val minLen = if (a.size < b.size) a.size else b.size
                var i = 0
                while (i < minLen) {
                    val av = a[i].toInt() and 0xFF
                    val bv = b[i].toInt() and 0xFF
                    if (av != bv) return@sort av - bv
                    i++
                }
                a.size - b.size
            }

            // Deduplicate adjacent sorted byte arrays and compute exact flat arena size
            var dedupCount = 0
            var totalBytes = 0
            var prev: ByteArray? = null
            for (item in array) {
                if (prev != null && Arrays.equals(prev, item)) continue
                array[dedupCount] = item
                dedupCount++
                totalBytes += item.size
                prev = item
            }

            val data = ByteArray(totalBytes)
            val offsets = IntArray(dedupCount + 1)
            var cursor = 0
            for (i in 0 until dedupCount) {
                val item = array[i]
                offsets[i] = cursor
                System.arraycopy(item, 0, data, cursor, item.size)
                cursor += item.size
            }
            offsets[dedupCount] = cursor
            return ReversedDomainSet(data, offsets, dedupCount)
        }

        /**
         * Converts normalized lowercase domain ("sub.ads.example.com") to reversed-label
         * ASCII bytes ("com.example.ads.sub").
         */
        fun toReversedLabelBytes(domain: String): ByteArray {
            val bytes = domain.toByteArray(StandardCharsets.US_ASCII)
            val out = ByteArray(bytes.size)
            var outPos = 0
            var labelEnd = bytes.size
            var i = bytes.size - 1
            while (i >= 0) {
                if (bytes[i] == DOT_BYTE) {
                    val labelLen = labelEnd - (i + 1)
                    System.arraycopy(bytes, i + 1, out, outPos, labelLen)
                    outPos += labelLen
                    out[outPos++] = DOT_BYTE
                    labelEnd = i
                }
                i--
            }
            System.arraycopy(bytes, 0, out, outPos, labelEnd)
            return out
        }

        /**
         * Normalizes and validates a domain entry from hosts files or user input.
         * Returns lowercase ASCII domain without trailing dot, or null if invalid.
         */
        fun normalizeDomain(raw: String): String? {
            var s = raw.trim()
            if (s.isEmpty()) return null
            // Strip trailing dot (FQDN notation)
            while (s.endsWith('.')) {
                s = s.substring(0, s.length - 1)
            }
            if (s.isEmpty() || s.length > 253) return null
            if (s.startsWith('.') || s.contains("..")) return null
            // Reject common hosts localhost noise and IPv4 literals
            val lower = s.lowercase(java.util.Locale.ROOT)
            if (lower == "localhost" ||
                lower == "localhost.localdomain" ||
                lower == "local" ||
                lower == "broadcasthost" ||
                lower == "ip6-localhost" ||
                lower == "ip6-loopback" ||
                looksLikeIpv4(lower)
            ) {
                return null
            }
            // Validate labels strictly: 1..63 chars, [a-z0-9_-], no leading/trailing hyphen
            var labelStart = 0
            var idx = 0
            while (idx <= lower.length) {
                if (idx == lower.length || lower[idx] == '.') {
                    val labelLen = idx - labelStart
                    if (labelLen == 0 || labelLen > 63) return null
                    if (lower[labelStart] == '-' || lower[idx - 1] == '-') return null
                    labelStart = idx + 1
                } else {
                    val c = lower[idx]
                    val valid = (c in 'a'..'z') || (c in '0'..'9') || c == '-' || c == '_'
                    if (!valid) return null
                }
                idx++
            }
            return lower
        }

        private fun looksLikeIpv4(s: String): Boolean {
            var dots = 0
            for (i in s.indices) {
                val c = s[i]
                if (c == '.') {
                    dots++
                } else if (c !in '0'..'9') {
                    return false
                }
            }
            return dots == 3
        }
    }
}

class BlocklistSnapshot(
    val userAllowlist: ReversedDomainSet,
    val userBlocklist: ReversedDomainSet,
    val bundledAllowlist: ReversedDomainSet,
    val bundledBlocklist: ReversedDomainSet,
    val loadTimeMs: Long,
    // Raw user rule sets the user tables were built from, used to skip redundant rebuilds
    val userAllowSource: Set<String> = emptySet(),
    val userBlockSource: Set<String> = emptySet()
) {
    val stats: BlocklistStats
        get() = BlocklistStats(
            bundledBlockCount = bundledBlocklist.count,
            bundledAllowCount = bundledAllowlist.count,
            userBlockCount = userBlocklist.count,
            userAllowCount = userAllowlist.count,
            estimatedMemoryBytes =
                userAllowlist.estimatedMemoryBytes +
                    userBlocklist.estimatedMemoryBytes +
                    bundledAllowlist.estimatedMemoryBytes +
                    bundledBlocklist.estimatedMemoryBytes,
            loadTimeMs = loadTimeMs
        )
}

/**
 * Manages bundled read-only blocklist/allowlist assets plus user-editable overrides.
 *
 * Precedence:
 *   1. Malformed/unsupported queries (rejected before lookup)
 *   2. User allowlist
 *   3. User blocklist
 *   4. Bundled allowlist
 *   5. Bundled blocklist
 *   6. Allow (forward upstream)
 */
class BlocklistManager {
    @Volatile
    private var snapshot: BlocklistSnapshot = BlocklistSnapshot(
        userAllowlist = ReversedDomainSet.EMPTY,
        userBlocklist = ReversedDomainSet.EMPTY,
        bundledAllowlist = ReversedDomainSet.EMPTY,
        bundledBlocklist = ReversedDomainSet.EMPTY,
        loadTimeMs = 0L
    )

    fun currentStats(): BlocklistStats = snapshot.stats

    fun loadBundled(
        hostsStream: InputStream,
        allowlistStream: InputStream?,
        userAllowlist: Collection<String> = emptyList(),
        userBlocklist: Collection<String> = emptyList()
    ): BlocklistStats {
        val startNanos = System.nanoTime()
        val bundledBlock = parseStreamToSet(hostsStream)
        val bundledAllow = if (allowlistStream != null) {
            parseStreamToSet(allowlistStream)
        } else {
            ReversedDomainSet.EMPTY
        }
        val userAllow = ReversedDomainSet.build(userAllowlist)
        val userBlock = ReversedDomainSet.build(userBlocklist)
        val elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L

        val next = BlocklistSnapshot(
            userAllowlist = userAllow,
            userBlocklist = userBlock,
            bundledAllowlist = bundledAllow,
            bundledBlocklist = bundledBlock,
            loadTimeMs = elapsedMs,
            userAllowSource = userAllowlist.toSet(),
            userBlockSource = userBlocklist.toSet()
        )
        snapshot = next
        return next.stats
    }

    fun updateUserRules(
        userAllowlist: Collection<String>,
        userBlocklist: Collection<String>
    ): BlocklistStats {
        val cur = snapshot
        val allowSet = userAllowlist.toSet()
        val blockSet = userBlocklist.toSet()
        if (allowSet == cur.userAllowSource && blockSet == cur.userBlockSource) {
            return cur.stats
        }
        val startNanos = System.nanoTime()
        val next = BlocklistSnapshot(
            userAllowlist = ReversedDomainSet.build(allowSet),
            userBlocklist = ReversedDomainSet.build(blockSet),
            bundledAllowlist = cur.bundledAllowlist,
            bundledBlocklist = cur.bundledBlocklist,
            loadTimeMs = cur.loadTimeMs + (System.nanoTime() - startNanos) / 1_000_000L,
            userAllowSource = allowSet,
            userBlockSource = blockSet
        )
        snapshot = next
        return next.stats
    }

    /**
     * Zero-allocation hot-path match using reversed-label ASCII bytes produced directly
     * by DnsPacketProcessor from the packet ByteBuffer.
     */
    fun evaluateReversed(reversedAscii: ByteArray, length: Int): MatchDecision {
        val s = snapshot
        if (s.userAllowlist.matchesReversedOrParent(reversedAscii, length)) {
            return MatchDecision.ALLOW_USER
        }
        if (s.userBlocklist.matchesReversedOrParent(reversedAscii, length)) {
            return MatchDecision.BLOCK_USER
        }
        if (s.bundledAllowlist.matchesReversedOrParent(reversedAscii, length)) {
            return MatchDecision.ALLOW_BUNDLED
        }
        if (s.bundledBlocklist.matchesReversedOrParent(reversedAscii, length)) {
            return MatchDecision.BLOCK_BUNDLED
        }
        return MatchDecision.ALLOW_DEFAULT
    }

    /**
     * Convenience cold-path/unit-test lookup accepting a normal domain String.
     */
    fun evaluateDomain(domain: String): MatchDecision {
        val normalized = ReversedDomainSet.normalizeDomain(domain) ?: return MatchDecision.ALLOW_DEFAULT
        val reversed = ReversedDomainSet.toReversedLabelBytes(normalized)
        return evaluateReversed(reversed, reversed.size)
    }

    companion object {
        fun isBlocked(decision: MatchDecision): Boolean =
            decision == MatchDecision.BLOCK_USER || decision == MatchDecision.BLOCK_BUNDLED

        fun parseStreamToSet(input: InputStream): ReversedDomainSet {
            val domains = HashSet<String>(1024)
            BufferedReader(InputStreamReader(input, StandardCharsets.UTF_8), 16 * 1024).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    parseLineInto(line, domains)
                    line = reader.readLine()
                }
            }
            return ReversedDomainSet.build(domains)
        }

        internal fun parseLineInto(rawLine: String, out: MutableSet<String>) {
            val hashIdx = rawLine.indexOf('#')
            val clean = (if (hashIdx >= 0) rawLine.substring(0, hashIdx) else rawLine).trim()
            if (clean.isEmpty()) return

            // Split on spaces/tabs without allocating regex objects
            val tokens = ArrayList<String>(4)
            var i = 0
            val len = clean.length
            while (i < len) {
                while (i < len && (clean[i] == ' ' || clean[i] == '\t')) i++
                if (i >= len) break
                val start = i
                while (i < len && clean[i] != ' ' && clean[i] != '\t') i++
                tokens.add(clean.substring(start, i))
            }
            if (tokens.isEmpty()) return

            val first = tokens[0]
            val isHostsPrefix =
                first == "0.0.0.0" ||
                    first == "127.0.0.1" ||
                    first == "::" ||
                    first == "::1" ||
                    first == "0"

            val startIndex = if (isHostsPrefix && tokens.size >= 2) 1 else 0
            for (idx in startIndex until tokens.size) {
                val normalized = ReversedDomainSet.normalizeDomain(tokens[idx])
                if (normalized != null) {
                    out.add(normalized)
                }
            }
        }
    }
}
