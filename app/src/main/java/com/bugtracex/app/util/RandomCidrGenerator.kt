package com.bugtracex.app.util

import java.security.SecureRandom

object RandomCidrGenerator {

    private val secureRandom = SecureRandom()

    /**
     * Check if an IP is private/reserved (skip these)
     */
    private fun isPrivateOrReserved(ipInt: Int): Boolean {
        val a = (ipInt shr 24) and 0xFF
        val b = (ipInt shr 16) and 0xFF
        return when {
            a == 10 -> true  // 10.0.0.0/8
            a == 127 -> true // Loopback
            a == 0 -> true   // 0.0.0.0/8
            a == 169 && b == 254 -> true // Link-local
            a == 172 && b in 16..31 -> true // 172.16.0.0/12
            a == 192 && b == 168 -> true // 192.168.0.0/16
            a == 192 && b == 0 && ((ipInt shr 8) and 0xFF) == 0 -> true // 192.0.0.0/24
            a == 192 && b == 88 && ((ipInt shr 8) and 0xFF) == 99 -> true // 192.88.99.0/24
            a == 198 && b in 18..19 -> true // 198.18.0.0/15
            a == 224 -> true // Multicast
            a >= 240 -> true // Reserved
            else -> false
        }
    }

    private fun intToIp(ip: Int): String {
        return "${(ip shr 24) and 0xFF}.${(ip shr 16) and 0xFF}.${(ip shr 8) and 0xFF}.${ip and 0xFF}"
    }

    /**
     * Parse CIDR into startIP (Long) and total usable hosts (Long)
     */
    private fun parseCidr(cidr: String): Pair<Long, Long>? {
        val parts = cidr.trim().split('/')
        if (parts.size != 2) return null
        val ip = parts[0].trim()
        val prefixLen = parts[1].trim().toIntOrNull() ?: return null
        if (prefixLen !in 0..32) return null

        val ipParts = ip.split('.').mapNotNull { it.trim().toIntOrNull() }
        if (ipParts.size != 4 || ipParts.any { it !in 0..255 }) return null

        val ipInt = (ipParts[0] shl 24) or (ipParts[1] shl 16) or (ipParts[2] shl 8) or ipParts[3]
        val mask = if (prefixLen == 0) 0L else (-1L shl (32 - prefixLen))
        val network = (ipInt.toLong() and mask) and 0xFFFFFFFFL
        val totalHosts = (1L shl (32 - prefixLen)) - 2  // Exclude network + broadcast
        if (totalHosts <= 0) return null

        return Pair(network, totalHosts)
    }

    /**
     * Generate fully random, unique public IPs within a CIDR range.
     * Uses SecureRandom across the full host range (no pattern, no sequential).
     * Skips private/reserved IP ranges.
     */
    fun generateRandomIPs(cidr: String, maxCount: Int = 10000): List<String> {
        val parsed = parseCidr(cidr) ?: return emptyList()
        val (network, totalHosts) = parsed

        val hostsToGenerate = kotlin.math.min(maxCount.toLong(), totalHosts).toInt()
        if (hostsToGenerate <= 0) return emptyList()

        val uniqueIPs = LinkedHashSet<String>(hostsToGenerate)
        val maxAttempts = hostsToGenerate * 20  // Safety limit for sparse public ranges

        var attempts = 0
        while (uniqueIPs.size < hostsToGenerate && attempts < maxAttempts) {
            attempts++

            // True random across full host range
            val randomOffset = if (totalHosts <= 0) 0L
            else (secureRandom.nextLong().and(Long.MAX_VALUE) % totalHosts) + 1L  // 1 to totalHosts inclusive

            val fullIp = (network or randomOffset).toInt()
            if (!isPrivateOrReserved(fullIp)) {
                uniqueIPs.add(intToIp(fullIp))
            }
        }

        return uniqueIPs.toList()
    }
}


