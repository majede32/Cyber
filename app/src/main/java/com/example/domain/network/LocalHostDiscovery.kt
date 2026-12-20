package com.example.domain.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger

data class DiscoveredHost(
    val ip: String,
    val hostname: String = "",
    val openPorts: List<Int> = emptyList(),
    val latencyMs: Long = 0L,
    val deviceHint: String = ""
)

data class LanDiscoveryResult(
    val subnetPrefix: String = "",
    val scannedCount: Int = 0,
    val hosts: List<DiscoveredHost> = emptyList(),
    val durationMs: Long = 0L,
    val error: String? = null
)

/**
 * Defensive, strictly RFC1918-scoped local subnet discovery engine (max /24 = 254 hosts).
 * Uses standard Java InetAddress reachability + bounded TCP connect checks on 5 common
 * service ports (22, 80, 443, 8080, 8443). Zero raw sockets, zero SYN floods, zero ARP spoofing.
 * Refuses public internet ranges to keep discovery scoped to owned local networks.
 */
object LocalHostDiscovery {

    private val DISCOVERY_PORTS = listOf(22, 80, 443, 8080, 8443)

    /** Extracts a /24 prefix (e.g. "192.168.1") from an IP or CIDR only if it is RFC1918 private. */
    fun extractPrivatePrefix(rawIpOrPrefix: String): String? {
        val cleaned = rawIpOrPrefix.trim().substringBefore('/').trim()
        val parts = cleaned.split('.')
        val prefixParts = when (parts.size) {
            3 -> parts
            4 -> parts.take(3)
            else -> return null
        }
        val nums = prefixParts.map { it.toIntOrNull() ?: return null }
        if (nums.any { it !in 0..255 }) return null
        val sampleIp = "${nums[0]}.${nums[1]}.${nums[2]}.1"
        return if (isPrivateIpv4(sampleIp)) "${nums[0]}.${nums[1]}.${nums[2]}" else null
    }

    /** Returns true only for RFC1918 private IPv4 ranges (10.x, 172.16-31.x, 192.168.x). */
    fun isPrivateIpv4(ip: String): Boolean {
        val parts = ip.trim().substringBefore('/').split('.')
        if (parts.size != 4) return false
        val nums = parts.map { it.toIntOrNull() ?: return false }
        if (nums.any { it !in 0..255 }) return false
        val (a, b) = nums[0] to nums[1]
        return a == 10 ||
            (a == 172 && b in 16..31) ||
            (a == 192 && b == 168)
    }

    fun inferDeviceHint(ip: String, openPorts: List<Int>, hostname: String): String {
        val lastOctet = ip.substringAfterLast('.').toIntOrNull()
        val hLow = hostname.lowercase()
        return when {
            lastOctet == 1 && (80 in openPorts || 443 in openPorts) -> "بوابة / راوتر محلي محتمل"
            22 in openPorts && (80 in openPorts || 443 in openPorts) -> "خادم ويب / Linux Host"
            22 in openPorts -> "جهاز SSH / Linux محتمل"
            443 in openPorts || 80 in openPorts || 8080 in openPorts || 8443 in openPorts -> "واجهة ويب محلية"
            "router" in hLow || "gateway" in hLow -> "راوتر / بوابة"
            "printer" in hLow || "hp" in hLow || "epson" in hLow -> "طابعة شبكة محتملة"
            else -> "جهاز متصل بالشبكة المحلية"
        }
    }

    suspend fun discover(
        rawPrefixOrIp: String,
        timeoutMs: Int = 300,
        maxConcurrency: Int = 16,
        onProgress: (scanned: Int, total: Int) -> Unit = { _, _ -> }
    ): LanDiscoveryResult = withContext(Dispatchers.IO) {
        val start = System.currentTimeMillis()
        val prefix = extractPrivatePrefix(rawPrefixOrIp)
            ?: return@withContext LanDiscoveryResult(
                error = "اكتشاف الشبكة مقيّد بنطاقات الشبكة المحلية الخاصة فقط (RFC1918: 192.168.x أو 10.x أو 172.16-31.x)."
            )

        val boundedTimeout = timeoutMs.coerceIn(180, 1000)
        val semaphore = Semaphore(maxConcurrency.coerceIn(2, 24))
        val targets = (1..254).map { "$prefix.$it" }
        val completed = AtomicInteger(0)
        onProgress(0, targets.size)

        val discovered = coroutineScope {
            targets.map { ip ->
                async {
                    semaphore.withPermit {
                        ensureActive()
                        val res = probeSingleHost(ip, boundedTimeout)
                        val done = completed.incrementAndGet()
                        if (done % 10 == 0 || done == targets.size) {
                            onProgress(done, targets.size)
                        }
                        res
                    }
                }
            }.awaitAll().filterNotNull()
        }

        LanDiscoveryResult(
            subnetPrefix = "$prefix.0/24",
            scannedCount = targets.size,
            hosts = discovered.sortedBy { it.ip.substringAfterLast('.').toIntOrNull() ?: 999 },
            durationMs = System.currentTimeMillis() - start
        )
    }

    private fun probeSingleHost(ip: String, timeoutMs: Int): DiscoveredHost? {
        val t0 = System.currentTimeMillis()
        val reachableByPing = runCatching {
            InetAddress.getByName(ip).isReachable(timeoutMs)
        }.getOrDefault(false)

        val openPorts = mutableListOf<Int>()
        for (port in DISCOVERY_PORTS) {
            val isOpen = runCatching {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(ip, port), timeoutMs)
                    true
                }
            }.getOrDefault(false)
            if (isOpen) openPorts.add(port)
        }

        if (!reachableByPing && openPorts.isEmpty()) return null

        val latency = System.currentTimeMillis() - t0
        val hostname = runCatching {
            val resolved = InetAddress.getByName(ip).canonicalHostName
            if (resolved == ip) "" else resolved.take(64)
        }.getOrDefault("")

        return DiscoveredHost(
            ip = ip,
            hostname = hostname,
            openPorts = openPorts,
            latencyMs = latency,
            deviceHint = inferDeviceHint(ip, openPorts, hostname)
        )
    }
}
