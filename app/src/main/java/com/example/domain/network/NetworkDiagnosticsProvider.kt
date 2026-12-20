package com.example.domain.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

data class NetworkSnapshot(
    val isConnected: Boolean = false,
    val transportLabel: String = "غير متصل",
    val isValidated: Boolean = false,
    val isMetered: Boolean = false,
    val isVpnActive: Boolean = false,
    val interfaceName: String = "غير متاح",
    val localIpv4: List<String> = emptyList(),
    val localIpv6: List<String> = emptyList(),
    val dnsServers: List<String> = emptyList(),
    val domains: String = "",
    val downstreamKbps: Int = 0,
    val upstreamKbps: Int = 0,
    val mtu: Int = 0,
    val checkedAt: Long = System.currentTimeMillis()
)

data class DnsLookupResult(
    val host: String,
    val addresses: List<String>,
    val latencyMs: Long,
    val error: String? = null
)

/**
 * Strictly defensive, read-only Android network diagnostics using ConnectivityManager and standard DNS resolution.
 * Performs NO port scanning, NO brute-forcing, and NO active probing.
 */
class NetworkDiagnosticsProvider(private val context: Context) {

    fun captureSnapshot(): NetworkSnapshot {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return NetworkSnapshot()

        val activeNetwork = cm.activeNetwork ?: return NetworkSnapshot()
        val caps = cm.getNetworkCapabilities(activeNetwork)
        val linkProps = cm.getLinkProperties(activeNetwork)

        val transport = when {
            caps == null -> "غير معروف"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "بيانات الجوال"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
            else -> "شبكة أخرى"
        }

        val ipv4 = mutableListOf<String>()
        val ipv6 = mutableListOf<String>()
        linkProps?.linkAddresses?.forEach { la ->
            when (val addr = la.address) {
                is Inet4Address -> ipv4.add("${addr.hostAddress}/${la.prefixLength}")
                is Inet6Address -> {
                    val clean = addr.hostAddress?.substringBefore('%').orEmpty()
                    if (clean.isNotEmpty()) ipv6.add("$clean/${la.prefixLength}")
                }
            }
        }

        val dns = linkProps?.dnsServers?.mapNotNull { it.hostAddress }.orEmpty()
        val mtu = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            linkProps?.mtu ?: 0
        } else {
            0
        }

        return NetworkSnapshot(
            isConnected = true,
            transportLabel = transport,
            isValidated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true,
            isMetered = cm.isActiveNetworkMetered,
            isVpnActive = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true,
            interfaceName = linkProps?.interfaceName ?: "غير متاح",
            localIpv4 = ipv4,
            localIpv6 = ipv6,
            dnsServers = dns,
            domains = linkProps?.domains.orEmpty(),
            downstreamKbps = caps?.linkDownstreamBandwidthKbps ?: 0,
            upstreamKbps = caps?.linkUpstreamBandwidthKbps ?: 0,
            mtu = mtu,
            checkedAt = System.currentTimeMillis()
        )
    }

    suspend fun lookupDns(rawHost: String): DnsLookupResult = withContext(Dispatchers.IO) {
        val cleaned = rawHost.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore(':')
            .trim()

        if (cleaned.isEmpty() || !Regex("""^[a-zA-Z0-9.\-]+$""").matches(cleaned)) {
            return@withContext DnsLookupResult(
                host = rawHost.trim(),
                addresses = emptyList(),
                latencyMs = 0L,
                error = "أدخل اسم نطاق أو عنوان IP صالحاً."
            )
        }

        val start = System.currentTimeMillis()
        try {
            val resolved = InetAddress.getAllByName(cleaned)
                .mapNotNull { it.hostAddress }
                .distinct()
            val elapsed = System.currentTimeMillis() - start
            DnsLookupResult(
                host = cleaned,
                addresses = resolved,
                latencyMs = elapsed
            )
        } catch (e: Exception) {
            DnsLookupResult(
                host = cleaned,
                addresses = emptyList(),
                latencyMs = System.currentTimeMillis() - start,
                error = "تعذر تحليل النطاق: ${e.message ?: e.javaClass.simpleName}"
            )
        }
    }
}
