package com.example.domain.network

import com.example.data.local.EvidenceEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import kotlin.random.Random

data class UdpPortFinding(
    val port: Int,
    val protocolName: String,
    val reachable: Boolean,
    val responseSummary: String,
    val latencyMs: Long,
    val error: String? = null
)

data class UdpMultiScanResult(
    val host: String,
    val resolvedIp: String = "",
    val findings: List<UdpPortFinding> = emptyList(),
    val durationMs: Long = 0L,
    val error: String? = null
)

/**
 * Defensive native-Kotlin UDP multi-protocol health probe for authorized lab/owned targets.
 * Uses strictly standard RFC read-only protocol requests:
 * - UDP/53 (DNS standard A query via DnsAnalyzer)
 * - UDP/123 (NTP client mode-3 request, parses version & stratum)
 * - UDP/3478 (STUN RFC 5389 Binding Request, checks Magic Cookie response)
 */
object UdpPortScanner {

    val SUPPORTED_UDP_PORTS: List<Int> = listOf(53, 123, 3478)

    suspend fun scan(rawHost: String, timeoutMs: Int = 2000): UdpMultiScanResult =
        withContext(Dispatchers.IO) {
            val start = System.currentTimeMillis()
            val host = AuthorizedSecurityScanner.sanitizeHost(rawHost)
            if (host.isEmpty() || !Regex("""^[a-zA-Z0-9.\-]+$""").matches(host)) {
                return@withContext UdpMultiScanResult(
                    host = rawHost.trim(),
                    error = "أدخل اسم مضيف أو عنوان IP صالحاً لفحص UDP."
                )
            }

            val resolvedIp = try {
                InetAddress.getByName(host).hostAddress.orEmpty()
            } catch (e: Exception) {
                return@withContext UdpMultiScanResult(
                    host = host,
                    durationMs = System.currentTimeMillis() - start,
                    error = "تعذر تحليل المضيف: ${e.message ?: e.javaClass.simpleName}"
                )
            }

            val isIp = Regex("""^\d+\.\d+\.\d+\.\d+$""").matches(host)
            val findings = coroutineScope {
                listOf(
                    async { probeDns(resolvedIp, host, if (isIp) "example.com" else host, timeoutMs) },
                    async { probeNtp(resolvedIp, timeoutMs) },
                    async { probeStun(resolvedIp, timeoutMs) }
                ).awaitAll()
            }

            UdpMultiScanResult(
                host = host,
                resolvedIp = resolvedIp,
                findings = findings.sortedBy { it.port },
                durationMs = System.currentTimeMillis() - start
            )
        }

    private suspend fun probeDns(ip: String, host: String, queryDomain: String, timeoutMs: Int): UdpPortFinding {
        val probe = DnsAnalyzer.probeUdpDns53(ip, queryDomain = queryDomain, timeoutMs = timeoutMs)
        return if (probe.reachable) {
            UdpPortFinding(
                port = 53,
                protocolName = "DNS",
                reachable = true,
                responseSummary = "RCODE=${probe.rcodeLabel} (${probe.rcode}) · Answers=${probe.answerCount}${if (probe.truncated) " · TC" else ""}",
                latencyMs = probe.latencyMs
            )
        } else {
            UdpPortFinding(
                port = 53,
                protocolName = "DNS",
                reachable = false,
                responseSummary = "",
                latencyMs = probe.latencyMs,
                error = probe.error ?: "لا توجد استجابة UDP/53 على $host"
            )
        }
    }

    private fun probeNtp(ip: String, timeoutMs: Int): UdpPortFinding {
        val t0 = System.currentTimeMillis()
        val reqBytes = buildNtpClientRequest()
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                val pkt = DatagramPacket(reqBytes, reqBytes.size, InetSocketAddress(InetAddress.getByName(ip), 123))
                socket.send(pkt)
                val buf = ByteArray(128)
                val resp = DatagramPacket(buf, buf.size)
                socket.receive(resp)
                val latency = System.currentTimeMillis() - t0
                val summary = parseNtpResponse(resp.data, resp.length)
                if (summary != null) {
                    UdpPortFinding(123, "NTP", true, summary, latency)
                } else {
                    UdpPortFinding(123, "NTP", false, "", latency, "استجابة UDP/123 غير قياسية.")
                }
            }
        } catch (e: Exception) {
            UdpPortFinding(123, "NTP", false, "", System.currentTimeMillis() - t0, "لا توجد استجابة (${e.javaClass.simpleName})")
        }
    }

    private fun probeStun(ip: String, timeoutMs: Int): UdpPortFinding {
        val t0 = System.currentTimeMillis()
        val txId = ByteArray(12).also { Random.nextBytes(it) }
        val reqBytes = buildStunBindingRequest(txId)
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                val pkt = DatagramPacket(reqBytes, reqBytes.size, InetSocketAddress(InetAddress.getByName(ip), 3478))
                socket.send(pkt)
                val buf = ByteArray(256)
                val resp = DatagramPacket(buf, buf.size)
                socket.receive(resp)
                val latency = System.currentTimeMillis() - t0
                val summary = parseStunResponse(resp.data, resp.length, txId)
                if (summary != null) {
                    UdpPortFinding(3478, "STUN", true, summary, latency)
                } else {
                    UdpPortFinding(3478, "STUN", false, "", latency, "استجابة UDP/3478 غير قياسية.")
                }
            }
        } catch (e: Exception) {
            UdpPortFinding(3478, "STUN", false, "", System.currentTimeMillis() - t0, "لا توجد استجابة (${e.javaClass.simpleName})")
        }
    }

    /** RFC 5905 NTPv4 Client Mode (LI=0, VN=4, Mode=3 -> 0x23). */
    internal fun buildNtpClientRequest(): ByteArray = ByteArray(48).also { it[0] = 0x23 }

    internal fun parseNtpResponse(bytes: ByteArray, length: Int): String? {
        if (length < 48 || bytes.size < 48) return null
        val first = bytes[0].toInt() and 0xFF
        val mode = first and 0x07
        val version = (first ushr 3) and 0x07
        val stratum = bytes[1].toInt() and 0xFF
        if (mode != 4 && mode != 5) return null
        return "NTPv$version · Stratum=$stratum · Mode=$mode"
    }

    /** RFC 5389 STUN Binding Request (type 0x0001, length 0x0000, Magic Cookie 0x2112A442, 12-byte TxID). */
    internal fun buildStunBindingRequest(txId12: ByteArray): ByteArray {
        val out = ByteArray(20)
        out[0] = 0x00; out[1] = 0x01 // Binding Request
        out[2] = 0x00; out[3] = 0x00 // Message Length = 0
        out[4] = 0x21; out[5] = 0x12; out[6] = 0xA4.toByte(); out[7] = 0x42
        val copyLen = minOf(12, txId12.size)
        System.arraycopy(txId12, 0, out, 8, copyLen)
        return out
    }

    internal fun parseStunResponse(bytes: ByteArray, length: Int, expectedTxId: ByteArray): String? {
        if (length < 20 || bytes.size < 20) return null
        val msgType = ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF)
        val hasMagic = bytes[4] == 0x21.toByte() &&
            bytes[5] == 0x12.toByte() &&
            bytes[6] == 0xA4.toByte() &&
            bytes[7] == 0x42.toByte()
        if (!hasMagic) return null
        for (i in 0 until minOf(12, expectedTxId.size)) {
            if (bytes[8 + i] != expectedTxId[i]) return null
        }
        return when (msgType) {
            0x0101 -> "STUN Binding Success (RFC 5389)"
            0x0111 -> "STUN Binding Error Response"
            else -> "STUN Response (0x${msgType.toString(16)})"
        }
    }

    fun udpResultToEvidence(host: String, result: UdpMultiScanResult): List<EvidenceEntity> {
        return result.findings.filter { it.reachable }.map { pf ->
            EvidenceEntity(
                assetId = null,
                assetLabel = host,
                category = "BANNER",
                sourceEngine = "NATIVE_UDP_PROBE",
                indicatorKey = "UDP/${pf.port} (${pf.protocolName})",
                observedValue = "${pf.responseSummary} | ${pf.latencyMs}ms",
                extractedVendor = "",
                extractedProduct = pf.protocolName.lowercase(),
                extractedVersion = "",
                confidence = 90,
                notes = "فحص استجابة UDP القياسي المصرّح به (Kotlin DatagramSocket)"
            )
        }
    }
}
