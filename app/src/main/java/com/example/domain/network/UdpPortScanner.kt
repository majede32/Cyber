package com.example.domain.network

import com.example.data.local.EvidenceEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.PortUnreachableException
import java.net.SocketTimeoutException
import kotlin.random.Random

/**
 * Explicit UDP classification matching real network semantics:
 * silence over UDP never proves a port is closed.
 */
enum class UdpPortState(val labelAr: String) {
    OPEN("مفتوح (استجاب)"),
    CLOSED("مغلق (ICMP)"),
    OPEN_OR_FILTERED("مفتوح أو مفلتر"),
    NO_RESPONSE("لا استجابة"),
    ERROR("خطأ")
}

data class UdpPortFinding(
    val port: Int,
    val protocolName: String,
    val state: UdpPortState,
    val responseSummary: String,
    val latencyMs: Long,
    val error: String? = null
) {
    val reachable: Boolean get() = state == UdpPortState.OPEN
}

data class UdpMultiScanResult(
    val host: String,
    val resolvedIp: String = "",
    val scannedPorts: List<Int> = emptyList(),
    val findings: List<UdpPortFinding> = emptyList(),
    val durationMs: Long = 0L,
    val error: String? = null
)

/**
 * Defensive native-Kotlin UDP multi-port health probe for authorized lab/owned targets.
 * Uses protocol-appropriate read-only RFC probes where supported (DNS/53, NTP/123, STUN/3478)
 * and distinguishes OPEN, CLOSED (PortUnreachableException), and OPEN_OR_FILTERED (timeout).
 */
object UdpPortScanner {

    val DEFAULT_UDP_PORTS: List<Int> = listOf(53, 123, 1900, 3478, 5353)
    const val MAX_UDP_PORTS = 16

    private val UDP_SERVICE_MAP = mapOf(
        53 to "DNS",
        67 to "DHCP",
        68 to "DHCP-Client",
        69 to "TFTP",
        123 to "NTP",
        137 to "NetBIOS-NS",
        161 to "SNMP",
        500 to "IKE",
        514 to "Syslog",
        1194 to "OpenVPN",
        1900 to "SSDP",
        3478 to "STUN",
        4500 to "IPsec-NAT-T",
        5353 to "mDNS",
        51820 to "WireGuard"
    )

    fun parseUdpPortList(raw: String): List<Int> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return DEFAULT_UDP_PORTS
        val ports = linkedSetOf<Int>()
        trimmed.split(',', ' ', ';').forEach { token ->
            val p = token.trim().toIntOrNull()
            if (p != null && p in 1..65535) {
                ports.add(p)
                if (ports.size >= MAX_UDP_PORTS) return ports.toList()
            }
        }
        return if (ports.isEmpty()) DEFAULT_UDP_PORTS else ports.toList()
    }

    suspend fun scan(
        rawHost: String,
        ports: List<Int> = DEFAULT_UDP_PORTS,
        timeoutMs: Int = 1800,
        maxConcurrency: Int = 4
    ): UdpMultiScanResult = withContext(Dispatchers.IO) {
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

        val boundedPorts = ports.distinct().filter { it in 1..65535 }.take(MAX_UDP_PORTS).ifEmpty { DEFAULT_UDP_PORTS }
        val isIp = Regex("""^\d+\.\d+\.\d+\.\d+$""").matches(host)
        val semaphore = Semaphore(maxConcurrency.coerceIn(1, 6))

        val findings = coroutineScope {
            boundedPorts.map { port ->
                async {
                    semaphore.withPermit {
                        when (port) {
                            53 -> probeDns(resolvedIp, host, if (isIp) "example.com" else host, timeoutMs)
                            123 -> probeNtp(resolvedIp, timeoutMs)
                            1900 -> probeSsdp(resolvedIp, timeoutMs)
                            3478 -> probeStun(resolvedIp, timeoutMs)
                            5353 -> probeMdns(resolvedIp, timeoutMs)
                            else -> probeGenericUdp(resolvedIp, port, timeoutMs)
                        }
                    }
                }
            }.awaitAll()
        }

        UdpMultiScanResult(
            host = host,
            resolvedIp = resolvedIp,
            scannedPorts = boundedPorts,
            findings = findings.sortedBy { it.port },
            durationMs = System.currentTimeMillis() - start
        )
    }

    private suspend fun probeDns(ip: String, host: String, queryDomain: String, timeoutMs: Int): UdpPortFinding {
        val probe = DnsAnalyzer.probeUdpDns53(ip, queryDomain = queryDomain, timeoutMs = timeoutMs)
        return when {
            probe.reachable -> UdpPortFinding(
                port = 53,
                protocolName = "DNS",
                state = UdpPortState.OPEN,
                responseSummary = "RCODE=${probe.rcodeLabel} (${probe.rcode}) · Answers=${probe.answerCount}${if (probe.truncated) " · TC" else ""}",
                latencyMs = probe.latencyMs
            )
            probe.error?.contains("PortUnreachable", true) == true -> UdpPortFinding(
                port = 53,
                protocolName = "DNS",
                state = UdpPortState.CLOSED,
                responseSummary = "",
                latencyMs = probe.latencyMs,
                error = "أُرجعت رسالة رفض ICMP للمنفذ UDP/53."
            )
            else -> UdpPortFinding(
                port = 53,
                protocolName = "DNS",
                state = UdpPortState.OPEN_OR_FILTERED,
                responseSummary = "",
                latencyMs = probe.latencyMs,
                error = "لا توجد استجابة على UDP/53 (متوقع إذا لم يكن $host خادم DNS)."
            )
        }
    }

    private fun probeNtp(ip: String, timeoutMs: Int): UdpPortFinding =
        executeUdpProbe(
            ip = ip,
            port = 123,
            protocolName = "NTP",
            requestBytes = buildNtpClientRequest(),
            timeoutMs = timeoutMs,
            parser = { data, len -> parseNtpResponse(data, len) }
        )

    private fun probeStun(ip: String, timeoutMs: Int): UdpPortFinding {
        val txId = ByteArray(12).also { Random.nextBytes(it) }
        return executeUdpProbe(
            ip = ip,
            port = 3478,
            protocolName = "STUN",
            requestBytes = buildStunBindingRequest(txId),
            timeoutMs = timeoutMs,
            parser = { data, len -> parseStunResponse(data, len, txId) }
        )
    }

    /** Strictly read-only SSDP M-SEARCH discovery probe (UDP/1900). */
    private fun probeSsdp(ip: String, timeoutMs: Int): UdpPortFinding =
        executeUdpProbe(
            ip = ip,
            port = 1900,
            protocolName = "SSDP",
            requestBytes = buildSsdpSearchRequest(ip),
            timeoutMs = timeoutMs,
            parser = { data, len -> parseSsdpResponse(data, len) }
        )

    /** Strictly read-only mDNS DNS-SD services PTR query (UDP/5353). */
    private fun probeMdns(ip: String, timeoutMs: Int): UdpPortFinding {
        val req = DnsAnalyzer.buildDnsQueryPacket("_services._dns-sd._udp.local", 0)
        return executeUdpProbe(
            ip = ip,
            port = 5353,
            protocolName = "mDNS",
            requestBytes = req,
            timeoutMs = timeoutMs,
            parser = { data, len ->
                DnsAnalyzer.parseDnsResponseHeader(data, len, expectedTxId = null)?.let {
                    "mDNS RCODE=${it.rcodeLabel} · Answers=${it.answerCount}"
                }
            }
        )
    }

    internal fun buildSsdpSearchRequest(host: String): ByteArray =
        ("M-SEARCH * HTTP/1.1\r\n" +
            "HOST: $host:1900\r\n" +
            "MAN: \"ssdp:discover\"\r\n" +
            "MX: 1\r\n" +
            "ST: ssdp:all\r\n\r\n").toByteArray(Charsets.US_ASCII)

    internal fun parseSsdpResponse(bytes: ByteArray, length: Int): String? {
        if (length <= 0) return null
        val text = String(bytes, 0, minOf(length, 256), Charsets.US_ASCII)
        if (!text.startsWith("HTTP/1.1 200", ignoreCase = true) && !text.contains("ST:", ignoreCase = true)) {
            return null
        }
        val serverLine = text.lineSequence().firstOrNull { it.startsWith("SERVER:", ignoreCase = true) }?.trim()
        return serverLine?.take(80) ?: "SSDP Discovery Response"
    }

    /** Safe minimal probe for custom UDP ports: connects socket to capture ICMP PortUnreachable. */
    private fun probeGenericUdp(ip: String, port: Int, timeoutMs: Int): UdpPortFinding {
        val protocol = UDP_SERVICE_MAP[port] ?: "UDP/$port"
        val t0 = System.currentTimeMillis()
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.connect(InetSocketAddress(InetAddress.getByName(ip), port))
                val empty = ByteArray(0)
                socket.send(DatagramPacket(empty, empty.size))
                val buf = ByteArray(128)
                val resp = DatagramPacket(buf, buf.size)
                socket.receive(resp)
                val latency = System.currentTimeMillis() - t0
                UdpPortFinding(port, protocol, UdpPortState.OPEN, "استجابة UDP (${resp.length} bytes)", latency)
            }
        } catch (_: PortUnreachableException) {
            UdpPortFinding(port, protocol, UdpPortState.CLOSED, "", System.currentTimeMillis() - t0, "المنفذ مغلق (ICMP Port Unreachable).")
        } catch (_: SocketTimeoutException) {
            UdpPortFinding(port, protocol, UdpPortState.OPEN_OR_FILTERED, "", System.currentTimeMillis() - t0, "انتهت المهلة دون رد (لا يُثبت الإغلاق).")
        } catch (e: Exception) {
            UdpPortFinding(port, protocol, UdpPortState.ERROR, "", System.currentTimeMillis() - t0, "خطأ أثناء الاستعلام (${e.javaClass.simpleName}).")
        }
    }

    private fun executeUdpProbe(
        ip: String,
        port: Int,
        protocolName: String,
        requestBytes: ByteArray,
        timeoutMs: Int,
        parser: (ByteArray, Int) -> String?
    ): UdpPortFinding {
        val t0 = System.currentTimeMillis()
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.connect(InetSocketAddress(InetAddress.getByName(ip), port))
                socket.send(DatagramPacket(requestBytes, requestBytes.size))
                val buf = ByteArray(256)
                val resp = DatagramPacket(buf, buf.size)
                socket.receive(resp)
                val latency = System.currentTimeMillis() - t0
                val summary = parser(resp.data, resp.length)
                if (summary != null) {
                    UdpPortFinding(port, protocolName, UdpPortState.OPEN, summary, latency)
                } else {
                    UdpPortFinding(port, protocolName, UdpPortState.OPEN_OR_FILTERED, "", latency, "استجابة UDP/$port غير مطابقة للصيغة القياسية.")
                }
            }
        } catch (_: PortUnreachableException) {
            UdpPortFinding(port, protocolName, UdpPortState.CLOSED, "", System.currentTimeMillis() - t0, "المنفذ مغلق (ICMP Port Unreachable).")
        } catch (_: SocketTimeoutException) {
            UdpPortFinding(port, protocolName, UdpPortState.OPEN_OR_FILTERED, "", System.currentTimeMillis() - t0, "مفتوح أو مفلتر (انتهت المهلة دون استجابة).")
        } catch (e: Exception) {
            UdpPortFinding(port, protocolName, UdpPortState.ERROR, "", System.currentTimeMillis() - t0, "خطأ أثناء الاستعلام (${e.javaClass.simpleName}).")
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
        out[0] = 0x00; out[1] = 0x01
        out[2] = 0x00; out[3] = 0x00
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
        return result.findings.filter { it.state == UdpPortState.OPEN }.map { pf ->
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
