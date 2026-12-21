package com.example.domain.network

import com.example.data.local.EvidenceEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URL
import java.net.URLEncoder
import kotlin.random.Random

data class UdpDnsProbeResult(
    val serverHost: String,
    val queryDomain: String,
    val port: Int = 53,
    val reachable: Boolean = false,
    val rcode: Int = -1,
    val rcodeLabel: String = "",
    val answerCount: Int = 0,
    val truncated: Boolean = false,
    val latencyMs: Long = 0L,
    val error: String? = null
)

data class DnsAnalysisResult(
    val host: String,
    val aRecords: List<String> = emptyList(),
    val aaaaRecords: List<String> = emptyList(),
    val cnameRecords: List<String> = emptyList(),
    val mxRecords: List<String> = emptyList(),
    val nsRecords: List<String> = emptyList(),
    val txtRecords: List<String> = emptyList(),
    val caaRecords: List<String> = emptyList(),
    val spfRecord: String = "",
    val dmarcRecord: String = "",
    val dkimSelectorsFound: List<String> = emptyList(),
    val emailPostureSummary: String = "",
    val spfPolicyWarning: String = "",
    val dmarcPolicyWarning: String = "",
    val dnssecValidated: Boolean? = null,
    val dnskeyCount: Int = 0,
    val dsCount: Int = 0,
    val dnssecNote: String = "",
    val warnings: List<String> = emptyList(),
    val latencyMs: Long = 0L,
    val dohAvailable: Boolean = false,
    val udpProbe: UdpDnsProbeResult? = null,
    val error: String? = null
)

/**
 * Defensive DNS analyzer:
 * - Resolves local A/AAAA records via InetAddress.
 * - Queries MX, NS, TXT (SPF/DMARC), CAA, and DNSSEC (AD flag) using standard read-only DNS-over-HTTPS JSON API.
 * - Evaluates SPF/DMARC policy strictness and produces structured Unified Evidence records.
 */
object DnsAnalyzer {

    suspend fun analyze(
        rawHost: String,
        timeoutMs: Int = 4500,
        useExternalDoh: Boolean = false
    ): DnsAnalysisResult =
        withContext(Dispatchers.IO) {
            val host = AuthorizedSecurityScanner.sanitizeHost(rawHost)
            if (host.isEmpty() || !Regex("""^[a-zA-Z0-9.\-]+$""").matches(host)) {
                return@withContext DnsAnalysisResult(
                    host = rawHost.trim(),
                    error = "أدخل اسم نطاق صالحاً لتحليل DNS."
                )
            }

            val start = System.currentTimeMillis()
            val localInet = runCatching {
                InetAddress.getAllByName(host).toList()
            }.getOrDefault(emptyList())
            val localIpv4 = localInet.filterIsInstance<Inet4Address>()
                .mapNotNull { it.hostAddress }
                .distinct()
            val localIpv6 = localInet.filterIsInstance<Inet6Address>()
                .mapNotNull { it.hostAddress?.substringBefore('%') }
                .distinct()

            var dohOk = false
            var dnssecAd: Boolean? = null
            var cname = emptyList<String>()
            var mx = emptyList<String>()
            var ns = emptyList<String>()
            var txt = emptyList<String>()
            var caa = emptyList<String>()
            var dnskeyCount = 0
            var dsCount = 0
            var dmarc = ""
            val dkimFound = mutableListOf<String>()

            if (useExternalDoh) {
                val aQuery = queryDoh(host, "A", timeoutMs)
                if (aQuery != null) {
                    dohOk = true
                    dnssecAd = aQuery.adFlag
                    cname = queryDoh(host, "CNAME", timeoutMs)?.answers.orEmpty()
                    mx = queryDoh(host, "MX", timeoutMs)?.answers.orEmpty()
                    ns = queryDoh(host, "NS", timeoutMs)?.answers.orEmpty()
                    txt = queryDoh(host, "TXT", timeoutMs)?.answers.orEmpty()
                    caa = queryDoh(host, "CAA", timeoutMs)?.answers.orEmpty()
                    dnskeyCount = queryDoh(host, "DNSKEY", timeoutMs)?.answers?.size ?: 0
                    dsCount = queryDoh(host, "DS", timeoutMs)?.answers?.size ?: 0
                    dmarc = queryDoh("_dmarc.$host", "TXT", timeoutMs)
                        ?.answers
                        ?.firstOrNull { it.contains("v=DMARC1", ignoreCase = true) }
                        .orEmpty()
                    STANDARD_DKIM_SELECTORS.forEach { selector ->
                        val ans = queryDoh("$selector._domainkey.$host", "TXT", timeoutMs)?.answers.orEmpty()
                        if (ans.any { it.contains("v=DKIM1", ignoreCase = true) || it.contains("p=", ignoreCase = true) }) {
                            dkimFound.add(selector)
                        }
                    }
                }
            }

            val spf = txt.firstOrNull { it.contains("v=spf1", ignoreCase = true) }.orEmpty()
            val spfWarn = evaluateSpfPolicy(spf)
            val dmarcWarn = evaluateDmarcPolicy(dmarc)
            val emailSummary = if (!Regex("""^\d+\.\d+\.\d+\.\d+$""").matches(host) && dohOk) {
                evaluateEmailPosture(spf, dkimFound, dmarc)
            } else ""
            val isIp = Regex("""^\d+\.\d+\.\d+\.\d+$""").matches(host)
            val warnings = mutableListOf<String>()

            if (!isIp && !useExternalDoh) {
                warnings.add("الوضع المحلي مُفعّل: لم تُستعلم سجلات SPF/DKIM/DMARC/CAA/DNSSEC خارجياً. فعّل خيار DoH عند الحاجة.")
            } else if (!isIp && dohOk) {
                if (spf.isBlank()) warnings.add("سجل SPF مفقود (قد يسمح بانتحال البريد من النطاق).")
                else if (spfWarn.isNotBlank()) warnings.add(spfWarn)
                if (dmarc.isBlank()) warnings.add("سجل DMARC مفقود (_dmarc.$host).")
                else if (dmarcWarn.isNotBlank()) warnings.add(dmarcWarn)
                if (dkimFound.isEmpty()) warnings.add("لم يُعثر على مفتاح DKIM ضمن المحدّدات القياسية الشائعة.")
                if (caa.isEmpty()) warnings.add("سجل CAA غير مضبوط لتقييد جهات إصدار الشهادات.")
                if (dnssecAd == false) warnings.add("توقيع DNSSEC غير مُفعّل أو غير مُتحقق منه.")
            }

            val dnssecNote = if (!isIp && dohOk) {
                evaluateDnssecPosture(dnssecAd, dnskeyCount, dsCount)
            } else if (!isIp && !useExternalDoh) {
                "يتطلب فحص DNSSEC/DKIM تفعيل DoH؛ التحقق هنا يعتمد على راية المحلّل (AD) وليس تحققاً تشفيرياً محلياً كاملاً."
            } else ""

            val udpProbe = probeUdpDns53Internal(host, queryDomain = if (isIp) "example.com" else host, timeoutMs = 2000)

            DnsAnalysisResult(
                host = host,
                aRecords = localIpv4,
                aaaaRecords = localIpv6,
                cnameRecords = cname,
                mxRecords = mx,
                nsRecords = ns,
                txtRecords = txt.take(10),
                caaRecords = caa,
                spfRecord = spf,
                dmarcRecord = dmarc,
                dkimSelectorsFound = dkimFound,
                emailPostureSummary = emailSummary,
                spfPolicyWarning = spfWarn,
                dmarcPolicyWarning = dmarcWarn,
                dnssecValidated = dnssecAd,
                dnskeyCount = dnskeyCount,
                dsCount = dsCount,
                dnssecNote = dnssecNote,
                warnings = warnings,
                latencyMs = System.currentTimeMillis() - start,
                dohAvailable = dohOk,
                udpProbe = udpProbe,
                error = if (localIpv4.isEmpty() && localIpv6.isEmpty() && !dohOk && !udpProbe.reachable) "تعذر تحليل النطاق محلياً." else null
            )
        }

    suspend fun probeUdpDns53(rawServer: String, queryDomain: String = "example.com", timeoutMs: Int = 2500): UdpDnsProbeResult =
        withContext(Dispatchers.IO) {
            val host = AuthorizedSecurityScanner.sanitizeHost(rawServer)
            if (host.isEmpty() || !Regex("""^[a-zA-Z0-9.\-]+$""").matches(host)) {
                return@withContext UdpDnsProbeResult(
                    serverHost = rawServer.trim(),
                    queryDomain = queryDomain,
                    error = "أدخل عنوان خادم أو نطاقاً صالحاً."
                )
            }
            probeUdpDns53Internal(host, queryDomain, timeoutMs)
        }

    private fun probeUdpDns53Internal(serverHost: String, queryDomain: String, timeoutMs: Int): UdpDnsProbeResult {
        val t0 = System.currentTimeMillis()
        val txId = Random.nextInt(1, 65535)
        val packetBytes = buildDnsQueryPacket(queryDomain, txId)
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                val addr = InetAddress.getByName(serverHost)
                val req = DatagramPacket(packetBytes, packetBytes.size, InetSocketAddress(addr, 53))
                socket.send(req)
                val buf = ByteArray(512)
                val resp = DatagramPacket(buf, buf.size)
                socket.receive(resp)
                val latency = System.currentTimeMillis() - t0
                val parsed = parseDnsResponseHeader(resp.data, resp.length, expectedTxId = txId)
                parsed?.copy(
                    serverHost = serverHost,
                    queryDomain = queryDomain,
                    latencyMs = latency
                ) ?: UdpDnsProbeResult(
                    serverHost = serverHost,
                    queryDomain = queryDomain,
                    reachable = false,
                    latencyMs = latency,
                    error = "استجابة UDP/53 غير مطابقة لصيغة DNS القياسية."
                )
            }
        } catch (e: Exception) {
            UdpDnsProbeResult(
                serverHost = serverHost,
                queryDomain = queryDomain,
                reachable = false,
                latencyMs = System.currentTimeMillis() - t0,
                error = "لا توجد استجابة DNS عبر UDP/53 (${e.javaClass.simpleName})."
            )
        }
    }

    /** Builds a minimal RFC 1035 standard recursive A-record query packet (pure Kotlin, unit-testable). */
    internal fun buildDnsQueryPacket(domain: String, transactionId: Int): ByteArray {
        val labels = domain.trim().trim('.').lowercase().split('.').filter { it.isNotEmpty() }
        val out = mutableListOf<Byte>()
        // Header (12 bytes)
        out.add(((transactionId ushr 8) and 0xFF).toByte())
        out.add((transactionId and 0xFF).toByte())
        out.add(0x01); out.add(0x00) // Flags: RD = 1 (standard query)
        out.add(0x00); out.add(0x01) // QDCOUNT = 1
        out.add(0x00); out.add(0x00) // ANCOUNT = 0
        out.add(0x00); out.add(0x00) // NSCOUNT = 0
        out.add(0x00); out.add(0x00) // ARCOUNT = 0
        // Question QNAME
        labels.forEach { label ->
            val bytes = label.toByteArray(Charsets.US_ASCII).take(63)
            out.add(bytes.size.toByte())
            bytes.forEach { out.add(it) }
        }
        out.add(0x00) // terminator
        out.add(0x00); out.add(0x01) // QTYPE = A
        out.add(0x00); out.add(0x01) // QCLASS = IN
        return out.toByteArray()
    }

    /** Parses RFC 1035 DNS response header (RCODE, ANCOUNT, TC) safely (pure Kotlin, unit-testable). */
    internal fun parseDnsResponseHeader(bytes: ByteArray, length: Int, expectedTxId: Int? = null): UdpDnsProbeResult? {
        if (length < 12 || bytes.size < 12) return null
        val txId = ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF)
        if (expectedTxId != null && txId != (expectedTxId and 0xFFFF)) return null
        val flags = ((bytes[2].toInt() and 0xFF) shl 8) or (bytes[3].toInt() and 0xFF)
        val isResponse = (flags and 0x8000) != 0
        if (!isResponse) return null
        val truncated = (flags and 0x0200) != 0
        val rcode = flags and 0x000F
        val answerCount = ((bytes[6].toInt() and 0xFF) shl 8) or (bytes[7].toInt() and 0xFF)
        val rcodeLabel = when (rcode) {
            0 -> "NOERROR"
            1 -> "FORMERR"
            2 -> "SERVFAIL"
            3 -> "NXDOMAIN"
            4 -> "NOTIMP"
            5 -> "REFUSED"
            else -> "RCODE_$rcode"
        }
        return UdpDnsProbeResult(
            serverHost = "",
            queryDomain = "",
            port = 53,
            reachable = true,
            rcode = rcode,
            rcodeLabel = rcodeLabel,
            answerCount = answerCount,
            truncated = truncated
        )
    }

    internal fun evaluateSpfPolicy(spf: String): String {
        if (spf.isBlank()) return ""
        val low = spf.lowercase()
        return when {
            "+all" in low -> "سياسة SPF متساهلة جداً (+all) تسمح لأي خادم بإرسال البريد باسم النطاق."
            "?all" in low -> "سياسة SPF محايدة (?all)؛ يُنصح باستخدام ~all أو -all."
            else -> ""
        }
    }

    internal fun evaluateDmarcPolicy(dmarc: String): String {
        if (dmarc.isBlank()) return ""
        val low = dmarc.lowercase().replace(" ", "")
        return if ("p=none" in low) {
            "سياسة DMARC في وضع المراقبة فقط (p=none) ولا تمنع انتحال البريد فعلياً."
        } else {
            ""
        }
    }

    internal val STANDARD_DKIM_SELECTORS = listOf("default", "google", "selector1", "selector2", "k1", "mail")

    internal fun evaluateEmailPosture(spf: String, dkimFound: List<String>, dmarc: String): String {
        val score = listOf(
            spf.isNotBlank() && "+all" !in spf.lowercase(),
            dkimFound.isNotEmpty(),
            dmarc.isNotBlank() && "p=none" !in dmarc.lowercase().replace(" ", "")
        ).count { it }
        return when (score) {
            3 -> "حماية البريد قوية (SPF + DKIM + DMARC مفعّلة بسياسات فعالة)."
            2 -> "حماية البريد متوسطة (مؤشران مفعّلان من أصل 3: SPF/DKIM/DMARC)."
            1 -> "حماية البريد ضعيفة (يُفضّل استكمال SPF وDKIM وDMARC)."
            else -> "حماية البريد غير مكتملة — النطاق معرّض لانتحال البريد."
        }
    }

    /** Pure-Kotlin evaluator explaining DNSSEC status honestly (resolver AD flag vs local root trust chain). */
    internal fun evaluateDnssecPosture(adFlag: Boolean?, dnskeyCount: Int, dsCount: Int): String = when {
        adFlag == true ->
            "DNSSEC مُتحقق عبر محلّل DoH (AD=true · DNSKEY=$dnskeyCount · DS=$dsCount). تنبيه: التحقق يعتمد على المحلّل وليس تحققاً تشفيرياً محلياً من الجذر."
        dnskeyCount > 0 || dsCount > 0 ->
            "توجد سجلات توقيع (DNSKEY=$dnskeyCount · DS=$dsCount) لكن راية AD=false؛ قد تكون سلسلة الثقة غير مكتملة أو غير مُتحقق منها عبر المحلّل."
        adFlag == false ->
            "لم تُرصد سجلات DNSKEY/DS وراية AD=false؛ النطاق يبدو غير موقّع بـ DNSSEC (النتيجة تعتمد على استجابة المحلّل)."
        else ->
            "حالة DNSSEC غير متاحة."
    }

    fun dnsResultToEvidence(host: String, dns: DnsAnalysisResult): List<EvidenceEntity> {
        val items = mutableListOf<EvidenceEntity>()
        if (dns.error == null && dns.dohAvailable) {
            val summary = buildString {
                append("A=${dns.aRecords.size} AAAA=${dns.aaaaRecords.size} CNAME=${dns.cnameRecords.size} MX=${dns.mxRecords.size} NS=${dns.nsRecords.size} | ")
                append("SPF=${if (dns.spfRecord.isNotBlank()) "YES" else "NO"} | ")
                append("DMARC=${if (dns.dmarcRecord.isNotBlank()) "YES" else "NO"} | ")
                append("CAA=${dns.caaRecords.size} | DNSSEC=${dns.dnssecValidated}")
            }
            items.add(
                EvidenceEntity(
                    assetId = null,
                    assetLabel = host,
                    category = "CONFIG",
                    sourceEngine = "NATIVE_DNS_ANALYZER",
                    indicatorKey = "DNS Posture",
                    observedValue = summary,
                    extractedVendor = "",
                    extractedProduct = "",
                    extractedVersion = "",
                    confidence = 90,
                    notes = dns.warnings.joinToString(" · ")
                )
            )
            if (dns.spfRecord.isNotBlank()) {
                items.add(
                    EvidenceEntity(
                        assetId = null,
                        assetLabel = host,
                        category = "CONFIG",
                        sourceEngine = "NATIVE_DNS_ANALYZER",
                        indicatorKey = "DNS SPF Record",
                        observedValue = dns.spfRecord.take(180),
                        extractedVendor = "",
                        extractedProduct = "",
                        extractedVersion = "",
                        confidence = 91,
                        notes = dns.spfPolicyWarning.ifBlank { "تم التحقق عبر DoH" }
                    )
                )
            }
            if (dns.dmarcRecord.isNotBlank()) {
                items.add(
                    EvidenceEntity(
                        assetId = null,
                        assetLabel = host,
                        category = "CONFIG",
                        sourceEngine = "NATIVE_DNS_ANALYZER",
                        indicatorKey = "DNS DMARC Record",
                        observedValue = dns.dmarcRecord.take(180),
                        extractedVendor = "",
                        extractedProduct = "",
                        extractedVersion = "",
                        confidence = 91,
                        notes = dns.dmarcPolicyWarning.ifBlank { "تم التحقق عبر DoH" }
                    )
                )
            }
        }
        dns.udpProbe?.takeIf { it.reachable }?.let { udp ->
            items.add(
                EvidenceEntity(
                    assetId = null,
                    assetLabel = host,
                    category = "BANNER",
                    sourceEngine = "NATIVE_UDP_DNS_PROBE",
                    indicatorKey = "UDP/53 DNS",
                    observedValue = "RCODE=${udp.rcodeLabel} (${udp.rcode}) | Answers=${udp.answerCount} | TC=${udp.truncated} | ${udp.latencyMs}ms",
                    extractedVendor = "",
                    extractedProduct = "",
                    extractedVersion = "",
                    confidence = 92,
                    notes = "فحص استجابة DNS عبر UDP/53 للنطاق ${udp.queryDomain}"
                )
            )
        }
        return items
    }

    internal data class DohResponse(val answers: List<String>, val adFlag: Boolean)

    private fun queryDoh(name: String, type: String, timeoutMs: Int): DohResponse? {
        var conn: HttpURLConnection? = null
        return try {
            val encName = URLEncoder.encode(name, "UTF-8")
            val url = URL("https://dns.google/resolve?name=$encName&type=$type")
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                setRequestProperty("Accept", "application/dns-json")
            }
            if (conn.responseCode !in 200..299) return null
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            parseDohJson(body)
        } catch (_: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }

    /** Pure-Kotlin lightweight parser so DNS analyzer works cleanly without Android JSON stubs in unit tests. */
    internal fun parseDohJson(json: String): DohResponse {
        val adFlag = Regex(""""AD"\s*:\s*true""").containsMatchIn(json)
        val answers = mutableListOf<String>()
        val answerBlock = Regex(""""Answer"\s*:\s*\[(.*?)\]""", RegexOption.DOT_MATCHES_ALL)
            .find(json)?.groupValues?.get(1).orEmpty()
        val dataRegex = Regex(""""data"\s*:\s*"((?:[^"\\]|\\.)*)"""")
        dataRegex.findAll(answerBlock).forEach { m ->
            val cleaned = m.groupValues[1]
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
                .trim()
                .trim('"')
            if (cleaned.isNotEmpty()) answers.add(cleaned)
        }
        return DohResponse(answers.distinct(), adFlag)
    }
}
