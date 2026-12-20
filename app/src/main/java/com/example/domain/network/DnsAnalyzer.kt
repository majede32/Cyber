package com.example.domain.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.net.URLEncoder

data class DnsAnalysisResult(
    val host: String,
    val aRecords: List<String> = emptyList(),
    val mxRecords: List<String> = emptyList(),
    val nsRecords: List<String> = emptyList(),
    val txtRecords: List<String> = emptyList(),
    val caaRecords: List<String> = emptyList(),
    val spfRecord: String = "",
    val dmarcRecord: String = "",
    val dnssecValidated: Boolean? = null,
    val warnings: List<String> = emptyList(),
    val latencyMs: Long = 0L,
    val dohAvailable: Boolean = false,
    val error: String? = null
)

/**
 * Defensive DNS analyzer:
 * - Resolves local A/AAAA records via InetAddress.
 * - Queries MX, NS, TXT (SPF/DMARC), CAA, and DNSSEC (AD flag) using standard read-only DNS-over-HTTPS JSON API.
 */
object DnsAnalyzer {

    suspend fun analyze(rawHost: String, timeoutMs: Int = 4500): DnsAnalysisResult =
        withContext(Dispatchers.IO) {
            val host = AuthorizedSecurityScanner.sanitizeHost(rawHost)
            if (host.isEmpty() || !Regex("""^[a-zA-Z0-9.\-]+$""").matches(host)) {
                return@withContext DnsAnalysisResult(
                    host = rawHost.trim(),
                    error = "أدخل اسم نطاق صالحاً لتحليل DNS."
                )
            }

            val start = System.currentTimeMillis()
            val localAddresses = runCatching {
                InetAddress.getAllByName(host).mapNotNull { it.hostAddress }.distinct()
            }.getOrDefault(emptyList())

            var dohOk = false
            var dnssecAd: Boolean? = null
            var mx = emptyList<String>()
            var ns = emptyList<String>()
            var txt = emptyList<String>()
            var caa = emptyList<String>()
            var dmarc = ""

            val aQuery = queryDoh(host, "A", timeoutMs)
            if (aQuery != null) {
                dohOk = true
                dnssecAd = aQuery.adFlag
            }
            if (dohOk) {
                mx = queryDoh(host, "MX", timeoutMs)?.answers.orEmpty()
                ns = queryDoh(host, "NS", timeoutMs)?.answers.orEmpty()
                txt = queryDoh(host, "TXT", timeoutMs)?.answers.orEmpty()
                caa = queryDoh(host, "CAA", timeoutMs)?.answers.orEmpty()
                dmarc = queryDoh("_dmarc.$host", "TXT", timeoutMs)
                    ?.answers
                    ?.firstOrNull { it.contains("v=DMARC1", ignoreCase = true) }
                    .orEmpty()
            }

            val spf = txt.firstOrNull { it.contains("v=spf1", ignoreCase = true) }.orEmpty()
            val isIp = Regex("""^\d+\.\d+\.\d+\.\d+$""").matches(host)
            val warnings = mutableListOf<String>()

            if (!isIp && dohOk) {
                if (spf.isBlank()) warnings.add("سجل SPF مفقود (قد يسمح بانتحال البريد من النطاق).")
                if (dmarc.isBlank()) warnings.add("سجل DMARC مفقود (_dmarc.$host).")
                if (caa.isEmpty()) warnings.add("سجل CAA غير مضبوط لتقييد جهات إصدار الشهادات.")
                if (dnssecAd == false) warnings.add("توقيع DNSSEC غير مُفعّل أو غير مُتحقق منه.")
            }

            DnsAnalysisResult(
                host = host,
                aRecords = localAddresses.ifEmpty { aQuery?.answers.orEmpty() },
                mxRecords = mx,
                nsRecords = ns,
                txtRecords = txt.take(10),
                caaRecords = caa,
                spfRecord = spf,
                dmarcRecord = dmarc,
                dnssecValidated = dnssecAd,
                warnings = warnings,
                latencyMs = System.currentTimeMillis() - start,
                dohAvailable = dohOk,
                error = if (localAddresses.isEmpty() && !dohOk) "تعذر تحليل النطاق محلياً أو عبر DoH." else null
            )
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
