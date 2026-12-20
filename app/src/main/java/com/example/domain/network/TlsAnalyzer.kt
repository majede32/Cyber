package com.example.domain.network

import com.example.data.local.EvidenceEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket

data class TlsAnalysisResult(
    val host: String,
    val port: Int,
    val protocol: String = "",
    val cipherSuite: String = "",
    val subject: String = "",
    val issuer: String = "",
    val validFrom: String = "",
    val validUntil: String = "",
    val daysRemaining: Long = 0L,
    val isExpired: Boolean = false,
    val isExpiringSoon: Boolean = false,
    val isWeakProtocol: Boolean = false,
    val isWeakCipher: Boolean = false,
    val isSelfSigned: Boolean = false,
    val hostnameMatches: Boolean? = null,
    val subjectAltNames: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
    val latencyMs: Long = 0L,
    val error: String? = null
)

/**
 * Native Kotlin TLS/SSL configuration analyzer using standard SSLSocket.
 * Inspects negotiated protocol, cipher suite strength, X.509 validity window,
 * self-signed status, hostname/SAN alignment, and converts findings into Unified Evidence.
 */
object TlsAnalyzer {

    suspend fun analyze(rawHost: String, port: Int = 443, timeoutMs: Int = 5000): TlsAnalysisResult =
        withContext(Dispatchers.IO) {
            val host = AuthorizedSecurityScanner.sanitizeHost(rawHost)
            if (host.isEmpty() || !Regex("""^[a-zA-Z0-9.\-]+$""").matches(host)) {
                return@withContext TlsAnalysisResult(
                    host = rawHost.trim(),
                    port = port,
                    error = "أدخل اسم نطاق أو عنوان IP صالحاً لفحص TLS."
                )
            }

            val start = System.currentTimeMillis()
            var socket: SSLSocket? = null
            try {
                val context = SSLContext.getInstance("TLS")
                context.init(null, null, null)
                val factory = context.socketFactory
                socket = (factory.createSocket() as SSLSocket).apply {
                    connect(java.net.InetSocketAddress(host, port), timeoutMs)
                    soTimeout = timeoutMs
                    val params = SSLParameters().apply {
                        if (!Regex("""^\d+\.\d+\.\d+\.\d+$""").matches(host)) {
                            serverNames = listOf(SNIHostName(host))
                        }
                    }
                    sslParameters = params
                    startHandshake()
                }

                val session = socket.session
                val protocol = session.protocol.orEmpty()
                val cipher = session.cipherSuite.orEmpty()
                val cert = session.peerCertificates.firstOrNull() as? X509Certificate

                val df = SimpleDateFormat("yyyy-MM-dd", Locale.US)
                val now = Date()
                val subject = cert?.subjectX500Principal?.name.orEmpty().take(160)
                val issuer = cert?.issuerX500Principal?.name.orEmpty().take(160)
                val validFrom = cert?.let { df.format(it.notBefore) }.orEmpty()
                val validUntil = cert?.let { df.format(it.notAfter) }.orEmpty()
                val daysRemaining = cert?.let {
                    TimeUnit.MILLISECONDS.toDays(it.notAfter.time - now.time)
                } ?: 0L
                val isExpired = cert?.notAfter?.before(now) == true
                val isExpiringSoon = !isExpired && daysRemaining in 0..30
                val isSelfSigned = subject.isNotBlank() && subject.equals(issuer, ignoreCase = true)

                val isWeakProtocol = protocol.equals("TLSv1", true) ||
                    protocol.equals("TLSv1.1", true) ||
                    protocol.startsWith("SSL", true)

                val upperCipher = cipher.uppercase(Locale.US)
                val isWeakCipher = listOf("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ANON")
                    .any { it in upperCipher }

                val sans = runCatching {
                    cert?.subjectAlternativeNames
                        ?.mapNotNull { entry -> entry.getOrNull(1)?.toString() }
                        ?.distinct()
                        ?.take(16)
                        .orEmpty()
                }.getOrDefault(emptyList())

                val cn = extractCommonName(subject)
                val hostnameCandidates = (sans + listOfNotNull(cn)).distinct()
                val hostnameMatches = if (hostnameCandidates.isNotEmpty()) {
                    matchesCertHostname(host, hostnameCandidates)
                } else null

                val warnings = mutableListOf<String>()
                if (isExpired) warnings.add("شهادة TLS منتهية الصلاحية.")
                if (isExpiringSoon) warnings.add("شهادة TLS تنتهي خلال $daysRemaining يوماً.")
                if (isSelfSigned) warnings.add("الشهادة موقّعة ذاتياً (Self-Signed).")
                if (hostnameMatches == false) warnings.add("اسم المضيف ($host) لا يطابق أسماء الشهادة (SAN/CN).")
                if (isWeakProtocol) warnings.add("بروتوكول TLS قديم وضعيف ($protocol)؛ يُوصى بالترقية إلى TLS 1.2/1.3.")
                if (isWeakCipher) warnings.add("حزمة التشفير المستخدمة تحتوي خوارزمية ضعيفة ($cipher).")

                TlsAnalysisResult(
                    host = host,
                    port = port,
                    protocol = protocol,
                    cipherSuite = cipher,
                    subject = subject.take(120),
                    issuer = issuer.take(120),
                    validFrom = validFrom,
                    validUntil = validUntil,
                    daysRemaining = daysRemaining,
                    isExpired = isExpired,
                    isExpiringSoon = isExpiringSoon,
                    isWeakProtocol = isWeakProtocol,
                    isWeakCipher = isWeakCipher,
                    isSelfSigned = isSelfSigned,
                    hostnameMatches = hostnameMatches,
                    subjectAltNames = sans,
                    warnings = warnings,
                    latencyMs = System.currentTimeMillis() - start
                )
            } catch (e: Exception) {
                TlsAnalysisResult(
                    host = host,
                    port = port,
                    latencyMs = System.currentTimeMillis() - start,
                    error = "تعذر تحليل TLS: ${e.message ?: e.javaClass.simpleName}"
                )
            } finally {
                runCatching { socket?.close() }
            }
        }

    internal fun extractCommonName(dn: String): String? =
        Regex("""(?:^|,)\s*CN=([^,]+)""", RegexOption.IGNORE_CASE)
            .find(dn)?.groupValues?.get(1)?.trim()?.takeIf { it.isNotEmpty() }

    internal fun matchesCertHostname(host: String, candidates: List<String>): Boolean {
        val normHost = host.trim().lowercase(Locale.US)
        return candidates.any { raw ->
            val pattern = raw.trim().lowercase(Locale.US)
            if (pattern == normHost) {
                true
            } else if (pattern.startsWith("*.")) {
                val base = pattern.removePrefix("*.")
                normHost.endsWith(".$base") && normHost.count { it == '.' } == base.count { it == '.' } + 1
            } else {
                false
            }
        }
    }

    fun tlsResultToEvidence(host: String, tls: TlsAnalysisResult): List<EvidenceEntity> {
        if (tls.error != null) return emptyList()
        val items = mutableListOf<EvidenceEntity>()
        val statusTag = if (tls.isExpired) "EXPIRED" else "VALID"
        val hostTag = when (tls.hostnameMatches) {
            true -> "HOST_MATCH"
            false -> "HOST_MISMATCH"
            null -> "HOST_UNKNOWN"
        }
        items.add(
            EvidenceEntity(
                assetId = null,
                assetLabel = host,
                category = "CERTIFICATE",
                sourceEngine = "NATIVE_TLS_ANALYZER",
                indicatorKey = "TLS/${tls.protocol}",
                observedValue = "${tls.protocol} | ${tls.cipherSuite} | Until ${tls.validUntil} | $statusTag | $hostTag",
                extractedVendor = "",
                extractedProduct = "",
                extractedVersion = "",
                confidence = 94,
                notes = tls.warnings.joinToString(" · ").ifBlank { "Issuer: ${tls.issuer}" }
            )
        )
        if (tls.isSelfSigned || tls.isWeakProtocol || tls.isWeakCipher) {
            items.add(
                EvidenceEntity(
                    assetId = null,
                    assetLabel = host,
                    category = "CONFIG",
                    sourceEngine = "NATIVE_TLS_ANALYZER",
                    indicatorKey = "TLS Hardening Warning",
                    observedValue = listOfNotNull(
                        "SELF_SIGNED".takeIf { tls.isSelfSigned },
                        "WEAK_PROTO(${tls.protocol})".takeIf { tls.isWeakProtocol },
                        "WEAK_CIPHER(${tls.cipherSuite})".takeIf { tls.isWeakCipher }
                    ).joinToString(" | "),
                    extractedVendor = "",
                    extractedProduct = "",
                    extractedVersion = "",
                    confidence = 93,
                    notes = "رصد مباشر أثناء مصافحة SSLSocket على المنفذ ${tls.port}"
                )
            )
        }
        return items
    }
}
