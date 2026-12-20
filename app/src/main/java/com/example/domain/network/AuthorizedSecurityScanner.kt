package com.example.domain.network

import com.example.data.local.EvidenceEntity
import com.example.domain.evidence.UnifiedEvidenceEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.net.ssl.HttpsURLConnection

data class PortFinding(
    val port: Int,
    val isOpen: Boolean,
    val serviceName: String,
    val latencyMs: Long,
    val banner: String = "",
    val extractedVendor: String = "",
    val extractedProduct: String = "",
    val extractedVersion: String = ""
)

data class PortScanResult(
    val host: String,
    val resolvedIp: String,
    val scannedCount: Int,
    val openFindings: List<PortFinding>,
    val durationMs: Long,
    val error: String? = null
)

data class SecurityHeaderCheck(
    val name: String,
    val present: Boolean,
    val value: String
)

data class TechIndicator(
    val name: String,
    val evidence: String,
    val confidence: Int
)

data class TlsCertificateInfo(
    val subject: String,
    val issuer: String,
    val validUntil: String,
    val isExpired: Boolean,
    val cipherSuite: String
)

data class WellKnownPathCheck(
    val path: String,
    val statusCode: Int,
    val accessible: Boolean,
    val note: String
)

data class WebFingerprintResult(
    val targetUrl: String,
    val finalUrl: String,
    val statusCode: Int,
    val latencyMs: Long,
    val serverHeader: String = "",
    val poweredByHeader: String = "",
    val generatorHeader: String = "",
    val securityHeaders: List<SecurityHeaderCheck> = emptyList(),
    val detectedTech: List<TechIndicator> = emptyList(),
    val corsWildcard: Boolean = false,
    val cookieWarnings: List<String> = emptyList(),
    val wellKnownChecks: List<WellKnownPathCheck> = emptyList(),
    val tlsInfo: TlsCertificateInfo? = null,
    val error: String? = null
)

/**
 * Authorized, native-Kotlin network inspection engine (no external binaries like Nmap/Nikto bundled).
 * Uses standard Java Socket, HttpURLConnection, and HttpsURLConnection with strict timeouts
 * and conservative concurrency. Strictly intended for authorized lab/owned targets.
 */
object AuthorizedSecurityScanner {

    const val MAX_PORTS_PER_SCAN = 64

    val COMMON_PORTS: List<Int> = listOf(
        21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
        465, 587, 993, 995, 1433, 3306, 3389, 5432,
        6379, 8080, 8443, 27017
    )

    private val SERVICE_MAP = mapOf(
        21 to "FTP",
        22 to "SSH",
        23 to "Telnet",
        25 to "SMTP",
        53 to "DNS",
        80 to "HTTP",
        110 to "POP3",
        143 to "IMAP",
        443 to "HTTPS",
        445 to "SMB",
        465 to "SMTPS",
        587 to "SMTP-Submission",
        993 to "IMAPS",
        995 to "POP3S",
        1433 to "MSSQL",
        3306 to "MySQL",
        3389 to "RDP",
        5432 to "PostgreSQL",
        6379 to "Redis",
        8080 to "HTTP-Alt",
        8443 to "HTTPS-Alt",
        27017 to "MongoDB"
    )

    private val SECURITY_HEADER_NAMES = listOf(
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy"
    )

    fun parsePortList(raw: String): List<Int> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return COMMON_PORTS
        val ports = linkedSetOf<Int>()
        trimmed.split(',', ' ', ';').forEach { part ->
            val token = part.trim()
            if (token.contains('-')) {
                val bounds = token.split('-')
                val start = bounds.getOrNull(0)?.trim()?.toIntOrNull()
                val end = bounds.getOrNull(1)?.trim()?.toIntOrNull()
                if (start != null && end != null && start in 1..65535 && end in start..65535) {
                    for (p in start..end) {
                        ports.add(p)
                        if (ports.size >= MAX_PORTS_PER_SCAN) return ports.toList()
                    }
                }
            } else {
                val p = token.toIntOrNull()
                if (p != null && p in 1..65535) {
                    ports.add(p)
                    if (ports.size >= MAX_PORTS_PER_SCAN) return ports.toList()
                }
            }
        }
        return if (ports.isEmpty()) COMMON_PORTS else ports.toList()
    }

    fun sanitizeHost(rawHost: String): String =
        rawHost.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore('?')
            .substringBefore('#')
            .substringBefore(':')
            .trim()

    suspend fun scanPorts(
        rawHost: String,
        ports: List<Int> = COMMON_PORTS,
        timeoutMs: Int = 650,
        maxConcurrency: Int = 8
    ): PortScanResult = withContext(Dispatchers.IO) {
        val startAll = System.currentTimeMillis()
        val host = sanitizeHost(rawHost)
        if (host.isEmpty() || !Regex("""^[a-zA-Z0-9.\-]+$""").matches(host)) {
            return@withContext PortScanResult(
                host = rawHost.trim(),
                resolvedIp = "",
                scannedCount = 0,
                openFindings = emptyList(),
                durationMs = 0L,
                error = "أدخل اسم مضيف أو عنوان IP صالحاً."
            )
        }

        val resolvedIp = try {
            InetAddress.getByName(host).hostAddress.orEmpty()
        } catch (e: Exception) {
            return@withContext PortScanResult(
                host = host,
                resolvedIp = "",
                scannedCount = 0,
                openFindings = emptyList(),
                durationMs = System.currentTimeMillis() - startAll,
                error = "تعذر تحليل المضيف: ${e.message ?: e.javaClass.simpleName}"
            )
        }

        val boundedPorts = ports.distinct().filter { it in 1..65535 }.take(MAX_PORTS_PER_SCAN)
        val semaphore = Semaphore(maxConcurrency.coerceIn(1, 12))

        val findings = coroutineScope {
            boundedPorts.map { port ->
                async {
                    semaphore.withPermit {
                        probeTcpPort(resolvedIp, host, port, timeoutMs)
                    }
                }
            }.awaitAll()
        }

        PortScanResult(
            host = host,
            resolvedIp = resolvedIp,
            scannedCount = boundedPorts.size,
            openFindings = findings.filter { it.isOpen }.sortedBy { it.port },
            durationMs = System.currentTimeMillis() - startAll
        )
    }

    private fun probeTcpPort(ip: String, host: String, port: Int, timeoutMs: Int): PortFinding {
        val t0 = System.currentTimeMillis()
        val service = SERVICE_MAP[port] ?: "TCP/$port"
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(ip, port), timeoutMs)
                val latency = System.currentTimeMillis() - t0
                socket.soTimeout = 700
                val banner = grabPassiveOrHttpBanner(socket, host, port)
                val extracted = if (banner.isNotBlank()) UnifiedEvidenceEngine.extractIdentity(banner) else null
                PortFinding(
                    port = port,
                    isOpen = true,
                    serviceName = service,
                    latencyMs = latency,
                    banner = banner,
                    extractedVendor = extracted?.vendor.orEmpty(),
                    extractedProduct = extracted?.product.orEmpty(),
                    extractedVersion = extracted?.version.orEmpty()
                )
            }
        } catch (_: Exception) {
            PortFinding(
                port = port,
                isOpen = false,
                serviceName = service,
                latencyMs = System.currentTimeMillis() - t0
            )
        }
    }

    private fun grabPassiveOrHttpBanner(socket: Socket, host: String, port: Int): String {
        return runCatching {
            val out = socket.getOutputStream()
            val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
            if (port in setOf(80, 8080)) {
                out.write("HEAD / HTTP/1.0\r\nHost: $host\r\nUser-Agent: CYBER-LAB-Check/1.0\r\n\r\n".toByteArray())
                out.flush()
                val lines = mutableListOf<String>()
                var count = 0
                while (count < 8) {
                    val line = reader.readLine() ?: break
                    if (line.isBlank()) break
                    if (line.startsWith("HTTP/", true) ||
                        line.startsWith("Server:", true) ||
                        line.startsWith("X-Powered-By:", true)
                    ) {
                        lines.add(line.take(120))
                    }
                    count++
                }
                lines.joinToString(" | ")
            } else {
                // Only passive banner read for SSH/FTP/SMTP/IMAP/POP3 etc.
                val line = reader.readLine().orEmpty().trim()
                line.replace(Regex("[^\\x20-\\x7E]"), "").take(120)
            }
        }.getOrDefault("")
    }

    suspend fun fingerprintWeb(rawTarget: String, timeoutMs: Int = 5000): WebFingerprintResult =
        withContext(Dispatchers.IO) {
            val cleaned = rawTarget.trim()
            if (cleaned.isEmpty()) {
                return@withContext WebFingerprintResult(
                    targetUrl = "",
                    finalUrl = "",
                    statusCode = 0,
                    latencyMs = 0L,
                    error = "أدخل رابط الموقع أو اسم النطاق."
                )
            }
            val normalizedUrl = if (cleaned.startsWith("http://", true) || cleaned.startsWith("https://", true)) {
                cleaned
            } else {
                "https://$cleaned"
            }

            val parsedUrl = runCatching { URL(normalizedUrl) }.getOrNull()
            if (parsedUrl == null || parsedUrl.host.isNullOrBlank()) {
                return@withContext WebFingerprintResult(
                    targetUrl = normalizedUrl,
                    finalUrl = "",
                    statusCode = 0,
                    latencyMs = 0L,
                    error = "صيغة الرابط غير صالحة."
                )
            }

            val start = System.currentTimeMillis()
            var conn: HttpURLConnection? = null
            try {
                conn = (parsedUrl.openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    instanceFollowRedirects = true
                    connectTimeout = timeoutMs
                    readTimeout = timeoutMs
                    setRequestProperty("User-Agent", "CYBER-LAB-Fingerprint/1.0")
                    setRequestProperty("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5")
                }

                val status = conn.responseCode
                val latency = System.currentTimeMillis() - start
                val finalUrl = conn.url.toString()

                val server = conn.getHeaderField("Server").orEmpty().trim()
                val poweredBy = conn.getHeaderField("X-Powered-By").orEmpty().trim()
                val generator = conn.getHeaderField("X-Generator").orEmpty().trim()

                val securityChecks = SECURITY_HEADER_NAMES.map { hName ->
                    val valStr = conn.getHeaderField(hName).orEmpty().trim()
                    SecurityHeaderCheck(
                        name = hName,
                        present = valStr.isNotEmpty(),
                        value = valStr.take(120)
                    )
                }

                val tlsInfo = if (conn is HttpsURLConnection) {
                    runCatching {
                        val cert = conn.serverCertificates.firstOrNull() as? X509Certificate
                        if (cert != null) {
                            val df = SimpleDateFormat("yyyy-MM-dd", Locale.US)
                            TlsCertificateInfo(
                                subject = cert.subjectX500Principal.name.take(120),
                                issuer = cert.issuerX500Principal.name.take(120),
                                validUntil = df.format(cert.notAfter),
                                isExpired = cert.notAfter.before(Date()),
                                cipherSuite = conn.cipherSuite.orEmpty()
                            )
                        } else null
                    }.getOrNull()
                } else null

                val bodySample = runCatching {
                    val stream = if (status in 200..399) conn.inputStream else conn.errorStream
                    stream?.bufferedReader()?.use { reader ->
                        val buf = CharArray(32_768)
                        val read = reader.read(buf)
                        if (read > 0) String(buf, 0, read) else ""
                    }.orEmpty()
                }.getOrDefault("")

                val headersConcat = buildString {
                    conn.headerFields.forEach { (k, v) ->
                        if (k != null) append("$k: ${v.joinToString(", ")}\n")
                    }
                }

                val tech = detectTechnologies(server, poweredBy, generator, headersConcat, bodySample)
                val corsWildcard = conn.getHeaderField("Access-Control-Allow-Origin")?.trim() == "*"
                val isHttps = finalUrl.startsWith("https://", true)
                val cookieWarnings = inspectCookies(conn.headerFields, isHttps)
                val originBase = runCatching {
                    val u = URL(finalUrl)
                    val pSuffix = if (u.port != -1 && u.port != u.defaultPort) ":${u.port}" else ""
                    "${u.protocol}://${u.host}$pSuffix"
                }.getOrDefault(normalizedUrl.trimEnd('/'))
                val wellKnown = checkStandardMetadataPaths(originBase)

                WebFingerprintResult(
                    targetUrl = normalizedUrl,
                    finalUrl = finalUrl,
                    statusCode = status,
                    latencyMs = latency,
                    serverHeader = server,
                    poweredByHeader = poweredBy,
                    generatorHeader = generator,
                    securityHeaders = securityChecks,
                    detectedTech = tech,
                    corsWildcard = corsWildcard,
                    cookieWarnings = cookieWarnings,
                    wellKnownChecks = wellKnown,
                    tlsInfo = tlsInfo
                )
            } catch (e: Exception) {
                WebFingerprintResult(
                    targetUrl = normalizedUrl,
                    finalUrl = "",
                    statusCode = 0,
                    latencyMs = System.currentTimeMillis() - start,
                    error = "تعذر فحص الويب: ${e.message ?: e.javaClass.simpleName}"
                )
            } finally {
                conn?.disconnect()
            }
        }

    private fun inspectCookies(headers: Map<String?, List<String>>, isHttps: Boolean): List<String> {
        val warnings = mutableListOf<String>()
        headers.forEach { (key, values) ->
            if (key.equals("Set-Cookie", ignoreCase = true)) {
                values.forEach { cookie ->
                    val name = cookie.substringBefore('=').trim().take(32)
                    val low = cookie.lowercase()
                    val missing = mutableListOf<String>()
                    if (isHttps && "secure" !in low) missing.add("Secure")
                    if ("httponly" !in low) missing.add("HttpOnly")
                    if ("samesite" !in low) missing.add("SameSite")
                    if (missing.isNotEmpty()) {
                        warnings.add("Cookie '$name' يفتقر إلى: ${missing.joinToString(", ")}")
                    }
                }
            }
        }
        return warnings.take(5)
    }

    /**
     * Strictly defensive check of standard public metadata endpoints (no brute-force wordlists).
     */
    private fun checkStandardMetadataPaths(originBase: String): List<WellKnownPathCheck> {
        val paths = listOf(
            "/.well-known/security.txt" to "إفصاح أمني قياسي (RFC 9116)",
            "/robots.txt" to "سياسة فهرسة محركات البحث",
            "/sitemap.xml" to "خريطة الموقع العامة",
            "/.well-known/change-password" to "مسار تغيير كلمة المرور القياسي"
        )
        return paths.map { (path, note) ->
            var c: HttpURLConnection? = null
            try {
                c = (URL("$originBase$path").openConnection() as HttpURLConnection).apply {
                    requestMethod = "HEAD"
                    instanceFollowRedirects = false
                    connectTimeout = 2500
                    readTimeout = 2500
                    setRequestProperty("User-Agent", "CYBER-LAB-MetadataCheck/1.0")
                }
                val code = c.responseCode
                WellKnownPathCheck(path = path, statusCode = code, accessible = code in 200..299, note = note)
            } catch (_: Exception) {
                WellKnownPathCheck(path = path, statusCode = 0, accessible = false, note = note)
            } finally {
                c?.disconnect()
            }
        }
    }

    private fun detectTechnologies(
        server: String,
        poweredBy: String,
        generator: String,
        headersText: String,
        html: String
    ): List<TechIndicator> {
        val found = mutableListOf<TechIndicator>()
        val hLow = headersText.lowercase()
        val bLow = html.lowercase()

        if (server.isNotBlank()) {
            found.add(TechIndicator("Web Server", server, 90))
        }
        if (poweredBy.isNotBlank()) {
            found.add(TechIndicator("Backend / Runtime", poweredBy, 82))
        }
        if (generator.isNotBlank()) {
            found.add(TechIndicator("Generator", generator, 80))
        }

        if ("cf-ray" in hLow || "cloudflare" in server.lowercase()) {
            found.add(TechIndicator("Cloudflare (CDN/WAF)", "CF-Ray / Server header", 88))
        }
        if ("wp-content" in bLow || "wp-includes" in bLow || "wordpress" in generator.lowercase()) {
            val verMatch = Regex("""content=["']WordPress\s+([0-9.]+)""", RegexOption.IGNORE_CASE).find(html)
            found.add(
                TechIndicator(
                    "WordPress CMS",
                    verMatch?.let { "meta generator ${it.groupValues[1]}" } ?: "wp-content/wp-includes paths",
                    if (verMatch != null) 88 else 72
                )
            )
        }
        if ("drupal" in bLow || "x-drupal-cache" in hLow || "drupal" in generator.lowercase()) {
            found.add(TechIndicator("Drupal CMS", "Header/HTML signature", 74))
        }
        if ("joomla" in bLow || "joomla" in generator.lowercase()) {
            found.add(TechIndicator("Joomla CMS", "Generator/HTML signature", 74))
        }
        if ("laravel_session" in hLow || "xsrf-token" in hLow) {
            found.add(TechIndicator("Laravel", "Session/XSRF cookie pattern", 68))
        }
        if ("csrftoken" in hLow && "django" in bLow) {
            found.add(TechIndicator("Django", "Cookie/HTML pattern", 62))
        }
        if ("__next_data__" in bLow || "/_next/" in bLow) {
            found.add(TechIndicator("Next.js", "/_next/ asset signature", 82))
        }
        if ("jquery" in bLow) {
            found.add(TechIndicator("jQuery", "Script reference in HTML", 60))
        }
        if ("bootstrap" in bLow) {
            found.add(TechIndicator("Bootstrap", "CSS/JS reference in HTML", 55))
        }
        return found.distinctBy { it.name }
    }

    fun portFindingToEvidence(host: String, finding: PortFinding): EvidenceEntity {
        val observed = if (finding.banner.isNotBlank()) {
            "${finding.serviceName} (port ${finding.port}): ${finding.banner}"
        } else {
            "OPEN TCP/${finding.port} (${finding.serviceName}) · ${finding.latencyMs}ms"
        }
        return EvidenceEntity(
            assetId = null,
            assetLabel = host,
            category = "BANNER",
            sourceEngine = "NATIVE_TCP_PROBE",
            indicatorKey = "TCP/${finding.port} (${finding.serviceName})",
            observedValue = observed,
            extractedVendor = finding.extractedVendor,
            extractedProduct = finding.extractedProduct,
            extractedVersion = finding.extractedVersion,
            confidence = if (finding.extractedVersion.isNotBlank()) 78 else 65,
            notes = "رصد عبر فحص المنافذ المحلي المصرّح به (Kotlin Socket)"
        )
    }

    fun webResultToEvidence(host: String, result: WebFingerprintResult): List<EvidenceEntity> {
        val items = mutableListOf<EvidenceEntity>()
        if (result.serverHeader.isNotBlank()) {
            val ex = UnifiedEvidenceEngine.extractIdentity(result.serverHeader)
            items.add(
                EvidenceEntity(
                    assetId = null,
                    assetLabel = host,
                    category = "HEADER",
                    sourceEngine = "NATIVE_WEB_FP",
                    indicatorKey = "Server",
                    observedValue = result.serverHeader,
                    extractedVendor = ex?.vendor.orEmpty(),
                    extractedProduct = ex?.product.orEmpty(),
                    extractedVersion = ex?.version.orEmpty(),
                    confidence = ex?.confidence ?: 70,
                    notes = "رصد من ${result.finalUrl} (HTTP ${result.statusCode})"
                )
            )
        }
        if (result.poweredByHeader.isNotBlank()) {
            val ex = UnifiedEvidenceEngine.extractIdentity(result.poweredByHeader)
            items.add(
                EvidenceEntity(
                    assetId = null,
                    assetLabel = host,
                    category = "HEADER",
                    sourceEngine = "NATIVE_WEB_FP",
                    indicatorKey = "X-Powered-By",
                    observedValue = result.poweredByHeader,
                    extractedVendor = ex?.vendor.orEmpty(),
                    extractedProduct = ex?.product.orEmpty(),
                    extractedVersion = ex?.version.orEmpty(),
                    confidence = ex?.confidence ?: 65,
                    notes = "رصد من ${result.finalUrl}"
                )
            )
        }
        val missingHeaders = result.securityHeaders.filter { !it.present }.map { it.name }
        if (missingHeaders.isNotEmpty()) {
            items.add(
                EvidenceEntity(
                    assetId = null,
                    assetLabel = host,
                    category = "CONFIG",
                    sourceEngine = "NATIVE_WEB_FP",
                    indicatorKey = "Missing Security Headers",
                    observedValue = missingHeaders.joinToString(", "),
                    extractedVendor = "",
                    extractedProduct = "",
                    extractedVersion = "",
                    confidence = 85,
                    notes = "رؤوس أمان HTTP غير موجودة في استجابة ${result.finalUrl}"
                )
            )
        }
        result.tlsInfo?.let { tls ->
            items.add(
                EvidenceEntity(
                    assetId = null,
                    assetLabel = host,
                    category = "CERTIFICATE",
                    sourceEngine = "NATIVE_WEB_FP",
                    indicatorKey = "TLS Certificate",
                    observedValue = "Until ${tls.validUntil} | ${tls.cipherSuite} | ${if (tls.isExpired) "EXPIRED" else "VALID"}",
                    extractedVendor = "",
                    extractedProduct = "",
                    extractedVersion = "",
                    confidence = 90,
                    notes = "Issuer: ${tls.issuer}"
                )
            )
        }
        return items
    }
}
