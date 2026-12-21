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
    val extractedVersion: String = "",
    val detectionConfidence: Int = 0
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
    val value: String,
    val weakReason: String = ""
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

data class HttpMethodsAuditResult(
    val statusCode: Int = 0,
    val allowedMethods: List<String> = emptyList(),
    val corsAllowedMethods: List<String> = emptyList(),
    val dangerousMethods: List<String> = emptyList()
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
    val corsAllowCredentials: Boolean = false,
    val allowedHttpMethods: List<String> = emptyList(),
    val dangerousHttpMethods: List<String> = emptyList(),
    val methodsAudit: HttpMethodsAuditResult? = null,
    val cookieWarnings: List<String> = emptyList(),
    val wellKnownChecks: List<WellKnownPathCheck> = emptyList(),
    val redirectAudit: RedirectAuditResult? = null,
    val errorDisclosureHints: List<String> = emptyList(),
    val behindCdnProvider: String = "",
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
        1883 to "MQTT",
        3306 to "MySQL",
        3389 to "RDP",
        5432 to "PostgreSQL",
        5672 to "AMQP/RabbitMQ",
        5900 to "VNC",
        6379 to "Redis",
        6443 to "Kubernetes-API",
        8000 to "HTTP-Dev",
        8080 to "HTTP-Alt",
        8443 to "HTTPS-Alt",
        8883 to "MQTTS",
        9000 to "MinIO/App",
        9200 to "Elasticsearch",
        11211 to "Memcached",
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

    fun sanitizeHost(rawHost: String): String {
        val stripped = rawHost.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore('?')
            .substringBefore('#')
            .trim()
        return when {
            stripped.startsWith("[") && stripped.contains("]") -> {
                stripped.substringAfter('[').substringBefore(']').trim()
            }
            stripped.count { it == ':' } == 1 -> {
                stripped.substringBefore(':').trim()
            }
            else -> stripped
        }
    }

    internal fun isValidHostOrIp(host: String): Boolean {
        if (host.isEmpty()) return false
        if (Regex("""^[a-zA-Z0-9.\-]+$""").matches(host)) return true
        // Support literal IPv6 addresses (e.g., ::1 or 2001:db8::1)
        return host.contains(':') && Regex("""^[0-9a-fA-F:.]+$""").matches(host)
    }

    suspend fun scanPorts(
        rawHost: String,
        ports: List<Int> = COMMON_PORTS,
        timeoutMs: Int = 650,
        maxConcurrency: Int = 8
    ): PortScanResult = withContext(Dispatchers.IO) {
        val startAll = System.currentTimeMillis()
        val host = sanitizeHost(rawHost)
        if (!isValidHostOrIp(host)) {
            return@withContext PortScanResult(
                host = rawHost.trim(),
                resolvedIp = "",
                scannedCount = 0,
                openFindings = emptyList(),
                durationMs = 0L,
                error = "أدخل اسم مضيف أو عنوان IPv4/IPv6 صالحاً."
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
                val confidence = when {
                    extracted != null && extracted.version.isNotBlank() && extracted.vendor.isNotBlank() -> 88
                    extracted != null && extracted.version.isNotBlank() -> 74
                    banner.isNotBlank() -> 62
                    else -> 50
                }
                PortFinding(
                    port = port,
                    isOpen = true,
                    serviceName = service,
                    latencyMs = latency,
                    banner = banner,
                    extractedVendor = extracted?.vendor.orEmpty(),
                    extractedProduct = extracted?.product.orEmpty(),
                    extractedVersion = extracted?.version.orEmpty(),
                    detectionConfidence = confidence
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
            if (port in setOf(80, 8000, 8008, 8080, 8888)) {
                val hostHeader = if (host.contains(':')) "[$host]" else host
                out.write("HEAD / HTTP/1.1\r\nHost: $hostHeader\r\nUser-Agent: CYBER-LAB-Check/1.0\r\nConnection: close\r\n\r\n".toByteArray())
                out.flush()
                val lines = mutableListOf<String>()
                var count = 0
                while (count < 12) {
                    val line = reader.readLine() ?: break
                    if (line.isBlank()) break
                    if (line.startsWith("HTTP/", true) ||
                        line.startsWith("Server:", true) ||
                        line.startsWith("X-Powered-By:", true) ||
                        line.startsWith("Via:", true)
                    ) {
                        lines.add(line.take(120))
                    }
                    count++
                }
                lines.joinToString(" | ")
            } else {
                // Strictly passive initial greeting read (SSH/FTP/SMTP/IMAP/POP3 etc.)
                val line = reader.readLine().orEmpty().trim()
                line.replace(Regex("[^\\x20-\\x7E]"), "").take(140)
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
                    evaluateSecurityHeader(hName, valStr)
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
                val cdnProvider = detectCdnProvider(tech)
                val corsOrigin = conn.getHeaderField("Access-Control-Allow-Origin")?.trim().orEmpty()
                val corsWildcard = corsOrigin == "*"
                val corsAllowCreds = conn.getHeaderField("Access-Control-Allow-Credentials")
                    ?.trim()
                    .equals("true", ignoreCase = true)
                val isHttps = finalUrl.startsWith("https://", true)
                val cookieWarnings = inspectCookies(conn.headerFields, isHttps)
                val originBase = runCatching {
                    val u = URL(finalUrl)
                    val pSuffix = if (u.port != -1 && u.port != u.defaultPort) ":${u.port}" else ""
                    "${u.protocol}://${u.host}$pSuffix"
                }.getOrDefault(normalizedUrl.trimEnd('/'))
                val wellKnown = checkStandardMetadataPaths(originBase)
                val methodsAudit = checkAllowedHttpMethods(originBase)
                val redirectAudit = runCatching {
                    RedirectAnalyzer.trace(normalizedUrl, maxHops = 5, timeoutMs = 2500)
                }.getOrNull()
                val errorHints = detectErrorDisclosure(bodySample)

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
                    corsAllowCredentials = corsAllowCreds,
                    allowedHttpMethods = methodsAudit.allowedMethods,
                    dangerousHttpMethods = methodsAudit.dangerousMethods,
                    methodsAudit = methodsAudit,
                    cookieWarnings = cookieWarnings,
                    wellKnownChecks = wellKnown,
                    redirectAudit = redirectAudit,
                    errorDisclosureHints = errorHints,
                    behindCdnProvider = cdnProvider,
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

    internal fun evaluateCorsRisk(originHeader: String, allowCredentials: Boolean): String {
        val origin = originHeader.trim()
        return when {
            origin == "*" && allowCredentials -> "WILDCARD_WITH_CREDENTIALS"
            origin == "*" -> "PUBLIC_WILDCARD"
            else -> "SAFE"
        }
    }

    internal fun detectErrorDisclosure(body: String): List<String> {
        if (body.isBlank()) return emptyList()
        val signatures = listOf(
            "SQL syntax" to "تلميح خطأ SQL في محتوى الصفحة",
            "Warning: mysqli" to "تحذير MySQL/PHP مكشوف في الاستجابة",
            "Fatal error:" to "خطأ Fatal (PHP) مكشوف في الاستجابة",
            "Traceback (most recent call last)" to "تتبع مكدس Python مكشوف في الاستجابة",
            "NullPointerException" to "استثناء Java/Kotlin NullPointerException مكشوف",
            "ORA-" to "رمز خطأ Oracle (ORA-) مكشوف في الاستجابة"
        )
        return signatures
            .filter { (token, _) -> body.contains(token, ignoreCase = true) }
            .map { (_, label) -> label }
            .distinct()
    }

    internal fun evaluateSecurityHeader(name: String, rawValue: String): SecurityHeaderCheck {
        val value = rawValue.trim()
        if (value.isEmpty()) {
            return SecurityHeaderCheck(name = name, present = false, value = "")
        }
        val low = value.lowercase()
        val weakReason = when (name) {
            "Strict-Transport-Security" -> {
                val maxAge = Regex("""max-age\s*=\s*(\d+)""").find(low)?.groupValues?.get(1)?.toLongOrNull()
                when {
                    maxAge == null -> "ينقصه max-age صالح"
                    maxAge < 15_768_000L -> "قيمة max-age أقل من 6 أشهر ($maxAge)"
                    else -> ""
                }
            }
            "X-Content-Type-Options" -> if (low != "nosniff") "القيمة الموصى بها هي nosniff" else ""
            "X-Frame-Options" -> if (low != "deny" && low != "sameorigin") "قيمة غير قياسية ($value)" else ""
            "Content-Security-Policy" -> if ("unsafe-inline" in low && "unsafe-eval" in low) "يحتوي unsafe-inline وunsafe-eval معاً" else ""
            else -> ""
        }
        return SecurityHeaderCheck(
            name = name,
            present = true,
            value = value.take(120),
            weakReason = weakReason
        )
    }

    private fun parseMethodList(headerValue: String): List<String> =
        headerValue.split(',')
            .map { it.trim().uppercase(Locale.US) }
            .filter { it.isNotEmpty() && Regex("^[A-Z]+$").matches(it) }
            .distinct()

    private fun checkAllowedHttpMethods(originBase: String): HttpMethodsAuditResult {
        var c: HttpURLConnection? = null
        return try {
            c = (URL("$originBase/").openConnection() as HttpURLConnection).apply {
                requestMethod = "OPTIONS"
                instanceFollowRedirects = false
                connectTimeout = 2500
                readTimeout = 2500
                setRequestProperty("User-Agent", "CYBER-LAB-MethodCheck/1.0")
            }
            val code = c.responseCode
            val allowMethods = parseMethodList(c.getHeaderField("Allow").orEmpty())
            val corsMethods = parseMethodList(c.getHeaderField("Access-Control-Allow-Methods").orEmpty())
            val dangerous = (allowMethods + corsMethods)
                .distinct()
                .filter { it in setOf("TRACE", "TRACK", "PUT", "DELETE") }
            HttpMethodsAuditResult(
                statusCode = code,
                allowedMethods = allowMethods,
                corsAllowedMethods = corsMethods,
                dangerousMethods = dangerous
            )
        } catch (_: Exception) {
            HttpMethodsAuditResult()
        } finally {
            c?.disconnect()
        }
    }

    /**
     * Curated list of 20 standard public metadata, portal, API, and health endpoints
     * checked safely via HTTP HEAD on explicitly authorized targets.
     * Deliberately excludes credential/secret/backup files (no .env, .git, dumps, or wordlists).
     */
    val STANDARD_DISCOVERY_PATHS: List<Pair<String, String>> = listOf(
        "/.well-known/security.txt" to "إفصاح أمني قياسي (RFC 9116)",
        "/robots.txt" to "سياسة فهرسة محركات البحث",
        "/sitemap.xml" to "خريطة الموقع العامة",
        "/.well-known/change-password" to "مسار تغيير كلمة المرور القياسي",
        "/humans.txt" to "بيانات فريق الموقع العامة",
        "/crossdomain.xml" to "سياسة قديمة يُفضّل مراجعتها إن كانت متاحة",
        "/manifest.json" to "ملف تعريف تطبيق الويب",
        "/favicon.ico" to "أيقونة الموقع القياسية",
        "/health" to "نقطة فحص جاهزية الخدمة",
        "/status" to "صفحة أو نقطة حالة النظام",
        "/metrics" to "مقاييس المراقبة (يُفضّل تقييدها داخلياً)",
        "/api" to "مدخل واجهة البرمجة العامة",
        "/api/health" to "نقطة فحص صحة API",
        "/docs" to "صفحة توثيق الخدمة",
        "/swagger.json" to "مخطط OpenAPI/Swagger",
        "/openapi.json" to "مخطط OpenAPI العام",
        "/login" to "بوابة تسجيل الدخول",
        "/admin" to "لوحة الإدارة (تأكد من الحماية وMFA)",
        "/dashboard" to "لوحة التحكم (تأكد من فرض المصادقة)",
        "/uploads" to "مسار الملفات المرفوعة (تأكد من منع الفهرسة)"
    )

    private fun checkStandardMetadataPaths(originBase: String): List<WellKnownPathCheck> {
        return STANDARD_DISCOVERY_PATHS.map { (path, note) ->
            var c: HttpURLConnection? = null
            try {
                c = (URL("$originBase$path").openConnection() as HttpURLConnection).apply {
                    requestMethod = "HEAD"
                    instanceFollowRedirects = false
                    connectTimeout = 2000
                    readTimeout = 2000
                    setRequestProperty("User-Agent", "CYBER-LAB-EndpointCheck/1.0")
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

    internal fun detectCdnProvider(detectedTech: List<TechIndicator>): String {
        val cdn = detectedTech.firstOrNull { t ->
            t.name.contains("Cloudflare", ignoreCase = true) ||
                t.name.contains("CloudFront", ignoreCase = true) ||
                t.name.contains("Fastly", ignoreCase = true) ||
                t.name.contains("Akamai", ignoreCase = true)
        }
        return cdn?.name?.substringBefore(" (").orEmpty()
    }

    internal fun shortenUrlForDisplay(rawUrl: String, maxLen: Int = 46): String {
        val trimmed = rawUrl.trim()
        if (trimmed.length <= maxLen) return trimmed
        val withoutScheme = trimmed.removePrefix("https://").removePrefix("http://")
        if (withoutScheme.length <= maxLen) return withoutScheme
        val host = withoutScheme.substringBefore('/')
        val path = withoutScheme.substringAfter('/', "")
        if (path.isEmpty()) return host.take(maxLen - 1) + "…"
        val tailLen = (maxLen - host.length - 4).coerceAtLeast(8)
        return "$host/…${path.takeLast(tailLen)}"
    }

    internal fun detectTechnologies(
        server: String,
        poweredBy: String,
        generator: String,
        headersText: String,
        html: String
    ): List<TechIndicator> {
        val found = mutableListOf<TechIndicator>()
        val hLow = headersText.lowercase()
        val sLow = server.lowercase()
        val pLow = poweredBy.lowercase()
        val gLow = generator.lowercase()
        val bLow = html.lowercase()

        var matchedSpecificServer = false
        var matchedSpecificBackend = false

        // Servers & Proxies
        if ("nginx" in sLow) {
            matchedSpecificServer = true
            found.add(TechIndicator("Nginx", server.ifBlank { "Server header" }, 92))
        }
        if ("apache" in sLow) {
            matchedSpecificServer = true
            found.add(TechIndicator("Apache HTTP Server", server.ifBlank { "Server header" }, 92))
        }
        if ("litespeed" in sLow) {
            matchedSpecificServer = true
            found.add(TechIndicator("LiteSpeed", server.ifBlank { "Server header" }, 90))
        }
        if ("caddy" in sLow) {
            matchedSpecificServer = true
            found.add(TechIndicator("Caddy", server.ifBlank { "Server header" }, 90))
        }
        if ("envoy" in sLow) {
            matchedSpecificServer = true
            found.add(TechIndicator("Envoy Proxy", server.ifBlank { "Server header" }, 88))
        }
        if ("varnish" in hLow) found.add(TechIndicator("Varnish Cache", "X-Varnish / Via header", 80))

        // CDN / WAF
        if ("cf-ray" in hLow || "cloudflare" in sLow) {
            if ("cloudflare" in sLow) matchedSpecificServer = true
            found.add(
                TechIndicator(
                    "Cloudflare (CDN/WAF)",
                    if ("cf-ray" in hLow) "CF-Ray header" else "Server: cloudflare",
                    94
                )
            )
        }
        if ("x-amz-cf-id" in hLow || "cloudfront" in hLow) found.add(TechIndicator("Amazon CloudFront", "CDN header", 88))
        if ("x-fastly-request-id" in hLow || "fastly" in hLow) found.add(TechIndicator("Fastly CDN", "Fastly header", 86))
        if ("x-akamai" in hLow || "akamai" in hLow) found.add(TechIndicator("Akamai CDN", "Akamai header", 84))

        // CMS & Commerce Platforms
        if ("tiktakpro" in bLow || "tiktak-pro" in bLow || "tiktak.net" in bLow || "tiktak.co" in bLow ||
            "tiktak" in gLow || "tiktak" in hLow ||
            ("tiktak" in bLow && ("cdn" in bLow || "pro" in bLow || "store" in bLow || "shop" in bLow))
        ) {
            found.add(
                TechIndicator(
                    "TikTak PRO",
                    when {
                        "tiktak" in gLow -> "Generator: $generator"
                        "tiktak" in hLow -> "HTTP Header signature"
                        else -> "HTML/CDN platform signature"
                    },
                    if ("tiktakpro" in bLow || "tiktak" in gLow || "tiktak" in hLow) 92 else 80
                )
            )
        }
        if ("wp-content" in bLow || "wp-includes" in bLow || "wordpress" in gLow) {
            val verMatch = Regex("""content=["']WordPress\s+([0-9.]+)""", RegexOption.IGNORE_CASE).find(html)
            found.add(
                TechIndicator(
                    "WordPress CMS",
                    verMatch?.let { "meta generator ${it.groupValues[1]}" } ?: "wp-content/wp-includes paths",
                    if (verMatch != null) 90 else 74
                )
            )
        }
        if ("woocommerce" in bLow) found.add(TechIndicator("WooCommerce", "HTML signature", 78))
        if ("cdn.shopify.com" in bLow || "x-shopid" in hLow) found.add(TechIndicator("Shopify", "CDN/Header signature", 88))
        if ("drupal" in bLow || "x-drupal-cache" in hLow || "drupal" in gLow) found.add(TechIndicator("Drupal CMS", "Header/HTML signature", 76))
        if ("joomla" in bLow || "joomla" in gLow) found.add(TechIndicator("Joomla CMS", "Generator/HTML signature", 76))
        if ("ghost" in gLow || "ghost-portal" in bLow) found.add(TechIndicator("Ghost CMS", "Generator/HTML signature", 74))

        // Backend frameworks
        if ("laravel_session" in hLow || "xsrf-token" in hLow) found.add(TechIndicator("Laravel", "Session/XSRF cookie pattern", 74))
        if ("csrftoken" in hLow && "django" in bLow) found.add(TechIndicator("Django", "Cookie/HTML pattern", 68))
        if ("x-aspnet-version" in hLow || "__viewstate" in bLow) {
            matchedSpecificBackend = true
            found.add(TechIndicator("ASP.NET", "Header/ViewState signature", 86))
        }
        if ("express" in pLow) {
            matchedSpecificBackend = true
            found.add(TechIndicator("Express.js", "X-Powered-By header", 86))
        }
        if ("php" in pLow || "phpsessid" in hLow) {
            if ("php" in pLow) matchedSpecificBackend = true
            found.add(TechIndicator("PHP", "Header/Cookie signature", 80))
        }

        // Generic header fallbacks only when no specific named match already covers them
        if (server.isNotBlank() && !matchedSpecificServer) {
            found.add(TechIndicator("Web Server", server, 76))
        }
        if (poweredBy.isNotBlank() && !matchedSpecificBackend) {
            found.add(TechIndicator("Backend / Runtime", poweredBy, 72))
        }
        if (generator.isNotBlank() && "wordpress" !in gLow && "drupal" !in gLow && "joomla" !in gLow && "ghost" !in gLow && "tiktak" !in gLow) {
            found.add(TechIndicator("Generator", generator, 74))
        }

        // Frontend frameworks & libraries
        if ("__next_data__" in bLow || "/_next/" in bLow) found.add(TechIndicator("Next.js", "/_next/ asset signature", 86))
        if ("__nuxt__" in bLow || "/_nuxt/" in bLow) found.add(TechIndicator("Nuxt.js", "/_nuxt/ asset signature", 84))
        if ("data-reactroot" in bLow || "react" in bLow && "_react" in bLow) found.add(TechIndicator("React", "DOM attribute signature", 66))
        if ("data-v-" in bLow || "__vue__" in bLow) found.add(TechIndicator("Vue.js", "Scoped attribute signature", 68))
        if ("ng-version=" in bLow) found.add(TechIndicator("Angular", "ng-version attribute", 84))
        if ("tailwindcss" in bLow || "tailwind" in bLow) found.add(TechIndicator("Tailwind CSS", "Stylesheet reference", 62))
        if ("jquery" in bLow) found.add(TechIndicator("jQuery", "Script reference in HTML", 64))
        if ("bootstrap" in bLow) found.add(TechIndicator("Bootstrap", "CSS/JS reference in HTML", 60))

        return found.distinctBy { it.name }.sortedByDescending { it.confidence }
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
            confidence = finding.detectionConfidence.takeIf { it > 0 } ?: if (finding.extractedVersion.isNotBlank()) 82 else 65,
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
        if (result.dangerousHttpMethods.isNotEmpty()) {
            items.add(
                EvidenceEntity(
                    assetId = null,
                    assetLabel = host,
                    category = "CONFIG",
                    sourceEngine = "NATIVE_WEB_FP",
                    indicatorKey = "Dangerous HTTP Methods",
                    observedValue = result.dangerousHttpMethods.joinToString(", "),
                    extractedVendor = "",
                    extractedProduct = "",
                    extractedVersion = "",
                    confidence = 86,
                    notes = "أعاد خيار OPTIONS طرق HTTP غير مرغوبة في ترويسة Allow"
                )
            )
        }
        return items
    }
}
