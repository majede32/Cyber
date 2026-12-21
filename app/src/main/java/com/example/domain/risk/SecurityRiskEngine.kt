package com.example.domain.risk

import com.example.data.local.EvidenceEntity
import com.example.domain.evidence.UnifiedAnalysisSummary
import com.example.domain.network.DnsAnalysisResult
import com.example.domain.network.PortScanResult
import com.example.domain.network.TlsAnalysisResult
import com.example.domain.network.WebFingerprintResult

enum class RiskSeverity(val labelAr: String, val weight: Int) {
    CRITICAL("حرجة", 30),
    HIGH("عالية", 20),
    MEDIUM("متوسطة", 10),
    LOW("منخفضة", 4),
    INFO("معلوماتية", 1)
}

enum class FindingClassification(val labelAr: String) {
    CONFIRMED_ISSUE("خلل مؤكّد"),
    LIKELY_INDICATOR("مؤشر محتمل"),
    INFORMATIONAL("معلومة فقط")
}

data class RiskFinding(
    val id: String,
    val title: String,
    val severity: RiskSeverity,
    val confidence: Int, // 0..100 confidence in the underlying observation
    val source: String,
    val evidenceDetail: String,
    val remediation: String,
    val classification: FindingClassification = when (severity) {
        RiskSeverity.CRITICAL, RiskSeverity.HIGH -> FindingClassification.CONFIRMED_ISSUE
        RiskSeverity.MEDIUM, RiskSeverity.LOW -> FindingClassification.LIKELY_INDICATOR
        RiskSeverity.INFO -> FindingClassification.INFORMATIONAL
    }
)

data class RiskPostureReport(
    val score: Int, // 0 (critical risk) .. 100 (strong posture)
    val riskLevelLabelAr: String,
    val findings: List<RiskFinding>,
    val criticalCount: Int,
    val highCount: Int,
    val mediumCount: Int,
    val lowCount: Int,
    val confirmedCount: Int = 0,
    val indicatorCount: Int = 0,
    val infoOnlyCount: Int = 0,
    val scoreBreakdown: List<String> = emptyList()
)

/**
 * Deterministic local Risk Engine — evaluates real findings from network, web, TLS, DNS,
 * and evidence correlation, assigning an explicit confidence score, evidence detail,
 * and remediation guidance to every finding.
 */
object SecurityRiskEngine {

    private val HIGH_RISK_EXPOSED_PORTS = mapOf(
        23 to ("منفذ Telnet غير مشفّر مكشوف (TCP/23)" to "عطّل Telnet واستخدم SSH بدلاً منه."),
        445 to ("منفذ SMB مكشوف (TCP/445)" to "قيّد الوصول إلى SMB داخل الشبكة الداخلية فقط عبر الجدار الناري."),
        3389 to ("منفذ سطح المكتب البعيد RDP مكشوف (TCP/3389)" to "ضع RDP خلف VPN وفعّل المصادقة متعددة العوامل."),
        6379 to ("قاعدة بيانات Redis مكشوفة (TCP/6379)" to "امنع الوصول الخارجي لـ Redis وفعّل كلمة مرور وقائمة سماح."),
        27017 to ("قاعدة بيانات MongoDB مكشوفة (TCP/27017)" to "اربط MongoDB على العنوان المحلي وفعّل المصادقة."),
        1433 to ("قاعدة بيانات MSSQL مكشوفة (TCP/1433)" to "اعزل منفذ قاعدة البيانات عن الوصول العام."),
        3306 to ("قاعدة بيانات MySQL مكشوفة (TCP/3306)" to "اسمح بالاتصال من خوادم التطبيق المصرّح بها فقط."),
        5432 to ("قاعدة بيانات PostgreSQL مكشوفة (TCP/5432)" to "اعزل منفذ PostgreSQL داخل شبكة خاصة.")
    )

    fun evaluate(
        portScan: PortScanResult? = null,
        webResult: WebFingerprintResult? = null,
        tlsResult: TlsAnalysisResult? = null,
        dnsResult: DnsAnalysisResult? = null,
        udpResult: com.example.domain.network.UdpMultiScanResult? = null,
        evidenceItems: List<EvidenceEntity> = emptyList(),
        correlationSummary: UnifiedAnalysisSummary? = null
    ): RiskPostureReport {
        val findings = mutableListOf<RiskFinding>()
        val tlsSucceededOn443 = tlsResult != null && tlsResult.error == null && tlsResult.port == 443

        // 1) Exposed high-risk / unencrypted ports
        portScan?.takeIf { it.error == null }?.openFindings?.forEach { pf ->
            val portConfidence = if (pf.banner.isNotBlank()) 94 else 86
            HIGH_RISK_EXPOSED_PORTS[pf.port]?.let { (title, fix) ->
                val sev = if (pf.port in setOf(23, 6379, 27017)) RiskSeverity.CRITICAL else RiskSeverity.HIGH
                findings.add(
                    RiskFinding(
                        id = "port_${pf.port}",
                        title = title,
                        severity = sev,
                        confidence = portConfidence,
                        source = "TCP Port Scanner",
                        evidenceDetail = "${portScan.host}:${pf.port} (${pf.serviceName})${if (pf.banner.isNotBlank()) " · ${pf.banner}" else ""}",
                        remediation = fix
                    )
                )
            }
            if (pf.port == 21) {
                findings.add(
                    RiskFinding(
                        id = "port_21",
                        title = "بروتوكول FTP غير مشفّر مكشوف (TCP/21)",
                        severity = RiskSeverity.MEDIUM,
                        confidence = portConfidence,
                        source = "TCP Port Scanner",
                        evidenceDetail = "${portScan.host}:21${if (pf.banner.isNotBlank()) " · ${pf.banner}" else ""}",
                        remediation = "استبدل FTP بـ SFTP أو FTPS لحماية بيانات الدخول."
                    )
                )
            }
            if (pf.port == 80 && portScan.openFindings.none { it.port == 443 } && !tlsSucceededOn443) {
                findings.add(
                    RiskFinding(
                        id = "http_only",
                        title = "الخدمة تستمع على HTTP (80) دون HTTPS (443)",
                        severity = RiskSeverity.MEDIUM,
                        confidence = 90,
                        source = "TCP Port Scanner",
                        evidenceDetail = "${portScan.host}:80 open, 443 closed",
                        remediation = "فعّل HTTPS بشهادة صالحة وحوّل طلبات HTTP تلقائياً إلى HTTPS."
                    )
                )
            }
        }

        // 2) Web Security Headers (missing & weak values), HTTP methods, Disclosure, Cookies, CORS
        webResult?.takeIf { it.error == null }?.let { web ->
            val missingHeaders = web.securityHeaders.filter { !it.present }
            if (missingHeaders.isNotEmpty()) {
                val hasHstsOrCspMissing = missingHeaders.any {
                    it.name.equals("Strict-Transport-Security", true) ||
                        it.name.equals("Content-Security-Policy", true)
                }
                findings.add(
                    RiskFinding(
                        id = "web_missing_headers",
                        title = "رؤوس أمان HTTP مفقودة (${missingHeaders.size}/${web.securityHeaders.size})",
                        severity = if (hasHstsOrCspMissing) RiskSeverity.MEDIUM else RiskSeverity.LOW,
                        confidence = 94,
                        source = "Web Analyzer",
                        evidenceDetail = missingHeaders.joinToString(", ") { it.name },
                        remediation = "أضف رؤوس الحماية مثل HSTS وCSP وX-Frame-Options وX-Content-Type-Options على الخادم."
                    )
                )
            }

            web.securityHeaders.filter { it.present && it.weakReason.isNotBlank() }.forEach { weak ->
                findings.add(
                    RiskFinding(
                        id = "web_weak_header_${weak.name}",
                        title = "قيمة رأس الأمان ${weak.name} ضعيفة",
                        severity = RiskSeverity.LOW,
                        confidence = 90,
                        source = "Web Analyzer",
                        evidenceDetail = "${weak.name}: ${weak.value} (${weak.weakReason})",
                        remediation = "عدّل إعداد رأس ${weak.name} وفق القيم القياسية الآمنة الموصى بها."
                    )
                )
            }

            if (web.dangerousHttpMethods.isNotEmpty()) {
                val hasTrace = web.dangerousHttpMethods.any { it == "TRACE" || it == "TRACK" }
                findings.add(
                    RiskFinding(
                        id = "web_dangerous_methods",
                        title = "طرق HTTP غير مرغوبة مفعّلة في OPTIONS Allow",
                        severity = if (hasTrace) RiskSeverity.MEDIUM else RiskSeverity.LOW,
                        confidence = 86,
                        source = "Web Analyzer",
                        evidenceDetail = "Allow: ${web.dangerousHttpMethods.joinToString(", ")}",
                        remediation = "عطّل الطرق غير الضرورية مثل TRACE وPUT وDELETE على مستوى خادم الويب."
                    )
                )
            }

            if (web.serverHeader.contains(Regex("""\d+\.\d+""")) || web.poweredByHeader.isNotBlank()) {
                findings.add(
                    RiskFinding(
                        id = "web_version_disclosure",
                        title = "كشف تفاصيل تقنية أو إصدار الخادم في الرؤوس",
                        severity = RiskSeverity.LOW,
                        confidence = 88,
                        source = "Web Analyzer",
                        evidenceDetail = listOfNotNull(
                            web.serverHeader.takeIf { it.isNotBlank() }?.let { "Server: $it" },
                            web.poweredByHeader.takeIf { it.isNotBlank() }?.let { "X-Powered-By: $it" }
                        ).joinToString(" | "),
                        remediation = "أخفِ رقم الإصدار في إعدادات الخادم (مثل server_tokens off في Nginx)."
                    )
                )
            }
            if (web.corsWildcard && web.corsAllowCredentials) {
                findings.add(
                    RiskFinding(
                        id = "web_cors_wildcard_creds",
                        title = "سياسة CORS خطيرة: سماح شامل (*) مع السماح ببيانات الاعتماد",
                        severity = RiskSeverity.HIGH,
                        confidence = 96,
                        source = "Web Analyzer",
                        evidenceDetail = "Access-Control-Allow-Origin: * + Access-Control-Allow-Credentials: true",
                        remediation = "امنع استخدام (*) مع Allow-Credentials: true وحدّد قائمة نطاقات موثوقة صريحة."
                    )
                )
            } else if (web.corsWildcard) {
                findings.add(
                    RiskFinding(
                        id = "web_cors_wildcard",
                        title = "سياسة CORS مفتوحة للعامة (*) دون بيانات اعتماد",
                        severity = RiskSeverity.INFO,
                        confidence = 85,
                        source = "Web Analyzer",
                        evidenceDetail = "Access-Control-Allow-Origin: * (Allow-Credentials ليس true)",
                        remediation = "قد يكون هذا مقبولاً للموارد العامة فقط؛ راجع النطاقات إن كانت الواجهة تُعيد بيانات حساسة أو مخصّصة."
                    )
                )
            }
            if (web.redirectAudit?.hasHttpsDowngrade == true) {
                findings.add(
                    RiskFinding(
                        id = "web_https_downgrade",
                        title = "إعادة توجيه تُخفّض الاتصال من HTTPS إلى HTTP غير المشفّر",
                        severity = RiskSeverity.HIGH,
                        confidence = 94,
                        source = "Redirect Audit",
                        evidenceDetail = web.redirectAudit.hops.joinToString(" → ") { "${it.statusCode}:${it.url}" },
                        remediation = "حافظ على استخدام HTTPS في جميع مراحل إعادة التوجيه وفعّل HSTS لمنع الخفض."
                    )
                )
            }
            if (web.errorDisclosureHints.isNotEmpty()) {
                findings.add(
                    RiskFinding(
                        id = "web_error_disclosure",
                        title = "احتمال كشف تفاصيل أخطاء تقنية في استجابة الصفحة (${web.errorDisclosureHints.size})",
                        severity = RiskSeverity.LOW,
                        confidence = 78,
                        source = "Web Analyzer",
                        evidenceDetail = web.errorDisclosureHints.joinToString(" | "),
                        remediation = "عطّل وضع التصحيح (debug) وعرض رسائل الأخطاء التفصيلية في بيئة الإنتاج."
                    )
                )
            }
            web.cookieWarnings.forEachIndexed { idx, warn ->
                findings.add(
                    RiskFinding(
                        id = "web_cookie_$idx",
                        title = "إعداد ملف ارتباط (Cookie) يحتاج تقوية",
                        severity = RiskSeverity.MEDIUM,
                        confidence = 92,
                        source = "Web Analyzer",
                        evidenceDetail = warn,
                        remediation = "فعّل خصائص Secure وHttpOnly وSameSite على جميع ملفات ارتباط الجلسة."
                    )
                )
            }
            if (web.wellKnownChecks.any { it.path == "/crossdomain.xml" && it.accessible }) {
                findings.add(
                    RiskFinding(
                        id = "web_crossdomain_xml",
                        title = "وجود ملف crossdomain.xml متاح للعامة",
                        severity = RiskSeverity.LOW,
                        confidence = 84,
                        source = "Web Analyzer",
                        evidenceDetail = "/crossdomain.xml (HTTP 2xx)",
                        remediation = "راجع سياسة الملف وأزله إن لم تعد هناك حاجة لتطبيقات قديمة تعتمد عليه."
                    )
                )
            }
            val reviewPaths = setOf("/admin", "/metrics", "/swagger.json", "/openapi.json", "/uploads", "/login", "/dashboard")
            val accessibleReview = web.wellKnownChecks.filter { it.accessible && it.path in reviewPaths }
            if (accessibleReview.isNotEmpty()) {
                val hasInfraExposure = accessibleReview.any { it.path == "/metrics" || it.path == "/swagger.json" || it.path == "/openapi.json" }
                findings.add(
                    RiskFinding(
                        id = "web_review_paths",
                        title = "مسارات متاحة تتطلب مراجعة سياق المصادقة (${accessibleReview.size})",
                        severity = if (hasInfraExposure) RiskSeverity.LOW else RiskSeverity.INFO,
                        confidence = 75,
                        source = "Web Endpoint Check",
                        evidenceDetail = accessibleReview.joinToString(", ") { "${it.path} (${it.statusCode})" },
                        remediation = "مجرد استجابة المسار (HTTP 2xx) لا يعني غياب المصادقة؛ تحقق يدوياً من فرض تسجيل الدخول أو تقييد المقاييس والتوثيق داخلياً."
                    )
                )
            }
        }

        // 3) TLS / SSL Findings
        tlsResult?.takeIf { it.error == null }?.let { tls ->
            if (tls.isExpired) {
                findings.add(
                    RiskFinding(
                        id = "tls_expired",
                        title = "شهادة TLS/SSL منتهية الصلاحية",
                        severity = RiskSeverity.CRITICAL,
                        confidence = 98,
                        source = "TLS Analyzer",
                        evidenceDetail = "انتهت في ${tls.validUntil} (${tls.host})",
                        remediation = "جدّد شهادة TLS فوراً وفعّل التجديد التلقائي."
                    )
                )
            } else if (tls.isExpiringSoon) {
                findings.add(
                    RiskFinding(
                        id = "tls_expiring",
                        title = "شهادة TLS/SSL تقترب من الانتهاء",
                        severity = RiskSeverity.MEDIUM,
                        confidence = 96,
                        source = "TLS Analyzer",
                        evidenceDetail = "متبقي ${tls.daysRemaining} يوماً (حتى ${tls.validUntil})",
                        remediation = "خطط لتجديد الشهادة قبل موعد انتهائها."
                    )
                )
            }
            if (tls.isSelfSigned) {
                findings.add(
                    RiskFinding(
                        id = "tls_self_signed",
                        title = "شهادة TLS/SSL موقّعة ذاتياً (Self-Signed)",
                        severity = RiskSeverity.HIGH,
                        confidence = 92,
                        source = "TLS Analyzer",
                        evidenceDetail = "Subject = Issuer (${tls.subject})",
                        remediation = "استخدم شهادة صادرة من جهة موثوقة (CA) للبيئات الإنتاجية."
                    )
                )
            }
            if (tls.hostnameMatches == false) {
                findings.add(
                    RiskFinding(
                        id = "tls_hostname_mismatch",
                        title = "عدم تطابق اسم المضيف مع شهادة TLS",
                        severity = RiskSeverity.HIGH,
                        confidence = 94,
                        source = "TLS Analyzer",
                        evidenceDetail = "Host: ${tls.host} | SANs: ${tls.subjectAltNames.take(4).joinToString(", ")}",
                        remediation = "أصدر شهادة تشمل النطاق الفعلي في حقل SAN."
                    )
                )
            }
            if (tls.isWeakProtocol) {
                findings.add(
                    RiskFinding(
                        id = "tls_weak_proto",
                        title = "بروتوكول TLS قديم غير آمن (${tls.protocol})",
                        severity = RiskSeverity.HIGH,
                        confidence = 96,
                        source = "TLS Analyzer",
                        evidenceDetail = "Protocol: ${tls.protocol}",
                        remediation = "عطّل TLS 1.0 و1.1 واسمح بـ TLS 1.2 وTLS 1.3 فقط."
                    )
                )
            }
            if (tls.isWeakCipher) {
                findings.add(
                    RiskFinding(
                        id = "tls_weak_cipher",
                        title = "حزمة تشفير TLS ضعيفة",
                        severity = RiskSeverity.HIGH,
                        confidence = 95,
                        source = "TLS Analyzer",
                        evidenceDetail = tls.cipherSuite,
                        remediation = "انتقل إلى حزم تشفير حديثة مثل AES-GCM أو ChaCha20-Poly1305."
                    )
                )
            }
        }

        // 4) DNS Security Findings
        dnsResult?.takeIf { it.dohAvailable && it.error == null }?.let { dns ->
            val isIp = Regex("""^\d+\.\d+\.\d+\.\d+$""").matches(dns.host)
            if (!isIp) {
                if (dns.spfRecord.isBlank()) {
                    findings.add(
                        RiskFinding(
                            id = "dns_no_spf",
                            title = "سجل SPF مفقود للنطاق",
                            severity = RiskSeverity.MEDIUM,
                            confidence = 90,
                            source = "DNS Analyzer",
                            evidenceDetail = dns.host,
                            remediation = "أضف سجل TXT يحدد خوادم البريد المصرّح بها (v=spf1 ...)."
                        )
                    )
                } else if (dns.spfPolicyWarning.isNotBlank()) {
                    findings.add(
                        RiskFinding(
                            id = "dns_weak_spf",
                            title = "سياسة SPF ضعيفة أو متساهلة",
                            severity = if ("+all" in dns.spfRecord.lowercase()) RiskSeverity.HIGH else RiskSeverity.LOW,
                            confidence = 91,
                            source = "DNS Analyzer",
                            evidenceDetail = dns.spfRecord,
                            remediation = "غيّر نهاية سجل SPF إلى ~all أو -all لمنع الإرسال غير المصرّح به."
                        )
                    )
                }
                if (dns.dmarcRecord.isBlank()) {
                    findings.add(
                        RiskFinding(
                            id = "dns_no_dmarc",
                            title = "سجل DMARC مفقود للنطاق",
                            severity = RiskSeverity.MEDIUM,
                            confidence = 90,
                            source = "DNS Analyzer",
                            evidenceDetail = "_dmarc.${dns.host}",
                            remediation = "أضف سجل DMARC لمراقبة ومنع انتحال البريد الإلكتروني."
                        )
                    )
                } else if (dns.dmarcPolicyWarning.isNotBlank()) {
                    findings.add(
                        RiskFinding(
                            id = "dns_weak_dmarc",
                            title = "سياسة DMARC في وضع المراقبة فقط (p=none)",
                            severity = RiskSeverity.LOW,
                            confidence = 90,
                            source = "DNS Analyzer",
                            evidenceDetail = dns.dmarcRecord,
                            remediation = "بعد المراقبة الكافية، رقّ السياسة إلى p=quarantine أو p=reject."
                        )
                    )
                }
                if (dns.caaRecords.isEmpty()) {
                    findings.add(
                        RiskFinding(
                            id = "dns_no_caa",
                            title = "سجل CAA غير مضبوط",
                            severity = RiskSeverity.LOW,
                            confidence = 86,
                            source = "DNS Analyzer",
                            evidenceDetail = dns.host,
                            remediation = "حدد جهات إصدار الشهادات المسموح بها عبر سجل CAA."
                        )
                    )
                }
                if (dns.dnssecValidated == false) {
                    findings.add(
                        RiskFinding(
                            id = "dns_no_dnssec",
                            title = "DNSSEC غير مُفعّل للنطاق",
                            severity = RiskSeverity.LOW,
                            confidence = 84,
                            source = "DNS Analyzer",
                            evidenceDetail = "AD flag = false (${dns.host})",
                            remediation = "فعّل DNSSEC لدى مزوّد النطاق لحماية سجلات DNS من التلاعب."
                        )
                    )
                }
            }
        }

        // 4b) UDP/DNS Port 53 probe issues
        dnsResult?.udpProbe?.takeIf { it.reachable && it.rcode in setOf(2, 5) }?.let { udp ->
            findings.add(
                RiskFinding(
                    id = "udp_dns_rcode_${udp.rcode}",
                    title = "استجابة غير طبيعية من خادم DNS عبر UDP/53 (${udp.rcodeLabel})",
                    severity = RiskSeverity.LOW,
                    confidence = 88,
                    source = "UDP/DNS Scanner",
                    evidenceDetail = "${udp.serverHost}:53 -> RCODE=${udp.rcodeLabel} (${udp.rcode}), Answers=${udp.answerCount}, ${udp.latencyMs}ms",
                    remediation = "راجع إعدادات خادم DNS وقوائم السماح وسياسة الاستعلامات على المنفذ UDP/53."
                )
            )
        }

        // 4c) UDP Multi-Port Findings (strictly OPEN responses only — never flag timeouts as issues)
        udpResult?.takeIf { it.error == null }?.findings
            ?.filter { it.state == com.example.domain.network.UdpPortState.OPEN }
            ?.forEach { uf ->
                if (uf.port != 53) {
                    findings.add(
                        RiskFinding(
                            id = "udp_open_${uf.port}",
                            title = "خدمة UDP/${uf.port} (${uf.protocolName}) مفتوحة وتستجيب",
                            severity = RiskSeverity.INFO,
                            confidence = 90,
                            source = "UDP Multi-Port Scanner",
                            evidenceDetail = "${udpResult.host}:${uf.port} · ${uf.responseSummary} (${uf.latencyMs}ms)",
                            remediation = "تأكد أن هذه الخدمة مطلوبة ومقيّدة بالشبكات المصرّح بها لتقليل سطح التعرض."
                        )
                    )
                }
            }

        // 4d) Cross-Signal Finding Correlation
        val missingHsts = webResult?.takeIf { it.error == null }
            ?.securityHeaders?.any { it.name.equals("Strict-Transport-Security", true) && !it.present } == true
        val tlsHasIssue = tlsResult?.takeIf { it.error == null }
            ?.let { it.isExpired || it.isWeakProtocol || it.isWeakCipher || it.isSelfSigned || it.hostnameMatches == false } == true
        if (missingHsts && tlsHasIssue) {
            findings.add(
                RiskFinding(
                    id = "corr_transport_security",
                    title = "ربط مؤشرات: ضعف مزدوج في أمن النقل (TLS + غياب HSTS)",
                    severity = RiskSeverity.HIGH,
                    confidence = 94,
                    source = "Correlation Engine",
                    evidenceDetail = "مشكلات TLS مرصودة بالتزامن مع غياب ترويسة Strict-Transport-Security",
                    remediation = "أصلح إعدادات TLS/الشهادة أولاً ثم فعّل ترويسة HSTS لحماية جميع الاتصالات."
                )
            )
        }
        val port80Ver = portScan?.openFindings?.firstOrNull { it.port == 80 || it.port == 8080 }?.extractedVersion.orEmpty()
        val webServerVer = webResult?.takeIf { it.error == null }?.serverHeader
            ?.let { com.example.domain.evidence.UnifiedEvidenceEngine.extractIdentity(it)?.version }
            .orEmpty()
        if (port80Ver.isNotBlank() && webServerVer.isNotBlank() && port80Ver != webServerVer) {
            findings.add(
                RiskFinding(
                    id = "corr_banner_mismatch",
                    title = "ربط مؤشرات: اختلاف إصدار خادم الويب بين TCP وHTTP",
                    severity = RiskSeverity.LOW,
                    confidence = 82,
                    source = "Correlation Engine",
                    evidenceDetail = "TCP Banner=$port80Ver مقابل HTTP Server=$webServerVer",
                    remediation = "تحقق من وجود موازن حمل أو بروكسي عكسي أو تباين بين العقد الخلفية."
                )
            )
        }

        // 5) Evidence Correlation Conflicts
        correlationSummary?.correlations?.forEach { corr ->
            if (corr.conflicts.isNotEmpty()) {
                findings.add(
                    RiskFinding(
                        id = "conflict_${corr.asset.id}",
                        title = "تعارض هوية أو إصدار في الأصل «${corr.asset.name}»",
                        severity = RiskSeverity.MEDIUM,
                        confidence = 78,
                        source = "Unified Evidence Engine",
                        evidenceDetail = corr.conflicts.joinToString(" | "),
                        remediation = "راجع الأدلة التقنية المرتبطة بهذا الأصل وحدّث بيانات الجرد المعتمدة."
                    )
                )
            }
        }

        // Surface saved evidence for missing headers / expired TLS if no live scan in memory
        if (webResult == null) {
            evidenceItems.filter { it.indicatorKey.equals("Missing Security Headers", true) }.take(2).forEach { ev ->
                findings.add(
                    RiskFinding(
                        id = "ev_hdr_${ev.id}",
                        title = "رؤوس أمان مفقودة (دليل محفوظ)",
                        severity = RiskSeverity.MEDIUM,
                        confidence = ev.confidence.coerceIn(50, 95),
                        source = ev.assetLabel.ifBlank { "Saved Evidence" },
                        evidenceDetail = ev.observedValue,
                        remediation = "أضف رؤوس الحماية الناقصة على خادم الويب."
                    )
                )
            }
        }
        if (tlsResult == null) {
            evidenceItems.filter { it.category == "CERTIFICATE" && it.observedValue.contains("EXPIRED", true) }.take(2).forEach { ev ->
                findings.add(
                    RiskFinding(
                        id = "ev_tls_${ev.id}",
                        title = "شهادة TLS منتهية (دليل محفوظ)",
                        severity = RiskSeverity.CRITICAL,
                        confidence = ev.confidence.coerceIn(60, 98),
                        source = ev.assetLabel.ifBlank { "Saved Evidence" },
                        evidenceDetail = ev.observedValue,
                        remediation = "جدّد الشهادة فوراً."
                    )
                )
            }
        }

        val sorted = findings.sortedWith(
            compareByDescending<RiskFinding> { it.severity.weight }
                .thenByDescending { it.confidence }
        )
        // Confidence-weighted penalty ties score directly to observation certainty
        val penalty = sorted.sumOf { f ->
            kotlin.math.round(f.severity.weight * (f.confidence.coerceIn(10, 100) / 100.0)).toInt()
        }.coerceAtMost(100)
        val postureScore = (100 - penalty).coerceIn(0, 100)

        val crit = sorted.count { it.severity == RiskSeverity.CRITICAL }
        val high = sorted.count { it.severity == RiskSeverity.HIGH }
        val med = sorted.count { it.severity == RiskSeverity.MEDIUM }
        val low = sorted.count { it.severity == RiskSeverity.LOW }
        val info = sorted.count { it.severity == RiskSeverity.INFO }
        val confirmedCount = sorted.count { it.classification == FindingClassification.CONFIRMED_ISSUE }
        val indicatorCount = sorted.count { it.classification == FindingClassification.LIKELY_INDICATOR }
        val infoOnlyCount = sorted.count { it.classification == FindingClassification.INFORMATIONAL }

        val breakdown = buildList {
            if (crit > 0) add("$crit حرجة")
            if (high > 0) add("$high عالية")
            if (med > 0) add("$med متوسطة")
            if (low > 0) add("$low منخفضة")
            if (info > 0) add("$info معلوماتية")
            if (penalty > 0) add("خصم موزون بالثقة: -$penalty")
        }

        val levelLabel = when {
            crit > 0 || postureScore < 40 -> "مخاطر مرتفعة"
            high > 0 || postureScore < 65 -> "تحتاج معالجة"
            med > 0 || postureScore < 85 -> "مخاطر متوسطة"
            sorted.isEmpty() -> "لا توجد نتائج بعد"
            else -> "وضع أمني جيد"
        }

        return RiskPostureReport(
            score = postureScore,
            riskLevelLabelAr = levelLabel,
            findings = sorted,
            criticalCount = crit,
            highCount = high,
            mediumCount = med,
            lowCount = low,
            confirmedCount = confirmedCount,
            indicatorCount = indicatorCount,
            infoOnlyCount = infoOnlyCount,
            scoreBreakdown = breakdown
        )
    }
}
