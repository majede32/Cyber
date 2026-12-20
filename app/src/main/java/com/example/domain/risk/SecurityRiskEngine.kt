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

data class RiskFinding(
    val id: String,
    val title: String,
    val severity: RiskSeverity,
    val source: String,
    val evidenceDetail: String,
    val remediation: String
)

data class RiskPostureReport(
    val score: Int, // 0 (critical risk) .. 100 (strong posture)
    val riskLevelLabelAr: String,
    val findings: List<RiskFinding>,
    val criticalCount: Int,
    val highCount: Int,
    val mediumCount: Int,
    val lowCount: Int
)

/**
 * Deterministic local Risk Engine — evaluates real findings from network, web, TLS, DNS,
 * and evidence correlation WITHOUT requiring NVD or external cloud AI.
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
        evidenceItems: List<EvidenceEntity> = emptyList(),
        correlationSummary: UnifiedAnalysisSummary? = null
    ): RiskPostureReport {
        val findings = mutableListOf<RiskFinding>()

        // 1) Exposed high-risk / unencrypted ports
        portScan?.takeIf { it.error == null }?.openFindings?.forEach { pf ->
            HIGH_RISK_EXPOSED_PORTS[pf.port]?.let { (title, fix) ->
                val sev = if (pf.port in setOf(23, 6379, 27017)) RiskSeverity.CRITICAL else RiskSeverity.HIGH
                findings.add(
                    RiskFinding(
                        id = "port_${pf.port}",
                        title = title,
                        severity = sev,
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
                        source = "TCP Port Scanner",
                        evidenceDetail = "${portScan.host}:21",
                        remediation = "استبدل FTP بـ SFTP أو FTPS لحماية بيانات الدخول."
                    )
                )
            }
            if (pf.port == 80 && portScan.openFindings.none { it.port == 443 }) {
                findings.add(
                    RiskFinding(
                        id = "http_only",
                        title = "الخدمة تستمع على HTTP (80) دون HTTPS (443)",
                        severity = RiskSeverity.MEDIUM,
                        source = "TCP Port Scanner",
                        evidenceDetail = "${portScan.host}:80 open, 443 closed",
                        remediation = "فعّل HTTPS بشهادة صالحة وحوّل طلبات HTTP تلقائياً إلى HTTPS."
                    )
                )
            }
        }

        // 2) Web Security Headers, Banner disclosure, Cookie flags & CORS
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
                        source = "Web Analyzer",
                        evidenceDetail = missingHeaders.joinToString(", ") { it.name },
                        remediation = "أضف رؤوس الحماية مثل HSTS وCSP وX-Frame-Options وX-Content-Type-Options على الخادم."
                    )
                )
            }
            if (web.serverHeader.contains(Regex("""\d+\.\d+""")) || web.poweredByHeader.isNotBlank()) {
                findings.add(
                    RiskFinding(
                        id = "web_version_disclosure",
                        title = "كشف تفاصيل تقنية أو إصدار الخادم في الرؤوس",
                        severity = RiskSeverity.LOW,
                        source = "Web Analyzer",
                        evidenceDetail = listOfNotNull(
                            web.serverHeader.takeIf { it.isNotBlank() }?.let { "Server: $it" },
                            web.poweredByHeader.takeIf { it.isNotBlank() }?.let { "X-Powered-By: $it" }
                        ).joinToString(" | "),
                        remediation = "أخفِ رقم الإصدار في إعدادات الخادم (مثل server_tokens off في Nginx)."
                    )
                )
            }
            if (web.corsWildcard) {
                findings.add(
                    RiskFinding(
                        id = "web_cors_wildcard",
                        title = "سياسة CORS مفتوحة للجميع (*)",
                        severity = RiskSeverity.MEDIUM,
                        source = "Web Analyzer",
                        evidenceDetail = "Access-Control-Allow-Origin: *",
                        remediation = "قيّد النطاقات المسموح لها في CORS بدلاً من السماح لجميع الأصول."
                    )
                )
            }
            web.cookieWarnings.forEachIndexed { idx, warn ->
                findings.add(
                    RiskFinding(
                        id = "web_cookie_$idx",
                        title = "إعداد ملف ارتباط (Cookie) يحتاج تقوية",
                        severity = RiskSeverity.MEDIUM,
                        source = "Web Analyzer",
                        evidenceDetail = warn,
                        remediation = "فعّل خصائص Secure وHttpOnly وSameSite على جميع ملفات ارتباط الجلسة."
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
                        source = "TLS Analyzer",
                        evidenceDetail = "متبقي ${tls.daysRemaining} يوماً (حتى ${tls.validUntil})",
                        remediation = "خطط لتجديد الشهادة قبل موعد انتهائها."
                    )
                )
            }
            if (tls.isWeakProtocol) {
                findings.add(
                    RiskFinding(
                        id = "tls_weak_proto",
                        title = "بروتوكول TLS قديم غير آمن (${tls.protocol})",
                        severity = RiskSeverity.HIGH,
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
                            source = "DNS Analyzer",
                            evidenceDetail = dns.host,
                            remediation = "أضف سجل TXT يحدد خوادم البريد المصرّح بها (v=spf1 ...)."
                        )
                    )
                }
                if (dns.dmarcRecord.isBlank()) {
                    findings.add(
                        RiskFinding(
                            id = "dns_no_dmarc",
                            title = "سجل DMARC مفقود للنطاق",
                            severity = RiskSeverity.MEDIUM,
                            source = "DNS Analyzer",
                            evidenceDetail = "_dmarc.${dns.host}",
                            remediation = "أضف سجل DMARC لمراقبة ومنع انتحال البريد الإلكتروني."
                        )
                    )
                }
                if (dns.caaRecords.isEmpty()) {
                    findings.add(
                        RiskFinding(
                            id = "dns_no_caa",
                            title = "سجل CAA غير مضبوط",
                            severity = RiskSeverity.LOW,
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
                            source = "DNS Analyzer",
                            evidenceDetail = "AD flag = false (${dns.host})",
                            remediation = "فعّل DNSSEC لدى مزوّد النطاق لحماية سجلات DNS من التلاعب."
                        )
                    )
                }
            }
        }

        // 5) Evidence Correlation Conflicts
        correlationSummary?.correlations?.forEach { corr ->
            if (corr.conflicts.isNotEmpty()) {
                findings.add(
                    RiskFinding(
                        id = "conflict_${corr.asset.id}",
                        title = "تعارض هوية أو إصدار في الأصل «${corr.asset.name}»",
                        severity = RiskSeverity.MEDIUM,
                        source = "Unified Evidence Engine",
                        evidenceDetail = corr.conflicts.joinToString(" | "),
                        remediation = "راجع الأدلة التقنية المرتبطة بهذا الأصل وحدّث بيانات الجرد المعتمدة."
                    )
                )
            }
        }

        // Also surface saved evidence for missing headers / expired TLS if no live scan in memory
        if (webResult == null) {
            evidenceItems.filter { it.indicatorKey.equals("Missing Security Headers", true) }.take(2).forEach { ev ->
                findings.add(
                    RiskFinding(
                        id = "ev_hdr_${ev.id}",
                        title = "رؤوس أمان مفقودة (دليل محفوظ)",
                        severity = RiskSeverity.MEDIUM,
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
                        source = ev.assetLabel.ifBlank { "Saved Evidence" },
                        evidenceDetail = ev.observedValue,
                        remediation = "جدّد الشهادة فوراً."
                    )
                )
            }
        }

        val sorted = findings.sortedByDescending { it.severity.weight }
        val penalty = sorted.sumOf { it.severity.weight }.coerceAtMost(100)
        val postureScore = (100 - penalty).coerceIn(0, 100)

        val crit = sorted.count { it.severity == RiskSeverity.CRITICAL }
        val high = sorted.count { it.severity == RiskSeverity.HIGH }
        val med = sorted.count { it.severity == RiskSeverity.MEDIUM }
        val low = sorted.count { it.severity == RiskSeverity.LOW }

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
            lowCount = low
        )
    }
}
