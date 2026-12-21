package com.example

import com.example.data.local.AssetEntity
import com.example.data.local.EvidenceEntity
import com.example.data.local.SecurityReportEntity
import com.example.domain.evidence.UnifiedEvidenceEngine
import com.example.domain.network.AuthorizedSecurityScanner
import com.example.domain.network.DnsAnalysisResult
import com.example.domain.network.DnsAnalyzer
import com.example.domain.network.PortFinding
import com.example.domain.network.PortScanResult
import com.example.domain.network.SecurityHeaderCheck
import com.example.domain.network.TlsAnalysisResult
import com.example.domain.network.TlsAnalyzer
import com.example.domain.network.WebFingerprintResult
import com.example.domain.report.ReportBuilder
import com.example.domain.risk.RiskSeverity
import com.example.domain.risk.SecurityRiskEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CyberLabEngineTest {

    @Test
    fun dnsAnalyzer_parseDohJson_extractsAdFlagAndCleanedAnswers() {
        val sampleJson = """
            {
              "Status": 0,
              "AD": true,
              "Answer": [
                {"name": "example.com.", "type": 16, "data": "\"v=spf1 -all\""},
                {"name": "example.com.", "type": 16, "data": "\"v=spf1 -all\""},
                {"name": "example.com.", "type": 15, "data": "10 mail.example.com."}
              ]
            }
        """.trimIndent()

        val parsed = DnsAnalyzer.parseDohJson(sampleJson)
        assertTrue(parsed.adFlag)
        assertEquals(2, parsed.answers.size)
        assertEquals("v=spf1 -all", parsed.answers[0])
        assertEquals("10 mail.example.com.", parsed.answers[1])
    }

    @Test
    fun dnsAnalyzer_evaluatesSpfDmarcPolicyAndBuildsEvidence() {
        assertTrue(DnsAnalyzer.evaluateSpfPolicy("v=spf1 +all").isNotBlank())
        assertTrue(DnsAnalyzer.evaluateSpfPolicy("v=spf1 -all").isBlank())
        assertTrue(DnsAnalyzer.evaluateDmarcPolicy("v=DMARC1; p=none; rua=mailto:a@b.com").isNotBlank())
        assertTrue(DnsAnalyzer.evaluateDmarcPolicy("v=DMARC1; p=reject").isBlank())

        val dns = DnsAnalysisResult(
            host = "example.com",
            aRecords = listOf("93.184.216.34"),
            spfRecord = "v=spf1 +all",
            dmarcRecord = "v=DMARC1; p=none",
            spfPolicyWarning = "weak spf",
            dmarcPolicyWarning = "monitor only",
            dnssecValidated = true,
            dohAvailable = true
        )
        val evidence = DnsAnalyzer.dnsResultToEvidence("example.com", dns)
        assertEquals(3, evidence.size)
        assertTrue(evidence.all { it.sourceEngine == "NATIVE_DNS_ANALYZER" && it.confidence >= 88 })
    }

    @Test
    fun dnsAnalyzer_udpPacketAndResponseHeaderParser_workAccurately() {
        val query = DnsAnalyzer.buildDnsQueryPacket("example.com", 0x1234)
        assertEquals(0x12.toByte(), query[0])
        assertEquals(0x34.toByte(), query[1])
        assertEquals(0x01.toByte(), query[5]) // QDCOUNT = 1

        // Synthetic DNS response: TX=0x1234, QR=1, TC=1, RCODE=0 (NOERROR), ANCOUNT=2
        val resp = byteArrayOf(
            0x12, 0x34,
            0x82.toByte(), 0x80.toByte(),
            0x00, 0x01,
            0x00, 0x02,
            0x00, 0x00,
            0x00, 0x00
        )
        val parsed = DnsAnalyzer.parseDnsResponseHeader(resp, resp.size, expectedTxId = 0x1234)
        assertNotNull(parsed)
        assertTrue(parsed!!.reachable)
        assertEquals("NOERROR", parsed.rcodeLabel)
        assertEquals(2, parsed.answerCount)
        assertTrue(parsed.truncated)

        // Wrong transaction ID must be rejected
        assertEquals(null, DnsAnalyzer.parseDnsResponseHeader(resp, resp.size, expectedTxId = 0x9999))
    }

    @Test
    fun scanner_standardDiscoveryPaths_has20CuratedNonSecretEndpoints() {
        val paths = AuthorizedSecurityScanner.STANDARD_DISCOVERY_PATHS.map { it.first }
        assertEquals(20, paths.size)
        assertTrue(paths.contains("/admin"))
        assertTrue(paths.contains("/login"))
        assertTrue(paths.contains("/api"))
        assertTrue(paths.contains("/health"))
        assertTrue(paths.contains("/uploads"))
        assertFalse(paths.any { it.contains(".env") || it.contains(".git") || it.contains(".sql") })
    }

    @Test
    fun udpPortScanner_ntpAndStunBuildersAndParsers_workAccurately() {
        val ntpReq = com.example.domain.network.UdpPortScanner.buildNtpClientRequest()
        assertEquals(48, ntpReq.size)
        assertEquals(0x23.toByte(), ntpReq[0])

        val ntpResp = ByteArray(48)
        ntpResp[0] = 0x24.toByte() // VN=4, Mode=4 (server)
        ntpResp[1] = 2.toByte()    // Stratum=2
        val ntpSummary = com.example.domain.network.UdpPortScanner.parseNtpResponse(ntpResp, ntpResp.size)
        assertNotNull(ntpSummary)
        assertTrue(ntpSummary!!.contains("NTPv4") && ntpSummary.contains("Stratum=2"))

        val txId = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)
        val stunReq = com.example.domain.network.UdpPortScanner.buildStunBindingRequest(txId)
        assertEquals(20, stunReq.size)
        val stunResp = stunReq.copyOf()
        stunResp[0] = 0x01; stunResp[1] = 0x01 // Binding Success
        val stunSummary = com.example.domain.network.UdpPortScanner.parseStunResponse(stunResp, stunResp.size, txId)
        assertNotNull(stunSummary)
        assertTrue(stunSummary!!.contains("Success"))

        val udpPorts = com.example.domain.network.UdpPortScanner.parseUdpPortList("53, 123, 514, bad")
        assertEquals(listOf(53, 123, 514), udpPorts)
    }

    @Test
    fun scanner_detectTechnologies_identifiesBroaderStack() {
        val tech = AuthorizedSecurityScanner.detectTechnologies(
            server = "nginx/1.26.0",
            poweredBy = "Express",
            generator = "Ghost 5.0",
            headersText = "CF-Ray: abc123\nX-Varnish: 99",
            html = "<div ng-version=\"17.0.0\" class=\"tailwindcss\"></div>"
        ).map { it.name }

        assertTrue(tech.contains("Nginx"))
        assertTrue(tech.contains("Express.js"))
        assertTrue(tech.contains("Ghost CMS"))
        assertTrue(tech.contains("Cloudflare (CDN/WAF)"))
        assertTrue(tech.contains("Angular"))
        assertTrue(tech.contains("Tailwind CSS"))
    }

    @Test
    fun riskEngine_treatsAdminPathAsReviewOnlyInfoAndSuppressesHttpOnly() {
        val ports = PortScanResult(
            host = "example.com",
            resolvedIp = "93.184.216.34",
            scannedCount = 1,
            openFindings = listOf(PortFinding(port = 80, isOpen = true, serviceName = "HTTP", latencyMs = 10, extractedVersion = "1.24.0")),
            durationMs = 20
        )
        val web = WebFingerprintResult(
            targetUrl = "https://example.com",
            finalUrl = "https://example.com",
            statusCode = 200,
            latencyMs = 25,
            serverHeader = "nginx/1.26.0",
            securityHeaders = listOf(SecurityHeaderCheck("Strict-Transport-Security", false, "")),
            wellKnownChecks = listOf(
                com.example.domain.network.WellKnownPathCheck("/admin", 200, true, "admin")
            )
        )
        val tls = TlsAnalysisResult(
            host = "example.com",
            port = 443,
            protocol = "TLSv1.1",
            cipherSuite = "TLS_AES_256_GCM_SHA384",
            validUntil = "2027-01-01",
            isWeakProtocol = true
        )
        val report = SecurityRiskEngine.evaluate(portScan = ports, webResult = web, tlsResult = tls)
        assertFalse(report.findings.any { it.id == "http_only" })
        assertTrue(report.findings.any { it.id == "corr_transport_security" })
        assertTrue(report.findings.any { it.id == "corr_banner_mismatch" })
        assertEquals(RiskSeverity.INFO, report.findings.first { it.id == "web_review_paths" }.severity)
        assertTrue(report.scoreBreakdown.isNotEmpty())
    }

    @Test
    fun tlsAnalyzer_matchesCertHostname_handlesExactAndWildcard() {
        assertTrue(TlsAnalyzer.matchesCertHostname("api.example.com", listOf("*.example.com")))
        assertFalse(TlsAnalyzer.matchesCertHostname("a.b.example.com", listOf("*.example.com")))
        assertFalse(TlsAnalyzer.matchesCertHostname("example.com", listOf("*.example.com")))
        assertTrue(TlsAnalyzer.matchesCertHostname("example.com", listOf("EXAMPLE.COM")))
        assertEquals("example.com", TlsAnalyzer.extractCommonName("O=Test, CN=example.com, C=US"))

        val tls = TlsAnalysisResult(
            host = "lab.local",
            port = 443,
            protocol = "TLSv1.3",
            cipherSuite = "TLS_AES_256_GCM_SHA384",
            subject = "CN=lab.local",
            issuer = "CN=lab.local",
            validUntil = "2027-01-01",
            isSelfSigned = true,
            hostnameMatches = true
        )
        val evidence = TlsAnalyzer.tlsResultToEvidence("lab.local", tls)
        assertEquals(2, evidence.size)
        assertTrue(evidence.any { it.observedValue.contains("SELF_SIGNED") })
    }

    @Test
    fun scanner_sanitizeHost_stripsSchemePortAndPath() {
        assertEquals("example.com", AuthorizedSecurityScanner.sanitizeHost("https://example.com:8443/admin?a=1#top"))
        assertEquals("192.168.1.10", AuthorizedSecurityScanner.sanitizeHost("http://192.168.1.10/status"))
    }

    @Test
    fun scanner_evaluateSecurityHeader_flagsWeakValues() {
        val weakHsts = AuthorizedSecurityScanner.evaluateSecurityHeader("Strict-Transport-Security", "max-age=3600")
        assertTrue(weakHsts.present)
        assertTrue(weakHsts.weakReason.isNotBlank())

        val strongHsts = AuthorizedSecurityScanner.evaluateSecurityHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        assertTrue(strongHsts.present)
        assertTrue(strongHsts.weakReason.isBlank())

        val badXcto = AuthorizedSecurityScanner.evaluateSecurityHeader("X-Content-Type-Options", "invalid")
        assertTrue(badXcto.weakReason.isNotBlank())
    }

    @Test
    fun scanner_parsePortList_handlesListsRangesAndCap() {
        val parsed = AuthorizedSecurityScanner.parsePortList("22, 80-82, 443, invalid, 99999")
        assertEquals(listOf(22, 80, 81, 82, 443), parsed)

        val capped = AuthorizedSecurityScanner.parsePortList("1-200")
        assertEquals(AuthorizedSecurityScanner.MAX_PORTS_PER_SCAN, capped.size)
        assertEquals(1, capped.first())
    }

    @Test
    fun evidenceEngine_extractIdentity_parsesCpeAndServerHeader() {
        val fromCpe = UnifiedEvidenceEngine.extractIdentity("cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*")
        assertNotNull(fromCpe)
        assertEquals("apache", fromCpe!!.vendor)
        assertEquals("http_server", fromCpe.product)
        assertEquals("2.4.58", fromCpe.version)
        assertTrue(fromCpe.confidence >= 90)

        val fromHeader = UnifiedEvidenceEngine.extractIdentity("Server: nginx/1.24.0")
        assertNotNull(fromHeader)
        assertEquals("nginx", fromHeader!!.vendor)
        assertEquals("nginx", fromHeader.product)
        assertEquals("1.24.0", fromHeader.version)
    }

    @Test
    fun evidenceEngine_correlate_detectsVersionConflictAndOrphans() {
        val asset = AssetEntity(
            id = 1L,
            name = "Web-01",
            assetType = "SERVER",
            targetIdentifier = "web01.local",
            vendor = "nginx",
            product = "nginx",
            version = "1.24.0",
            cpeString = "",
            notes = ""
        )
        val matchingEv = EvidenceEntity(
            id = 10L,
            assetId = 1L,
            assetLabel = "Web-01",
            category = "HEADER",
            sourceEngine = "NATIVE_WEB_FP",
            indicatorKey = "Server",
            observedValue = "nginx/1.26.1",
            extractedVendor = "nginx",
            extractedProduct = "nginx",
            extractedVersion = "1.26.1",
            confidence = 80,
            notes = ""
        )
        val orphanEv = EvidenceEntity(
            id = 11L,
            assetId = null,
            assetLabel = "unknown-host",
            category = "BANNER",
            sourceEngine = "NATIVE_TCP_PROBE",
            indicatorKey = "TCP/22",
            observedValue = "OpenSSH_9.0",
            extractedVendor = "openbsd",
            extractedProduct = "openssh",
            extractedVersion = "9.0",
            confidence = 75,
            notes = ""
        )

        val summary = UnifiedEvidenceEngine.correlate(listOf(asset), listOf(matchingEv, orphanEv))
        assertEquals(1, summary.orphanEvidenceCount)
        assertEquals(1, summary.totalConflicts)
        assertTrue(summary.correlations.first().conflicts.first().contains("1.26.1"))
    }

    @Test
    fun riskEngine_evaluate_scoresFindingsWithConfidenceWithinBounds() {
        val ports = PortScanResult(
            host = "lab.local",
            resolvedIp = "10.0.0.5",
            scannedCount = 22,
            openFindings = listOf(
                PortFinding(port = 23, isOpen = true, serviceName = "Telnet", latencyMs = 5),
                PortFinding(port = 6379, isOpen = true, serviceName = "Redis", latencyMs = 4)
            ),
            durationMs = 50
        )
        val web = WebFingerprintResult(
            targetUrl = "https://lab.local",
            finalUrl = "https://lab.local",
            statusCode = 200,
            latencyMs = 40,
            serverHeader = "nginx/1.22.0",
            securityHeaders = listOf(
                SecurityHeaderCheck("Strict-Transport-Security", false, ""),
                SecurityHeaderCheck("Content-Security-Policy", true, "default-src * 'unsafe-inline' 'unsafe-eval'", "weak")
            ),
            corsWildcard = true,
            allowedHttpMethods = listOf("GET", "POST", "TRACE"),
            dangerousHttpMethods = listOf("TRACE"),
            cookieWarnings = listOf("Cookie 'sid' يفتقر إلى: Secure, HttpOnly")
        )
        val tls = TlsAnalysisResult(
            host = "lab.local",
            port = 443,
            protocol = "TLSv1.0",
            cipherSuite = "TLS_RSA_WITH_RC4_128_SHA",
            subject = "CN=other.local",
            issuer = "CN=other.local",
            validFrom = "2020-01-01",
            validUntil = "2021-01-01",
            daysRemaining = -100,
            isExpired = true,
            isExpiringSoon = false,
            isWeakProtocol = true,
            isWeakCipher = true,
            isSelfSigned = true,
            hostnameMatches = false
        )
        val dns = DnsAnalysisResult(
            host = "example.com",
            dohAvailable = true,
            spfRecord = "v=spf1 +all",
            spfPolicyWarning = "weak",
            dmarcRecord = "v=DMARC1; p=none",
            dmarcPolicyWarning = "monitor",
            caaRecords = emptyList(),
            dnssecValidated = false
        )

        val report = SecurityRiskEngine.evaluate(
            portScan = ports,
            webResult = web,
            tlsResult = tls,
            dnsResult = dns
        )

        assertTrue(report.score in 0..100)
        assertEquals(0, report.score)
        assertEquals(3, report.criticalCount) // Telnet, Redis, Expired TLS
        assertTrue(report.highCount >= 5)     // Self-signed, Hostname mismatch, Weak protocol, Weak cipher, SPF +all
        assertTrue(report.mediumCount >= 3)   // Headers, TRACE, Cookie (public CORS wildcard is INFO)
        assertEquals(RiskSeverity.INFO, report.findings.first { it.id == "web_cors_wildcard" }.severity)
        assertTrue(report.findings.all { it.confidence in 1..100 })
        assertEquals(RiskSeverity.CRITICAL, report.findings.first().severity)
    }

    @Test
    fun udpPortScanner_ssdpBuilderAndParser_workAccurately() {
        val reqText = String(com.example.domain.network.UdpPortScanner.buildSsdpSearchRequest("239.255.255.250"), Charsets.US_ASCII)
        assertTrue(reqText.startsWith("M-SEARCH * HTTP/1.1"))
        assertTrue(reqText.contains("HOST: 239.255.255.250:1900"))
        assertTrue(reqText.contains("ST: ssdp:all"))

        val sampleResp = "HTTP/1.1 200 OK\r\nSERVER: Linux/5.4 UPnP/1.0 MiniUPnPd/2.1\r\nST: upnp:rootdevice\r\n\r\n".toByteArray(Charsets.US_ASCII)
        val parsed = com.example.domain.network.UdpPortScanner.parseSsdpResponse(sampleResp, sampleResp.size)
        assertNotNull(parsed)
        assertTrue(parsed!!.contains("MiniUPnPd/2.1"))
    }

    @Test
    fun redirectAnalyzer_evaluateHops_detectsHttpsDowngradeAndCrossOrigin() {
        val result = com.example.domain.network.RedirectAnalyzer.evaluateHops(
            listOf(
                com.example.domain.network.RedirectHop("https://app.example.com/", 301, "http://cdn.other.org/landing"),
                com.example.domain.network.RedirectHop("http://cdn.other.org/landing", 200, "")
            )
        )
        assertTrue(result.hasHttpsDowngrade)
        assertTrue(result.hasCrossOriginRedirect)
        assertEquals("http://cdn.other.org/landing", result.finalUrl)
    }

    @Test
    fun scanner_smartCorsAndErrorDisclosure_detectAccurately() {
        assertEquals("SAFE", AuthorizedSecurityScanner.evaluateCorsRisk("https://app.example.com", false))
        assertEquals("PUBLIC_WILDCARD", AuthorizedSecurityScanner.evaluateCorsRisk("*", false))
        assertEquals("WILDCARD_WITH_CREDENTIALS", AuthorizedSecurityScanner.evaluateCorsRisk("*", true))

        val hints = AuthorizedSecurityScanner.detectErrorDisclosure("Fatal error: Uncaught Exception · SQL syntax error near ''")
        assertTrue(hints.size >= 2)
        assertTrue(AuthorizedSecurityScanner.detectErrorDisclosure("<html><body>Hello</body></html>").isEmpty())
    }

    @Test
    fun riskEngine_flagsCorsWithCredentialsHttpsDowngradeAndErrorDisclosure() {
        val web = WebFingerprintResult(
            targetUrl = "https://lab.local",
            finalUrl = "https://lab.local",
            statusCode = 200,
            latencyMs = 20,
            corsWildcard = true,
            corsAllowCredentials = true,
            redirectAudit = com.example.domain.network.RedirectAuditResult(
                hops = listOf(com.example.domain.network.RedirectHop("https://lab.local", 302, "http://lab.local/home")),
                finalUrl = "http://lab.local/home",
                hasHttpsDowngrade = true
            ),
            errorDisclosureHints = listOf("تلميح خطأ SQL في محتوى الصفحة")
        )
        val report = SecurityRiskEngine.evaluate(webResult = web)
        assertEquals(RiskSeverity.HIGH, report.findings.first { it.id == "web_cors_wildcard_creds" }.severity)
        assertEquals(RiskSeverity.HIGH, report.findings.first { it.id == "web_https_downgrade" }.severity)
        assertEquals(RiskSeverity.LOW, report.findings.first { it.id == "web_error_disclosure" }.severity)
    }

    @Test
    fun reportBuilder_compareReportsAndEscapesHtmlAndJson() {
        val older = SecurityReportEntity(
            id = 1L,
            title = "Baseline",
            scopeSummary = "Lab",
            executiveSummary = "Initial",
            assetCount = 2,
            evidenceCount = 5,
            criticalCount = 1,
            highCount = 2,
            mediumCount = 3,
            sourceLabel = "local",
            markdownBody = "clean"
        )
        val newer = SecurityReportEntity(
            id = 2L,
            title = "Followup <script>alert(1)</script>",
            scopeSummary = "Lab \"A\"",
            executiveSummary = "Updated",
            assetCount = 4,
            evidenceCount = 9,
            criticalCount = 3,
            highCount = 1,
            mediumCount = 2,
            sourceLabel = "local",
            markdownBody = "Line 1\n<img src=x onerror=alert(1)>"
        )

        val diff = ReportBuilder.compareReports(newer, older)
        assertEquals(2, diff.assetDelta)
        assertEquals(4, diff.evidenceDelta)
        assertEquals(2, diff.criticalDelta)
        assertEquals(-1, diff.highDelta)
        assertEquals(-1, diff.mediumDelta)

        val html = ReportBuilder.toHtml(newer)
        assertFalse(html.contains("<script>"))
        assertTrue(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"))
        assertTrue(html.contains("&lt;img src=x onerror=alert(1)&gt;"))

        val json = ReportBuilder.toJson(newer)
        assertTrue(json.contains("\"schema\": \"cyber_lab_posture_report_v3\""))
        assertTrue(json.contains("\"critical\": 3"))
        assertTrue(json.contains("\"scope\": \"Lab \\\"A\\\"\""))
        assertTrue(json.contains("Line 1\\n<img src=x onerror=alert(1)>"))
    }

    @Test
    fun scanner_ipv6SanitizationAndValidation_workAccurately() {
        assertEquals("2001:db8::1", AuthorizedSecurityScanner.sanitizeHost("https://[2001:db8::1]:8443/status"))
        assertEquals("::1", AuthorizedSecurityScanner.sanitizeHost("::1"))
        assertTrue(AuthorizedSecurityScanner.isValidHostOrIp("2001:db8::1"))
        assertTrue(AuthorizedSecurityScanner.isValidHostOrIp("::1"))
        assertTrue(AuthorizedSecurityScanner.isValidHostOrIp("example.com"))
        assertFalse(AuthorizedSecurityScanner.isValidHostOrIp("bad host!"))
    }

    @Test
    fun evidenceEngine_extractIdentity_recognizesExpandedBanners() {
        val caddy = UnifiedEvidenceEngine.extractIdentity("Caddy/2.7.6")
        assertNotNull(caddy)
        assertEquals("caddyserver", caddy!!.vendor)
        assertEquals("2.7.6", caddy.version)

        val litespeed = UnifiedEvidenceEngine.extractIdentity("LiteSpeed/6.2")
        assertNotNull(litespeed)
        assertEquals("litespeedtech", litespeed!!.vendor)
        assertEquals("litespeed_web_server", litespeed.product)
    }

    @Test
    fun localHostDiscovery_enforcesRfc1918PrivateRangesOnly() {
        assertEquals("192.168.1", com.example.domain.network.LocalHostDiscovery.extractPrivatePrefix("192.168.1.42/24"))
        assertEquals("10.0.5", com.example.domain.network.LocalHostDiscovery.extractPrivatePrefix("10.0.5"))
        assertEquals("172.16.4", com.example.domain.network.LocalHostDiscovery.extractPrivatePrefix("172.16.4.9"))
        assertEquals(null, com.example.domain.network.LocalHostDiscovery.extractPrivatePrefix("8.8.8.8"))
        assertEquals(null, com.example.domain.network.LocalHostDiscovery.extractPrivatePrefix("172.32.0.1"))
        assertEquals(null, com.example.domain.network.LocalHostDiscovery.extractPrivatePrefix("192.169.1.1"))
        assertTrue(com.example.domain.network.LocalHostDiscovery.inferDeviceHint("192.168.1.1", listOf(80, 443), "").contains("راوتر"))
    }

    @Test
    fun scanController_computeScanDiff_tracksAddedAndRemovedPortsAndHeaders() {
        val prev = com.example.domain.scanner.ScanComparisonSnapshot(
            target = "lab.local",
            openTcpCount = 2,
            openUdpCount = 1,
            missingHeadersCount = 2,
            completedAt = 1000L,
            openTcpPorts = setOf(22, 80),
            openUdpPorts = setOf(53),
            missingHeaders = setOf("Strict-Transport-Security", "Content-Security-Policy")
        )
        val cur = com.example.domain.scanner.MultiStageScanState(
            target = "lab.local",
            portResult = PortScanResult(
                host = "lab.local",
                resolvedIp = "10.0.0.2",
                scannedCount = 22,
                openFindings = listOf(
                    PortFinding(22, true, "SSH", 5),
                    PortFinding(443, true, "HTTPS", 5)
                ),
                durationMs = 10
            ),
            webResult = WebFingerprintResult(
                targetUrl = "https://lab.local",
                finalUrl = "https://lab.local",
                statusCode = 200,
                latencyMs = 15,
                securityHeaders = listOf(
                    SecurityHeaderCheck("Strict-Transport-Security", true, "max-age=31536000"),
                    SecurityHeaderCheck("Content-Security-Policy", false, ""),
                    SecurityHeaderCheck("Referrer-Policy", false, "")
                )
            )
        )
        val diff = com.example.domain.scanner.computeScanDiff(prev, cur)
        assertEquals(listOf(443), diff.addedTcpPorts)
        assertEquals(listOf(80), diff.removedTcpPorts)
        assertEquals(listOf("Strict-Transport-Security"), diff.newlyFixedHeaders)
        assertEquals(listOf("Referrer-Policy"), diff.newlyMissingHeaders)
    }

    @Test
    fun auditScheduler_historySerializationRoundtrip_escapesDelimiters() {
        val records = listOf(
            com.example.domain.scheduler.ScheduledAuditRecord(1000L, "lab.local", true, "TLS 1.3 | Headers: 1"),
            com.example.domain.scheduler.ScheduledAuditRecord(2000L, "app.local", false, "Timeout\nretry")
        )
        val raw = com.example.domain.scheduler.AuditScheduler.serializeHistory(records)
        val parsed = com.example.domain.scheduler.AuditScheduler.parseHistory(raw)
        assertEquals(2, parsed.size)
        assertEquals("lab.local", parsed[0].target)
        assertTrue(parsed[0].ok)
        assertFalse(parsed[1].ok)
        assertFalse(parsed[0].summary.contains("\n"))
    }

    @Test
    fun scanner_urlShorteningAndCloudflareTikTakIdentity_workAccurately() {
        val longUrl = "https://store.example.com/very/long/nested/catalog/category/summer-sale-2026"
        val shortened = AuthorizedSecurityScanner.shortenUrlForDisplay(longUrl, maxLen = 40)
        assertTrue(shortened.length <= 42)
        assertTrue(shortened.contains("store.example.com/…"))

        val tech = AuthorizedSecurityScanner.detectTechnologies(
            server = "cloudflare",
            poweredBy = "",
            generator = "TikTak PRO",
            headersText = "CF-Ray: 88ab1234-CDG",
            html = "<script src=\"https://cdn.tiktakpro.com/app.js\"></script>"
        )
        val names = tech.map { it.name }
        assertTrue(names.contains("Cloudflare (CDN/WAF)"))
        assertTrue(names.contains("TikTak PRO"))
        // Should NOT emit duplicate generic "Web Server" or "Generator" entries
        assertFalse(names.contains("Web Server"))
        assertFalse(names.contains("Generator"))
        assertEquals("Cloudflare", AuthorizedSecurityScanner.detectCdnProvider(tech))

        val cfIdentity = UnifiedEvidenceEngine.extractIdentity("cloudflare")
        assertNotNull(cfIdentity)
        assertEquals("cloudflare", cfIdentity!!.vendor)
        assertEquals("cloudflare_cdn", cfIdentity.product)
    }

    @Test
    fun dnsAnalyzer_evaluateEmailPosture_scoresSpfDkimDmarc() {
        assertTrue(DnsAnalyzer.evaluateEmailPosture("v=spf1 -all", listOf("default"), "v=DMARC1; p=reject").contains("قوية"))
        assertTrue(DnsAnalyzer.evaluateEmailPosture("v=spf1 +all", emptyList(), "v=DMARC1; p=none").contains("غير مكتملة"))
        assertTrue(DnsAnalyzer.evaluateEmailPosture("v=spf1 ~all", listOf("google"), "").contains("متوسطة"))
    }

    @Test
    fun riskEngine_classifiesFindingsIntoConfirmedIndicatorAndInfo() {
        val web = WebFingerprintResult(
            targetUrl = "https://lab.local",
            finalUrl = "https://lab.local",
            statusCode = 200,
            latencyMs = 15,
            securityHeaders = listOf(SecurityHeaderCheck("Strict-Transport-Security", false, "")),
            corsWildcard = true,
            corsAllowCredentials = false,
            redirectAudit = com.example.domain.network.RedirectAuditResult(
                hops = listOf(com.example.domain.network.RedirectHop("https://lab.local", 301, "http://lab.local/login")),
                finalUrl = "http://lab.local/login",
                hasHttpsDowngrade = true
            )
        )
        val report = SecurityRiskEngine.evaluate(webResult = web)
        assertEquals(com.example.domain.risk.FindingClassification.CONFIRMED_ISSUE, report.findings.first { it.id == "web_https_downgrade" }.classification)
        assertEquals(com.example.domain.risk.FindingClassification.LIKELY_INDICATOR, report.findings.first { it.id == "web_missing_headers" }.classification)
        assertEquals(com.example.domain.risk.FindingClassification.INFORMATIONAL, report.findings.first { it.id == "web_cors_wildcard" }.classification)
        assertTrue(report.confirmedCount >= 1)
        assertTrue(report.indicatorCount >= 1)
        assertTrue(report.infoOnlyCount >= 1)
    }

    @Test
    fun ouiVendorLookup_resolvesCommonPrefixesAndRejectsInvalidInput() {
        assertEquals("Raspberry Pi Trading", com.example.domain.network.OuiVendorLookup.lookupVendor("dc:a6:32:12:34:56"))
        assertEquals("VMware", com.example.domain.network.OuiVendorLookup.lookupVendor("00-50-56-AA-BB-CC"))
        assertEquals("Ubiquiti Networks", com.example.domain.network.OuiVendorLookup.lookupVendor("F09FC2112233"))
        assertEquals(null, com.example.domain.network.OuiVendorLookup.lookupVendor("123"))
    }

    @Test
    fun dnsAnalyzer_evaluateDnssecPosture_reportsAdDnskeyDsAndLimits() {
        assertTrue(DnsAnalyzer.evaluateDnssecPosture(true, 2, 1).contains("AD=true"))
        assertTrue(DnsAnalyzer.evaluateDnssecPosture(true, 2, 1).contains("المحلّل"))
        assertTrue(DnsAnalyzer.evaluateDnssecPosture(false, 2, 0).contains("سلسلة الثقة"))
        assertTrue(DnsAnalyzer.evaluateDnssecPosture(false, 0, 0).contains("غير موقّع"))
        assertTrue(DnsAnalyzer.evaluateDnssecPosture(null, 0, 0).contains("غير متاحة"))
    }

    @Test
    fun passiveOsHintEngine_staysConservativeAndHonestAboutAndroidLimits() {
        val linuxPorts = PortScanResult(
            host = "lab.local",
            resolvedIp = "10.0.0.10",
            scannedCount = 2,
            openFindings = listOf(PortFinding(22, true, "SSH", 5, banner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13")),
            durationMs = 10
        )
        val linuxHint = com.example.domain.network.PassiveOsHintEngine.infer(linuxPorts, null)
        assertNotNull(linuxHint)
        assertEquals("Linux / Unix-like", linuxHint!!.inferredFamily)
        assertTrue(linuxHint.confidence in 40..80)
        assertTrue(linuxHint.limitationNote.contains("TTL"))

        val winPorts = PortScanResult(
            host = "win.local",
            resolvedIp = "10.0.0.20",
            scannedCount = 2,
            openFindings = listOf(PortFinding(3389, true, "RDP", 8)),
            durationMs = 15
        )
        val winWeb = WebFingerprintResult(
            targetUrl = "https://win.local",
            finalUrl = "https://win.local",
            statusCode = 200,
            latencyMs = 20,
            serverHeader = "Microsoft-IIS/10.0",
            poweredByHeader = "ASP.NET"
        )
        val winHint = com.example.domain.network.PassiveOsHintEngine.infer(winPorts, winWeb)
        assertNotNull(winHint)
        assertEquals("Windows Server", winHint!!.inferredFamily)
        assertTrue(winHint.confidence <= 80)

        val cdnWeb = WebFingerprintResult(
            targetUrl = "https://site.example.com",
            finalUrl = "https://site.example.com",
            statusCode = 200,
            latencyMs = 20,
            behindCdnProvider = "Cloudflare"
        )
        val cdnHint = com.example.domain.network.PassiveOsHintEngine.infer(null, cdnWeb)
        assertNotNull(cdnHint)
        assertTrue(cdnHint!!.inferredFamily.contains("CDN"))
    }

    @Test
    fun toolHealthChecker_reportsEightNativeEnginesHonestly() {
        val engines = com.example.domain.tools.ToolHealthChecker.checkAll(isNetworkConnected = true)
        assertEquals(8, engines.size)
        assertFalse(engines.any { it.name.contains("Nmap", true) || it.name.contains("Nikto", true) || it.name.contains("Gobuster", true) })
    }
}
