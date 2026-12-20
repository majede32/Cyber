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
    fun scanner_sanitizeHost_stripsSchemePortAndPath() {
        assertEquals("example.com", AuthorizedSecurityScanner.sanitizeHost("https://example.com:8443/admin?a=1#top"))
        assertEquals("192.168.1.10", AuthorizedSecurityScanner.sanitizeHost("http://192.168.1.10/status"))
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
    fun riskEngine_evaluate_scoresCriticalHighAndMediumFindingsWithinBounds() {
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
                SecurityHeaderCheck("Content-Security-Policy", false, "")
            ),
            corsWildcard = true,
            cookieWarnings = listOf("Cookie 'sid' يفتقر إلى: Secure, HttpOnly")
        )
        val tls = TlsAnalysisResult(
            host = "lab.local",
            port = 443,
            protocol = "TLSv1.0",
            cipherSuite = "TLS_RSA_WITH_RC4_128_SHA",
            subject = "CN=lab.local",
            issuer = "CN=Test CA",
            validFrom = "2020-01-01",
            validUntil = "2021-01-01",
            daysRemaining = -100,
            isExpired = true,
            isExpiringSoon = false,
            isWeakProtocol = true,
            isWeakCipher = true
        )
        val dns = DnsAnalysisResult(
            host = "example.com",
            dohAvailable = true,
            spfRecord = "",
            dmarcRecord = "",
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
        assertTrue(report.highCount >= 2)     // Weak protocol, Weak cipher
        assertTrue(report.mediumCount >= 5)   // Headers, CORS, Cookie, SPF, DMARC
        assertEquals(RiskSeverity.CRITICAL, report.findings.first().severity)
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
            matchCount = 1,
            noMatchCount = 2,
            insufficientCount = 3,
            nvdSourceLabel = "local",
            markdownBody = "clean"
        )
        val newer = SecurityReportEntity(
            id = 2L,
            title = "Followup <script>alert(1)</script>",
            scopeSummary = "Lab \"A\"",
            executiveSummary = "Updated",
            assetCount = 4,
            evidenceCount = 9,
            matchCount = 3,
            noMatchCount = 1,
            insufficientCount = 2,
            nvdSourceLabel = "local",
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
}
