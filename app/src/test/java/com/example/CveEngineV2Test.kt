package com.example

import com.example.data.local.AssetEntity
import com.example.data.local.EvidenceEntity
import com.example.domain.cve.AffectedRangeRule
import com.example.domain.cve.CpeParser
import com.example.domain.cve.CveEngineV2
import com.example.domain.cve.CveVerdict
import com.example.domain.cve.TargetIdentity
import com.example.domain.cve.VersionComparator
import com.example.domain.evidence.UnifiedEvidenceEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CveEngineV2Test {

    @Test
    fun parseCpe23_extractsVendorProductVersion() {
        val parsed = CpeParser.parse("cpe:2.3:a:apache:http_server:2.4.57:*:*:*:*:*:*:*")
        assertNotNull(parsed)
        assertEquals("apache", parsed?.vendor)
        assertEquals("http_server", parsed?.product)
        assertEquals("2.4.57", parsed?.version)
    }

    @Test
    fun versionComparator_handlesMultiSegmentAndPatchStages() {
        assertTrue(VersionComparator.compare("1.24.0", "1.24.1")!! < 0)
        assertTrue(VersionComparator.compare("2.4.58", "2.4.57")!! > 0)
        assertTrue(VersionComparator.compare("8.9p1", "8.9")!! > 0)
        assertTrue(VersionComparator.compare("1.0.0rc1", "1.0.0")!! < 0)
    }

    @Test
    fun evaluate_exactVendorProductAndInsideRange_returnsMatch() {
        val result = CveEngineV2.evaluate(
            TargetIdentity(vendor = "apache", product = "http_server", version = "2.4.57"),
            AffectedRangeRule(
                cveId = "CVE-2023-TEST",
                vendor = "apache",
                product = "http_server",
                versionStartIncluding = "2.4.0",
                versionEndExcluding = "2.4.58",
                severity = "HIGH"
            )
        )
        assertEquals(CveVerdict.MATCH, result.verdict)
        assertTrue(result.confidenceScore >= 90)
    }

    @Test
    fun evaluate_versionPatched_returnsNoMatch() {
        val result = CveEngineV2.evaluate(
            TargetIdentity(vendor = "apache", product = "http_server", version = "2.4.58"),
            AffectedRangeRule(
                cveId = "CVE-2023-TEST",
                vendor = "apache",
                product = "http_server",
                versionStartIncluding = "2.4.0",
                versionEndExcluding = "2.4.58"
            )
        )
        assertEquals(CveVerdict.NO_MATCH, result.verdict)
    }

    @Test
    fun evaluate_similarProductNameOnly_staysInsufficientEvidence() {
        val result = CveEngineV2.evaluate(
            TargetIdentity(vendor = "acme", product = "nginx_proxy_custom", version = "1.24.0"),
            AffectedRangeRule(
                cveId = "CVE-2024-SIM",
                vendor = "nginx",
                product = "nginx",
                versionEndIncluding = "1.24.0"
            )
        )
        assertEquals(CveVerdict.INSUFFICIENT_EVIDENCE, result.verdict)
    }

    @Test
    fun evaluate_missingVersionOrVendor_staysInsufficientEvidence() {
        val noVersion = CveEngineV2.evaluate(
            TargetIdentity(vendor = "nginx", product = "nginx", version = ""),
            AffectedRangeRule(cveId = "CVE-2024-NOV", vendor = "nginx", product = "nginx", versionEndExcluding = "1.25.0")
        )
        assertEquals(CveVerdict.INSUFFICIENT_EVIDENCE, noVersion.verdict)

        val noVendor = CveEngineV2.evaluate(
            TargetIdentity(vendor = "", product = "nginx", version = "1.24.0"),
            AffectedRangeRule(cveId = "CVE-2024-NOVEN", vendor = "nginx", product = "nginx", versionEndExcluding = "1.25.0")
        )
        assertEquals(CveVerdict.INSUFFICIENT_EVIDENCE, noVendor.verdict)
    }

    @Test
    fun evaluate_distroBackportSuffix_staysConservative() {
        val result = CveEngineV2.evaluate(
            TargetIdentity(vendor = "openbsd", product = "openssh", version = "8.9p1-3ubuntu0.6"),
            AffectedRangeRule(cveId = "CVE-2024-UBU", vendor = "openbsd", product = "openssh", versionEndExcluding = "9.0")
        )
        assertEquals(CveVerdict.INSUFFICIENT_EVIDENCE, result.verdict)
    }

    @Test
    fun evidenceEngine_extractsIdentityAndDetectsVersionConflict() {
        val extracted = UnifiedEvidenceEngine.extractIdentity("Server: nginx/1.24.0")
        assertNotNull(extracted)
        assertEquals("nginx", extracted?.vendor)
        assertEquals("nginx", extracted?.product)
        assertEquals("1.24.0", extracted?.version)

        val asset = AssetEntity(
            id = 1L,
            name = "Gateway",
            targetIdentifier = "gw.local",
            assetType = "WEB_APP",
            vendor = "nginx",
            product = "nginx",
            version = "1.22.0",
            cpeString = "",
            notes = ""
        )
        val ev = EvidenceEntity(
            id = 10L,
            assetId = 1L,
            assetLabel = "Gateway",
            category = "HEADER",
            sourceEngine = "IDENTITY_V52",
            indicatorKey = "Server",
            observedValue = "nginx/1.24.0",
            extractedVendor = "nginx",
            extractedProduct = "nginx",
            extractedVersion = "1.24.0",
            confidence = 78,
            notes = ""
        )
        val summary = UnifiedEvidenceEngine.correlate(listOf(asset), listOf(ev))
        assertEquals(1, summary.totalConflicts)
        assertEquals(0, summary.orphanEvidenceCount)
    }

    @Test
    fun versionComparator_handlesPreReleaseOrderingAndHyphens() {
        assertTrue(VersionComparator.compare("1.0.0-dev", "1.0.0-snapshot")!! < 0)
        assertTrue(VersionComparator.compare("1.0.0-snapshot", "1.0.0-alpha.1")!! < 0)
        assertTrue(VersionComparator.compare("1.0.0-alpha.1", "1.0.0-beta.2")!! < 0)
        assertTrue(VersionComparator.compare("1.0.0-beta.2", "1.0.0-rc.1")!! < 0)
        assertTrue(VersionComparator.compare("1.0.0-rc.1", "1.0.0")!! < 0)
    }

    @Test
    fun evaluate_distroRhelAndDebianSuffixes_stayConservative() {
        val elRule = AffectedRangeRule(cveId = "CVE-2024-EL", vendor = "apache", product = "http_server", versionEndExcluding = "2.4.60")
        val elResult = CveEngineV2.evaluate(TargetIdentity("apache", "http_server", "2.4.57-1.el9_4"), elRule)
        assertEquals(CveVerdict.INSUFFICIENT_EVIDENCE, elResult.verdict)

        val debResult = CveEngineV2.evaluate(TargetIdentity("nginx", "nginx", "1.22.1-9+deb12u1"),
            AffectedRangeRule(cveId = "CVE-2024-DEB", vendor = "nginx", product = "nginx", versionEndExcluding = "1.25.0")
        )
        assertEquals(CveVerdict.INSUFFICIENT_EVIDENCE, debResult.verdict)
    }

    @Test
    fun evaluate_wildcardOrEmptyBounds_staysInsufficientEvidence() {
        val result = CveEngineV2.evaluate(
            TargetIdentity(vendor = "apache", product = "http_server", version = "2.4.57"),
            AffectedRangeRule(cveId = "CVE-2024-WILD", vendor = "apache", product = "http_server", exactVersion = "*")
        )
        assertEquals(CveVerdict.INSUFFICIENT_EVIDENCE, result.verdict)
    }

    @Test
    fun evaluate_propagatesCvssAndComputesConservativeRiskScore() {
        val matchRes = CveEngineV2.evaluate(
            TargetIdentity("apache", "http_server", "2.4.50"),
            AffectedRangeRule(
                cveId = "CVE-2021-41773",
                vendor = "apache",
                product = "http_server",
                exactVersion = "2.4.50",
                cvssScore = 9.8,
                cvssVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            )
        )
        assertEquals(CveVerdict.MATCH, matchRes.verdict)
        assertEquals("CRITICAL", matchRes.severity)
        assertTrue(matchRes.riskScore >= 85)
        assertEquals("CRITICAL", matchRes.riskLevel)

        val noMatchRes = CveEngineV2.evaluate(
            TargetIdentity("apache", "http_server", "2.4.58"),
            AffectedRangeRule(cveId = "CVE-2021-41773", vendor = "apache", product = "http_server", exactVersion = "2.4.50", cvssScore = 9.8)
        )
        assertEquals(0, noMatchRes.riskScore)
        assertEquals("NONE", noMatchRes.riskLevel)
    }

    @Test
    fun evaluateNode_kleeneThreeValuedAndOrNegateLogic() {
        val appRule = AffectedRangeRule("CVE-X", "apache", "http_server", versionEndExcluding = "2.4.58")
        val osRule = AffectedRangeRule("CVE-X", "canonical", "ubuntu_linux", exactVersion = "22.04")
        val andNode = com.example.domain.cve.CpeApplicabilityNode(
            operator = com.example.domain.cve.MatchOperator.AND,
            rules = listOf(appRule, osRule)
        )

        val bothMatch = listOf(
            TargetIdentity("apache", "http_server", "2.4.57"),
            TargetIdentity("canonical", "ubuntu_linux", "22.04")
        )
        assertEquals(CveVerdict.MATCH, CveEngineV2.evaluateNode(bothMatch, andNode))

        val missingOs = listOf(TargetIdentity("apache", "http_server", "2.4.57"))
        assertEquals(CveVerdict.NO_MATCH, CveEngineV2.evaluateNode(missingOs, andNode))

        val unknownApp = listOf(
            TargetIdentity("apache", "http_server", ""),
            TargetIdentity("canonical", "ubuntu_linux", "22.04")
        )
        assertEquals(CveVerdict.INSUFFICIENT_EVIDENCE, CveEngineV2.evaluateNode(unknownApp, andNode))

        val orNode = com.example.domain.cve.CpeApplicabilityNode(
            operator = com.example.domain.cve.MatchOperator.OR,
            rules = listOf(appRule, osRule)
        )
        assertEquals(CveVerdict.MATCH, CveEngineV2.evaluateNode(unknownApp, orNode))

        val negatedNode = andNode.copy(negate = true)
        assertEquals(CveVerdict.NO_MATCH, CveEngineV2.evaluateNode(bothMatch, negatedNode))
    }

    @Test
    fun scannerHelpers_parsePortsAndSanitizeHost() {
        assertEquals("example.com", com.example.domain.network.AuthorizedSecurityScanner.sanitizeHost("https://example.com:8443/path"))
        assertEquals(listOf(22, 80, 443, 8080), com.example.domain.network.AuthorizedSecurityScanner.parsePortList("22, 80, 443, 8080"))
        assertEquals(listOf(8000, 8001, 8002), com.example.domain.network.AuthorizedSecurityScanner.parsePortList("8000-8002"))
    }

    @Test
    fun reportBuilder_diffAndEscapedHtmlAndJson() {
        val older = com.example.data.local.SecurityReportEntity(
            id = 1, title = "Old", scopeSummary = "", executiveSummary = "",
            assetCount = 2, evidenceCount = 3, matchCount = 1, noMatchCount = 1, insufficientCount = 0,
            nvdSourceLabel = "local", markdownBody = "body"
        )
        val newer = com.example.data.local.SecurityReportEntity(
            id = 2, title = "<script>alert(1)</script>", scopeSummary = "lab", executiveSummary = "sum",
            assetCount = 3, evidenceCount = 5, matchCount = 2, noMatchCount = 1, insufficientCount = 1,
            nvdSourceLabel = "SAF", markdownBody = "<b>ok</b>"
        )
        val diff = com.example.domain.report.ReportBuilder.compareReports(newer, older)
        assertEquals(1, diff.assetDelta)
        assertEquals(2, diff.evidenceDelta)
        assertEquals(1, diff.matchDelta)

        val html = com.example.domain.report.ReportBuilder.toHtml(newer)
        assertTrue(!html.contains("<script>alert(1)</script>"))
        assertTrue(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"))

        val json = com.example.domain.report.ReportBuilder.toJson(newer)
        assertTrue(json.contains("\"cyber_lab_report_v2\""))
    }
}
