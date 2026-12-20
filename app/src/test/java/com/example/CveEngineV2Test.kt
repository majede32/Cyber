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
}
