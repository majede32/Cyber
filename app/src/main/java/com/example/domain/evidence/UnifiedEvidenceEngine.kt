package com.example.domain.evidence

import com.example.data.local.AssetEntity
import com.example.data.local.EvidenceEntity

data class ExtractedIndicator(
    val vendor: String,
    val product: String,
    val version: String,
    val confidence: Int
)

data class AssetEvidenceCorrelation(
    val asset: AssetEntity,
    val linkedEvidenceCount: Int,
    val evidenceItems: List<EvidenceEntity>,
    val resolvedVendor: String,
    val resolvedProduct: String,
    val resolvedVersion: String,
    val overallConfidence: Int,
    val conflicts: List<String>,
    val relationshipLinks: List<String>
)

data class UnifiedAnalysisSummary(
    val correlations: List<AssetEvidenceCorrelation>,
    val orphanEvidenceCount: Int,
    val totalConflicts: Int,
    val averageConfidence: Int
)

/**
 * Local deterministic implementation of Asset Identity, Evidence Linking, and Evidence Graph correlation.
 * Operates completely offline with zero external API calls or NVD dependency.
 */
object UnifiedEvidenceEngine {

    private val serverSlashVersion = Regex("""([a-zA-Z][a-zA-Z0-9_.\-]{1,40})[/\s_]+v?(\d+\.\d+(?:\.\d+)*[a-zA-Z0-9.\-]*)""")

    private val knownVendorAliases = mapOf(
        "apache" to "apache",
        "httpd" to "apache",
        "apache_http_server" to "apache",
        "nginx" to "nginx",
        "openssh" to "openbsd",
        "openssl" to "openssl",
        "php" to "php",
        "mysql" to "oracle",
        "mariadb" to "mariadb",
        "postgresql" to "postgresql",
        "postgres" to "postgresql",
        "python" to "python",
        "node" to "nodejs",
        "nodejs" to "nodejs",
        "redis" to "redis",
        "wordpress" to "wordpress",
        "drupal" to "drupal",
        "joomla" to "joomla",
        "tomcat" to "apache",
        "iis" to "microsoft",
        "microsoft_iis" to "microsoft",
        "jquery" to "jquery",
        "bootstrap" to "getbootstrap",
        "django" to "djangoproject",
        "spring" to "vmware",
        "caddy" to "caddyserver",
        "litespeed" to "litespeedtech",
        "envoy" to "envoyproxy",
        "varnish" to "varnish-cache",
        "haproxy" to "haproxy",
        "express" to "expressjs",
        "gunicorn" to "gunicorn",
        "uvicorn" to "encode",
        "jetty" to "eclipse",
        "dropbear" to "dropbear_ssh",
        "postfix" to "postfix",
        "dovecot" to "dovecot",
        "vsftpd" to "vsftpd",
        "proftpd" to "proftpd",
        "rabbitmq" to "vmware",
        "grafana" to "grafana",
        "minio" to "minio",
        "elasticsearch" to "elastic",
        "memcached" to "memcached",
        "mosquitto" to "eclipse"
    )

    private val canonicalProductAliases = mapOf(
        "httpd" to "http_server",
        "apache_http_server" to "http_server",
        "postgres" to "postgresql",
        "node" to "node.js",
        "iis" to "internet_information_services",
        "litespeed" to "litespeed_web_server",
        "varnish" to "varnish_cache",
        "dropbear" to "dropbear_ssh"
    )

    fun normalizeToken(value: String): String {
        val cleaned = value.trim()
            .lowercase()
            .replace("\\", "")
            .replace(Regex("[\\s\\-]+"), "_")
            .replace(Regex("[^a-z0-9_.*]"), "")
            .trim('_')
        return if (cleaned == "-" || cleaned == "*" || cleaned == "any" || cleaned == "na") "" else cleaned
    }

    private fun normalizeVersion(value: String): String {
        val cleaned = value.trim()
        return if (cleaned == "-" || cleaned == "*" || cleaned.equals("any", true) || cleaned.equals("na", true)) "" else cleaned
    }

    fun extractIdentity(rawText: String): ExtractedIndicator? {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) return null

        if (trimmed.contains("cpe:2.3:", ignoreCase = true)) {
            val cpeStart = trimmed.indexOf("cpe:2.3:", ignoreCase = true)
            val token = trimmed.substring(cpeStart).split(Regex("""\s+""")).firstOrNull().orEmpty()
            val parts = token.split(':')
            if (parts.size >= 6) {
                val vendor = normalizeToken(parts.getOrNull(3).orEmpty())
                val product = normalizeToken(parts.getOrNull(4).orEmpty())
                val version = normalizeVersion(parts.getOrNull(5).orEmpty())
                return ExtractedIndicator(
                    vendor = vendor,
                    product = product,
                    version = version,
                    confidence = if (vendor.isNotBlank() && version.isNotBlank()) 92 else 65
                )
            }
        }

        val match = serverSlashVersion.find(trimmed)
        if (match == null) {
            val low = trimmed.lowercase()
            val standalone = when {
                "cloudflare" in low -> ExtractedIndicator("cloudflare", "cloudflare_cdn", "", 90)
                "fastly" in low -> ExtractedIndicator("fastly", "fastly_cdn", "", 84)
                "akamai" in low -> ExtractedIndicator("akamai", "akamai_cdn", "", 82)
                "cloudfront" in low -> ExtractedIndicator("amazon", "cloudfront", "", 86)
                "tiktak" in low -> ExtractedIndicator("tiktak", "tiktak_pro", "", 86)
                else -> null
            }
            return standalone
        }
        val rawProd = normalizeToken(match.groupValues[1])
        val rawVer = match.groupValues[2].trim()
        val vendor = knownVendorAliases[rawProd].orEmpty()
        val product = canonicalProductAliases[rawProd] ?: rawProd

        val confidence = when {
            vendor.isNotBlank() && rawVer.isNotBlank() -> 78
            rawVer.isNotBlank() -> 55
            else -> 35
        }
        return ExtractedIndicator(
            vendor = vendor,
            product = product,
            version = rawVer,
            confidence = confidence
        )
    }

    fun correlate(
        assets: List<AssetEntity>,
        evidence: List<EvidenceEntity>
    ): UnifiedAnalysisSummary {
        val assignedEvidenceIds = mutableSetOf<Long>()
        val correlations = assets.map { asset ->
            val linked = evidence.filter { ev ->
                val matchesById = ev.assetId != null && ev.assetId == asset.id
                val matchesByLabel = ev.assetId == null &&
                    ev.assetLabel.isNotBlank() &&
                    (ev.assetLabel.equals(asset.name, ignoreCase = true) ||
                        ev.assetLabel.equals(asset.targetIdentifier, ignoreCase = true))
                if (matchesById || matchesByLabel) {
                    assignedEvidenceIds.add(ev.id)
                    true
                } else {
                    false
                }
            }

            val conflicts = mutableListOf<String>()
            val links = mutableListOf<String>()

            val baseVendor = normalizeToken(asset.vendor)
            val baseProduct = normalizeToken(asset.product)
            val baseVersion = asset.version.trim()

            val observedVendors = linked.mapNotNull { it.extractedVendor.takeIf(String::isNotBlank) }
                .map { normalizeToken(it) }.distinct()
            val observedProducts = linked.mapNotNull { it.extractedProduct.takeIf(String::isNotBlank) }
                .map { normalizeToken(it) }.distinct()
            val observedVersions = linked.mapNotNull { it.extractedVersion.takeIf(String::isNotBlank) }
                .map { it.trim() }.distinct()

            if (baseVendor.isNotBlank() && observedVendors.any { it != baseVendor }) {
                conflicts.add("تعارض في المورّد: الأصل=$baseVendor مقابل الأدلة=${observedVendors.joinToString(", ")}")
            }
            if (baseProduct.isNotBlank() && observedProducts.any { it != baseProduct }) {
                conflicts.add("تعارض في المنتج: الأصل=$baseProduct مقابل الأدلة=${observedProducts.joinToString(", ")}")
            }
            if (observedVersions.size > 1) {
                conflicts.add("إصدارات متعددة مرصودة في الأدلة: ${observedVersions.joinToString(", ")}")
            } else if (baseVersion.isNotBlank() && observedVersions.any { it != baseVersion }) {
                conflicts.add("تباين الإصدار: الأصل=$baseVersion مقابل الدليل=${observedVersions.first()}")
            }

            linked.forEach { ev ->
                links.add("${asset.name} ← [${ev.category}] ${ev.indicatorKey}")
            }

            val avgEvConf = if (linked.isNotEmpty()) linked.map { it.confidence }.average().toInt() else 0
            val baseScore = when {
                baseVendor.isNotBlank() && baseProduct.isNotBlank() && baseVersion.isNotBlank() -> 75
                baseProduct.isNotBlank() && baseVersion.isNotBlank() -> 55
                baseProduct.isNotBlank() -> 40
                else -> 25
            }
            val rawConfidence = if (linked.isEmpty()) baseScore else ((baseScore + avgEvConf) / 2) + (linked.size.coerceAtMost(3) * 4)
            val finalConfidence = (rawConfidence - (conflicts.size * 18)).coerceIn(10, 99)

            AssetEvidenceCorrelation(
                asset = asset,
                linkedEvidenceCount = linked.size,
                evidenceItems = linked,
                resolvedVendor = baseVendor.ifBlank { observedVendors.firstOrNull().orEmpty() },
                resolvedProduct = baseProduct.ifBlank { observedProducts.firstOrNull().orEmpty() },
                resolvedVersion = baseVersion.ifBlank { observedVersions.firstOrNull().orEmpty() },
                overallConfidence = finalConfidence,
                conflicts = conflicts,
                relationshipLinks = links
            )
        }

        val orphanCount = evidence.count { it.id !in assignedEvidenceIds }
        val totalConflicts = correlations.sumOf { it.conflicts.size }
        val avgConf = if (correlations.isNotEmpty()) correlations.map { it.overallConfidence }.average().toInt() else 0

        return UnifiedAnalysisSummary(
            correlations = correlations,
            orphanEvidenceCount = orphanCount,
            totalConflicts = totalConflicts,
            averageConfidence = avgConf
        )
    }
}
